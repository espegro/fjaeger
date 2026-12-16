package main

import (
	"errors"
	"fmt"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

// ---------------------------------------------------------------- messages

type tickMsg time.Time
type statusMsg Status
type statusError struct{ err error }
type resultMsg string
type consoleResultMsg string
type errMsg error
type listProfilesMsg []Profile
type listCredsMsg []Cred

type listKind int

const (
	listProfiles listKind = iota
	listCreds
)

// ---------------------------------------------------------------- model

type screen int

const (
	scrConnect screen = iota
	scrMain
	scrPrompt
	scrShow
	scrConsole
	scrList
	scrSetup
	scrRestore
	scrTransfer
	scrWipe
)

type fieldDef struct {
	prompt string
	secret bool
}

type kind int

const (
	kCmd kind = iota
	kStatus
	kConsole
	kReset
	kSetup
	kRestore
	kTransfer
	kWipeTransfer
	kProfiles
	kCreds
)

type act struct {
	code   *setupStep
	kind   kind
	label  string
	fields []fieldDef
	askYes bool
	build  func([]string) string
}

type model struct {
	width, height int

	device     *Device
	port       portInfo
	connecting bool
	scanning   bool
	status     Status
	statusOK   bool

	ports   []portInfo
	portIdx int
	manual  string

	screen   screen
	menuIdx  int
	section  int // zero is the home screen
	setup    wizard
	restore  restoreWizard
	transfer transferWizard
	wipe     wipeWizard
	drives   restoreAccess

	cur                 act
	values              []string
	promptIdx           int
	confirm             bool
	resetAfter          bool
	waitingConfirmation bool

	output       string
	outputOffset int
	err          error
	live         bool

	consoleInput string
	consoleLog   []string

	listKind     listKind
	listSel      int
	listProfiles []Profile
	listCreds    []Cred
	listConfirm  bool
	listCmd      string

	listInput       bool
	listInputTitle  string
	listInputFields []fieldDef
	listInputVals   []string
	listInputCur    int
	listInputAction func([]string) string
}

var (
	titleStyle = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("215"))
	dimStyle   = lipgloss.NewStyle().Foreground(lipgloss.Color("245"))
	errStyle   = lipgloss.NewStyle().Foreground(lipgloss.Color("196"))
	okStyle    = lipgloss.NewStyle().Foreground(lipgloss.Color("42"))
	selStyle   = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("15")).Background(lipgloss.Color("24"))
)

// ---------------------------------------------------------------- Init

func (m model) Init() tea.Cmd {
	return tea.Batch(tickCmd(), rescanCmd())
}

func tickCmd() tea.Cmd {
	return tea.Tick(2*time.Second, func(t time.Time) tea.Msg { return tickMsg(t) })
}

func rescanCmd() tea.Cmd {
	return func() tea.Msg { return scanPorts() }
}

// ---------------------------------------------------------------- commands

func (m model) fetchStatus() tea.Cmd {
	return m.deviceCmd(func() tea.Msg {
		if m.device == nil || !m.device.Connected() {
			return nil
		}
		r, err := m.device.Exec("STATUS")
		if err != nil {
			return statusError{err}
		}
		return statusMsg(ParseStatus(r))
	})
}

func (m model) execCommand(cmd string) tea.Cmd {
	return m.deviceCmd(func() tea.Msg {
		if m.device == nil || !m.device.Connected() {
			return errMsg(errors.New("not connected"))
		}
		r, err := m.device.Exec(cmd)
		if err != nil {
			return errMsg(err)
		}
		return resultMsg(r)
	})
}

func (m model) consoleSend(line string) tea.Cmd {
	return m.deviceCmd(func() tea.Msg {
		if m.device == nil || !m.device.Connected() {
			return errMsg(errors.New("not connected"))
		}
		r, err := m.device.Exec(line)
		if err != nil {
			return errMsg(err)
		}
		return consoleResultMsg(r)
	})
}

func (m model) resetDevice(cmd string) tea.Cmd {
	return m.deviceCmd(func() tea.Msg {
		if m.device == nil {
			return errMsg(errors.New("not connected"))
		}
		_ = m.device.Reset(cmd)
		return resultMsg("device rebooted")
	})
}

func (m model) listCommand() string {
	if m.listKind == listProfiles {
		return "PROFILE LIST"
	}
	return "CREDS LIST"
}

func (m model) fetchProfiles() tea.Cmd {
	return m.deviceCmd(func() tea.Msg {
		if m.device == nil || !m.device.Connected() {
			return errMsg(errors.New("not connected"))
		}
		r, err := m.device.Exec("PROFILE LIST")
		if err != nil {
			return errMsg(err)
		}
		return listProfilesMsg(ParseProfiles(r))
	})
}

func (m model) fetchCreds() tea.Cmd {
	return m.deviceCmd(func() tea.Msg {
		if m.device == nil || !m.device.Connected() {
			return errMsg(errors.New("not connected"))
		}
		r, err := m.device.Exec("CREDS LIST")
		if err != nil {
			return errMsg(err)
		}
		return listCredsMsg(ParseCreds(r))
	})
}

// execAndRefresh runs a mutating command, then reloads the list and returns
// its parsed contents, so the list stays current in one serial transaction.
func (m model) execAndRefresh(command string, kind listKind) tea.Cmd {
	return m.deviceCmd(func() tea.Msg {
		if m.device == nil || !m.device.Connected() {
			return errMsg(errors.New("not connected"))
		}
		if _, err := m.device.Exec(command); err != nil {
			return errMsg(err)
		}
		r, err := m.device.Exec(m.listCommand())
		if err != nil {
			return errMsg(err)
		}
		switch kind {
		case listProfiles:
			return listProfilesMsg(ParseProfiles(r))
		default:
			return listCredsMsg(ParseCreds(r))
		}
	})
}

// listLen returns the number of rows in the active list.
func (m model) listLen() int {
	if m.listKind == listProfiles {
		return len(m.listProfiles)
	}
	return len(m.listCreds)
}

// ---------------------------------------------------------------- Update

func (m model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	if reply, ok := msg.(deviceReply); ok {
		if reply.device != m.device || m.device == nil {
			return m, nil
		}
		msg = reply.msg
	}
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
		return m, nil

	case tea.KeyMsg:
		switch m.screen {
		case scrConnect:
			return m.updateConnect(msg)
		case scrMain:
			return m.updateMain(msg)
		case scrPrompt:
			return m.updatePrompt(msg)
		case scrShow:
			return m.updateShow(msg)
		case scrConsole:
			return m.updateConsole(msg)
		case scrList:
			return m.updateList(msg)
		case scrWipe:
			return m.updateWipe(msg)
		case scrTransfer:
			return m.updateTransfer(msg)
		case scrRestore:
			return m.updateRestore(msg)
		case scrSetup:
			return m.updateSetup(msg)
		}

	case tickMsg:
		var cmds []tea.Cmd
		if !m.waitingConfirmation && (m.screen == scrMain || (m.screen == scrShow && m.live)) && m.device != nil && m.device.Connected() {
			cmds = append(cmds, m.fetchStatus())
		}
		cmds = append(cmds, tickCmd())
		return m, tea.Batch(cmds...)

	case wipeReply:
		return m.finishWipe(msg)
	case transferReply:
		return m.finishTransfer(msg)
	case restoreReply:
		return m.finishRestore(msg)
	case setupReply:
		return m.finishSetupStep(msg)

	case listProfilesMsg:
		m.listProfiles = []Profile(msg)
		m.listSel = 0
		m.listConfirm = false
		return m, nil

	case listCredsMsg:
		m.listCreds = []Cred(msg)
		m.listSel = 0
		m.listConfirm = false
		return m, nil

	case scanMsg:
		if m.screen == scrConnect && !m.connecting {
			m.scanning = false
			m.applyScan(msg)
		}
		return m, nil

	case connMsg:
		m.connecting = false
		m.err = msg.err
		if msg.err != nil {
			return m, nil
		}
		m.device, m.port = msg.device, msg.port
		m.statusOK = false
		m.screen = scrMain
		return m, m.fetchStatus()

	case statusError:
		if m.screen != scrMain && !(m.screen == scrShow && m.live) {
			return m, nil
		}
		m.statusOK = false
		return m.Update(errMsg(msg.err))
	case statusMsg:
		if m.screen == scrSetup || m.screen == scrRestore || m.screen == scrTransfer || m.screen == scrWipe {
			return m, nil
		}
		first := !m.statusOK
		m.status = Status(msg)
		m.statusOK = m.status.State == "locked" || m.status.State == "unlocked"
		if first && m.screen == scrMain && m.section == 0 && m.offerSetup() {
			return m.startSetup()
		}
		if m.screen == scrShow && m.live {
			m.renderStatus()
		}
		return m, nil

	case resultMsg:
		m.waitingConfirmation = false
		m.output = string(msg)
		m.err = nil
		if m.resetAfter {
			return m.switchDevice()
		}
		m.screen = scrShow
		m.live = false
		return m, nil

	case consoleResultMsg:
		if m.screen == scrConsole {
			m.consoleLog = append(m.consoleLog, string(msg))
		}
		return m, nil

	case errMsg:
		m.waitingConfirmation = false
		m.resetAfter = false
		m.err = msg
		if m.screen == scrConsole {
			m.consoleLog = append(m.consoleLog, errStyle.Render(msg.Error()))
			return m, nil
		}
		m.screen = scrShow
		m.live = false
		return m, nil
	}
	return m, nil
}

// ---------------------------------------------------------------- connect

func (m model) updateConnect(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	if (m.connecting || m.scanning) && msg.Type != tea.KeyCtrlC && msg.Type != tea.KeyEsc {
		return m, nil
	}
	switch msg.Type {
	case tea.KeyCtrlC:
		return m, tea.Quit
	case tea.KeyEsc:
		return m, tea.Quit
	case tea.KeyUp:
		if len(m.ports) > 0 && m.portIdx > 0 {
			m.portIdx--
		}
	case tea.KeyDown:
		if len(m.ports) > 0 && m.portIdx < len(m.ports)-1 {
			m.portIdx++
		}
	case tea.KeyBackspace:
		if len(m.ports) == 0 && len(m.manual) > 0 {
			m.manual = m.manual[:len(m.manual)-1]
		}
	case tea.KeyEnter:
		selected := portInfo{path: strings.TrimSpace(m.manual)}
		if len(m.ports) > 0 {
			selected = m.ports[m.portIdx]
		}
		if selected.path == "" {
			return m, nil
		}
		m.connecting, m.err = true, nil
		return m, connectPort(selected)
	case tea.KeyCtrlR:
		m.scanning = true
		return m, rescanCmd()
	case tea.KeyRunes:
		if len(m.ports) > 0 {
			for _, r := range msg.Runes {
				if r == 'r' || r == 'R' {
					m.scanning = true
					return m, rescanCmd()
				}
				if r == 'q' || r == 'Q' {
					return m, tea.Quit
				}
			}
		} else {
			for _, r := range msg.Runes {
				if r == 8 || r == 127 {
					if len(m.manual) > 0 {
						m.manual = m.manual[:len(m.manual)-1]
					}
				} else {
					m.manual += string(r)
				}
			}
		}
	}
	return m, nil
}

// ---------------------------------------------------------------- main menu

func (m model) updateMain(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	n := len(sections)
	if m.section != 0 {
		n = len(sections[m.section-1].items)
	}
	switch msg.Type {
	case tea.KeyCtrlC:
		return m, tea.Quit
	case tea.KeyUp:
		m.menuIdx = (m.menuIdx + n - 1) % n
	case tea.KeyDown, tea.KeyTab:
		m.menuIdx = (m.menuIdx + 1) % n
	case tea.KeyEsc, tea.KeyLeft:
		if m.section != 0 {
			m.menuIdx = m.section - 1
			m.section = 0
		}
	case tea.KeyEnter, tea.KeyRight:
		if m.section == 0 {
			m.section = m.menuIdx + 1
			m.menuIdx = 0
		} else if msg.Type == tea.KeyEnter {
			return m.activate(m.menuIdx)
		}
	case tea.KeyRunes:
		key := strings.ToLower(string(msg.Runes))
		switch key {
		case "d":
			return m.switchDevice()
		case "q":
			return m, tea.Quit
		}
		if m.section != 0 {
			group := sections[m.section-1]
			if key == "r" || key == "g" {
				return m, m.fetchStatus()
			}
			if len(key) == 1 {
				if idx := strings.Index(group.keys, key); idx >= 0 {
					return m.activate(idx)
				}
			}
		}
	}
	return m, nil
}

func (m model) activate(idx int) (tea.Model, tea.Cmd) {
	a := sections[m.section-1].items[idx]
	m.err = nil
	m.output = ""
	m.cur = a
	m.outputOffset = 0
	m.menuIdx = idx
	switch a.kind {
	case kTransfer, kWipeTransfer:
		return m.startTransfer()
	case kRestore:
		m.screen = scrRestore
		m.restore = restoreWizard{}
		return m.runRestore(restoreCheck)
	case kSetup:
		return m.startSetup()
	case kStatus:
		m.screen = scrShow
		m.live = true
		m.output = ""
		return m, m.fetchStatus()
	case kConsole:
		m.screen = scrConsole
		return m, nil
	case kProfiles:
		m.listProfiles = nil
		m.listKind = listProfiles
		m.listSel = 0
		m.listConfirm = false
		m.screen = scrList
		return m, m.fetchProfiles()
	case kCreds:
		m.listCreds = nil
		m.listKind = listCreds
		m.listSel = 0
		m.listConfirm = false
		m.screen = scrList
		return m, m.fetchCreds()
	case kReset:
		m.values = nil
		m.confirm = true
		m.promptIdx = 0
		m.screen = scrPrompt
		return m, nil
	case kCmd:
		if len(a.fields) == 0 && !a.askYes {
			return m.submit(a.build(nil))
		}
		m.values = make([]string, len(a.fields))
		m.promptIdx = 0
		m.confirm = len(a.fields) == 0 && a.askYes
		m.screen = scrPrompt
		return m, nil
	}
	return m, nil
}

// ---------------------------------------------------------------- prompt

func (m model) updatePrompt(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	if msg.Type == tea.KeyEsc || (m.confirm && msg.Type != tea.KeyCtrlC && !strings.EqualFold(msg.String(), "y")) {
		m.values = nil
		m.screen = scrMain
		m.err = nil
		return m, nil
	}
	switch msg.Type {
	case tea.KeyCtrlC:
		return m, tea.Quit
	case tea.KeyBackspace:
		if len(m.values[m.promptIdx]) > 0 {
			m.values[m.promptIdx] = dropRune(m.values[m.promptIdx])
		}
	case tea.KeyEnter:
		if m.values[m.promptIdx] == "" {
			m.err = errors.New("Enter a value")
			return m, nil
		}
		m.err = nil
		if step := m.cur.code; step != nil {
			if n := len(m.values[m.promptIdx]); n < step.min || n > step.max {
				m.err = fmt.Errorf("Use %d–%d bytes", step.min, step.max)
				return m, nil
			}
			if m.promptIdx == 1 {
				if m.values[0] != m.values[1] {
					m.values = make([]string, 2)
					m.promptIdx = 0
					m.err = errors.New("Entries did not match. Enter both again.")
					return m, nil
				}
				return m.submit(m.cur.build(m.values[:1]))
			}
		}
		if m.promptIdx < len(m.cur.fields)-1 {
			m.promptIdx++
		} else if m.cur.askYes {
			m.confirm = true
		} else {
			return m.submit(m.cur.build(m.values))
		}
	case tea.KeyRunes, tea.KeySpace, tea.KeyTab:
		if m.confirm {
			return m.submit(m.cur.build(m.values))
		}
		if msg.Type != tea.KeyRunes || !validToken(string(msg.Runes)) {
			m.values[m.promptIdx] = ""
			m.err = errors.New("Re-enter the value without spaces or control characters")
			return m, nil
		}
		m.err = nil
		m.values[m.promptIdx] += string(msg.Runes)
	}
	return m, nil
}

func (m model) submit(cmd string) (tea.Model, tea.Cmd) {
	m.values = nil
	if cmd == "DISK FORMAT YES" && m.status.Disk != "unlocked" {
		m.screen = scrShow
		m.err = errors.New("Unlock the drive first. For a damaged drive, use the interactive serial console for recovery.")
		return m, nil
	}
	if len(cmd) > 95 || strings.ContainsAny(cmd, "\r\n") {
		m.screen = scrShow
		m.err = errors.New("Command exceeds the 95-byte console limit")
		return m, nil
	}
	m.screen = scrShow
	m.err = nil
	m.live = false
	m.waitingConfirmation = true
	m.output = "Waiting for device…"
	if m.cur.kind == kReset {
		m.resetAfter = true
		return m, m.resetDevice(cmd)
	}
	if (strings.HasPrefix(cmd, "HMAC ") && cmd != "HMAC LIST") || cmd == "FACTORY RESET YES" {
		m.output = "Wait for the BOOT countdown. Keep the button released."
	}
	if cmd == "DISK FORMAT YES" || strings.HasPrefix(cmd, "DISK SETPIN ") {
		m.output = "Preparing drive. This may take several minutes. Keep the device connected."
	}
	return m, m.execCommand(cmd)
}

// ---------------------------------------------------------------- show / console

func (m model) updateShow(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	if m.waitingConfirmation {
		return m, nil
	}
	switch msg.Type {
	case tea.KeyUp:
		m.outputOffset = max(0, m.outputOffset-1)
	case tea.KeyDown:
		m.outputOffset = min(m.maxOffset(), m.outputOffset+1)
	case tea.KeyEsc, tea.KeyEnter:
		m.screen = scrMain
		m.err = nil
		m.live = false
		return m, m.fetchStatus()
	case tea.KeyCtrlC:
		return m, tea.Quit
	}
	return m, nil
}

func consoleDisplay(line string) string {
	fields := strings.Fields(line)
	if len(fields) < 2 {
		return line
	}
	switch strings.ToUpper(fields[0]) {
	case "UNLOCK", "UNLOCKPUK", "SETPASS", "PUK", "SETPIN", "BACKUP", "RESTORE":
		return fields[0] + " ••••"
	case "DISK":
		switch strings.ToUpper(fields[1]) {
		case "UNLOCK", "UNBLOCK", "SETPIN":
			if len(fields) > 2 {
				return fields[0] + " " + fields[1] + " ••••"
			}
		}
	}
	return line
}

func (m model) updateConsole(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.Type {
	case tea.KeyCtrlC:
		return m, tea.Quit
	case tea.KeyEsc:
		m.consoleInput = ""
		m.screen = scrMain
		return m, m.fetchStatus()
	case tea.KeyBackspace:
		if len(m.consoleInput) > 0 {
			m.consoleInput = dropRune(m.consoleInput)
		}
	case tea.KeyEnter:
		line := strings.TrimSpace(m.consoleInput)
		m.consoleInput = ""
		if line == "" {
			return m, nil
		}
		m.consoleLog = append(m.consoleLog, "> "+consoleDisplay(line))
		return m, m.consoleSend(line)
	case tea.KeySpace:
		m.consoleInput += " "
	case tea.KeyRunes:
		if !strings.ContainsAny(string(msg.Runes), "\r\n") {
			m.consoleInput += string(msg.Runes)
		}
	}
	return m, nil
}

// updateList drives the navigable profiles/credentials list screens.
func (m model) updateList(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	if m.listInput {
		return m.updateListInput(msg)
	}
	n := m.listLen()
	switch msg.Type {
	case tea.KeyCtrlC:
		return m, tea.Quit
	case tea.KeyEsc:
		m.screen = scrMain
		return m, nil
	case tea.KeyEnter:
		if m.listKind == listProfiles {
			if id, ok := m.selectedProfileID(); ok {
				return m, m.execAndRefresh("PROFILE SELECT "+id, listProfiles)
			}
		}
		m.screen = scrMain
		return m, nil
	case tea.KeyUp:
		if m.listConfirm {
			m.listConfirm = false
		} else if m.listSel > 0 {
			m.listSel--
		}
	case tea.KeyDown, tea.KeyTab:
		if !m.listConfirm && n > 0 && m.listSel < n-1 {
			m.listSel++
		}
	case tea.KeyRunes:
		if msg.Paste || len(msg.Runes) != 1 {
			return m, nil
		}
		for _, r := range msg.Runes {
			if m.listConfirm {
				if r == 'y' || r == 'Y' {
					m.listConfirm = false
					return m, m.execAndRefresh(m.listCmd, m.listKind)
				}
				m.listConfirm = false
				return m, nil
			}
			switch m.listKind {
			case listProfiles:
				switch r {
				case 'r', 'R', 'g', 'G':
					return m, m.fetchProfiles()
				case 's', 'S':
					if id, ok := m.selectedProfileID(); ok {
						return m, m.execAndRefresh("PROFILE SELECT "+id, listProfiles)
					}
				case 'e', 'E':
					if id, ok := m.selectedProfileID(); ok {
						m.startListInput("Rename profile "+id,
							[]fieldDef{{"New name", false}},
							func(v []string) string { return "PROFILE RENAME " + id + " " + v[0] })
					}
				case 'n', 'N':
					m.startListInput("Create profile",
						[]fieldDef{{"Profile id (0-15)", false}, {"Name", false}},
						func(v []string) string { return "PROFILE CREATE " + v[0] + " " + v[1] })
				case 'x', 'X':
					if id, ok := m.selectedProfileID(); ok {
						m.listConfirm = true
						m.listCmd = "PROFILE ERASE " + id
					}
				}
			case listCreds:
				switch r {
				case 'r', 'R', 'g', 'G':
					return m, m.fetchCreds()
				case 'x', 'X', 'd', 'D':
					if id, ok := m.selectedCredID(); ok {
						m.listConfirm = true
						m.listCmd = "CREDS DEL " + id + " yes"
					}
				}
			}
		}
	}
	return m, nil
}

// startListInput prepares and opens an inline field prompt inside a list screen.
func (m *model) startListInput(title string, fields []fieldDef, action func([]string) string) {
	m.listInput = true
	m.listInputTitle = title
	m.listInputFields = fields
	m.listInputVals = make([]string, len(fields))
	m.listInputCur = 0
	m.listInputAction = action

	m.listConfirm = false
}

// updateListInput handles typing while collecting fields for a list action.
func (m model) updateListInput(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.Type {
	case tea.KeyCtrlC:
		return m, tea.Quit
	case tea.KeyEsc:
		m.listInput = false
		return m, nil
	case tea.KeyBackspace:
		if len(m.listInputVals[m.listInputCur]) > 0 {
			m.listInputVals[m.listInputCur] = dropRune(m.listInputVals[m.listInputCur])
		}
	case tea.KeyEnter:
		if m.listInputCur < len(m.listInputFields)-1 {
			m.listInputCur++
		} else {
			cmd := m.listInputAction(m.listInputVals)
			m.listInput = false
			return m, m.execAndRefresh(cmd, m.listKind)
		}
	case tea.KeyRunes:
		if m.listInputCur < len(m.listInputFields) && !strings.ContainsAny(string(msg.Runes), "\r\n") {
			for _, r := range msg.Runes {
				m.listInputVals[m.listInputCur] += string(r)
			}
		}
	}
	return m, nil
}

func (m model) selectedProfileID() (string, bool) {
	if m.listKind != listProfiles || m.listSel < 0 || m.listSel >= len(m.listProfiles) {
		return "", false
	}
	return itoaN(m.listProfiles[m.listSel].ID), true
}

func (m model) selectedCredID() (string, bool) {
	if m.listKind != listCreds || m.listSel < 0 || m.listSel >= len(m.listCreds) {
		return "", false
	}
	id := m.listCreds[m.listSel].ID
	return id, id != ""
}

// ---------------------------------------------------------------- helpers

func (m *model) renderStatus() {
	s := m.status
	var b strings.Builder
	if s.Version != "" {
		fmt.Fprintf(&b, "%s\n", dimStyle.Render("Firmware: "+s.Version))
	}
	b.WriteString(titleStyle.Render("Device") + "\n")
	fmt.Fprintf(&b, "  State:           %s\n", colorState(s.State))
	fmt.Fprintf(&b, "  Active profile:  %s of %s\n", itoaN(s.Profile), itoaN(s.Profiles))
	fmt.Fprintf(&b, "  Auto-lock:       %s\n", timeoutText(s.Timeout))
	fmt.Fprintf(&b, "  Presence:        %s\n", statusOrUnknown(s.Presence))
	fmt.Fprintf(&b, "  Recovery PUK:    %s\n", statusOrUnknown(s.PUK))
	b.WriteString("\n" + titleStyle.Render("Encrypted drive") + "\n")
	fmt.Fprintf(&b, "  State:           %s\n", colorState(s.Disk))
	fmt.Fprintf(&b, "  PIN failures:    %s (blocked: %s)\n", countText(s.DiskFail), yesNoUnknown(s.DiskBlocked, s.DiskFail))
	if s.FlushPending {
		b.WriteString("  " + errStyle.Render("Write flush pending — keep device powered") + "\n")
	}
	b.WriteString("\n" + titleStyle.Render("HMAC secret") + "\n")
	fmt.Fprintf(&b, "  Status:          %s\n", statusOrUnknown(s.HMAC))
	fmt.Fprintf(&b, "  Policy:          %s\n", statusOrUnknown(s.HMACPolicy))
	fmt.Fprintf(&b, "  Root:            %s\n", statusOrUnknown(s.HMACRoot))
	fmt.Fprintf(&b, "  Armed:           %s\n", statusOrUnknown(s.HMACArmed))
	fmt.Fprintf(&b, "  Credentials:     %s\n", statusOrUnknown(s.HMACCreds))
	b.WriteString("\n" + titleStyle.Render("Retry protection") + "\n")
	fmt.Fprintf(&b, "  Device passphrase: %s (blocked: %s)\n", countText(s.PassFail), boolText(s.PassBlocked))
	fmt.Fprintf(&b, "  CTAP2 PIN:         %s (blocked: %s)\n", countText(s.PinFail), yesNoUnknown(s.PinBlocked, s.PinFail))
	fmt.Fprintf(&b, "  Recovery PUK:      %s\n", countText(s.PUKFail))
	m.output = b.String()
}

func countText(n int) string {
	if n < 0 {
		return "?"
	}
	return fmt.Sprintf("%d", n)
}

func boolText(v bool) string { return map[bool]string{true: "yes", false: "no"}[v] }

func yesNoUnknown(v bool, count int) string {
	if count < 0 {
		return "?"
	}
	return boolText(v)
}

func statusOrUnknown(s string) string {
	if s == "" {
		return "?"
	}
	return s
}

func itoaN(n int) string {
	if n < 0 {
		return "?"
	}
	return fmt.Sprintf("%d", n)
}

func (m model) connLine() string {
	if m.device != nil {
		id := m.port.path
		if m.port.serial != "" {
			id = m.port.serial + " · " + id
		}
		if m.statusOK && m.screen != scrMain && m.screen != scrSetup {
			details := fmt.Sprintf(" · %s · drive %s · profile %s", m.status.State, m.status.Disk, itoaN(m.status.Profile))
			if lipgloss.Width(" Fjaeger TUI   |  connected · "+id+details) <= m.width {
				id += details
			}
		}
		return okStyle.Render("connected") + dimStyle.Render(" · "+id)
	}
	return errStyle.Render("disconnected")
}

func headerBar(m model) string {
	title := titleStyle.Render(" Fjaeger TUI ")
	conn := m.connLine()
	return title + dimStyle.Render("  |  ") + conn
}
