package main

import (
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	tea "github.com/charmbracelet/bubbletea"
)

type wipePhase int

const (
	wipeCodes wipePhase = iota
	wipeSerial
	wipeCheck
	wipeReset
	wipeDisk
	wipeMount
	wipeRetryMount
	wipeFailed
)

type wipeWizard struct {
	profiles                     int
	phase                        wipePhase
	blank, hmac                  bool
	started                      time.Time
	confirmation, input, problem string
	field                        int
	codes                        [4]string
	node                         string
}

type wipeReply struct {
	phase wipePhase
	node  string
	err   error
}

func blankTarget(s Status) bool {
	return s.State == "locked" && s.Disk == "locked" && !s.FlushPending &&
		!s.PassBlocked && !s.PinBlocked && !s.DiskBlocked &&
		s.PUK == "unset" && s.HMAC == "disabled" && s.Profile == 0 && s.Profiles == 1 &&
		(s.Passphrase == "unset" || s.Passphrase == "") &&
		(s.CTAPPIN == "unset" || s.CTAPPIN == "") && (s.DiskPIN == "unset" || s.DiskPIN == "")
}

func wipeTargetReady(s Status, blank bool) error {
	if blank && blankTarget(s) {
		return nil
	}
	if !blank && s.State == "unlocked" && !s.FlushPending && (s.Disk == "locked" || s.Disk == "unlocked") {
		return nil
	}
	return errors.New("Target status changed. Check its lock state and pending writes before restarting.")
}

// Use a suffix only if it identifies one device in the selection list.
func targetConfirmation(source, target portInfo, targets []portInfo) string {
	serial := target.serial
	if len(serial) <= 6 {
		return serial
	}
	suffix := strings.ToUpper(serial[len(serial)-6:])
	for _, p := range append([]portInfo{source}, targets...) {
		if p != target && strings.HasSuffix(strings.ToUpper(p.serial), suffix) {
			return serial
		}
	}
	return suffix
}

var codeLabels = [...]string{"Passphrase", "Recovery PUK", "Disk PIN", "FIDO PIN"}

func (w wipeWizard) limits(passwordLength int) (int, int) {
	// Reserve space for the generated password and both RESTORE secrets.
	switch w.field / 2 {
	case 0:
		return 8, 85 - passwordLength - 8
	case 1:
		return 8, 85 - passwordLength - len(w.codes[0])
	default:
		return 4, 32
	}
}

func (m model) updateWipe(k tea.KeyMsg) (tea.Model, tea.Cmd) {
	w := &m.wipe
	if w.phase >= wipeCheck && w.phase <= wipeMount {
		return m, nil
	}
	if k.Type == tea.KeyEsc || k.Type == tea.KeyCtrlC || (w.phase == wipeFailed && k.Type == tea.KeyEnter) {
		m.restore.transfer.discard()
		m.restore = restoreWizard{}
		m.wipe = wipeWizard{}
		m.screen = scrMain
		if k.Type == tea.KeyCtrlC {
			return m, tea.Quit
		}
		return m, m.fetchStatus()
	}
	if w.phase == wipeRetryMount {
		if k.String() == "r" {
			w.problem = ""
			return m.runWipe(wipeMount)
		}
		return m, nil
	}
	if w.phase == wipeSerial || w.phase == wipeFailed {
		if w.phase == wipeFailed {
			return m, nil
		}
		switch k.Type {
		case tea.KeyRunes:
			if k.Paste {
				w.input = ""
				w.problem = "Type the target serial number manually."
				return m, nil
			}
			if len(w.input)+len(string(k.Runes)) <= len(w.confirmation) {
				w.input += string(k.Runes)
				w.problem = ""
			} else {
				w.input = ""
				w.problem = "Serial number too long. Start again."
			}
		case tea.KeyBackspace:
			w.input = dropRune(w.input)
		case tea.KeyEnter:
			if !strings.EqualFold(w.input, w.confirmation) || w.confirmation == "" {
				w.input = ""
				w.problem = "Serial number did not match. Nothing changed on the target."
				return m, nil
			}
			w.input, w.problem = "", ""
			return m.runWipe(wipeCheck)
		}
		return m, nil
	}
	low, high := w.limits(len(m.restore.transfer.password))
	switch k.Type {
	case tea.KeyRunes, tea.KeySpace, tea.KeyTab:
		if k.Type != tea.KeyRunes || !validToken(string(k.Runes)) || len(w.input)+len(string(k.Runes)) > high {
			w.input = ""
			w.problem = fmt.Sprintf("Re-enter using at most %d bytes without spaces.", high)
			return m, nil
		}
		w.input += string(k.Runes)
		w.problem = ""
	case tea.KeyBackspace:
		w.input = dropRune(w.input)
		w.problem = ""
	case tea.KeyEnter:
		if len(w.input) < low {
			w.problem = fmt.Sprintf("Use at least %d bytes.", low)
			return m, nil
		}
		idx := w.field / 2
		if w.field%2 == 1 && w.input != w.codes[idx] {
			w.codes[idx], w.input = "", ""
			w.field--
			w.problem = "Entries did not match. Enter both again."
			return m, nil
		}
		w.codes[idx] = w.input
		w.input, w.problem = "", ""
		w.field++
		if w.field == 2*len(w.codes) {
			w.phase = wipeSerial
		}
	}
	return m, nil
}

func (m model) runWipe(phase wipePhase) (tea.Model, tea.Cmd) {
	m.wipe.phase = phase
	w, dev, p, b, access := m.wipe, m.device, m.port, m.restore.transfer, m.driveAccess()
	return m, m.deviceCmd(func() tea.Msg {
		result := wipeReply{phase: phase}
		if b == nil || b.target != p || !distinctDevices(b.source, p) || len(b.data) == 0 {
			result.err = errors.New("Target or transfer session changed.")
			return result
		}
		result.node, result.err = w.execute(dev, p, access)
		return result
	})
}

func (w wipeWizard) execute(dev *Device, p portInfo, a restoreAccess) (string, error) {
	d, err := a.locate(p)
	if err != nil {
		return "", err
	}
	if w.phase != wipeCheck && (d.node != w.node || (d.mount != "" && w.phase != wipeMount)) {
		return "", errors.New("Target drive changed or remounted. Check the target.")
	}
	s, err := restoreStatus(dev)
	if err != nil {
		return "", err
	}
	switch w.phase {
	case wipeCheck:
		if err = wipeTargetReady(s, w.blank); err != nil {
			return "", err
		}
		return d.node, a.detach(p, d)
	case wipeReset:
		if s.Profiles != w.profiles {
			return "", errors.New("Target profile count changed. Setup stopped.")
		}
		if err := wipeTargetReady(s, w.blank); err != nil {
			return "", err
		}
		mode, policy := "RESET", "KEYS"
		if w.blank {
			mode = "BLANK"
		}
		if w.hmac {
			policy = "HMAC"
		}
		cmd := strings.Join([]string{"TRANSFER", mode, "YES", policy, w.codes[0], w.codes[3]}, " ")
		reply, err := dev.Exec(cmd)
		if err != nil {
			if reply == "ERR factory reset cancelled" {
				return "", errors.New("BOOT cancelled. Target unchanged.")
			}
			return "", fmt.Errorf("Check target status before retrying. %w", err)
		}
		if reply != "BOOT approved. Preparing target.\nOK transfer setup complete" {
			return "", errors.New("Setup result unknown. Check the target before retrying.")
		}
	case wipeDisk:
		if s.State != "unlocked" || s.Disk != "locked" || s.DiskPIN != "unset" || s.CTAPPIN != "set" || s.FlushPending ||
			(w.hmac && (s.HMAC != "enabled" || s.HMACPolicy != "pin-button" || s.HMACRoot != "development")) ||
			(!w.hmac && s.HMAC != "disabled") {
			return "", errors.New("Unexpected target settings. Disk setup stopped.")
		}
		if err = setupAck(dev, "DISK SETPIN "+w.codes[2], "OK disk pin set"); err != nil {
			return "", err
		}
		after, err := restoreStatus(dev)
		if err != nil {
			return "", err
		}
		if err = readyForRestore(after); err != nil {
			return "", err
		}
		if after.CTAPPIN != "set" || after.DiskPIN != "set" || after.HMAC != s.HMAC || after.HMACPolicy != s.HMACPolicy {
			return "", errors.New("Could not verify target setup.")
		}
	case wipeMount:
		if err := readyForRestore(s); err != nil {
			return "", err
		}
		// The old filesystem was detached before reset. The desktop may
		// already have mounted the newly formatted volume.
		fresh, err := a.mounted(p)
		if err != nil {
			return "", err
		}
		if fresh.node != w.node {
			return "", errors.New("Target drive changed during setup.")
		}
		return fresh.node, fresh.requireEmptySlot()
	default:
		return "", errors.New("Invalid target setup phase")
	}
	return d.node, nil
}

func setupAck(dev *Device, cmd, ack string) error {
	reply, err := dev.Exec(cmd)
	if err != nil {
		return err
	}
	if reply != ack {
		return errors.New("Unexpected response during target setup.")
	}
	return nil
}

func (m model) finishWipe(r wipeReply) (tea.Model, tea.Cmd) {
	w := &m.wipe
	if m.screen != scrWipe || r.phase != w.phase {
		return m, nil
	}
	if r.err != nil && r.phase == wipeMount {
		w.phase = wipeRetryMount
		w.problem = r.err.Error()
		return m, nil
	}
	if r.err != nil {
		m.restore.transfer.discard()
		w.codes = [4]string{}
		w.problem = r.err.Error()
		if r.phase == wipeDisk {
			w.problem += "\nThe new target passphrase was saved. Check PIN and disk status."
		}
		w.phase = wipeFailed
		return m, nil
	}
	switch r.phase {
	case wipeCheck:
		w.node = r.node
		return m.runWipe(wipeReset)
	case wipeReset:
		w.codes[3] = ""
		w.started = time.Now()
		return m.runWipe(wipeDisk)
	case wipeDisk:
		b := m.restore.transfer
		b.targetPass, b.targetPUK, b.targetNode = w.codes[0], w.codes[1], w.node
		w.codes = [4]string{}
		return m.runWipe(wipeMount)
	case wipeMount:
		m.wipe = wipeWizard{}
		m.screen = scrRestore
		return m.runRestore(restoreCheck)
	}
	return m, nil
}

func (m model) viewWipe() string {
	w := m.wipe
	b := m.restore.transfer
	var out strings.Builder
	fmt.Fprintf(&out, "%s\n\n%s\n  Source (locked)  %s  ·  profiles %d\n  Target           %s  ·  profiles %d\n\n", headerBar(m), titleStyle.Render("Wipe & transfer  /  Target setup"), b.source.serial, b.status.Profiles, m.port.serial, w.profiles)
	help := ""
	switch w.phase {
	case wipeCodes:
		lo, hi := w.limits(len(b.password))
		out.WriteString("Choose and confirm all four target codes. No spaces.\n\n")
		for i, name := range codeLabels {
			state := "—"
			if i < w.field/2 {
				state = "✓ confirmed"
			}
			if i == w.field/2 {
				state = "Enter"
				if w.field%2 == 1 {
					state = "Confirm"
				}
				state += "  " + strings.Repeat("•", utf8.RuneCountInString(w.input)) + "▌"
			}
			fmt.Fprintf(&out, "  %-16s %s\n", name, state)
		}
		fmt.Fprintf(&out, "\n%d–%d bytes for this field.\n", lo, hi)
		help = "Enter continue · Esc cancel"
	case wipeSerial:
		if w.blank {
			out.WriteString("Initialize blank target and restore source keys.\n")
		} else {
			out.WriteString(errStyle.Render("ERASE AND REPLACE TARGET") + "\nAll target keys, settings, disk files and backups will be lost.\n")
		}
		if w.hmac {
			fmt.Fprintf(&out, "HMAC policy on source: %s · target: PIN + BOOT (development root)\n", b.status.HMACPolicy)
		} else {
			out.WriteString("HMAC will be disabled.\n")
		}
		out.WriteString("After BOOT, setup and restore run automatically.\nKeep BOOT released until the countdown.\n")
		label := "full target serial"
		if len(w.confirmation) < len(m.port.serial) {
			label = "last 6 characters of target serial"
		}
		fmt.Fprintf(&out, "\n  Type %s   %s▌\n", label, w.input)
		help = "Enter request BOOT confirmation · Esc cancel"
	case wipeCheck:
		out.WriteString("Checking the target and unmounting its drive…")
	case wipeReset:
		if hint := m.bootInstruction(); hint != "" {
			out.WriteString("Approve target setup and restore\n\n" + hint)
		} else {
			out.WriteString("Waiting for target setup. Press BOOT only during the countdown.\nIf already pressed, wait for setup to finish.")
		}
	case wipeDisk:
		elapsed := int(time.Since(w.started).Seconds())
		out.WriteString("✓ Source backup checked and source locked\n✓ Target passphrase and FIDO PIN saved\n")
		if w.hmac {
			out.WriteString("✓ HMAC initialized with PIN + BOOT\n")
		}
		fmt.Fprintf(&out, "… Initializing encrypted disk   %02d:%02d elapsed\n  Usually 4–5 minutes · timeout 10 minutes\n○ Mount, copy, verify and restore\n\nKeep both devices connected.", elapsed/60, elapsed%60)
	case wipeMount:
		out.WriteString("Target codes saved. Waiting for Linux to mount the new drive…")
	case wipeRetryMount:
		out.WriteString("Target setup finished. Keys have not been restored yet.\nKeep the target unlocked. Retrying will only check the drive.\nIf you exit, resume with Transfer between devices. Do not wipe again.\n")
		help = "r retry mount · Esc discard in-memory copy"
	case wipeFailed:
		out.WriteString("Target setup stopped. Inspect the target before retrying.\n")
		help = "Enter back"
	}
	if w.problem != "" {
		out.WriteString("\n" + errStyle.Render(w.problem) + "\n")
	}
	if help != "" {
		out.WriteString("\n" + tip(help))
	}
	return out.String()
}
