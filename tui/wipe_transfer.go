package main

import (
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	tea "github.com/charmbracelet/bubbletea"
)

type wipePhase int

const (
	wipeCodes wipePhase = iota
	wipeSerial
	wipeCheck
	wipeReset
	wipePass
	wipeDisk
	wipeFailed
)

type wipeWizard struct {
	phase                     wipePhase
	blank, showTemporary      bool
	temporary, input, problem string
	field                     int
	codes                     [3]string
	node                      string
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

// Codes are entered before reset. Reserve the minimum recovery PUK length
// and the transfer password in the console's 95-byte RESTORE command.
func (w wipeWizard) code(passwordLength int) (string, int, int) {
	switch w.field / 2 {
	case 0:
		return "New target passphrase", 8, 85 - passwordLength - 8
	case 1:
		return "New disk PIN", 4, 32
	default:
		return "New FIDO PIN", 4, 32
	}
}

func (m model) updateWipe(k tea.KeyMsg) (tea.Model, tea.Cmd) {
	w := &m.wipe
	if w.phase >= wipeCheck && w.phase < wipeFailed {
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
	if w.phase == wipeSerial || w.phase == wipeFailed {
		if k.Type == tea.KeyCtrlR {
			w.showTemporary = !w.showTemporary
			return m, nil
		}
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
			if len(w.input)+len(string(k.Runes)) <= len(m.port.serial) {
				w.input += string(k.Runes)
				w.problem = ""
			} else {
				w.input = ""
				w.problem = "Serial number too long. Start again."
			}
		case tea.KeyBackspace:
			w.input = dropRune(w.input)
		case tea.KeyEnter:
			if !strings.EqualFold(w.input, m.port.serial) || m.port.serial == "" {
				w.input = ""
				w.problem = "Serial number did not match. Nothing changed on the target."
				return m, nil
			}
			w.input, w.problem, w.showTemporary = "", "", false
			return m.runWipe(wipeCheck)
		}
		return m, nil
	}
	_, low, high := w.code(len(m.restore.transfer.password))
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
	if w.phase != wipeCheck && (d.node != w.node || d.mount != "") {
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
		if w.blank || wipeTargetReady(s, false) != nil {
			return "", errors.New("Reset requires an unlocked, configured target.")
		}
		reply, err := dev.Exec("FACTORY RESET YES")
		if err != nil {
			return "", err
		}
		const ack = "OK factory reset complete; device unconfigured and locked"
		if reply != ack && !strings.HasSuffix(reply, "\n"+ack) {
			return "", errors.New("Reset not confirmed. Check the target before retrying.")
		}
	case wipePass:
		// Old firmware lacks the PIN flags. An explicitly selected blank target
		// must still be locked. Existing locked stores reject SETPASS.
		if !blankTarget(s) {
			return "", errors.New("Could not confirm an unconfigured target. Setup stopped.")
		}
		for _, op := range [][2]string{
			{"SETPASS " + w.temporary, "OK unlock passphrase set"},
			{"UNLOCK " + w.temporary, "OK unlocked"},
			{"SETPASS " + w.codes[0], "OK unlock passphrase set"},
		} {
			if err = setupAck(dev, op[0], op[1]); err != nil {
				return "", err
			}
		}
	case wipeDisk:
		if s.State != "unlocked" || s.Disk != "locked" || s.DiskPIN == "set" || s.CTAPPIN == "set" || s.FlushPending || s.HMAC != "disabled" {
			return "", errors.New("Unexpected target status before PIN setup.")
		}
		if err = setupAck(dev, "SETPIN "+w.codes[2], "OK CTAP2 PIN set"); err != nil {
			return "", err
		}
		if err = setupAck(dev, "DISK SETPIN "+w.codes[1], "OK disk pin set"); err != nil {
			return "", err
		}
		after, err := restoreStatus(dev)
		if err != nil {
			return "", err
		}
		if err = readyForRestore(after); err != nil {
			return "", err
		}
		if after.CTAPPIN == "unset" || after.DiskPIN == "unset" || after.HMAC != "disabled" {
			return "", errors.New("Could not verify target setup.")
		}
		fresh, err := a.freshMount(p)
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
	if r.err != nil {
		m.restore.transfer.discard()
		w.codes = [3]string{}
		w.problem = r.err.Error()
		if r.phase == wipePass {
			w.problem += "\nSetup interrupted. Check whether the temporary or chosen passphrase is active."
		} else {
			w.temporary = ""
		}
		if r.phase == wipeDisk {
			w.problem += "\nThe new target passphrase was saved. Check PIN and disk status."
		}
		w.phase = wipeFailed
		return m, nil
	}
	switch r.phase {
	case wipeCheck:
		w.node = r.node
		if !w.blank {
			return m.runWipe(wipeReset)
		}
		return m.runWipe(wipePass)
	case wipeReset:
		return m.runWipe(wipePass)
	case wipePass:
		w.temporary = ""
		return m.runWipe(wipeDisk)
	case wipeDisk:
		m.restore.transfer.targetPass = w.codes[0]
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
	fmt.Fprintf(&out, "%s\n\n%s\n  Source (locked)  %s\n  Target           %s\n\n", headerBar(m), titleStyle.Render("Wipe & transfer  /  Target setup"), b.source.serial, m.port.serial)
	help := ""
	switch w.phase {
	case wipeCodes:
		label, lo, hi := w.code(len(b.password))
		if w.field%2 == 1 {
			label = "Confirm " + strings.ToLower(label)
		}
		fmt.Fprintf(&out, "Choose permanent target codes before continuing.\n\n  %s   %s▌\n  %d–%d bytes, no spaces\n", label, strings.Repeat("•", utf8.RuneCountInString(w.input)), lo, hi)
		help = "Enter continue · Esc cancel"
	case wipeSerial:
		if w.blank {
			out.WriteString("Prepare blank target. Factory reset will be skipped.\n")
		} else {
			out.WriteString(errStyle.Render("Erase all target keys, profiles, PINs, PUK, HMAC and disk access?") + "\nSave target files and backups elsewhere before proceeding.\nPress BOOT on the target only when prompted.\n")
		}
		out.WriteString("Setup persists even if you cancel the later restore.\nSave the temporary passphrase in case power fails during setup.\n")
		fmt.Fprintf(&out, "\n  Type target serial   %s▌\n", w.input)
		help = "Enter start · Esc cancel"
	case wipeCheck:
		out.WriteString("Checking the target and unmounting its drive…")
	case wipeReset:
		out.WriteString("Press and release BOOT on the TARGET within 30 seconds.\nKeep it connected until reset completes.")
	case wipePass:
		out.WriteString("Setting the target passphrase. Keep the device connected.")
	case wipeDisk:
		out.WriteString("Saving the FIDO PIN and initializing the target drive.\nKeep it connected. This may take several minutes.")
	case wipeFailed:
		out.WriteString("Target setup stopped. Inspect the target before retrying.\n")
		help = "Enter back"
	}
	if w.problem != "" {
		out.WriteString("\n" + errStyle.Render(w.problem) + "\n")
	}
	if (w.phase == wipeSerial || w.phase == wipeFailed) && w.temporary != "" {
		if w.showTemporary {
			out.WriteString("\n  Temporary passphrase   " + w.temporary + "\n")
			help += " · Ctrl+R hide temporary passphrase"
		} else {
			help += " · Ctrl+R show temporary passphrase"
		}
	}
	if help != "" {
		out.WriteString("\n" + tip(help))
	}
	return out.String()
}
