package main

import (
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	tea "github.com/charmbracelet/bubbletea"
)

type restoreStep int

const (
	restoreCheck restoreStep = iota
	restorePIN
	restoreInit
	restoreSecrets
	restoreConfirm
	restoreApply
	restoreDone
	restoreFailed
)

type restoreWizard struct {
	transfer *transferBackup
	step     restoreStep
	busy     bool
	drive    restoreDrive
	backup   backupInfo
	field    int
	input    string
	values   [3]string
	problem  string
}

type restoreReply struct {
	step   restoreStep
	drive  restoreDrive
	backup backupInfo
	status Status
	err    error
}

func restoreStatus(dev *Device) (Status, error) {
	raw, err := dev.Exec("STATUS")
	if err != nil {
		return Status{}, err
	}
	s := ParseStatus(raw)
	if s.State != "unlocked" && s.State != "locked" {
		return s, errors.New("Cannot verify device status")
	}
	return s, nil
}

func readyForRestore(s Status) error {
	switch {
	case s.State != "unlocked":
		return errors.New("Unlock the device under Access & setup first.")
	case s.FlushPending:
		return errors.New("Writes pending. Keep the device powered and wait for the flush to finish.")
	case s.Disk != "unlocked":
		return errors.New("Unlock the drive under Encrypted drive first.")
	case s.HMAC != "enabled" && s.HMAC != "disabled":
		return errors.New("Cannot determine HMAC configuration. Check Live status.")
	}
	return nil
}

func restorePrerequisites(dev *Device, s Status, b backupInfo) (restoreStep, error) {
	if b.format != combined {
		if s.HMAC == "enabled" {
			return restoreFailed, errors.New("Legacy backup cannot replace an initialized HMAC store. Use a compatible target.")
		}
		return restoreSecrets, nil
	}
	if s.HMAC == "enabled" && (s.HMACRoot != "development" || s.HMACPolicy == "") {
		return restoreFailed, errors.New("Combined restore requires a development HMAC root and a known policy.")
	}
	pin := s.CTAPPIN
	if pin == "" {
		// Older firmware requires an existing FIDO PIN even for the read-only list.
		reply, err := dev.Exec("HMAC LIST")
		switch {
		case reply == "ERR set a FIDO PIN first":
			pin = "unset"
		case err != nil:
			return restoreFailed, err
		case reply == "OK no hmac credentials" || strings.HasPrefix(reply, "id="):
			pin = "set"
		default:
			return restoreFailed, errors.New("Cannot determine whether a FIDO PIN is set.")
		}
	}
	if pin == "unset" {
		return restorePIN, nil
	}
	if pin != "set" {
		return restoreFailed, errors.New("Unknown FIDO PIN status. Check Live status.")
	}
	if s.HMAC == "disabled" {
		return restoreInit, nil
	}
	return restoreSecrets, nil
}

func (m model) driveAccess() restoreAccess {
	if m.drives.locate != nil {
		return m.drives
	}
	return restoreAccess{locate: locateDrive, unmount: restoreDrive.unmount, mount: restoreDrive.mountVolume}
}

type restoreAccess struct {
	mount   func(restoreDrive) error
	locate  func(portInfo) (restoreDrive, error)
	unmount func(restoreDrive) error
}

func (m model) runRestore(step restoreStep) (tea.Model, tea.Cmd) {
	m.restore.step = step
	m.restore.busy = true
	m.restore.problem = ""
	// Keep secret arguments only in the operation while it is running.
	op := m.restore
	m.restore.values = [3]string{}
	m.restore.input = ""
	m.restore.field = 0
	dev, port, expected, drives := m.device, m.port, m.status, m.driveAccess()
	return m, m.deviceCmd(func() tea.Msg {
		return op.execute(dev, port, expected, drives)
	})
}

func (w restoreWizard) execute(dev *Device, port portInfo, expected Status, access restoreAccess) (r restoreReply) {
	r.step = restoreFailed
	r.status, r.err = restoreStatus(dev)
	if r.err != nil {
		return
	}
	if r.err = readyForRestore(r.status); r.err != nil {
		return
	}
	r.drive, r.err = access.locate(port)
	if r.err != nil {
		return
	}
	if b := w.transfer; b != nil {
		if b.target != port || !distinctDevices(b.source, port) {
			r.err = errors.New("Wrong transfer target")
			return
		}
		if w.step == restoreApply {
			fresh, err := access.freshMount(port)
			if err != nil {
				r.err = err
				return
			}
			if fresh.node != r.drive.node {
				r.err = errors.New("Target drive changed before transfer")
				return
			}
			r.drive = fresh
		}
		if r.err = r.drive.requireEmptySlot(); r.err != nil {
			return
		}
		r.backup, r.err = inspectBackup(b.data)
	} else {
		r.backup, r.err = r.drive.inspect()
	}
	if r.err != nil {
		return
	}
	if w.step != restoreCheck && (r.drive.node != w.drive.node || (w.transfer == nil && r.drive.mount != w.drive.mount) || r.backup != w.backup) {
		r.err = errors.New("Drive or backup changed. Restart restore and check the target.")
		return
	}
	next, err := restorePrerequisites(dev, r.status, r.backup)
	if err != nil {
		r.err = err
		return
	}
	if w.step == restoreCheck {
		r.step = next
		return
	}
	if w.step == restoreApply {
		if next != restoreSecrets || expected.HMACPolicy != r.status.HMACPolicy {
			r.err = errors.New("Target settings changed. Restart restore.")
			return
		}
		cmd := "RESTORE " + strings.Join(w.values[:], " ")
		if len(cmd) > 95 {
			r.err = errors.New("Restore exceeds the 95-byte console limit.")
			return
		}
		if b := w.transfer; b != nil {
			if b.password == "" || b.password != w.values[0] {
				r.err = errors.New("Transfer session expired")
				return
			}
			owned, err := access.stage(b, r.drive, r.backup)
			if owned {
				defer func() {
					if r.step == restoreDone && r.status.State == "locked" && !r.status.FlushPending {
						return
					}
					if e := access.cleanup(dev, port, r.drive.node); e != nil {
						r.err = errors.Join(r.err, fmt.Errorf("Check the target lock and temporary backup: %w", e))
					} else {
						r.status.State, r.status.Disk = "locked", "locked"
					}
				}()
			}
			if err != nil {
				r.err = err
				return
			}
		} else if r.err = access.detach(port, r.drive); r.err != nil {
			return
		}
		// The device may have auto-locked while Linux flushed the volume.
		latest, err := restoreStatus(dev)
		if err != nil || readyForRestore(latest) != nil || latest.HMAC != r.status.HMAC ||
			latest.HMACPolicy != r.status.HMACPolicy || latest.HMACRoot != r.status.HMACRoot {
			r.err = errors.New("Target status changed after unmount. Restore was not sent. Check Live status.")
			return
		}
		reply, err := dev.Exec(cmd)
		if err != nil {
			if reply == "ERR failed" && w.transfer != nil {
				r.err = errors.New("Target rejected the transfer. Check device compatibility and restart from the source.")
			} else if reply == "ERR failed" {
				r.err = errors.New("Restore rejected. Check the backup password and file integrity.\nMount the drive again before retrying.")
			} else if strings.HasPrefix(reply, "ERR ") {
				r.err = err
			} else {
				r.err = errors.New("Restore outcome unknown. Check device status before retrying.")
			}
			return
		}
		isCombined := r.backup.format == combined
		ack := "OK restored with new passphrase and PUK"
		if isCombined {
			ack = "OK restored; device locked, unlock with new passphrase"
		}
		if reply != ack {
			r.err = errors.New("Unexpected restore reply. Check the device before retrying.")
			return
		}
		after, err := restoreStatus(dev)
		if err != nil || !restoreVerified(r.status, after, isCombined) {
			r.err = errors.New("Device reported success, but status could not be verified.\nCheck Live status and credentials before trying anything else.")
			return
		}
		r.status = after
		if b := w.transfer; b != nil && (after.Profile != b.status.Profile || after.Profiles != b.status.Profiles ||
			(isCombined && after.HMACCreds != b.status.HMACCreds)) {
			r.err = errors.New("Restore accepted, but profile or HMAC counts differ. Check both devices before use.")
			return
		}
		r.step = restoreDone
		return
	}
	if w.step != next {
		r.err = errors.New("Setup changed. Recheck the target before continuing.")
		return
	}
	var cmd, ack string
	switch w.step {
	case restorePIN:
		cmd, ack = "SETPIN "+w.values[0], "OK CTAP2 PIN set"
	case restoreInit:
		cmd, ack = "HMAC init", "OK hmac policy saved (experimental development mode)"
	default:
		r.err = errors.New("Invalid setup step")
		return
	}
	reply, err := dev.Exec(cmd)
	if err != nil {
		r.err = err
		return
	}
	// HMAC init prints a BOOT instruction on a separate line before the ACK.
	if reply != ack && !strings.HasSuffix(reply, "\n"+ack) {
		r.err = errors.New("Unexpected setup reply. Check Live status.")
		return
	}
	r.status, r.err = restoreStatus(dev)
	if r.err != nil {
		return
	}
	if r.err = readyForRestore(r.status); r.err != nil {
		return
	}
	r.step, r.err = restorePrerequisites(dev, r.status, r.backup)
	if r.err == nil && (r.step == w.step || (w.step == restoreInit && r.step != restoreSecrets)) {
		r.step = restoreFailed
		r.err = errors.New("Could not verify setup. Check FIDO PIN and HMAC status.")
	}
	return
}

func restoreVerified(before, after Status, isCombined bool) bool {
	if after.PUK != "set" || after.Profiles < 1 || after.Profile < 0 || after.HMAC != before.HMAC {
		return false
	}
	if !isCombined {
		return after.State == "unlocked"
	}
	return after.State == "locked" && after.Disk == "locked" &&
		after.HMACRoot == before.HMACRoot && after.HMACPolicy == before.HMACPolicy &&
		atoi(after.HMACCreds) >= 0
}

func (m model) finishRestore(r restoreReply) (tea.Model, tea.Cmd) {
	if m.screen != scrRestore || !m.restore.busy {
		return m, nil
	}
	b := m.restore.transfer
	m.restore = restoreWizard{step: r.step, drive: r.drive, backup: r.backup, transfer: b}
	if b != nil && b.targetPass != "" && r.err == nil && r.step != restoreDone {
		// Only a completed BOOT-confirmed setup may bypass interactive restore.
		if r.step != restoreSecrets || b.targetNode != r.drive.node || b.targetPUK == "" ||
			(r.backup.format == combined && r.status.HMACPolicy != "pin-button") {
			r.err = errors.New("Target setup changed. Automatic restore stopped.")
		} else {
			m.status, m.statusOK = r.status, true
			m.restore.values = [3]string{b.password, b.targetPass, b.targetPUK}
			b.targetPass, b.targetPUK = "", ""
			return m.runRestore(restoreApply)
		}
	}
	if b != nil {
		if r.err != nil || r.step == restoreDone {
			b.discard()
		} else if r.step == restoreSecrets {
			m.restore.field = 1
			m.restore.values[0] = b.password
		}
	}
	if r.status.State == "locked" || r.status.State == "unlocked" {
		m.status = r.status
		m.statusOK = true
	}
	if r.err != nil {
		m.restore.step = restoreFailed
		m.restore.problem = r.err.Error()
	}
	return m, nil
}

var restoreFields = []string{"Backup password", "New passphrase", "Confirm passphrase", "New recovery PUK", "Confirm recovery PUK"}

func (m model) updateRestore(k tea.KeyMsg) (tea.Model, tea.Cmd) {
	w := &m.restore
	if w.busy {
		return m, nil
	}
	if k.Type == tea.KeyCtrlC {
		if w.transfer != nil {
			w.transfer.discard()
		}
		return m, tea.Quit
	}
	if k.Type == tea.KeyEsc || ((w.step == restoreDone || w.step == restoreFailed) && k.Type == tea.KeyEnter) {
		if w.transfer != nil {
			w.transfer.discard()
		}
		m.restore = restoreWizard{}
		m.screen = scrMain
		return m, m.fetchStatus()
	}
	switch w.step {
	case restoreFailed:
		if w.transfer == nil && k.String() == "r" {
			return m.runRestore(restoreCheck)
		}
	case restoreInit, restoreConfirm:
		if k.Paste || k.Type != tea.KeyRunes {
			return m, nil
		}
		if strings.EqualFold(k.String(), "n") {
			return m.updateRestore(tea.KeyMsg{Type: tea.KeyEsc})
		}
		if strings.EqualFold(k.String(), "y") {
			if w.step == restoreInit {
				return m.runRestore(restoreInit)
			}
			return m.runRestore(restoreApply)
		}
	case restorePIN, restoreSecrets:
		low, high := 8, 64
		pin := w.step == restorePIN
		if pin {
			low, high = 4, 32
		}
		switch k.Type {
		case tea.KeyRunes, tea.KeySpace, tea.KeyTab:
			val := string(k.Runes)
			if k.Type != tea.KeyRunes || !validToken(val) || len(w.input)+len(val) > high {
				w.input = ""
				w.problem = fmt.Sprintf("Re-enter using at most %d bytes without spaces or controls.", high)
				return m, nil
			}
			w.input += val
			w.problem = ""
		case tea.KeyBackspace:
			w.input = dropRune(w.input)
			w.problem = ""
		case tea.KeyEnter:
			if len(w.input) < low {
				w.problem = fmt.Sprintf("Use at least %d bytes.", low)
				return m, nil
			}
			idx := (w.field + 1) / 2
			if pin {
				idx = 0
			}
			confirm := (pin && w.field == 1) || (!pin && w.field > 0 && w.field%2 == 0)
			if confirm && w.input != w.values[idx] {
				w.input, w.values[idx] = "", ""
				w.field--
				w.problem = "Entries did not match. Enter both again."
				return m, nil
			}
			if !pin && !confirm {
				remaining := 85 - len(w.values[0]) - len(w.values[1]) - 8*(2-idx)
				if len(w.input) > remaining {
					w.problem = fmt.Sprintf("Console limit. Use at most %d bytes here or restart with shorter values.", remaining)
					return m, nil
				}
			}
			w.values[idx] = w.input
			w.input, w.problem = "", ""
			w.field++
			if pin && confirm {
				return m.runRestore(restorePIN)
			}
			if w.field == len(restoreFields) {
				w.step = restoreConfirm
			}
		}
	}
	return m, nil
}

func (m model) viewRestore() string {
	w := m.restore
	var b strings.Builder
	if t := w.transfer; t != nil {
		b.WriteString(headerBar(m) + "\n\n" + titleStyle.Render("Transfer  /  Restore to target") + "\n")
		fmt.Fprintf(&b, "  Locked source %s  →  Target %s\n", t.source.serial, t.target.serial)
		if t.status.HMAC == "enabled" {
			fmt.Fprintf(&b, "  Source policy %s\n", t.status.HMACPolicy)
		}
	} else {
		b.WriteString(headerBar(m) + "\n\n" + titleStyle.Render("Backup & restore  /  Restore") + "\n\n")
	}
	if w.backup.format != "" {
		fmt.Fprintf(&b, "  FJAEGER.BAK   %s\n  Target        %s   %s\n", w.backup.format, m.port.serial, w.drive.node)
		if w.backup.format == combined {
			if w.transfer != nil {
				fmt.Fprintf(&b, "  Target policy %s\n", statusOrUnknown(m.status.HMACPolicy))
				if m.status.HMAC == "enabled" && m.status.HMACPolicy != w.transfer.status.HMACPolicy {
					b.WriteString(errStyle.Render("  Different policies. Review HMAC & LUKS before relying on this target.") + "\n")
				}
			} else {
				fmt.Fprintf(&b, "  HMAC policy   %s  ·  source policy is absent from backups\n", statusOrUnknown(m.status.HMACPolicy))
			}
			if m.status.HMACPolicy == "auto" || m.status.HMACPolicy == "armed" {
				b.WriteString(errStyle.Render("  This target allows HMAC use without a PIN.") + "\n")
			}
		}
		b.WriteByte('\n')
	}
	if w.busy {
		switch w.step {
		case restoreCheck:
			b.WriteString("Checking target and backup…")
		case restorePIN:
			b.WriteString("Saving FIDO PIN…")
		case restoreInit:
			if hint := m.bootInstruction(); hint != "" {
				b.WriteString("Initialize HMAC · separate confirmation\n\n" + hint)
			} else {
				b.WriteString("Wait for the HMAC countdown. Keep BOOT released.")
			}
		case restoreApply:
			if w.transfer != nil {
				b.WriteString("Copying, verifying and restoring. Keep the target connected.")
			} else {
				b.WriteString("Syncing, unmounting and restoring. Keep the device connected.")
			}
		}
		return b.String()
	}
	help := "Enter back"
	switch w.step {
	case restoreInit:
		b.WriteString("This backup needs HMAC. Initialize it with PIN + BOOT?\nThe development root is stored in flash. Setup persists if cancelled.\nAfter confirming, wait for the BOOT countdown.")
		help = "y initialize HMAC · n/Esc cancel"
	case restorePIN, restoreSecrets:
		var label string
		if w.step == restorePIN {
			b.WriteString("HMAC requires a FIDO PIN. This PIN is saved after confirmation.\n")
			label = []string{"New FIDO PIN", "Confirm FIDO PIN"}[w.field]
			b.WriteString("4–32 bytes, no spaces\n")
		} else {
			label = restoreFields[w.field]
			if w.transfer != nil {
				fmt.Fprintf(&b, "Choose target secrets. No spaces, 8+ bytes each, %d bytes total.\n", 85-len(w.transfer.password))
			} else {
				b.WriteString("8–64 bytes each, no spaces · 85 bytes total for all three secrets\n")
			}
		}
		fmt.Fprintf(&b, "\n  %s   %s▌", label, strings.Repeat("•", utf8.RuneCountInString(w.input)))
		help = "Enter continue · Esc cancel"
	case restoreConfirm:
		b.WriteString(errStyle.Render("Replace all profiles, credentials, passphrase and PUK on this target?") + "\n")
		if w.backup.format == combined {
			b.WriteString("HMAC keys will be replaced. The target keeps its policy.\n")
		}
		b.WriteString("Close files on the drive. Linux will unmount it before restore.")
		help = "y unmount and restore · n/Esc cancel"
		if w.transfer != nil {
			b.WriteString("\nThe target will lock after transfer. Cancelling leaves it unlocked.")
			help = "y transfer and replace · n/Esc cancel"
		}
	case restoreDone:
		if w.transfer != nil {
			b.WriteString(okStyle.Render("Transfer complete · copy and target status verified") + "\n")
		} else {
			b.WriteString(okStyle.Render("Restore accepted · device status verified") + "\n")
		}
		fmt.Fprintf(&b, "Device %s · profiles %d · active profile %d\n", m.status.State, m.status.Profiles, m.status.Profile)
		if w.backup.format == combined {
			fmt.Fprintf(&b, "HMAC credentials %s · unlock with the new passphrase.\n", statusOrUnknown(m.status.HMACCreds))
			b.WriteString("Compare the policy with the original before relying on LUKS.\n")
			b.WriteString("To change it, unlock the device and open HMAC & LUKS.\n")
		}
		b.WriteString("Verify credentials and test login before retiring the original.")
	case restoreFailed:
		if w.transfer != nil {
			b.WriteString("Transfer stopped. Check the target lock state.\n")
		} else {
			help = "r recheck · Enter/Esc back"
		}
	}
	if w.problem != "" {
		b.WriteString("\n" + errStyle.Render(w.problem))
	}
	b.WriteString("\n\n" + tip(help))
	return b.String()
}
