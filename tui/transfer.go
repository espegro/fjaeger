package main

import (
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	tea "github.com/charmbracelet/bubbletea"
)

type transferStep int

const (
	transferPick transferStep = iota
	transferUnknown
	transferPass
	transferDisk
	transferReady
	transferExport
	transferError
)

type transferWizard struct {
	targets        []portInfo
	index          int
	target         *Device
	step           transferStep
	busy, source   bool
	wipe, blank    bool
	input, problem string
}

type transferReply struct {
	wizard transferWizard
	backup *transferBackup
	err    error
}

func distinctDevices(a, b portInfo) bool {
	return a.fjaeger && b.fjaeger && a.serial != "" && b.serial != "" && a.path != b.path && !strings.EqualFold(a.serial, b.serial)
}

func transferTargets(source portInfo, ports []portInfo) []portInfo {
	var targets []portInfo
	for _, p := range ports {
		if distinctDevices(source, p) {
			targets = append(targets, p)
		}
	}
	return targets
}

func (m model) startTransfer() (tea.Model, tea.Cmd) {
	m.screen = scrTransfer
	wipe := m.cur.kind == kWipeTransfer
	m.transfer = transferWizard{busy: true, wipe: wipe}
	source := m.port
	return m, m.deviceCmd(func() tea.Msg {
		scan := scanPorts()
		return transferReply{wizard: transferWizard{targets: transferTargets(source, scan.ports), wipe: wipe}, err: scan.err}
	})
}

func (m model) updateTransfer(k tea.KeyMsg) (tea.Model, tea.Cmd) {
	t := m.transfer
	if t.busy {
		return m, nil
	}
	if k.Type == tea.KeyEsc || k.Type == tea.KeyCtrlC || (t.step == transferError && k.Type == tea.KeyEnter) ||
		(t.step == transferReady && k.String() == "n") {
		if t.target != nil {
			t.target.Disconnect()
		}
		m.transfer = transferWizard{}
		m.screen = scrMain
		if k.Type == tea.KeyCtrlC {
			return m, tea.Quit
		}
		return m, m.fetchStatus()
	}
	switch t.step {
	case transferPick:
		if k.String() == "r" {
			return m.startTransfer()
		}
		if len(t.targets) == 0 {
			return m, nil
		}
		switch k.Type {
		case tea.KeyUp:
			m.transfer.index = (t.index + len(t.targets) - 1) % len(t.targets)
		case tea.KeyDown:
			m.transfer.index = (t.index + 1) % len(t.targets)
		case tea.KeyEnter:
			m.transfer.busy = true
			src, from, to := m.device, m.port, t.targets[t.index]
			return m, m.deviceCmd(func() tea.Msg {
				if !distinctDevices(from, to) {
					return transferReply{err: errors.New("Choose a different target")}
				}
				c := connectPort(to)().(connMsg)
				if c.err != nil {
					return transferReply{err: c.err}
				}
				t.target = c.device
				return t.check(src)
			})
		}
	case transferUnknown:
		switch k.String() {
		case "b":
			m.transfer.blank = true
			m.transfer.step = transferReady
		case "u":
			m.transfer.step = transferPass
		}
	case transferPass, transferDisk:
		switch k.Type {
		case tea.KeyRunes, tea.KeySpace, tea.KeyTab:
			limit := 64
			if t.step == transferDisk {
				limit = 32
			}
			if k.Type != tea.KeyRunes || !validToken(string(k.Runes)) || len(t.input)+len(string(k.Runes)) > limit {
				m.transfer.input = ""
				m.transfer.problem = fmt.Sprintf("Use up to %d bytes without spaces. Re-enter the value.", limit)
			} else {
				m.transfer.input += string(k.Runes)
				m.transfer.problem = ""
			}
		case tea.KeyBackspace:
			m.transfer.input = dropRune(t.input)
			m.transfer.problem = ""
		case tea.KeyEnter:
			cmd, ack, minLen := "UNLOCK ", "OK unlocked", 8
			if t.step == transferDisk {
				cmd, ack, minLen = "DISK UNLOCK ", "OK disk unlocked", 4
			}
			if len(t.input) < minLen {
				m.transfer.problem = fmt.Sprintf("Use at least %d bytes.", minLen)
				return m, nil
			}
			src, dev := m.device, t.target
			if t.source {
				dev = src
			}
			cmd += t.input
			t.input, t.problem = "", ""
			m.transfer = t
			m.transfer.busy = true
			return m, m.deviceCmd(func() tea.Msg {
				reply, err := dev.Exec(cmd)
				if err != nil {
					return transferReply{wizard: t, err: err}
				}
				if reply != ack {
					return transferReply{wizard: t, err: errors.New("Unexpected unlock reply")}
				}
				return t.check(src)
			})
		}
	case transferReady:
		if k.Type == tea.KeyRunes && !k.Paste && strings.EqualFold(k.String(), "y") {
			m.transfer.step = transferExport
			m.transfer.busy = true
			src, from, to := m.device, m.port, t.targets[t.index]
			return m, m.deviceCmd(func() tea.Msg {
				b, err := m.driveAccess().export(src, t.target, from, to, t.wipe, t.blank)
				return transferReply{wizard: t, backup: b, err: err}
			})
		}
	}
	return m, nil
}

func (t transferWizard) check(src *Device) transferReply {
	for _, dev := range []*Device{src, t.target} {
		t.source = dev == src
		name := "Target"
		if t.source {
			name = "Source"
		}
		s, err := restoreStatus(dev)
		if err != nil {
			return transferReply{wizard: t, err: fmt.Errorf("%s: %w", name, err)}
		}
		if !t.source && t.wipe {
			switch {
			case s.FlushPending || s.PassBlocked:
				return transferReply{wizard: t, err: errors.New("Check target lockout and pending writes before reset.")}
			case s.State == "unlocked":
				t.step = transferReady
			case blankTarget(s) && s.Passphrase == "unset":
				t.blank = true
				t.step = transferReady
			case blankTarget(s) && s.Passphrase == "":
				t.step = transferUnknown
			default:
				t.step = transferPass
			}
			return transferReply{wizard: t}
		}
		switch {
		case s.FlushPending || s.PassBlocked || s.DiskBlocked:
			return transferReply{wizard: t, err: fmt.Errorf("%s needs attention. Check Live status for a lockout or pending writes.", name)}
		case s.Passphrase == "unset" || s.DiskPIN == "unset":
			return transferReply{wizard: t, err: fmt.Errorf("%s needs a passphrase and disk PIN. Run Guided setup first.", name)}
		case s.State == "locked":
			t.step = transferPass
		case s.Disk == "locked":
			t.step = transferDisk
		case s.Disk != "unlocked":
			return transferReply{wizard: t, err: fmt.Errorf("%s drive status unavailable", name)}
		default:
			continue
		}
		return transferReply{wizard: t}
	}
	t.step = transferReady
	return transferReply{wizard: t}
}

func (m model) finishTransfer(r transferReply) (tea.Model, tea.Cmd) {
	if m.screen != scrTransfer || !m.transfer.busy {
		return m, nil
	}
	m.transfer = r.wizard
	if r.err != nil {
		m.transfer.problem = r.err.Error()
		m.transfer.step = transferError
		return m, nil
	}
	if r.backup == nil {
		return m, nil
	}
	// Switch session identity before starting the target restore. Late replies
	// from the source must never be applied to the destination.
	m.device.Disconnect()
	target := model{width: m.width, height: m.height, screen: scrRestore, section: m.section, menuIdx: m.menuIdx,
		drives: m.drives, device: r.wizard.target, port: r.backup.target, cur: m.cur, restore: restoreWizard{transfer: r.backup}}
	if r.wizard.wipe {
		target.screen = scrWipe
		target.wipe = wipeWizard{blank: r.wizard.blank, temporary: temporarySecret()}
		return target, nil
	}
	return target.runRestore(restoreCheck)
}

func (m model) viewTransfer() string {
	t := m.transfer
	var b strings.Builder
	title := "Transfer between devices"
	if t.wipe {
		title = "Wipe & transfer (erase target)"
	}
	b.WriteString(headerBar(m) + "\n\n" + titleStyle.Render("Backup & restore  /  "+title) + "\n\n")
	fmt.Fprintf(&b, "  Source   %s\n", m.port.label())
	if t.step != transferPick && len(t.targets) > 0 {
		fmt.Fprintf(&b, "  Target   %s\n", t.targets[t.index].label())
	}
	b.WriteByte('\n')
	if t.busy {
		if t.step == transferExport {
			b.WriteString("Creating encrypted backup and locking the source. Keep both connected.")
		} else {
			b.WriteString("Checking devices…")
		}
		return b.String()
	}
	help := "Esc back"
	switch t.step {
	case transferPick:
		b.WriteString("Choose the device to receive the keys.\n\n")
		if !m.port.fjaeger || m.port.serial == "" {
			b.WriteString("Reconnect using a Fjaeger port with a USB serial number.\n")
		} else if len(t.targets) == 0 {
			b.WriteString("Connect a second Fjaeger with a different USB serial number.\n")
		}
		visible := max(1, m.height-13)
		start := max(0, t.index-visible+1)
		for i := start; i < min(len(t.targets), start+visible); i++ {
			p := t.targets[i]
			if i == t.index {
				b.WriteString(selStyle.Render("  ▸ "+p.label()) + "\n")
			} else {
				b.WriteString("    " + p.label() + "\n")
			}
		}
		if t.wipe {
			b.WriteString(errStyle.Render("\nThis mode erases the target, including disk files and backups.") + "\nBlank targets skip factory reset. The source stays intact.\n")
		} else {
			b.WriteString("\nBoth devices need a passphrase and disk PIN. For a blank target,\nchoose Wipe & transfer. To change source, go back and press d.\n")
		}
		help = "↑/↓ choose · Enter connect · r rescan · Esc back"
	case transferUnknown:
		b.WriteString("This firmware cannot confirm whether the target has a passphrase.\nChoose blank only for a new or already reset target.\n")
		help = "b blank target · u unlock configured target · Esc cancel"
	case transferPass, transferDisk:
		label, what := "Target", "passphrase"
		if t.source {
			label = "Source"
		}
		if t.step == transferDisk {
			what = "disk PIN"
		}
		fmt.Fprintf(&b, "Unlock %s · %s\n\n  %s▌\n", label, what, strings.Repeat("•", utf8.RuneCountInString(t.input)))
		b.WriteString("\nCancelling leaves devices in their current lock state.\n")
		help = "Enter unlock · Esc cancel"
	case transferReady:
		if t.wipe {
			b.WriteString("Create an encrypted backup and lock the source?\nClose files on both drives. Save existing backups elsewhere first.\n")
			if t.blank {
				b.WriteString("The target will be set up without factory reset.\n")
			} else {
				b.WriteString(errStyle.Render("Target reset requires a separate serial number and BOOT confirmation.") + "\n")
			}
			help = "y export source · n/Esc cancel"
			break
		}
		b.WriteString("Create an encrypted backup and lock the source?\n\nClose files and windows on both drives. Existing backups stop transfer.\nOnly profiles, credentials and configured HMAC keys are copied.\nThe target keeps its FIDO PIN, drive, disk PIN and HMAC policy.\nYou will confirm replacement separately. Cancel leaves devices unlocked.\n")
		help = "y create backup · n/Esc cancel"
	case transferError:
		b.WriteString("Transfer stopped. Check both devices before leaving them unattended.\n")
		help = "Enter/Esc back"
	}
	if t.problem != "" {
		b.WriteString("\n" + errStyle.Render(t.problem) + "\n")
	}
	b.WriteString("\n" + tip(help))
	return b.String()
}
