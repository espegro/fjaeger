package main

import (
	"os"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
)

func startWipeRig(t *testing.T, blank, modern, legacy bool) (model, *transferPort, *transferPort) {
	t.Helper()
	m, src, dst := newTransferRig(t)
	m.transfer.wipe = true
	src.hmac = !legacy
	dst.blank, dst.modern = blank, modern
	if !blank {
		dst.hmac = true
		dst.pin = true
	}
	transferPress(t, &m, src.info.serial, tea.KeyEnter)
	transferPress(t, &m, "1234", tea.KeyEnter)
	if blank {
		if !modern {
			if m.transfer.step != transferUnknown {
				t.Fatal(m.View())
			}
			transferPress(t, &m, "b")
		}
	} else {
		if m.transfer.step != transferPass || m.transfer.source {
			t.Fatal(m.View())
		}
		transferPress(t, &m, dst.info.serial, tea.KeyEnter)
	}
	if m.transfer.step != transferReady || m.transfer.blank != blank {
		t.Fatal(m.View())
	}
	return m, src, dst
}

func prepareWipe(t *testing.T, m *model, src, dst *transferPort) {
	t.Helper()
	transferPress(t, m, "y")
	if m.screen != scrWipe || m.device.port != dst || src.exports != 1 || src.unlocked || !src.closed || dst.resets != 0 {
		t.Fatal(m.View())
	}
	dst.password = src.password
	for _, val := range []string{"new-pass", "7654", "4567"} {
		press(m, val, tea.KeyEnter, val)
		if strings.Contains(m.View(), val) {
			t.Fatal("unmasked secret")
		}
		press(m, tea.KeyEnter)
	}
	if m.wipe.phase != wipeSerial || len(m.wipe.temporary) != 22 || m.wipe.temporary == src.password || strings.Contains(m.View(), m.wipe.temporary) {
		t.Fatal("incorrect setup phase")
	}
}

func TestWipeTransfer(t *testing.T) {
	for _, variant := range []string{"configured", "blank", "old blank", "legacy source", "old configured"} {
		t.Run(variant, func(t *testing.T) {
			blank := strings.Contains(variant, "blank")
			legacy := variant == "legacy source"
			m, src, dst := startWipeRig(t, blank, !strings.HasPrefix(variant, "old"), legacy)
			if !blank {
				dst.disk = true
				dst.mounted = true
				if err := os.WriteFile(dst.file(), []byte("old backup"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			prepareWipe(t, &m, src, dst)
			transferPress(t, &m, dst.info.serial, tea.KeyEnter)
			if src.resets != 0 || src.passWrites != 0 || dst.resets != map[bool]int{true: 0, false: 1}[blank] || dst.passWrites != 2 || dst.targetPass != "new-pass" || !dst.pin || !dst.disk || dst.imports != 0 {
				t.Fatal(m.View())
			}
			if m.wipe != (wipeWizard{}) {
				t.Fatal("setup secrets retained")
			}
			if !legacy {
				if m.restore.step != restoreInit {
					t.Fatal(m.View())
				}
				transferPress(t, &m, "y")
			}
			if m.restore.step != restoreSecrets || m.restore.field != 3 {
				t.Fatal(m.View())
			}
			transferPress(t, &m, "recovery", tea.KeyEnter, "recovery", tea.KeyEnter)
			if m.restore.step != restoreConfirm || dst.imports != 0 {
				t.Fatal("missing final confirmation")
			}
			transferPress(t, &m, "y")
			if !dst.restored || m.restore.step != restoreDone || dst.unlocked || dst.hmac == legacy || src.imports != 0 {
				t.Fatal(m.View())
			}
		})
	}
}

func TestWipeConfirmation(t *testing.T) {
	m, src, dst := startWipeRig(t, false, true, false)
	prepareWipe(t, &m, src, dst)
	transferPress(t, &m, src.info.serial, tea.KeyEnter)
	if dst.resets != 0 || m.wipe.problem == "" {
		t.Fatal("source serial accepted")
	}
	next, _ := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(dst.info.serial), Paste: true})
	m = next.(model)
	transferPress(t, &m, tea.KeyEnter)
	if dst.resets != 0 || m.wipe.phase != wipeSerial {
		t.Fatal("paste accepted")
	}
	b := m.restore.transfer
	transferPress(t, &m, tea.KeyEsc)
	if dst.resets != 0 || dst.passWrites != 0 || m.screen != scrMain || m.wipe != (wipeWizard{}) || b.password != "" || b.data != nil {
		t.Fatal("cancellation failed")
	}
}

func TestWipeFailures(t *testing.T) {
	for _, cause := range []string{"source", "locked", "busy", "cancel", "lost unlock", "disk", "changed identity"} {
		t.Run(cause, func(t *testing.T) {
			m, src, dst := startWipeRig(t, false, true, false)
			if cause == "source" {
				if err := os.WriteFile(src.file(), []byte("keep"), 0600); err != nil {
					t.Fatal(err)
				}
				transferPress(t, &m, "y")
				if m.transfer.step != transferError || dst.resets != 0 || dst.passWrites != 0 {
					t.Fatal("reset before successful export")
				}
				return
			}
			prepareWipe(t, &m, src, dst)
			tmp := m.wipe.temporary
			switch cause {
			case "locked":
				dst.unlocked = false
			case "busy":
				dst.mounted = true
				m.drives.unmount = func(restoreDrive) error { return os.ErrPermission }
			case "cancel":
				dst.cancelReset = true
			case "lost unlock":
				dst.failUnlock = true
			case "disk":
				dst.failDisk = true
			case "changed identity":
				dst.info.serial = "other000"
			}
			transferPress(t, &m, m.port.serial, tea.KeyEnter)
			if m.wipe.phase != wipeFailed || dst.imports != 0 || src.resets != 0 || m.restore.transfer.data != nil {
				t.Fatal(m.View())
			}
			switch cause {
			case "lost unlock":
				if dst.targetPass != tmp || strings.Contains(m.View(), tmp) {
					t.Fatal("temporary passphrase handling")
				}
				press(&m, tea.KeyCtrlR)
				if !strings.Contains(m.View(), tmp) {
					t.Fatal("missing recovery passphrase")
				}
			case "disk":
				if dst.targetPass != "new-pass" || m.wipe.temporary != "" {
					t.Fatal("permanent passphrase missing")
				}
			case "cancel":
				if dst.resets != 1 || dst.passWrites != 0 || !dst.hmac {
					t.Fatal("setup after cancelled BOOT")
				}
			default:
				if dst.resets != 0 || dst.passWrites != 0 {
					t.Fatal("unexpected write")
				}
			}
		})
	}
}
