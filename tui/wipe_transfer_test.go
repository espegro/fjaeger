package main

import (
	"os"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
)

func startWipeRig(t *testing.T, blank, modern, legacy bool, existing ...bool) (model, *transferPort, *transferPort) {
	t.Helper()
	m, src, dst := newTransferRig(t)
	if len(existing) > 0 && existing[0] {
		if err := os.WriteFile(src.file(), []byte("keep"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	m.transfer.wipe = true
	src.hmac = !legacy
	dst.blank, dst.modern = blank, modern
	if !blank {
		dst.hmac = true
		dst.pin = true
	}
	transferPress(t, &m, src.info.serial, tea.KeyEnter)
	transferPress(t, &m, "1234", tea.KeyEnter)
	if !modern || m.transfer.step == transferError {
		return m, src, dst
	}
	if !blank {
		if m.transfer.step != transferPass || m.transfer.source {
			t.Fatal(m.View())
		}
		transferPress(t, &m, dst.info.serial, tea.KeyEnter)
	}
	if m.transfer.step == transferError {
		return m, src, dst
	}
	if m.screen != scrWipe || m.wipe.blank != blank {
		t.Fatal(m.View())
	}
	return m, src, dst
}

func prepareWipe(t *testing.T, m *model, src, dst *transferPort) {
	t.Helper()
	if m.screen != scrWipe || m.device.port != dst || src.exports != 1 || src.unlocked || !src.closed || dst.resets != 0 {
		t.Fatal(m.View())
	}
	dst.password = src.password
	for _, val := range []string{"new-pass", "recovery", "7654", "4567"} {
		press(m, val, tea.KeyEnter, val)
		if strings.Contains(m.View(), val) {
			t.Fatal("unmasked secret")
		}
		press(m, tea.KeyEnter)
	}
	if m.wipe.phase != wipeSerial || m.wipe.confirmation != "RGET02" {
		t.Fatal("incorrect setup phase")
	}
}

func TestWipeTransfer(t *testing.T) {
	for _, variant := range []string{"configured", "blank", "legacy source"} {
		t.Run(variant, func(t *testing.T) {
			blank := strings.Contains(variant, "blank")
			legacy := variant == "legacy source"
			m, src, dst := startWipeRig(t, blank, true, legacy)
			if !blank {
				dst.disk = true
				dst.mounted = true
				if err := os.WriteFile(dst.file(), []byte("old backup"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			prepareWipe(t, &m, src, dst)
			transferPress(t, &m, m.wipe.confirmation, tea.KeyEnter)
			if src.resets != 0 || src.passWrites != 0 || dst.resets != map[bool]int{true: 0, false: 1}[blank] || dst.passWrites != 1 || dst.targetPass != "new-pass" || !dst.pin || dst.imports != 1 {
				t.Fatal(m.View())
			}
			if m.wipe != (wipeWizard{}) {
				t.Fatal("setup secrets retained")
			}
			if !dst.restored || m.restore.step != restoreDone || dst.unlocked || dst.hmac == legacy || src.imports != 0 {
				t.Fatal(m.View())
			}
		})
	}
}

func TestWipeConfirmation(t *testing.T) {
	m, src, dst := startWipeRig(t, false, true, false)
	prepareWipe(t, &m, src, dst)
	transferPress(t, &m, src.info.serial[2:], tea.KeyEnter)
	if dst.resets != 0 || m.wipe.problem == "" {
		t.Fatal("source serial accepted")
	}
	next, _ := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(m.wipe.confirmation), Paste: true})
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
			m, src, dst := startWipeRig(t, false, true, false, cause == "source")
			if cause == "source" {
				if m.transfer.step != transferError || dst.resets != 0 || dst.passWrites != 0 {
					t.Fatal(m.View())
				}
				return
			}
			prepareWipe(t, &m, src, dst)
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
			transferPress(t, &m, m.wipe.confirmation, tea.KeyEnter)
			if m.wipe.phase != wipeFailed || dst.imports != 0 || src.resets != 0 || m.restore.transfer.data != nil {
				t.Fatal(m.View())
			}
			switch cause {
			case "lost unlock":
				fallthrough
			case "disk":
				if dst.targetPass != "new-pass" || strings.Contains(m.View(), "new-pass") {
					t.Fatal("permanent passphrase handling")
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

func TestRetryTargetMountDoesNotRepeatResetOrPINSetup(t *testing.T) {
	m, src, dst := startWipeRig(t, false, true, false)
	prepareWipe(t, &m, src, dst)
	mount := m.drives.mount
	m.drives.mount = func(restoreDrive) error { return errNoUDisks }
	transferPress(t, &m, m.wipe.confirmation, tea.KeyEnter)
	if m.wipe.phase != wipeRetryMount || m.wipe.codes != ([4]string{}) || !strings.Contains(m.View(), "r retry mount") || len(m.restore.transfer.data) == 0 {
		t.Fatal(m.View())
	}
	// Disallow another DISK SETPIN and make sure no other setup commands recur.
	dst.failDisk = true
	m.drives.mount = mount
	transferPress(t, &m, "r")
	if m.screen != scrRestore || m.restore.step != restoreDone || dst.resets != 1 || dst.passWrites != 1 || src.exports != 1 {
		t.Fatal(m.View())
	}
	if m.restore.step != restoreDone || dst.imports != 1 || !dst.restored {
		t.Fatal(m.View())
	}
}

func TestDelayedDesktopMount(t *testing.T) {
	m, src, dst := startWipeRig(t, false, true, false)
	prepareWipe(t, &m, src, dst)
	firstAttempt, desktopMounted := false, false
	locate, mount := m.drives.locate, m.drives.mount
	m.drives.mount = func(d restoreDrive) error {
		if firstAttempt {
			return mount(d)
		}
		firstAttempt = true
		return os.ErrInvalid
	}
	m.drives.locate = func(p portInfo) (restoreDrive, error) {
		if firstAttempt && !desktopMounted {
			dst.mounted = true
			desktopMounted = true
		}
		return locate(p)
	}
	transferPress(t, &m, m.wipe.confirmation, tea.KeyEnter)
	if m.restore.step != restoreDone || !desktopMounted || dst.resets != 1 {
		t.Fatal(m.View())
	}
}

func TestWipeNeedsTransferFirmware(t *testing.T) {
	m, src, dst := startWipeRig(t, false, false, false)
	if m.transfer.step != transferError || src.exports != 0 || dst.resets != 0 {
		t.Fatal(m.View())
	}
}
func TestAmbiguousSerial(t *testing.T) {
	src, dst, other := portInfo{serial: "A0123456"}, portInfo{serial: "B0123456"}, portInfo{serial: "C0123456"}
	if targetConfirmation(src, dst, []portInfo{dst}) != dst.serial {
		t.Fatal("source collision")
	}
	src.serial = "other"
	if targetConfirmation(src, dst, []portInfo{dst, other}) != dst.serial {
		t.Fatal("target collision")
	}
}

func TestWipeRejectsPolicyChangeBeforeAutoRestore(t *testing.T) {
	m, src, dst := startWipeRig(t, false, true, false)
	prepareWipe(t, &m, src, dst)
	mount := m.drives.mount
	m.drives.mount = func(d restoreDrive) error {
		dst.policy = "auto"
		return mount(d)
	}
	transferPress(t, &m, m.wipe.confirmation, tea.KeyEnter)
	if m.restore.step != restoreFailed || dst.imports != 0 || m.restore.transfer.targetPUK != "" || m.restore.transfer.data != nil {
		t.Fatal(m.View())
	}
}
