package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
)

func backupFixture() []byte {
	data := make([]byte, 20142)
	copy(data, "FJCP\x01")
	copy(data[24:], "FJCB\x01")
	binary.LittleEndian.PutUint32(data[32:], 18098)
	binary.LittleEndian.PutUint32(data[36:], 1972)
	return data
}

func TestRestoreFormats(t *testing.T) {
	for _, v := range []struct {
		length int
		head   string
	}{{3635, "UBJF\x02"}, {18147, "UBJF\x03"}} {
		b := make([]byte, v.length)
		copy(b, v.head)
		if info, err := inspectBackup(b); err != nil || info.format == combined {
			t.Fatal(info, err)
		}
		if _, err := inspectBackup(b[:len(b)-1]); err == nil {
			t.Fatal("truncated legacy accepted")
		}
	}
	b := backupFixture()
	if info, err := inspectBackup(b); err != nil || info.format != combined {
		t.Fatal(info, err)
	}
	for _, i := range []int{0, 4, 24, 28, 32, 36, 52} {
		altered := append([]byte{}, b...)
		altered[i]++
		if _, err := inspectBackup(altered); err == nil {
			t.Fatalf("bad header byte %d accepted", i)
		}
	}
	for _, bad := range [][]byte{nil, b[:1000], make([]byte, len(b)), append(b, 0)} {
		if _, err := inspectBackup(bad); err == nil {
			t.Fatal("bad size or zero file accepted")
		}
	}
}

func TestDriveMount(t *testing.T) {
	first := "12 4 8:0 / /media/user/FJAEGER rw - vfat /dev/sda rw\n"
	second := "13 4 8:16 / /media/user/FJAEGER\\0402 rw - vfat /dev/sdb rw\n"
	if path, err := driveMount(first+second, "8:16"); err != nil || path != "/media/user/FJAEGER 2" {
		t.Fatal(path, err)
	}
	if path, err := driveMount(first, "8:16"); err != nil || path != "" {
		t.Fatal("wrong drive")
	}
	for _, bad := range []string{first + first, strings.Replace(first, "vfat", "ext4", 1), strings.Replace(first, " / ", " /sub ", 1)} {
		if _, err := driveMount(bad, "8:0"); err == nil {
			t.Fatal("unsafe mount accepted")
		}
	}
}

type restorePort struct {
	fakePort
	drive                            restoreDrive
	pin, hmac, old, restored, legacy bool
	reject, policy                   string
	commands                         []string
}

func (p *restorePort) Write(data []byte) (int, error) {
	cmd := strings.TrimSpace(string(data))
	p.commands = append(p.commands, cmd)
	reply := "ERR unexpected"
	switch {
	case cmd == "STATUS":
		state := "unlocked"
		if p.restored && !p.legacy && p.reject != "verify" {
			state = "locked"
		}
		hmac, policy, root := "disabled", "off", "none"
		if p.hmac {
			hmac, policy, root = "enabled", p.policy, "development"
		}
		reply = fmt.Sprintf("state: %s\r\ndisk: %s\r\npuk: set\r\nprofiles: 1\r\nactive_profile: 0\r\nhmac: %s\r\nhmac_policy: %s\r\nhmac_root: %s\r\nhmac_credentials: 0", state, state, hmac, policy, root)
		if !p.old {
			if p.pin {
				reply += "\r\nctap_pin: set"
			} else {
				reply += "\r\nctap_pin: unset"
			}
		}
	case cmd == "HMAC LIST":
		reply = "ERR set a FIDO PIN first"
		if p.pin {
			reply = "OK no hmac credentials"
		}
	case cmd == "SETPIN 4567" && !p.pin:
		p.pin = true
		reply = "OK CTAP2 PIN set"
	case cmd == "HMAC init" && p.pin && !p.hmac:
		reply = "Press and release BOOT to confirm; development root is unprotected\r\n"
		if p.reject == "boot" {
			reply += "ERR hmac configuration cancelled"
		} else {
			p.hmac = true
			p.policy = "pin-button"
			reply += "OK hmac policy saved (experimental development mode)"
		}
	case cmd == "RESTORE password new-pass recovery" && p.drive.mount == "" && (p.hmac != p.legacy):
		if p.reject == "restore" {
			reply = "ERR failed"
		} else {
			p.restored = true
			reply = "OK restored; device locked, unlock with new passphrase"
			if p.legacy {
				reply = "OK restored with new passphrase and PUK"
			}
		}
	}
	p.reply = cmd + "\r\n" + reply + "\r\n" + prompt
	return len(data), nil
}

func restoreRig(t *testing.T, legacy bool) (model, *restorePort) {
	t.Helper()
	p := &restorePort{drive: restoreDrive{"/dev/test", t.TempDir()}, legacy: legacy}
	data := backupFixture()
	if legacy {
		data = make([]byte, 18147)
		copy(data, "UBJF\x03")
	}
	if err := os.WriteFile(filepath.Join(p.drive.mount, "FJAEGER.BAK"), data, 0600); err != nil {
		t.Fatal(err)
	}
	m := model{screen: scrRestore, device: &Device{port: p}, width: 80, height: 24}
	return m, p
}

func (p *restorePort) run(m *model, step restoreStep) {
	w := m.restore
	w.step = step
	access := restoreAccess{
		locate: func(portInfo) (restoreDrive, error) { return p.drive, nil },
		unmount: func(restoreDrive) error {
			if p.reject == "busy" {
				return errors.New("busy")
			}
			p.drive.mount = ""
			return nil
		},
	}
	r := w.execute(m.device, m.port, m.status, access)
	m.restore.busy = true
	next, _ := m.Update(deviceReply{m.device, r})
	*m = next.(model)
}

func TestGuidedRestore(t *testing.T) {
	for _, old := range []bool{true, false} {
		m, p := restoreRig(t, false)
		p.old = old
		p.run(&m, restoreCheck)
		if m.restore.step != restorePIN {
			t.Fatal(m.View())
		}
		press(&m, "4567", tea.KeyEnter, "4567")
		if strings.Contains(m.View(), "4567") {
			t.Fatal("unmasked PIN")
		}
		before := m
		if press(&m, tea.KeyEnter) == nil || !m.restore.busy || !strings.Contains(m.View(), "Saving") {
			t.Fatal(m.View())
		}
		m = before
		p.run(&m, restorePIN)
		if m.restore.step != restoreInit || !p.pin {
			t.Fatal(m.View())
		}
		before = m
		if press(&m, "y") == nil || !strings.Contains(m.View(), "BOOT") {
			t.Fatal(m.View())
		}
		m = before
		p.run(&m, restoreInit)
		if m.restore.step != restoreSecrets || !p.hmac || m.status.HMACPolicy != "pin-button" {
			t.Fatal(m.View())
		}
		for _, v := range []string{"password", "new-pass", "new-pass", "recovery", "recovery"} {
			press(&m, v)
			if strings.Contains(m.View(), "new-pass") || strings.Contains(m.View(), "recovery▌") {
				t.Fatal("unmasked secret")
			}
			if press(&m, tea.KeyEnter) != nil {
				t.Fatal("early submission")
			}
		}
		if m.restore.step != restoreConfirm || !strings.Contains(m.View(), "pin-button") {
			t.Fatal(m.View())
		}
		before = m
		if press(&m, "y") == nil || !m.restore.busy || m.restore.values != ([3]string{}) || press(&m, "y") != nil {
			t.Fatal("duplicate submit or retained secrets")
		}
		m = before
		p.run(&m, restoreApply)
		if m.restore.step != restoreDone || !p.restored || m.status.State != "locked" {
			t.Fatal(m.View(), p.commands)
		}
	}
}

func TestRestoreExistingAndLegacy(t *testing.T) {
	for _, legacy := range []bool{false, true} {
		m, p := restoreRig(t, legacy)
		p.old = true
		p.pin = true
		p.hmac = !legacy
		p.policy = "auto"
		p.run(&m, restoreCheck)
		if m.restore.step != restoreSecrets {
			t.Fatal(m.View())
		}
		m.restore.values = [3]string{"password", "new-pass", "recovery"}
		p.run(&m, restoreApply)
		if m.restore.step != restoreDone || !p.restored || p.policy != "auto" {
			t.Fatal(m.View())
		}
		for _, cmd := range p.commands {
			if strings.HasPrefix(cmd, "SETPIN") || cmd == "HMAC init" {
				t.Fatal("changed setup")
			}
		}
	}
}

func TestRestoreRefusesUnsafeChanges(t *testing.T) {
	for _, cause := range []string{"boot", "busy", "changed", "policy", "verify", "restore", "legacy", "pin"} {
		m, p := restoreRig(t, cause == "legacy")
		p.pin = cause != "pin"
		p.hmac = cause != "boot"
		p.policy = "pin"
		p.reject = cause
		p.run(&m, restoreCheck)
		switch cause {
		case "legacy":
		case "boot":
			p.run(&m, restoreInit)
		case "pin":
			p.pin = true
			m.restore.values[0] = "4567"
			p.run(&m, restorePIN)
		default:
			if cause == "changed" {
				data := backupFixture()
				data[100] = 1
				if err := os.WriteFile(filepath.Join(p.drive.mount, "FJAEGER.BAK"), data, 0600); err != nil {
					t.Fatal(err)
				}
			}
			if cause == "policy" {
				p.policy = "auto"
			}
			m.restore.values = [3]string{"password", "new-pass", "recovery"}
			p.run(&m, restoreApply)
		}
		if m.restore.step != restoreFailed || m.restore.problem == "" || p.restored != (cause == "verify") {
			t.Fatal(cause, m.View())
		}
		if cause != "verify" && cause != "restore" {
			for _, cmd := range p.commands {
				if strings.HasPrefix(cmd, "RESTORE ") || strings.HasPrefix(cmd, "SETPIN ") {
					t.Fatal(cause, cmd)
				}
			}
		}
	}
}

func TestRestoreCancelLimits(t *testing.T) {
	m, p := restoreRig(t, true)
	p.run(&m, restoreCheck)
	press(&m, "password", tea.KeyEnter, "new-pass", tea.KeyEnter, "mismatch", tea.KeyEnter)
	if m.restore.field != 1 || m.restore.problem == "" {
		t.Fatal(m.View())
	}
	press(&m, strings.Repeat("a", 64), tea.KeyEnter, strings.Repeat("a", 64), tea.KeyEnter, strings.Repeat("b", 14), tea.KeyEnter)
	if m.restore.field != 3 || m.restore.problem == "" {
		t.Fatal(m.View())
	}
	press(&m, tea.KeyEsc)
	if m.screen != scrMain || m.restore != (restoreWizard{}) {
		t.Fatal("secrets retained")
	}
}

func TestRestorePreflightAndRecheck(t *testing.T) {
	m, p := restoreRig(t, false)
	p.old = true
	p.pin = true
	p.run(&m, restoreCheck)
	if m.restore.step != restoreInit {
		t.Fatal("older firmware should preserve an existing PIN")
	}
	if cmd := press(&m, "n"); cmd == nil || m.screen != scrMain || p.hmac {
		t.Fatal("declined setup")
	}
	for _, s := range []Status{
		{State: "locked", Disk: "unlocked", HMAC: "disabled"},
		{State: "unlocked", Disk: "locked", HMAC: "disabled"},
		{State: "unlocked", Disk: "unlocked", HMAC: "disabled", FlushPending: true},
		{State: "unlocked", Disk: "unlocked"},
	} {
		if readyForRestore(s) == nil {
			t.Fatal("unsafe status allowed")
		}
	}
	if _, err := restorePrerequisites(m.device, Status{HMAC: "enabled", HMACRoot: "otp", HMACPolicy: "pin"}, backupInfo{format: combined}); err == nil {
		t.Fatal("incompatible HMAC root")
	}
	if _, err := (restoreDrive{mount: t.TempDir()}).inspect(); err == nil {
		t.Fatal("missing backup accepted")
	}
}

func TestRestoreRequiresExplicitConfirmation(t *testing.T) {
	m, p := restoreRig(t, true)
	p.run(&m, restoreCheck)
	press(&m, "password", tea.KeyEnter, "new-pass", tea.KeyEnter, "new-pass", tea.KeyEnter, "recovery", tea.KeyEnter, "recovery", tea.KeyEnter)
	if m.restore.step != restoreConfirm {
		t.Fatal(m.View())
	}
	next, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'y'}, Paste: true})
	if cmd != nil || next.(model).restore.busy {
		t.Fatal("paste confirmed destructive operation")
	}
	press(&m, "n")
	if m.restore != (restoreWizard{}) || p.restored {
		t.Fatal("restore not cancelled")
	}
}
