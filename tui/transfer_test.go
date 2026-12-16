package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
)

type transferPort struct {
	blank, modern, cancelReset, failUnlock, failDisk bool
	resets, passWrites                               int
	targetPass                                       string
	closingPort
	info                                                  portInfo
	folder                                                string
	mounted, unlocked, disk, pin, hmac, restored, corrupt bool
	password, policy                                      string
	exports, imports                                      int
}

func (p *transferPort) file() string { return filepath.Join(p.folder, "FJAEGER.BAK") }
func (p *transferPort) lock() {
	p.unlocked = false
	p.disk = false
	_ = os.Remove(p.file())
}
func (p *transferPort) Write(line []byte) (int, error) {
	cmd := strings.TrimSpace(string(line))
	state := map[bool]string{false: "locked", true: "unlocked"}
	reply := "ERR unexpected"
	switch {
	case cmd == "STATUS":
		hmac, root, policy := "disabled", "none", "off"
		if p.hmac {
			hmac, root, policy = "enabled", "development", p.policy
		}
		reply = fmt.Sprintf("state: %s\r\ndisk: %s\r\nprofiles: 2\r\nactive_profile: 1\r\npuk: set\r\nhmac: %s\r\nhmac_policy: %s\r\nhmac_root: %s\r\nhmac_credentials: 0", state[p.unlocked], state[p.disk], hmac, policy, root)
		if (p.blank || p.targetPass != "") && !p.restored {
			reply = strings.Replace(reply, "profiles: 2\r\nactive_profile: 1\r\npuk: set", "profiles: 1\r\nactive_profile: 0\r\npuk: unset", 1)
		}
		if p.modern {
			flag := map[bool]string{false: "unset", true: "set"}
			reply += fmt.Sprintf("\r\npassphrase: %s\r\ndisk_pin: %s\r\nctap_pin: %s", flag[!p.blank], flag[p.disk || p.restored], flag[p.pin])
		}
	case cmd == "TRANSFER" && p.modern:
		reply = "OK transfer v1"
	case strings.HasPrefix(cmd, "TRANSFER "):
		mode := "RESET"
		if p.blank {
			mode = "BLANK"
		} else {
			p.resets++
		}
		if (!p.unlocked && !p.blank) || p.mounted || p.cancelReset {
			reply = "ERR factory reset cancelled"
			break
		}
		prefix := "TRANSFER " + mode + " YES "
		if cmd != prefix+"KEYS new-pass 4567" && cmd != prefix+"HMAC new-pass 4567" {
			break
		}
		p.lock()
		p.passWrites++
		p.targetPass = "new-pass"
		p.blank, p.pin, p.hmac = false, false, false
		if p.failUnlock {
			reply = "ERR setup failed"
			break
		}
		p.unlocked, p.pin = true, true
		p.hmac = strings.Contains(cmd, " HMAC ")
		p.policy = "pin-button"
		reply = "Press and release BOOT within 30 seconds.\r\nBOOT approved. Preparing target.\r\nOK transfer setup complete"
	case cmd == "DISK SETPIN 7654" && p.unlocked && !p.failDisk:
		p.disk = true
		reply = "OK disk pin set"
	case cmd == "UNLOCK "+p.targetPass && p.targetPass != "" && !p.failUnlock:
		p.unlocked = true
		reply = "OK unlocked"
	case cmd == "UNLOCK "+p.info.serial:
		p.unlocked = true
		reply = "OK unlocked"
	case cmd == "DISK UNLOCK 1234" && p.unlocked:
		p.disk = true
		reply = "OK disk unlocked"
	case cmd == "HMAC LIST":
		reply = "ERR set a FIDO PIN first"
		if p.pin {
			reply = "OK no hmac credentials"
		}
	case cmd == "SETPIN 4567" && !p.pin:
		p.pin = true
		reply = "OK CTAP2 PIN set"
	case cmd == "HMAC init" && p.pin && !p.hmac:
		p.hmac = true
		p.policy = "pin-button"
		reply = "Press and release BOOT\r\n" + prompt + "OK hmac policy saved (experimental development mode)"
	case strings.HasPrefix(cmd, "BACKUP ") && p.disk && !p.mounted:
		p.exports++
		p.password = strings.TrimPrefix(cmd, "BACKUP ")
		data := backupFixture()
		if !p.hmac {
			data = make([]byte, 18147)
			copy(data, "UBJF\x03")
		}
		if err := os.WriteFile(p.file(), data, 0600); err != nil {
			return 0, err
		}
		reply = "OK backup written to FJAEGER.BAK"
	case strings.HasPrefix(cmd, "RESTORE "):
		p.imports++
		if cmd == "RESTORE "+p.password+" new-pass recovery" && p.disk && !p.mounted {
			if _, err := os.Stat(p.file()); err != nil {
				return 0, err
			}
			p.restored = true
			reply = "OK restored with new passphrase and PUK"
			if p.hmac {
				p.lock()
				reply = "OK restored; device locked, unlock with new passphrase"
			}
		}
	case cmd == "LOCK" && !p.mounted:
		p.lock()
		reply = "OK locked"
	}
	p.reply = cmd + "\r\n" + reply + "\r\n" + prompt
	return len(line), nil
}

func newTransferRig(t *testing.T) (model, *transferPort, *transferPort) {
	t.Helper()
	src := &transferPort{info: portInfo{"/dev/ttyACM1", "source01", true}, folder: t.TempDir(), pin: true, hmac: true, policy: "auto"}
	dst := &transferPort{info: portInfo{"/dev/ttyACM2", "target02", true}, folder: t.TempDir()}
	disks := map[string]*transferPort{src.info.path: src, dst.info.path: dst}
	access := restoreAccess{
		locate: func(info portInfo) (restoreDrive, error) {
			p := disks[info.path]
			if p == nil || p.info != info {
				return restoreDrive{}, errors.New("wrong device")
			}
			d := restoreDrive{node: info.path}
			if p.mounted {
				d.mount = p.folder
			}
			return d, nil
		},
		mount: func(d restoreDrive) error {
			p := disks[d.node]
			p.mounted = true
			if p.corrupt {
				if _, err := os.Stat(p.file()); err == nil {
					data := backupFixture()
					data[300] = 1
					return os.WriteFile(p.file(), data, 0600)
				}
			}
			return nil
		},
		unmount: func(d restoreDrive) error { disks[d.node].mounted = false; return nil },
	}
	m := model{screen: scrTransfer, device: &Device{port: src}, port: src.info, drives: access,
		transfer: transferWizard{busy: true}, width: 80, height: 24}
	tw := transferWizard{targets: []portInfo{dst.info}, target: &Device{port: dst}}
	next, _ := m.Update(tw.check(m.device))
	return next.(model), src, dst
}

func transferPress(t *testing.T, m *model, keys ...any) {
	t.Helper()
	cmd := press(m, keys...)
	for i := 0; cmd != nil; i++ {
		if i > 9 {
			t.Fatal("unexpected command loop")
		}
		next, follow := m.Update(cmd())
		*m = next.(model)
		cmd = follow
	}
}

func unlockTransfer(t *testing.T, m *model) {
	t.Helper()
	for _, code := range []string{"source01", "1234", "target02", "1234"} {
		transferPress(t, m, code, tea.KeyEnter)
	}
	if m.transfer.step != transferReady {
		t.Fatal(m.View())
	}
}

func TestTransferFlow(t *testing.T) {
	for _, variant := range []string{"combined", "legacy", "changed", "cancel", "existing pin"} {
		t.Run(variant, func(t *testing.T) {
			m, src, dst := newTransferRig(t)
			src.hmac = variant != "legacy"
			dst.pin = variant == "existing pin"
			dst.corrupt = variant == "changed"
			unlockTransfer(t, &m)
			transferPress(t, &m, "y")
			if !src.closed || src.unlocked || src.exports != 1 || m.port != dst.info || m.screen != scrRestore || len(src.password) != 22 {
				t.Fatal(m.View())
			}
			if _, err := os.Stat(src.file()); !os.IsNotExist(err) {
				t.Fatal("source backup retained")
			}
			dst.password = src.password
			if src.hmac {
				if !dst.pin {
					if m.restore.step != restorePIN {
						t.Fatal(m.View())
					}
					transferPress(t, &m, "4567", tea.KeyEnter, "4567", tea.KeyEnter)
				}
				if m.restore.step != restoreInit {
					t.Fatal(m.View())
				}
				transferPress(t, &m, "y")
				if !strings.Contains(m.View(), "Different policies") {
					t.Fatal(m.View())
				}
			}
			if m.restore.step != restoreSecrets || m.restore.field != 1 {
				t.Fatal(m.View())
			}
			transferPress(t, &m, "new-pass", tea.KeyEnter, "new-pass", tea.KeyEnter, "recovery", tea.KeyEnter, "recovery", tea.KeyEnter)
			if dst.imports != 0 || m.restore.step != restoreConfirm || strings.Contains(m.View(), src.password) {
				t.Fatal(m.View())
			}
			b := m.restore.transfer
			if variant == "cancel" {
				transferPress(t, &m, "n")
				if dst.imports != 0 || m.screen != scrMain {
					t.Fatal("cancel submitted")
				}
			} else {
				transferPress(t, &m, "y")
				if dst.corrupt {
					if m.restore.step != restoreFailed || dst.imports != 0 {
						t.Fatal("corrupted target was used")
					}
				} else if m.restore.step != restoreDone || !dst.restored || dst.imports != 1 || src.imports != 0 {
					t.Fatal(m.View())
				}
				if dst.disk || dst.unlocked {
					t.Fatal("target left unlocked")
				}
			}
			if b.password != "" || b.data != nil {
				t.Fatal("transfer material retained")
			}
			if _, err := os.Stat(dst.file()); !os.IsNotExist(err) {
				t.Fatal("target file retained")
			}
		})
	}
}

func TestTransferProtectsBackups(t *testing.T) {
	for _, where := range []string{"source", "target", "late"} {
		m, src, dst := newTransferRig(t)
		unlockTransfer(t, &m)
		drive := dst
		if where == "source" {
			drive = src
		}
		if where == "late" {
			transferPress(t, &m, "y")
		}
		if err := os.WriteFile(drive.file(), []byte("existing"), 0600); err != nil {
			t.Fatal(err)
		}
		transferPress(t, &m, "y")
		data, err := os.ReadFile(drive.file())
		if err != nil || string(data) != "existing" || dst.imports != 0 || where != "late" && src.exports != 0 {
			t.Fatal(where, "existing backup affected")
		}
	}
}

func TestTransferSelection(t *testing.T) {
	_, src, dst := newTransferRig(t)
	ports := []portInfo{src.info, {"/dev/ttyACM3", "SOURCE01", true}, {"/dev/ttyACM4", "", true}, {"/dev/other", "other", false}, dst.info}
	got := transferTargets(src.info, ports)
	if len(got) != 1 || got[0] != dst.info {
		t.Fatal(got)
	}
}

func TestTransferBusySourceAndCleanup(t *testing.T) {
	for _, when := range []string{"before export", "source cleanup", "target cleanup"} {
		t.Run(when, func(t *testing.T) {
			m, src, dst := newTransferRig(t)
			unlockTransfer(t, &m)
			detach := m.drives.unmount
			m.drives.unmount = func(d restoreDrive) error {
				if d.node == src.info.path && (when == "before export" || when == "source cleanup" && src.exports > 0) {
					return errors.New("busy")
				}
				if d.node == dst.info.path && when == "target cleanup" {
					if _, err := os.Stat(dst.file()); err == nil {
						return errors.New("busy")
					}
				}
				return detach(d)
			}
			transferPress(t, &m, "y")
			if when == "target cleanup" {
				transferPress(t, &m, "4567", tea.KeyEnter, "4567", tea.KeyEnter)
				transferPress(t, &m, "y")
				transferPress(t, &m, "new-pass", tea.KeyEnter, "new-pass", tea.KeyEnter, "recovery", tea.KeyEnter, "recovery", tea.KeyEnter)
				transferPress(t, &m, "y")
				if !strings.Contains(m.View(), "temporary backup") || !dst.unlocked {
					t.Fatal(m.View())
				}
			} else if m.transfer.step != transferError || !strings.Contains(m.View(), "busy") || !src.unlocked {
				t.Fatal(m.View())
			}
			if dst.imports != 0 || when == "before export" && src.exports > 0 {
				t.Fatal("unexpected operation")
			}
		})
	}
}

func TestTransferCancelsSecondSession(t *testing.T) {
	m, src, dst := newTransferRig(t)
	press(&m, "private", tea.KeyEsc)
	if !dst.closed || src.closed || m.transfer.input != "" || m.screen != scrMain {
		t.Fatal("cancel did not isolate sessions")
	}
}

func TestTransferRefusesAliasedDrives(t *testing.T) {
	m, src, dst := newTransferRig(t)
	unlockTransfer(t, &m)
	locate := m.drives.locate
	m.drives.locate = func(p portInfo) (restoreDrive, error) { return locate(src.info) }
	transferPress(t, &m, "y")
	if m.transfer.step != transferError || src.exports != 0 || dst.imports != 0 {
		t.Fatal(m.View())
	}
}
