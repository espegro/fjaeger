package main

import (
	"reflect"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
)

const blankStatus = "state: locked\ndisk: locked\npassphrase: unset\npuk: unset\nctap_pin: unset\ndisk_pin: unset"

type wizardPort struct {
	fakePort
	commands []string
	fail     string
}

func (p *wizardPort) Write(b []byte) (int, error) {
	line := strings.TrimSpace(string(b))
	p.commands = append(p.commands, line)
	name := line[:strings.LastIndexByte(line, ' ')]
	ack := map[string]string{"SETPASS": "OK unlock passphrase set", "UNLOCK": "OK unlocked", "PUK": "OK recovery PUK set", "SETPIN": "OK CTAP2 PIN set", "DISK SETPIN": "OK disk pin set"}[name]
	if p.fail == name {
		ack = "ERR rejected"
	}
	p.reply = line + "\r\n" + ack + "\r\n" + prompt
	return len(b), nil
}

func setupModel(status string) (model, *wizardPort) {
	p := &wizardPort{}
	m := model{screen: scrMain, device: &Device{port: p}, height: 24, width: 80}
	next, _ := m.Update(statusMsg(ParseStatus(status)))
	return next.(model), p
}

func press(m *model, keys ...any) tea.Cmd {
	var cmd tea.Cmd
	for _, key := range keys {
		var msg tea.KeyMsg
		switch k := key.(type) {
		case tea.KeyType:
			msg.Type = k
		case string:
			msg.Type = tea.KeyRunes
			msg.Runes = []rune(k)
		}
		next, c := m.Update(msg)
		*m = next.(model)
		cmd = c
	}
	return cmd
}

func saveValue(t *testing.T, m *model, value string) {
	t.Helper()
	press(m, value, tea.KeyEnter, value)
	if strings.Contains(m.View(), value) {
		t.Fatal("unmasked secret")
	}
	cmd := press(m, tea.KeyEnter)
	if cmd == nil || !m.setup.busy || press(m, tea.KeyEnter) != nil {
		t.Fatal("expected a single command in flight")
	}
	next, _ := m.Update(cmd())
	*m = next.(model)
}

func TestGuidedSetup(t *testing.T) {
	m, p := setupModel(blankStatus)
	if m.screen != scrSetup || !m.setup.intro {
		t.Fatal("missing welcome")
	}
	press(&m, tea.KeyEnter)
	for _, value := range []string{"new-pass", "recovery", "4321", "6789"} {
		saveValue(t, &m, value)
	}
	want := []string{"SETPASS new-pass", "UNLOCK new-pass", "PUK recovery", "SETPIN 4321", "DISK SETPIN 6789"}
	if !reflect.DeepEqual(p.commands, want) || m.setup.step != 4 || m.status.Disk != "unlocked" {
		t.Fatalf("%v %s", p.commands, m.View())
	}
	press(&m, tea.KeyEnter)
	if m.screen != scrMain || m.setup != (wizard{}) {
		t.Fatal("wizard not cleared")
	}
}

func TestSetupInputAndCancel(t *testing.T) {
	m, p := setupModel(blankStatus)
	press(&m, tea.KeyEnter)
	for _, bad := range []string{"short", "invalid input", strings.Repeat("a", 65)} {
		press(&m, bad, tea.KeyEnter)
		if m.setup.confirm || m.setup.problem == "" {
			t.Fatal("bad input accepted")
		}
		press(&m, tea.KeySpace)
	}
	if press(&m, "good-pass", tea.KeyEnter, "mismatch", tea.KeyEnter) != nil || m.setup.problem == "" || m.setup.value != "" {
		t.Fatal("mismatch accepted")
	}
	press(&m, "new-pass", tea.KeyEsc)
	if m.screen != scrMain || m.setup != (wizard{}) || p.writes != 0 || len(p.commands) > 0 {
		t.Fatal("cancel failed")
	}
}

func TestSetupFailure(t *testing.T) {
	for _, fail := range []string{"SETPASS", "UNLOCK"} {
		m, p := setupModel(blankStatus)
		p.fail = fail
		press(&m, tea.KeyEnter)
		saveValue(t, &m, "password")
		if m.setup.problem == "" || m.setup.step != 0 || m.setup.unlock != (fail == "UNLOCK") {
			t.Fatal(m.View())
		}
		if fail == "SETPASS" && len(p.commands) != 1 {
			t.Fatal("unlock after failed save")
		}
		if fail == "UNLOCK" {
			p.fail = ""
			cmd := press(&m, "password", tea.KeyEnter)
			next, _ := m.Update(cmd())
			if next.(model).setup.step != 1 || p.commands[2] != "UNLOCK password" {
				t.Fatal("retry should only unlock")
			}
		}
	}
}

func TestResumeSetup(t *testing.T) {
	m, p := setupModel("state: locked\npassphrase: set\npuk: set\nctap_pin: set\ndisk_pin: unset")
	if m.screen != scrMain {
		t.Fatal("unexpected auto-setup")
	}
	cmd := press(&m, tea.KeyEnter, tea.KeyDown, tea.KeyDown, tea.KeyEnter, tea.KeyEnter, "password", tea.KeyEnter)
	next, _ := m.Update(cmd())
	m = next.(model)
	if m.setup.step != 3 || len(p.commands) != 1 || p.commands[0] != "UNLOCK password" {
		t.Fatal(m.View())
	}
	press(&m, tea.KeyCtrlS)
	if m.setup.step != 4 || m.setup.state[3] != "skipped" {
		t.Fatal("skip failed")
	}
}

func TestLegacySetupNeedsChoice(t *testing.T) {
	m, p := setupModel("state: locked\ndisk: locked\npuk: unset\nprofiles: 1\nactive_profile: 0\nhmac: disabled")
	press(&m, tea.KeyEnter, "password", tea.KeyEnter)
	if m.screen != scrSetup || m.setup.value != "" || m.setup.confirm {
		t.Fatal("assumed unknown code unset")
	}
	press(&m, "n")
	saveValue(t, &m, "password")
	press(&m, tea.KeyCtrlS, "k", "k")
	if m.setup.step != 4 || len(p.commands) != 2 {
		t.Fatal(m.View())
	}
}

func TestMenuGroups(t *testing.T) {
	for i, group := range sections {
		m := model{screen: scrMain, menuIdx: i, width: 80, height: 12}
		press(&m, tea.KeyEnter)
		if m.section != i+1 || m.screen != scrMain || !strings.Contains(m.View(), group.title) {
			t.Fatal(group.title)
		}
		press(&m, tea.KeyUp)
		if !strings.Contains(m.View(), group.items[len(group.items)-1].label) {
			t.Fatal(m.View())
		}
		press(&m, tea.KeyEsc)
		if m.section != 0 || m.menuIdx != i {
			t.Fatal("selection lost")
		}
	}
}

func TestBannerBeforeStatus(t *testing.T) {
	p := &fakePort{reply: "Fjaeger version\r\nType HELP for commands.\r\n" + prompt + "STATUS\r\n" + blankStatus + "\r\n" + prompt}
	d := Device{port: p}
	reply, err := d.Exec("STATUS")
	if err != nil || reply != blankStatus {
		t.Fatalf("%q %v", reply, err)
	}
}

func TestCodeChangeRequiresMatch(t *testing.T) {
	for i, group := range sections {
		for j, a := range group.items {
			if a.code == nil {
				continue
			}
			m, p := setupModel("state: unlocked")
			m.section, m.menuIdx = i+1, j
			if press(&m, tea.KeyEnter, "abcdefgh", tea.KeyEnter, "ijklmnop", tea.KeyEnter) != nil || m.err == nil || m.promptIdx != 0 {
				t.Fatal("accepted mismatch")
			}
			cmd := press(&m, "abcdefgh", tea.KeyEnter, "abcdefgh", tea.KeyEnter)
			if cmd == nil || strings.Contains(m.View(), "abcdefgh") || m.values != nil {
				t.Fatal("expected masked submission")
			}
			cmd()
			if len(p.commands) != 1 || p.commands[0] != a.code.command+" abcdefgh" {
				t.Fatal("incorrect setter")
			}
		}
	}
}

func TestDriveMenuAndConfirmation(t *testing.T) {
	m, _ := setupModel("state: unlocked\ndisk: locked\ndisk_pin: set\ndisk_fail: 2\ndisk_flush_pending: yes")
	m.section = 3
	if !strings.Contains(m.View(), "Pending writes") || !strings.Contains(m.View(), "failures 2") {
		t.Fatal(m.View())
	}
	if press(&m, "x", "y") != nil || m.err == nil {
		t.Fatal("format would block waiting for interactive input")
	}
}

func TestRawConsoleDisplay(t *testing.T) {
	for _, line := range []string{"unlock example", "DISK SETPIN example", "RESTORE example pass code"} {
		if strings.Contains(consoleDisplay(line), "example") {
			t.Fatal("console exposed secret")
		}
	}
	if consoleDisplay("creds list") != "creds list" {
		t.Fatal("non-secret argument masked")
	}
}
