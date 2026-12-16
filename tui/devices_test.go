package main

import (
	"errors"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"go.bug.st/serial/enumerator"
)

func TestDevicePicker(t *testing.T) {
	ports := portList([]*enumerator.PortDetails{
		{Name: "/dev/ttyUSB0"},
		{Name: "/dev/ttyACM0", VID: "2E8A", PID: "4007", SerialNumber: "BBBBBBBBBBBBBBBB"},
		{Name: "/dev/ttyACM1", VID: "2e8a", PID: "4007", SerialNumber: "AAAAAAAAAAAAAAAA"},
		{},
	})
	if len(ports) != 3 || ports[0].path != "/dev/ttyACM1" || ports[2].fjaeger {
		t.Fatalf("unexpected order: %+v", ports)
	}
	m := model{height: 24, width: 80}
	m.applyScan(scanMsg{ports: ports})
	view := m.View()
	for _, p := range ports {
		if !strings.Contains(view, p.label()) {
			t.Fatalf("missing %q in %s", p.label(), view)
		}
	}
	next, _ := m.Update(tea.KeyMsg{Type: tea.KeyDown})
	m = next.(model)
	moved := ports[1]
	moved.path = "/dev/ttyACM2"
	m.applyScan(scanMsg{ports: []portInfo{moved, ports[2]}})
	if m.ports[m.portIdx] != moved {
		t.Fatal("lost selection on port change")
	}
	next, open := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if open == nil {
		t.Fatal("missing connection command")
	}
	next, duplicate := next.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if duplicate != nil {
		t.Fatal("started two connections")
	}
	next, _ = next.Update(connMsg{err: errors.New("port busy")})
	if !strings.Contains(next.View(), "port busy") || next.(model).screen != scrConnect {
		t.Fatal(next.View())
	}
}

type closingPort struct {
	fakePort
	closed bool
}

func (p *closingPort) Close() error { p.closed = true; return nil }

func TestSwitchDeviceIsolatesSessions(t *testing.T) {
	p := &closingPort{}
	a := &Device{port: p}
	first := portInfo{path: "/dev/ttyACM0", serial: "1111111111111111", fjaeger: true}
	m := model{height: 24, width: 80, screen: scrMain, device: a, port: first, statusOK: true,
		consoleLog: []string{"old log"}, values: []string{"old input"}, listProfiles: []Profile{{Name: "old profile"}}}
	late := m.deviceCmd(func() tea.Msg { return statusMsg{Profile: 7} })()
	next, closeAndScan := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'d'}})
	picker := next.(model)
	if picker.screen != scrConnect || picker.device != nil || picker.statusOK || picker.values != nil || picker.consoleLog != nil || picker.listProfiles != nil {
		t.Fatal("previous session retained")
	}
	_ = closeAndScan()
	if !p.closed || a.Connected() {
		t.Fatal("previous device still connected")
	}
	second := portInfo{path: first.path, serial: "2222222222222222", fjaeger: true}
	b := &Device{port: &fakePort{reply: "STATUS\r\nactive_profile: 2\r\nstate: locked\r\nfjaeger> "}}
	next, read := picker.Update(connMsg{device: b, port: second})
	next, _ = next.Update(read())
	next, _ = next.Update(late)
	if next.(model).status.Profile != 2 {
		t.Fatal("stale status applied")
	}
	if !strings.Contains(next.View(), second.serial) || !strings.Contains(next.View(), second.path) || strings.Contains(next.View(), first.serial) {
		t.Fatal(next.View())
	}
}
