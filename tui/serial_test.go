package main

import (
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"go.bug.st/serial"
)

type fakePort struct {
	serial.Port
	reply   string
	err     error
	writes  int
	onWrite func()
}

func (p *fakePort) Read(b []byte) (int, error) {
	n := copy(b, p.reply)
	p.reply = p.reply[n:]
	return n, p.err
}
func (p *fakePort) Write(b []byte) (int, error) {
	p.writes++
	if p.onWrite != nil {
		p.onWrite()
	}
	return len(b), nil
}
func (p *fakePort) ResetInputBuffer() error { return nil }

func TestExecReplies(t *testing.T) {
	for _, tc := range []struct {
		name, reply string
		readErr     error
		wantError   bool
	}{
		{"success", "STATUS\r\nOK ready\r\nfjaeger> ", nil, false},
		{"rejected", "DISK UNLOCK secret\r\nERR wrong PIN\r\nfjaeger> ", nil, true},
		{"disconnected", "", io.EOF, true},
		{"partial disconnect", "STATUS\r\nOK", io.EOF, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := Device{port: &fakePort{reply: tc.reply, err: tc.readErr}}
			reply, err := d.Exec("STATUS")
			if (err != nil) != tc.wantError {
				t.Fatalf("reply=%q err=%v", reply, err)
			}
			if strings.Contains(reply, "secret") {
				t.Fatal("echoed secret leaked")
			}
		})
	}
}
func TestPromptTimeout(t *testing.T) {
	d := Device{port: &fakePort{reply: "partial response"}}
	_, err := d.readUntilDeadline(time.Now().Add(time.Millisecond))
	if err == nil {
		t.Fatal("missing prompt accepted")
	}
}
func TestReadErrorPreserved(t *testing.T) {
	d := Device{port: &fakePort{err: io.EOF}}
	_, err := d.readUntilPrompt()
	if !errors.Is(err, io.EOF) {
		t.Fatalf("got %v", err)
	}
}

func TestLateReplyDrainedBeforeNextCommand(t *testing.T) {
	p := &fakePort{reply: "OLD\r\nOK old\r\nfja"}
	d := Device{port: p}
	_, err := d.readUntilDeadline(time.Now().Add(time.Millisecond))
	if err == nil {
		t.Fatal("expected timeout")
	}
	// The prompt itself straddles the timeout. Nothing may be discarded
	// until its remaining bytes have been consumed.
	p.reply = "eger> "
	p.onWrite = func() {
		if p.reply != "" {
			t.Fatal("wrote before consuming old prompt")
		}
		p.reply = "STATUS\r\nOK new\r\nfjaeger> "
	}
	reply, err := d.Exec("STATUS")
	if err != nil || reply != "OK new" || p.writes != 1 {
		t.Fatalf("reply=%q err=%v writes=%d", reply, err, p.writes)
	}
}

func TestNoWriteWhilePreviousCommandUnfinished(t *testing.T) {
	p := &fakePort{reply: "partial"}
	d := Device{port: p}
	_, err := d.readUntilDeadline(time.Now().Add(time.Millisecond))
	if err == nil {
		t.Fatal("expected timeout")
	}
	p.err = io.EOF
	if _, err := d.Exec("STATUS"); err == nil {
		t.Fatal("expected sync error")
	}
	if err := d.Reset("REBOOT"); err == nil {
		t.Fatal("expected sync error")
	}
	if p.writes != 0 {
		t.Fatal("sent command while response incomplete")
	}
}

type bootPort struct {
	fakePort
	chunks     []string
	beforeRead func()
}

func (p *bootPort) Read(b []byte) (int, error) {
	if p.beforeRead != nil {
		p.beforeRead()
	}
	if len(p.chunks) == 0 {
		return 0, io.EOF
	}
	n := copy(b, p.chunks[0])
	p.chunks[0] = p.chunks[0][n:]
	if p.chunks[0] == "" {
		p.chunks = p.chunks[1:]
	}
	return n, nil
}

func TestBootReplyFraming(t *testing.T) {
	const ack = "OK factory reset complete; device unconfigured and locked"
	for _, tc := range []struct {
		cmd, request, result string
		reject               bool
	}{
		{"FACTORY RESET YES", "Press and release BOOT within 30 seconds to confirm factory reset.", ack, false},
		{"FACTORY RESET YES", "Press and release BOOT within 30 seconds to confirm factory reset.", "ERR factory reset cancelled", true},
		{"HMAC init", "Press and release BOOT to confirm; development root is unprotected", "OK hmac policy saved (experimental development mode)", false},
		{"HMAC DELETE abc", "Press and release BOOT to delete this hmac credential", "ERR hmac configuration cancelled", true},
	} {
		for _, middle := range []string{"", prompt} {
			request := tc.cmd + "\r\n" + tc.request + "\r\n"
			final := tc.result + "\r\n" + prompt
			raw := request + middle + final
			// Include every split inside both the request and intermediate prompt.
			for i := 1; i < len(raw); i++ {
				p := &bootPort{chunks: []string{raw[:i], raw[i:]}}
				calls := 0
				d := Device{port: p, onBoot: func(line string) {
					if line != tc.request {
						t.Fatalf("wrong request %q", line)
					}
					calls++
				}}
				reply, err := d.Exec(tc.cmd)
				if (err != nil) != tc.reject || reply != tc.result || p.writes != 1 || calls != 1 || d.bootDeadline.Load() != nil {
					t.Fatalf("cmd=%q split=%d middle=%q reply=%q err=%v writes=%d notifications=%d", tc.cmd, i, middle, reply, err, p.writes, calls)
				}
			}
		}
	}
}

func TestBootCountdownOnlyWhileRequested(t *testing.T) {
	p := &bootPort{chunks: []string{"FACTORY RESET YES\r\nPress and release BOOT within 30 seconds.\r\n" + prompt, "ERR factory reset cancelled\r\n" + prompt}}
	d := &Device{port: p}
	m := model{device: d, port: portInfo{serial: "target02"}, screen: scrWipe, wipe: wipeWizard{phase: wipeReset}, restore: restoreWizard{transfer: &transferBackup{}}}
	if strings.Contains(m.View(), "BOOT now") {
		t.Fatal("too early")
	}
	shown := false
	p.beforeRead = func() {
		if len(p.chunks) == 1 {
			shown = strings.Contains(m.View(), "BOOT now") && strings.Contains(m.bootInstruction(), "target02")
		}
	}
	if _, err := d.Exec("FACTORY RESET YES"); err == nil || !shown || m.bootInstruction() != "" {
		t.Fatal("incorrect confirmation window")
	}
}
