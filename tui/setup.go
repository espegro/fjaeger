package main

import (
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	tea "github.com/charmbracelet/bubbletea"
)

type setupStep struct {
	name, help, command, ack string
	min, max                 int
}

var setupSteps = []setupStep{
	{"Device passphrase", "Unlocks the device and protects your keys.", "SETPASS", "OK unlock passphrase set", 8, 64},
	{"Recovery PUK", "Recovers access if you forget the passphrase. Store it separately.", "PUK", "OK recovery PUK set", 8, 64},
	{"FIDO PIN", "Used by FIDO clients for CTAP2 verification.", "SETPIN", "OK CTAP2 PIN set", 4, 32},
	{"Disk PIN", "Protects the encrypted drive. First setup initializes the entire drive.", "DISK SETPIN", "OK disk pin set", 4, 32},
}

type wizard struct {
	step                         int
	intro, unlock, confirm, busy bool
	value, repeat, problem       string
	state                        [4]string
}

type setupReply struct {
	err       error
	passSaved bool
}

func validToken(s string) bool {
	return utf8.ValidString(s) && !strings.ContainsFunc(s, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) })
}

func dropRune(s string) string {
	_, n := utf8.DecodeLastRuneInString(s)
	return s[:len(s)-n]
}

func (m model) offerSetup() bool {
	s := m.status
	if !m.statusOK || s.State != "locked" || s.PassBlocked {
		return false
	}
	// Old firmware reports only the PUK. Offer a choice, never assume blank.
	return s.Passphrase == "unset" || (s.Passphrase == "" && s.PUK == "unset" && s.Profiles == 1 && s.Profile == 0 && s.HMAC == "disabled")
}

func (m model) startSetup() (tea.Model, tea.Cmd) {
	if !m.statusOK {
		m.screen = scrShow
		m.err = errors.New("Device status unavailable. Return and refresh before setup.")
		return m, nil
	}
	s := m.status
	m.setup = wizard{intro: true, state: [4]string{s.Passphrase, s.PUK, s.CTAPPIN, s.DiskPIN}}
	if s.State == "unlocked" {
		m.setup.state[0] = "set"
	}
	if s.Disk == "unlocked" {
		m.setup.state[3] = "set"
	}
	m.screen = scrSetup
	return m, nil
}

func (w *wizard) advance() {
	w.value, w.repeat, w.problem = "", "", ""
	w.confirm, w.unlock = false, false
	for w.step < len(setupSteps) && w.state[w.step] == "set" {
		w.step++
	}
}

func (m model) exitSetup() (tea.Model, tea.Cmd) {
	m.setup = wizard{}
	m.screen = scrMain
	m.err = nil
	return m, m.fetchStatus()
}

func (m model) updateSetup(key tea.KeyMsg) (tea.Model, tea.Cmd) {
	w := &m.setup
	if w.busy {
		return m, nil
	}
	if key.Type == tea.KeyCtrlC {
		return m, tea.Quit
	}
	if key.Type == tea.KeyEsc {
		return m.exitSetup()
	}
	if w.step == len(setupSteps) {
		if key.Type == tea.KeyEnter {
			return m.exitSetup()
		}
		return m, nil
	}
	if w.intro {
		if key.Type == tea.KeyEnter {
			w.intro = false
			w.advance()
			if w.step < len(setupSteps) && w.state[0] == "set" && m.status.State != "unlocked" {
				w.step = 0
				w.unlock = true
			}
		}
		return m, nil
	}
	// A missing status field is distinct from an unset secret. Existing
	// firmware must never receive a setter just because it lacks this field.
	if w.state[w.step] == "" && !w.unlock {
		switch strings.ToLower(key.String()) {
		case "n":
			w.state[w.step] = "unset"
		case "k":
			if w.step == 0 {
				w.unlock = true
			} else {
				w.state[w.step] = "kept"
				w.step++
				w.advance()
			}
		}
		return m, nil
	}
	if key.Type == tea.KeyCtrlS && w.step > 0 && !w.confirm {
		w.state[w.step] = "skipped"
		w.step++
		w.advance()
		return m, nil
	}
	step := setupSteps[w.step]
	field := &w.value
	if w.confirm {
		field = &w.repeat
	}
	switch key.Type {
	case tea.KeyRunes, tea.KeySpace, tea.KeyTab:
		text := string(key.Runes)
		if key.Type != tea.KeyRunes || !validToken(text) || len(*field)+len(text) > step.max {
			w.problem = fmt.Sprintf("Use at most %d bytes without spaces or control characters. Re-enter the value.", step.max)
			*field = ""
			return m, nil
		}
		*field += text
		w.problem = ""
	case tea.KeyBackspace:
		*field = dropRune(*field)
		w.problem = ""
	case tea.KeyEnter:
		if len(*field) < step.min {
			w.problem = fmt.Sprintf("Use at least %d bytes.", step.min)
			return m, nil
		}
		if !w.unlock && !w.confirm {
			w.confirm = true
			w.problem = ""
			return m, nil
		}
		if w.confirm && w.value != w.repeat {
			w.value, w.repeat, w.confirm = "", "", false
			w.problem = "Entries did not match. Enter both again."
			return m, nil
		}
		secret := w.value
		w.value, w.repeat, w.problem = "", "", ""
		w.confirm = false
		w.busy = true
		return m, m.saveSetupStep(step, w.unlock, secret)
	}
	return m, nil
}

func (m model) saveSetupStep(step setupStep, unlock bool, secret string) tea.Cmd {
	dev := m.device
	return m.deviceCmd(func() tea.Msg {
		send := func(cmd, ack string) error {
			reply, err := dev.Exec(cmd + " " + secret)
			if err != nil {
				return err
			}
			if reply != ack {
				return errors.New("Unexpected reply. Check device status before continuing.")
			}
			return nil
		}
		passSaved := false
		if !unlock {
			if err := send(step.command, step.ack); err != nil {
				return setupReply{err: err}
			}
			passSaved = step.command == "SETPASS"
		}
		if unlock || passSaved {
			return setupReply{passSaved: passSaved, err: send("UNLOCK", "OK unlocked")}
		}
		return setupReply{}
	})
}

func (m model) finishSetupStep(reply setupReply) (tea.Model, tea.Cmd) {
	w := &m.setup
	if m.screen != scrSetup || !w.busy {
		return m, nil
	}
	w.busy = false
	if reply.passSaved {
		w.state[0] = "set"
		w.unlock = true
		m.status.Passphrase = "set"
	}
	if reply.err != nil {
		w.problem = reply.err.Error()
		if reply.passSaved {
			w.problem = "Passphrase saved. Unlock failed. " + w.problem
		}
		return m, nil
	}
	w.state[w.step] = "set"
	switch w.step {
	case 0:
		m.status.Passphrase = "set"
		m.status.State = "unlocked"
	case 1:
		m.status.PUK = "set"
	case 2:
		m.status.CTAPPIN = "set"
	case 3:
		m.status.DiskPIN = "set"
		m.status.Disk = "unlocked"
	}
	w.step++
	w.advance()
	return m, nil
}

func (m model) viewSetup() string {
	w := m.setup
	var b strings.Builder
	b.WriteString(headerBar(m) + "\n\n" + titleStyle.Render("Guided setup") + "\n\n")
	for i, step := range setupSteps {
		label := w.state[i]
		if label == "" {
			label = "unknown"
		}
		if label == "unset" {
			label = "not set"
		}
		line := fmt.Sprintf(" %d   %-22s %s", i+1, step.name, label)
		if !w.intro && i == w.step {
			line = selStyle.Render(" ▸" + line)
		} else {
			line = "  " + line
		}
		b.WriteString(line + "\n")
	}
	b.WriteByte('\n')
	if w.intro {
		b.WriteString("Choose different secrets. Each step is saved immediately.\n")
		b.WriteString("Setup skips configured codes and unlocks the device when needed.\n")
		if w.state[0] == "" || w.state[1] == "" || w.state[2] == "" || w.state[3] == "" {
			b.WriteString("This firmware reports only some codes. Choose what to keep.\n")
		}
		b.WriteString("\n" + tip("Enter continue · Esc back"))
	} else if w.step == len(setupSteps) {
		b.WriteString(okStyle.Render("Setup review complete") + "\n")
		if m.status.State == "unlocked" {
			b.WriteString("Device is unlocked. Lock it before leaving it unattended.\n")
		}
		b.WriteString("\n" + tip("Enter back"))
	} else {
		step := setupSteps[w.step]
		b.WriteString(titleStyle.Render(step.name) + "\n" + step.help + "\n\n")
		switch {
		case w.busy:
			b.WriteString("Waiting for the device. Keep it connected.\n")
			if w.step == 3 {
				b.WriteString("Preparing the drive can take several minutes.\n")
			}
		case w.state[w.step] == "" && !w.unlock:
			b.WriteString("The device does not report whether this code is set.\n")
			if w.step == 0 {
				b.WriteString("n  Create a new passphrase     k  Unlock with existing passphrase\n")
			} else {
				b.WriteString("n  Set a new code (may replace an existing one)     k  Keep current\n")
			}
			b.WriteString("\n" + tip("Esc back"))
		default:
			label, value := "New value", w.value
			if w.unlock {
				label = "Current passphrase"
			}
			if w.confirm {
				label, value = "Confirm value", w.repeat
			}
			fmt.Fprintf(&b, "  %s   %s▌\n", label, strings.Repeat("•", utf8.RuneCountInString(value)))
			fmt.Fprintf(&b, "  %d–%d bytes, no spaces\n", step.min, step.max)
			help := "Enter continue · Esc back"
			if w.step > 0 && !w.confirm {
				help += " · Ctrl+S skip"
			}
			b.WriteString("\n" + tip(help))
		}
		if w.problem != "" {
			b.WriteString("\n\n" + errStyle.Render(w.problem))
		}
	}
	return b.String()
}
