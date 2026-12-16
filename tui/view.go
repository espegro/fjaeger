package main

import (
	"fmt"
	"strings"
	"time"
	"unicode/utf8"
)

const versionNote = "Fjaeger terminal controller"

func (m model) View() string {
	switch m.screen {
	case scrConnect:
		return m.viewConnect()
	case scrMain:
		return m.viewMain()
	case scrPrompt:
		return m.viewPrompt()
	case scrShow:
		return m.viewShow()
	case scrConsole:
		return m.viewConsole()
	case scrList:
		return m.viewList()
	case scrWipe:
		return m.viewWipe()
	case scrTransfer:
		return m.viewTransfer()
	case scrRestore:
		return m.viewRestore()
	case scrSetup:
		return m.viewSetup()
	}
	return ""
}

func (m model) pad() string { return " " }
func tip(s string) string   { return dimStyle.Render(s) }

func (m model) viewConnect() string {
	var body strings.Builder
	if m.scanning {
		return headerBar(m) + "\n\nScanning serial ports…"
	}
	body.WriteString("Select a device.\n\n")
	if len(m.ports) > 0 {
		visible := max(1, m.height-9)
		start := max(0, m.portIdx-visible+1)
		for i := start; i < len(m.ports) && i < start+visible; i++ {
			line := m.ports[i].label()
			if i == m.portIdx {
				body.WriteString("  " + selStyle.Render("▸ "+line) + "\n")
			} else {
				body.WriteString("    " + line + "\n")
			}
		}
		body.WriteString("\n" + tip("↑/↓ select · Enter connect · r rescan · q quit"))
	} else {
		body.WriteString("No serial ports found — type a device path to open:\n\n")
		body.WriteString("  " + selStyle.Render("▸ "+m.manual+"▌") + "\n\n")
		body.WriteString(tip("Enter connect · Ctrl+R rescan · Esc quit"))
	}
	if m.connecting {
		body.WriteString("\n" + tip("Connecting…"))
	} else if m.err != nil {
		body.WriteString("\n" + errStyle.Render(m.err.Error()))
	}
	return headerBar(m) + "\n\n" + body.String()
}

func (m model) viewMain() string {
	var b strings.Builder
	root := m.section == 0
	title, n := "Home", len(sections)
	var group section
	if !root {
		group = sections[m.section-1]
		title = "Home  /  " + group.title
		n = len(group.items)
	}
	if !root && m.statusOK {
		s := m.status
		fmt.Fprintf(&b, "  Device %s · Drive %s\n", colorState(s.State), colorState(s.Disk))
		switch group.title {
		case "Access & setup":
			fmt.Fprintf(&b, "  Passphrase %s · PUK %s · FIDO PIN %s\n", statusOrUnknown(s.Passphrase), statusOrUnknown(s.PUK), statusOrUnknown(s.CTAPPIN))
		case "Encrypted drive":
			fmt.Fprintf(&b, "  Disk PIN %s · failures %s · blocked %s\n", statusOrUnknown(s.DiskPIN), countText(s.DiskFail), yesNoUnknown(s.DiskBlocked, s.DiskFail))
			if s.FlushPending {
				b.WriteString(errStyle.Render("  Pending writes — keep device powered") + "\n")
			}
		case "Profiles & keys":
			fmt.Fprintf(&b, "  Active profile %s · %s profiles\n", itoaN(s.Profile), itoaN(s.Profiles))
		case "HMAC & LUKS":
			fmt.Fprintf(&b, "  HMAC %s · policy %s · armed %s\n", statusOrUnknown(s.HMAC), statusOrUnknown(s.HMACPolicy), statusOrUnknown(s.HMACArmed))
		case "Device settings":
			fmt.Fprintf(&b, "  Auto-lock %s · presence %s\n", timeoutText(s.Timeout), statusOrUnknown(s.Presence))
		case "Backup & restore":
			b.WriteString("  File on encrypted drive · FJAEGER.BAK\n")
		case "Maintenance":
			fmt.Fprintf(&b, "  Firmware %s\n", statusOrUnknown(s.Version))
		}
		b.WriteByte('\n')
	} else if m.height == 0 || m.height >= 19 {
		b.WriteString(m.viewOverview() + "\n")
	}
	b.WriteString(titleStyle.Render(title) + "\n")
	b.WriteString(dimStyle.Render(strings.Repeat("─", min(76, max(16, m.width-2)))) + "\n")
	visible := max(1, m.height-5-strings.Count(b.String(), "\n"))
	if m.height == 0 {
		visible = n
	}
	start := max(0, m.menuIdx-visible+1)
	for i := start; i < min(n, start+visible); i++ {
		var label string
		if root {
			label = fmt.Sprintf("%-19s ›", sections[i].title)
			if m.width >= 72 {
				label += "  " + sections[i].hint
			}
		} else {
			label = group.items[i].label
			if group.keys != "" {
				label = fmt.Sprintf("[%c]  %s", group.keys[i], label)
			}
		}
		if i == m.menuIdx {
			b.WriteString(selStyle.Render("  ▸ " + label + "  "))
		} else {
			b.WriteString("    " + label)
		}
		b.WriteByte('\n')
	}
	if root {
		b.WriteString("\n" + tip("↑/↓ move · Enter open · d switch device · q quit"))
	} else {
		b.WriteString("\n" + tip("↑/↓ move · Enter select · Esc back · r refresh · d switch device"))
	}
	return headerBar(m) + "\n\n" + b.String()
}

func (m model) viewOverview() string {
	var b strings.Builder
	b.WriteString(titleStyle.Render("Device status") + "\n")
	if m.device == nil {
		b.WriteString("  " + errStyle.Render("disconnected") + "\n")
		return b.String()
	}
	if !m.statusOK {
		b.WriteString("  " + dimStyle.Render("reading status…") + "\n")
		return b.String()
	}
	s := m.status
	fmt.Fprintf(&b, "  Device %s · Drive %s\n", colorState(s.State), colorState(s.Disk))
	fmt.Fprintf(&b, "  Profile %s/%s · timeout %s · presence %s\n",
		itoaN(s.Profile), itoaN(s.Profiles), timeoutText(s.Timeout), statusOrUnknown(s.Presence))
	if s.HMAC == "" {
		b.WriteString("  HMAC    ? (firmware does not report HMAC status)\n")
	} else {
		fmt.Fprintf(&b, "  HMAC    %s · %s · root %s · armed %s · %s credential(s)\n",
			statusOrUnknown(s.HMAC), statusOrUnknown(s.HMACPolicy),
			statusOrUnknown(s.HMACRoot), statusOrUnknown(s.HMACArmed),
			statusOrUnknown(s.HMACCreds))
	}
	return b.String()
}

func colorState(s string) string {
	label := strings.ToUpper(statusOrUnknown(s))
	if strings.HasPrefix(strings.ToLower(s), "unlocked") {
		return okStyle.Render(label)
	}
	if strings.HasPrefix(strings.ToLower(s), "locked") {
		return errStyle.Render(label)
	}
	return dimStyle.Render(label)
}

func timeoutText(seconds int) string {
	if seconds < 0 {
		return "?"
	}
	if seconds == 0 {
		return "off"
	}
	return fmt.Sprintf("%ds", seconds)
}

func (m model) viewPrompt() string {
	a := m.cur
	var b strings.Builder
	b.WriteString(titleStyle.Render(a.label))
	b.WriteString("\n\n")
	if m.confirm {
		if strings.HasPrefix(a.build(nil), "HMAC ") {
			b.WriteString("  Changing policy can change the derived LUKS key. Keep recovery access.\n")
			b.WriteString("  After confirming, wait for the BOOT countdown.\n\n")
		}
		if strings.HasPrefix(a.label, "FACTORY RESET") {
			b.WriteString(errStyle.Render("  Erases credentials, PINs, PUK and the disk key. Disk data becomes inaccessible.\n"))
			b.WriteString("  After confirming, wait for the BOOT countdown.\n\n")
		}
		b.WriteString("  " + errStyle.Render("Confirm? ") + selStyle.Render("(y/N)") + "\n\n")
		b.WriteString(tip("y to proceed, any other key to cancel"))
	} else {
		if step := a.code; step != nil {
			fmt.Fprintf(&b, "  %d–%d bytes, no spaces\n\n", step.min, step.max)
		}
		for i, f := range a.fields {
			prefix := "  "
			if i == m.promptIdx {
				prefix = "▸ "
			}
			val := m.values[i]
			if f.secret {
				val = strings.Repeat("•", utf8.RuneCountInString(val))
			}
			label := f.prompt
			b.WriteString(fmt.Sprintf("%s %s: %s%s\n", prefix, label, val, func() string {
				if i == m.promptIdx {
					return "▌"
				}
				return ""
			}()))
		}
		if m.err != nil {
			b.WriteString(errStyle.Render(m.err.Error()) + "\n")
		}
		b.WriteString("\n" + tip("Enter continue · Esc cancel"))
	}
	return headerBar(m) + "\n\n" + b.String()
}

func (m model) bootInstruction() string {
	if m.device == nil {
		return ""
	}
	until := m.device.bootDeadline.Load()
	if until == nil {
		return ""
	}
	left := time.Until(*until)
	if left <= 0 {
		return "Time is up. Do not press BOOT. Waiting for the device result…"
	}
	target := m.port.serial
	if target == "" {
		target = m.port.path
	}
	seconds := (left + time.Second - 1) / time.Second
	return selStyle.Render(fmt.Sprintf("  Press and release BOOT now  ·  %d s  ", seconds)) +
		"\nOn device " + target + ", press once and release. Do not hold it down." +
		"\nAlready pressed? Wait for the result. To cancel, let the timer expire."
}

func (m model) viewShow() string {
	var b strings.Builder
	if m.cur.label != "" {
		b.WriteString(titleStyle.Render(m.cur.label) + "\n")
	}
	if m.err != nil {
		b.WriteString(errStyle.Render("Error: "+m.err.Error()) + "\n\n")
	} else if hint := m.bootInstruction(); m.waitingConfirmation && hint != "" {
		b.WriteString(hint)
	} else {
		b.WriteString(m.truncateOutput())
	}
	if !m.waitingConfirmation {
		help := "Enter/Esc back"
		if m.err == nil && m.maxOffset() > 0 {
			help = "↑/↓ scroll · " + help
		}
		b.WriteString("\n" + tip(help))
	}
	return headerBar(m) + "\n\n" + b.String()
}

func (m model) viewConsole() string {
	avail := m.height
	if avail < 10 {
		avail = 10
	}
	log := m.consoleLog
	var lines []string
	// take the last (avail-4) log lines
	keep := avail - 4
	if len(log) > keep {
		lines = log[len(log)-keep:]
	} else {
		lines = log
	}
	var b strings.Builder
	b.WriteString(strings.Repeat("─", m.widthAtLeast(40)) + "\n")
	for _, l := range lines {
		b.WriteString(l + "\n")
	}
	b.WriteString(strings.Repeat("─", m.widthAtLeast(40)) + "\n")
	if hint := m.bootInstruction(); hint != "" {
		b.WriteString(hint + "\n")
	}
	b.WriteString("> " + consoleDisplay(m.consoleInput) + "▌\n")
	b.WriteString(tip("type a raw command (e.g. HELP) · Enter send · Esc back"))
	return headerBar(m) + "\n\n" + b.String()
}

func (m model) widthAtLeast(n int) int {
	if m.width > n {
		return m.width - 4
	}
	return n
}

func (m model) maxOffset() int {
	return max(0, strings.Count(strings.TrimSuffix(m.output, "\n"), "\n")+1-max(1, m.height-6))
}

func (m model) truncateOutput() string {
	if m.output == "" {
		return dimStyle.Render("(no output)")
	}
	lines := strings.Split(strings.TrimSuffix(m.output, "\n"), "\n")
	start := min(m.outputOffset, m.maxOffset())
	end := min(len(lines), start+max(1, m.height-6))
	return strings.Join(lines[start:end], "\n") + "\n"
}

func (m model) viewList() string {
	var b strings.Builder

	if m.listInput {
		m.renderInput(&b)
		return headerBar(m) + "\n\n" + b.String()
	}

	if m.listKind == listProfiles {
		b.WriteString(titleStyle.Render("Profiles") + "  " + dimStyle.Render(fmt.Sprintf("%d found", len(m.listProfiles))) + "\n\n")
		m.renderTable(&b, []string{"ID", "Name", "Credentials", "Active"}, m.profileRows())
	} else {
		b.WriteString(titleStyle.Render("Credentials") + "  " + dimStyle.Render(fmt.Sprintf("%d found", len(m.listCreds))) + "\n\n")
		m.renderTable(&b, []string{"#", "Type", "Application", "Resident", "Fingerprint / ID"}, m.credRows())
	}
	if m.listConfirm {
		b.WriteString("\n  " + errStyle.Render("Confirm? ") + selStyle.Render("(y/N)") + "  " + dimStyle.Render(m.listCmd) + "\n")
	}
	help := "↑/↓ move · Esc back"
	switch m.listKind {
	case listProfiles:
		help = "↑/↓ move · Enter select · s select · Esc back · e rename · n create · x erase · r refresh"
	case listCreds:
		help += " · Enter back · x delete · r refresh"
	}
	b.WriteString("\n" + tip(help))
	return headerBar(m) + "\n\n" + b.String()
}

// renderTable renders aligned columns with the selected row highlighted and
// scrolled into view.
func (m model) renderTable(b *strings.Builder, header []string, rows [][]string) {
	cols := len(header)
	if len(rows) > 0 {
		cols = len(rows[0])
	}
	if cols == 0 {
		return
	}
	widths := make([]int, cols)
	for i, h := range header {
		widths[i] = len(h)
	}
	for _, r := range rows {
		for i := 0; i < cols && i < len(r); i++ {
			if len(r[i]) > widths[i] {
				widths[i] = len(r[i])
			}
		}
	}
	for i, h := range header {
		b.WriteString(" " + bold(h, widths[i]))
	}
	b.WriteString("\n")
	b.WriteString(dimStyle.Render(strings.Repeat("─", sum(widths)+cols)) + "\n")

	// Determine the visible window so the selection stays on screen.
	avail := m.height - 10
	if avail < 3 {
		avail = 3
	}
	start := 0
	if len(rows) > avail {
		if m.listSel >= start+avail {
			start = m.listSel - avail + 1
		}
		if m.listSel < start {
			start = m.listSel
		}
	}
	for row := start; row < len(rows) && row < start+avail; row++ {
		line := " " + alignRow(rows[row], widths)
		if row == m.listSel {
			b.WriteString(selStyle.Render(line) + "\n")
		} else {
			b.WriteString(line + "\n")
		}
	}
	if len(rows) == 0 {
		b.WriteString(dimStyle.Render(" (none)") + "\n")
	}
}

func (m model) profileRows() [][]string {
	out := make([][]string, 0, len(m.listProfiles))
	for _, p := range m.listProfiles {
		active := ""
		if p.Active {
			active = "active"
		}
		nm := p.Name
		if nm == "" {
			nm = "(unnamed)"
		}
		out = append(out, []string{itoaN(p.ID), nm, itoaN(p.Count), active})
	}
	return out
}

func (m model) credRows() [][]string {
	out := make([][]string, 0, len(m.listCreds))
	for i, c := range m.listCreds {
		fp := c.Fingerprint
		if fp == "" {
			fp = "id:" + c.ID
		}
		out = append(out, []string{itoaN(i + 1), c.Type, c.Application, yesno(c.Resident), fp})
	}
	return out
}

func bold(s string, w int) string {
	return accS(s, w)
}

func accS(s string, w int) string {
	return fmt.Sprintf("%-*s", w, s)
}

func alignRow(cells []string, widths []int) string {
	parts := make([]string, len(cells))
	for i := 0; i < len(cells); i++ {
		parts[i] = fmt.Sprintf("%-*s", widths[i], cells[i])
	}
	return strings.Join(parts, " ")
}

func sum(a []int) int {
	t := 0
	for _, v := range a {
		t += v
	}
	return t
}

func yesno(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

func (m model) renderInput(b *strings.Builder) {
	b.WriteString(titleStyle.Render(m.listInputTitle) + "\n\n")
	for i, f := range m.listInputFields {
		mark := "  "
		if i == m.listInputCur {
			mark = "▸ "
		}
		val := m.listInputVals[i]
		if f.secret {
			val = strings.Repeat("•", utf8.RuneCountInString(val))
		}
		cursor := ""
		if i == m.listInputCur {
			cursor = "▌"
		}
		b.WriteString(fmt.Sprintf("%s %s: %s%s\n", mark, f.prompt, val, cursor))
	}
	b.WriteString("\n" + tip("Enter next / submit · Esc cancel"))
}
