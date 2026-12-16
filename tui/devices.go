package main

import (
	"fmt"
	"slices"
	"sort"
	"strings"

	tea "github.com/charmbracelet/bubbletea"
	"go.bug.st/serial"
	"go.bug.st/serial/enumerator"
)

type portInfo struct {
	path, serial string
	fjaeger      bool
}

func (p portInfo) label() string {
	name := "Serial port"
	if p.fjaeger {
		name = "Fjaeger"
	}
	if p.serial != "" {
		name += "  " + p.serial
	}
	return name + "  ·  " + p.path
}

func portList(details []*enumerator.PortDetails) []portInfo {
	var ports []portInfo
	for _, d := range details {
		if d == nil || d.Name == "" {
			continue
		}
		// USB descriptor strings are supplied by the peripheral.
		sn := strings.Map(func(r rune) rune {
			if r < 0x21 || r > 0x7e {
				return -1
			}
			return r
		}, d.SerialNumber)
		ports = append(ports, portInfo{
			path: d.Name, serial: sn,
			fjaeger: strings.EqualFold(d.VID, "2e8a") && strings.EqualFold(d.PID, "4007"),
		})
	}
	sort.Slice(ports, func(i, j int) bool {
		a, b := ports[i], ports[j]
		if a.fjaeger != b.fjaeger {
			return a.fjaeger
		}
		if a.serial != b.serial {
			return a.serial < b.serial
		}
		return a.path < b.path
	})
	return ports
}

type scanMsg struct {
	ports []portInfo
	err   error
}

func scanPorts() scanMsg {
	details, err := enumerator.GetDetailedPortsList()
	if err == nil {
		return scanMsg{ports: portList(details)}
	}
	// Keep plain serial ports usable on systems without USB enumeration.
	names, fallbackErr := serial.GetPortsList()
	result := scanMsg{err: fallbackErr}
	for _, path := range names {
		result.ports = append(result.ports, portInfo{path: path})
	}
	return result
}

func (m *model) applyScan(scan scanMsg) {
	var previous portInfo
	if m.portIdx < len(m.ports) {
		previous = m.ports[m.portIdx]
	}
	m.ports, m.portIdx, m.err = scan.ports, 0, scan.err
	for i, port := range m.ports {
		if port == previous {
			m.portIdx = i
			return
		}
		if previous.serial != "" && port.serial == previous.serial && port.fjaeger == previous.fjaeger {
			m.portIdx = i
		}
	}
}

type connMsg struct {
	device *Device
	port   portInfo
	err    error
}

func connectPort(selected portInfo) tea.Cmd {
	return func() tea.Msg {
		dev, err := Connect(selected.path, defaultBaud)
		if err == nil && selected.serial != "" {
			// Check after opening, before even sending STATUS. A USB port
			// can be reassigned between displaying the list and pressing Enter.
			if !slices.Contains(scanPorts().ports, selected) {
				dev.Disconnect()
				return connMsg{err: fmt.Errorf("device changed on %s — rescan and select again", selected.path)}
			}
		}
		return connMsg{device: dev, port: selected, err: err}
	}
}

// Every serial reply belongs to the connection that issued the command.
type deviceReply struct {
	device *Device
	msg    tea.Msg
}

func (m model) deviceCmd(cmd tea.Cmd) tea.Cmd {
	return func() tea.Msg { return deviceReply{m.device, cmd()} }
}

func (m model) switchDevice() (tea.Model, tea.Cmd) {
	// Discard the previous device's status, input, confirmations and logs.
	device := m.device
	next := model{width: m.width, height: m.height, screen: scrConnect, scanning: true}
	return next, func() tea.Msg {
		if device != nil {
			device.Disconnect()
		}
		return scanPorts()
	}
}
