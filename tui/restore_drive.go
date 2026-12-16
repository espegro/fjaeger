package main

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// These are the on-disk formats accepted by job_start_restore on RP2350.
// Only inspect framing. Authentication and decryption stay on the device.
type backupInfo struct {
	format string
	digest [32]byte
}

const combined = "Combined v1 · profiles, keys and HMAC"

func inspectBackup(data []byte) (backupInfo, error) {
	var format string
	switch {
	case len(data) == 20142 && string(data[:8]) == "FJCP\x01\x00\x00\x00" &&
		string(data[24:32]) == "FJCB\x01\x00\x00\x00" &&
		binary.LittleEndian.Uint32(data[32:]) == 18098 && binary.LittleEndian.Uint32(data[36:]) == 1972 &&
		binary.LittleEndian.Uint32(data[52:]) == 0:
		format = combined
	case len(data) == 18147 && string(data[:5]) == "UBJF\x03":
		format = "Legacy v3 · profiles and keys"
	case len(data) == 3635 && string(data[:5]) == "UBJF\x02":
		format = "Legacy v2 · profiles and keys"
	default:
		return backupInfo{}, errors.New("Unsupported or incomplete FJAEGER.BAK. Check the source and copy it again.")
	}
	return backupInfo{format, sha256.Sum256(data)}, nil
}

type restoreDrive struct{ node, mount string }

// Both interfaces must belong to the same physical USB device. Volume labels
// and /dev/sdX names alone are ambiguous when two keys are attached.
func locateDrive(port portInfo) (restoreDrive, error) {
	var d restoreDrive
	tty, err := filepath.EvalSymlinks(port.path)
	if err != nil {
		return d, err
	}
	iface, err := filepath.EvalSymlinks(filepath.Join("/sys/class/tty", filepath.Base(tty), "device"))
	if err != nil {
		return d, err
	}
	parent := filepath.Dir(iface)
	sn, err := os.ReadFile(filepath.Join(parent, "serial"))
	if err != nil || (port.serial != "" && strings.TrimSpace(string(sn)) != port.serial) {
		return d, errors.New("USB identity changed. Reconnect and select the target again.")
	}
	blocks, err := os.ReadDir("/sys/class/block")
	if err != nil {
		return d, err
	}
	var id string
	for _, entry := range blocks {
		path, err := filepath.EvalSymlinks(filepath.Join("/sys/class/block", entry.Name()))
		if err != nil || !strings.HasPrefix(path, parent+"/") || filepath.Base(filepath.Dir(path)) != "block" {
			continue
		}
		if d.node != "" {
			return restoreDrive{}, errors.New("Multiple drives on the selected USB device")
		}
		num, err := os.ReadFile(filepath.Join(path, "dev"))
		if err != nil {
			return d, err
		}
		id = strings.TrimSpace(string(num))
		d.node = "/dev/" + entry.Name()
	}
	if d.node == "" {
		return d, errors.New("No USB drive found for this port. Unlock the drive and retry.")
	}
	mounts, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return d, err
	}
	d.mount, err = driveMount(string(mounts), id)
	return d, err
}

func driveMount(mounts, id string) (string, error) {
	var mount string
	for _, line := range strings.Split(mounts, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 6 || fields[2] != id {
			continue
		}
		if mount != "" || fields[3] != "/" || !strings.Contains(line, " - vfat ") {
			return "", errors.New("Expected one FAT mount of the selected drive. Check your mounts.")
		}
		mount = strings.NewReplacer(`\040`, " ", `\134`, "\\", `\011`, "\t", `\012`, "\n").Replace(fields[4])
	}
	return mount, nil
}

func (d restoreDrive) readBackup() ([]byte, error) {
	if d.mount == "" {
		return nil, errors.New("Mount the unlocked drive in Linux and retry.")
	}
	f, err := os.Open(filepath.Join(d.mount, "FJAEGER.BAK"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, errors.New("Copy FJAEGER.BAK to the root of this drive, then retry.")
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() {
		return nil, errors.New("Expected a regular FJAEGER.BAK file.")
	}
	if err = f.Sync(); err != nil {
		return nil, fmt.Errorf("Cannot sync backup: %w", err)
	}
	data, err := io.ReadAll(io.LimitReader(f, 32769))
	if err != nil {
		return nil, err
	}
	return data, nil
}

func (d restoreDrive) inspect() (backupInfo, error) {
	data, err := d.readBackup()
	if err != nil {
		return backupInfo{}, err
	}
	return inspectBackup(data)
}

var errNoUDisks = errors.New("Install udisksctl from UDisks2 to mount and unmount the drive.")

func (d restoreDrive) unmount() error     { return d.volumeCommand("unmount") }
func (d restoreDrive) mountVolume() error { return d.volumeCommand("mount") }
func (d restoreDrive) volumeCommand(action string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if _, err := exec.LookPath("udisksctl"); err != nil {
		return errNoUDisks
	}
	if out, err := exec.CommandContext(ctx, "udisksctl", action, "-b", d.node, "--no-user-interaction").CombinedOutput(); err != nil {
		detail := strings.Join(strings.Fields(string(out)), " ")
		detail = strings.Map(func(r rune) rune {
			if r < 32 || r == 127 || r == 0x9b {
				return -1
			}
			return r
		}, detail)
		if ctx.Err() != nil {
			detail = "UDisks timed out"
		} else if detail == "" {
			detail = err.Error()
		}
		if action == "unmount" {
			detail += "\nClose files and file manager windows on this drive."
		}
		return fmt.Errorf("Cannot %s %s. %s", action, d.node, detail)
	}
	return nil
}
