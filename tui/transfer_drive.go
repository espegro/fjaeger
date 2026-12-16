package main

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// A transfer has a single source and a single destination. The encrypted
// payload is held in memory until the final replacement is confirmed.
type transferBackup struct {
	source, target                    portInfo
	status                            Status
	data                              []byte
	password                          string
	targetPass, targetPUK, targetNode string
	targetProfiles                    int
}

func (b *transferBackup) discard() {
	clear(b.data)
	b.data = nil
	b.password = ""
	b.targetPass, b.targetPUK, b.targetNode = "", "", ""
}

func (a restoreAccess) mounted(p portInfo) (restoreDrive, error) {
	d, err := a.locate(p)
	if err != nil || d.mount != "" {
		return d, err
	}
	// USB capacity, the FAT signature and the desktop mount can appear
	// at different times. Recheck identity before each attempt, and accept
	// an automount even if udisksctl returned an error.
	deadline := time.Now().Add(20 * time.Second)
	for attempt := 0; ; attempt++ {
		current, e := a.locate(p)
		if e != nil {
			return restoreDrive{}, e
		}
		if current.node != d.node {
			return restoreDrive{}, errors.New("USB drive changed while mounting")
		}
		if current.mount != "" {
			return current, nil
		}
		if time.Now().After(deadline) {
			break
		}
		if attempt%4 == 0 {
			err = a.mount(current)
			if errors.Is(err, errNoUDisks) {
				return restoreDrive{}, err
			}
		} else {
			time.Sleep(250 * time.Millisecond)
		}
	}
	if err == nil {
		err = fmt.Errorf("No Linux mount appeared for %s", d.node)
	}
	return restoreDrive{}, err
}

// Firmware can change the directory behind a mounted FAT filesystem. A
// fresh mount makes the pre-existing backup check independent of cached entries.
func (a restoreAccess) freshMount(p portInfo) (restoreDrive, error) {
	d, err := a.locate(p)
	if err != nil {
		return restoreDrive{}, err
	}
	if d.mount != "" {
		if err = a.detach(p, d); err != nil {
			return restoreDrive{}, err
		}
	}
	fresh, err := a.mounted(p)
	if err == nil && fresh.node != d.node {
		return restoreDrive{}, errors.New("Drive changed while refreshing mount")
	}
	return fresh, err
}

func (a restoreAccess) detach(p portInfo, d restoreDrive) error {
	current, err := a.locate(p)
	if err != nil || d != current {
		return errors.New("Drive changed before unmount")
	}
	if d.mount != "" {
		if err = a.unmount(d); err != nil {
			return err
		}
	}
	current, err = a.locate(p)
	if err != nil || current.node != d.node || current.mount != "" {
		return errors.New("Cannot verify drive unmount")
	}
	return nil
}

func (d restoreDrive) requireEmptySlot() error {
	if d.mount == "" {
		return errors.New("Drive is not mounted")
	}
	_, err := os.Lstat(filepath.Join(d.mount, "FJAEGER.BAK"))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	return fmt.Errorf("FJAEGER.BAK already exists on %s. Save it elsewhere and remove it before transfer.", d.node)
}

func lockTransferDevice(dev *Device) error {
	reply, err := dev.Exec("LOCK")
	if err != nil {
		return err
	}
	if reply != "OK locked" {
		return errors.New("Unexpected lock reply")
	}
	s, err := restoreStatus(dev)
	if err != nil || s.State != "locked" || s.Disk != "locked" || s.FlushPending {
		return errors.New("Could not verify lock. Keep the device powered and check status.")
	}
	return nil
}

// The firmware removes its temporary backup on LOCK. Never lock while Linux
// has the filesystem mounted or force-lock a drive with pending writes.
func (a restoreAccess) cleanup(dev *Device, p portInfo, node string) error {
	d, err := a.locate(p)
	if err != nil || d.node != node {
		return errors.New("Cannot confirm drive identity for cleanup")
	}
	if err = a.detach(p, d); err != nil {
		return err
	}
	return lockTransferDevice(dev)
}

func (a restoreAccess) export(source, target *Device, from, to portInfo, wipe, blank bool) (backup *transferBackup, err error) {
	if !distinctDevices(from, to) || source == target {
		return nil, errors.New("Select two different Fjaeger devices")
	}
	status, err := restoreStatus(source)
	if err != nil {
		return nil, err
	}
	if err = readyForRestore(status); err != nil {
		return nil, fmt.Errorf("Source: %w", err)
	}
	dest, err := restoreStatus(target)
	if err != nil {
		return nil, err
	}
	if wipe {
		if err = wipeTargetReady(dest, blank); err != nil {
			return nil, err
		}
	} else {
		if err = readyForRestore(dest); err != nil {
			return nil, fmt.Errorf("Target: %w", err)
		}
		if status.HMAC == "disabled" && dest.HMAC == "enabled" {
			return nil, errors.New("Legacy source cannot replace an initialized HMAC store.")
		}
	}
	src, err := a.freshMount(from)
	if err != nil {
		return nil, err
	}
	dst, err := a.locate(to)
	if err == nil && !wipe {
		dst, err = a.freshMount(to)
	}
	if err != nil {
		return nil, err
	}
	if src.node == dst.node || src.mount == dst.mount {
		return nil, errors.New("Both devices map to the same drive")
	}
	if !wipe {
		if err = dst.requireEmptySlot(); err != nil {
			return nil, err
		}
	}
	if err = src.requireEmptySlot(); err != nil {
		return nil, err
	}
	// Avoid concurrent Linux and firmware updates to FAT metadata.
	if err = a.detach(from, src); err != nil {
		return nil, err
	}
	pw := temporarySecret()
	defer func() {
		if e := a.cleanup(source, from, src.node); e != nil {
			err = errors.Join(err, fmt.Errorf("Check source lock and temporary file: %w", e))
			if backup != nil {
				backup.discard()
				backup = nil
			}
		}
	}()
	reply, err := source.Exec("BACKUP " + pw)
	if err != nil {
		return nil, fmt.Errorf("Source backup: %w", err)
	}
	if reply != "OK backup written to FJAEGER.BAK" {
		return nil, errors.New("Source did not confirm backup")
	}
	fresh, err := a.mounted(from)
	if err != nil {
		return nil, err
	}
	if fresh.node != src.node {
		return nil, errors.New("Source drive changed")
	}
	data, err := fresh.readBackup()
	if err != nil {
		return nil, err
	}
	info, err := inspectBackup(data)
	if err != nil {
		return nil, err
	}
	if (info.format == combined) != (status.HMAC == "enabled") {
		return nil, errors.New("Source backup format does not match HMAC status")
	}
	return &transferBackup{source: from, target: to, targetProfiles: dest.Profiles, status: status, data: data, password: pw}, nil
}

func temporarySecret() string {
	var secret [16]byte
	rand.Read(secret[:])
	pw := base64.RawURLEncoding.EncodeToString(secret[:])
	clear(secret[:])
	return pw
}

// Return ownership separately so a failed exclusive create never triggers
// cleanup of a pre-existing file. Re-read after unmount to bypass cached data.
func (a restoreAccess) stage(b *transferBackup, d restoreDrive, want backupInfo) (bool, error) {
	// Pin the mount while checking its identity and opening the file.
	root, err := os.OpenRoot(d.mount)
	if err != nil {
		return false, err
	}
	current, err := a.locate(b.target)
	if err != nil || current != d {
		root.Close()
		return false, errors.New("Target drive changed before copy")
	}
	f, err := root.OpenFile("FJAEGER.BAK", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	root.Close()
	if err != nil {
		return false, err
	}
	_, err = f.Write(b.data)
	if err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return true, err
	}
	if err = a.detach(b.target, d); err != nil {
		return true, err
	}
	fresh, err := a.mounted(b.target)
	if err != nil {
		return true, err
	}
	if fresh.node != d.node {
		return true, errors.New("Target drive changed")
	}
	got, err := fresh.inspect()
	if err != nil {
		return true, err
	}
	if got != want {
		return true, errors.New("Target copy differs from the source. Restore was not sent.")
	}
	return true, a.detach(b.target, fresh)
}
