package main

import "strings"

type section struct {
	title, hint string
	items       []act
	keys        string // optional single-key shortcuts in item order
}

func command(label, line string, confirm bool, fields ...fieldDef) act {
	return act{kind: kCmd, label: label, fields: fields, askYes: confirm, build: func(v []string) string {
		if len(v) == 0 {
			return line
		}
		return line + " " + strings.Join(v, " ")
	}}
}

func setCode(label string, step setupStep) act {
	a := command(label, step.command, false, fieldDef{step.name, true}, fieldDef{"Confirm value", true})
	a.code = &step
	return a
}

var sections = []section{
	{title: "Access & setup", hint: "Unlock, lock, passphrase, PUK and FIDO PIN", items: []act{
		command("Unlock device", "UNLOCK", false, fieldDef{"Passphrase", true}),
		command("Lock device", "LOCK", false),
		{kind: kSetup, label: "Guided setup"},
		command("Unlock with recovery PUK", "UNLOCKPUK", false, fieldDef{"Recovery PUK", true}),
		setCode("Set or change passphrase", setupSteps[0]),
		setCode("Set or change recovery PUK", setupSteps[1]),
		setCode("Set or change FIDO PIN", setupSteps[2]),
	}},
	{title: "Profiles & keys", hint: "Manage profiles and credentials", items: []act{
		{kind: kProfiles, label: "Profiles"},
		{kind: kCreds, label: "Credentials in active profile"},
	}},
	{title: "Encrypted drive", hint: "Mount, lock, disk PIN and format", keys: "ulpbfx", items: []act{
		command("Unlock drive", "DISK UNLOCK", false, fieldDef{"Disk PIN", true}),
		command("Lock drive", "DISK LOCK", false),
		setCode("Set or change disk PIN", setupSteps[3]),
		command("Unblock disk PIN", "DISK UNBLOCK", false, fieldDef{"Recovery PUK", true}),
		command("Force lock and discard pending writes", "DISK LOCK FORCE YES", true),
		command("Format drive and erase all files", "DISK FORMAT YES", true),
	}},
	{title: "Backup & restore", hint: "Save, restore or transfer to another device", items: []act{
		command("Save backup to drive", "BACKUP", false, fieldDef{"Backup password", true}),
		{kind: kRestore, label: "Restore backup from drive"},
		{kind: kTransfer, label: "Transfer between devices"},
		{kind: kWipeTransfer, label: "Wipe & transfer (erase target)"},
	}},
	{title: "HMAC & LUKS", hint: "Credentials and authorization policy", items: []act{
		command("List credentials", "HMAC LIST", false),
		command("Initialize HMAC storage", "HMAC init", true),
		command("Require PIN and BOOT", "HMAC pin-button", true),
		command("Require PIN only", "HMAC pin", true),
		command("Automatic access without PIN", "HMAC auto", true),
		command("Arm with BOOT", "HMAC armed", true),
		command("Delete HMAC credential", "HMAC DELETE", true, fieldDef{"32-character hex credential ID", false}),
	}},
	{title: "Device settings", hint: "Live status, auto-lock and presence", items: []act{
		{kind: kStatus, label: "Live status"},
		command("Auto-lock timeout", "TIMEOUT", false, fieldDef{"Seconds (0 = off)", false}),
		command("Require BOOT for presence", "PRESENCE button", true),
		command("Automatic presence (hold BOOT)", "PRESENCE auto", true),
	}},
	{title: "Maintenance", hint: "Console, reboot and factory reset", items: []act{
		{kind: kConsole, label: "Raw console"},
		{kind: kReset, label: "Reboot device", build: func([]string) string { return "RESET" }},
		{kind: kReset, label: "Reboot to USB bootloader", build: func([]string) string { return "RESET BOOTSEL" }},
		command("FACTORY RESET (erase keys)", "FACTORY RESET YES", true),
	}},
}
