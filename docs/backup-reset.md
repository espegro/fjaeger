# Backup, restore and factory reset

## What the backup contains

`BACKUP <password>` writes an encrypted `FJAEGER.BAK` containing the credential
master key, profile and ordinary credential data, and the separate hmac root
and credentials when initialized. It is **not a disk backup**: it does not
contain the USB drive's files, its disk encryption key, or the CTAP2 PIN. Copy
important drive files separately. Keep backups and their passwords secure;
deleting a credential from the device does not delete its backup copies.

Unlock the device and disk, then run `BACKUP <password>`. Copy `FJAEGER.BAK`
to a secure location before locking: the device deletes that temporary file
when the drive locks. A new `BACKUP` erases the previous temporary file
before writing its replacement. Keep an external copy in case the write fails.
If the file chain is damaged, lock cleanup can remain pending. Forcing a lock
discards pending writes and may leave the backup on the encrypted disk.

If the host does not show the file, flush and unmount the
volume and remount it while the drive remains unlocked. Do not format the drive.
Avoid logging commands containing passwords.

To restore, prepare and unlock the target device and its disk, copy the backup
onto the drive as `FJAEGER.BAK`, flush host writes, then run
`RESTORE <backup-password> <new-passphrase> <new-puk>`. The restore replaces
credential/profile material and sets the new device passphrase and PUK; it does
not restore disk files, disk key, or CTAP2 PIN. A combined hmac backup requires
the target hmac store to have been initialized in the same root protection mode
(currently development mode). Set its FIDO PIN and use `HMAC init` with BOOT
first. The device locks after combined restore. Legacy backups have different
compatibility restrictions. This workflow was tested on one development board,
not on replacement hardware; verify recovery before relying on it.

## Copying between two devices

The [Linux TUI](../tui/README.md#transfer-between-two-devices-on-linux)
can transfer directly between attached devices. Ordinary transfer keeps the
target drive and existing PINs. [Wipe & transfer](../tui/README.md#wipe--transfer)
also accepts a blank target. Update the target firmware first. After unlock
and automatic export the TUI asks for all four new codes and the last six
characters of the target serial (full serial on collision). One physical
BOOT press on the target approves setup. A configured target is erased.
Save target files and independent recovery keys before starting.

The TUI probes with `TRANSFER` and expects `OK transfer v1`. The firmware
binds approval to one request with a fixed mode (blank or reset), passphrase,
FIDO PIN and optional development HMAC initialization with PIN + BOOT.
No subsequent command inherits BOOT approval. The TUI then initializes the
disk and runs restore automatically. Interrupting this process after approval
cannot recover erased data. Ordinary HMAC changes still require BOOT.

## Factory reset

Before reset, copy the backup and disk files elsewhere and verify access to any
LUKS recovery keys. A backup cannot recover the old disk encryption key.

1. Unlock Fjaeger with its existing passphrase.
2. Send `FACTORY RESET YES`, or choose factory reset in the TUI and confirm.
3. When prompted, **press and release BOOT within 30 seconds**. A stale press
   does not count; cancellation, disconnect or locking interrupts confirmation.
4. Wait for the completion message. The device is now unconfigured and locked;
   use the [setup guide](getting-started.md) to configure it again.

Reset erases credentials, profiles, passphrase, PINs, PUK, hmac material,
configuration and disk encryption key. The encrypted disk data region remains
in flash but is inaccessible without the erased key. Firmware, OTP and external
backups are untouched. This is not a physical erase of all flash. Five wrong
PUK attempts also trigger a wipe. `RESET` only reboots; `RESET BOOTSEL` enters
the bootloader. `scripts/reflash_wipe.sh` erases the whole flash before
reflashing and is a separate, destructive operation.
