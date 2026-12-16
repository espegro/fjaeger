# Fjaeger TUI

A self-contained terminal controller for the Fjaeger security key over its USB
serial (CDC) console. Pure Go + [bubbletea](https://github.com/charmbracelet/bubbletea);
it builds with a plain `go build` on any Linux — no X11/Wayland dev headers, no
GUI libraries, no sudo. It also works over SSH/tmux and in a framebuffer.

## Build

```bash
cd tui
go build -o fjaeger-tui .     # or: make
./fjaeger-tui                 # interactive TUI
```

Note: `go.bug.st/serial` is pure Go, so the binary is a single file with
no runtime dependencies beyond glibc.

## Usage

- Run `./fjaeger-tui` and select a device with `↑/↓` and `Enter`. Fjaeger
  devices appear first, with their USB serial numbers and port paths.
  Press `r` to rescan, or `Ctrl+R` when the list is empty. If USB details
  are unavailable, select by port path.
- Press `d` in the main menu to close the current connection and pick another
  device. The header shows the active serial number and port. Switching clears
  the previous session from the TUI and leaves the device's lock state unchanged.
  Use **Lock device** before switching if needed.
- Secrets (passphrase, PIN, PUK, disk PIN) are entered in
  masked fields. Destructive actions ask for confirmation (`y/N`).
- **Script / single command:** `./fjaeger-tui /dev/ttyACM0 PROFILE LIST`
  prints the raw reply. Useful for automation and quick checks.

## First setup

On a blank device the TUI offers **Guided setup**. You can also open it from
**Access & setup** to resume later. Enter each new code twice. Each successful
step is saved immediately. Press `Esc` to leave or `Ctrl+S` to skip an optional
step before confirmation.

1. The device passphrase protects your keys. Setup unlocks the device after saving it.
2. The recovery PUK restores access if you lose your passphrase. Keep it separately.
3. The FIDO PIN is used by CTAP2 clients.
4. The disk PIN protects the encrypted drive. First initialization may take
   several minutes. Keep the device connected until it finishes.

Setup skips codes reported as set. Older firmware reports only the PUK, so
the welcome screen may also appear on a configured device without a PUK.
For each unknown code choose `k` to keep it or `n` to create one. If you keep
the passphrase, enter it to unlock the device. After setup, use **Access &
setup → Lock device** before leaving the device unattended.

Backup passwords are chosen per backup. HMAC setup is separate and optional.

## Navigation

Use `↑/↓` to move, `Enter` to open a group or select an action, and `Esc` to go
back. Press `d` to switch devices or `q` to quit from Home or a group.

- **Access & setup** handles locking, unlocking, recovery and code changes.
- **Profiles & keys** contains profiles and credentials. Use `s` to select a
  profile, `e` to rename it and `n` to create one. In either list use `x` to
  delete the selection or `r` to refresh.
- **Encrypted drive** shows drive status and pending writes. Use `u` to unlock,
  `l` to lock, `p` to set the PIN, `b` to unblock, `f` to force lock or
  `x` to format an unlocked drive.
- **Backup & restore** manages encrypted backups, transfers and target setup.
- **HMAC & LUKS** manages [HMAC credentials and policy](../docs/hmac-luks.md).
- **Device settings** includes live status, auto-lock and presence. Use
  `↑/↓` to scroll through detailed status.
- **Maintenance** contains the raw console, reboot and [factory reset](../docs/backup-reset.md).
  Factory reset requires an unlocked device, confirmation and a fresh BOOT
  press and release.

## Transfer between two devices on Linux

Connect both Fjaegers with distinct USB serial numbers. Select the source
first. It needs a device passphrase and disk PIN. Choose the mode under
**Backup & restore** according to what should happen to the target.

| Mode | Target requirements | What happens to the target |
| --- | --- | --- |
| Transfer between devices | Configured passphrase and disk PIN | Replaces credentials and profiles. Preserves disk files, disk PIN and existing FIDO PIN and HMAC policy. |
| [Wipe & transfer](#wipe--transfer) | Blank or unlocked with its existing passphrase | Resets a configured target, initializes a fresh drive and sets new codes. All old target data is lost. |

### Transfer between devices

The wizard uses UDisks2 (`udisksctl`) to mount and unmount both FAT drives.
Close file manager windows and save any existing `FJAEGER.BAK` elsewhere.
Transfer stops if either drive contains a backup.

1. Connect to the **source** in the TUI. Choose **Backup & restore →
   Transfer between devices** and select the **target** by serial number.
   Enter the current passphrase and disk PIN for each device when prompted.
2. Confirm export with `y`. The TUI creates an encrypted backup using a
   random one-time password, reads it into memory and locks the source.
   The firmware removes the temporary file on lock. The TUI switches to the
   target. No backup file is saved on the computer.
3. Follow the target setup prompts. If HMAC is needed, set a missing FIDO
   PIN and confirm HMAC initialization with BOOT. These changes persist
   even if you cancel. The TUI displays both HMAC policies and leaves the
   target policy in place. A legacy source cannot replace an initialized
   HMAC store.
4. Enter and confirm the target's new passphrase and recovery PUK. Each needs
   at least 8 bytes, with no spaces. The console allows 63 bytes in total
   for them after reserving space for the generated backup password.
5. Check the serial numbers before pressing `y` to replace the target keys.
   The TUI copies the encrypted file, remounts the target to verify its
   SHA-256 digest, then unmounts it before restore. It checks the firmware
   reply, profile count, active profile and, when present, HMAC credential
   count. Successful transfer leaves both devices locked.

Disk files, disk keys, disk PINs and FIDO PINs stay local to each device.
Test the restored credentials with the original disconnected. After cancellation
or failure check both lock states. If cleanup failed, close any open files,
unmount the affected drive and lock the device to remove its temporary backup.
Keep it powered until pending writes finish.

### Wipe & transfer

**Save any target files, backups and independent recovery keys elsewhere
first.** The target loses all profiles, credentials, passphrase, PUK, PINs,
HMAC data, settings and disk contents, including any target `FJAEGER.BAK`.
Firmware and OTP remain. See [factory reset](../docs/backup-reset.md#factory-reset).
Leave the devices connected and powered throughout. Close windows and files
on both drives. Linux needs `udisksctl`.

1. Choose **Wipe & transfer (erase target)** on the source and select the
   target by USB serial number. Unlock the source and its disk. A configured
   target must be unlocked with its existing passphrase. Its old disk PIN
   is unnecessary. If older firmware cannot report whether a passphrase
   exists, choose `b` only for a known blank device or `u` to unlock it.
2. Press `y` to export the source. The TUI checks the encrypted backup
   format, keeps the encrypted copy in memory and locks the source before
   offering to erase the target. An existing source backup stops export.
3. Enter and confirm the target's permanent passphrase (8–55 bytes),
   disk PIN and FIDO PIN (4–32 bytes each). Spaces are unsupported.
   On the serial confirmation screen, use `Ctrl+R` in private to reveal
   and securely record the random temporary passphrase in case the device
   loses power during initial setup. Press `Ctrl+R` again to hide it.
4. Check both serial numbers. Type the **target serial number** manually and
   press Enter. A blank target skips reset. For a configured target, press
   and release **BOOT on the target** when prompted within 30 seconds.
   This reset cannot be undone. The TUI checks the reset result, uses the
   temporary passphrase for the first unlock, then immediately installs your
   chosen passphrase. Initializing the drive can take several minutes.
5. For a combined backup, approve HMAC initialization with a separate BOOT
   press. The new target starts with PIN + BOOT. Compare its policy with
   the source before using LUKS. A legacy backup leaves HMAC disabled,
   even if HMAC was enabled before the reset.
6. Enter and confirm a new recovery PUK (at least 8 bytes, up to 63 bytes
   together with the passphrase). Press `y` to copy, verify and restore the
   source keys. Test login with only the target connected before retiring
   the source.

**If interrupted**, check the target's status. Reset and completed setup
steps persist even if you cancel the final restore. If setup stopped during
the first unlock, `Ctrl+R` on that error screen can reveal the temporary
passphrase before you exit. After the new passphrase has been saved, use
it and discard the temporary one. Avoid repeated guesses. When the target
is already configured, you can retry with ordinary transfer. The source
retains its keys throughout.

## Guided restore on Linux

1. Unlock the target device and its encrypted drive. Mount the drive in
   Linux and copy `FJAEGER.BAK` to its root. Keep an independent copy on
   the computer. Locking the drive can remove its temporary copy.
2. Open **Backup & restore → Restore backup from drive**. Check the target
   serial number and detected format. The TUI matches the serial port and
   block device through their common USB parent in sysfs. It reads the mounted
   FAT volume and recognizes legacy v2/v3 and combined v1 backups.
3. For a combined backup, the wizard offers to set a missing FIDO PIN and
   initialize HMAC if needed. On older firmware it uses `HMAC LIST` to check
   whether the PIN is set. Confirm initialization with `y`, then press and
   release BOOT within 30 seconds. These setup changes persist if you cancel.
   Legacy restore requires a target without an initialized HMAC store.
4. Enter the backup password, then enter the new passphrase and PUK twice
   each. Use 8–64 bytes per value without spaces, up to 85 bytes in total
   for the current console protocol. Check the target policy before confirming.
5. Close files and windows on the target drive. Press `y` to replace the
   target credentials. The TUI checks the file again, syncs and unmounts
   the selected drive with `udisksctl` (UDisks2), and sends RESTORE only
   after verifying the unmount. Keep the device connected. If an error occurs,
   check device status and mount the unlocked drive again before retrying.

Only the firmware authenticates and decrypts the backup. The TUI checks
the restore reply and reads back device status. Combined restore locks the
device and retains the target's HMAC policy. A newly initialized target uses
PIN + BOOT. The source policy is absent from the backup. Compare policies
and test login and any LUKS recovery path before retiring the original. See
[backup contents and limitations](../docs/backup-reset.md).

## Device access

The dial-out user needs `dialout` group access:
`sudo usermod -aG dialout $USER`, then log out/in.

## How it talks to the device

Line protocol: send `COMMAND arg\r\n`, the device replies and ends with the
`fjaeger> ` prompt. Commands carry their arguments inline (e.g. `UNLOCK <pass>`),
so the device never enters its interactive secret-entry mode. The echoed copy
of an inline secret is stripped from replies so nothing is shown on screen.
