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

Menu covers: status (live), lock/unlock (pass and PUK), set passphrase / CTAP2 PIN /
PUK, auto-lock timeout, backup/restore, reboot / reboot-to-bootsel, and a raw
console. HMAC listing, initialization, policy changes, credential deletion,
presence selection and factory reset are available in the main menu. These
commands can also be used in the raw console. Factory reset requires an unlocked
device, an explicit TUI confirmation and a fresh BOOT press and release. See
the [hmac guide](../docs/hmac-luks.md) and [reset guide](../docs/backup-reset.md).

The main screen shows a live overview of device and drive lock state, profile,
auto-lock and presence settings, and HMAC policy/root/armed state and credential
count. The detailed live status view groups these with recovery and retry-lock
information.

Profiles, Credentials and Disk each open a single, dedicated screen (arrow
up/down navigation where a list is shown):

- **Profiles** — table of profiles with the active one marked. Keys: `s` set
  active, `e` rename, `n` create, `x` erase, `g` refresh.
- **Credentials** — table of credentials in the active profile. Keys: `d`
  delete, `g` refresh.
- **Disk** — live `DISK STATUS`, plus operations. Keys: `g` refresh,
  `u` unlock, `l` lock, `f` force lock, `p` set disk PIN, `b` unblock (PUK),
  `x` format.

Destructive actions ask for confirmation (`y/N`); rename/create and the disk
PIN/PUK/UNLOCK prompts use an inline input field.

## Device access

The dial-out user needs `dialout` group access:
`sudo usermod -aG dialout $USER`, then log out/in.

## How it talks to the device

Line protocol: send `COMMAND arg\r\n`, the device replies and ends with the
`fjaeger> ` prompt. Commands carry their arguments inline (e.g. `UNLOCK <pass>`),
so the device never enters its interactive secret-entry mode. The echoed copy
of an inline secret is stripped from replies so nothing is shown on screen.
