# CardputerZero RFID

RFID standalone app for CardputerZero — read, write, dump, emulate, sniff and crack
NFC tags across multiple hardware devices.

---

## Install on CardputerZero

On the device (needs network access):

```bash
curl -fsSL https://raw.githubusercontent.com/sgbeitia/CPZ-RFID/main/release/install.sh | sudo bash
```

The script downloads `release/rfid_0.2.21-1_arm64.deb`, checks its SHA-256,
backs up the currently installed binary to `M5CardputerZero-RFID.orig` and
installs the package. The app appears as **RFID** in APPLaunch.

Manual install: copy `release/rfid_0.2.21-1_arm64.deb` to the device and run
`sudo dpkg -i rfid_0.2.21-1_arm64.deb`.

Revert: `sudo cp /usr/share/APPLaunch/apps/rfid/M5CardputerZero-RFID.orig /usr/share/APPLaunch/apps/rfid/M5CardputerZero-RFID`
(or reinstall the official package from the AppStore).

> **NFC chip-select note.** The base device-tree only exposes SPI0 CS0 (LCD) and
> CS1 (CC1101). The NFC CAP (ST25R3916) is on CS2 (GPIO22), which is added by a
> dedicated, **non-persistent** overlay shipped with the system:
> `/boot/firmware/overlays/spi0-spidev2-gpio22-overlay.dtbo`. It must be loaded
> at runtime after every cold boot for `/dev/spidev0.2` to exist. Since 0.1.6 the
> app loads it automatically when it enumerates SPI devices (same mechanism the
> stock app uses), so the CAP works after a plain reboot with no manual step. If
> you ever need to do it by hand:
> `sudo dtoverlay -d /boot/firmware/overlays spi0-spidev2-gpio22-overlay`.
> Set `NFC_SPI_NO_AUTO_OVERLAY=1` to disable the auto-load. The installer also
> **must not restart APPLaunch** (the `postinst` was fixed accordingly).

---

## Device Feature Matrix

| Device | Interface | Scan | Read / Dump | Write (UID) | Emulate | Sniff | UHF | NDEF | Key Mgmt |
|--------|-----------|:----:|:-----------:|:-----------:|:-------:|:-----:|:---:|:----:|:--------:|
| **PN532Killer** | USB / UART | ✅ | ✅ MFC/NTAG/15693 | ✅ Gen1A/2/3/4 | ✅ HW slot 0-7 | ✅ Both modes | ❌ | ✅ | ✅ |
| **PN532 (standard)** | USB / UART | ✅ | ✅ MFC/NTAG/15693 | ❌ | ❌ | ❌ | ❌ | ✅ | ✅ |
| **PN532 Module** | UART | ✅ | ✅ MFC/NTAG/15693 | ❌ | ❌ | ❌ | ❌ | ❌ | ✅ |
| **M5 NFC Unit** | I²C (0x50) | ✅ | ✅ MFC/NTAG/15693 | ✅ Gen1A/3 | ✅ ISO14443A/B/15693/MFC | ❌ | ❌ | ❌ | ✅ |
| **Grove NFC** | I²C (0x48) | ✅ | ✅ MFC/NTAG/15693/FeliCa | ❌ | ✅ NTAG/MFC1K/15693 | ❌ | ❌ | ❌ | ✅ |
| **M5 NFC CAP** | SPI (spidev) | ✅ | ✅ NTAG/MFU, MFC (key auth + Gen1A) | ✅ Gen1A | ✅ ISO14443A | ❌ | ❌ | ❌ | ✅ |
| **UHF Reader** | USB (1A86:FE1C) | ✅ | ✅ Continuous scan | ❌ | ❌ | ❌ | ✅ | ❌ | ❌ |

> **M5 NFC CAP + MIFARE Classic:** the CAP reader (ST25R3916 over SPI) dumps a
> standard MIFARE Classic via software **crypto1 key authentication**, probing
> the default/known key dictionary plus any keys in the user key list; sectors
> whose key is found are read block by block. If no key authenticates and the
> card is a magic **Gen1A**, it falls back to the magic backdoor. For cards with
> non-default keys, add the keys (key list) or recover them first (MFKey). NTAG/
> MIFARE Ultralight and ISO15693 dump normally on the CAP. Since 0.1.9 a MIFARE
> Classic whose SAK is mis-read as `00` by the reader is still recognised from
> its ATQA (`0x0002` = 4K, `0x0004` = 1K), so the crypto1 path and the correct
> sector count (40 for 4K) are used even when the SAK is unreliable.
>
> **M5 NFC CAP + MFKey sniffing (since 0.1.9):** the CAP can now run the
> **MFKey32v2** nonce-collection sniffer. The ST25R3916 is put into NFC-A
> card-emulation (passive target) mode so a MIFARE Classic reader authenticates
> against the emulated card; the reader's weak-nonce auth exchange is captured
> and cracked offline with `mfkey32v2`. The no-card MFKey32v2 flow is supported
> on the CAP (as on the NFC Unit). Classic sniff-based MFKey64 (replaying a
> genuine reader↔card exchange) still needs a PN532Killer, because a single
> ST25R3916 cannot passively eavesdrop that exchange.
>
> **M5 NFC CAP + nested attack (since 0.2.0):** the CAP's card-present slot now
> runs an **active nested crypto1 attack** — the single-device equivalent of
> MFKey64's goal. Given one key the card already accepts (default dictionary or
> your key list) as an anchor, the CAP authenticates to the known sector and
> drives *nested* authentications against the remaining sectors; each target
> answers with its nonce encrypted under its own key, which the on-device
> collector plus the `nested` solver turn back into the sector key (confirmed by
> a real authentication). No PN532Killer and no sniffing required — only the CAP
> and a card with at least one known key. PRNG timing on the CAP is calibrated
> against the known sector and absorbed by a search window; weak-PRNG cards are
> the primary target.
>
> **M5 NFC CAP RX front-end fix (0.2.1):** the ST25R3916 reader bring-up now uses
> the full-gain receiver + correlator configuration (RX_CONF3/4 = 0, correlator
> and 106 kbps over/undershoot shaping, ANT_TUNE A/B = 0x82) that hardware-proven
> ST25R3916 stacks use, instead of the earlier gain-reduced setup that could fail
> to demodulate a card's load modulation. This affects every crypto1 path on the
> CAP (dump, nested, sniffer reader re-init): if authentication previously
> returned nothing, update to 0.2.1 and retry.

## Supported Protocols & Operations

| Protocol | R/W | Dump | Emulate | UID Change | Notes |
|----------|:---:|:----:|:-------:|:----------:|-------|
| **MIFARE Classic 1K / 4K** | ✅ | ✅ | ✅ | ✅ (Gen1A/2/3/4) | Full sector read with key auth, emulation, magic card UID change |
| **NTAG213 / 215 / 216** | ✅ | ✅ | ✅ | ❌ | NDEF read/write, emulation |
| **MIFARE Ultralight** | ✅ | ✅ | ❌ | ❌ | Read/write full memory pages |
| **ISO 15693** | ✅ | ✅ | ✅ | ❌ | Tag-it, I-Code SLI, ST LRI |
| **FeliCa** | ✅ (GroveNFC) | ❌ | ❌ | ❌ | Limited to Grove NFC reader |
| **DESFire** | ❌ | ❌ | ❌ | ❌ | Detected but not read |
| **UHF RFID (EPC C1G2)** | ✅ | ✅ Continuous | ❌ | ❌ | Read once or continuous, CSV export |

---

## UI — 4-Tab Workflow

### Read Tab
- **Scan tags** — detect ISO14443A (MFC/NTAG/MFU), ISO15693, UHF in field
- **Dump** — read all memory blocks (sector-level for MFC with key auth)
- **Save** — persist scanned dump to local storage
- **Hex log** — Ctrl+L toggles full TX/RX frame log overlay
- **Auto-detect** card type and display ATQA/SAK/UID

### Saved Tab
- Browse saved dumps, rename, edit raw hex
- Upload dump to emulator slot (PN532Killer HW slots 0-7)
- Export / delete records

### Emulator Tab
- **PN532Killer HW Emulation** — up to 8 slots, ISO14443A / ISO15693 / MIFARE Classic
- **Grove NFC Tag Emulation** — NTAG213/215/216, MFC1K, China2, ISO15693 via I²C register protocol
- **NFC Unit (ST25R3916B) Emulation** — ISO14443A / ISO14443B / ISO15693 / MIFARE Classic with slot profile
- **M5 NFC CAP (ST25R3916) Emulation** — ISO14443A listener (REQA → anticollision → UID response)
- **NDEF URL Emulation** — PN532-only: broadcast a custom NDEF URI/URL
- **UID Changer** — rewrite block 0 of Gen1A / Gen2 (CUID) / Gen3 / Gen4 magic cards
- **Dump from emulator** — read back emulated slot content as hex lines
- **Profile switcher** — toggle protocol/slot and auto-reprobe

### Tools Tab
| Tool | Description |
|------|-------------|
| **MIFARE Keys** | Manage key dictionary: add/edit/disable default keys, import `.dic` files, load `.mfd` keys from dumps |
| **UID Changer** | Change UID on magic cards: detect Gen1A/Gen2(CUID)/Gen3/Gen4, write block 0 with custom UID |
| **MFKey32v2** | Sniff MIFARE Classic authentication + crack keys via PN532Killer (no tag required) |
| **MFKey64** | Sniff MIFARE Classic authentication + crack keys via PN532Killer (tag required for non-UID) |

## Attack / Cracking Methods

| Method | Description | Supported On |
|--------|-------------|--------------|
| **Default Keys** | Try known default keys from key dictionary to authenticate sectors | PN532, PN532Killer, NFC Unit, Grove NFC |
| **Basic Auth Read** | Least-privilege: try keys only from selected dumps | PN532, PN532Killer |
| **Darkside** | MFC authentication attack (for unknown keys) | PN532Killer |
| **Hardnested** | Brute-force nested authentication attack | PN532Killer |
| **MFKey32v2** | Offline key recovery from sniffed nonces | PN532Killer + crapto1 |
| **MFKey64** | Offline key recovery from sniffed nonces (tag present) | PN532Killer + crapto1 |
| **UHF Continuous Scan** | Poll UHF tags at interval, table view with RSSI/count/antenna | UHF Reader |

---

## Data Storage

| Path | Contents |
|------|----------|
| `~/rfid/dumps/` | Saved tag dumps (JSON, raw hex blocks) |
| `~/rfid/mifare_keys.json` | MIFARE key dictionary (A/B keys per sector) |
| `~/rfid/emulator_config.json` | Emulator slot config (data per slot) |
| `~/rfid/uart_config.json` | UART port settings (device path, baud) |
| `~/rfid/last_transport.json` | Last connected endpoint (reconnect on restart) |
| `~/rfid/nfc_data/logs/` | Daily hex TX/RX log files |
| Override via env: `M5CZ_NFC_ROOT_DIR`, `M5CZ_NFC_RECORDS_DIR` | Custom storage paths |

---

## Project Layout

```
main/
├── src/main.cpp                       # App entry, LVGL init, evdev keyboard
├── ui/components/
│   ├── nfc/
│   │   ├── nfc_models.hpp              # Enums (Protocol, Transport, DeviceKind, AttackMethod)
│   │   ├── nfc_transport.hpp           # Serial / I²C / SPI transport abstraction
│   │   ├── nfc_protocol.hpp            # PN532 frame codec, Pn532KillerClient, detect_device()
│   │   ├── nfc_i2c_device.hpp          # Grove NFC / NFC Unit I²C driver (ST25R3916B)
│   │   ├── nfc_spi_device.hpp          # M5 NFC CAP SPI driver (ST25R3916)
│   │   ├── nfc_device_service.hpp      # Main service: connect/scan/dump/emulate/crack/UHF
│   │   ├── nfc_storage.hpp             # JSON dump/key/emulator config persistence
│   │   └── nfc_hex_logger.hpp          # Ring-buffer hex TX/RX logger + daily file writer
│   ├── page_app/ui_app_nfc.hpp         # LVGL UI: 4-tab layout, modals, event handlers
│   └── ui_app_page.hpp                 # Base page class (menu integration)
├── hal/
│   ├── hal_paths.h / hal_paths_rfid.c  # APPLaunch data directory resolution
│   └── hal_settings.h / hal_settings_rfid.c  # Runtime settings persistence
├── tools/
│   ├── mfkey/                          # crapto1 + mfkey32v2 / mfkey64 source
│   └── nfc_device_service.hpp          # Standalone copy for mfkey cross-build
applications/rfid.desktop               # APPLaunch launcher entry
tools/package_deb.py                     # Debian package builder
```

## Build

```bash
cd projects/RFID
scons -j4
```

Output:

- `dist/M5CardputerZero-RFID` — main app binary
- `dist_mfkey/mfkey32v2`, `dist_mfkey/mfkey64` — helper tools

### Cross-build on Linux (x86_64 → arm64)

`tools/cross_build.sh [work_dir]` clones the `CardputerZero/launcher` monorepo
(SDK + `projects/` layout), copies this checkout into `projects/RFID`, builds
with the aarch64 toolchain against the device sysroot, compiles the
`mfkey32v2`/`mfkey64` helpers and produces `build/rfid_*_arm64.deb`.

## Package as .deb

```bash
cd projects/RFID
python3 tools/package_deb.py --maintainer "yourname <you@example.com>"
```

Output: `build/rfid_0.1-m5stack1_arm64.deb`

Install:

```bash
scp build/rfid_0.1-m5stack1_arm64.deb pi@<device-ip>:/tmp/
ssh pi@<device-ip> "echo pi | sudo -S dpkg -i /tmp/rfid_0.1-m5stack1_arm64.deb"
```

## APPLaunch Integration

- Desktop entry: `applications/rfid.desktop`
- Binary: `/usr/share/APPLaunch/apps/rfid/M5CardputerZero-RFID`
- Helper tools: `/usr/share/APPLaunch/apps/rfid/bin/`

## M5 NFC CAP on a shared SPI bus (CC1101 combo CAPs)

The ST25R3916 of the M5 NFC CAP is expected on `/dev/spidev0.2`. Other chip
selects on the same bus may belong to another chip, e.g. the CC1101 sub-GHz
radio of a combo CAP. To avoid reconfiguring that chip by mistake:

- When `/dev/spidev0.2` exists, only that node is offered as an NFC endpoint.
- The probe reads `IC_IDENTITY` first and only writes ST25R3916 registers once
  the chip has been identified (blind init is only tried on `spidev0.2`).
- On `spidev0.2` the official Cap CC1101 power-up is used (as in
  `CardputerZero/Cap-CC1101-NFC`): `ext_usb_gpio_fun`=0 (HAT P0/P1 → GPIO26/23),
  **GPIO26 = POWER_EN driven high and never low** (it is the Cap 3.3 V rail; the
  Cap shares SPI with the LCD, cutting it can freeze the screen),
  `ext_5v_out`=1, 150 ms settle, identity retries, ST errata frame and
  IO_CONF1/2 = 0x07/0x3C. `NFC_SPI_LEGACY_POWER=1` restores the old sequence.
  Writing the LED-class controls needs root (run the app with sudo if needed).
- Legacy RST/BSS/IRQ GPIO handling (26/22/23) only applies with `NFC_SPI_LEGACY_POWER=1`
  or on other spidev nodes.
- The 5VOUT polarity "auto-flip" (which briefly removed CAP power) is off.
- The CAP connect runs in a background thread, so the UI and ESC-to-exit stay
  responsive.

Environment overrides (all optional):

| Variable | Default | Effect |
|----------|---------|--------|
| `NFC_SPI_LIST_ALL=1` | off | List every `/dev/spidev*` node, not only `spidev0.2` |
| `NFC_SPI_BLIND_PROBE_INIT=1` | off | Allow the blind SET_DEFAULT/IO_CONF2 probe on other spidev nodes |
| `NFC_SPI_CTRL_ENABLE=1` | only `spidev0.2` | Claim RST/BSS/IRQ GPIOs |
| `NFC_SPI_LORA_COMPAT_PROFILE=1` | off | Legacy manual-BSS (SPI_NO_CS) profile on non-`spidev0.2` nodes |
| `NFC_SPI_5VOUT_AUTO_FLIP=1` | off | Legacy 5VOUT polarity auto-flip when no PI4IO is found |
| `NFC_SPI_ECHO_TEST=1` | only `spidev0.2` | Run the MOSI/MISO echo diagnostic on failure |

If the APPLaunch launcher's own NFC code holds the ST25R3916 control lines
(GPIO23 IRQ / GPIO26 RST, consumer `applaunch-nfc-*` in `gpioinfo`), the app
cannot pulse the reset line; the connect error and log now name the owner.

Raw SPI register polling (FIFO waits, listener loop) is no longer written to
the hex log; log files are kept open and capped at 16 MB per day and mode.

## Notes

- NFC storage and key files are persisted under `~/rfid/` (or `hal_path_data_dir()`).
- For deployment from APPLaunch, compose binary with mfkey tools via SKIP_BUILD=1.
- Hex logging auto-rotates daily under `~/rfid/nfc_data/logs/`.
