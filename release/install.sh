#!/usr/bin/env bash
# Install the RFID app (CardputerZero, arm64) from this repository.
# Usage on the device:
#   curl -fsSL https://raw.githubusercontent.com/sgbeitia/CPZ-RFID/main/release/install.sh | sudo bash
#
# NOTE: this build's postinst intentionally does NOT restart APPLaunch.
# /dev/spidev0.2 (the ST25R3916 NFC chip-select) is set up by APPLaunch at boot;
# restarting the launcher from the installer would tear it down until the next
# reboot and the CAP would fail with "ST25R3916 not found". The new binary is
# picked up the next time the app is launched.
set -euo pipefail

VERSION="0.2.19-1"
BASE="https://raw.githubusercontent.com/sgbeitia/CPZ-RFID/main/release"
DEB="rfid_${VERSION}_arm64.deb"
APP_BIN="/usr/share/APPLaunch/apps/rfid/M5CardputerZero-RFID"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

if [ "$(id -u)" -ne 0 ]; then
  echo "Run as root (sudo)." >&2
  exit 1
fi
if [ "$(dpkg --print-architecture)" != "arm64" ]; then
  echo "This package is for arm64 (CardputerZero)." >&2
  exit 1
fi

echo "[rfid] Downloading ${DEB}..."
curl -fsSL -o "$TMP/$DEB" "$BASE/$DEB"
curl -fsSL -o "$TMP/$DEB.sha256" "$BASE/$DEB.sha256"
( cd "$TMP" && sha256sum -c "$DEB.sha256" )

# Keep a copy of the currently installed binary (official build) once.
if [ -f "$APP_BIN" ] && [ ! -f "$APP_BIN.orig" ]; then
  cp -p "$APP_BIN" "$APP_BIN.orig"
  echo "[rfid] Backed up current binary to $APP_BIN.orig"
fi

# Close a running RFID instance so the binary can be replaced (this does NOT
# touch APPLaunch, so /dev/spidev0.2 stays up).
pkill -f "$APP_BIN" 2>/dev/null || true

dpkg -i "$TMP/$DEB"
echo "[rfid] Installed $(dpkg-query -W -f='${Package} ${Version}' rfid). Open RFID from APPLaunch."
echo "[rfid] NFC chip-select check: ls -l /dev/spidev0.2 (should still be present)."
echo "[rfid] To revert: sudo cp $APP_BIN.orig $APP_BIN"
