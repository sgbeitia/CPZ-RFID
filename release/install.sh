#!/usr/bin/env bash
# Install the RFID app (CardputerZero, arm64) from this repository.
# Usage on the device:
#   curl -fsSL https://raw.githubusercontent.com/sgbeitia/CPZ-RFID/main/release/install.sh | sudo bash
#
# IMPORTANT: this does NOT run `dpkg -i`. The official M5 "rfid" package ships
# a system component that creates /dev/spidev0.2 (the ST25R3916 NFC chip-select)
# at boot. Reinstalling the package with the same name would make dpkg drop that
# component and /dev/spidev0.2 would disappear, so the NFC CAP could no longer be
# opened. Instead we keep the official package in place and overlay ONLY our own
# files (binary + helper tools + default configs) on top of it. The official
# package — and its spidev0.2 setup — stays registered and untouched.
set -euo pipefail

VERSION="0.1.4-1"
BASE="https://raw.githubusercontent.com/sgbeitia/CPZ-RFID/main/release"
DEB="rfid_${VERSION}_arm64.deb"
APP_DIR="/usr/share/APPLaunch/apps/rfid"
APP_BIN="$APP_DIR/M5CardputerZero-RFID"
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

# The official RFID app must already be installed (from the M5 AppStore). It
# provides the /dev/spidev0.2 system component we must not remove.
if [ ! -d "$APP_DIR" ]; then
  echo "[rfid] The official RFID app is not installed at $APP_DIR." >&2
  echo "[rfid] Install it from the M5 AppStore first, then re-run this script." >&2
  echo "[rfid] (That package creates /dev/spidev0.2 for the NFC CAP; this script" >&2
  echo "[rfid]  only swaps in the updated binary and must not replace it.)" >&2
  exit 1
fi

echo "[rfid] Downloading ${DEB}..."
curl -fsSL -o "$TMP/$DEB" "$BASE/$DEB"
curl -fsSL -o "$TMP/$DEB.sha256" "$BASE/$DEB.sha256"
( cd "$TMP" && sha256sum -c "$DEB.sha256" )

# Extract the package contents without registering/replacing it in dpkg.
dpkg-deb -x "$TMP/$DEB" "$TMP/x"
SRC="$TMP/x/usr/share/APPLaunch/apps/rfid"
if [ ! -f "$SRC/M5CardputerZero-RFID" ]; then
  echo "[rfid] Unexpected package layout; aborting." >&2
  exit 1
fi

# Keep a copy of the currently installed (official) binary once, so you can revert.
if [ -f "$APP_BIN" ] && [ ! -f "$APP_BIN.orig" ]; then
  cp -p "$APP_BIN" "$APP_BIN.orig"
  echo "[rfid] Backed up current binary to $APP_BIN.orig"
fi

# Close a running RFID instance so the binary can be replaced.
pkill -f "$APP_BIN" 2>/dev/null || true

# Overlay only our files on top of the official install.
install -m 0755 "$SRC/M5CardputerZero-RFID" "$APP_BIN"
echo "[rfid] Updated binary."

if [ -d "$SRC/bin" ]; then
  mkdir -p "$APP_DIR/bin"
  for t in "$SRC/bin"/*; do
    [ -f "$t" ] && install -m 0755 "$t" "$APP_DIR/bin/$(basename "$t")"
  done
  echo "[rfid] Updated helper tools (mfkey32v2 / mfkey64)."
fi

# Copy bundled default configs/keys only if missing (do not clobber user data).
if [ -d "$SRC/config" ]; then
  cp -rn "$SRC/config" "$APP_DIR/" 2>/dev/null || true
fi

# Restart APPLaunch so it picks up the new binary (does not touch spidev0.2).
if [ -f "/lib/systemd/system/APPLaunch.service" ] || systemctl list-unit-files 2>/dev/null | grep -q '^APPLaunch.service'; then
  systemctl restart APPLaunch.service 2>/dev/null || true
fi

echo "[rfid] Done. Binary is now $VERSION (official package left in place)."
echo "[rfid] Verify the NFC chip-select is present: ls -l /dev/spidev0.2"
echo "[rfid] To revert the binary: sudo cp $APP_BIN.orig $APP_BIN && sudo systemctl restart APPLaunch.service"
