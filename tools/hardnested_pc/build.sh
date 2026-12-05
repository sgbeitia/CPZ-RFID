#!/usr/bin/env bash
# Build the hardnested key cracker (solve_bs) + the .nonces converter.
#
# WHY A SCRIPT INSTEAD OF A SHIPPED BINARY:
#   The search-space generator is CraptEV1 (Carlo Meijer / "bla"), whose license
#   permits non-commercial use but FORBIDS redistribution. We therefore cannot
#   ship it (or a binary built from it). This script downloads it for you, the
#   same way upstream crypto1_bs does. Everything else here is MIT/GPLv2 and
#   lives in this repo.
#
# Memory note: CraptEV1 reserves ~128 MiB for its candidate lists, so a full
#   run wants >=256 MiB of free RAM. On a 361 MiB device it may fit once the
#   RFID app is closed, otherwise add swap (see README) or run on a PC.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$HERE"

CRAPTO1="$HERE/../../main/tools/mfkey/crapto1"
MFKEY="$HERE/../../main/tools/mfkey"      # provides common.h
CRAPTEV1_DIR="$HERE/craptev1"
CRAPTEV1_BASE="https://raw.githubusercontent.com/vk496/craptev1/master"

if [ ! -d "$CRAPTO1" ]; then
  echo "error: cannot find bundled crapto1 at $CRAPTO1" >&2
  echo "       run this from inside the CPZ-RFID checkout." >&2
  exit 1
fi

# --- fetch CraptEV1 (not redistributable; downloaded, never committed) --------
if [ ! -f "$CRAPTEV1_DIR/craptev1.c" ] || [ ! -f "$CRAPTEV1_DIR/craptev1.h" ]; then
  echo "[hn] Fetching CraptEV1 (non-redistributable; for your personal use)..."
  mkdir -p "$CRAPTEV1_DIR"
  ok=1
  for f in craptev1.c craptev1.h; do
    if ! curl -fsSL -o "$CRAPTEV1_DIR/$f" "$CRAPTEV1_BASE/$f"; then ok=0; fi
  done
  if [ "$ok" -ne 1 ]; then
    echo "[hn] Download failed. Obtain craptev1.c and craptev1.h yourself and" >&2
    echo "     place them in: $CRAPTEV1_DIR" >&2
    echo "     (e.g. craptev1-v1.1 from any MIFARE research mirror)." >&2
    exit 1
  fi
fi

CC="${CC:-gcc}"
ARCH_FLAGS="${ARCH_FLAGS:--march=native}"
echo "[hn] Compiling solve_bs ($CC $ARCH_FLAGS)..."
set -x
"$CC" -std=gnu99 -O3 $ARCH_FLAGS -fcommon \
  solve_bs.c crypto1_bs.c crypto1_bs_crack.c \
  "$CRAPTO1/crapto1.c" "$CRAPTO1/crypto1.c" "$CRAPTO1/bucketsort.c" \
  "$CRAPTEV1_DIR/craptev1.c" \
  -I "$CRAPTEV1_DIR" -I "$CRAPTO1" -I "$MFKEY" \
  -o solve_bs -lpthread -lm -Wl,--allow-multiple-definition
set +x

echo "[hn] Compiling nonces2bs..."
"$CC" -O2 -o nonces2bs nonces2bs.c

echo "[hn] Done:"
echo "     $HERE/solve_bs"
echo "     $HERE/nonces2bs"
echo
echo "Next: ./crack.sh /path/to/hardnested_XXXXXXXX_sNNx.nonces"
