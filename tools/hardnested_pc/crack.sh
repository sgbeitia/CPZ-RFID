#!/usr/bin/env bash
# Crack one sector key from a CPZ-RFID hardnested .nonces capture.
#   usage: ./crack.sh <file.nonces> [uid_hex]
# The UID is read from the file's "uid=" line unless given explicitly.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$HERE"

if [ $# -lt 1 ]; then
  echo "usage: $0 <file.nonces> [uid_hex]" >&2
  exit 1
fi
NF="$1"
[ -f "$NF" ] || { echo "no such file: $NF" >&2; exit 1; }
[ -x ./solve_bs ] || { echo "run ./build.sh first" >&2; exit 1; }

UID_HEX="${2:-}"
if [ -z "$UID_HEX" ]; then
  UID_HEX="$(sed -n 's/^uid=\([0-9A-Fa-f]*\).*/\1/p' "$NF" | head -1)"
fi
[ -n "$UID_HEX" ] || { echo "could not determine uid; pass it as 2nd arg" >&2; exit 1; }

N="$(grep -cE '^[0-9A-Fa-f]+[ \t]+[0-9A-Fa-f]' "$NF" || true)"
echo "[hn] file=$NF uid=$UID_HEX nonces~=$N"
if [ "${N:-0}" -lt 2000 ]; then
  echo "[hn] WARNING: <2000 nonces; the search space may be too large to finish." >&2
fi

BS="$NF.bs.txt"
./nonces2bs "$NF" > "$BS"
echo "[hn] converted -> $BS"
echo "[hn] cracking (this can take minutes on a PC, longer on-device)..."
./solve_bs "$BS" "$UID_HEX"
