#!/usr/bin/env bash
# Crack every CPZ-RFID hardnested capture in a directory and print a key table.
#   usage: ./crack_all.sh [dir_with_nonces]   (default: current directory)
# Builds the solver first if needed (./build.sh), then runs it on each
# *.nonces file. Prints one "sector key" line per recovered key and writes
# keys.dic (one key per line, de-duplicated) you can drop into ~/rfid/keys/.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$HERE"

DIR="${1:-.}"
[ -d "$DIR" ] || { echo "no such dir: $DIR" >&2; exit 1; }

if [ ! -x ./solve_bs ] || [ ! -x ./nonces2bs ]; then
  echo "[hn] building solver..."
  ./build.sh
fi

shopt -s nullglob
files=("$DIR"/*.nonces)
if [ ${#files[@]} -eq 0 ]; then
  echo "[hn] no .nonces files in $DIR" >&2
  exit 1
fi

OUT="$DIR/keys.dic"
: > "$OUT.tmp"
echo "[hn] ${#files[@]} capture(s) to crack"
printf '%-8s %-6s %-14s %s\n' "sector" "keyty" "key" "file"
printf '%s\n' "---------------------------------------------"

for nf in "${files[@]}"; do
  uid="$(sed -n 's/^uid=\([0-9A-Fa-f]*\).*/\1/p' "$nf" | head -1)"
  sector="$(sed -n 's/^block=\([0-9]*\).*/\1/p' "$nf" | head -1)"
  keyty="$(sed -n 's/^keytype=\([AB]\).*/\1/p' "$nf" | head -1)"
  [ -n "$uid" ] || { echo "skip (no uid): $nf" >&2; continue; }

  bs="$nf.bs.txt"
  ./nonces2bs "$nf" > "$bs" 2>/dev/null
  # solve_bs prints "Found key: XXXXXXXXXXXX"
  key="$(./solve_bs "$bs" "$uid" 2>/dev/null | sed -n 's/.*Found key: *\([0-9a-fA-F]\{12\}\).*/\1/p' | head -1)"
  rm -f "$bs"
  if [ -n "$key" ]; then
    printf '%-8s %-6s %-14s %s\n' "${sector:-?}" "${keyty:-A}" "$key" "$(basename "$nf")"
    echo "$key" >> "$OUT.tmp"
  else
    printf '%-8s %-6s %-14s %s\n' "${sector:-?}" "${keyty:-A}" "(not found)" "$(basename "$nf")"
  fi
done

if [ -s "$OUT.tmp" ]; then
  sort -u "$OUT.tmp" > "$OUT"
  rm -f "$OUT.tmp"
  echo "[hn] recovered keys written to $OUT (drop into ~/rfid/keys/ on the device)"
else
  rm -f "$OUT.tmp"
  echo "[hn] no keys recovered" >&2
fi
