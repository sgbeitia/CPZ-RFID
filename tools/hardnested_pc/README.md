# Hardnested key recovery (PC/offline)

Recovers a MIFARE Classic sector key from a **hardened** card — one whose
nonces are truly random (no weak PRNG, no Fudan backdoor), so the on-device
`nested` attack can't crack it. The CardputerZero **collects** the nonces; the
heavy solving runs here, from the saved file.

This is the ciphertext-only "hardnested" attack
([Meijer & Verdult, CCS 2015](http://www.cs.ru.nl/~rverdult/Ciphertext-only_Cryptanalysis_on_Hardened_Mifare_Classic_Cards-CCS_2015.pdf)),
using Aram Verstegen's bitsliced Crypto-1 cracker + Carlo Meijer's CraptEV1 for
the search space.

## Pipeline

```
device: Nested attack on a hardened card
   └─ detects "static/hardened", collects ~10000 nonces
   └─ saves  ~/rfid/dumps/hardnested_<uid>_s<NN><A|B>.nonces
PC:  build.sh   (one time)  → solve_bs + nonces2bs
     crack.sh file.nonces   → Found key: XXXXXXXXXXXX
```

Each run recovers **one** sector key. Load it as a known key on the device and
repeat the Nested attack for the next unknown sector (hardnested solves one key
at a time, by design).

## Requirements

- Linux (or WSL/macOS) with `gcc`, `make`-less is fine, `curl`, `pthread`.
- **RAM: ≥256 MiB free.** CraptEV1 reserves ~128 MiB for its candidate lists.
- A few minutes per key on a modern PC (AVX). More on weak CPUs.

## Build (run once)

```bash
cd tools/hardnested_pc
./build.sh
```

`build.sh` downloads CraptEV1 (it is **not redistributable**, so it cannot be
shipped in this repo — the script fetches it for your personal use, exactly as
upstream crypto1_bs does), then compiles `solve_bs` and `nonces2bs` against the
GPLv2 `crapto1` already in this repo.

If the download fails, obtain `craptev1.c` and `craptev1.h` yourself and drop
them in `tools/hardnested_pc/craptev1/`, then re-run `./build.sh`.

## Crack

Copy the `.nonces` file off the device (e.g. `scp trx@device:~/rfid/dumps/hardnested_*.nonces .`),
then:

```bash
./crack.sh hardnested_064cb89b_s02A.nonces
```

It reads the UID from the file, converts it, and prints `Found key: ...` on
success. Collect **≥10000** nonces: fewer (4–6k) often ends in
`No solution found` because CraptEV1 can't predict the sum property reliably.

## Running on the CardputerZero itself (optional)

The device has NEON + 4 cores, so the cracker *runs*, but CraptEV1's ~128 MiB
peak is tight against ~112 MiB free. Close the RFID app first, and add swap:

```bash
sudo fallocate -l 512M /swapfile && sudo chmod 600 /swapfile
sudo mkswap /swapfile && sudo swapon /swapfile
CC=gcc ./build.sh && ./crack.sh ~/rfid/dumps/hardnested_*.nonces
sudo swapoff /swapfile && sudo rm /swapfile    # when done
```

A PC is faster and simpler; use the device only if you have no other machine.

## Files

| file | license | role |
|------|---------|------|
| `solve_bs.c`, `crypto1_bs*.c/.h` | MIT (A. Verstegen) | bitsliced Crypto-1 cracker (vendored; `solve_bs.c` lightly patched — see comments) |
| `nonces2bs.c` | MIT (this repo) | `.nonces` → solve_bs text format |
| `build.sh`, `crack.sh` | MIT (this repo) | build / run helpers |
| `crapto1/` (`../../main/tools/mfkey/crapto1`) | GPLv2 | Crypto-1 primitives |
| `craptev1/` | **downloaded, non-redistributable** | search-space generator |

See `NOTICE.md`.
