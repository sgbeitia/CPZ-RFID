# Third-party code and licenses — tools/hardnested_pc

This directory assembles a hardnested Crypto-1 key cracker from several
sources with different licenses. Read this before redistributing anything
built here.

## Vendored in this repo

- **crypto1_bs** — `solve_bs.c`, `crypto1_bs.c`, `crypto1_bs.h`,
  `crypto1_bs_crack.c`, `crypto1_bs_crack.h`
  Bitsliced Crypto-1 brute-forcer, Copyright (c) 2015-2016 Aram Verstegen,
  **MIT License**. Taken from the `crypto1_bs` project (the variant that links
  Proxmark3's `crapto1`). `solve_bs.c` carries small local patches (reduced
  nonce buffer, graceful EOF) marked with `CPZ-RFID` comments.

- **nonces2bs.c**, **build.sh**, **crack.sh** — this repo, **MIT**.

- **crapto1** — `../../main/tools/mfkey/crapto1/` (`crapto1.c`, `crypto1.c`,
  `bucketsort.c`, headers), Copyright (C) 2008-2014 bla and Proxmark3
  contributors, **GPLv2-or-later**. Already part of this repository.

Because `crapto1` is GPLv2, any binary you build and then *distribute* from
these sources is a combined GPLv2 work. Building for your own use is
unrestricted.

## NOT shipped here — downloaded by build.sh

- **CraptEV1** — `craptev1.c`, `craptev1.h`, Copyright (c) 2015-2016
  blapost@gmail.com. Its license grants **non-commercial use only** and
  **forbids redistribution and modification**. It is therefore *not* committed
  to this repository. `build.sh` downloads it to `craptev1/` for your personal,
  non-commercial use. Do not redistribute it or binaries built from it.

## Use

Intended for recovering keys to cards **you own or are authorised to test**.
MIFARE Classic is broken; these tools demonstrate that. Follow the law and
your engagement's scope.
