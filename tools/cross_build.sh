#!/usr/bin/env bash
# ============================================================================
# cross_build.sh — Cross-compile RFID for CardputerZero (arm64) on a Linux x86
# host and produce an installable .deb, without the macOS-specific setup.
#
# It uses the CardputerZero/launcher monorepo, which provides the SDK
# (M5Stack_Linux_Libs) and the projects/<app> layout that SConstruct expects.
#
# Requirements (Debian/Ubuntu host):
#   sudo apt-get install gcc-aarch64-linux-gnu g++-aarch64-linux-gnu dpkg-dev git python3-pip
#   pip3 install scons parse requests tqdm
#
# Usage:
#   tools/cross_build.sh [work_dir]        (default work_dir: /tmp/cpz-build)
# Output:
#   <work_dir>/launcher/projects/RFID/build/rfid_*_arm64.deb
# ============================================================================
set -euo pipefail

SRC_DIR="$(cd "$(dirname "$0")/.." && pwd)"
WORK="${1:-/tmp/cpz-build}"
LVGL_COMMIT="85aa60d18b3d5e5588d7b247abf90198f07c8a63"   # SDK lvgl_9_5
VERSION="${VERSION:-}"   # empty: use app-builder.json
REVISION="${REVISION:-local1}"

mkdir -p "$WORK"
cd "$WORK"
if [ ! -d launcher ]; then
  git clone --depth 1 https://github.com/CardputerZero/launcher launcher
fi
cd launcher
git submodule update --init --depth 1 SDK

# The SDK downloads LVGL as a GitHub archive zip; some networks block that.
# Fetch the same commit with git instead, into the path the SDK expects.
LVGL_DIR="SDK/github_source/lvgl/lvgl_9_5/lvgl"
if [ ! -d "$LVGL_DIR/src" ]; then
  rm -rf "$LVGL_DIR"
  mkdir -p "$LVGL_DIR"
  git -C "$LVGL_DIR" init -q
  git -C "$LVGL_DIR" remote add origin https://github.com/dianjixz/lvgl
  git -C "$LVGL_DIR" fetch -q --depth 1 origin "$LVGL_COMMIT"
  git -C "$LVGL_DIR" checkout -q FETCH_HEAD
fi

# Current RFID sources (this checkout, including uncommitted changes).
rm -rf projects/RFID
mkdir -p projects/RFID
( cd "$SRC_DIR" && tar --exclude=./.git --exclude=./build --exclude=./dist --exclude=./dist_mfkey -cf - . ) \
  | tar -C projects/RFID -xf -

cd projects/RFID
# CardputerZero=y selects the aarch64 toolchain and the device sysroot
# (static_lib, Raspberry Pi OS / Debian 13 rootfs downloaded by the SDK).
CardputerZero=y CONFIG_REPO_AUTOMATION=y scons -j"$(nproc)"

# Helper tools used by MFKey32v2 / MFKey64.
mkdir -p dist_mfkey
MF=main/tools/mfkey
MF_SRCS="$MF/crapto1/crapto1.c $MF/crapto1/crypto1.c $MF/crapto1/bucketsort.c $MF/util_posix.c"
for tool in mfkey32v2 mfkey64 nested; do
  aarch64-linux-gnu-gcc -O2 -std=gnu99 -I"$MF" -I"$MF/crapto1" "$MF/$tool.c" $MF_SRCS -o "dist_mfkey/$tool"
done

rm -f build/*.deb
if [ -n "$VERSION" ]; then
  python3 tools/package_deb.py --version "$VERSION" --revision "$REVISION"
else
  python3 tools/package_deb.py --revision "$REVISION"
fi
ls -la build/*.deb
