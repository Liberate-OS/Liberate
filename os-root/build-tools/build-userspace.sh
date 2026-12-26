#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LD_SCRIPT="$ROOT_DIR/userspace/user-app.ld"
SEP=$'\x1f'

build_one_arch() {
  local arch="$1"
  local target=""
  local flags=""
  case "$arch" in
    x86_64)
      target="x86_64-unknown-none"
      flags="-Clink-arg=-T${LD_SCRIPT}${SEP}-Clink-arg=-zmax-page-size=4096${SEP}-Crelocation-model=static${SEP}-Cno-redzone=y${SEP}-Ctarget-feature=-sse,-sse2"
      ;;
    aarch64)
      target="aarch64-unknown-none-softfloat"
      flags="-Clink-arg=-T${LD_SCRIPT}${SEP}-Clink-arg=-zmax-page-size=4096${SEP}-Crelocation-model=static"
      ;;
    riscv64)
      target="riscv64imac-unknown-none-elf"
      flags="-Clink-arg=-T${LD_SCRIPT}${SEP}-Clink-arg=-zmax-page-size=4096${SEP}-Crelocation-model=static${SEP}-Ccode-model=medium"
      ;;
    riscv32)
      target="riscv32imac-unknown-none-elf"
      flags="-Clink-arg=-T${LD_SCRIPT}${SEP}-Clink-arg=-zmax-page-size=4096${SEP}-Crelocation-model=static${SEP}-Ccode-model=medium"
      ;;
    loongarch64)
      target="loongarch64-unknown-none-softfloat"
      flags="-Clink-arg=-T${LD_SCRIPT}${SEP}-Clink-arg=-zmax-page-size=4096${SEP}-Crelocation-model=static${SEP}-Ccode-model=medium"
      ;;
    s390x)
      target="s390x-unknown-none-softfloat"
      flags="-Clink-arg=-T${LD_SCRIPT}${SEP}-Clink-arg=-zmax-page-size=4096${SEP}-Crelocation-model=static"
      ;;
    hexagon)
      target="hexagon-unknown-none-elf"
      flags="-Clink-arg=-T${LD_SCRIPT}${SEP}-Clink-arg=-zmax-page-size=4096${SEP}-Crelocation-model=static"
      ;;
    *)
      echo "Unsupported arch: $arch" >&2
      exit 1
      ;;
  esac

  (
    cd "$ROOT_DIR/userspace"
    if [[ "$arch" == "s390x" || "$arch" == "hexagon" ]]; then
      CARGO_ENCODED_RUSTFLAGS="$flags" cargo build -Z build-std=core,alloc --release -p calc-pad -p net-pulse -p note-pad -p vfsd -p netd -p gpud -p kmsd --target "$target"
    else
      CARGO_ENCODED_RUSTFLAGS="$flags" cargo build --release -p calc-pad -p net-pulse -p note-pad -p vfsd -p netd -p gpud -p kmsd --target "$target"
    fi
  )

  mkdir -p "$ROOT_DIR/build/pkgs/$arch"
  python3 "$ROOT_DIR/build-tools/pack-lbp.py" \
    --arch "$arch" \
    --id "ext.calcpad" \
    --version "1.0.0" \
    --bin-name "calc-pad.elf" \
    --name-en "CalcPad SDK" \
    --name-zh "計算繪圖板" \
    --elf "$ROOT_DIR/userspace/target/$target/release/calc-pad" \
    --out "$ROOT_DIR/build/pkgs/$arch/calc-pad.lbp"

  python3 "$ROOT_DIR/build-tools/pack-lbp.py" \
    --arch "$arch" \
    --id "ext.netpulse" \
    --version "1.0.0" \
    --bin-name "net-pulse.elf" \
    --name-en "NetPulse Monitor" \
    --name-zh "網路脈搏監測" \
    --elf "$ROOT_DIR/userspace/target/$target/release/net-pulse" \
    --out "$ROOT_DIR/build/pkgs/$arch/net-pulse.lbp"

  python3 "$ROOT_DIR/build-tools/pack-lbp.py" \
    --arch "$arch" \
    --id "ext.notepad" \
    --version "1.0.0" \
    --bin-name "note-pad.elf" \
    --name-en "NotePad SDK" \
    --name-zh "記事本" \
    --elf "$ROOT_DIR/userspace/target/$target/release/note-pad" \
    --out "$ROOT_DIR/build/pkgs/$arch/note-pad.lbp"

  python3 "$ROOT_DIR/build-tools/pack-lbp.py" \
    --arch "$arch" \
    --id "sys.vfsd" \
    --version "1.0.0" \
    --bin-name "vfsd.elf" \
    --name-en "Liberate VFS Daemon" \
    --name-zh "VFS 檔案系統服務" \
    --elf "$ROOT_DIR/userspace/target/$target/release/vfsd" \
    --out "$ROOT_DIR/build/pkgs/$arch/sys-vfsd.lbp"

  python3 "$ROOT_DIR/build-tools/pack-lbp.py" \
    --arch "$arch" \
    --id "sys.netd" \
    --version "1.0.0" \
    --bin-name "netd.elf" \
    --name-en "Liberate Net Daemon" \
    --name-zh "網路系統服務" \
    --elf "$ROOT_DIR/userspace/target/$target/release/netd" \
    --out "$ROOT_DIR/build/pkgs/$arch/sys-netd.lbp"

  python3 "$ROOT_DIR/build-tools/pack-lbp.py" \
    --arch "$arch" \
    --id "sys.gpud" \
    --version "1.0.0" \
    --bin-name "gpud.elf" \
    --name-en "Liberate GPU Daemon" \
    --name-zh "顯示系統服務" \
    --elf "$ROOT_DIR/userspace/target/$target/release/gpud" \
    --out "$ROOT_DIR/build/pkgs/$arch/sys-gpud.lbp"

  python3 "$ROOT_DIR/build-tools/pack-lbp.py" \
    --arch "$arch" \
    --id "sys.kmsd" \
    --version "1.0.0" \
    --bin-name "kmsd.elf" \
    --name-en "Liberate Crypto KMS Daemon" \
    --name-zh "金鑰與加密系統服務" \
    --elf "$ROOT_DIR/userspace/target/$target/release/kmsd" \
    --out "$ROOT_DIR/build/pkgs/$arch/sys-kmsd.lbp"
}

pack_cross_arch_rv64_for_host() {
  local host_arch="$1"
  if [[ "$host_arch" == "riscv64" ]]; then
    return 0
  fi
  local rv_elf="$ROOT_DIR/userspace/target/riscv64imac-unknown-none-elf/release/calc-pad"
  if [[ ! -f "$rv_elf" ]]; then
    build_one_arch riscv64
  fi
  mkdir -p "$ROOT_DIR/build/pkgs/$host_arch"
  python3 "$ROOT_DIR/build-tools/pack-lbp.py" \
    --arch "riscv64" \
    --id "ext.calcpad-rv64" \
    --version "1.0.0" \
    --bin-name "calc-pad-rv64.elf" \
    --name-en "CalcPad RV64" \
    --name-zh "計算繪圖板 RV64" \
    --elf "$rv_elf" \
    --out "$ROOT_DIR/build/pkgs/$host_arch/calc-pad-rv64.lbp"

  local rv_np_elf="$ROOT_DIR/userspace/target/riscv64imac-unknown-none-elf/release/net-pulse"
  python3 "$ROOT_DIR/build-tools/pack-lbp.py" \
    --arch "riscv64" \
    --id "ext.netpulse-rv64" \
    --version "1.0.0" \
    --bin-name "net-pulse-rv64.elf" \
    --name-en "NetPulse RV64" \
    --name-zh "網路脈搏監測 RV64" \
    --elf "$rv_np_elf" \
    --out "$ROOT_DIR/build/pkgs/$host_arch/net-pulse-rv64.lbp"

  local rv_note_elf="$ROOT_DIR/userspace/target/riscv64imac-unknown-none-elf/release/note-pad"
  python3 "$ROOT_DIR/build-tools/pack-lbp.py" \
    --arch "riscv64" \
    --id "ext.notepad-rv64" \
    --version "1.0.0" \
    --bin-name "note-pad-rv64.elf" \
    --name-en "NotePad RV64" \
    --name-zh "記事本 RV64" \
    --elf "$rv_note_elf" \
    --out "$ROOT_DIR/build/pkgs/$host_arch/note-pad-rv64.lbp"
}

REQ_ARCH="${1:-all}"
if [[ "$REQ_ARCH" == "all" ]]; then
  build_one_arch riscv64
  build_one_arch x86_64
  build_one_arch aarch64
  build_one_arch riscv32
  build_one_arch loongarch64
  build_one_arch s390x
  build_one_arch hexagon
  pack_cross_arch_rv64_for_host x86_64
  pack_cross_arch_rv64_for_host aarch64
  pack_cross_arch_rv64_for_host riscv32
  pack_cross_arch_rv64_for_host loongarch64
  pack_cross_arch_rv64_for_host s390x
  pack_cross_arch_rv64_for_host hexagon
else
  build_one_arch "$REQ_ARCH"
  pack_cross_arch_rv64_for_host "$REQ_ARCH"
fi
