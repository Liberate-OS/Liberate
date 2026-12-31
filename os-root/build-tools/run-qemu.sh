#!/usr/bin/env bash
set -euo pipefail
PKG_MOD_LINES=""

export MTOOLS_SKIP_CHECK=1
RAW_ARCH="${1:-x86_64}"
BIOS_MODE="${BIOS:-0}"
IOMMU_MODE="${IOMMU:-0}"
VIRTIO_INPUT_MODE="${VIRTIO_INPUT:-1}"
VIRTIO_BLK_MODE="${VIRTIO_BLK:-1}"
VIRTIO_GPU_MODE="${VIRTIO_GPU:-1}"
VIRTIO_NET_MODE="${VIRTIO_NET:-1}"
VIRTIO_SND_MODE="${VIRTIO_SND:-1}"
EXTRA_QEMU_ARGS=()
if [[ -n "${QEMU_EXTRA_ARGS:-}" ]]; then
  read -r -a EXTRA_QEMU_ARGS <<< "$QEMU_EXTRA_ARGS"
fi
if [[ "$RAW_ARCH" == "x86_64-bios" ]]; then
  ARCH="x86_64"
  BIOS_MODE="1"
else
  ARCH="$RAW_ARCH"
fi
LIBERATE_DISK_IMG="${LIBERATE_DISK:-build/liberate-${ARCH}.img}"

QEMU_SHARE="$(brew --prefix qemu)/share/qemu"
BREW_LIMINE_PREFIX="$(brew --prefix limine 2>/dev/null || true)"

case "$ARCH" in
  x86_64)
    TARGET="x86_64-unknown-none"
    KERNEL_NAME="kernel-x64.elf"
    ;;
  aarch64)
    TARGET="aarch64-unknown-none-softfloat"
    KERNEL_NAME="kernel-arm64.elf"
    if [[ "$BIOS_MODE" == "1" ]]; then
      echo "提示: AArch64 無傳統 16-bit PC BIOS，自動以 UEFI GOP / ramfb 啟動。"
      BIOS_MODE="0"
    fi
    ;;
  riscv64)
    TARGET="riscv64imac-unknown-none-elf"
    KERNEL_NAME="kernel-rv64.elf"
    if [[ "$BIOS_MODE" == "1" ]]; then
      echo "提示: RISC-V 64 無傳統 16-bit PC BIOS，自動以 UEFI GOP / ramfb 啟動。"
      BIOS_MODE="0"
    fi
    ;;
  riscv32)
    TARGET="riscv32imac-unknown-none-elf"
    KERNEL_NAME="kernel-rv32.elf"
    if [[ "$BIOS_MODE" == "1" ]]; then
      echo "提示: RISC-V 32 無傳統 16-bit PC BIOS，自動以 OpenSBI-FDT + VirtIO-GPU 啟動。"
      BIOS_MODE="0"
    fi
    ;;
  loongarch64)
    TARGET="loongarch64-unknown-none-softfloat"
    KERNEL_NAME="kernel-loongarch64.elf"
    if [[ "$BIOS_MODE" == "1" ]]; then
      echo "提示: LoongArch64 無傳統 16-bit PC BIOS，自動以 UEFI GOP / VirtIO-GPU 啟動。"
      BIOS_MODE="0"
    fi
    ;;
  s390x)
    TARGET="s390x-unknown-none-softfloat"
    KERNEL_NAME="kernel-s390x.elf"
    if [[ "$BIOS_MODE" == "1" ]]; then
      echo "提示: IBM Z (s390x) 無傳統 16-bit PC BIOS，自動以 s390-IPL + VirtIO-CCW 啟動。"
      BIOS_MODE="0"
    fi
    ;;
  hexagon)
    TARGET="hexagon-unknown-none-elf"
    KERNEL_NAME="kernel-hexagon.elf"
    if [[ "$BIOS_MODE" == "1" ]]; then
      echo "提示: Qualcomm Hexagon 無傳統 16-bit PC BIOS，自動以 Direct-ELF + VirtIO-MMIO 啟動。"
      BIOS_MODE="0"
    fi
    ;;
  *)
    echo "用法: [BIOS=1] $0 [x86_64 | x86_64-bios | aarch64 | riscv64 | riscv32 | loongarch64 | s390x | hexagon]"
    exit 1
    ;;
esac

echo "==> [1/3] 編譯微核心 ($ARCH -> $TARGET)..."
if [[ "$ARCH" == "s390x" || "$ARCH" == "hexagon" ]]; then
  cargo build -Z build-std=core,alloc --release -p kernel-boot-limine --target "$TARGET"
else
  cargo build --release -p kernel-boot-limine --target "$TARGET"
fi
./build-tools/build-userspace.sh "$ARCH"
KERNEL_ELF="target/$TARGET/release/kernel-boot-limine"

if [[ "$ARCH" == "riscv32" ]]; then
  mkdir -p build
  BOOTPACK_BIN="build/rv32-bootpack.bin"
  echo "==> [2/3] 打包 RV32 啟動包 ($BOOTPACK_BIN: 字型 + .lbp 套件)..."
  SKIP_CJK="${SKIP_CJK:-0}" python3 - "$BOOTPACK_BIN" << 'PYPACK'
import glob, os, struct, sys

out_path = sys.argv[1]
skip_cjk = os.environ.get("SKIP_CJK", "0") == "1"

entries = []
font_specs = [
    (1, "build/fonts/Inter-Regular.ttf"),
    (2, "build/fonts/Inter-Bold.ttf"),
    (3, "build/fonts/JetBrainsMono-Regular.ttf"),
]
if not skip_cjk:
    font_specs.append((4, "build/fonts/NotoSansCJK-Regular.ttc"))

for kind, fp in font_specs:
    if os.path.isfile(fp):
        with open(fp, "rb") as f:
            entries.append((kind, os.path.basename(fp), f.read()))

for pf in sorted(glob.glob("build/pkgs/riscv32/*.lbp")):
    if os.path.isfile(pf):
        with open(pf, "rb") as f:
            entries.append((10, os.path.basename(pf), f.read()))

table_end = 16 + len(entries) * 80
body = bytearray()
table = bytearray()
for kind, name, data in entries:
    while (table_end + len(body)) % 16 != 0:
        body.append(0)
    off = table_end + len(body)
    nb = name.encode("utf-8")[:64]
    rec = bytearray(80)
    struct.pack_into("<IIII", rec, 0, kind, off, len(data), len(nb))
    rec[16:16 + len(nb)] = nb
    table.extend(rec)
    body.extend(data)

total = 16 + len(table) + len(body)
assert total <= 32 * 1024 * 1024, f"rv32 bootpack exceeds 32 MiB window: {total} bytes"
hdr = struct.pack("<4sIII", b"LBPK", 1, len(entries), total)
with open(out_path, "wb") as out:
    out.write(hdr)
    out.write(table)
    out.write(body)
print(f"    [LBPK] Packed {out_path} ({total / 1024:.1f} KiB, {len(entries)} entries, SKIP_CJK={int(skip_cjk)})")
PYPACK

  DISPLAY_ARGS=()
  if [[ "${NOGRAPHIC:-0}" == "1" ]]; then
    DISPLAY_ARGS=(-display none)
  fi
  MMIO_INPUT_ARGS=()
  if [[ "$VIRTIO_INPUT_MODE" == "1" ]]; then
    MMIO_INPUT_ARGS=(-global virtio-mmio.force-legacy=false -device virtio-tablet-device -device virtio-keyboard-device)
  fi
  MMIO_GPU_ARGS=()
  if [[ "$VIRTIO_GPU_MODE" == "1" ]]; then
    MMIO_GPU_ARGS=(-device virtio-gpu-device,xres=1024,yres=768)
  fi
  MMIO_BLK_ARGS=()
  if [[ "$VIRTIO_BLK_MODE" == "1" ]]; then
    mkdir -p "$(dirname "$LIBERATE_DISK_IMG")"
    if [[ ! -f "$LIBERATE_DISK_IMG" ]]; then
      dd if=/dev/zero of="$LIBERATE_DISK_IMG" bs=512 count=131072 2>/dev/null
      echo "[QEMU] Created persistent 64 MiB LBFS v3 VirtIO disk image: $LIBERATE_DISK_IMG"
    fi
    MMIO_BLK_ARGS=(-drive "if=none,id=lbdisk0,format=raw,file=$LIBERATE_DISK_IMG" -device virtio-blk-device,drive=lbdisk0)
  fi
  MMIO_NET_ARGS=()
  if [[ "$VIRTIO_NET_MODE" == "1" ]]; then
    MMIO_NET_ARGS=(-netdev user,id=lbnet0 -device virtio-net-device,netdev=lbnet0)
  fi

  echo "==> [3/3] 啟動 QEMU ($ARCH - OpenSBI-FDT + VirtIO-GPU 1024x768 桌面模式)..."
  qemu-system-riscv32 \
    -M virt -m 256M -bios default -no-reboot \
    -kernel "$KERNEL_ELF" -rtc base=utc \
    -device "loader,file=$BOOTPACK_BIN,addr=0x8c000000,force-raw=on" \
    ${MMIO_INPUT_ARGS[@]+"${MMIO_INPUT_ARGS[@]}"} \
    ${MMIO_BLK_ARGS[@]+"${MMIO_BLK_ARGS[@]}"} \
    ${MMIO_NET_ARGS[@]+"${MMIO_NET_ARGS[@]}"} \
    ${MMIO_GPU_ARGS[@]+"${MMIO_GPU_ARGS[@]}"} \
    ${DISPLAY_ARGS[@]+"${DISPLAY_ARGS[@]}"} \
    ${EXTRA_QEMU_ARGS[@]+"${EXTRA_QEMU_ARGS[@]}"} \
    -serial stdio
  exit 0
elif [[ "$ARCH" == "hexagon" ]]; then
  mkdir -p build
  BOOTPACK_BIN="build/hexagon-bootpack.bin"
  echo "==> [2/3] 打包 Qualcomm Hexagon 啟動包 ($BOOTPACK_BIN: 字型 + .lbp 套件)..."
  SKIP_CJK="${SKIP_CJK:-0}" python3 - "$BOOTPACK_BIN" << 'PYPACK'
import glob, os, struct, sys

out_path = sys.argv[1]
skip_cjk = os.environ.get("SKIP_CJK", "0") == "1"

entries = []
font_specs = [
    (1, "build/fonts/Inter-Regular.ttf"),
    (2, "build/fonts/Inter-Bold.ttf"),
    (3, "build/fonts/JetBrainsMono-Regular.ttf"),
]
if not skip_cjk:
    font_specs.append((4, "build/fonts/NotoSansCJK-Regular.ttc"))

for kind, fp in font_specs:
    if os.path.isfile(fp):
        with open(fp, "rb") as f:
            entries.append((kind, os.path.basename(fp), f.read()))

for pf in sorted(glob.glob("build/pkgs/hexagon/*.lbp")):
    if os.path.isfile(pf):
        with open(pf, "rb") as f:
            entries.append((10, os.path.basename(pf), f.read()))

table_end = 16 + len(entries) * 80
body = bytearray()
table = bytearray()
for kind, name, data in entries:
    while (table_end + len(body)) % 16 != 0:
        body.append(0)
    off = table_end + len(body)
    nb = name.encode("utf-8")[:64]
    rec = bytearray(80)
    struct.pack_into("<IIII", rec, 0, kind, off, len(data), len(nb))
    rec[16:16 + len(nb)] = nb
    table.extend(rec)
    body.extend(data)

total = 16 + len(table) + len(body)
assert total <= 32 * 1024 * 1024, f"hexagon bootpack exceeds 32 MiB window: {total} bytes"
hdr = struct.pack("<4sIII", b"LBPK", 1, len(entries), total)
with open(out_path, "wb") as out:
    out.write(hdr)
    out.write(table)
    out.write(body)
print(f"    [LBPK] Packed {out_path} ({total / 1024:.1f} KiB, {len(entries)} entries, SKIP_CJK={int(skip_cjk)})")
PYPACK

  DISPLAY_ARGS=()
  if [[ "${NOGRAPHIC:-0}" == "1" ]]; then
    DISPLAY_ARGS=(-display none)
  fi
  MMIO_INPUT_ARGS=()
  if [[ "$VIRTIO_INPUT_MODE" == "1" ]]; then
    MMIO_INPUT_ARGS=(-device virtio-tablet-device -device virtio-keyboard-device)
  fi
  MMIO_GPU_ARGS=()
  if [[ "$VIRTIO_GPU_MODE" == "1" ]]; then
    MMIO_GPU_ARGS=(-device virtio-gpu-device,xres=1024,yres=768)
  fi
  MMIO_BLK_ARGS=()
  if [[ "$VIRTIO_BLK_MODE" == "1" ]]; then
    mkdir -p "$(dirname "$LIBERATE_DISK_IMG")"
    if [[ ! -f "$LIBERATE_DISK_IMG" ]]; then
      dd if=/dev/zero of="$LIBERATE_DISK_IMG" bs=512 count=131072 2>/dev/null
      echo "[QEMU] Created persistent 64 MiB LBFS v3 VirtIO disk image: $LIBERATE_DISK_IMG"
    fi
    MMIO_BLK_ARGS=(-drive "if=none,id=lbdisk0,format=raw,file=$LIBERATE_DISK_IMG" -device virtio-blk-device,drive=lbdisk0)
  fi
  MMIO_NET_ARGS=()
  if [[ "$VIRTIO_NET_MODE" == "1" ]]; then
    MMIO_NET_ARGS=(-netdev user,id=lbnet0 -device virtio-net-device,netdev=lbnet0)
  fi

  echo "==> [3/3] 啟動 QEMU ($ARCH - Hexagon V68 Direct-ELF + VirtIO-GPU 1024x768 桌面模式)..."
  qemu-system-hexagon \
    -M virt -m 256M \
    -global virtio-mmio.force-legacy=false \
    -kernel "$KERNEL_ELF" \
    -device "loader,file=$BOOTPACK_BIN,addr=0x0c000000,force-raw=on" \
    ${MMIO_INPUT_ARGS[@]+"${MMIO_INPUT_ARGS[@]}"} \
    ${MMIO_BLK_ARGS[@]+"${MMIO_BLK_ARGS[@]}"} \
    ${MMIO_NET_ARGS[@]+"${MMIO_NET_ARGS[@]}"} \
    ${MMIO_GPU_ARGS[@]+"${MMIO_GPU_ARGS[@]}"} \
    ${DISPLAY_ARGS[@]+"${DISPLAY_ARGS[@]}"} \
    ${EXTRA_QEMU_ARGS[@]+"${EXTRA_QEMU_ARGS[@]}"} \
    -serial stdio
  exit 0
elif [[ "$ARCH" == "s390x" ]]; then
  mkdir -p build
  BOOTPACK_BIN="build/s390x-bootpack.bin"
  echo "==> [2/3] 打包 IBM Z (s390x) 啟動包 ($BOOTPACK_BIN: 字型 + .lbp 套件)..."
  SKIP_CJK="${SKIP_CJK:-0}" python3 - "$BOOTPACK_BIN" << 'PYPACK'
import glob, os, struct, sys

out_path = sys.argv[1]
skip_cjk = os.environ.get("SKIP_CJK", "0") == "1"

entries = []
font_specs = [
    (1, "build/fonts/Inter-Regular.ttf"),
    (2, "build/fonts/Inter-Bold.ttf"),
    (3, "build/fonts/JetBrainsMono-Regular.ttf"),
]
if not skip_cjk:
    font_specs.append((4, "build/fonts/NotoSansCJK-Regular.ttc"))

for kind, fp in font_specs:
    if os.path.isfile(fp):
        with open(fp, "rb") as f:
            entries.append((kind, os.path.basename(fp), f.read()))

for pf in sorted(glob.glob("build/pkgs/s390x/*.lbp")):
    if os.path.isfile(pf):
        with open(pf, "rb") as f:
            entries.append((10, os.path.basename(pf), f.read()))

table_end = 16 + len(entries) * 80
body = bytearray()
table = bytearray()
for kind, name, data in entries:
    while (table_end + len(body)) % 16 != 0:
        body.append(0)
    off = table_end + len(body)
    nb = name.encode("utf-8")[:64]
    rec = bytearray(80)
    struct.pack_into("<IIII", rec, 0, kind, off, len(data), len(nb))
    rec[16:16 + len(nb)] = nb
    table.extend(rec)
    body.extend(data)

total = 16 + len(table) + len(body)
assert total <= 32 * 1024 * 1024, f"s390x bootpack exceeds 32 MiB window: {total} bytes"
hdr = struct.pack("<4sIII", b"LBPK", 1, len(entries), total)
with open(out_path, "wb") as out:
    out.write(hdr)
    out.write(table)
    out.write(body)
print(f"    [LBPK] Packed {out_path} ({total / 1024:.1f} KiB, {len(entries)} entries, SKIP_CJK={int(skip_cjk)})")
PYPACK

  DISPLAY_ARGS=()
  if [[ "${NOGRAPHIC:-0}" == "1" ]]; then
    DISPLAY_ARGS=(-display none)
  fi
  CCW_INPUT_ARGS=()
  if [[ "$VIRTIO_INPUT_MODE" == "1" ]]; then
    CCW_INPUT_ARGS=(-device virtio-keyboard-ccw,devno=fe.0.0003 -device virtio-tablet-ccw,devno=fe.0.0004)
  fi
  CCW_GPU_ARGS=()
  if [[ "$VIRTIO_GPU_MODE" == "1" ]]; then
    CCW_GPU_ARGS=(-device virtio-gpu-ccw,devno=fe.0.0002,xres=1024,yres=768)
  fi
  CCW_BLK_ARGS=()
  if [[ "$VIRTIO_BLK_MODE" == "1" ]]; then
    mkdir -p "$(dirname "$LIBERATE_DISK_IMG")"
    if [[ ! -f "$LIBERATE_DISK_IMG" ]]; then
      dd if=/dev/zero of="$LIBERATE_DISK_IMG" bs=512 count=131072 2>/dev/null
      echo "[QEMU] Created persistent 64 MiB LBFS v3 VirtIO-CCW disk image: $LIBERATE_DISK_IMG"
    fi
    CCW_BLK_ARGS=(-drive "if=none,id=lbdisk0,format=raw,file=$LIBERATE_DISK_IMG" -device virtio-blk-ccw,drive=lbdisk0,devno=fe.0.0001)
  fi
  CCW_NET_ARGS=()
  if [[ "$VIRTIO_NET_MODE" == "1" ]]; then
    CCW_NET_ARGS=(-netdev user,id=lbnet0 -device virtio-net-ccw,netdev=lbnet0,devno=fe.0.0005)
  fi

  echo "==> [3/3] 啟動 QEMU ($ARCH - IBM Z s390-ccw-virtio + VirtIO-GPU 1024x768 桌面模式)..."
  qemu-system-s390x \
    -M s390-ccw-virtio -m 512M -nodefaults -no-reboot \
    -kernel "$KERNEL_ELF" \
    -device "loader,file=$BOOTPACK_BIN,addr=0x0c000000,force-raw=on" \
    -chardev stdio,id=sclp0,signal=off \
    -device sclpconsole,chardev=sclp0 \
    ${CCW_BLK_ARGS[@]+"${CCW_BLK_ARGS[@]}"} \
    ${CCW_NET_ARGS[@]+"${CCW_NET_ARGS[@]}"} \
    ${CCW_GPU_ARGS[@]+"${CCW_GPU_ARGS[@]}"} \
    ${CCW_INPUT_ARGS[@]+"${CCW_INPUT_ARGS[@]}"} \
    ${DISPLAY_ARGS[@]+"${DISPLAY_ARGS[@]}"} \
    ${EXTRA_QEMU_ARGS[@]+"${EXTRA_QEMU_ARGS[@]}"}
  exit 0
fi

mkdir -p build
if [[ ! -d "build/limine-bin" ]]; then
  if [[ -z "$BREW_LIMINE_PREFIX" || ! -f "$BREW_LIMINE_PREFIX/share/limine/limine-bios.sys" || ! -f "$BREW_LIMINE_PREFIX/share/limine/BOOTX64.EFI" ]]; then
    git clone --depth=1 --branch v10.x-binary https://github.com/limine-bootloader/limine.git build/limine-bin
  fi
fi

find_limine_asset() {
  local name="$1"
  if [[ -n "$BREW_LIMINE_PREFIX" && -f "$BREW_LIMINE_PREFIX/share/limine/$name" ]]; then
    echo "$BREW_LIMINE_PREFIX/share/limine/$name"
  elif [[ -f "build/limine-bin/$name" ]]; then
    echo "build/limine-bin/$name"
  else
    echo ""
  fi
}

LIMINE_CLI=""
if [[ -n "$BREW_LIMINE_PREFIX" && -x "$BREW_LIMINE_PREFIX/bin/limine" ]]; then
  LIMINE_CLI="$BREW_LIMINE_PREFIX/bin/limine"
elif command -v limine >/dev/null 2>&1; then
  LIMINE_CLI="$(command -v limine)"
elif [[ -f "build/limine-bin/limine.c" ]]; then
  if [[ ! -x "build/limine-host-cli" || "build/limine-bin/limine.c" -nt "build/limine-host-cli" ]]; then
    echo "    編譯本機 limine bios-install 工具 (build/limine-host-cli)..."
    cc -O2 build/limine-bin/limine.c -o build/limine-host-cli
  fi
  LIMINE_CLI="build/limine-host-cli"
fi

echo "==> [2/3] 生成 MBR (Legacy BIOS VBE) + FAT32 ESP (多架構 UEFI GOP) 雙模啟動映像..."
ESP_IMG="build/esp-multiarch.img"
PART_IMG="build/esp-part.img"
rm -f "$ESP_IMG" "$PART_IMG"

# 建立 95 MiB (194560 sectors, 起始於 LBA 2048) 之 FAT32 ESP 分區映像（容納 Inter + JetBrains Mono + 思源黑體 CJK）
dd if=/dev/zero of="$PART_IMG" bs=1m count=95 status=none
mformat -i "$PART_IMG" -F -c 1 -h 64 -s 32 -H 2048 -T 194560 ::
mmd -i "$PART_IMG" ::/EFI ::/EFI/BOOT ::/boot ::/boot/limine ::/fonts ::/pkgs

for efi in BOOTX64.EFI BOOTAA64.EFI BOOTRISCV64.EFI BOOTLOONGARCH64.EFI; do
  ASSET_PATH="$(find_limine_asset "$efi")"
  if [[ -n "$ASSET_PATH" ]]; then
    mcopy -i "$PART_IMG" "$ASSET_PATH" "::/EFI/BOOT/$efi"
  fi
done

BIOS_SYS_PATH="$(find_limine_asset "limine-bios.sys")"
if [[ -n "$BIOS_SYS_PATH" ]]; then
  mcopy -o -i "$PART_IMG" "$BIOS_SYS_PATH" "::/limine-bios.sys"
  mcopy -o -i "$PART_IMG" "$BIOS_SYS_PATH" "::/boot/limine/limine-bios.sys"
fi

FONT_MOD_LINES=""
for ffile in Inter-Regular.ttf Inter-Bold.ttf JetBrainsMono-Regular.ttf NotoSansCJK-Regular.ttc; do
  if [[ -f "build/fonts/$ffile" ]]; then
    mcopy -o -i "$PART_IMG" "build/fonts/$ffile" "::/fonts/$ffile"
    FONT_MOD_LINES="${FONT_MOD_LINES}${PKG_MOD_LINES}
    module_path: boot():/fonts/$ffile"
  fi
done
PKG_MOD_LINES=""
for pfile in "build/pkgs/$ARCH"/*.lbp; do
  if [[ -f "$pfile" ]]; then
    pbase="$(basename "$pfile")"
    PKG_MOD_LINES="${PKG_MOD_LINES}
    module_path: boot():/pkgs/$pbase"
  fi
done
for pfile in "build/pkgs/$ARCH"/*.lbp; do
  if [[ -f "$pfile" ]]; then
    pbase="$(basename "$pfile")"
    mcopy -o -i "$PART_IMG" "$pfile" "::/pkgs/$pbase"
  fi
done


REC_MOD_LINE=""
if [[ "${RECOVERY_IMG:-1}" == "1" ]]; then
  REC_IMG_PATH="build/recovery/$ARCH/recovery.img"
  if [[ ! -f "$REC_IMG_PATH" || "${RECOVERY_REPACK:-0}" == "1" ]]; then
    python3 build-tools/pack-recovery-img.py --arch "$ARCH" --out "$REC_IMG_PATH" --pkgs-dir "build/pkgs/$ARCH"
  else
    python3 build-tools/pack-recovery-img.py --verify "$REC_IMG_PATH" --arch "$ARCH"
  fi
  mmd -i "$PART_IMG" "::/recovery" 2>/dev/null || true
  mcopy -o -i "$PART_IMG" "$REC_IMG_PATH" "::/recovery/recovery.img"
  REC_MOD_LINE="
    module_path: boot():/recovery/recovery.img"
fi

cat << CONF > build/limine.conf
timeout: 0
serial: yes
verbose: yes

/Liberate (LB Kernel v0.1 - $ARCH) (C) HKERX
    protocol: limine
    path: boot():/$KERNEL_NAME
    resolution: 1024x768x32${FONT_MOD_LINES}${PKG_MOD_LINES}${REC_MOD_LINE}
CONF

mcopy -o -i "$PART_IMG" build/limine.conf "::/limine.conf"
mcopy -o -i "$PART_IMG" build/limine.conf "::/boot/limine/limine.conf"
mcopy -o -i "$PART_IMG" "$KERNEL_ELF" "::/$KERNEL_NAME"

# 組裝 96 MiB 完整磁碟映像：LBA 0 標準 MBR + LBA 1..2047 (1 MiB) BIOS Stage 2 間隙 + LBA 2048..196607 FAT32 ESP
python3 - "$PART_IMG" "$ESP_IMG" << 'PYEOF'
import struct
import sys

part_path, disk_path = sys.argv[1], sys.argv[2]
lba_start = 2048        # 1 MiB Post-MBR Gap
lba_sectors = 194560    # 95 MiB FAT32 ESP

mbr = bytearray(512)
# Disk Signature
mbr[0x1B8:0x1BC] = struct.pack("<I", 0x4C494231)
# Partition 1 @ 0x1BE: Active (0x80), Type 0xEF (EFI System / FAT32 LBA Dual-Compatible)
mbr[0x1BE:0x1CE] = struct.pack(
    "<BBBBBBBBII",
    0x80,       # Bootable flag (for strict Legacy BIOS implementations)
    0x20, 0x21, 0x00,
    0xEF,       # EFI System Partition (recognized by EDK2 UEFI & Limine BIOS)
    0xFE, 0xFF, 0xFF,
    lba_start,
    lba_sectors,
)
mbr[0x1FE:0x200] = b"\x55\xAA"

with open(disk_path, "wb") as out:
    out.write(mbr)
    out.write(b"\x00" * (lba_start * 512 - 512))
    with open(part_path, "rb") as pf:
        while True:
            blk = pf.read(1048576)
            if not blk:
                break
            out.write(blk)
PYEOF
rm -f "$PART_IMG"

if [[ -n "$LIMINE_CLI" && -n "$BIOS_SYS_PATH" ]]; then
  "$LIMINE_CLI" bios-install "$ESP_IMG" >/dev/null 2>&1
  echo "    已寫入 Limine Legacy BIOS MBR 與 Stage 2 引導碼 (UEFI + Legacy BIOS 雙模就緒)。"
fi

DISPLAY_ARGS=()
if [[ "${NOGRAPHIC:-0}" == "1" ]]; then
  DISPLAY_ARGS=(-display none)
fi
X64_INPUT_ARGS=()
MMIO_INPUT_ARGS=()
if [[ "$VIRTIO_INPUT_MODE" == "1" ]]; then
  X64_INPUT_ARGS=(-device virtio-tablet-pci -device virtio-keyboard-pci)
  MMIO_INPUT_ARGS=(-global virtio-mmio.force-legacy=false -device virtio-tablet-device -device virtio-keyboard-device)
fi
X64_GPU_ARGS=()
X64_BIOS_GPU_ARGS=()
MMIO_GPU_ARGS=()
if [[ "$VIRTIO_GPU_MODE" == "1" ]]; then
  X64_GPU_ARGS=(-vga none -device virtio-gpu-pci,xres=1024,yres=768,disable-legacy=on)
  if qemu-system-x86_64 -device help 2>&1 | grep -q '"virtio-vga"'; then
    X64_BIOS_GPU_ARGS=(-vga none -device virtio-vga,xres=1024,yres=768)
  else
    X64_BIOS_GPU_ARGS=(-device virtio-gpu-pci,xres=1024,yres=768,disable-legacy=on)
  fi
  MMIO_GPU_ARGS=(-device virtio-gpu-device,xres=1024,yres=768)
else
  MMIO_GPU_ARGS=(-device ramfb)
fi
X64_BLK_ARGS=()
MMIO_BLK_ARGS=()
if [[ "$VIRTIO_BLK_MODE" == "1" ]]; then
  mkdir -p "$(dirname "$LIBERATE_DISK_IMG")"
  if [[ ! -f "$LIBERATE_DISK_IMG" ]]; then
    dd if=/dev/zero of="$LIBERATE_DISK_IMG" bs=512 count=131072 2>/dev/null
    echo "[QEMU] Created persistent 64 MiB LBFS v3 VirtIO disk image: $LIBERATE_DISK_IMG"
  fi
  X64_BLK_ARGS=(-drive "if=none,id=lbdisk0,format=raw,file=$LIBERATE_DISK_IMG" -device virtio-blk-pci,drive=lbdisk0,disable-legacy=on)
  MMIO_BLK_ARGS=(-drive "if=none,id=lbdisk0,format=raw,file=$LIBERATE_DISK_IMG" -device virtio-blk-device,drive=lbdisk0)
fi
X64_NET_ARGS=()
MMIO_NET_ARGS=()
if [[ "$VIRTIO_NET_MODE" == "1" ]]; then
  X64_NET_ARGS=(-netdev user,id=lbnet0 -device virtio-net-pci,netdev=lbnet0,disable-legacy=on)
  MMIO_NET_ARGS=(-netdev user,id=lbnet0 -device virtio-net-device,netdev=lbnet0)
fi
X64_SND_ARGS=()
MMIO_SND_ARGS=()
if [[ "$VIRTIO_SND_MODE" == "1" ]]; then
  SND_BACKEND="${QEMU_AUDIO_DRV:-}"
  if [[ -z "$SND_BACKEND" ]]; then
    if [[ "${HEADLESS:-0}" == "1" || "${DISPLAY_ARGS[*]:-}" == *"none"* || "${EXTRA_QEMU_ARGS[*]:-}" == *"-nographic"* || "${EXTRA_QEMU_ARGS[*]:-}" == *"display none"* ]]; then
      SND_BACKEND="none"
    elif [[ "$(uname -s)" == "Darwin" ]]; then
      SND_BACKEND="coreaudio"
    else
      SND_BACKEND="none"
    fi
  fi
  X64_SND_ARGS=(-audiodev "${SND_BACKEND},id=lbsnd0" -device virtio-sound-pci,audiodev=lbsnd0,streams=2,disable-legacy=on)
  MMIO_SND_ARGS=(-audiodev "${SND_BACKEND},id=lbsnd0" -device virtio-sound-device,audiodev=lbsnd0,streams=2)
fi
X64_IOMMU_ARGS=()
ARM_MACHINE="virt"
if [[ "$IOMMU_MODE" == "1" ]]; then
  X64_IOMMU_ARGS=(-device intel-iommu)
  ARM_MACHINE="virt,gic-version=3,iommu=smmuv3"
fi

if [[ "$ARCH" == "x86_64" && "$BIOS_MODE" == "1" ]]; then
  echo "==> [3/3] 啟動 QEMU ($ARCH - 傳統 16-bit Legacy SeaBIOS + VBE 模式)..."
  qemu-system-x86_64 \
    -M q35 -m 512M -no-reboot -vga std ${X64_IOMMU_ARGS[@]+"${X64_IOMMU_ARGS[@]}"} ${X64_INPUT_ARGS[@]+"${X64_INPUT_ARGS[@]}"} ${X64_BLK_ARGS[@]+"${X64_BLK_ARGS[@]}"} ${X64_NET_ARGS[@]+"${X64_NET_ARGS[@]}"} ${X64_SND_ARGS[@]+"${X64_SND_ARGS[@]}"} ${X64_BIOS_GPU_ARGS[@]+"${X64_BIOS_GPU_ARGS[@]}"} \
    ${DISPLAY_ARGS[@]+"${DISPLAY_ARGS[@]}"} \
    ${EXTRA_QEMU_ARGS[@]+"${EXTRA_QEMU_ARGS[@]}"} \
    -drive format=raw,file="$ESP_IMG" \
    -serial stdio
elif [[ "$ARCH" == "x86_64" ]]; then
  echo "==> [3/3] 啟動 QEMU ($ARCH - 64-bit UEFI OVMF + GOP 模式)..."
  qemu-system-x86_64 \
    -M q35 -m 512M -no-reboot -vga std ${X64_IOMMU_ARGS[@]+"${X64_IOMMU_ARGS[@]}"} ${X64_INPUT_ARGS[@]+"${X64_INPUT_ARGS[@]}"} ${X64_BLK_ARGS[@]+"${X64_BLK_ARGS[@]}"} ${X64_NET_ARGS[@]+"${X64_NET_ARGS[@]}"} ${X64_SND_ARGS[@]+"${X64_SND_ARGS[@]}"} ${X64_GPU_ARGS[@]+"${X64_GPU_ARGS[@]}"} \
    ${DISPLAY_ARGS[@]+"${DISPLAY_ARGS[@]}"} \
    -drive if=pflash,format=raw,unit=0,readonly=on,file="$QEMU_SHARE/edk2-x86_64-code.fd" \
    -drive format=raw,file="$ESP_IMG" \
    ${EXTRA_QEMU_ARGS[@]+"${EXTRA_QEMU_ARGS[@]}"} \
    -serial stdio
elif [[ "$ARCH" == "aarch64" ]]; then
  echo "==> [3/3] 啟動 QEMU ($ARCH - UEFI GOP / ramfb 模式)..."
  ARM_VARS="$QEMU_SHARE/edk2-aarch64-vars.fd"
  [[ ! -f "$ARM_VARS" ]] && ARM_VARS="$QEMU_SHARE/edk2-arm-vars.fd"
  cp -f "$ARM_VARS" build/edk2-arm-vars.fd
  HVF_FLAGS=(-cpu cortex-a72)
  if [[ "$(uname -s)" == "Darwin" && "$(uname -m)" == "arm64" && "${USE_TCG:-0}" != "1" ]]; then
    HVF_FLAGS=(-accel hvf -cpu host)
  fi
  qemu-system-aarch64 \
    -M "$ARM_MACHINE" "${HVF_FLAGS[@]}" -m 512M -no-reboot ${MMIO_INPUT_ARGS[@]+"${MMIO_INPUT_ARGS[@]}"} ${MMIO_BLK_ARGS[@]+"${MMIO_BLK_ARGS[@]}"} ${MMIO_NET_ARGS[@]+"${MMIO_NET_ARGS[@]}"} ${MMIO_SND_ARGS[@]+"${MMIO_SND_ARGS[@]}"} ${MMIO_GPU_ARGS[@]+"${MMIO_GPU_ARGS[@]}"} \
    -drive if=pflash,format=raw,unit=0,readonly=on,file="$QEMU_SHARE/edk2-aarch64-code.fd" \
    -drive if=pflash,format=raw,unit=1,file="build/edk2-arm-vars.fd" \
    ${DISPLAY_ARGS[@]+"${DISPLAY_ARGS[@]}"} ${EXTRA_QEMU_ARGS[@]+"${EXTRA_QEMU_ARGS[@]}"} -serial stdio \
    -drive if=virtio,format=raw,file="$ESP_IMG"
elif [[ "$ARCH" == "riscv64" ]]; then
  echo "==> [3/3] 啟動 QEMU ($ARCH - UEFI GOP / ramfb 模式)..."
  RISCV_FW="$QEMU_SHARE/edk2-riscv-code.fd"
  RISCV_VARS="$QEMU_SHARE/edk2-riscv-vars.fd"
  [[ ! -f "$RISCV_FW" ]] && RISCV_FW="$QEMU_SHARE/edk2-riscv64-code.fd"
  [[ ! -f "$RISCV_VARS" ]] && RISCV_VARS="$QEMU_SHARE/edk2-riscv64-vars.fd"
  cp -f "$RISCV_VARS" build/edk2-riscv-vars.fd
  qemu-system-riscv64 \
    -M virt,acpi=off -m 512M -no-reboot ${MMIO_INPUT_ARGS[@]+"${MMIO_INPUT_ARGS[@]}"} ${MMIO_BLK_ARGS[@]+"${MMIO_BLK_ARGS[@]}"} ${MMIO_NET_ARGS[@]+"${MMIO_NET_ARGS[@]}"} ${MMIO_SND_ARGS[@]+"${MMIO_SND_ARGS[@]}"} ${MMIO_GPU_ARGS[@]+"${MMIO_GPU_ARGS[@]}"} \
    -drive if=pflash,format=raw,unit=0,readonly=on,file="$RISCV_FW" \
    -drive if=pflash,format=raw,unit=1,file="build/edk2-riscv-vars.fd" \
    ${DISPLAY_ARGS[@]+"${DISPLAY_ARGS[@]}"} \
    -drive if=virtio,format=raw,file="$ESP_IMG" \
    ${EXTRA_QEMU_ARGS[@]+"${EXTRA_QEMU_ARGS[@]}"} \
    -serial stdio
elif [[ "$ARCH" == "loongarch64" ]]; then
  echo "==> [3/3] 啟動 QEMU ($ARCH - UEFI GOP + VirtIO-PCI 模式)..."
  cp -f "$QEMU_SHARE/edk2-loongarch64-vars.fd" build/edk2-loongarch64-vars.fd
  LA64_GPU_ARGS=(-device virtio-gpu-pci,xres=1024,yres=768,disable-legacy=on)
  if [[ "$VIRTIO_GPU_MODE" != "1" ]]; then
    LA64_GPU_ARGS=(-device ramfb)
  fi
  qemu-system-loongarch64 \
    -M virt -cpu la464 -m 512M -no-reboot \
    -drive if=pflash,format=raw,unit=0,readonly=on,file="$QEMU_SHARE/edk2-loongarch64-code.fd" \
    -drive if=pflash,format=raw,unit=1,file="build/edk2-loongarch64-vars.fd" \
    -device virtio-scsi-pci,id=scsi0 \
    -drive if=none,id=esp0,format=raw,file="$ESP_IMG" \
    -device scsi-hd,drive=esp0,bus=scsi0.0,bootindex=0 \
    ${X64_INPUT_ARGS[@]+"${X64_INPUT_ARGS[@]}"} \
    ${X64_BLK_ARGS[@]+"${X64_BLK_ARGS[@]}"} \
    ${X64_NET_ARGS[@]+"${X64_NET_ARGS[@]}"} \
    ${X64_SND_ARGS[@]+"${X64_SND_ARGS[@]}"} \
    ${LA64_GPU_ARGS[@]+"${LA64_GPU_ARGS[@]}"} \
    ${DISPLAY_ARGS[@]+"${DISPLAY_ARGS[@]}"} \
    ${EXTRA_QEMU_ARGS[@]+"${EXTRA_QEMU_ARGS[@]}"} \
    -serial stdio
fi
