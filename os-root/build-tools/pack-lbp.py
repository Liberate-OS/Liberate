#!/usr/bin/env python3
import argparse
import hashlib
import os
import struct
import sys

ARCH_MAP = {
    "any": 0,
    "x86_64": 1,
    "aarch64": 2,
    "riscv64": 3,
    "x86_32": 4,
    "arm32": 5,
    "riscv32": 6,
    "mips32": 7,
    "mips64": 8,
    "loongarch64": 9,
    "s390x": 10,
    "ppc32": 11,
    "ppc64": 12,
    "sparc32": 13,
    "sparc64": 14,
    "hexagon": 15,
}

def inspect_elf_segments(elf_bytes: bytes) -> tuple[list[tuple[int, int, int, int]], str]:
    if len(elf_bytes) < 52 or elf_bytes[:4] != b"\x7fELF":
        raise ValueError("Input binary is not a valid ELF executable")
    ei_class = elf_bytes[4]
    ei_data = elf_bytes[5]
    if ei_class not in (1, 2):
        raise ValueError(f"Unsupported ELF class: {ei_class}")
    if ei_data not in (1, 2):
        raise ValueError(f"Unsupported ELF data endianness: {ei_data}")
    endian = "<" if ei_data == 1 else ">"

    loads = []
    entry_ok = False
    if ei_class == 2:
        if len(elf_bytes) < 64:
            raise ValueError("Truncated ELF64 header")
        e_entry, e_phoff = struct.unpack_from(f"{endian}QQ", elf_bytes, 24)
        e_phentsize, e_phnum = struct.unpack_from(f"{endian}HH", elf_bytes, 54)
        elf_fmt = "elf64"
        for i in range(e_phnum):
            off = e_phoff + i * e_phentsize
            p_type, p_flags, _p_off, p_vaddr, _p_paddr, p_filesz, p_memsz, _p_align = (
                struct.unpack_from(f"{endian}IIQQQQQQ", elf_bytes, off)
            )
            if p_type == 1 and p_memsz > 0:
                if (p_flags & 0x2) and (p_flags & 0x1):
                    raise ValueError(f"W^X violation in ELF64 PT_LOAD @ 0x{p_vaddr:x} (flags=0x{p_flags:x})")
                if p_vaddr <= e_entry < p_vaddr + p_memsz and (p_flags & 0x1):
                    entry_ok = True
                loads.append((p_vaddr, p_filesz, p_memsz, p_flags))
    else:
        e_entry, e_phoff = struct.unpack_from(f"{endian}II", elf_bytes, 24)
        e_phentsize, e_phnum = struct.unpack_from(f"{endian}HH", elf_bytes, 42)
        elf_fmt = "elf32"
        for i in range(e_phnum):
            off = e_phoff + i * e_phentsize
            p_type, _p_off, p_vaddr, _p_paddr, p_filesz, p_memsz, p_flags, _p_align = (
                struct.unpack_from(f"{endian}IIIIIIII", elf_bytes, off)
            )
            if p_type == 1 and p_memsz > 0:
                if (p_flags & 0x2) and (p_flags & 0x1):
                    raise ValueError(f"W^X violation in ELF32 PT_LOAD @ 0x{p_vaddr:x} (flags=0x{p_flags:x})")
                if p_vaddr <= e_entry < p_vaddr + p_memsz and (p_flags & 0x1):
                    entry_ok = True
                loads.append((p_vaddr, p_filesz, p_memsz, p_flags))

    if not loads or not entry_ok:
        raise ValueError(f"{elf_fmt.upper()} entry 0x{e_entry:x} not covered by an executable PT_LOAD segment")
    return loads, elf_fmt

def main() -> int:
    ap = argparse.ArgumentParser(description="Pack compiled ELF into Liberate .lbp (LBP1) archive")
    ap.add_argument("--arch", required=True, choices=sorted(ARCH_MAP.keys()))
    ap.add_argument("--id", required=True)
    ap.add_argument("--version", required=True)
    ap.add_argument("--bin-name", required=True)
    ap.add_argument("--name-en", required=True)
    ap.add_argument("--name-zh", required=True)
    ap.add_argument("--elf", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    with open(args.elf, "rb") as f:
        binary = f.read()

    loads, elf_fmt = inspect_elf_segments(binary)

    manifest_text = (
        f"id={args.id}\n"
        f"personality=lb-native\n"
        f"arch={args.arch}\n"
        f"exec=/apps/bin/{args.bin_name}\n"
        f"format={elf_fmt}\n"
        f"icon=sandbox\n"
        f"group=standalone\n"
        f"desktop=false\n"
        f"pinned=false\n"
        f"multi_instance=true\n"
        f"name.en-US={args.name_en}\n"
        f"name.zh-HK={args.name_zh}\n"
    )
    manifest = manifest_text.encode("utf-8")
    pkg_id_b = args.id.encode("utf-8")
    pkg_ver_b = args.version.encode("utf-8")
    bin_name_b = args.bin_name.encode("utf-8")

    assert 1 <= len(pkg_id_b) <= 32, "pkg_id length out of bounds"
    assert 1 <= len(pkg_ver_b) <= 16, "version length out of bounds"
    assert 1 <= len(bin_name_b) <= 39, "bin_name length out of bounds"

    hdr = bytearray(128)
    hdr[0:4] = b"LBP1"
    struct.pack_into("<HHI", hdr, 4, 1, ARCH_MAP[args.arch], 0)
    hdr[12] = len(pkg_id_b)
    hdr[13] = len(pkg_ver_b)
    hdr[14] = len(bin_name_b)
    hdr[16 : 16 + len(pkg_id_b)] = pkg_id_b
    hdr[48 : 48 + len(pkg_ver_b)] = pkg_ver_b
    hdr[64 : 64 + len(bin_name_b)] = bin_name_b
    struct.pack_into("<II", hdr, 104, len(manifest), len(binary))

    body = bytes(hdr) + manifest + binary
    digest = hashlib.blake2s(body, digest_size=32).digest()
    full_pkg = body + digest

    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    with open(args.out, "wb") as f:
        f.write(full_pkg)

    seg_desc = ", ".join(
        f"0x{va:x}(file={fsz}B,mem={msz}B,flg=0x{fl:x})" for va, fsz, msz, fl in loads
    )
    print(
        f"[LBP1] Packed {args.out} ({len(full_pkg)} B, arch={args.arch}, PT_LOADs=[{seg_desc}], blake2s={digest.hex()[:16]}...)"
    )
    return 0

if __name__ == "__main__":
    sys.exit(main())
