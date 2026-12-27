#!/usr/bin/env python3
"""
Liberate Stage 26C-3: Independent Signed Read-Only recovery.img (LBREC001) Packer & Verifier.
Zero third-party dependencies — embeds a self-tested pure-Python BLAKE3-256 + HMAC-BLAKE3 engine.
"""
from __future__ import annotations
import argparse
import os
import stat
import struct
import sys
import time
from pathlib import Path

RECOVERY_IMG_MAGIC = b"LBREC001"
RECOVERY_IMG_VERSION = 1
HEADER_BYTES = 128
ENTRY_BYTES = 128
MAX_ENTRIES = 64
MAX_PATH_BYTES = 80
REC_FLAG_READONLY = 1 << 0
REC_FLAG_SIGNED = 1 << 1

INODE_FLAG_SYSTEM = 1 << 0
INODE_FLAG_PACKAGE = 1 << 3

ARCH_MAP = {
    "any": 0,
    "x86_64": 1,
    "aarch64": 2,
    "riscv64": 3,
    "riscv32": 6,
    "loongarch64": 9,
    "s390x": 10,
    "hexagon": 15,
}
ALL_7_ARCHS = ["x86_64", "aarch64", "riscv64", "riscv32", "loongarch64", "s390x", "hexagon"]

RECOVERY_SIGNING_KEY = bytes([
    0x4C, 0x42, 0x52, 0x45, 0x43, 0x32, 0x36, 0x43,
    0x33, 0x53, 0x49, 0x47, 0x4E, 0x4B, 0x45, 0x59,
    0x91, 0xA4, 0x7E, 0x2B, 0x5C, 0xD8, 0x10, 0xF3,
    0x6A, 0x38, 0xC5, 0xE7, 0x09, 0x44, 0xB2, 0x8F,
])
RECOVERY_SIG_DOMAIN = b"LIBERATE-RECOVERY-IMG-HMAC-BLAKE3-V1"

# --- Pure-Python Standard BLAKE3-256 ---
_B3_IV = [
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
]
_B3_PERM = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8]
_CHUNK_START, _CHUNK_END, _PARENT, _ROOT = 1, 2, 4, 8
_M32 = 0xFFFFFFFF

def _rotr32(x: int, n: int) -> int:
    return ((x >> n) | ((x << (32 - n)) & _M32)) & _M32

def _b3_g(s: list[int], a: int, b: int, c: int, d: int, mx: int, my: int) -> None:
    s[a] = (s[a] + s[b] + mx) & _M32
    s[d] = _rotr32(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & _M32
    s[b] = _rotr32(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b] + my) & _M32
    s[d] = _rotr32(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & _M32
    s[b] = _rotr32(s[b] ^ s[c], 7)

def _b3_compress(cv: list[int], m_in: list[int], counter: int, block_len: int, flags: int) -> list[int]:
    s = [
        cv[0], cv[1], cv[2], cv[3], cv[4], cv[5], cv[6], cv[7],
        _B3_IV[0], _B3_IV[1], _B3_IV[2], _B3_IV[3],
        counter & _M32, (counter >> 32) & _M32, block_len, flags,
    ]
    m = list(m_in)
    for r in range(7):
        _b3_g(s, 0, 4, 8, 12, m[0], m[1])
        _b3_g(s, 1, 5, 9, 13, m[2], m[3])
        _b3_g(s, 2, 6, 10, 14, m[4], m[5])
        _b3_g(s, 3, 7, 11, 15, m[6], m[7])
        _b3_g(s, 0, 5, 10, 15, m[8], m[9])
        _b3_g(s, 1, 6, 11, 12, m[10], m[11])
        _b3_g(s, 2, 7, 8, 13, m[12], m[13])
        _b3_g(s, 3, 4, 9, 14, m[14], m[15])
        if r < 6:
            m = [m[p] for p in _B3_PERM]
    for i in range(8):
        s[i] ^= s[i + 8]
        s[i + 8] ^= cv[i]
    return s

def _words16(block: bytes) -> list[int]:
    padded = block + b"\x00" * (64 - len(block))
    return list(struct.unpack("<16I", padded))

def blake3_256(data: bytes) -> bytes:
    cv_stack: list[list[int]] = []
    chunk_counter = 0
    pos = 0
    total = len(data)

    def chunk_output(chunk: bytes, ctr: int):
        cv = list(_B3_IV)
        cpos = 0
        blocks_done = 0
        while len(chunk) - cpos > 64:
            blk = chunk[cpos : cpos + 64]
            fl = _CHUNK_START if blocks_done == 0 else 0
            cv = _b3_compress(cv, _words16(blk), ctr, 64, fl)[:8]
            blocks_done += 1
            cpos += 64
        rem = chunk[cpos:]
        fl = (_CHUNK_START if blocks_done == 0 else 0) | _CHUNK_END
        return (cv, _words16(rem), ctr, len(rem), fl)

    if total == 0:
        out = chunk_output(b"", 0)
        words = _b3_compress(out[0], out[1], 0, out[3], out[4] | _ROOT)[:8]
        return struct.pack("<8I", *words)

    while total - pos > 1024:
        chunk = data[pos : pos + 1024]
        out = chunk_output(chunk, chunk_counter)
        new_cv = _b3_compress(out[0], out[1], out[2], out[3], out[4])[:8]
        chunk_counter += 1
        t = chunk_counter
        while (t & 1) == 0:
            left = cv_stack.pop()
            new_cv = _b3_compress(_B3_IV, left + new_cv, 0, 64, _PARENT)[:8]
            t >>= 1
        cv_stack.append(new_cv)
        pos += 1024

    out = chunk_output(data[pos:], chunk_counter)
    while cv_stack:
        left = cv_stack.pop()
        right = _b3_compress(out[0], out[1], out[2], out[3], out[4])[:8]
        out = (_B3_IV, left + right, 0, 64, _PARENT)
    words = _b3_compress(out[0], out[1], 0, out[3], out[4] | _ROOT)[:8]
    return struct.pack("<8I", *words)

def hmac_blake3_256(key: bytes, domain: bytes, msg: bytes) -> bytes:
    assert len(key) == 32
    ipad = bytes((key[i] if i < 32 else 0) ^ 0x36 for i in range(64))
    opad = bytes((key[i] if i < 32 else 0) ^ 0x5C for i in range(64))
    inner = blake3_256(ipad + domain + msg)
    return blake3_256(opad + inner)

# Self-test against official BLAKE3 test vectors on every invocation
assert blake3_256(b"").hex() == "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
assert blake3_256(b"abc").hex() == "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"

def pack_recovery_image(
    arch: str,
    out_path: Path,
    pkgs_dir: Path | None,
    build_epoch: int,
) -> tuple[bytes, str]:
    arch_id = ARCH_MAP[arch]
    files: list[tuple[str, int, bytes]] = [
        (
            "/sys/os-release",
            INODE_FLAG_SYSTEM,
            f"NAME=Liberate\nVERSION=0.1\nKERNEL=LB Kernel\nARCH={arch}\nFS=LBFSv2\n".encode("utf-8"),
        ),
        (
            "/sys/recovery-release",
            INODE_FLAG_SYSTEM,
            f"IMAGE=LBREC001\nVERSION=1\nARCH={arch}\nREADONLY=true\nSIGNED=hmac-blake3\nEPOCH={build_epoch}\n".encode("utf-8"),
        ),
    ]

    if pkgs_dir is not None and pkgs_dir.is_dir():
        for p in sorted(pkgs_dir.glob("*.lbp")):
            name = p.name
            if name.startswith("sys-"):
                continue
            vfs_path = f"/apps/pkgs/{name}"
            if len(vfs_path.encode("utf-8")) <= MAX_PATH_BYTES and len(files) < MAX_ENTRIES:
                files.append((vfs_path, INODE_FLAG_PACKAGE, p.read_bytes()))

    payload = bytearray()
    entries_raw = bytearray()
    for vfs_path, iflags, data in files:
        pb = vfs_path.encode("utf-8")
        assert 1 <= len(pb) <= MAX_PATH_BYTES
        off = len(payload)
        payload.extend(data)
        eraw = bytearray(ENTRY_BYTES)
        eraw[0 : len(pb)] = pb
        eraw[80] = len(pb)
        eraw[81] = iflags
        struct.pack_into("<II", eraw, 84, off, len(data))
        eraw[96:128] = blake3_256(data)
        entries_raw.extend(eraw)

    label = f"Liberate Recovery 0.1 {arch}".encode("utf-8")[:32]
    hdr = bytearray(HEADER_BYTES)
    hdr[0:8] = RECOVERY_IMG_MAGIC
    struct.pack_into(
        "<IHHQII",
        hdr,
        8,
        RECOVERY_IMG_VERSION,
        arch_id,
        REC_FLAG_READONLY | REC_FLAG_SIGNED,
        build_epoch,
        len(files),
        len(payload),
    )
    hdr[96 : 96 + len(label)] = label
    content_b3 = blake3_256(bytes(hdr[0:32]) + bytes(hdr[96:128]) + bytes(entries_raw) + bytes(payload))
    hdr[32:64] = content_b3
    sig = hmac_blake3_256(RECOVERY_SIGNING_KEY, RECOVERY_SIG_DOMAIN, bytes(hdr[0:64]) + bytes(hdr[96:128]))
    hdr[64:96] = sig

    img = bytes(hdr) + bytes(entries_raw) + bytes(payload)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    if out_path.exists():
        os.chmod(out_path, stat.S_IRUSR | stat.S_IWUSR | stat.S_IRGRP | stat.S_IROTH)
    out_path.write_bytes(img)
    # 設為 0444 唯讀屬性，防止意外覆寫
    os.chmod(out_path, stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)
    return img, content_b3.hex()

def verify_recovery_image(path: Path, expected_arch: str | None = None) -> dict:
    raw = path.read_bytes()
    if len(raw) < HEADER_BYTES or raw[0:8] != RECOVERY_IMG_MAGIC:
        raise ValueError(f"{path}: invalid magic")
    ver, arch_id, flags, epoch, entry_cnt, payload_len = struct.unpack_from("<IHHQII", raw, 8)
    if ver != RECOVERY_IMG_VERSION:
        raise ValueError(f"{path}: unsupported version {ver}")
    if (flags & (REC_FLAG_READONLY | REC_FLAG_SIGNED)) != (REC_FLAG_READONLY | REC_FLAG_SIGNED):
        raise ValueError(f"{path}: missing READONLY/SIGNED flags")
    if expected_arch is not None and arch_id != ARCH_MAP[expected_arch]:
        raise ValueError(f"{path}: arch mismatch ({arch_id} != {ARCH_MAP[expected_arch]})")
    expected_len = HEADER_BYTES + entry_cnt * ENTRY_BYTES + payload_len
    if len(raw) != expected_len:
        raise ValueError(f"{path}: length mismatch ({len(raw)} != {expected_len})")
    content_b3 = blake3_256(raw[0:32] + raw[96:128] + raw[HEADER_BYTES:])
    if content_b3 != raw[32:64]:
        raise ValueError(f"{path}: content BLAKE3 mismatch")
    sig = hmac_blake3_256(RECOVERY_SIGNING_KEY, RECOVERY_SIG_DOMAIN, raw[0:64] + raw[96:128])
    if sig != raw[64:96]:
        raise ValueError(f"{path}: HMAC-BLAKE3 signature invalid")
    p_off = HEADER_BYTES + entry_cnt * ENTRY_BYTES
    for i in range(entry_cnt):
        eoff = HEADER_BYTES + i * ENTRY_BYTES
        plen = raw[eoff + 80]
        doff, dlen = struct.unpack_from("<II", raw, eoff + 84)
        eb3 = raw[eoff + 96 : eoff + 128]
        chunk = raw[p_off + doff : p_off + doff + dlen]
        if blake3_256(chunk) != eb3:
            raise ValueError(f"{path}: entry {i} BLAKE3 mismatch")
        _ = raw[eoff : eoff + plen].decode("utf-8")
    return {
        "arch_id": arch_id,
        "entries": entry_cnt,
        "bytes": len(raw),
        "blake3": content_b3.hex(),
        "epoch": epoch,
    }

def main() -> int:
    ap = argparse.ArgumentParser(description="Pack & verify signed read-only Liberate recovery.img (LBREC001)")
    ap.add_argument("--arch", choices=sorted(ARCH_MAP.keys()))
    ap.add_argument("--all-archs", action="store_true", help="Pack & verify recovery.img for all 7 target architectures")
    ap.add_argument("--pkgs-dir", type=Path, default=None)
    ap.add_argument("--out", type=Path, default=None)
    ap.add_argument("--verify", type=Path, default=None)
    ap.add_argument("--epoch", type=int, default=int(time.time()))
    args = ap.parse_args()

    if args.verify is not None:
        info = verify_recovery_image(args.verify, args.arch)
        print(f"[LBREC001 VERIFIED] {args.verify} ({info['bytes']} B, entries={info['entries']}, b3={info['blake3'][:16]}...)")
        return 0

    if args.all_archs:
        for a in ALL_7_ARCHS:
            out_p = Path("build/recovery") / a / "recovery.img"
            pkgs_p = Path("build/pkgs") / a
            img, b3hex = pack_recovery_image(a, out_p, pkgs_p, args.epoch)
            info = verify_recovery_image(out_p, a)
            print(f"[LBREC001 OK] {a:12s} -> {out_p} ({len(img):6d} B, entries={info['entries']}, ro=0444, b3={b3hex[:16]}...)")
        return 0

    if not args.arch:
        ap.error("Specify --arch <arch>, --all-archs, or --verify <path>")
    out_p = args.out or (Path("build/recovery") / args.arch / "recovery.img")
    pkgs_p = args.pkgs_dir or (Path("build/pkgs") / args.arch)
    img, b3hex = pack_recovery_image(args.arch, out_p, pkgs_p, args.epoch)
    info = verify_recovery_image(out_p, args.arch)
    print(f"[LBREC001 OK] {args.arch} -> {out_p} ({len(img)} B, entries={info['entries']}, ro=0444, b3={b3hex[:16]}...)")
    return 0

if __name__ == "__main__":
    sys.exit(main())
