#!/usr/bin/env python3
"""
Liberate Stage 26C Local LibreSSL TLS 1.3 Verification Server.
- Enforces TLS 1.3 (no TLS 1.2 downgrade) and logs negotiated cipher per request.
- Serves verified /sysroot/* directly from build/recovery/<arch>/recovery.img (LBREC001).
- Serves /sysroot-bad/* with corrupted bytes to verify client-side BLAKE3 rejection.
- Accepts PUT /backup/<name> and GET /backup/<name> for LBCBK001 AEAD envelopes.
"""
from __future__ import annotations

import argparse
import hashlib
import http.server
import ssl
import struct
import subprocess
import sys
from pathlib import Path

RECOVERY_IMG_MAGIC = b"LBREC001"
HEADER_BYTES = 128
ENTRY_BYTES = 128


def load_lbrec_entries(img_path: Path) -> dict[str, bytes]:
    raw = img_path.read_bytes()
    if len(raw) < HEADER_BYTES or raw[0:8] != RECOVERY_IMG_MAGIC:
        raise ValueError(f"{img_path} is not a valid LBREC001 recovery.img")
    _ver, _arch_id, _flags, _epoch, entry_cnt, payload_len = struct.unpack_from("<IHHQII", raw, 8)
    p_off = HEADER_BYTES + entry_cnt * ENTRY_BYTES
    if len(raw) != p_off + payload_len:
        raise ValueError(f"{img_path} truncated or size mismatch")
    files: dict[str, bytes] = {}
    for i in range(entry_cnt):
        eoff = HEADER_BYTES + i * ENTRY_BYTES
        plen = raw[eoff + 80]
        vpath = raw[eoff : eoff + plen].decode("utf-8")
        doff, dlen = struct.unpack_from("<II", raw, eoff + 84)
        files[vpath] = raw[p_off + doff : p_off + doff + dlen]
    return files


def ensure_ecdsa_cert(cert_dir: Path, regen: bool) -> tuple[Path, Path, str]:
    cert_dir.mkdir(parents=True, exist_ok=True)
    key_path = cert_dir / "server-key.pem"
    cert_path = cert_dir / "server-cert.pem"
    if regen or not key_path.is_file() or not cert_path.is_file():
        subprocess.run(
            ["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(key_path)],
            check=True,
        )
        subprocess.run(
            [
                "openssl", "req", "-new", "-x509",
                "-key", str(key_path),
                "-out", str(cert_path),
                "-days", "30",
                "-subj", "/CN=10.0.2.2",
            ],
            check=True,
        )
    der = ssl.PEM_cert_to_DER_cert(cert_path.read_text(encoding="utf-8"))
    pin_sha256 = hashlib.sha256(der).hexdigest()
    return key_path, cert_path, pin_sha256


class LiberateTestHandler(http.server.BaseHTTPRequestHandler):
    sysroot_files: dict[str, bytes] = {}
    backup_dir: Path = Path("build/tls13-test/backups")
    backups: dict[str, bytes] = {}

    def _tls_tag(self) -> str:
        try:
            ver = self.connection.version()
            ciph = self.connection.cipher()
            cname = ciph[0] if ciph else "unknown"
            return f"{ver}/{cname}"
        except Exception:
            return "PLAIN"

    def _send_bytes(self, code: int, body: bytes, content_type: str = "application/octet-stream") -> None:
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        if body:
            self.wfile.write(body)

    def log_message(self, fmt: str, *args) -> None:
        sys.stdout.write(f"[{self._tls_tag()}] {self.address_string()} - {fmt % args}\n")
        sys.stdout.flush()

    def do_GET(self) -> None:
        path = self.path.split("?", 1)[0]
        if path == "/health":
            self._send_bytes(200, b"Liberate TLS 1.3 Test Server OK\n", "text/plain")
            return

        if path.startswith("/sysroot-bad/"):
            rel = path[len("/sysroot-bad") :]
            self.log_message("MIRROR-TAMPER GET %s -> returning corrupted bytes", rel)
            self._send_bytes(200, b"CORRUPTED_MIRROR_PAYLOAD_MUST_BE_REJECTED")
            return

        if path.startswith("/sysroot/"):
            rel = path[len("/sysroot") :]
            data = self.sysroot_files.get(rel)
            if data is None:
                self._send_bytes(404, b"not found\n", "text/plain")
                return
            self.log_message("MICRO-HEAL GET %s (%d B)", rel, len(data))
            self._send_bytes(200, data)
            return

        if path.startswith("/backup/"):
            name = path[len("/backup/") :].strip("/")
            if not name or "/" in name or ".." in name:
                self._send_bytes(400, b"invalid backup name\n", "text/plain")
                return
            blob = self.backups.get(name)
            if blob is None:
                f = self.backup_dir / name
                if f.is_file():
                    blob = f.read_bytes()
            if blob is None:
                self._send_bytes(404, b"backup not found\n", "text/plain")
                return
            self.log_message("CLOUD-RESTORE GET /backup/%s (%d B)", name, len(blob))
            self._send_bytes(200, blob)
            return

        self._send_bytes(404, b"unknown endpoint\n", "text/plain")

    def do_PUT(self) -> None:
        path = self.path.split("?", 1)[0]
        if not path.startswith("/backup/"):
            self._send_bytes(404, b"PUT only supported under /backup/<name>\n", "text/plain")
            return
        name = path[len("/backup/") :].strip("/")
        if not name or "/" in name or ".." in name:
            self._send_bytes(400, b"invalid backup name\n", "text/plain")
            return
        cl = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(cl) if cl > 0 else b""
        magic_ok = body[:8] == b"LBCBK001"
        has_plain_leak = b"LIBERATE_DEFAULT_AURORA_WALLPAPER" in body
        self.backup_dir.mkdir(parents=True, exist_ok=True)
        (self.backup_dir / name).write_bytes(body)
        self.backups[name] = body
        sha = hashlib.sha256(body).hexdigest()[:16]
        self.log_message(
            "CLOUD-BACKUP PUT /backup/%s (%d B, magic_LBCBK001=%s, plaintext_leak=%s, sha256=%s...)",
            name, len(body), magic_ok, has_plain_leak, sha,
        )
        self._send_bytes(201, b"stored\n", "text/plain")


class ReusableThreadingHTTPServer(http.server.ThreadingHTTPServer):
    allow_reuse_address = True


def main() -> int:
    ap = argparse.ArgumentParser(description="Liberate 26C local LibreSSL TLS 1.3 test server")
    ap.add_argument("--arch", default="x86_64")
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=8443)
    ap.add_argument("--regen-cert", action="store_true")
    args = ap.parse_args()

    rec_img = Path("build/recovery") / args.arch / "recovery.img"
    if not rec_img.is_file():
        print(f"[ERROR] Missing {rec_img}. Run: python3 build-tools/pack-recovery-img.py --arch {args.arch}")
        return 1

    work_dir = Path("build/tls13-test")
    key_path, cert_path, pin_hex = ensure_ecdsa_cert(work_dir, args.regen_cert)
    sysroot = load_lbrec_entries(rec_img)

    LiberateTestHandler.sysroot_files = sysroot
    LiberateTestHandler.backup_dir = work_dir / "backups"

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    if not hasattr(ssl, "TLSVersion"):
        print(f"[ERROR] Python ssl ({ssl.OPENSSL_VERSION}) lacks TLSVersion API; use Homebrew python3.")
        return 1
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))

    httpd = ReusableThreadingHTTPServer((args.host, args.port), LiberateTestHandler)
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)

    print("=" * 72)
    print(f"TLS Library    : {ssl.OPENSSL_VERSION} (TLS 1.3 ONLY)")
    print(f"Listening      : https://{args.host}:{args.port}  (QEMU guest gateway: 10.0.2.2:{args.port})")
    print(f"Recovery Image : {rec_img} ({len(sysroot)} verified sysroot files)")
    for k, v in sorted(sysroot.items()):
        print(f"  - /sysroot{k} ({len(v)} B)")
    print(f"Cert SHA256 Pin: {pin_hex}")
    print("-" * 72)
    print("Guest Terminal Quick Commands (QEMU SLIRP -> 10.0.2.2):")
    print(f"  1) http-get https://10.0.2.2:{args.port}/health")
    print(f"  2) sys-heal https://10.0.2.2:{args.port}/sysroot {pin_hex}")
    print(f"  3) sys-heal https://10.0.2.2:{args.port}/sysroot-bad {pin_hex}   # must reject")
    print(f"  4) cloud-backup https://10.0.2.2:{args.port}/backup/profile.bin {pin_hex}")
    print(f"  5) cloud-restore https://10.0.2.2:{args.port}/backup/profile.bin {pin_hex}")
    print("=" * 72)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n[STOP] TLS 1.3 test server stopped.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
