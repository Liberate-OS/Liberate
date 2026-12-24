#!/usr/bin/env python3
"""Liberate 6 大架構 QEMU 實機全自動驗收：階段 19（遠端套件、網路能力、自癒）+ Step 20B（sys-gpud）+ Step 21（note-pad.lbp）"""

from __future__ import annotations

import argparse
import http.server
import json
import os
import re
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ALL_ARCHES = ["x86_64", "aarch64", "riscv64", "loongarch64", "riscv32", "s390x"]

KEYMAP: dict[str, str | list[str]] = {
    "-": "minus",
    "_": ["shift", "minus"],
    ".": "dot",
    " ": "spc",
    "\n": "ret",
    "/": "slash",
    "?": ["shift", "slash"],
    ":": ["shift", "semicolon"],
    ";": "semicolon",
    "=": "equal",
    "&": ["shift", "7"],
    "%": ["shift", "5"],
}
for _c in "abcdefghijklmnopqrstuvwxyz0123456789":
    KEYMAP[_c] = _c


def start_pkg_http_server(pkg_dir: Path) -> tuple[http.server.ThreadingHTTPServer, int]:
    class PkgHandler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt: str, *args) -> None:
            print(f"  [HOST-PKG-HTTP] {fmt % args}", flush=True)

        def do_GET(self) -> None:
            clean = self.path.split("?", 1)[0].lstrip("/")
            target = (pkg_dir / clean).resolve()
            if not clean or not str(target).startswith(str(pkg_dir.resolve())) or not target.is_file():
                self.send_response(404)
                self.send_header("Content-Length", "0")
                self.send_header("Connection", "close")
                self.end_headers()
                return
            data = target.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(data)
            self.wfile.flush()

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), PkgHandler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, port


class QmpClient:
    def __init__(self, sock_path: str, timeout: float = 10.0) -> None:
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(timeout)
        self.sock.connect(sock_path)
        self.buf = b""
        self._read_event_or_greeting()
        self._cmd({"execute": "qmp_capabilities"})

    def _read_line(self) -> dict:
        while b"\n" not in self.buf:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise RuntimeError("QMP socket EOF")
            self.buf += chunk
        line, self.buf = self.buf.split(b"\n", 1)
        return json.loads(line.decode("utf-8", errors="replace"))

    def _read_event_or_greeting(self) -> None:
        for _ in range(16):
            msg = self._read_line()
            if "QMP" in msg or "event" in msg:
                return

    def _cmd(self, payload: dict) -> dict:
        self.sock.sendall((json.dumps(payload) + "\n").encode("utf-8"))
        for _ in range(64):
            msg = self._read_line()
            if "return" in msg or "error" in msg:
                return msg
        raise RuntimeError(f"QMP command timeout: {payload}")

    def screendump(self, out_path: Path) -> None:
        self._cmd({"execute": "screendump", "arguments": {"filename": str(out_path)}})

    def click_abs(self, x: int, y: int, w: int = 1024, h: int = 768) -> None:
        qx = max(0, min(32767, int(x * 32767 / max(1, w - 1))))
        qy = max(0, min(32767, int(y * 32767 / max(1, h - 1))))
        self._cmd({"execute": "input-send-event", "arguments": {"events": [
            {"type": "abs", "data": {"axis": "x", "value": qx}},
            {"type": "abs", "data": {"axis": "y", "value": qy}},
        ]}})
        time.sleep(0.05)
        self._cmd({"execute": "input-send-event", "arguments": {"events": [
            {"type": "btn", "data": {"down": True, "button": "left"}},
        ]}})
        time.sleep(0.05)
        self._cmd({"execute": "input-send-event", "arguments": {"events": [
            {"type": "btn", "data": {"down": False, "button": "left"}},
        ]}})

    def _tap_key(self, key: str | list[str]) -> None:
        keys = key if isinstance(key, list) else [key]
        qkeys = [{"type": "qcode", "data": k} for k in keys]
        if len(qkeys) > 1:
            for k in qkeys[:-1]:
                self._cmd({"execute": "input-send-event", "arguments": {
                    "events": [{"type": "key", "data": {"down": True, "key": k}}]
                }})
                time.sleep(0.03)
        self._cmd({"execute": "input-send-event", "arguments": {
            "events": [{"type": "key", "data": {"down": True, "key": qkeys[-1]}}]
        }})
        time.sleep(0.035)
        self._cmd({"execute": "input-send-event", "arguments": {
            "events": [{"type": "key", "data": {"down": False, "key": qkeys[-1]}}]
        }})
        if len(qkeys) > 1:
            for k in reversed(qkeys[:-1]):
                time.sleep(0.03)
                self._cmd({"execute": "input-send-event", "arguments": {
                    "events": [{"type": "key", "data": {"down": False, "key": k}}]
                }})
        time.sleep(0.045)

    def type_command(self, cmd: str) -> None:
        for ch in cmd:
            q = KEYMAP.get(ch)
            if q is not None:
                self._tap_key(q)
        time.sleep(0.20)
        self._tap_key("ret")
        time.sleep(0.30)

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass


class SerialRecorder:
    def __init__(self, stream, log_path: Path) -> None:
        self._lines: list[str] = []
        self._lock = threading.Lock()
        self._log = open(log_path, "w", encoding="utf-8", errors="replace")
        self._t = threading.Thread(target=self._reader, args=(stream,), daemon=True)
        self._t.start()

    def _reader(self, stream) -> None:
        while True:
            raw = stream.readline()
            if not raw:
                break
            line = raw.decode("utf-8", errors="replace").rstrip("\r\n")
            with self._lock:
                self._lines.append(line)
                self._log.write(line + "\n")
                self._log.flush()
            if any(k in line for k in ("[VIRTIO-BUS]", "[VFSD]", "[NETD]", "[GPUD]", "[NET-TERM]", "PANIC", "==> [")):
                print(f"  [SER] {line}", flush=True)

    def cursor(self) -> int:
        with self._lock:
            return len(self._lines)

    def wait_for(self, pattern: str, start_idx: int, timeout_s: float) -> tuple[int, str] | None:
        rx = re.compile(pattern)
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            with self._lock:
                for i in range(start_idx, len(self._lines)):
                    if rx.search(self._lines[i]):
                        return i, self._lines[i]
            time.sleep(0.2)
        return None

    def close(self) -> None:
        try:
            self._log.close()
        except OSError:
            pass


def ppm_has_pixels(ppm_path: Path) -> bool:
    if not ppm_path.is_file():
        return False
    data = ppm_path.read_bytes()
    parts = data.split(b"\n", 3)
    if len(parts) < 4 or parts[0] != b"P6":
        return False
    payload = parts[3]
    return any(b != 0 for b in payload[: min(len(payload), 4096)])


def wait_for_socket(sock_path: str, timeout_s: float, proc: subprocess.Popen) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"QEMU exited early with rc={proc.returncode}")
        if os.path.exists(sock_path):
            return
        time.sleep(0.25)
    raise RuntimeError(f"QMP socket timeout after {timeout_s}s")


def run_single_arch(arch: str, args: argparse.Namespace, root: Path) -> dict:
    build_dir = root / "build"
    pkg_dir = build_dir / "pkgs" / arch
    log_path = build_dir / f"qemu-19-20b-{arch}.log"
    boot_ppm = build_dir / f"qemu-19-20b-{arch}-boot.ppm"
    heal_ppm = build_dir / f"qemu-19-20b-{arch}-heal.ppm"

    http_srv, http_port = start_pkg_http_server(pkg_dir)
    tmpdir = tempfile.mkdtemp(prefix=f"lb-{arch}-", dir="/tmp")
    sock_path = os.path.join(tmpdir, "qmp.sock")

    env = os.environ.copy()
    env["NOGRAPHIC"] = "1"
    env["VIRTIO_NET"] = "1"
    extra = env.get("QEMU_EXTRA_ARGS", "").strip()
    env["QEMU_EXTRA_ARGS"] = f"{extra} -qmp unix:{sock_path},server,nowait".strip()

    checks: list[dict] = []

    def check(name: str, ok: bool, detail: str) -> None:
        checks.append({"name": name, "ok": ok, "detail": detail})
        print(f"  [{'PASS' if ok else 'FAIL'}] {arch}/{name}: {detail}", flush=True)

    proc = subprocess.Popen(
        ["bash", "build-tools/run-qemu.sh", arch],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        bufsize=0,
        start_new_session=True,
    )
    assert proc.stdout is not None
    rec = SerialRecorder(proc.stdout, log_path)
    qmp: QmpClient | None = None
    try:
        wait_for_socket(sock_path, args.build_timeout, proc)
        qmp = QmpClient(sock_path)

        m_bus = rec.wait_for(r"\[VIRTIO-BUS\] PASS", 0, args.boot_timeout)
        check("virtio-bus", bool(m_bus), m_bus[1] if m_bus else "missing [VIRTIO-BUS] PASS")
        if not m_bus:
            return {"arch": arch, "ok": False, "checks": checks, "log": str(log_path)}

        m_vfs = rec.wait_for(r"\[VFSD\].*pid=1\b", 0, args.boot_timeout)
        check("vfsd-boot", bool(m_vfs), m_vfs[1] if m_vfs else "missing [VFSD] pid=1")

        m_net = rec.wait_for(r"\[NETD\].*pid=1\b", 0, args.boot_timeout)
        check("netd-boot", bool(m_net), m_net[1] if m_net else "missing [NETD] pid=1")

        m_gpu = rec.wait_for(r"\[GPUD\].*pid=1\b", 0, args.boot_timeout)
        check("gpud-boot", bool(m_gpu), m_gpu[1] if m_gpu else "missing [GPUD] pid=1")

        time.sleep(2.5)
        try:
            qmp.screendump(boot_ppm)
            time.sleep(0.3)
            check("framebuffer-non-empty", ppm_has_pixels(boot_ppm), str(boot_ppm.name))
        except Exception as e:
            check("framebuffer-non-empty", False, str(e))

        qmp.click_abs(336, 746, 1024, 768)
        time.sleep(0.4)

        # Step 20B: gpu-stat & gpu-crash #PF 自癒
        c0 = rec.cursor()
        qmp.type_command("gpu-stat")
        m_gstat = rec.wait_for(r"\[NET-TERM\].*\[gpud\]\s+mode=user-space-ipc", c0, args.cmd_timeout)
        check("20b-gpu-stat", bool(m_gstat), m_gstat[1] if m_gstat else "no user-space gpud status")

        c1 = rec.cursor()
        qmp.type_command("gpu-crash")
        m_gheal = rec.wait_for(r"\[NET-TERM\].*\[HEAL \].*gpud.*pid=#2", c1, args.cmd_timeout)
        check("20b-gpu-crash-heal", bool(m_gheal), m_gheal[1] if m_gheal else "no gpud #PF recovery to pid=#2")

        time.sleep(0.8)
        try:
            qmp.screendump(heal_ppm)
            time.sleep(0.3)
            check("20b-post-heal-fb", ppm_has_pixels(heal_ppm), str(heal_ppm.name))
        except Exception as e:
            check("20b-post-heal-fb", False, str(e))

        def fail_dump(step: str) -> None:
            try:
                qmp.screendump(build_dir / f"qemu-19-20b-{arch}-fail-{step}.ppm")
                time.sleep(0.2)
            except Exception:
                pass

        # Stage 19: DHCP + 遠端套件下載 + 網路能力控制 + net-crash 自癒（每步留 0.8s 讓 TCG 重繪完成）
        c2 = rec.cursor()
        qmp.type_command("dhcp")
        m_dhcp = rec.wait_for(r"\[NET-TERM\].*DHCP ACK", c2, args.cmd_timeout)
        check("19-dhcp", bool(m_dhcp), m_dhcp[1] if m_dhcp else "missing DHCP ACK")
        if not m_dhcp:
            fail_dump("dhcp")
        time.sleep(0.8)

        c3 = rec.cursor()
        qmp.type_command(f"pkg fetch http://10.0.2.2:{http_port}/net-pulse.lbp")
        m_fetch = rec.wait_for(r"\[NET-TERM\].*installed.*net-pulse", c3, args.cmd_timeout)
        check("19-pkg-fetch", bool(m_fetch), m_fetch[1] if m_fetch else "pkg fetch did not confirm")
        if not m_fetch:
            fail_dump("pkg-fetch")
        time.sleep(0.8)

        # Step 21: note-pad.lbp 套件完整性、經 HTTP/sys-netd/sys-vfsd 遠端安裝與畫面確認
        np_lbp = pkg_dir / "note-pad.lbp"
        np_rv_lbp = pkg_dir / "note-pad-rv64.lbp"
        np_ok = np_lbp.is_file() and np_lbp.read_bytes()[:4] == b"LBP1"
        rv_ok = (arch == "riscv64") or (np_rv_lbp.is_file() and np_rv_lbp.read_bytes()[:4] == b"LBP1")
        np_detail = f"native={np_lbp.stat().st_size if np_lbp.is_file() else 0}B"
        if arch != "riscv64":
            np_detail += f", rv64={np_rv_lbp.stat().st_size if np_rv_lbp.is_file() else 0}B"
        check("21-lbp-present", np_ok and rv_ok, np_detail)

        c3_np = rec.cursor()
        qmp.type_command(f"pkg fetch http://10.0.2.2:{http_port}/note-pad.lbp")
        m_np = rec.wait_for(r"\[NET-TERM\].*installed.*note-pad", c3_np, max(args.cmd_timeout, 45))
        check("21-pkg-fetch-notepad", bool(m_np), m_np[1] if m_np else "note-pad.lbp pkg fetch did not confirm")
        if not m_np:
            fail_dump("pkg-fetch-notepad")
        time.sleep(0.8)

        step21_ppm = build_dir / f"qemu-19-20b-{arch}-step21.ppm"
        try:
            qmp.screendump(step21_ppm)
            time.sleep(0.3)
            check("21-post-notepad-fb", ppm_has_pixels(step21_ppm), str(step21_ppm.name))
        except Exception as e:
            check("21-post-notepad-fb", False, str(e))

        c4 = rec.cursor()
        qmp.type_command("net-caps")
        m_caps = rec.wait_for(r"\[NET-TERM\].*(caps|net-caps|no active|DEFAULT-DENY|slot)", c4, args.cmd_timeout)
        check("19-net-caps", bool(m_caps), m_caps[1] if m_caps else "net-caps no reply")
        if not m_caps:
            fail_dump("net-caps")
        time.sleep(0.8)

        c5 = rec.cursor()
        qmp.type_command("net-crash")
        m_nheal = rec.wait_for(r"\[NET-TERM\].*\[HEAL \].*netd.*pid=#2", c5, args.cmd_timeout)
        check("19-net-crash-heal", bool(m_nheal), m_nheal[1] if m_nheal else "no netd #PF recovery to pid=#2")
        if not m_nheal:
            fail_dump("net-crash")

        ok_all = all(item["ok"] for item in checks)
        return {"arch": arch, "ok": ok_all, "checks": checks, "log": str(log_path)}
    except Exception as exc:
        check("harness", False, str(exc))
        return {"arch": arch, "ok": False, "checks": checks, "log": str(log_path)}
    finally:
        if qmp is not None:
            qmp.close()
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
        except Exception:
            pass
        proc.wait(timeout=5)
        rec.close()
        http_srv.shutdown()


def main() -> int:
    ap = argparse.ArgumentParser(description="6-arch QEMU live verification for Stage 19, Step 20B & Step 21")
    ap.add_argument("arches", nargs="*", default=ALL_ARCHES, help="Target arch list (default: all 6)")
    ap.add_argument("--build-timeout", type=int, default=300)
    ap.add_argument("--boot-timeout", type=int, default=90)
    ap.add_argument("--cmd-timeout", type=int, default=25)
    ap.add_argument("--json-out", default="build/verify-19-20b-report.json")
    args = ap.parse_args()

    root = Path(__file__).resolve().parent.parent
    os.chdir(root)
    report = []
    for arch in args.arches:
        if arch not in ALL_ARCHES:
            print(f"[ERR] unknown arch: {arch}", file=sys.stderr)
            return 2
        print(f"\n=== [LIVE QEMU] {arch} ===", flush=True)
        report.append(run_single_arch(arch, args, root))

    out_path = root / args.json_out
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")

    passed = sum(1 for r in report if r["ok"])
    print(f"\nSummary: {passed}/{len(report)} architectures PASSED (report: {out_path})")
    return 0 if passed == len(report) else 1


if __name__ == "__main__":
    raise SystemExit(main())
