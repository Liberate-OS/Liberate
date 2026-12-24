#!/usr/bin/env python3
"""自動化 QEMU 實機 User-Space netd 驗收（DHCP / Ping / DNS / HTTP/1.1 Content-Length + Chunked / #PF 自癒）"""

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

HELLO_BODY = b"Liberate 18C-4 Host HTTP OK!\n"
CHUNKED_PARTS = (b"Liberate ", b"Chunked ", b"18C-4!\n")
CHUNKED_BODY = b"".join(CHUNKED_PARTS)


def fnv1a_64(data: bytes) -> str:
    h = 0xCBF29CE484222325
    for b in data:
        h ^= b
        h = (h * 0x0100000001B3) & 0xFFFFFFFFFFFFFFFF
    return f"{h:016x}"


# 每個字元對應單一 qcode 或組合鍵（支援 Shift+: / Shift+大寫 等）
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

WATCH_PATTERNS = (
    "[VIRTIO-BUS]",
    "[VFSD]",
    "[NETD]",
    "[NETD-SELF-HEAL]",
    "[NET-TERM]",
    "PANIC",
    "panic",
    "==> [",
)


def start_local_http_server() -> tuple[http.server.ThreadingHTTPServer, int]:
    class TestHandler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt: str, *args) -> None:
            print(f"  [HOST-HTTP] {fmt % args}", flush=True)

        def do_GET(self) -> None:
            if self.path == "/hello.txt":
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(HELLO_BODY)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(HELLO_BODY)
                self.wfile.flush()
            elif self.path == "/chunked":
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Transfer-Encoding", "chunked")
                self.send_header("Connection", "close")
                self.end_headers()
                for part in CHUNKED_PARTS:
                    self.wfile.write(f"{len(part):x}\r\n".encode("ascii") + part + b"\r\n")
                    self.wfile.flush()
                    time.sleep(0.02)
                self.wfile.write(b"0\r\n\r\n")
                self.wfile.flush()
            else:
                msg = b"not found\n"
                self.send_response(404)
                self.send_header("Content-Length", str(len(msg)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(msg)

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), TestHandler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, port


class QmpClient:
    def __init__(self, sock_path: str, timeout: float = 15.0):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(timeout)
        self.sock.connect(sock_path)
        self.buf = b""
        greeting = self._read_msg()
        if "QMP" not in greeting:
            raise RuntimeError(f"unexpected QMP greeting: {greeting}")
        self.cmd("qmp_capabilities")

    def _read_msg(self) -> dict:
        while True:
            nl = self.buf.find(b"\n")
            if nl != -1:
                line = self.buf[:nl].decode("utf-8", errors="replace").strip()
                self.buf = self.buf[nl + 1 :]
                if line:
                    return json.loads(line)
                continue
            chunk = self.sock.recv(4096)
            if not chunk:
                raise EOFError("QMP socket closed")
            self.buf += chunk

    def cmd(self, execute: str, arguments: dict | None = None) -> dict:
        payload: dict = {"execute": execute}
        if arguments is not None:
            payload["arguments"] = arguments
        self.sock.sendall((json.dumps(payload) + "\n").encode("utf-8"))
        while True:
            msg = self._read_msg()
            if "return" in msg:
                return msg["return"]
            if "error" in msg:
                raise RuntimeError(f"QMP error for {execute}: {msg['error']}")

    def click_abs(self, x: int, y: int, screen_w: int = 1024, screen_h: int = 768) -> None:
        ax = max(0, min(32767, int(round(x * 32767 / max(1, screen_w - 1)))))
        ay = max(0, min(32767, int(round(y * 32767 / max(1, screen_h - 1)))))
        self.cmd(
            "input-send-event",
            {
                "events": [
                    {"type": "abs", "data": {"axis": "x", "value": ax}},
                    {"type": "abs", "data": {"axis": "y", "value": ay}},
                ]
            },
        )
        time.sleep(0.10)
        self.cmd(
            "input-send-event",
            {"events": [{"type": "btn", "data": {"down": True, "button": "left"}}]},
        )
        time.sleep(0.12)
        self.cmd(
            "input-send-event",
            {"events": [{"type": "btn", "data": {"down": False, "button": "left"}}]},
        )
        time.sleep(0.45)

    def send_qcodes(self, qcodes: str | list[str], hold_ms: int = 35) -> None:
        keys = [qcodes] if isinstance(qcodes, str) else qcodes
        self.cmd(
            "send-key",
            {
                "keys": [{"type": "qcode", "data": k} for k in keys],
                "hold-time": hold_ms,
            },
        )

    def type_command(self, text: str) -> None:
        for ch in text:
            if ch in KEYMAP:
                spec = KEYMAP[ch]
            elif "A" <= ch <= "Z":
                spec = ["shift", ch.lower()]
            else:
                raise ValueError(f"unsupported char for send-key: {ch!r}")
            self.send_qcodes(spec)
            time.sleep(0.065)
        time.sleep(0.15)
        self.send_qcodes("ret")
        time.sleep(0.25)

    def screendump(self, out_path: Path) -> None:
        self.cmd("screendump", {"filename": str(out_path.resolve())})

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass


def read_ppm_p6(path: Path) -> tuple[int, int, bytes]:
    data = path.read_bytes()
    pos = 0
    tokens: list[bytes] = []
    n = len(data)
    while len(tokens) < 4:
        while pos < n and data[pos] in b" \t\r\n":
            pos += 1
        if pos < n and data[pos : pos + 1] == b"#":
            while pos < n and data[pos : pos + 1] != b"\n":
                pos += 1
            continue
        start = pos
        while pos < n and data[pos] not in b" \t\r\n#":
            pos += 1
        if start == pos:
            break
        tokens.append(data[start:pos])
    if len(tokens) < 4 or tokens[0] != b"P6":
        raise ValueError(f"not a binary P6 PPM: {path}")
    w, h, maxval = int(tokens[1]), int(tokens[2]), int(tokens[3])
    if maxval != 255:
        raise ValueError(f"unsupported PPM maxval: {maxval}")
    if pos < n and data[pos] in b" \t\r\n":
        pos += 1
    rgb = data[pos : pos + w * h * 3]
    if len(rgb) != w * h * 3:
        raise ValueError(f"truncated PPM pixel buffer: {len(rgb)} != {w * h * 3}")
    return w, h, rgb


def detect_terminal_pill_center(ppm_path: Path) -> tuple[int, int, int, int, list[tuple[int, int]]]:
    w, h, rgb = read_ppm_p6(ppm_path)
    bar_h = 44 if h >= 400 else 18
    bar_y = h - bar_h
    click_y = bar_y + bar_h // 2
    sample_y = bar_y + (8 if bar_h >= 40 else 3)

    def px(x: int, y: int) -> tuple[int, int, int]:
        off = (y * w + x) * 3
        return rgb[off], rgb[off + 1], rgb[off + 2]

    gap_xs = [x for x in range(188, min(198, w))]
    if not gap_xs:
        return 336, click_y, w, h, []
    rs = sorted(px(x, sample_y)[0] for x in gap_xs)
    gs = sorted(px(x, sample_y)[1] for x in gap_xs)
    bs = sorted(px(x, sample_y)[2] for x in gap_xs)
    mid = len(gap_xs) // 2
    bg = (rs[mid], gs[mid], bs[mid])

    runs: list[tuple[int, int]] = []
    in_run = False
    start_x = 0
    last_hit = 0
    for x in range(196, min(720, w)):
        r, g, b = px(x, sample_y)
        dist = abs(r - bg[0]) + abs(g - bg[1]) + abs(b - bg[2])
        if dist > 16:
            if not in_run:
                start_x = x
                in_run = True
            last_hit = x
        elif in_run and x - last_hit > 1:
            if last_hit - start_x >= 32:
                runs.append((start_x, last_hit))
            in_run = False
    if in_run and last_hit - start_x >= 32:
        runs.append((start_x, last_hit))

    if len(runs) >= 2:
        x0, x1 = runs[1]
        return (x0 + x1) // 2, click_y, w, h, runs
    return 336, click_y, w, h, runs


class SerialRecorder:
    def __init__(self, stream, log_path: Path):
        self.stream = stream
        self.log_fp = log_path.open("w", encoding="utf-8", errors="replace")
        self.lock = threading.Lock()
        self.lines: list[str] = []
        self.closed = False
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _run(self) -> None:
        buf = b""
        while True:
            chunk = self.stream.read(1)
            if not chunk:
                break
            if chunk == b"\r":
                continue
            if chunk == b"\n":
                line = buf.decode("utf-8", errors="replace")
                buf = b""
                self._record(line)
            else:
                buf += chunk
        if buf:
            self._record(buf.decode("utf-8", errors="replace"))
        with self.lock:
            self.closed = True
            self.log_fp.flush()

    def _record(self, line: str) -> None:
        with self.lock:
            self.lines.append(line)
            self.log_fp.write(line + "\n")
            self.log_fp.flush()
        if any(p in line for p in WATCH_PATTERNS):
            print(f"  | {line}", flush=True)

    def cursor(self) -> int:
        with self.lock:
            return len(self.lines)

    def wait_for(self, pattern: str, start_idx: int, timeout_s: float) -> tuple[int, str] | None:
        rx = re.compile(pattern)
        deadline = time.monotonic() + timeout_s
        idx = start_idx
        while time.monotonic() < deadline:
            with self.lock:
                cur_len = len(self.lines)
                while idx < cur_len:
                    ln = self.lines[idx]
                    if rx.search(ln):
                        return idx, ln
                    idx += 1
                is_closed = self.closed
            if is_closed:
                return None
            time.sleep(0.05)
        return None

    def close(self) -> None:
        self.thread.join(timeout=2.0)
        with self.lock:
            self.log_fp.close()


def wait_for_socket(path: str, timeout_s: float, proc: subprocess.Popen) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if os.path.exists(path):
            return
        if proc.poll() is not None:
            raise RuntimeError(f"QEMU exited early with code {proc.returncode}")
        time.sleep(0.15)
    raise TimeoutError(f"QMP socket not created within {timeout_s}s: {path}")


def main() -> int:
    ap = argparse.ArgumentParser(description="Automated QEMU live verification for user-space netd (Step 18C-4)")
    ap.add_argument("arch", nargs="?", default="x86_64", help="Target arch (default: x86_64)")
    ap.add_argument("--term-x", type=int, default=None, help="Override Terminal taskbar pill X")
    ap.add_argument("--term-y", type=int, default=None, help="Override Terminal taskbar pill Y")
    ap.add_argument("--skip-dns", action="store_true", help="Skip dns example.com command")
    ap.add_argument("--allow-dns-fail", action="store_true", help="Accept DNS error/timeout without failing")
    ap.add_argument("--skip-http", action="store_true", help="Skip host HTTP/1.1 fetch checks")
    ap.add_argument("--build-timeout", type=int, default=300, help="Seconds to wait for build + QMP socket")
    ap.add_argument("--boot-timeout", type=int, default=90, help="Seconds to wait for [NETD] online")
    ap.add_argument("--cmd-timeout", type=int, default=25, help="Seconds to wait per command reply")
    args = ap.parse_args()

    root = Path(__file__).resolve().parent.parent
    os.chdir(root)
    build_dir = root / "build"
    build_dir.mkdir(exist_ok=True)
    log_path = build_dir / f"qemu-net-{args.arch}.log"
    boot_ppm = build_dir / f"qemu-net-{args.arch}-boot.ppm"
    toast_ppm = build_dir / f"qemu-net-{args.arch}-toast.ppm"

    http_srv = None
    http_port = 0
    if not args.skip_http:
        http_srv, http_port = start_local_http_server()
        print(f"[verify] Host HTTP/1.1 server listening on 127.0.0.1:{http_port} (guest -> 10.0.2.2:{http_port})")

    tmpdir = tempfile.mkdtemp(prefix="lbqmp-", dir="/tmp")
    sock_path = os.path.join(tmpdir, "qmp.sock")
    env = os.environ.copy()
    env["NOGRAPHIC"] = "1"
    env["VIRTIO_NET"] = "1"
    existing_extra = env.get("QEMU_EXTRA_ARGS", "").strip()
    env["QEMU_EXTRA_ARGS"] = (f"{existing_extra} -qmp unix:{sock_path},server,nowait").strip()

    print(f"[verify] Launching run-qemu.sh {args.arch} (NOGRAPHIC=1, QMP={sock_path})")
    proc = subprocess.Popen(
        ["bash", "build-tools/run-qemu.sh", args.arch],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        bufsize=0,
        start_new_session=True,
    )
    assert proc.stdout is not None
    rec = SerialRecorder(proc.stdout, log_path)
    qmp: QmpClient | None = None
    results: list[tuple[str, bool, str]] = []

    def record_result(name: str, ok: bool, detail: str) -> None:
        results.append((name, ok, detail))
        tag = "PASS" if ok else "FAIL"
        print(f"[{tag}] {name}: {detail}", flush=True)

    try:
        wait_for_socket(sock_path, args.build_timeout, proc)
        qmp = QmpClient(sock_path)

        m_vbus = rec.wait_for(r"\[VIRTIO-BUS\] PASS.*NetBound=([1-9]\d*)", 0, args.boot_timeout)
        if not m_vbus:
            record_result("virtio-net-bind", False, "missing [VIRTIO-BUS] PASS with NetBound>=1")
            return 1
        record_result("virtio-net-bind", True, m_vbus[1].strip())

        m_netd = rec.wait_for(r"\[NETD\].*pid=1\b", 0, args.boot_timeout)
        if not m_netd:
            record_result("netd-boot", False, "missing [NETD] online pid=1")
            return 1
        record_result("netd-boot", True, m_netd[1].strip())

        time.sleep(2.5)
        screen_w, screen_h = 1024, 768
        tx, ty = 336, 746
        try:
            qmp.screendump(boot_ppm)
            time.sleep(0.2)
            dx, dy, screen_w, screen_h, runs = detect_terminal_pill_center(boot_ppm)
            tx, ty = dx, dy
            print(f"[verify] screendump={boot_ppm.name} ({screen_w}x{screen_h}), pill_runs={runs} -> click=({tx},{ty})")
        except Exception as e:
            print(f"[warn] screendump/pill detection skipped ({e}), using fallback ({tx},{ty})")

        if args.term_x is not None:
            tx = args.term_x
        if args.term_y is not None:
            ty = args.term_y

        # 1) net-stat（未跑 DHCP 前應為 dhcp=STATIC）
        c0 = rec.cursor()
        qmp.click_abs(tx, ty, screen_w, screen_h)
        time.sleep(0.4)
        qmp.type_command("net-stat")
        m_stat = rec.wait_for(r"\[NET-TERM\].*mode=user-space IPC.*pid=#1", c0, min(8, args.cmd_timeout))
        if not m_stat:
            alt_x = 336 if tx != 336 else 310
            print(f"[warn] no [NET-TERM] after clicking ({tx},{ty}), retrying at ({alt_x},{ty})")
            c0 = rec.cursor()
            qmp.click_abs(alt_x, ty, screen_w, screen_h)
            time.sleep(0.4)
            qmp.type_command("net-stat")
            m_stat = rec.wait_for(r"\[NET-TERM\].*mode=user-space IPC.*pid=#1", c0, args.cmd_timeout)
        if not m_stat:
            record_result("net-stat-init", False, "no [NET-TERM] mode=user-space IPC | pid=#1 reply")
            return 1
        record_result("net-stat-init", True, m_stat[1].strip())

        # 2) dhcp 動態取得 SLIRP 租約，並再以 net-stat 確認 dhcp=LEASED
        c_dhcp = rec.cursor()
        qmp.type_command("dhcp")
        m_dhcp = rec.wait_for(r"\[NET-TERM\]\s+DHCP ACK ip=\d+\.\d+\.\d+\.\d+", c_dhcp, args.cmd_timeout)
        if not m_dhcp:
            record_result("dhcp-acquire", False, "no DHCP ACK reply from QEMU SLIRP")
            return 1
        record_result("dhcp-acquire", True, m_dhcp[1].strip())

        c_stat2 = rec.cursor()
        qmp.type_command("net-stat")
        m_leased = rec.wait_for(r"\[NET-TERM\].*dhcp=LEASED", c_stat2, args.cmd_timeout)
        if not m_leased:
            record_result("net-stat-leased", False, "net-stat did not report dhcp=LEASED")
            return 1
        record_result("net-stat-leased", True, m_leased[1].strip())

        # 3) ping 10.0.2.2
        c1 = rec.cursor()
        qmp.type_command("ping 10.0.2.2")
        m_ping1 = rec.wait_for(r"\[NET-TERM\]\s+REPLY from 10\.0\.2\.2:", c1, args.cmd_timeout)
        if not m_ping1:
            record_result("ping-1", False, "no REPLY from 10.0.2.2")
            return 1
        record_result("ping-1", True, m_ping1[1].strip())

        # 4) dns example.com
        if not args.skip_dns:
            c2 = rec.cursor()
            qmp.type_command("dns example.com")
            pat_dns = (
                r"\[NET-TERM\]\s+(DNS A example\.com ->|dns example\.com:)"
                if args.allow_dns_fail
                else r"\[NET-TERM\]\s+DNS A example\.com ->"
            )
            m_dns = rec.wait_for(pat_dns, c2, args.cmd_timeout)
            if not m_dns:
                record_result("dns", False, "no DNS A response for example.com")
                return 1
            record_result("dns", True, m_dns[1].strip())

        # 5) HTTP/1.1 GET（Host /hello.txt Content-Length + /chunked Transfer-Encoding）
        if not args.skip_http:
            hello_hash = fnv1a_64(HELLO_BODY)
            c_h1 = rec.cursor()
            qmp.type_command(f"http-get http://10.0.2.2:{http_port}/hello.txt")
            pat_h1 = rf"\[NET-TERM\]\s+HTTP 200 10\.0\.2\.2:{http_port} bytes={len(HELLO_BODY)}/{len(HELLO_BODY)} fnv64={hello_hash}\b"
            m_h1 = rec.wait_for(pat_h1, c_h1, args.cmd_timeout)
            m_b1 = rec.wait_for(r"\[NET-TERM\]\s+Liberate 18C-4 Host HTTP OK!", m_h1[0], 5.0) if m_h1 else None
            if not (m_h1 and m_b1):
                record_result("http-get-cl", False, f"expected 200 + fnv64={hello_hash} for /hello.txt")
                return 1
            record_result("http-get-cl", True, m_h1[1].strip())

            chunk_hash = fnv1a_64(CHUNKED_BODY)
            c_h2 = rec.cursor()
            qmp.type_command(f"http-get http://10.0.2.2:{http_port}/chunked")
            pat_h2 = rf"\[NET-TERM\]\s+HTTP 200 10\.0\.2\.2:{http_port} bytes={len(CHUNKED_BODY)}/{len(CHUNKED_BODY)} fnv64={chunk_hash}.*\[chunked\]"
            m_h2 = rec.wait_for(pat_h2, c_h2, args.cmd_timeout)
            m_b2 = rec.wait_for(r"\[NET-TERM\]\s+Liberate Chunked 18C-4!", m_h2[0], 5.0) if m_h2 else None
            if not (m_h2 and m_b2):
                record_result("http-get-chunked", False, f"expected 200 [chunked] + fnv64={chunk_hash} for /chunked")
                return 1
            record_result("http-get-chunked", True, m_h2[1].strip())

        # 6) net-crash (#PF 自癒 PID 1 -> 2)
        c3 = rec.cursor()
        qmp.type_command("net-crash")
        m_heal_k = rec.wait_for(r"\[NETD-SELF-HEAL\].*old_pid=1 new_pid=2", c3, args.cmd_timeout)
        m_heal_t = rec.wait_for(r"\[NET-TERM\]\s+\[HEAL \].*restarted netd pid=#2", c3, args.cmd_timeout)
        if not (m_heal_k and m_heal_t):
            record_result("net-crash-heal", False, "missing [NETD-SELF-HEAL] or [HEAL ] pid=2 line")
            return 1
        record_result("net-crash-heal", True, m_heal_k[1].strip())

        time.sleep(0.5)
        try:
            qmp.screendump(toast_ppm)
            print(f"[verify] Saved self-heal toast screenshot: {toast_ppm}")
        except Exception as e:
            print(f"[warn] toast screendump failed: {e}")

        # 7) 自癒後再次 ping 10.0.2.2
        c4 = rec.cursor()
        qmp.type_command("ping 10.0.2.2")
        m_ping2 = rec.wait_for(r"\[NET-TERM\]\s+REPLY from 10\.0\.2\.2:", c4, args.cmd_timeout)
        if not m_ping2:
            record_result("ping-after-heal", False, "ping 10.0.2.2 failed after netd PID #2 restart")
            return 1
        record_result("ping-after-heal", True, m_ping2[1].strip())

        print(f"\n[verify] ALL CHECKS PASSED ({args.arch}) | log={log_path}")
        return 0
    finally:
        if qmp is not None:
            try:
                qmp.cmd("quit")
            except Exception:
                pass
            qmp.close()
        if http_srv is not None:
            try:
                http_srv.shutdown()
                http_srv.server_close()
            except Exception:
                pass
        try:
            proc.wait(timeout=3.0)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
                proc.wait(timeout=2.0)
            except Exception:
                try:
                    os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
                except Exception:
                    pass
        rec.close()
        try:
            if os.path.exists(sock_path):
                os.unlink(sock_path)
            os.rmdir(tmpdir)
        except OSError:
            pass


if __name__ == "__main__":
    sys.exit(main())
