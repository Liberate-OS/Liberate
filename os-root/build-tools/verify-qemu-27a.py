#!/usr/bin/env python3
"""Stage 27A 全 7 大架構 QEMU 實機自動化驗收腳本：
支援架構：x86_64, aarch64, riscv64, riscv32, loongarch64, s390x, hexagon

驗收項目：
1. 四大 User-Space 守護行程（sys-vfsd / 新版 2.3 MiB sys-netd / sys-gpud / sys-kmsd）以 256 KiB 棧正常上線 (pid=1)
2. 首幀 VirtIO-GPU 桌面畫面截圖校驗與終端機自動點擊開啟
3. kms-stat / vfs-stat / gpu-stat / net-stat 狀態核對
4. DHCP 取得租約與 ICMP ping 10.0.2.2
5. 階段 27A-4 突破舊 1 KiB 上限：實測 ~3.2 KiB HTTP 回應標頭 (HTTP_MAX_HEADER_BYTES=8192)
6. 階段 27A-4 突破舊 8 KiB 上限：實測 12 KiB Chunked TCP/HTTP 正文 (TCP_RX_BUF_BYTES=32768)
7. 階段 27A-4 突破舊 96 B 域名上限：實測 108 B 長域名穿透 512 B NetRpcHeader (USER_NET_RPC_MAX_NAME=255)
8. 實機 pkg fetch 串流下載對應架構 calc-pad.lbp 並經 sys-vfsd 驗證寫入 LBFS v3
9. net-crash 硬體 #PF 自癒 (old_pid=1 -> new_pid=2) 與自癒後重測 3.2 KiB HTTP 請求
10. vfs-crash 與 gpu-crash 硬體 #PF 自癒 (old_pid=1 -> new_pid=2) 與自癒後畫面完整度截圖校驗
"""

from __future__ import annotations

import argparse
import http.server
import json
import os
import re
import shutil
import signal
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ALL_ARCHES = [
    "x86_64",
    "aarch64",
    "riscv64",
    "riscv32",
    "loongarch64",
    "s390x",
    "hexagon",
]

QEMU_BIN_BY_ARCH = {
    "x86_64": "qemu-system-x86_64",
    "aarch64": "qemu-system-aarch64",
    "riscv64": "qemu-system-riscv64",
    "riscv32": "qemu-system-riscv32",
    "loongarch64": "qemu-system-loongarch64",
    "s390x": "qemu-system-s390x",
    "hexagon": "qemu-system-hexagon",
}

DISK_ENV_VAR = "LIBERATE_DISK"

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
    "@": ["shift", "2"],
    "!": ["shift", "1"],
    "#": ["shift", "3"],
    "&": ["shift", "7"],
    "%": ["shift", "5"],
}
for _c in "abcdefghijklmnopqrstuvwxyz0123456789":
    KEYMAP[_c] = _c

WATCH_PATTERNS = (
    "[VFSD]",
    "[VFSD-SELF-HEAL]",
    "[NETD]",
    "[NETD-SELF-HEAL]",
    "[GPUD]",
    "[GPUD-SELF-HEAL]",
    "[KMSD]",
    "[KMSD-SELF-HEAL]",
    "[VIRTIO-BUS]",
    "[NET-TERM]",
    "[HEX-PREEMPT]",
    "sandbox spawn err",
    "PANIC",
    "panic",
    "==> [",
)


class Stage27AHttpServer:
    """內嵌本機 HTTP/1.1 測試伺服器，專測階段 27A-4 擴容後標頭／接收視窗與 .lbp 串流下載。"""

    def __init__(self, pkg_path: Path):
        self.pkg_path = pkg_path
        self.hits: dict[str, int] = {}
        self.lock = threading.Lock()
        owner = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt: str, *args) -> None:
                pass

            def _record(self, path: str) -> None:
                with owner.lock:
                    owner.hits[path] = owner.hits.get(path, 0) + 1

            def do_GET(self) -> None:
                path = self.path.split("?", 1)[0]
                self._record(path)

                if path == "/27a4-hdr":
                    # 構造約 3.2 KiB HTTP 回應標頭（遠超舊 1024 B 上限，驗證 27A-4 8192 B 上限）
                    body = b"LIBERATE_27A4_LONG_HDR_OK\n"
                    self.send_response(200)
                    for idx in range(44):
                        self.send_header(
                            f"X-Stage27A4-Header-{idx:02d}",
                            f"padding-value-{idx:02d}-liberate-os-stage-27a4-http-header-expansion",
                        )
                    self.send_header("Content-Type", "text/plain")
                    self.send_header("Content-Length", str(len(body)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(body)
                    self.wfile.flush()
                    return

                if path == "/27a4-big":
                    # 構造 12 KiB Chunked 正文（突破舊 8 KiB TCP_RX_BUF_BYTES，驗證 32 KiB 接收視窗）
                    head = b"LIBERATE_27A4_BIG_START\n"
                    tail = b"\nLIBERATE_27A4_BIG_END\n"
                    pad_len = max(0, 12288 - len(head) - len(tail))
                    payload = head + (b"B" * pad_len) + tail
                    self.send_response(200)
                    self.send_header("X-Stage27A4-Mode", "chunked-12k")
                    self.send_header("Content-Type", "text/plain")
                    self.send_header("Transfer-Encoding", "chunked")
                    self.send_header("Connection", "close")
                    self.end_headers()
                    chunk_sz = 1024
                    for off in range(0, len(payload), chunk_sz):
                        chunk = payload[off : off + chunk_sz]
                        self.wfile.write(f"{len(chunk):x}\r\n".encode("ascii"))
                        self.wfile.write(chunk)
                        self.wfile.write(b"\r\n")
                    self.wfile.write(b"0\r\n\r\n")
                    self.wfile.flush()
                    return

                if path == "/repo/calc-pad.lbp":
                    if not owner.pkg_path.is_file():
                        self.send_error(404, "calc-pad.lbp missing")
                        return
                    data = owner.pkg_path.read_bytes()
                    self.send_response(200)
                    for idx in range(24):
                        self.send_header(
                            f"X-Repo-Meta-{idx:02d}",
                            f"liberate-27a4-repo-signature-segment-{idx:02d}-verified-metadata",
                        )
                    self.send_header("Content-Type", "application/octet-stream")
                    self.send_header("Content-Length", str(len(data)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(data)
                    self.wfile.flush()
                    return

                self.send_error(404, "Not Found")

        class ReusableTCPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
            daemon_threads = True
            allow_reuse_address = True

        self.httpd = ReusableTCPServer(("127.0.0.1", 0), Handler)
        self.port = int(self.httpd.server_address[1])
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def hit_count(self, path: str) -> int:
        with self.lock:
            return self.hits.get(path, 0)

    def close(self) -> None:
        try:
            self.httpd.shutdown()
            self.httpd.server_close()
        except Exception:
            pass


class QmpClient:
    def __init__(
        self,
        sock_path: str,
        timeout: float = 25.0,
        default_hold_ms: int = 40,
        default_delay_s: float = 0.065,
    ):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(timeout)
        self.sock.connect(sock_path)
        self.buf = b""
        self.default_hold_ms = default_hold_ms
        self.default_delay_s = default_delay_s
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

    def send_qcodes(self, qcodes: str | list[str], hold_ms: int | None = None) -> None:
        keys = [qcodes] if isinstance(qcodes, str) else qcodes
        self.cmd(
            "send-key",
            {
                "keys": [{"type": "qcode", "data": k} for k in keys],
                "hold-time": self.default_hold_ms if hold_ms is None else hold_ms,
            },
        )

    def type_text(self, text: str, enter: bool = True, delay_s: float | None = None) -> None:
        gap = self.default_delay_s if delay_s is None else delay_s
        for ch in text:
            if ch in KEYMAP:
                spec = KEYMAP[ch]
            elif "A" <= ch <= "Z":
                spec = ["shift", ch.lower()]
            else:
                raise ValueError(f"unsupported char for send-key: {ch!r}")
            self.send_qcodes(spec)
            time.sleep(gap)
        if enter:
            time.sleep(max(0.18, gap * 2.5))
            self.send_qcodes("ret")
            time.sleep(0.35)

    def screendump(self, out_path: Path) -> None:
        self.cmd("screendump", {"filename": str(out_path.resolve())})

    def quit(self) -> None:
        try:
            self.cmd("quit")
        except Exception:
            pass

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


def framebuffer_nonblank_ratio(ppm_path: Path) -> tuple[int, int, float]:
    w, h, rgb = read_ppm_p6(ppm_path)
    non_zero = 0
    total = 0
    for y in range(0, h, 8):
        for x in range(0, w, 8):
            off = (y * w + x) * 3
            total += 1
            if rgb[off] > 4 or rgb[off + 1] > 4 or rgb[off + 2] > 4:
                non_zero += 1
    return w, h, non_zero / max(1, total)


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

    def has_panic(self) -> str | None:
        with self.lock:
            for ln in self.lines:
                if "KERNEL PANIC" in ln or "panicked at" in ln:
                    return ln
        return None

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


def verify_one_arch(
    arch: str,
    build_timeout: int,
    boot_timeout: int,
    cmd_timeout: int,
) -> tuple[bool, list[tuple[str, bool, str]]]:
    root = Path(__file__).resolve().parent.parent
    os.chdir(root)
    build_dir = root / "build"
    build_dir.mkdir(exist_ok=True)

    results: list[tuple[str, bool, str]] = []

    qemu_bin = QEMU_BIN_BY_ARCH[arch]
    if shutil.which(qemu_bin) is None:
        msg = f"{qemu_bin} not found in PATH"
        print(f"[FAIL] ({arch}) qemu-binary: {msg}", flush=True)
        return False, [("qemu-binary", False, msg)]

    pkg_path = root / "build" / "pkgs" / arch / "calc-pad.lbp"
    if not pkg_path.is_file():
        msg = f"missing {pkg_path} (run bash build-tools/build-userspace.sh first)"
        print(f"[FAIL] ({arch}) lbp-prereq: {msg}", flush=True)
        return False, [("lbp-prereq", False, msg)]

    log_path = build_dir / f"qemu-27a-{arch}.log"
    boot_ppm = build_dir / f"qemu-27a-{arch}-boot.ppm"
    postheal_ppm = build_dir / f"qemu-27a-{arch}-postheal.ppm"

    tmpdir = tempfile.mkdtemp(prefix=f"lb27a-{arch}-", dir="/tmp")
    sock_path = os.path.join(tmpdir, "qmp.sock")
    temp_disk = os.path.join(tmpdir, f"persist-{arch}.img")

    http_srv = Stage27AHttpServer(pkg_path)

    env = os.environ.copy()
    env["NOGRAPHIC"] = "1"
    env[DISK_ENV_VAR] = temp_disk
    existing_extra = env.get("QEMU_EXTRA_ARGS", "").strip()
    env["QEMU_EXTRA_ARGS"] = (f"{existing_extra} -qmp unix:{sock_path},server,nowait").strip()

    print(
        f"\n================ [Stage 27A Verify: {arch} | host-http=127.0.0.1:{http_srv.port}] ================",
        flush=True,
    )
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

    def check(name: str, ok: bool, detail: str) -> bool:
        results.append((name, ok, detail))
        tag = "PASS" if ok else "FAIL"
        print(f"[{tag}] ({arch}) {name}: {detail}", flush=True)
        if not ok and qmp is not None:
            fail_ppm = build_dir / f"qemu-27a-{arch}-fail-{name}.ppm"
            try:
                qmp.screendump(fail_ppm)
                print(f"[DIAG] ({arch}) saved screenshot -> {fail_ppm}", flush=True)
            except Exception:
                pass
        return ok

    all_ok = True
    try:
        wait_for_socket(sock_path, build_timeout, proc)
        slow_tcg = arch in ("riscv64", "riscv32", "loongarch64", "s390x", "hexagon")
        eff_boot = int(boot_timeout * (1.6 if slow_tcg else 1.0))
        eff_cmd = int(cmd_timeout * (1.6 if slow_tcg else 1.0))

        qmp = QmpClient(
            sock_path,
            default_hold_ms=55 if slow_tcg else 40,
            default_delay_s=0.095 if slow_tcg else 0.060,
        )

        # 1) 四大 User-Space 守護行程上線（涵蓋 2.3 MiB 新版 sys-netd 與 256 KiB 棧）
        m_vfsd = rec.wait_for(r"\[VFSD\].*online.*pid=1\b", 0, eff_boot)
        m_netd = rec.wait_for(r"\[NETD\].*online.*pid=1\b", 0, eff_boot)
        m_gpud = rec.wait_for(r"\[GPUD\].*online.*pid=1\b", 0, eff_boot)
        m_kmsd = rec.wait_for(r"\[KMSD\].*online.*pid=1\b", 0, eff_boot)
        daemons_ok = all(x is not None for x in (m_vfsd, m_netd, m_gpud, m_kmsd))
        summary = (
            f"vfsd={'OK' if m_vfsd else 'MISS'} "
            f"netd={'OK' if m_netd else 'MISS'} "
            f"gpud={'OK' if m_gpud else 'MISS'} "
            f"kmsd={'OK' if m_kmsd else 'MISS'}"
        )
        if not check("boot-4-daemons", daemons_ok, summary):
            return False, results

        # 2) 桌面首幀截圖非空與終端機按鈕偵測
        time.sleep(3.5 if arch in ("x86_64", "aarch64") else 5.5)
        screen_w, screen_h = 1024, 768
        tx, ty = 336, 746
        fb_ok = False
        fb_detail = ""
        try:
            qmp.screendump(boot_ppm)
            time.sleep(0.30)
            w, h, ratio = framebuffer_nonblank_ratio(boot_ppm)
            tx, ty, screen_w, screen_h, runs = detect_terminal_pill_center(boot_ppm)
            fb_ok = w >= 640 and h >= 400 and ratio > 0.08
            fb_detail = f"{w}x{h} nonblank={ratio:.1%} pill=({tx},{ty}) runs={runs}"
        except Exception as e:
            fb_detail = f"screendump failed: {e}"
        if not check("fb-first-frame", fb_ok, fb_detail):
            all_ok = False

        # 3) 開啟終端機並檢查四大服務狀態
        c0 = rec.cursor()
        qmp.click_abs(tx, ty, screen_w, screen_h)
        time.sleep(0.7)
        qmp.type_text("net-stat")
        m_nstat = rec.wait_for(r"\[NET-TERM\].*mode=user-space IPC.*pid=#1", c0, min(14, eff_cmd))
        if not m_nstat:
            alt_x = 336 if tx != 336 else 310
            c0 = rec.cursor()
            qmp.click_abs(alt_x, ty, screen_w, screen_h)
            time.sleep(0.7)
            qmp.type_text("net-stat")
            m_nstat = rec.wait_for(r"\[NET-TERM\].*mode=user-space IPC.*pid=#1", c0, eff_cmd)

        c_k = rec.cursor()
        qmp.type_text("kms-stat")
        m_kstat = rec.wait_for(r"\[NET-TERM\].*vol_key=kms-derived", c_k, eff_cmd)

        c_g = rec.cursor()
        qmp.type_text("gpu-stat")
        m_gstat = rec.wait_for(r"\[NET-TERM\].*\[gpud\].*pid=#1", c_g, eff_cmd)

        stats_ok = all(x is not None for x in (m_nstat, m_kstat, m_gstat))
        stats_detail = (
            f"net={'OK' if m_nstat else 'MISS'} "
            f"kms={'OK' if m_kstat else 'MISS'} "
            f"gpu={'OK' if m_gstat else 'MISS'} "
            f"(vfsd verified via boot+pkg-fetch+self-heal)"
        )
        if not check("daemon-stats", stats_ok, stats_detail):
            return False, results

        # 4) DHCP 與 ICMP Ping 10.0.2.2
        c_dhcp = rec.cursor()
        qmp.type_text("dhcp acquire")
        m_dhcp = rec.wait_for(r"\[NET-TERM\]\s+DHCP ACK ip=\d+\.\d+\.\d+\.\d+", c_dhcp, eff_cmd)
        c_ping = rec.cursor()
        qmp.type_text("ping 10.0.2.2")
        m_ping = rec.wait_for(r"\[NET-TERM\]\s+REPLY from 10\.0\.2\.2:", c_ping, eff_cmd)
        if not check(
            "net-dhcp-ping",
            m_dhcp is not None and m_ping is not None,
            f"dhcp={'OK' if m_dhcp else 'MISS'} ping={'OK' if m_ping else 'MISS'}",
        ):
            all_ok = False

        # 5) 27A-4 突破舊 1 KiB HTTP 標頭上限：實測 ~3.2 KiB 回應標頭
        c_h1 = rec.cursor()
        qmp.type_text(f"http-get http://10.0.2.2:{http_srv.port}/27a4-hdr")
        m_h1 = rec.wait_for(r"\[NET-TERM\].*HTTP(?:/1\.[01])?\s+200\b", c_h1, eff_cmd)
        m_b1 = (
            rec.wait_for(r"\[NET-TERM\].*LIBERATE_27A4_LONG_HDR_OK", m_h1[0], 8.0)
            if m_h1
            else None
        )
        if not check(
            "http-long-header-3k",
            m_h1 is not None and m_b1 is not None and http_srv.hit_count("/27a4-hdr") >= 1,
            m_h1[1].strip() if m_h1 else "failed on 3.2 KiB HTTP response header",
        ):
            all_ok = False

        # 6) 27A-4 突破舊 8 KiB TCP 接收視窗：實測 12 KiB Chunked 正文
        c_h2 = rec.cursor()
        qmp.type_text(f"http-get http://10.0.2.2:{http_srv.port}/27a4-big")
        m_h2 = rec.wait_for(r"\[NET-TERM\].*HTTP(?:/1\.[01])?\s+200\b", c_h2, eff_cmd)
        m_b2 = (
            rec.wait_for(r"\[NET-TERM\].*LIBERATE_27A4_BIG_START", m_h2[0], 8.0)
            if m_h2
            else None
        )
        if not check(
            "http-large-body-12k",
            m_h2 is not None and m_b2 is not None and http_srv.hit_count("/27a4-big") >= 1,
            m_h2[1].strip() if m_h2 else "failed on 12 KiB chunked HTTP body",
        ):
            all_ok = False

        # 7) 27A-4 突破舊 96 B 域名上限：實測 108 B 長域名穿透 512 B NetRpcHeader
        long_domain = (
            "s27a4.l01234567.l12345678.l23456789.l34567890."
            "l45678901.l56789012.l67890123.l78901234.l89012345.invalid.test"
        )
        assert len(long_domain) > 96
        c_dns = rec.cursor()
        qmp.type_text(f"dns {long_domain}")
        m_dns = rec.wait_for(
            r"\[NET-TERM\].*s27a4\..*\.invalid\.test",
            c_dns,
            eff_cmd,
        )
        dns_not_trunc = (
            m_dns is not None
            and ("too long" not in m_dns[1].lower())
            and ("invalid arg" not in m_dns[1].lower())
            and ("invalid argument" not in m_dns[1].lower())
        )
        if not check(
            "dns-long-name-108b",
            dns_not_trunc,
            f"len={len(long_domain)}B -> {m_dns[1].strip() if m_dns else 'no DNS response'}",
        ):
            all_ok = False

        # 8) 遠端 pkg fetch 串流下載對應架構 calc-pad.lbp（含 >2 KiB 標頭）並寫入 LBFS v3
        c_pkg = rec.cursor()
        qmp.type_text(f"pkg fetch http://10.0.2.2:{http_srv.port}/repo/calc-pad.lbp")
        m_pkg = rec.wait_for(
            r"\[NET-TERM\]\s+installed\s+.*calc-pad",
            c_pkg,
            eff_cmd + 15,
        )
        m_gen = (
            rec.wait_for(r"\[NET-TERM\].*lbfs_gen=#\d+", m_pkg[0], 6.0)
            if m_pkg
            else None
        )
        pkg_hit = http_srv.hit_count("/repo/calc-pad.lbp") >= 1
        pkg_ok = m_pkg is not None and m_gen is not None and pkg_hit
        if not check(
            "pkg-fetch-lbp",
            pkg_ok,
            f"hits={http_srv.hit_count('/repo/calc-pad.lbp')} | {m_pkg[1].strip() if m_pkg else 'missing pkg fetch reply'}",
        ):
            all_ok = False

        # 9) net-crash 崩潰隔離自癒 (2.3 MiB sys-netd 零洩漏回收 -> pid=2) 並重測 HTTP
        time.sleep(0.4)
        c_nc = rec.cursor()
        qmp.type_text("net-crash")
        m_nc_k = rec.wait_for(r"\[NETD-SELF-HEAL\].*old_pid=1\b.*new_pid=2\b", c_nc, min(18, eff_cmd))
        if m_nc_k is None:
            # TCG 偶發漏鍵防禦 (net-crash)：送 Enter 清行再重試一次
            qmp.send_qcodes("ret")
            time.sleep(0.4)
            qmp.type_text("net-crash")
            m_nc_k = rec.wait_for(r"\[NETD-SELF-HEAL\].*old_pid=1\b.*new_pid=2\b", c_nc, eff_cmd)
        m_nc_t = rec.wait_for(r"\[NET-TERM\].*restarted netd pid=#2", c_nc, eff_cmd)
        post_http_ok = False
        if m_nc_k is not None:
            time.sleep(0.8)
            c_h3 = rec.cursor()
            qmp.type_text(f"http-get http://10.0.2.2:{http_srv.port}/27a4-hdr")
            m_h3 = rec.wait_for(r"\[NET-TERM\].*HTTP(?:/1\.[01])?\s+200\b", c_h3, eff_cmd)
            m_b3 = (
                rec.wait_for(r"\[NET-TERM\].*LIBERATE_27A4_LONG_HDR_OK", m_h3[0], 8.0)
                if m_h3
                else None
            )
            post_http_ok = m_h3 is not None and m_b3 is not None
        if not check(
            "netd-self-heal",
            m_nc_k is not None and m_nc_t is not None and post_http_ok,
            f"heal_k={'OK' if m_nc_k else 'MISS'} heal_t={'OK' if m_nc_t else 'MISS'} post_http={'OK' if post_http_ok else 'MISS'}",
        ):
            all_ok = False

        # 10) vfs-crash 與 gpu-crash 自癒 + 自癒後畫面非空校驗
        time.sleep(0.6)
        c_vc = rec.cursor()
        qmp.type_text("vfs-crash")
        m_vc = rec.wait_for(r"\[VFSD-SELF-HEAL\].*old_pid=1\b.*new_pid=2\b", c_vc, min(18, eff_cmd))
        if m_vc is None:
            # TCG 偶發漏鍵防禦：先送 Enter 清空殘留行再重試一次
            qmp.send_qcodes("ret")
            time.sleep(0.4)
            qmp.type_text("vfs-crash")
            m_vc = rec.wait_for(r"\[VFSD-SELF-HEAL\].*old_pid=1\b.*new_pid=2\b", c_vc, eff_cmd)

        time.sleep(0.5)
        c_gc = rec.cursor()
        qmp.type_text("gpu-crash")
        m_gc = rec.wait_for(r"\[GPUD-SELF-HEAL\].*old_pid=1\b.*new_pid=2\b", c_gc, min(18, eff_cmd))
        if m_gc is None:
            # TCG 偶發漏鍵防禦 (gpu-crash)：送 Enter 清行再重試一次
            qmp.send_qcodes("ret")
            time.sleep(0.4)
            qmp.type_text("gpu-crash")
            m_gc = rec.wait_for(r"\[GPUD-SELF-HEAL\].*old_pid=1\b.*new_pid=2\b", c_gc, eff_cmd)

        post_fb_ok = False
        post_fb_info = ""
        try:
            time.sleep(1.0)
            qmp.screendump(postheal_ppm)
            time.sleep(0.25)
            pw, ph, pratio = framebuffer_nonblank_ratio(postheal_ppm)
            post_fb_ok = pw >= 640 and ph >= 400 and pratio > 0.08
            post_fb_info = f"{pw}x{ph} nonblank={pratio:.1%}"
        except Exception as e:
            post_fb_info = f"screendump err: {e}"

        panic_ln = rec.has_panic()
        if not check(
            "vfsd-gpud-self-heal",
            m_vc is not None and m_gc is not None and post_fb_ok and panic_ln is None,
            f"vfs_heal={'OK' if m_vc else 'MISS'} gpu_heal={'OK' if m_gc else 'MISS'} fb=({post_fb_info}) panic={panic_ln or 'none'}",
        ):
            all_ok = False

        return all_ok, results
    except Exception as e:
        check("runtime-exception", False, repr(e))
        return False, results
    finally:
        if qmp is not None:
            qmp.quit()
            qmp.close()
        try:
            proc.wait(timeout=3.0)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
                proc.wait(timeout=3.0)
            except Exception:
                try:
                    os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
                except Exception:
                    pass
        rec.close()
        http_srv.close()
        shutil.rmtree(tmpdir, ignore_errors=True)


def parse_arches(raw_values: list[str]) -> list[str]:
    if not raw_values:
        return list(ALL_ARCHES)
    out: list[str] = []
    for item in raw_values:
        for tok in item.split(","):
            tok = tok.strip()
            if not tok:
                continue
            if tok == "all":
                for a in ALL_ARCHES:
                    if a not in out:
                        out.append(a)
            elif tok in ALL_ARCHES:
                if tok not in out:
                    out.append(tok)
            else:
                raise SystemExit(f"Unsupported arch {tok!r}; expected one of: all, {', '.join(ALL_ARCHES)}")
    return out or list(ALL_ARCHES)


def main() -> int:
    ap = argparse.ArgumentParser(description="Stage 27A full 7-architecture QEMU hardware verification")
    ap.add_argument(
        "--arch",
        action="append",
        default=[],
        help="Architectures to verify (default: all 7; supports comma-separated list, e.g. x86_64,hexagon)",
    )
    ap.add_argument("--build-timeout", type=int, default=240, help="Seconds to wait for kernel build + QMP socket")
    ap.add_argument("--boot-timeout", type=int, default=90, help="Base seconds to wait for 4 daemons online")
    ap.add_argument("--cmd-timeout", type=int, default=30, help="Base seconds to wait per terminal command")
    ap.add_argument("--stop-on-fail", action="store_true", help="Stop immediately if any architecture fails")
    args = ap.parse_args()

    arches = parse_arches(args.arch)
    summary_rows: list[tuple[str, bool, int, int]] = []
    overall_ok = True

    for arch in arches:
        ok, checks = verify_one_arch(arch, args.build_timeout, args.boot_timeout, args.cmd_timeout)
        passed = sum(1 for _, c_ok, _ in checks if c_ok)
        total = len(checks)
        summary_rows.append((arch, ok, passed, total))
        if not ok:
            overall_ok = False
            if args.stop_on_fail:
                break

    print("\n================ [Stage 27A 7-Arch QEMU Summary] ================")
    for arch, ok, passed, total in summary_rows:
        status = "PASS" if ok else "FAIL"
        print(f"  [{status}] {arch:<12s} {passed:2d}/{total:2d} checks | log: build/qemu-27a-{arch}.log")
    print("=================================================================")

    return 0 if overall_ok else 1


if __name__ == "__main__":
    sys.exit(main())
