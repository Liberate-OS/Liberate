#!/usr/bin/env python3
"""Step 25H 全 6 大 CPU 架構 QEMU 實機驗收：
1. Server 多路並發工作階段 (sessions spawn / list / 錯密拒絕 / 禁殺前景 GUI / close)
2. 桌面快速切換 (Fast User Switching)：原帳戶轉為 PARKED，切回時直接恢復原本開啟之終端機視窗
3. 訪客 DAC 封鎖與權限遭拒紅色警示橫幅 (ls /Users/kenny -> 右上角 Toast 像素校驗)
4. 登出 (Sign Out) 銷毀前景桌面但完整保留背景 RemoteServer 工作階段
"""

from __future__ import annotations

import argparse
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

ALL_ARCHES = ["x86_64", "aarch64", "riscv64", "riscv32", "loongarch64", "s390x"]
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
    "[KMSD]",
    "[AUTH]",
    "[PROFILE]",
    "[VFSD]",
    "[GPUD]",
    "[NET-TERM]",
    "[sessions]",
    "[identity]",
    "PANIC",
    "panic",
    "==> [",
)


class QmpClient:
    def __init__(
        self,
        sock_path: str,
        timeout: float = 20.0,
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
            time.sleep(max(0.16, gap * 2.5))
            self.send_qcodes("ret")
            time.sleep(0.30)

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


def top_banner_crimson_ratio(ppm_path: Path) -> float:
    w, h, rgb = read_ppm_p6(ppm_path)
    red_hits = 0
    total = 0
    for y in range(6, min(48, h), 4):
        for x in range(20, w - 20, 8):
            off = (y * w + x) * 3
            r, g, b = rgb[off], rgb[off + 1], rgb[off + 2]
            total += 1
            if r >= 160 and g <= 90 and b <= 90:
                red_hits += 1
    return red_hits / max(1, total)


def measure_toast_alert(before_ppm: Path, after_ppm: Path) -> tuple[float, int]:
    """量度右上角 Toast 橫幅區域（y=34..86）的像素變化比例與紅色警戒邊框命中數。"""
    w1, h1, rgb1 = read_ppm_p6(before_ppm)
    w2, h2, rgb2 = read_ppm_p6(after_ppm)
    if (w1, h1) != (w2, h2):
        return 0.0, 0
    x0 = max(0, w1 - 320)
    x1 = max(x0 + 1, w1 - 12)
    y0 = min(34, h1 - 1)
    y1 = min(86, h1)
    changed = 0
    crimson_hits = 0
    total = 0
    for y in range(y0, y1):
        row = y * w1
        for x in range(x0, x1):
            off = (row + x) * 3
            r1, g1, b1 = rgb1[off], rgb1[off + 1], rgb1[off + 2]
            r2, g2, b2 = rgb2[off], rgb2[off + 1], rgb2[off + 2]
            diff = abs(r2 - r1) + abs(g2 - g1) + abs(b2 - b1)
            total += 1
            if diff > 24:
                changed += 1
                if r2 >= 150 and g2 <= 105 and b2 <= 115:
                    crimson_hits += 1
    return changed / max(1, total), crimson_hits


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

    def wait_for(self, pattern: str, start_idx: int, timeout_s: float) -> tuple[int, re.Match[str], str] | None:
        rx = re.compile(pattern)
        deadline = time.monotonic() + timeout_s
        idx = start_idx
        while time.monotonic() < deadline:
            with self.lock:
                cur_len = len(self.lines)
                while idx < cur_len:
                    ln = self.lines[idx]
                    m = rx.search(ln)
                    if m:
                        return idx, m, ln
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


def verify_one_arch(arch: str, build_timeout: int, boot_timeout: int, cmd_timeout: int) -> bool:
    root = Path(__file__).resolve().parent.parent
    os.chdir(root)
    build_dir = root / "build"
    build_dir.mkdir(exist_ok=True)

    log_path = build_dir / f"qemu-25h-{arch}.log"
    boot_ppm = build_dir / f"qemu-25h-{arch}-boot.ppm"
    guest_pre_ppm = build_dir / f"qemu-25h-{arch}-guest-pre.ppm"
    guest_denied_ppm = build_dir / f"qemu-25h-{arch}-guest-denied.ppm"
    logout_ppm = build_dir / f"qemu-25h-{arch}-logout.ppm"

    tmpdir = tempfile.mkdtemp(prefix=f"lb25h-{arch}-", dir="/tmp")
    sock_path = os.path.join(tmpdir, "qmp.sock")
    temp_disk = os.path.join(tmpdir, f"persist-{arch}.img")

    env = os.environ.copy()
    env["NOGRAPHIC"] = "1"
    env[DISK_ENV_VAR] = temp_disk
    existing_extra = env.get("QEMU_EXTRA_ARGS", "").strip()
    env["QEMU_EXTRA_ARGS"] = (f"{existing_extra} -qmp unix:{sock_path},server,nowait").strip()

    print(f"\n================ [Step 25H Verify: {arch}] ================", flush=True)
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
        tag = "PASS" if ok else "FAIL"
        print(f"[{tag}] ({arch}) {name}: {detail}", flush=True)
        if not ok and qmp is not None:
            fail_ppm = build_dir / f"qemu-25h-{arch}-fail-{name}.ppm"
            try:
                qmp.screendump(fail_ppm)
                print(f"[DIAG] ({arch}) saved screenshot -> {fail_ppm}", flush=True)
            except Exception:
                pass
        return ok

    try:
        wait_for_socket(sock_path, build_timeout, proc)
        slow_tcg = arch in ("riscv32", "s390x")
        settle_short = 0.55 if slow_tcg else 0.25
        settle_switch = 1.1 if slow_tcg else 0.65
        qmp = QmpClient(
            sock_path,
            default_hold_ms=55 if slow_tcg else 40,
            default_delay_s=0.10 if slow_tcg else 0.065,
        )

        # 0) 開機並確認 sys-kmsd 與桌面就緒
        m_kmsd = rec.wait_for(r"\[KMSD\].*online.*pid=1\b", 0, boot_timeout)
        if not check("kmsd-boot", m_kmsd is not None, m_kmsd[2].strip() if m_kmsd else "missing [KMSD] online pid=1"):
            return False

        time.sleep(3.5 if arch in ("x86_64", "aarch64") else 5.0)
        screen_w, screen_h = 1024, 768
        tx, ty = 336, 746
        try:
            qmp.screendump(boot_ppm)
            time.sleep(0.25)
            tx, ty, screen_w, screen_h, runs = detect_terminal_pill_center(boot_ppm)
            print(f"[verify] screen={screen_w}x{screen_h} pill_runs={runs} -> terminal=({tx},{ty})", flush=True)
        except Exception as e:
            print(f"[warn] screendump pill detection fallback ({e})", flush=True)

        # 開啟終端機並驗證 vol_key=kms-derived
        c = rec.cursor()
        qmp.click_abs(tx, ty, screen_w, screen_h)
        time.sleep(0.7 if slow_tcg else 0.5)
        qmp.type_text("kms-stat")
        m_kstat = rec.wait_for(r"\[NET-TERM\].*vol_key=kms-derived", c, min(14, cmd_timeout))
        if not m_kstat:
            alt_x = 336 if tx != 336 else 310
            c = rec.cursor()
            qmp.click_abs(alt_x, ty, screen_w, screen_h)
            time.sleep(0.7)
            qmp.type_text("kms-stat")
            m_kstat = rec.wait_for(r"\[NET-TERM\].*vol_key=kms-derived", c, cmd_timeout)
        if not check("kms-stat-volkey", m_kstat is not None, m_kstat[2].strip() if m_kstat else "missing vol_key=kms-derived"):
            return False

        # 1) 設定 admin 密碼並建立 kenny / tom 兩個測試帳戶
        c = rec.cursor()
        qmp.type_text("passwd admin 2525")
        m = rec.wait_for(r"\[NET-TERM\]\s+\[identity\] updated password envelope for 'admin'", c, cmd_timeout)
        if not check("passwd-admin", m is not None, m[2].strip() if m else "passwd admin failed"):
            return False
        time.sleep(settle_short)

        c = rec.cursor()
        qmp.type_text("useradd kenny kenny11")
        m = rec.wait_for(r"\[NET-TERM\]\s+\[identity\] created 'kenny' uid=1001 home=/Users/kenny", c, cmd_timeout)
        if not check("useradd-kenny", m is not None, m[2].strip() if m else "useradd kenny failed"):
            return False
        time.sleep(settle_short)

        c = rec.cursor()
        qmp.type_text("useradd tom tom22")
        m = rec.wait_for(r"\[NET-TERM\]\s+\[identity\] created 'tom' uid=1002 home=/Users/tom", c, cmd_timeout)
        if not check("useradd-tom", m is not None, m[2].strip() if m else "useradd tom failed"):
            return False
        time.sleep(settle_short)

        # 2) 初始 sessions 檢查（僅 admin 前景 GUI）
        c = rec.cursor()
        qmp.type_text("sessions")
        m_hdr = rec.wait_for(r"\[NET-TERM\]\s+\[sessions\] total=1 online_users=1 active_vault_refs=1 parked_gui=0", c, cmd_timeout)
        m_adm = rec.wait_for(r"\[NET-TERM\]\s+\*\s+sid=1\s+admin\s+uid=1000\s+DesktopGUI\s+ACTIVE\s+cwd=/Users/admin", c, cmd_timeout)
        if not check("sessions-initial", m_hdr is not None and m_adm is not None, m_hdr[2].strip() if m_hdr else "initial sessions mismatch"):
            return False
        time.sleep(settle_short)

        # 3) Server 並發工作階段：錯密拒絕、spawn kenny/tom、禁關前景 GUI
        c = rec.cursor()
        qmp.type_text("sessions spawn kenny wrongpw")
        m = rec.wait_for(r"\[NET-TERM\]\s+\[sessions\] spawn denied:", c, cmd_timeout)
        if not check("sessions-spawn-wrong-pw", m is not None, m[2].strip() if m else "expected spawn denied"):
            return False
        time.sleep(settle_short)

        c = rec.cursor()
        qmp.type_text("sessions spawn kenny kenny11")
        m = rec.wait_for(r"\[NET-TERM\]\s+\[sessions\] spawned concurrent RemoteServer session sid=(\d+) user='kenny'", c, cmd_timeout)
        if not check("sessions-spawn-kenny", m is not None, m[2].strip() if m else "spawn kenny failed"):
            return False
        sid_kenny = int(m[1].group(1))
        time.sleep(settle_short)

        c = rec.cursor()
        qmp.type_text("sessions spawn tom tom22")
        m = rec.wait_for(r"\[NET-TERM\]\s+\[sessions\] spawned concurrent RemoteServer session sid=(\d+) user='tom'", c, cmd_timeout)
        if not check("sessions-spawn-tom", m is not None, m[2].strip() if m else "spawn tom failed"):
            return False
        sid_tom = int(m[1].group(1))
        time.sleep(settle_short)

        c = rec.cursor()
        qmp.type_text("sessions")
        m_h = rec.wait_for(r"\[NET-TERM\]\s+\[sessions\] total=3 online_users=3 active_vault_refs=3 parked_gui=0", c, cmd_timeout)
        m_k = rec.wait_for(rf"\[NET-TERM\]\s+sid={sid_kenny}\s+kenny\s+uid=1001\s+RemoteSrv\s+ACTIVE\b", c, cmd_timeout)
        m_t = rec.wait_for(rf"\[NET-TERM\]\s+sid={sid_tom}\s+tom\s+uid=1002\s+RemoteSrv\s+ACTIVE\b", c, cmd_timeout)
        if not check("sessions-3-concurrent", m_h is not None and m_k is not None and m_t is not None, m_h[2].strip() if m_h else "3 concurrent sessions mismatch"):
            return False
        time.sleep(settle_short)

        c = rec.cursor()
        qmp.type_text("sessions close 1")
        m = rec.wait_for(r"\[NET-TERM\]\s+\[sessions\] cannot close sid=1 \(invalid or active foreground GUI\)", c, cmd_timeout)
        if not check("sessions-protect-fg-gui", m is not None, m[2].strip() if m else "closing fg sid=1 was not blocked"):
            return False
        time.sleep(settle_short)

        # 4) 快速切換至 kenny（admin 轉 PARKED，kenny 獲全新桌面且保留原 RemoteSrv 會話）
        c = rec.cursor()
        qmp.type_text("login kenny kenny11")
        m_sw = rec.wait_for(r"\[NET-TERM\]\s+\[identity\] active session -> 'kenny' \(uid=1001\)", c, cmd_timeout)
        if not check("fast-switch-to-kenny", m_sw is not None, m_sw[2].strip() if m_sw else "login kenny failed"):
            return False
        time.sleep(settle_switch)

        # kenny 桌面為乾淨狀態，需點擊工作列開啟 kenny 自己的終端機
        c = rec.cursor()
        qmp.click_abs(tx, ty, screen_w, screen_h)
        time.sleep(0.75 if slow_tcg else 0.5)
        qmp.type_text("whoami")
        m = rec.wait_for(r"\[NET-TERM\]\s+user=kenny\s+uid=1001", c, cmd_timeout)
        if not check("whoami-kenny", m is not None, m[2].strip() if m else "whoami kenny mismatch"):
            return False
        time.sleep(settle_short)

        c = rec.cursor()
        qmp.type_text("sessions")
        m_h = rec.wait_for(r"\[NET-TERM\]\s+\[sessions\] total=4 online_users=3 active_vault_refs=3 parked_gui=1", c, cmd_timeout)
        m_ap = rec.wait_for(r"\[NET-TERM\]\s+sid=1\s+admin\s+uid=1000\s+DesktopGUI\s+PARKED\b", c, cmd_timeout)
        m_ks = rec.wait_for(rf"\[NET-TERM\]\s+sid={sid_kenny}\s+kenny\s+uid=1001\s+RemoteSrv\s+ACTIVE\b", c, cmd_timeout)
        if not check("sessions-after-switch-kenny", m_h is not None and m_ap is not None and m_ks is not None, m_h[2].strip() if m_h else "parked admin / dual kenny mismatch"):
            return False
        time.sleep(settle_short)

        # 關閉 tom 的背景 RemoteSrv 會話
        c = rec.cursor()
        qmp.type_text(f"sessions close {sid_tom}")
        m = rec.wait_for(rf"\[NET-TERM\]\s+\[sessions\] closed background session sid={sid_tom} \(KMS ref released\)", c, cmd_timeout)
        if not check("sessions-close-tom", m is not None, m[2].strip() if m else "close tom failed"):
            return False
        time.sleep(settle_short)

        # 5) 切回 admin：不重開終端機，直接輸入 sessions 證明原視窗已原樣恢復！
        c = rec.cursor()
        qmp.type_text("login admin 2525")
        m = rec.wait_for(r"\[NET-TERM\]\s+\[identity\] active session -> 'admin' \(uid=1000\)", c, cmd_timeout)
        if not check("fast-switch-back-admin", m is not None, m[2].strip() if m else "switch back admin failed"):
            return False
        time.sleep(settle_switch)

        c = rec.cursor()
        qmp.type_text("sessions")
        m_h = rec.wait_for(r"\[NET-TERM\]\s+\[sessions\] total=3 online_users=2 active_vault_refs=2 parked_gui=1", c, cmd_timeout)
        m_afg = rec.wait_for(r"\[NET-TERM\]\s+\*\s+sid=1\s+admin\s+uid=1000\s+DesktopGUI\s+ACTIVE\b", c, cmd_timeout)
        if not check("admin-parked-window-restored", m_h is not None and m_afg is not None, m_h[2].strip() if m_h else "admin window was not restored"):
            return False
        time.sleep(settle_short)

        # 6) 訪客 DAC 封鎖 + 權限遭拒紅色警示橫幅
        c = rec.cursor()
        qmp.type_text("login guest")
        m = rec.wait_for(r"\[NET-TERM\]\s+\[identity\] active session -> 'guest' \(uid=65534\)", c, cmd_timeout)
        if not check("switch-to-guest", m is not None, m[2].strip() if m else "login guest failed"):
            return False
        time.sleep(settle_switch)

        c = rec.cursor()
        qmp.click_abs(tx, ty, screen_w, screen_h)
        time.sleep(0.75 if slow_tcg else 0.5)
        qmp.type_text("whoami")
        m = rec.wait_for(r"\[NET-TERM\]\s+user=guest\s+uid=65534\s+auth=Guest\s+vault=LOCKED", c, cmd_timeout)
        if not check("whoami-guest-locked", m is not None, m[2].strip() if m else "guest whoami mismatch"):
            return False
        time.sleep(settle_short)

        qmp.screendump(guest_pre_ppm)
        time.sleep(0.2)
        qmp.type_text("ls /Users/kenny")
        time.sleep(0.95 if slow_tcg else 0.65)
        qmp.screendump(guest_denied_ppm)
        time.sleep(0.2)
        changed_ratio, crimson_hits = measure_toast_alert(guest_pre_ppm, guest_denied_ppm)
        if changed_ratio < 0.25 or crimson_hits < 4:
            time.sleep(0.7)
            qmp.screendump(guest_denied_ppm)
            time.sleep(0.2)
            changed_ratio, crimson_hits = measure_toast_alert(guest_pre_ppm, guest_denied_ppm)
        if not check(
            "guest-dac-denied-toast",
            changed_ratio >= 0.25 and crimson_hits >= 4,
            f"toast changed_ratio={changed_ratio:.3f} crimson_hits={crimson_hits}",
        ):
            return False

        # 7) 由訪客切回 admin，驗證訪客沒有被封存且關閉 kenny 背景 RemoteSrv
        c = rec.cursor()
        qmp.type_text("login admin 2525")
        m = rec.wait_for(r"\[NET-TERM\]\s+\[identity\] active session -> 'admin' \(uid=1000\)", c, cmd_timeout)
        if not check("switch-guest-to-admin", m is not None, m[2].strip() if m else "guest -> admin failed"):
            return False
        time.sleep(settle_switch)

        c = rec.cursor()
        qmp.type_text(f"sessions close {sid_kenny}")
        m = rec.wait_for(rf"\[NET-TERM\]\s+\[sessions\] closed background session sid={sid_kenny} \(KMS ref released\)", c, cmd_timeout)
        if not check("sessions-close-kenny", m is not None, m[2].strip() if m else "close kenny failed"):
            return False
        time.sleep(settle_short)

        # 8) 驗證 logout 徹底銷毀前景桌面但完整保留背景 RemoteSrv 會話
        c = rec.cursor()
        qmp.type_text("sessions spawn admin 2525")
        m = rec.wait_for(r"\[NET-TERM\]\s+\[sessions\] spawned concurrent RemoteServer session sid=(\d+) user='admin'", c, cmd_timeout)
        if not check("sessions-spawn-admin-bg", m is not None, m[2].strip() if m else "spawn admin bg failed"):
            return False
        sid_admin_bg = int(m[1].group(1))
        time.sleep(settle_short)

        c = rec.cursor()
        qmp.type_text("logout")
        m = rec.wait_for(r"\[AUTH\] User signed out -> desktop session destroyed, concurrent server sessions preserved", c, cmd_timeout)
        if not check("admin-logout-preserves-bg", m is not None, m[2].strip() if m else "missing sign-out log"):
            return False
        time.sleep(settle_switch)

        qmp.screendump(logout_ppm)
        time.sleep(0.2)
        logout_crimson = top_banner_crimson_ratio(logout_ppm)
        if not check("logout-overlay-not-mdm", logout_crimson < 0.20, f"top crimson ratio={logout_crimson:.3f}"):
            return False

        # 重新輸入密碼登入 admin -> 應獲全新 DesktopGUI sid (!= 1)，且背景 RemoteSrv 仍在線
        c = rec.cursor()
        qmp.type_text("2525")
        m = rec.wait_for(r"\[AUTH\] Session unlocked -> user=admin", c, cmd_timeout)
        if not check("relogin-admin-after-logout", m is not None, m[2].strip() if m else "re-login admin failed"):
            return False
        time.sleep(settle_switch)

        c = rec.cursor()
        qmp.click_abs(tx, ty, screen_w, screen_h)
        time.sleep(0.75 if slow_tcg else 0.5)
        qmp.type_text("sessions")
        m_h = rec.wait_for(r"\[NET-TERM\]\s+\[sessions\] total=3 online_users=2 active_vault_refs=2 parked_gui=1", c, cmd_timeout)
        m_bg = rec.wait_for(rf"\[NET-TERM\]\s+sid={sid_admin_bg}\s+admin\s+uid=1000\s+RemoteSrv\s+ACTIVE\b", c, cmd_timeout)
        m_new = rec.wait_for(r"\[NET-TERM\]\s+\*\s+sid=(\d+)\s+admin\s+uid=1000\s+DesktopGUI\s+ACTIVE\b", c, cmd_timeout)
        new_sid = int(m_new[1].group(1)) if m_new else 0
        ok_new = m_h is not None and m_bg is not None and m_new is not None and new_sid != 1
        if not check(
            "post-logout-new-gui-and-bg-kept",
            ok_new,
            f"new_gui_sid={new_sid} (old=1) bg_sid={sid_admin_bg} hdr={(m_h[2].strip() if m_h else 'missing')}",
        ):
            return False

        return True
    finally:
        if qmp is not None:
            try:
                qmp.cmd("quit")
            except Exception:
                pass
            qmp.close()
        if proc.poll() is None:
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
                proc.wait(timeout=5)
            except Exception:
                try:
                    os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
                except Exception:
                    pass
        rec.close()
        try:
            if os.path.exists(sock_path):
                os.unlink(sock_path)
            if os.path.exists(temp_disk):
                os.unlink(temp_disk)
            os.rmdir(tmpdir)
        except OSError:
            pass


def main() -> int:
    ap = argparse.ArgumentParser(description="Step 25H Automated QEMU Verification (Concurrent Sessions + Fast Switch + Guest DAC)")
    ap.add_argument("arches", nargs="*", help="Target arch(es) or 'all'")
    ap.add_argument("--all", action="store_true", help="Run all 6 architectures sequentially")
    ap.add_argument("--build-timeout", type=int, default=300)
    ap.add_argument("--boot-timeout", type=int, default=120)
    ap.add_argument("--cmd-timeout", type=int, default=35)
    args = ap.parse_args()

    if args.all or not args.arches or args.arches == ["all"]:
        targets = ALL_ARCHES
    else:
        for a in args.arches:
            if a not in ALL_ARCHES:
                print(f"unknown arch: {a} (expected one of {ALL_ARCHES})", file=sys.stderr)
                return 2
        targets = args.arches

    summary: list[tuple[str, bool]] = []
    for arch in targets:
        ok = verify_one_arch(arch, args.build_timeout, args.boot_timeout, args.cmd_timeout)
        summary.append((arch, ok))

    print("\n================ [Step 25H Verification Summary] ================", flush=True)
    for arch, ok in summary:
        print(f"  {arch:12s}: {'PASS' if ok else 'FAIL'}", flush=True)
    return 0 if all(ok for _, ok in summary) else 1


if __name__ == "__main__":
    sys.exit(main())
