#!/usr/bin/env python3
"""Step 25C 全 6 大架構 QEMU 實機驗收：
1. sys-kmsd User-Space 開機啟動與動態磁碟卷金鑰派生 (vol_key=kms-derived)
2. 可插拔加密演算法槽位切換 (kms-cipher 0x8000)
3. 統一多帳戶目錄與 Liberate ID (whoami / useradd / passwd / liberate-id / users)
4. 左上角選單「鎖定畫面」進入毛玻璃使用者登入畫面（同 F12 企業 MDM 徹底分流）：
   - 錯誤密碼遭 sys-kmsd 拒絕
   - F12 獨立切換 MDM 紅色強制鎖機遮罩（截圖像素校驗），解除後仍停留在帳戶登入畫面
   - 正確密碼經 sys-kmsd 解封個人 DEK 返回桌面
5. kms-crash 硬體 #PF (0x00c000c6) 故障注入隔離、機密清零與自動重啟自癒 + kms-unlock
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


def fnv1a_64(data: bytes) -> str:
    h = 0xCBF29CE484222325
    for b in data:
        h ^= b
        h = (h * 0x0100000001B3) & 0xFFFFFFFFFFFFFFFF
    return f"{h:016x}"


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
    "[KMSD-SELF-HEAL]",
    "[AUTH]",
    "[VFSD]",
    "[GPUD]",
    "[NET-TERM]",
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


def verify_one_arch(arch: str, build_timeout: int, boot_timeout: int, cmd_timeout: int) -> bool:
    root = Path(__file__).resolve().parent.parent
    os.chdir(root)
    build_dir = root / "build"
    build_dir.mkdir(exist_ok=True)

    log_path = build_dir / f"qemu-25-{arch}.log"
    boot_ppm = build_dir / f"qemu-25-{arch}-boot.ppm"
    login_ppm = build_dir / f"qemu-25-{arch}-login.ppm"
    mdm_ppm = build_dir / f"qemu-25-{arch}-mdm.ppm"

    tmpdir = tempfile.mkdtemp(prefix=f"lb25-{arch}-", dir="/tmp")
    sock_path = os.path.join(tmpdir, "qmp.sock")
    temp_disk = os.path.join(tmpdir, f"persist-{arch}.img")

    env = os.environ.copy()
    env["NOGRAPHIC"] = "1"
    if DISK_ENV_VAR:
        env[DISK_ENV_VAR] = temp_disk
    existing_extra = env.get("QEMU_EXTRA_ARGS", "").strip()
    env["QEMU_EXTRA_ARGS"] = (f"{existing_extra} -qmp unix:{sock_path},server,nowait").strip()

    print(f"\n================ [Step 25C Verify: {arch}] ================", flush=True)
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
    results: list[tuple[str, bool, str]] = []

    def check(name: str, ok: bool, detail: str) -> bool:
        results.append((name, ok, detail))
        tag = "PASS" if ok else "FAIL"
        print(f"[{tag}] ({arch}) {name}: {detail}", flush=True)
        if not ok and qmp is not None:
            fail_ppm = build_dir / f"qemu-25-{arch}-fail-{name}.ppm"
            try:
                qmp.screendump(fail_ppm)
                print(f"[DIAG] ({arch}) saved screenshot -> {fail_ppm}", flush=True)
            except Exception:
                pass
        return ok

    all_ok = True
    try:
        wait_for_socket(sock_path, build_timeout, proc)
        slow_tcg = arch in ("riscv32", "s390x")
        qmp = QmpClient(
            sock_path,
            default_hold_ms=55 if slow_tcg else 40,
            default_delay_s=0.10 if slow_tcg else 0.065,
        )

        m_kmsd = rec.wait_for(r"\[KMSD\].*online.*pid=1\b", 0, boot_timeout)
        if not check("kmsd-boot", m_kmsd is not None, m_kmsd[1].strip() if m_kmsd else "missing [KMSD] online pid=1"):
            return False

        # 等待桌面首幀與 VFS 掛載穩定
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

        # 1) 開啟終端機並檢查 kms-stat (vol_key=kms-derived, pid=#1)
        c0 = rec.cursor()
        qmp.click_abs(tx, ty, screen_w, screen_h)
        time.sleep(0.6)
        qmp.type_text("kms-stat")
        m_kstat = rec.wait_for(r"\[NET-TERM\].*vol_key=kms-derived", c0, min(12, cmd_timeout))
        if not m_kstat:
            alt_x = 336 if tx != 336 else 310
            c0 = rec.cursor()
            qmp.click_abs(alt_x, ty, screen_w, screen_h)
            time.sleep(0.6)
            qmp.type_text("kms-stat")
            m_kstat = rec.wait_for(r"\[NET-TERM\].*vol_key=kms-derived", c0, cmd_timeout)
        if not check("kms-stat-volkey", m_kstat is not None, m_kstat[1].strip() if m_kstat else "missing vol_key=kms-derived"):
            return False

        # 2) 切換自家加密演算法槽位 0x8000
        c1 = rec.cursor()
        qmp.type_text("kms-cipher 0x8000")
        m_ciph = rec.wait_for(r"\[NET-TERM\]\s+\[kmsd\] active cipher ->.*0x8000", c1, cmd_timeout)
        if not check("kms-cipher-0x8000", m_ciph is not None, m_ciph[1].strip() if m_ciph else "cipher switch failed"):
            return False

        # 3) 檢查預設帳戶 admin、新增 alice、設密碼 2525、連結 Liberate ID
        c2 = rec.cursor()
        qmp.type_text("whoami")
        m_who = rec.wait_for(r"\[NET-TERM\]\s+user=admin\s+uid=1000", c2, cmd_timeout)
        if not check("whoami-admin", m_who is not None, m_who[1].strip() if m_who else "missing admin UID 1000"):
            return False

        c3 = rec.cursor()
        qmp.type_text("useradd alice 5678")
        m_add = rec.wait_for(r"\[NET-TERM\]\s+\[identity\] created 'alice' uid=1001", c3, cmd_timeout)
        if not check("useradd-alice", m_add is not None, m_add[1].strip() if m_add else "useradd alice failed"):
            return False

        c4 = rec.cursor()
        qmp.type_text("passwd admin 2525")
        m_pw = rec.wait_for(r"\[NET-TERM\]\s+\[identity\] updated password envelope for 'admin'", c4, cmd_timeout)
        if not check("passwd-admin", m_pw is not None, m_pw[1].strip() if m_pw else "passwd admin failed"):
            return False
        time.sleep(0.5 if slow_tcg else 0.2)

        c5 = rec.cursor()
        qmp.type_text("liberate-id link admin@liberate-os.com LID-TOKEN-25 2525")
        m_lid = rec.wait_for(r"\[NET-TERM\]\s+\[Liberate ID\] linked 'admin' -> admin@liberate-os\.com", c5, cmd_timeout)
        if not check("liberate-id-link", m_lid is not None, m_lid[1].strip() if m_lid else "liberate-id link failed"):
            return False
        time.sleep(0.8 if slow_tcg else 0.25)

        c6 = rec.cursor()
        qmp.type_text("users")
        m_usr = rec.wait_for(r"\[NET-TERM\]\s+\[identity\] accounts=([2-9]|\d{2,})", c6, cmd_timeout)
        if not check("users-catalog", m_usr is not None, m_usr[1].strip() if m_usr else "users catalog mismatch"):
            return False

        # 4) 點擊左上角 Liberate 選單 -> 「鎖定畫面」進入毛玻璃使用者登入畫面（同 F12 MDM 分流）
        qmp.click_abs(20, 14, screen_w, screen_h)
        time.sleep(0.5)
        qmp.click_abs(80, 152, screen_w, screen_h)
        time.sleep(0.9)
        qmp.screendump(login_ppm)
        time.sleep(0.2)
        login_crimson = top_banner_crimson_ratio(login_ppm)
        if not check(
            "menu-lock-not-mdm",
            login_crimson < 0.20,
            f"login overlay top crimson ratio={login_crimson:.3f} (expected < 0.20)",
        ):
            return False

        # 4a) 錯誤密碼必須被 sys-kmsd 拒絕
        c7 = rec.cursor()
        qmp.type_text("9999")
        m_deny = rec.wait_for(r"\[AUTH\] Login denied -> user=admin", c7, cmd_timeout)
        if not check("login-wrong-pw-denied", m_deny is not None, m_deny[1].strip() if m_deny else "missing Login denied"):
            return False

        # 4b) F12 獨立觸發紅色 MDM 強制鎖機（驗證高於登入畫面），再按 F12 解除仍停留在登入畫面
        qmp.send_qcodes("f12")
        time.sleep(0.8)
        qmp.screendump(mdm_ppm)
        time.sleep(0.2)
        mdm_crimson = top_banner_crimson_ratio(mdm_ppm)
        if not check(
            "f12-mdm-separate",
            mdm_crimson >= 0.45,
            f"MDM lock top crimson ratio={mdm_crimson:.3f} (expected >= 0.45)",
        ):
            return False
        qmp.send_qcodes("f12")
        time.sleep(0.7)

        # 4c) 輸入正確密碼 2525 經 sys-kmsd 解封返回桌面
        c8 = rec.cursor()
        qmp.type_text("2525")
        m_ok = rec.wait_for(r"\[AUTH\] Session unlocked -> user=admin", c8, cmd_timeout)
        if not check("login-valid-pw-unlock", m_ok is not None, m_ok[1].strip() if m_ok else "missing Session unlocked"):
            return False
        time.sleep(0.6)

        # 5) 注入 sys-kmsd 硬體 #PF 崩潰自癒演練，再以密碼解封並驗證 pid=#2 與 restarts=1
        c9 = rec.cursor()
        qmp.type_text("kms-crash")
        expected_pf = r"0xc00000" if arch == "s390x" else r"0xc000c6"
        m_fault = rec.wait_for(rf"\[NET-TERM\]\s+\[FAULT\] kmsd pid=#1 #PF @ {expected_pf}\b", c9, cmd_timeout)
        m_heal = rec.wait_for(r"\[NET-TERM\]\s+\[SELF-HEAL\] kmsd restarted pid=#2 vault=LOCKED", c9, cmd_timeout)
        detail = (
            m_heal[1].strip()
            if (m_fault is not None and m_heal is not None)
            else ("missing expected #PF fault line (" + expected_pf + ")" if m_fault is None else "missing #PF self-heal")
        )
        if not check("kms-crash-self-heal", m_fault is not None and m_heal is not None, detail):
            return False

        c10 = rec.cursor()
        qmp.type_text("kms-unlock 2525")
        m_unl = rec.wait_for(r"\[NET-TERM\]\s+\[kmsd\] personal vault UNLOCKED for 'admin'", c10, cmd_timeout)
        if not check("kms-post-heal-unlock", m_unl is not None, m_unl[1].strip() if m_unl else "kms-unlock failed"):
            return False

        c11 = rec.cursor()
        qmp.type_text("kms-stat")
        m_pid2 = rec.wait_for(r"\[NET-TERM\]\s+\[kmsd\] mode=user-space-ipc pid=#2", c11, cmd_timeout)
        if not check("kms-stat-pid2", m_pid2 is not None, m_pid2[1].strip() if m_pid2 else "missing pid=#2"):
            return False

        # 若未隔離磁碟，測試收尾前把 admin 重設回免密避免影響後續其他腳本開機
        if not DISK_ENV_VAR:
            qmp.type_text("passwd admin 2525 ")
            time.sleep(0.5)

        return all_ok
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
    ap = argparse.ArgumentParser(description="Step 25C Automated QEMU Verification (sys-kmsd + Login + MDM)")
    ap.add_argument("arch", nargs="?", default="x86_64", help="Target arch or 'all'")
    ap.add_argument("--all", action="store_true", help="Run all 6 architectures sequentially")
    ap.add_argument("--build-timeout", type=int, default=300)
    ap.add_argument("--boot-timeout", type=int, default=120)
    ap.add_argument("--cmd-timeout", type=int, default=30)
    args = ap.parse_args()

    targets = ALL_ARCHES if (args.all or args.arch == "all") else [args.arch]
    summary: list[tuple[str, bool]] = []
    for arch in targets:
        ok = verify_one_arch(arch, args.build_timeout, args.boot_timeout, args.cmd_timeout)
        summary.append((arch, ok))

    print("\n================ [Step 25C Verification Summary] ================", flush=True)
    for arch, ok in summary:
        print(f"  {arch:12s}: {'PASS' if ok else 'FAIL'}", flush=True)
    return 0 if all(ok for _, ok in summary) else 1


if __name__ == "__main__":
    sys.exit(main())
