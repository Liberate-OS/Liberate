#!/usr/bin/env python3
"""
Auto-type Stage 26C verification commands (including the exact 64-hex SHA-256 cert PIN)
directly into a running QEMU guest via QMP send-key.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import socket
import ssl
import sys
import time
from pathlib import Path

QKEY_MAP: dict[str, list[str]] = {
    " ": ["spc"],
    "\n": ["ret"],
    "/": ["slash"],
    ":": ["shift", "semicolon"],
    ".": ["dot"],
    "-": ["minus"],
    "_": ["shift", "minus"],
    "=": ["equal"],
}


def char_to_qkeys(ch: str) -> list[str]:
    if ch in QKEY_MAP:
        return QKEY_MAP[ch]
    if "a" <= ch <= "z" or "0" <= ch <= "9":
        return [ch]
    if "A" <= ch <= "Z":
        return ["shift", ch.lower()]
    raise ValueError(f"Unsupported character for QMP send-key: {ch!r}")


def read_cert_pin(cert_path: Path) -> str:
    if not cert_path.is_file():
        raise FileNotFoundError(
            f"Missing {cert_path}. Start build-tools/tls13-test-server.py first."
        )
    der = ssl.PEM_cert_to_DER_cert(cert_path.read_text(encoding="utf-8"))
    return hashlib.sha256(der).hexdigest()


class QmpClient:
    def __init__(self, sock_path: str) -> None:
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(5.0)
        self.sock.connect(sock_path)
        self.rfile = self.sock.makefile("r", encoding="utf-8")
        # 讀取 QMP greeting 並啟動能力協商
        self._recv_line()
        self.call("qmp_capabilities")

    def _recv_line(self) -> dict:
        line = self.rfile.readline()
        if not line:
            raise EOFError("QMP socket closed")
        return json.loads(line)

    def call(self, execute: str, arguments: dict | None = None) -> dict:
        payload: dict = {"execute": execute}
        if arguments is not None:
            payload["arguments"] = arguments
        self.sock.sendall((json.dumps(payload) + "\n").encode("utf-8"))
        while True:
            msg = self._recv_line()
            if "event" in msg:
                continue
            if "error" in msg:
                raise RuntimeError(f"QMP error: {msg['error']}")
            return msg

    def send_qkeys(self, keys: list[str], hold_ms: int = 20) -> None:
        key_objs = [{"type": "qcode", "data": k} for k in keys]
        self.call("send-key", {"keys": key_objs, "hold-time": hold_ms})

    def type_line(self, line: str, key_delay: float = 0.03) -> None:
        for ch in line:
            self.send_qkeys(char_to_qkeys(ch))
            time.sleep(key_delay)
        self.send_qkeys(["ret"])

    def close(self) -> None:
        self.rfile.close()
        self.sock.close()


def main() -> int:
    ap = argparse.ArgumentParser(description="Auto-type Stage 26C tests into QEMU via QMP")
    ap.add_argument("--sock", default="build/qemu-qmp.sock", help="QMP unix socket path")
    ap.add_argument("--cert", default="build/tls13-test/server-cert.pem", help="TLS server cert PEM")
    ap.add_argument("--port", type=int, default=8443, help="TLS 1.3 test server port")
    ap.add_argument("--delay", type=float, default=0.03, help="Delay between keystrokes (sec)")
    ap.add_argument("--step", action="store_true", help="Press Enter before sending each command")
    ap.add_argument("--cmd", default=None, help="Send a single command ({PIN} will be auto-replaced)")
    ap.add_argument("--suite", action="store_true", help="Run the full Stage 26C verification suite")
    args = ap.parse_args()

    if not args.cmd and not args.suite:
        ap.error("Specify --suite or --cmd '<command with {PIN}>'")

    pin = read_cert_pin(Path(args.cert))
    bad_pin = "0" * 64
    base = f"https://10.0.2.2:{args.port}"

    print(f"[AUTO-26C] Loaded Cert SHA-256 PIN: {pin}")
    qmp = QmpClient(args.sock)
    try:
        if args.cmd:
            resolved = args.cmd.replace("{PIN}", pin)
            print(f">>> {resolved}")
            qmp.type_line(resolved, args.delay)
            return 0

        # 全套 Stage 26C 端對端指令序列：(顯示標籤, 指令, 執行後等待秒數)
        steps = [
            ("1. 核對簽章 recovery.img 與 CoW 快照狀態", "snapshot status", 1.2),
            ("2. 確認 /sys/recovery-release 已由唯讀映像播種", "cat /sys/recovery-release", 1.2),
            ("3. 寫入個人測試檔並刻意刪除 /sys/os-release", "mkdir /Users", 0.8),
            ("   建立 /Users/kenny", "mkdir /Users/kenny", 0.8),
            ("   寫入個人檔案", "write /Users/kenny/note.txt keep-my-personal-data", 1.0),
            ("   模擬系統檔遺失", "rm /sys/os-release", 1.0),
            ("4. BLAKE3 掃描應偵測 damaged=1", "sys-heal scan", 1.5),
            ("5. 0.5 秒 Pinned CoW 快照回滾並驗證個人檔完好", "snapshot rollback", 2.0),
            ("   重掃 BLAKE3 應為 damaged=0", "sys-heal scan", 1.5),
            ("   檢查個人檔未被覆蓋", "cat /Users/kenny/note.txt", 1.2),
            ("6. 啟用 DHCP 並測試 TLS 1.3 /health", "dhcp", 3.0),
            ("   HTTPS GET /health", f"http-get {base}/health", 3.0),
            ("7. 再次刪除系統檔並驗證「錯誤 PIN 拒絕」", "rm /sys/os-release", 1.0),
            ("   錯誤 PIN（應遭拒絕）", f"sys-heal {base}/sysroot {bad_pin}", 3.0),
            ("8. 驗證「惡意竄改鏡像 BLAKE3 拒絕」", f"sys-heal {base}/sysroot-bad {pin}", 3.0),
            ("9. 正確 PIN 執行 TLS 1.3 微創自癒（僅下載 1 檔）", f"sys-heal {base}/sysroot {pin}", 4.0),
            ("   自癒後重掃 BLAKE3 應為 damaged=0", "sys-heal scan", 1.5),
            ("10. TLS 1.3 AEAD 加密雲端備份上傳", f"cloud-backup {base}/backup/profile.bin {pin}", 4.0),
            ("11. TLS 1.3 AEAD 加密雲端備份還原", f"cloud-restore {base}/backup/profile.bin {pin}", 4.0),
        ]

        print("[AUTO-26C] 請確保 QEMU 內已打開並點選「終端機」視窗，3 秒後開始自動輸入...")
        time.sleep(3.0)
        for label, cmd, wait_s in steps:
            print(f"\n[{label}]\n>>> {cmd}")
            if args.step:
                input("    (按 Enter 鍵送出此指令...)")
            qmp.type_line(cmd, args.delay)
            if not args.step:
                time.sleep(wait_s)
        print("\n[AUTO-26C] 全部測試指令已送出完成。")
    finally:
        qmp.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
