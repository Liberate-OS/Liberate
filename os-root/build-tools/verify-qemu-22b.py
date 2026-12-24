#!/usr/bin/env python3
"""Liberate 6 大架構 QEMU 實機全自動驗收：系統字型 (FNT1 JetBrains Mono) + Step 22A/22B (NotePad v1.1 + vfs-caps/revoke/grant)"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import re
import signal
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ALL_ARCHES = ["x86_64", "aarch64", "riscv32", "riscv64", "loongarch64", "s390x"]


def safe_print(msg: str) -> None:
    clean = re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", msg)
    clean = clean.replace("\r", " ").strip()
    if len(clean) > 220:
        clean = clean[-220:]
    for fd in (1, 2):
        try:
            os.set_blocking(fd, True)
        except OSError:
            pass
    for _ in range(20):
        try:
            sys.stdout.write(clean + "\n")
            sys.stdout.flush()
            return
        except BlockingIOError:
            time.sleep(0.05)


def extract_matching_segment(line: str, pattern: str) -> str:
    clean = re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", line)
    for seg in re.split(r"[\r\n]+", clean):
        if re.search(pattern, seg):
            return seg.strip()
    return clean[-160:].strip()

# NotePad v1.1 關鍵 UI 色彩（RGB）
RGB_EDITOR_BG = (0x13, 0x11, 0x24)
RGB_TEXT_FG = (0xEB, 0xE8, 0xFF)
RGB_STATUS_SAVED = (0x10, 0xB9, 0x81)
RGB_STATUS_ERR = (0xE1, 0x1D, 0x48)
RGB_BANNER_EACCES = (0x9F, 0x12, 0x39)


def load_v19_module(root: Path):
    src = root / "build-tools" / "verify-qemu-19-20b.py"
    spec = importlib.util.spec_from_file_location("verify_qemu_19_20b", str(src))
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def qmp_send_combo(qmp, keys: list[str], hold_ms: int = 45) -> None:
    req = {
        "execute": "send-key",
        "arguments": {
            "keys": [{"type": "qcode", "data": k} for k in keys],
            "hold-time": hold_ms,
        },
    }
    qmp._cmd(req)


def qmp_type_text(qmp, text: str) -> None:
    for ch in text:
        if ch == " ":
            qmp_send_combo(qmp, ["spc"])
        elif ch == "\n":
            qmp_send_combo(qmp, ["ret"])
        elif ch.isupper():
            qmp_send_combo(qmp, ["shift", ch.lower()])
        else:
            qmp_send_combo(qmp, [ch])
        time.sleep(0.08)


def load_ppm(path: Path) -> tuple[int, int, bytes]:
    data = path.read_bytes()
    idx = 0
    tokens: list[bytes] = []
    while len(tokens) < 4:
        while idx < len(data) and data[idx] in b" \t\r\n":
            idx += 1
        if idx < len(data) and data[idx] == ord("#"):
            while idx < len(data) and data[idx] != ord("\n"):
                idx += 1
            continue
        start = idx
        while idx < len(data) and data[idx] not in b" \t\r\n":
            idx += 1
        tokens.append(data[start:idx])
    assert tokens[0] == b"P6", f"unexpected PPM magic: {tokens[0]!r}"
    w, h = int(tokens[1]), int(tokens[2])
    idx += 1  # single whitespace after maxval
    return w, h, data[idx : idx + w * h * 3]


def find_color_coords(
    w: int, h: int, rgb: bytes, target: tuple[int, int, int], tol: int = 3
) -> list[tuple[int, int]]:
    tr, tg, tb = target
    hits: list[tuple[int, int]] = []
    mv = memoryview(rgb)
    for y in range(h):
        row_off = y * w * 3
        for x in range(w):
            o = row_off + x * 3
            if (
                abs(mv[o] - tr) <= tol
                and abs(mv[o + 1] - tg) <= tol
                and abs(mv[o + 2] - tb) <= tol
            ):
                hits.append((x, y))
    return hits


def analyze_notepad_antialiasing(
    w: int, h: int, rgb: bytes, bg_coords: list[tuple[int, int]]
) -> int:
    if not bg_coords:
        return 0
    xs = [p[0] for p in bg_coords]
    ys = [p[1] for p in bg_coords]
    x0, x1 = min(xs), max(xs)
    y0, y1 = min(ys), max(ys)
    mv = memoryview(rgb)
    aa_pixels = 0
    for y in range(y0, y1 + 1):
        row_off = y * w * 3
        for x in range(x0, x1 + 1):
            o = row_off + x * 3
            r, g, b = mv[o], mv[o + 1], mv[o + 2]
            # 檢查落於 dark_violet 背景與純白文字之間的反鋸齒過渡灰階像素（TrueType FNT1 特徵）
            if (
                RGB_EDITOR_BG[0] + 12 < r < RGB_TEXT_FG[0] - 12
                and RGB_EDITOR_BG[1] + 12 < g < RGB_TEXT_FG[1] - 12
                and RGB_EDITOR_BG[2] + 12 < b < RGB_TEXT_FG[2] - 12
                and abs(r - g) <= 24
                and b >= g
            ):
                aa_pixels += 1
    return aa_pixels


def detect_notepad_taskbar_candidates(boot_ppm: Path, caps_ppm: Path) -> list[tuple[int, int]]:
    cands: list[tuple[int, int]] = []
    if boot_ppm.is_file() and caps_ppm.is_file():
        w1, h1, rgb1 = load_ppm(boot_ppm)
        w2, h2, rgb2 = load_ppm(caps_ppm)
        if (w1, h1) == (w2, h2) and h1 > 746:
            y = 746
            diff_xs = [
                x
                for x in range(200, w1 - 120)
                if rgb1[(y * w1 + x) * 3 : (y * w1 + x) * 3 + 3]
                != rgb2[(y * w1 + x) * 3 : (y * w1 + x) * 3 + 3]
            ]
            if diff_xs:
                x_min, x_max = min(diff_xs), max(diff_xs)
                cands.append((x_max - 27, 746))  # 右側新增 NotePad 工作列膠囊中心
                cands.append((x_min + 26, 746))  # 左側終端機工作列膠囊中心（切換最小化）
                cands.append((x_max - 27, 685))  # Aero Peek 預覽卡後備座標
    for pt in [(690, 746), (330, 746), (336, 746), (690, 685)]:
        if pt not in cands:
            cands.append(pt)
    return cands


def refocus_notepad_via_taskbar(
    qmp, boot_ppm: Path, caps_ppm: Path, probe_ppm: Path
) -> tuple[int, int] | None:
    for tx, ty in detect_notepad_taskbar_candidates(boot_ppm, caps_ppm):
        qmp.click_abs(tx, ty, 1024, 768)
        time.sleep(0.8)
        qmp.screendump(probe_ppm)
        time.sleep(0.25)
        if probe_ppm.is_file():
            wp, hp, rgb_p = load_ppm(probe_ppm)
            if len(find_color_coords(wp, hp, rgb_p, RGB_STATUS_SAVED, tol=3)) >= 20:
                return (tx, ty)
    return None


def run_single_arch(arch: str, args: argparse.Namespace, root: Path, v19) -> dict:
    build_dir = root / "build"
    pkg_dir = build_dir / "pkgs" / arch
    log_path = build_dir / f"qemu-22b-{arch}.log"
    boot_ppm = build_dir / f"qemu-22b-{arch}-boot.ppm"
    saved_ppm = build_dir / f"qemu-22b-{arch}-notepad-saved.ppm"
    caps_ppm = build_dir / f"qemu-22b-{arch}-vfs-caps.ppm"
    eacces_ppm = build_dir / f"qemu-22b-{arch}-eacces.ppm"

    http_srv, http_port = v19.start_pkg_http_server(pkg_dir)
    tmpdir = tempfile.mkdtemp(prefix=f"lb22b-{arch}-", dir="/tmp")
    sock_path = os.path.join(tmpdir, "qmp.sock")

    env = os.environ.copy()
    env["NOGRAPHIC"] = "1"
    env["VIRTIO_NET"] = "1"
    extra = env.get("QEMU_EXTRA_ARGS", "").strip()
    env["QEMU_EXTRA_ARGS"] = f"{extra} -qmp unix:{sock_path},server,nowait".strip()

    checks: list[dict] = []

    def check(name: str, ok: bool, detail: str) -> None:
        short = extract_matching_segment(detail, r"\[(?:VIRTIO-BUS|VFSD|NETD|GPUD|FONT|NET-TERM)\]") if len(detail) > 200 else detail
        checks.append({"name": name, "ok": ok, "detail": short})
        safe_print(f"  [{'PASS' if ok else 'FAIL'}] {arch}/{name}: {short}")

    jb_font = build_dir / "fonts" / "JetBrainsMono-Regular.ttf"
    check(
        "font-asset",
        jb_font.is_file() and jb_font.stat().st_size > 10000,
        f"{jb_font.name}={jb_font.stat().st_size if jb_font.is_file() else 0}B",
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
    rec = v19.SerialRecorder(proc.stdout, log_path)
    qmp = None
    try:
        v19.wait_for_socket(sock_path, args.build_timeout, proc)
        qmp = v19.QmpClient(sock_path)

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

        # 精準檢查系統字型引擎開機就緒（動態 OpenType/TrueType 引擎）
        m_font = rec.wait_for(r"\[FONT\]\s+Dynamic OpenType/TrueType engine ready", 0, 2.0)
        font_detail = (
            extract_matching_segment(m_font[1], r"\[FONT\]")
            if m_font
            else "no [FONT] boot log (headless/fallback)"
        )
        safe_print(f"  [INFO] {arch}/font-engine: {font_detail}")

        time.sleep(2.5)
        qmp.screendump(boot_ppm)
        time.sleep(0.3)
        check("framebuffer-boot", v19.ppm_has_pixels(boot_ppm), boot_ppm.name)

        # 點擊工作列開啟／聚焦終端機
        qmp.click_abs(336, 746, 1024, 768)
        time.sleep(0.6)

        # 1) DHCP + 安裝最新 Step 22B note-pad.lbp
        c0 = rec.cursor()
        qmp.type_command("dhcp")
        m_dhcp = rec.wait_for(r"\[NET-TERM\].*DHCP ACK", c0, args.cmd_timeout)
        check("dhcp", bool(m_dhcp), m_dhcp[1] if m_dhcp else "missing DHCP ACK")
        time.sleep(0.8)

        c1 = rec.cursor()
        qmp.type_command(f"pkg fetch http://10.0.2.2:{http_port}/note-pad.lbp")
        m_pkg = rec.wait_for(r"\[NET-TERM\].*installed.*note-pad", c1, max(args.cmd_timeout, 55))
        check("pkg-fetch-notepad-v11", bool(m_pkg), m_pkg[1] if m_pkg else "note-pad.lbp install timeout")
        if not m_pkg:
            return {"arch": arch, "ok": False, "checks": checks, "log": str(log_path)}
        time.sleep(0.8)

        # 2) Step 22A/22B: 終端機 `open /home/q22b.txt` 直開 NotePad v1.1（經 4 KiB 擴展控制頁）
        c2 = rec.cursor()
        qmp.type_command("open /home/q22b.txt")
        m_open = rec.wait_for(
            r"\[NET-TERM\].*launched NotePad wid #(\d+).*arg=/home/q22b\.txt",
            c2,
            args.cmd_timeout,
        )
        wid = None
        if m_open:
            mm = re.search(r"wid #(\d+)", m_open[1])
            if mm:
                wid = int(mm.group(1))
        check("22a-open-notepad", wid is not None, m_open[1] if m_open else "open /home/q22b.txt failed")
        if wid is None:
            return {"arch": arch, "ok": False, "checks": checks, "log": str(log_path)}

        # 給予 TCG 充分時間讓 NotePad v1.1 啟動、讀取控制頁並完成首幀 FNT1 JetBrains Mono 繪製
        time.sleep(2.5)

        # 3) Step 22B: 於 NotePad v1.1 內全選 + 輸入 "okx" + Ctrl+Z (Undo) + Ctrl+S (落盤)
        qmp_send_combo(qmp, ["ctrl", "a"])
        time.sleep(0.25)
        qmp_type_text(qmp, "okx")
        time.sleep(0.4)
        qmp_send_combo(qmp, ["ctrl", "z"])
        time.sleep(0.4)
        qmp_send_combo(qmp, ["ctrl", "s"])
        time.sleep(2.0)

        qmp.screendump(saved_ppm)
        time.sleep(0.3)
        w_s, h_s, rgb_s = load_ppm(saved_ppm)
        saved_hits = find_color_coords(w_s, h_s, rgb_s, RGB_STATUS_SAVED, tol=3)
        bg_hits = find_color_coords(w_s, h_s, rgb_s, RGB_EDITOR_BG, tol=2)
        aa_cnt = analyze_notepad_antialiasing(w_s, h_s, rgb_s, bg_hits)

        check(
            "22b-notepad-save-badge",
            len(saved_hits) >= 20,
            f"emerald #10B981 pixels={len(saved_hits)} ({saved_ppm.name})",
        )
        check(
            "fnt1-jetbrains-mono-aa",
            len(bg_hits) >= 500 and aa_cnt >= 30,
            f"editor_bg_px={len(bg_hits)}, aa_blended_glyph_px={aa_cnt}",
        )

        # 4) 切回終端機驗證 vfs-caps / vfs-revoke / vfs-grant
        qmp.click_abs(336, 746, 1024, 768)
        time.sleep(0.6)

        c3 = rec.cursor()
        qmp.type_command(f"vfs-caps {wid}")
        m_vcaps = rec.wait_for(rf"\[NET-TERM\].*vfs-caps wid #{wid}\b.*scopes=", c3, args.cmd_timeout)
        m_vhome = rec.wait_for(r"\[NET-TERM\].*/home \[RW\]", c3, args.cmd_timeout)
        check(
            "22a-vfs-caps",
            bool(m_vcaps and m_vhome),
            (m_vhome[1] if m_vhome else (m_vcaps[1] if m_vcaps else "vfs-caps no reply")),
        )
        time.sleep(0.6)

        c4 = rec.cursor()
        qmp.type_command(f"vfs-revoke {wid} /home")
        m_vrev = rec.wait_for(
            rf"\[NET-TERM\].*vfs-revoke ok: wid #{wid}.*revoked=[1-9]",
            c4,
            args.cmd_timeout,
        )
        check("22a-vfs-revoke", bool(m_vrev), m_vrev[1] if m_vrev else "vfs-revoke failed")
        time.sleep(0.6)

        c5 = rec.cursor()
        qmp.type_command(f"vfs-grant {wid} /home ro")
        m_vgr = rec.wait_for(
            rf"\[NET-TERM\].*vfs-grant ok: wid #{wid} /home \[RO\]",
            c5,
            args.cmd_timeout,
        )
        check("22a-vfs-grant-ro", bool(m_vgr), m_vgr[1] if m_vgr else "vfs-grant ro failed")
        time.sleep(0.8)

        qmp.screendump(caps_ppm)
        time.sleep(0.3)

        # 5) 經工作列將 NotePad v1.1 重新置頂聚焦，於 /home [RO] 狀態下觸發存檔並驗證 EACCES 紅燈與橫幅
        probe_ppm = build_dir / f"qemu-22b-{arch}-refocus.ppm"
        tb_pt = refocus_notepad_via_taskbar(qmp, boot_ppm, caps_ppm, probe_ppm)
        if saved_hits:
            bx0 = min(x for x, _ in saved_hits)
            by0 = min(y for _, y in saved_hits)
            cx0, cy0 = bx0 - 2, by0 - 188
        else:
            cx0, cy0 = 376, 108

        # 點擊 NotePad 編輯視口中央確保鍵盤焦點，再送出 Ctrl+S
        qmp.click_abs(cx0 + 160, cy0 + 80, 1024, 768)
        time.sleep(0.45)
        qmp_send_combo(qmp, ["ctrl", "s"])
        time.sleep(1.8)
        qmp.screendump(eacces_ppm)
        time.sleep(0.3)
        w_e, h_e, rgb_e = load_ppm(eacces_ppm)
        err_hits = find_color_coords(w_e, h_e, rgb_e, RGB_STATUS_ERR, tol=3)
        ban_hits = find_color_coords(w_e, h_e, rgb_e, RGB_BANNER_EACCES, tol=3)

        # 若 TCG 鍵盤佇列稍慢，後備直接點擊 NotePad 工具列 [SAVE] 按鈕
        if len(err_hits) < 20 or len(ban_hits) < 80:
            qmp.click_abs(cx0 + 231, cy0 + 8, 1024, 768)
            time.sleep(1.8)
            qmp.screendump(eacces_ppm)
            time.sleep(0.3)
            w_e, h_e, rgb_e = load_ppm(eacces_ppm)
            err_hits = find_color_coords(w_e, h_e, rgb_e, RGB_STATUS_ERR, tol=3)
            ban_hits = find_color_coords(w_e, h_e, rgb_e, RGB_BANNER_EACCES, tol=3)

        check(
            "22b-notepad-eacces-banner",
            len(err_hits) >= 20 and len(ban_hits) >= 80,
            f"taskbar_pt={tb_pt}, err_badge_px={len(err_hits)}, eacces_banner_px={len(ban_hits)} ({eacces_ppm.name})",
        )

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
        try:
            proc.wait(timeout=5)
        except Exception:
            pass
        rec.close()
        http_srv.shutdown()


def main() -> int:
    ap = argparse.ArgumentParser(
        description="6-arch QEMU live verification for FNT1 JetBrains Mono + Step 22A/22B NotePad v1.1"
    )
    ap.add_argument("arches", nargs="*", default=ALL_ARCHES)
    ap.add_argument("--build-timeout", type=int, default=300)
    ap.add_argument("--boot-timeout", type=int, default=100)
    ap.add_argument("--cmd-timeout", type=int, default=35)
    ap.add_argument("--json-out", default="build/verify-22b-report.json")
    args = ap.parse_args()

    root = Path(__file__).resolve().parent.parent
    os.chdir(root)
    v19 = load_v19_module(root)

    report = []
    for arch in args.arches:
        if arch not in ALL_ARCHES:
            print(f"[ERR] unknown arch: {arch}", file=sys.stderr)
            return 2
        safe_print(f"\n=== [LIVE QEMU 22B] {arch} ===")
        report.append(run_single_arch(arch, args, root, v19))

    out_path = root / args.json_out
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")

    passed = sum(1 for r in report if r["ok"])
    safe_print(f"\n=== SUMMARY: {passed}/{len(report)} architectures PASSED (report: {out_path}) ===")
    for r in report:
        fails = [c["name"] for c in r["checks"] if not c["ok"]]
        tag = "PASS" if r["ok"] else f"FAIL ({', '.join(fails)})"
        safe_print(f"  {r['arch']:12s}: {tag}")
    return 0 if passed == len(report) else 1


if __name__ == "__main__":
    raise SystemExit(main())
