#!/usr/bin/env python3
"""Liberate 6 大架構 QEMU 實機全自動驗收：Step 23A/23B 多語系 UTF-8 IME + NotePad v1.2 + NotoSansCJK"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import re
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ALL_ARCHES = ["x86_64", "aarch64", "riscv32", "riscv64", "loongarch64", "s390x"]

# NotePad v1.2 關鍵 UI 色彩（RGB）
RGB_PREEDIT_BG = (0x33, 0x2B, 0x5C)   # render_with_preedit 內聯預組字底色
RGB_PREEDIT_FG = (0xFF, 0xF3, 0xB0)   # 內聯預組字淡黃文字
RGB_EDITOR_BG = (0x13, 0x11, 0x24)    # dark_violet 背景
RGB_ACTIVE_BG = (0x21, 0x1D, 0x3B)    # 作用中行高亮
RGB_TEXT_FG = (0xEB, 0xE8, 0xFF)      # 正文前景色
RGB_STATUS_SAVED = (0x10, 0xB9, 0x81) # 存檔成功翡翠綠徽章


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def type_slow(v22, qmp, text: str, delay_s: float = 0.12) -> None:
    for ch in text:
        if ch == " ":
            v22.qmp_send_combo(qmp, ["spc"], hold_ms=55)
        elif ch == "\n":
            v22.qmp_send_combo(qmp, ["ret"], hold_ms=55)
        elif ch.isupper():
            v22.qmp_send_combo(qmp, ["shift", ch.lower()], hold_ms=55)
        else:
            v22.qmp_send_combo(qmp, [ch], hold_ms=55)
        time.sleep(delay_s)


def count_color_in_box(
    w: int,
    h: int,
    rgb: bytes,
    box: tuple[int, int, int, int],
    target: tuple[int, int, int],
    tol: int = 3,
) -> int:
    x0, y0, x1, y1 = max(0, box[0]), max(0, box[1]), min(w, box[2]), min(h, box[3])
    tr, tg, tb = target
    mv = memoryview(rgb)
    hits = 0
    for y in range(y0, y1):
        row = y * w * 3
        for x in range(x0, x1):
            o = row + x * 3
            if abs(mv[o] - tr) <= tol and abs(mv[o + 1] - tg) <= tol and abs(mv[o + 2] - tb) <= tol:
                hits += 1
    return hits


def count_diff_in_box(
    w1: int, h1: int, rgb1: bytes,
    w2: int, h2: int, rgb2: bytes,
    box: tuple[int, int, int, int],
    thresh: int = 12,
) -> int:
    if (w1, h1) != (w2, h2):
        return 0
    x0, y0, x1, y1 = max(0, box[0]), max(0, box[1]), min(w1, box[2]), min(h1, box[3])
    mv1, mv2 = memoryview(rgb1), memoryview(rgb2)
    diff = 0
    for y in range(y0, y1):
        row = y * w1 * 3
        for x in range(x0, x1):
            o = row + x * 3
            if (
                abs(mv1[o] - mv2[o]) >= thresh
                or abs(mv1[o + 1] - mv2[o + 1]) >= thresh
                or abs(mv1[o + 2] - mv2[o + 2]) >= thresh
            ):
                diff += 1
    return diff


def measure_row0_cjk_ink_and_aa(
    w: int, h: int, rgb: bytes, box: tuple[int, int, int, int]
) -> tuple[int, int]:
    """量測編輯器第 0 行基準文字右側的 CJK 字形像素總數與反鋸齒混色像素"""
    x0, y0, x1, y1 = max(0, box[0]), max(0, box[1]), min(w, box[2]), min(h, box[3])
    mv = memoryview(rgb)
    ink = 0
    aa = 0
    for y in range(y0, y1):
        row = y * w * 3
        for x in range(x0, x1):
            o = row + x * 3
            r, g, b = mv[o], mv[o + 1], mv[o + 2]
            is_bg = (
                abs(r - RGB_EDITOR_BG[0]) <= 3
                and abs(g - RGB_EDITOR_BG[1]) <= 3
                and abs(b - RGB_EDITOR_BG[2]) <= 3
            ) or (
                abs(r - RGB_ACTIVE_BG[0]) <= 3
                and abs(g - RGB_ACTIVE_BG[1]) <= 3
                and abs(b - RGB_ACTIVE_BG[2]) <= 3
            )
            if not is_bg:
                ink += 1
                if (
                    RGB_ACTIVE_BG[0] + 10 < r < RGB_TEXT_FG[0] - 10
                    and RGB_ACTIVE_BG[1] + 10 < g < RGB_TEXT_FG[1] - 10
                    and RGB_ACTIVE_BG[2] + 10 < b < RGB_TEXT_FG[2] - 10
                ):
                    aa += 1
    return ink, aa


def run_single_arch(arch: str, args: argparse.Namespace, root: Path, v19, v22) -> dict:
    build_dir = root / "build"
    pkg_dir = build_dir / "pkgs" / arch
    log_path = build_dir / f"qemu-23-{arch}.log"
    boot_ppm = build_dir / f"qemu-23-{arch}-boot.ppm"
    base_ppm = build_dir / f"qemu-23-{arch}-base.ppm"
    term_ppm = build_dir / f"qemu-23-{arch}-term.ppm"
    probe_ppm = build_dir / f"qemu-23-{arch}-probe.ppm"
    quick_popup_ppm = build_dir / f"qemu-23-{arch}-quick-popup.ppm"
    ko_preedit_ppm = build_dir / f"qemu-23-{arch}-ko-preedit.ppm"
    ja_popup_ppm = build_dir / f"qemu-23-{arch}-ja-popup.ppm"
    final_ppm = build_dir / f"qemu-23-{arch}-cjk-final.ppm"

    http_srv, http_port = v19.start_pkg_http_server(pkg_dir)
    tmpdir = tempfile.mkdtemp(prefix=f"lb23-{arch}-", dir="/tmp")
    sock_path = os.path.join(tmpdir, "qmp.sock")

    env = os.environ.copy()
    env["NOGRAPHIC"] = "1"
    env["VIRTIO_NET"] = "1"
    extra = env.get("QEMU_EXTRA_ARGS", "").strip()
    env["QEMU_EXTRA_ARGS"] = f"{extra} -qmp unix:{sock_path},server,nowait".strip()

    checks: list[dict] = []

    def check(name: str, ok: bool, detail: str) -> None:
        short = (
            v22.extract_matching_segment(detail, r"\[(?:VIRTIO-BUS|VFSD|NETD|GPUD|FONT|NET-TERM)\]")
            if len(detail) > 200
            else detail
        )
        checks.append({"name": name, "ok": ok, "detail": short})
        v22.safe_print(f"  [{'PASS' if ok else 'FAIL'}] {arch}/{name}: {short}")

    def term_cmd(cmd: str, rx: str, timeout_s: int | None = None):
        c0 = rec.cursor()
        qmp.type_command(cmd)
        m = rec.wait_for(rx, c0, timeout_s or args.cmd_timeout)
        time.sleep(0.55)
        return m

    def focus_terminal() -> None:
        qmp.click_abs(332, 746, 1024, 768)
        time.sleep(0.65)

    def focus_notepad(cx0: int, cy0: int) -> tuple[int, int] | None:
        qmp.screendump(term_ppm)
        time.sleep(0.25)
        tb_pt = v22.refocus_notepad_via_taskbar(qmp, boot_ppm, term_ppm, probe_ppm)
        qmp.click_abs(cx0 + 160, cy0 + 80, 1024, 768)
        time.sleep(0.45)
        return tb_pt

    cjk_font = build_dir / "fonts" / "NotoSansCJK-Regular.ttc"
    check(
        "cjk-font-asset",
        cjk_font.is_file() and cjk_font.stat().st_size > 1_000_000,
        f"{cjk_font.name}={cjk_font.stat().st_size if cjk_font.is_file() else 0}B",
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
        m_net = rec.wait_for(r"\[NETD\].*pid=1\b", 0, args.boot_timeout)
        m_gpu = rec.wait_for(r"\[GPUD\].*pid=1\b", 0, args.boot_timeout)
        check("daemons-boot", bool(m_vfs and m_net and m_gpu), "vfsd+netd+gpud pid=1")

        m_font = rec.wait_for(r"\[FONT\]\s+Dynamic OpenType/TrueType engine ready", 0, 2.0)
        font_info = (
            v22.extract_matching_segment(m_font[1], r"\[FONT\]")
            if m_font
            else "no [FONT] boot log (headless/fallback)"
        )
        v22.safe_print(f"  [INFO] {arch}/font-engine: {font_info}")

        time.sleep(2.5)
        qmp.screendump(boot_ppm)
        time.sleep(0.3)
        check("framebuffer-boot", v19.ppm_has_pixels(boot_ppm), boot_ppm.name)

        # 1) 終端機：DHCP + 安裝最新 NotePad v1.2 + `ime` 查詢與切換至 `abc`
        focus_terminal()
        m_dhcp = term_cmd("dhcp", r"\[NET-TERM\].*DHCP ACK")
        check("dhcp", bool(m_dhcp), m_dhcp[1] if m_dhcp else "missing DHCP ACK")

        m_pkg = term_cmd(
            f"pkg fetch http://10.0.2.2:{http_port}/note-pad.lbp",
            r"\[NET-TERM\].*installed.*note-pad",
            max(args.cmd_timeout, 55),
        )
        check("pkg-fetch-notepad-v12", bool(m_pkg), m_pkg[1] if m_pkg else "note-pad.lbp install timeout")
        if not m_pkg:
            return {"arch": arch, "ok": False, "checks": checks, "log": str(log_path)}

        m_ime_q = term_cmd("ime", r"\[NET-TERM\].*ime=(abc|quick|cangjie|jyutping|ko|ja)\b")
        check("23a-term-ime-query", bool(m_ime_q), m_ime_q[1] if m_ime_q else "ime query failed")

        m_abc = term_cmd("ime abc", r"\[NET-TERM\].*ime switched -> abc\b")
        check("23a-term-ime-abc", bool(m_abc), m_abc[1] if m_abc else "ime abc failed")

        m_open = term_cmd(
            "open /home/q23.txt",
            r"\[NET-TERM\].*launched NotePad wid #(\d+).*arg=/home/q23\.txt",
        )
        check("open-notepad-v12", bool(m_open), m_open[1] if m_open else "open /home/q23.txt failed")
        if not m_open:
            return {"arch": arch, "ok": False, "checks": checks, "log": str(log_path)}
        time.sleep(2.5)

        # 2) NotePad v1.2 基準 ASCII 輸入（`ok`）與存檔 -> 定位畫布 `(cx0, cy0)`
        qmp.click_abs(536, 188, 1024, 768)
        time.sleep(0.35)
        type_slow(v22, qmp, "ok")
        time.sleep(0.3)
        v22.qmp_send_combo(qmp, ["ctrl", "s"], hold_ms=70)
        time.sleep(1.8)
        qmp.screendump(base_ppm)
        time.sleep(0.3)

        wb, hb, rgb_b = v22.load_ppm(base_ppm)
        saved_hits = v22.find_color_coords(wb, hb, rgb_b, RGB_STATUS_SAVED, tol=3)
        if saved_hits:
            cx0 = min(x for x, _ in saved_hits) - 2
            cy0 = min(y for _, y in saved_hits) - 188
        else:
            cx0, cy0 = 376, 108
        check(
            "23b-abc-baseline-save",
            len(saved_hits) >= 20,
            f"canvas=({cx0},{cy0}), emerald_px={len(saved_hits)}",
        )

        canvas_box = (cx0, cy0, cx0 + 320, cy0 + 200)
        popup_box = (cx0, cy0 + 28, cx0 + 380, cy0 + 115)
        row0_cjk_box = (cx0 + 126, cy0 + 18, cx0 + 312, cy0 + 30)

        # 3) 繁中速成 (`ime quick`)：`hi` 檢驗內聯預組字與浮動候選窗，再輸入 `我香港`
        focus_terminal()
        m_q = term_cmd("ime quick", r"\[NET-TERM\].*ime switched -> quick\b")
        check("23a-term-ime-quick", bool(m_q), m_q[1] if m_q else "ime quick failed")

        tb_q = focus_notepad(cx0, cy0)
        type_slow(v22, qmp, "hi", delay_s=0.16)
        time.sleep(1.2)
        qmp.screendump(quick_popup_ppm)
        time.sleep(0.25)

        wq, hq, rgb_q = v22.load_ppm(quick_popup_ppm)
        q_pre_bg = count_color_in_box(wq, hq, rgb_q, canvas_box, RGB_PREEDIT_BG, tol=4)
        q_popup_diff = count_diff_in_box(wb, hb, rgb_b, wq, hq, rgb_q, popup_box, thresh=12)
        check(
            "23-quick-preedit-and-popup",
            q_pre_bg >= 20 and q_popup_diff >= 400,
            f"tb={tb_q}, preedit_bg_px={q_pre_bg}, popup_diff_px={q_popup_diff}",
        )

        # 選 '1' (我) + ha+spc (香) + eu+spc (港) -> 存檔
        type_slow(v22, qmp, "1ha eu ", delay_s=0.15)
        time.sleep(0.5)
        v22.qmp_send_combo(qmp, ["ctrl", "s"], hold_ms=70)
        time.sleep(1.5)

        # 4) 韓文兩套式 (`ime ko`)：`gksrmf` -> 檢驗 Hangul 內聯預組字 `글` -> Space 提交 `한글`
        focus_terminal()
        m_ko = term_cmd("ime ko", r"\[NET-TERM\].*ime switched -> ko\b")
        check("23a-term-ime-ko", bool(m_ko), m_ko[1] if m_ko else "ime ko failed")

        focus_notepad(cx0, cy0)
        type_slow(v22, qmp, "gksrmf", delay_s=0.15)
        time.sleep(1.0)
        qmp.screendump(ko_preedit_ppm)
        time.sleep(0.25)

        wk, hk, rgb_k = v22.load_ppm(ko_preedit_ppm)
        k_pre_bg = count_color_in_box(wk, hk, rgb_k, canvas_box, RGB_PREEDIT_BG, tol=4)
        check("23-ko-hangul-preedit", k_pre_bg >= 15, f"ko_preedit_bg_px={k_pre_bg}")

        v22.qmp_send_combo(qmp, ["spc"], hold_ms=60)
        time.sleep(0.45)
        v22.qmp_send_combo(qmp, ["ctrl", "s"], hold_ms=70)
        time.sleep(1.5)

        # 5) 日文羅馬字 (`ime ja`)：`nihongo` -> 檢驗假名預組字與漢字候選窗 -> Space 提交 `日本語`
        focus_terminal()
        m_ja = term_cmd("ime ja", r"\[NET-TERM\].*ime switched -> ja\b")
        check("23a-term-ime-ja", bool(m_ja), m_ja[1] if m_ja else "ime ja failed")

        focus_notepad(cx0, cy0)
        type_slow(v22, qmp, "nihongo", delay_s=0.15)
        time.sleep(1.2)
        qmp.screendump(ja_popup_ppm)
        time.sleep(0.25)

        wj, hj, rgb_j = v22.load_ppm(ja_popup_ppm)
        j_pre_bg = count_color_in_box(wj, hj, rgb_j, canvas_box, RGB_PREEDIT_BG, tol=4)
        j_popup_diff = count_diff_in_box(wb, hb, rgb_b, wj, hj, rgb_j, popup_box, thresh=12)
        check(
            "23-ja-romaji-preedit-and-popup",
            j_pre_bg >= 20 and j_popup_diff >= 400,
            f"ja_preedit_bg_px={j_pre_bg}, popup_diff_px={j_popup_diff}",
        )

        v22.qmp_send_combo(qmp, ["spc"], hold_ms=60)
        time.sleep(0.55)
        v22.qmp_send_combo(qmp, ["ctrl", "s"], hold_ms=70)
        time.sleep(1.8)
        qmp.screendump(final_ppm)
        time.sleep(0.3)

        wf, hf, rgb_f = v22.load_ppm(final_ppm)
        final_saved_px = len(v22.find_color_coords(wf, hf, rgb_f, RGB_STATUS_SAVED, tol=3))
        cjk_ink, cjk_aa = measure_row0_cjk_ink_and_aa(wf, hf, rgb_f, row0_cjk_box)
        base_ink, _ = measure_row0_cjk_ink_and_aa(wb, hb, rgb_b, row0_cjk_box)
        check(
            "23b-cjk-final-render-and-save",
            final_saved_px >= 20 and cjk_ink >= base_ink + 200 and cjk_aa >= 60,
            f"saved_px={final_saved_px}, row0_cjk_ink={cjk_ink}(base={base_ink}), cjk_aa_px={cjk_aa}",
        )

        # 6) 全局 Ctrl+Space 切換驗證（ja -> 循環切換至下一已啟用輸入法，不再係 ja）
        v22.qmp_send_combo(qmp, ["ctrl", "spc"], hold_ms=80)
        time.sleep(0.45)
        focus_terminal()
        m_after = term_cmd("ime", r"\[NET-TERM\].*ime=(abc|quick|cangjie|jyutping|ko|ja)\b")
        cycled_ok = bool(m_after and "ime=ja " not in m_after[1])
        check(
            "23a-ctrl-space-cycle",
            cycled_ok,
            m_after[1] if m_after else "ime query after Ctrl+Space failed",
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
        description="6-arch QEMU live verification for Step 23A/23B UTF-8 IME + NotePad v1.2 + NotoSansCJK"
    )
    ap.add_argument("arches", nargs="*", default=ALL_ARCHES)
    ap.add_argument("--build-timeout", type=int, default=300)
    ap.add_argument("--boot-timeout", type=int, default=100)
    ap.add_argument("--cmd-timeout", type=int, default=35)
    ap.add_argument("--json-out", default="build/verify-23-report.json")
    args = ap.parse_args()

    root = Path(__file__).resolve().parent.parent
    os.chdir(root)
    v19 = load_module("verify_qemu_19_20b", root / "build-tools" / "verify-qemu-19-20b.py")
    v22 = load_module("verify_qemu_22b", root / "build-tools" / "verify-qemu-22b.py")

    report = []
    for arch in args.arches:
        if arch not in ALL_ARCHES:
            print(f"[ERR] unknown arch: {arch}", file=sys.stderr)
            return 2
        v22.safe_print(f"\n=== [LIVE QEMU 23] {arch} ===")
        report.append(run_single_arch(arch, args, root, v19, v22))

    out_path = root / args.json_out
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")

    passed = sum(1 for r in report if r["ok"])
    v22.safe_print(f"\n=== SUMMARY: {passed}/{len(report)} architectures PASSED (report: {out_path}) ===")
    for r in report:
        fails = [c["name"] for c in r["checks"] if not c["ok"]]
        tag = "PASS" if r["ok"] else f"FAIL ({', '.join(fails)})"
        v22.safe_print(f"  {r['arch']:12s}: {tag}")
    return 0 if passed == len(report) else 1


if __name__ == "__main__":
    raise SystemExit(main())
