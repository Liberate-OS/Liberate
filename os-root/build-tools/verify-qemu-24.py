#!/usr/bin/env python3
"""Liberate 6 大架構 QEMU 實機全自動驗收：Step 24 全部 11 套輸入法 × 繁簡／平片正交切換"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ALL_ARCHES = ["x86_64", "aarch64", "riscv32", "riscv64", "loongarch64", "s390x"]

RGB_PREEDIT_BG = (0x33, 0x2B, 0x5C)   # render_with_preedit 內聯預組字底色
RGB_EDITOR_BG = (0x13, 0x11, 0x24)    # dark_violet 背景
RGB_ACTIVE_BG = (0x21, 0x1D, 0x3B)    # 作用中行高亮
RGB_TEXT_FG = (0xEB, 0xE8, 0xFF)      # 正文前景色
RGB_STATUS_SAVED = (0x10, 0xB9, 0x81) # 存檔成功翡翠綠徽章
RGB_STATUS_DIRTY = (0xD9, 0x77, 0x06) # 未存檔橙色徽章
RGB_STATUS_READY = (0x4F, 0x46, 0xE5) # 就緒靛藍徽章

QMP_KEY_MAP = {
    " ": "spc",
    "\n": "ret",
    "-": "minus",
    "[": "bracket_left",
    "]": "bracket_right",
    ";": "semicolon",
    "'": "apostrophe",
    ",": "comma",
    ".": "dot",
    "/": "slash",
}


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def type_qmp_seq(v22, qmp, text: str, delay_s: float = 0.14) -> None:
    for ch in text:
        if ch in QMP_KEY_MAP:
            v22.qmp_send_combo(qmp, [QMP_KEY_MAP[ch]], hold_ms=55)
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
    tol: int = 4,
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


def measure_box_ink_and_aa(
    w: int, h: int, rgb: bytes, box: tuple[int, int, int, int]
) -> tuple[int, int]:
    """量測編輯區指定範圍內的字形像素總數與反鋸齒混色像素"""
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
    log_path = build_dir / f"qemu-24-{arch}.log"

    boot_ppm = build_dir / f"qemu-24-{arch}-boot.ppm"
    base_ppm = build_dir / f"qemu-24-{arch}-base.ppm"
    term_ppm = build_dir / f"qemu-24-{arch}-term.ppm"
    probe_ppm = build_dir / f"qemu-24-{arch}-probe.ppm"
    tmp_before_ppm = build_dir / f"qemu-24-{arch}-before.ppm"
    py_simp_ppm = build_dir / f"qemu-24-{arch}-pinyin-simp.ppm"
    py_nv_ppm = build_dir / f"qemu-24-{arch}-pinyin-nv.ppm"
    py_trad_ppm = build_dir / f"qemu-24-{arch}-pinyin-trad.ppm"
    zhuyin_ppm = build_dir / f"qemu-24-{arch}-zhuyin.ppm"
    ko3_ppm = build_dir / f"qemu-24-{arch}-ko3.ppm"
    korom_ppm = build_dir / f"qemu-24-{arch}-korom.ppm"
    jakana_hira_ppm = build_dir / f"qemu-24-{arch}-jakana-hira.ppm"
    jakana_kata_ppm = build_dir / f"qemu-24-{arch}-jakana-kata.ppm"
    final_ppm = build_dir / f"qemu-24-{arch}-cjk-final.ppm"

    http_srv, http_port = v19.start_pkg_http_server(pkg_dir)
    tmpdir = tempfile.mkdtemp(prefix=f"lb24-{arch}-", dir="/tmp")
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

    notepad_tb_pt: list[tuple[int, int] | None] = [None]

    def notepad_visible_in_front(ppm: Path, cx0: int, cy0: int) -> bool:
        if not ppm.is_file():
            return False
        wp, hp, rgb_p = v22.load_ppm(ppm)
        badge_box = (cx0, cy0 + 184, cx0 + 90, cy0 + 200)
        for col in (RGB_STATUS_SAVED, RGB_STATUS_DIRTY, RGB_STATUS_READY):
            if count_color_in_box(wp, hp, rgb_p, badge_box, col, tol=4) >= 20:
                return True
        return False

    def focus_notepad_keep_cursor(cx0: int, cy0: int) -> tuple[int, int] | None:
        qmp.screendump(term_ppm)
        time.sleep(0.25)
        if notepad_visible_in_front(term_ppm, cx0, cy0):
            qmp.click_abs(cx0 + 120, cy0 + 8, 1024, 768)
            time.sleep(0.45)
            return notepad_tb_pt[0]

        candidates: list[tuple[int, int]] = []
        if notepad_tb_pt[0] is not None:
            candidates.append(notepad_tb_pt[0])
        for pt in v22.detect_notepad_taskbar_candidates(boot_ppm, term_ppm):
            if pt not in candidates:
                candidates.append(pt)

        for tx, ty in candidates:
            qmp.click_abs(tx, ty, 1024, 768)
            time.sleep(0.8)
            qmp.screendump(probe_ppm)
            time.sleep(0.25)
            if notepad_visible_in_front(probe_ppm, cx0, cy0):
                notepad_tb_pt[0] = (tx, ty)
                qmp.click_abs(cx0 + 120, cy0 + 8, 1024, 768)
                time.sleep(0.45)
                return (tx, ty)
        return None

    def capture_preedit_and_popup(
        cx0: int, cy0: int, row_idx: int, raw_keys: str, out_ppm: Path
    ) -> tuple[int, int]:
        qmp.screendump(tmp_before_ppm)
        time.sleep(0.2)
        w0, h0, rgb0 = v22.load_ppm(tmp_before_ppm)
        type_qmp_seq(v22, qmp, raw_keys, delay_s=0.15)
        time.sleep(1.1)
        qmp.screendump(out_ppm)
        time.sleep(0.25)
        w1, h1, rgb1 = v22.load_ppm(out_ppm)
        row_box = (cx0 + 110, cy0 + 16 + row_idx * 12, cx0 + 318, cy0 + 32 + row_idx * 12)
        popup_box = (cx0, cy0 + 30 + row_idx * 12, min(1020, cx0 + 460), min(720, cy0 + 98 + row_idx * 12))
        pre_bg = count_color_in_box(w1, h1, rgb1, row_box, RGB_PREEDIT_BG, tol=4)
        popup_diff = count_diff_in_box(w0, h0, rgb0, w1, h1, rgb1, popup_box, thresh=12)
        return pre_bg, popup_diff

    def save_notepad(wait_s: float = 1.4) -> None:
        v22.qmp_send_combo(qmp, ["ctrl", "s"], hold_ms=70)
        time.sleep(wait_s)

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

        time.sleep(2.5)
        qmp.screendump(boot_ppm)
        time.sleep(0.3)
        check("framebuffer-boot", v19.ppm_has_pixels(boot_ppm), boot_ppm.name)

        # 1) 終端機：DHCP + 安裝 NotePad v1.2 + 驗證 11 套 `ime` 查詢輸出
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

        c_ime0 = rec.cursor()
        qmp.type_command("ime")
        m_ime_1 = rec.wait_for(
            r"\[NET-TERM\].*ime=(?:abc|quick|cangjie|jyutping|pinyin|zhuyin|ko|ko3|ko-romaji|ja|ja-kana).*script=(trad|simp).*ja=(hira|kata)",
            c_ime0,
            args.cmd_timeout,
        )
        m_ime_2 = rec.wait_for(
            r"\[NET-TERM\].*zh/en: abc quick cangjie jyutping pinyin zhuyin",
            c_ime0,
            args.cmd_timeout,
        )
        m_ime_3 = rec.wait_for(
            r"\[NET-TERM\].*kr/jp: ko ko3 ko-romaji ja ja-kana",
            c_ime0,
            args.cmd_timeout,
        )
        time.sleep(0.55)
        check(
            "24-term-ime-11-modes",
            bool(m_ime_1 and m_ime_2 and m_ime_3),
            m_ime_1[1] if m_ime_1 else "ime 11-mode query failed",
        )

        m_abc = term_cmd("ime abc", r"\[NET-TERM\].*ime switched -> abc\b")
        check("24-term-ime-abc", bool(m_abc), m_abc[1] if m_abc else "ime abc failed")

        qmp.type_command("rm /home/q24.txt")
        time.sleep(1.2)

        m_open = term_cmd(
            "open /home/q24.txt",
            r"\[NET-TERM\].*launched NotePad wid #(\d+).*arg=/home/q24\.txt",
        )
        check("open-notepad-v12", bool(m_open), m_open[1] if m_open else "open /home/q24.txt failed")
        if not m_open:
            return {"arch": arch, "ok": False, "checks": checks, "log": str(log_path)}
        time.sleep(2.5)

        # 2) Row 0 基準：輸入 "ok" + 換行 + 存檔定位畫布 (cx0, cy0)
        qmp.click_abs(536, 188, 1024, 768)
        time.sleep(0.35)
        type_qmp_seq(v22, qmp, "ok\n", delay_s=0.14)
        save_notepad(1.8)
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
            "24-abc-baseline-save",
            len(saved_hits) >= 20,
            f"canvas=({cx0},{cy0}), emerald_px={len(saved_hits)}",
        )

        # 3) Row 1：漢語拼音 + 簡體輸出 (`zhongguo` -> `中国`, `nv` -> `nü` -> `女`)
        focus_terminal()
        m_sc = term_cmd("ime script simp", r"\[NET-TERM\].*ime script -> simp")
        m_py = term_cmd("ime pinyin", r"\[NET-TERM\].*ime switched -> pinyin")
        check("24-term-pinyin-simp", bool(m_sc and m_py), "script=simp + ime=pinyin")

        tb_pt = focus_notepad_keep_cursor(cx0, cy0)
        py_s_bg, py_s_pop = capture_preedit_and_popup(cx0, cy0, 1, "zhongguo", py_simp_ppm)
        check(
            "24-pinyin-simp-preedit-popup",
            py_s_bg >= 20 and py_s_pop >= 400,
            f"tb={tb_pt}, preedit_bg_px={py_s_bg}, popup_diff_px={py_s_pop}",
        )
        v22.qmp_send_combo(qmp, ["spc"], hold_ms=60)
        time.sleep(0.45)

        nv_bg, nv_pop = capture_preedit_and_popup(cx0, cy0, 1, "nv", py_nv_ppm)
        check(
            "24-pinyin-v-umlaut-preedit",
            nv_bg >= 12 and nv_pop >= 250,
            f"nv_preedit_bg_px={nv_bg}, nv_popup_diff_px={nv_pop}",
        )
        type_qmp_seq(v22, qmp, " \n", delay_s=0.18)
        save_notepad(1.4)

        # 4) Row 2：漢語拼音 + 繁體輸出 (`zhongguo` -> `中國`)
        focus_terminal()
        m_tc = term_cmd("ime script trad", r"\[NET-TERM\].*ime script -> trad")
        check("24-term-script-trad", bool(m_tc), m_tc[1] if m_tc else "ime script trad failed")

        focus_notepad_keep_cursor(cx0, cy0)
        py_t_bg, py_t_pop = capture_preedit_and_popup(cx0, cy0, 2, "zhongguo", py_trad_ppm)
        check(
            "24-pinyin-trad-preedit-popup",
            py_t_bg >= 20 and py_t_pop >= 400,
            f"preedit_bg_px={py_t_bg}, popup_diff_px={py_t_pop}",
        )
        type_qmp_seq(v22, qmp, " \n", delay_s=0.18)
        save_notepad(1.4)

        # 5) Row 3：台灣大千注音 (`su3` -> `你`, `eji6` -> `國`)
        focus_terminal()
        m_zy = term_cmd("ime zhuyin", r"\[NET-TERM\].*ime switched -> zhuyin")
        check("24-term-ime-zhuyin", bool(m_zy), m_zy[1] if m_zy else "ime zhuyin failed")

        focus_notepad_keep_cursor(cx0, cy0)
        zy_bg, zy_pop = capture_preedit_and_popup(cx0, cy0, 3, "su3", zhuyin_ppm)
        check(
            "24-zhuyin-preedit-popup",
            zy_bg >= 20 and zy_pop >= 400,
            f"preedit_bg_px={zy_bg}, popup_diff_px={zy_pop}",
        )
        v22.qmp_send_combo(qmp, ["spc"], hold_ms=60)
        time.sleep(0.4)
        type_qmp_seq(v22, qmp, "eji6 \n", delay_s=0.16)
        save_notepad(1.4)

        # 6) Row 4：韓文三套式 390 (`mfskgw` -> `한글`) + 韓文羅馬字 (`hangeul` -> `한글`)
        focus_terminal()
        m_ko3 = term_cmd("ime ko3", r"\[NET-TERM\].*ime switched -> ko3")
        check("24-term-ime-ko3", bool(m_ko3), m_ko3[1] if m_ko3 else "ime ko3 failed")

        focus_notepad_keep_cursor(cx0, cy0)
        ko3_bg, _ = capture_preedit_and_popup(cx0, cy0, 4, "mfskgw", ko3_ppm)
        check("24-ko3-hangul-preedit", ko3_bg >= 12, f"ko3_preedit_bg_px={ko3_bg}")
        type_qmp_seq(v22, qmp, "  ", delay_s=0.22)
        save_notepad(1.4)

        focus_terminal()
        m_kr = term_cmd("ime ko-romaji", r"\[NET-TERM\].*ime switched -> ko-romaji")
        check("24-term-ime-ko-romaji", bool(m_kr), m_kr[1] if m_kr else "ime ko-romaji failed")

        tb_kr = focus_notepad_keep_cursor(cx0, cy0)
        if tb_kr is None:
            check("24-korom-preedit-popup", False, "NotePad focus lost before ko-romaji")
            return {"arch": arch, "ok": False, "checks": checks, "log": str(log_path)}
        kr_bg, kr_pop = capture_preedit_and_popup(cx0, cy0, 4, "hangeul", korom_ppm)
        check(
            "24-korom-preedit-popup",
            kr_bg >= 18 and kr_pop >= 300,
            f"korom_preedit_bg_px={kr_bg}, korom_popup_diff_px={kr_pop}",
        )
        type_qmp_seq(v22, qmp, " \n", delay_s=0.18)
        save_notepad(1.4)

        # 7) Row 5：日文 JIS かな入力 (`i-yb[` -> `にほんご`) + `F7` 片假名切換 (`ニホンゴ`)
        focus_terminal()
        m_jk = term_cmd("ime ja-kana", r"\[NET-TERM\].*ime switched -> ja-kana")
        check("24-term-ime-ja-kana", bool(m_jk), m_jk[1] if m_jk else "ime ja-kana failed")

        tb_jk = focus_notepad_keep_cursor(cx0, cy0)
        if tb_jk is None:
            check("24-ja-kana-hira-popup", False, "NotePad focus lost before ja-kana")
            return {"arch": arch, "ok": False, "checks": checks, "log": str(log_path)}
        jk_bg, jk_pop = capture_preedit_and_popup(cx0, cy0, 5, "i-yb[", jakana_hira_ppm)
        check(
            "24-ja-kana-hira-popup",
            jk_bg >= 20 and jk_pop >= 400,
            f"jakana_preedit_bg_px={jk_bg}, jakana_popup_diff_px={jk_pop}",
        )

        # 按 F7 即時將組字中假名轉成片假名 ニホンゴ
        v22.qmp_send_combo(qmp, ["f7"], hold_ms=70)
        time.sleep(0.9)
        qmp.screendump(jakana_kata_ppm)
        time.sleep(0.25)

        wh, hh, rgb_h = v22.load_ppm(jakana_hira_ppm)
        wk, hk, rgb_k = v22.load_ppm(jakana_kata_ppm)
        kata_box = (cx0 + 100, cy0 + 70, min(1020, cx0 + 460), min(720, cy0 + 160))
        f7_diff = count_diff_in_box(wh, hh, rgb_h, wk, hk, rgb_k, kata_box, thresh=12)
        check("24-ja-f7-katakana-live", f7_diff >= 80, f"f7_kata_diff_px={f7_diff}")

        v22.qmp_send_combo(qmp, ["ret"], hold_ms=60)
        time.sleep(0.55)
        save_notepad(1.8)
        qmp.screendump(final_ppm)
        time.sleep(0.3)

        # 8) 逐行檢查 Row 1..5 嘅 NotoSansCJK 字形墨點與整體反鋸齒混色像素
        wf, hf, rgb_f = v22.load_ppm(final_ppm)
        final_saved_px = len(v22.find_color_coords(wf, hf, rgb_f, RGB_STATUS_SAVED, tol=3))
        row_inks = []
        total_aa = 0
        for r in range(1, 6):
            rbox = (cx0 + 114, cy0 + 18 + r * 12, cx0 + 312, cy0 + 30 + r * 12)
            ink, aa = measure_box_ink_and_aa(wf, hf, rgb_f, rbox)
            row_inks.append(ink)
            total_aa += aa
        all_rows_ok = all(i >= 35 for i in row_inks) and total_aa >= 100 and final_saved_px >= 20
        check(
            "24-all-5-rows-cjk-render-save",
            all_rows_ok,
            f"saved_px={final_saved_px}, row_inks(r1..r5)={row_inks}, total_cjk_aa={total_aa}",
        )

        # 9) 返終端機核實 `F7` 狀態已反映到 desktop-shell (`ja=kata`) 並切回 `hira`
        if notepad_visible_in_front(final_ppm, cx0, cy0):
            focus_terminal()
        else:
            v22.safe_print(f"  [WARN] {arch}: NotePad missing in final_ppm; keeping Terminal focused")
        m_kata = term_cmd("ime", r"\[NET-TERM\].*ime=ja-kana.*ja=kata\b")
        check("24-term-f7-ja-kata-confirmed", bool(m_kata), m_kata[1] if m_kata else "ja=kata not confirmed")

        m_hira = term_cmd("ime ja-script hira", r"\[NET-TERM\].*ime ja-script -> hira")
        check("24-term-ja-script-hira", bool(m_hira), m_hira[1] if m_hira else "ime ja-script hira failed")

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
        description="6-arch QEMU live verification for Step 24 (11 IMEs + ZhScript + JaScript)"
    )
    ap.add_argument("arches", nargs="*", default=ALL_ARCHES)
    ap.add_argument("--build-timeout", type=int, default=300)
    ap.add_argument("--boot-timeout", type=int, default=100)
    ap.add_argument("--cmd-timeout", type=int, default=35)
    ap.add_argument("--json-out", default="build/verify-24-report.json")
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
        v22.safe_print(f"\n=== [LIVE QEMU 24] {arch} ===")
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
