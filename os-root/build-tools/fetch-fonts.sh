#!/usr/bin/env bash
set -euo pipefail

FONT_DIR="build/fonts"
mkdir -p "$FONT_DIR"

echo "==> 檢查並準備 SIL OFL 1.1 自由開源字型 (Inter + JetBrains Mono + Noto Sans CJK)..."

# 1. Inter (Regular & Bold - TrueType .ttf)
if [[ ! -f "$FONT_DIR/Inter-Regular.ttf" || ! -f "$FONT_DIR/Inter-Bold.ttf" ]]; then
  echo "    下載 Inter v4.1 (SIL OFL 1.1)..."
  curl -fL --retry 3 -o "$FONT_DIR/inter.zip" \
    "https://github.com/rsms/inter/releases/download/v4.1/Inter-4.1.zip"
  python3 - "$FONT_DIR" << 'PYEOF'
import os, sys, zipfile
fdir = sys.argv[1]
zpath = os.path.join(fdir, "inter.zip")
with zipfile.ZipFile(zpath) as zf:
    names = zf.namelist()
    reg = next(n for n in names if n.endswith("/Inter-Regular.ttf") or n == "Inter-Regular.ttf")
    bold = next(n for n in names if n.endswith("/Inter-Bold.ttf") or n == "Inter-Bold.ttf")
    with open(os.path.join(fdir, "Inter-Regular.ttf"), "wb") as out:
        out.write(zf.read(reg))
    with open(os.path.join(fdir, "Inter-Bold.ttf"), "wb") as out:
        out.write(zf.read(bold))
os.remove(zpath)
PYEOF
fi

# 2. JetBrains Mono (Regular - TrueType .ttf)
if [[ ! -f "$FONT_DIR/JetBrainsMono-Regular.ttf" ]]; then
  echo "    下載 JetBrains Mono v2.304 (SIL OFL 1.1)..."
  curl -fL --retry 3 -o "$FONT_DIR/jbmono.zip" \
    "https://github.com/JetBrains/JetBrainsMono/releases/download/v2.304/JetBrainsMono-2.304.zip"
  python3 - "$FONT_DIR" << 'PYEOF'
import os, sys, zipfile
fdir = sys.argv[1]
zpath = os.path.join(fdir, "jbmono.zip")
with zipfile.ZipFile(zpath) as zf:
    names = zf.namelist()
    reg = next(n for n in names if n.endswith("ttf/JetBrainsMono-Regular.ttf") and "NL" not in n)
    with open(os.path.join(fdir, "JetBrainsMono-Regular.ttf"), "wb") as out:
        out.write(zf.read(reg))
os.remove(zpath)
PYEOF
fi

# 3. Noto Sans CJK (思源黑體 OpenType .otf/.ttc — 覆蓋繁中 HK/TC、簡中 SC、日文 JP、韓文 KR)
if [[ ! -f "$FONT_DIR/NotoSansCJK-Regular.ttc" ]]; then
  echo "    下載 Noto Sans CJK Regular SuperOTC (思源黑體繁/簡/日/韓合一, SIL OFL 1.1)..."
  curl -fL --retry 3 -o "$FONT_DIR/NotoSansCJK-Regular.ttc" \
    "https://github.com/notofonts/noto-cjk/raw/main/Sans/OTC/NotoSansCJK-Regular.ttc"
fi

ls -lh "$FONT_DIR"
