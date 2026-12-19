"""为 Relay 的标题和状态文字生成更纱黑体 UI SC SemiBold 子集。

使用 Python 3.10+、fonttools==4.68.0。此脚本仅供旧版内嵌字体方案使用，当前安装器使用完整字库。
更新界面文字后运行 python scripts/subset-semibold.py [完整的 SarasaUiSC-SemiBold.ttf]
可加 --check 只检查现有子集是否与重新生成的结果相同。Regular 全量保留供用户输入。
"""

import argparse
from io import BytesIO
from pathlib import Path

from fontTools import subset
from fontTools.ttLib import TTFont

ROOT = Path(__file__).resolve().parents[1]
FONTS = ROOT / "assets" / "fonts"
OUTPUT = FONTS / "SarasaUiSC-SemiBold-UI.ttf"


def character_set() -> set[int]:
    # 覆盖源文件中的全部可见文字，包括注释、错误信息和生成字符串的片段。
    codepoints = set(range(0x20, 0x7F))
    for directory, pattern in (("src", "*.rs"), ("ui", "*.slint")):
        for path in (ROOT / directory).rglob(pattern):
            codepoints.update(ord(ch) for ch in path.read_text("utf-8-sig") if ch >= " ")
    return codepoints


def symbols() -> set[int]:
    # 动态数值、日期、单位、中英文标点、箭头、线条、几何符号和状态标记。
    ranges = (
        (0x00A0, 0x00FF), (0x2000, 0x206F), (0x2100, 0x214F), (0x2190, 0x21FF),
        (0x2500, 0x25FF), (0x2600, 0x27BF), (0x3000, 0x303F),
        (0xFF01, 0xFF60), (0xFFE0, 0xFFEE),
    )
    return {cp for first, last in ranges for cp in range(first, last + 1)}


def verify(original: TTFont, result: TTFont, required: set[int], indices: dict[int, int]):
    """检查序列化后实际使用的字体，包含由布局规则和复合字形间接引入的字形。"""
    source_map = original.getBestCmap()
    cmap = result.getBestCmap()
    if missing := (required | (symbols() & source_map.keys())).difference(cmap):
        raise ValueError("子集缺少字符 " + " ".join(f"U+{cp:04X}" for cp in sorted(missing)))
    for cp, name in cmap.items():
        if indices[original.getGlyphID(source_map[cp])] != result.getGlyphID(name):
            raise ValueError(f"U+{cp:04X} 字形映射发生变化")

    # fontTools 会重排 name 的字符串池。比较各语言的记录而非表内偏移。
    def names(font):
        return sorted((n.platformID, n.platEncID, n.langID, n.nameID, n.toUnicode())
                      for n in font["name"].names)

    if names(original) != names(result):
        raise ValueError("字体名称发生变化")
    for tag in ("fpgm", "prep", "cvt ", "gasp"):
        if original.getTableData(tag) != result.getTableData(tag):
            raise ValueError(f"字体微调表发生变化 {tag}")
    if result["OS/2"].usWeightClass != 600 or result["head"].unitsPerEm != original["head"].unitsPerEm:
        raise ValueError("字重或单位发生变化")
    for attr in ("ascent", "descent", "lineGap"):
        if getattr(result["hhea"], attr) != getattr(original["hhea"], attr):
            raise ValueError(f"行高度量发生变化 {attr}")
    for tag in ("GSUB", "GPOS", "GDEF"):
        if tag not in result:
            raise ValueError(f"缺少布局表 {tag}")
    for old_id, new_id in indices.items():
        old, new = original.getGlyphName(old_id), result.getGlyphName(new_id)
        for tag in ("hmtx", "vmtx"):
            if original[tag][old] != result[tag][new]:
                raise ValueError(f"字形 {old} 的 {tag} 度量发生变化")
        before, after = original["glyf"][old], result["glyf"][new]
        if before.getCoordinates(original["glyf"]) != after.getCoordinates(result["glyf"]):
            raise ValueError(f"字形 {old} 的轮廓发生变化")
        if getattr(before, "program", None) != getattr(after, "program", None):
            raise ValueError(f"字形 {old} 的微调程序发生变化")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", nargs="?", type=Path, default=FONTS / "SarasaUiSC-SemiBold.ttf")
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    if args.source.resolve() == OUTPUT.resolve():
        parser.error("请指定未裁剪的 SemiBold 字体")

    required = character_set()
    options = subset.Options(
        name_IDs=["*"], name_languages=["*"], name_legacy=True, layout_features=["*"],
        hinting=True, notdef_outline=True, recalc_timestamp=False, harfbuzz_repacker=False,
    )
    buf = BytesIO()
    with subset.load_font(args.source, options) as font:
        if font["name"].getBestFamilyName() != "Sarasa UI SC" or font["OS/2"].usWeightClass != 600:
            parser.error("需要 Sarasa UI SC SemiBold（字重 600）")
        sub = subset.Subsetter(options=options)
        sub.populate(unicodes=sorted(required | (symbols() & font.getBestCmap().keys())))
        sub.subset(font)
        subset.save_font(font, buf, options)

    with TTFont(args.source) as original, TTFont(buf) as result:
        verify(original, result, required, sub.glyph_index_map)
    data = buf.getvalue()
    if args.check:
        if not OUTPUT.is_file() or OUTPUT.read_bytes() != data:
            parser.error("现有子集需要更新，请去掉 --check 重新生成")
    else:
        OUTPUT.write_bytes(data)
    print(f"{OUTPUT.name}: {len(required)} source characters, {len(sub.glyph_index_map)} glyphs, "
          f"{args.source.stat().st_size:,} -> {len(data):,} bytes")


if __name__ == "__main__":
    main()
