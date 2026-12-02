"""The icon font cut down to some icons, for scripts/icons.mjs (#479).

    python3 scripts/icons-subset.py SOURCE.woff2 OUT.woff2 NAME...

One instance of the variable font (unfilled, weight 400, grade 0, optical
size 24), then the letters the names are spelt with, each name's glyph and
the ligatures that make them. A name is looked up in the font's ligatures,
as the browser does, not by glyph name: an old name (`error_outline`) is a
ligature for another icon's glyph. A name no ligature spells fails.
"""

import sys

from fontTools import subset
from fontTools.ttLib import TTFont
from fontTools.varLib import instancer

LETTERS = "abcdefghijklmnopqrstuvwxyz0123456789_"


def ligatures(font):
    """Each ligature the font makes (`rlig`, required ligatures, in Material
    Symbols; `liga` too): its text, its glyph."""
    cmap = {g: chr(c) for c, g in font.getBestCmap().items()}
    gsub = font["GSUB"].table
    lookups = {
        i
        for f in gsub.FeatureList.FeatureRecord
        if f.FeatureTag in ("rlig", "liga")
        for i in f.Feature.LookupListIndex
    }
    out = {}
    for i in lookups:
        for st in gsub.LookupList.Lookup[i].SubTable:
            if st.LookupType == 7:  # an extension: the real subtable inside
                st = st.ExtSubTable
            if st.LookupType != 4:
                continue
            for first, ligs in st.ligatures.items():
                for lig in ligs:
                    glyphs = [first, *lig.Component]
                    if all(g in cmap for g in glyphs):
                        out.setdefault("".join(cmap[g] for g in glyphs), lig.LigGlyph)
    return out


def main(source, target, names):
    font = TTFont(source)
    font = instancer.instantiateVariableFont(
        font, {"FILL": 0, "wght": 400, "GRAD": 0, "opsz": 24}
    )
    found = ligatures(font)
    missing = [n for n in names if n not in found]
    if missing:
        sys.exit(f"no icon in the font for: {', '.join(missing)}")
    options = subset.Options()
    options.layout_features = ["rlig", "liga"]
    # Every ligature is spelt with the kept letters: closing over them would
    # keep every icon. Without the closure, only the kept glyphs' ligatures.
    options.layout_closure = False
    options.hinting = False
    options.desubroutinize = True
    options.flavor = "woff2"
    s = subset.Subsetter(options)
    s.populate(glyphs=sorted({found[n] for n in names}), text=LETTERS)
    s.subset(font)
    font.save(target)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2], sys.argv[3:])
