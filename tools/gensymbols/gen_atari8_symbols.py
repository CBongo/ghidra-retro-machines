#!/usr/bin/env python3
"""Generate the Atari 8-bit symbol YAML sets from cc65's asminc/atari.inc.

Written for bead grm-1.11.7 (the Atari parallel of gen_apple2_symbols.py).

Usage:
    python -I tools/gensymbols/gen_atari8_symbols.py --commit SHA <atari.inc> [out_dir]

<atari.inc> is asminc/atari.inc from https://github.com/cc65/cc65 at commit SHA, which is recorded
in each header. out_dir defaults to machines/generated.

The source tags the labels that only one OS has: ##1200xl## and ##rev2## are new in the XL/XE OS,
and a commented-out line tagged ##old## belongs to the 400/800 OS. So each part of memory gives up
to three files: labels both OSes share, atari800-*, and atarixl-*.

Sets written (declared in machines/fragments/atari8-common.yaml, machines/atari800.yaml and
machines/fragments/atarixl-portb.yaml):
    atari-os-entries, atari800-, atarixl-     $E400-$E48F jump vectors and handler tables    on
    atari-os-ram, atari800-, atarixl-         $0200-$03FF OS variables, shadow registers     on
    atari-fp-entries                          $D800-$DFFF floating point package             on
    atari-os-zeropage, atari800-, atarixl-    $0000-$007F                                    off
    atari-fp-ram                              $00D4-$00FF, $057E-$05FF floating point        off
    atari-basic-zeropage                      $0080-$00D3                                    off

The RAM names are kind: variable, or label where programs put code (CODE_PLACES).

Hardware registers, the DCB and the IOCBs are not generated: the descriptors' ATARI_* types name them.
"""
import re
import sys
from pathlib import Path

URL = "https://github.com/cc65/cc65"

LINE = re.compile(r"^(?P<off>;?)(?P<name>[A-Z][A-Z0-9_]*)\s*=\s*\$(?P<addr>[0-9A-Fa-f]{2,4})\s*;(?P<text>.*)$")
TAG = re.compile(r"^##(\w+)##\s*")

# Names of a whole block whose first cell has a name of its own.
BLOCKS = {"LINZBS", "INTZBS", "ZIOCB", "IOCBAS", "INTABS", "GLBABS", "DCB", "IOCB"}
# Second names of the cell the next line names better.
SECOND = {"DEGFLG"}
# The section titles that start addresses, and those that start constants or things not wanted.
ADDRESSES = ("Page Zero Address Equates", "Cartridge Address Equates", "ANTIC Address Equates",
             "BASIC")
OTHER = ("SpartaDOS-X Definitions", "POKEY KBCODE Values", "Some misc. stuff",
         "ATASCII CHARACTER DEFS")
# atari.inc gives PTRIG5 and PTRIG6 the same address; the eight cells are $027C-$0283.
FIXES = {"PTRIG6": 0x0282}
# Comments that need the line before them, or repeat what this script adds.
COMMENTS = {"HOLD5": "temporary cell used in DRAW only",
            "POKMSK": "system mask for POKEY IRQ enable"}
# RAM names that stay plain labels. The rest are `variable`: a byte of data goes under the label where
# memory has contents, or Ghidra tries it as code (grm-oidi, grm-7y4n). Programs put code in these: the
# 400/800's line buffer, the printer and cassette buffers, and the floating point work space in page 5
# (Inertia Player's boot stage starts at LBUFF, $0580).
CODE_PLACES = [(0x0247, 0x0247), (0x03C0, 0x03FF), (0x057E, 0x05FF)]
# Tables of addresses, not code.
TABLES = {"EDITRV", "SCRENV", "KEYBDV", "PRINTV", "CASETV", "VCTABL", "GPDVV"}
# Not tagged, but the XL/XE OS has PUPDIV at the same address.
OLD_ONLY = {"VCTABL"}

# OS variable -> the hardware register the OS copies it to or from in the vertical blank (or, for
# POKMSK and SSKCTL, keeps a copy of), from the register descriptions of the Hardware Manual.
SHADOWS = {
    "POKMSK": "IRQEN $D20E", "SDMCTL": "DMACTL $D400", "SDLSTL": "DLISTL $D402",
    "SDLSTH": "DLISTH $D403", "SSKCTL": "SKCTL $D20F", "LPENH": "PENH $D40C",
    "LPENV": "PENV $D40D", "GPRIOR": "PRIOR $D01B", "CHACT": "CHACTL $D401",
    "CHBAS": "CHBASE $D409", "COLOR4": "COLBK $D01A", "CH": "KBCODE $D209",
    "STICK0": "PORTA $D300 bits 0-3", "STICK1": "PORTA $D300 bits 4-7",
    **{f"PADDL{i}": f"POT{i} $D20{i}" for i in range(8)},
    **{f"STRIG{i}": f"TRIG{i} $D01{i}" for i in range(4)},
    **{f"PCOLR{i}": f"COLPM{i} $D01{2 + i}" for i in range(4)},
    **{f"COLOR{i}": f"COLPF{i} $D01{6 + i}" for i in range(4)},
}


def parse(path):
    """(address, name, os, comment) of each label; os is "", "atari800" or "atarixl"."""
    out = []
    wanted = False
    for raw in path.read_text(encoding="utf-8").splitlines():
        title = raw[2:] if raw.startswith("; ") else ""
        if title == "BASIC" or title.startswith(ADDRESSES[:-1]):
            wanted = True
        elif title.startswith(OTHER):
            wanted = False
        m = LINE.match(raw)
        if not wanted or not m or m["name"] in BLOCKS | SECOND:
            continue
        text = m["text"].strip()
        tag = TAG.match(text)
        label = tag[1] if tag else ""
        if m["off"] and label != "old":
            continue
        name = m["name"]
        which = ("atari800" if label == "old" or name in OLD_ONLY
                 else "atarixl" if label in ("1200xl", "rev2") else "")
        comment = COMMENTS.get(name, TAG.sub("", text))
        if name in SHADOWS:
            comment += f"; shadow of {SHADOWS[name]}"
        out.append((FIXES.get(name, int(m["addr"], 16)), name, which, comment))
    return out


def ram_kind(addr, os_):
    code = any(lo <= addr <= hi for lo, hi in CODE_PLACES)
    # The XL/XE OS has variables, not buffers, at $0247 and $03E8-$03FC.
    return "label" if code and (os_ != "atarixl" or addr >= 0x57E) else "variable"


def hand_written(fragment):
    """Addresses the fragment's own symbols already name."""
    text = fragment.read_text(encoding="utf-8")
    symbols = re.search(r"^symbols:.*?(?=^\S)", text, re.M | re.S)[0]
    return {int(a, 16) for a in re.findall(r"\baddr:\s*(0x[0-9A-Fa-f]+)", symbols)}


def write(path, title, commit, entries):
    lines = [
        f"# {title}",
        "# generated by tools/gensymbols/gen_atari8_symbols.py -- do not hand-edit",
        "# Source: cc65 asminc/atari.inc, by Freddy Offenga, Christian Groessler and Christian Krueger",
        f"# URL:    {URL}/blob/{commit}/asminc/atari.inc",
        "# License: zlib (text in NOTICE)",
        "# Changes: this is an altered version. Converted to YAML; constants dropped; shadow",
        "# registers and one address (PTRIG6) added or corrected by the generator.",
        "entries:",
    ]
    for addr, name, kind, comment in entries:
        text = comment.replace("\\", "\\\\").replace('"', '\\"')
        said = f', comment: "{text}"' if text else ""
        lines.append(f"  - {{ addr: 0x{addr:04X}, name: {name}, kind: {kind}{said} }}")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    print(f"{path.name}: {len(entries)} entries")


def main():
    args = sys.argv[1:]
    if len(args) not in (3, 4) or args[0] != "--commit":
        sys.exit(__doc__)
    repo = Path(__file__).resolve().parents[2]
    out = Path(args[3]) if len(args) == 4 else repo / "machines" / "generated"
    labels = parse(Path(args[2]))
    taken = hand_written(repo / "machines" / "fragments" / "atari8-common.yaml")

    def emit(suffix, title, wanted, kind=None, per_os=True):
        shared = set()
        for which in ("", "atari800", "atarixl") if per_os else ("",):
            seen = {}
            for addr, name, os_, comment in labels:
                if (os_ == which or not per_os) and wanted(addr) and addr not in taken | shared and addr not in seen:
                    seen[addr] = (addr, name, "label" if name in TABLES
                                  else kind or ram_kind(addr, os_), comment)
            if which == "":
                shared = set(seen)
            if seen:
                machine = {"": "Atari 8-bit", "atari800": "Atari 400/800 only",
                           "atarixl": "Atari XL/XE only"}[which]
                write(out / f"{which or 'atari'}-{suffix}.yaml", f"{machine}: {title}", args[1],
                      [seen[a] for a in sorted(seen)])

    emit("os-entries", "OS jump vectors and handler tables", lambda a: 0xE400 <= a < 0xE490, "entry")
    emit("os-ram", "OS variables in pages 2 and 3", lambda a: 0x200 <= a < 0x400 and a not in TYPED)
    emit("os-zeropage", "OS zero page", lambda a: a < 0x80)
    emit("fp-entries", "floating point package",
         lambda a: 0xD800 <= a < 0xE000 and a not in PARALLEL_DEVICE, "entry")
    emit("fp-ram", "floating point registers and work space",
         lambda a: 0xD4 <= a < 0x100 or 0x57E <= a < 0x600, per_os=False)
    emit("basic-zeropage", "BASIC zero page", lambda a: 0x80 <= a < 0xD4)


# The DCB and the first IOCB, which the descriptor types as structs.
TYPED = {*range(0x300, 0x30C), *range(0x340, 0x350)}

# Device ROM that can replace the floating point package on the XL/XE.
PARALLEL_DEVICE = {0xD803, 0xD805, 0xD808, 0xD80B, 0xD80D}

if __name__ == "__main__":
    main()
