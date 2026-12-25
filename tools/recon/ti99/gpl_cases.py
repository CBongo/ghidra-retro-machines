#!/usr/bin/env python3
"""GPL decoding cases, and their comparison with the xdt99 tools (bead grm-1.12.28).

Usage: gpl_cases.py --write <cases.txt>      write the cases GplDecodeCasesTest reads
       gpl_cases.py --xdt99 <xdt99-dir>      compare them with xdg99.py and xga99.py

Every opcode of the interpreter with every operand form, each in its own 16 bytes of a 64 KB image, so
that one difference does not spoil the next case. Each case is built from its operands in two
notations at once, ours and that of xdt99: nothing is parsed, and no output of xdt99 is kept.

xdt99 (https://github.com/endlos99/xdt99) is GPLv3 and is not part of this repository. This script
only runs it: xdg99 must print the same instructions of the same length, and xga99 must turn that
text back into the same bytes. Exits 1 on a difference that KNOWN does not explain.
"""
import argparse
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path

SLOT = 16
CASES = "src/test/resources/gpl-decode-cases.txt"

NONE = {0: "RTN", 1: "RTNC", 3: "SCAN", 9: "H", 10: "GT", 11: "EXIT", 12: "CARRY", 13: "OVF", 0x10: "CONT",
        0x11: "EXEC", 0x12: "RTNB", 0x13: "RTGR"}
BYTE = {2: "RAND", 4: "BACK", 7: "ALL", 0xE: "PARSE", 0xF: "XML"}
ONE = "ABS NEG INV CLR FETCH CASE PUSH CZ INC DEC INCT DECT".split()
TWO = "ADD SUB MUL DIV AND OR XOR ST EX CH CHE CGT CGE CEQ CLOG SRA SLL SRL SRC COINC - IO SWGR -".split()
EA = {"MUL", "DIV", "IO"}  # their target is an address in our language, printed without padding
UNUSED = [*range(0x14, 0x20), *range(0x98, 0xA0), *range(0xF0, 0xF4), *range(0xFC, 0x100)]

# Differences from xdt99 that are not ours, by mnemonic: what the interpreter in the console ROM does.
KNOWN = {
    "DCOINC": "its COINC; the interpreter reads 3 more bytes (>06DE, >06E2, >06E6), there left to BYTE lines",
    "COINC": "bytes >EC and >EE run the routine of >ED and >EF",
    "DFETCH": "the interpreter finds the routine by the pair of opcodes, so >89 runs like >88",
    "DPUSH": "as DFETCH: >8D runs like >8C",
    "MOVE ram+index": "a source in RAM: >0758 leaves for the RAM decoder before it looks at the index bit",
    "IO other": "all four forms go to >05C8, and the console GROM uses >F4 at >13E8; xdt99 has >F6 only",
}


def forms(ea):
    """The operand forms: (bytes, our text, text of xdt99)."""
    v = "V@0x380" if ea else "V@0x0380"
    return [("21", "@0x8321", "@>8321"), ("8CD0", "@0x8fd0", "@>8fd0"), ("8F1D00", "@0xa000", "@>a000"),
            ("A380", v, "v@>0380"), ("AF2000", "V@0x2000", "v@>2000"), ("9021", "*@0x8321", "*>8321"),
            ("907C", "*@0x837c", "*status"), ("B021", "V*@0x8321", "v*>8321"),
            ("C02105", "@0x8321(@0x8305)", "@>8321(@>05)"), ("CF1D0005", "@0xa000(@0x8305)", "@>a000(@>05)"),
            ("E38005", "V@0x380(@0x8305)", "v@>0380(@>05)"), ("D02105", "*@0x8321(@0x8305)", "*>8321(@>05)"),
            ("F02105", "V*@0x8321(@0x8305)", "v*>8321(@>05)")]


def two_operand():
    turn = 0
    for op in range(0xA0, 0xFC):
        name = TWO[op - 0xA0 >> 2]
        if name == "-":
            continue
        word, value = op & 1, op & 2
        targets, sources = forms(name in EA), forms(False)
        if value:
            sources = [("0905", "0x905", ">0905")] if word else [("05", "0x5", ">05")]
        if name in ("ADD", "MUL", "IO", "ST"):
            pairs = [(t, sources[0]) for t in targets] + [(targets[0], s) for s in sources[1:]]
        else:
            pairs = [(targets[(turn + i * 4) % 13], sources[(turn + i * 5) % len(sources)]) for i in range(3)]
            turn += 1
        full = "D" * word + name
        for t, s in pairs:
            code, ours = f"{op:02X}{t[0]}{s[0]}", f"{full} {t[1]},{s[1]}"
            if name == "COINC":
                code, ours = code + "026100", ours + ",0x2,G@0x6100"
            theirs = {"IO": "i/o", "COINC": "coinc"}.get(name, full.lower())
            kind = "IO other" if name == "IO" and op != 0xF6 else full if name == "COINC" else name
            yield kind, code, [ours], [f"{theirs} {s[2]}, {t[2]}"]


def moves():
    turn = 0
    grom, indexed = ("6100", "G@0x6100", "g@>6100"), ("610005", "G@0x6100(@0x8305)", "g@>6100(@>05)")
    for op in range(0x20, 0x40):
        sizes = [("0010", "0x10", ">0010")] if op & 1 else forms(False)
        ram = forms(True)
        if op & 0x10:
            targets = [("01", "#0x1", "#1"), ("07", "#0x7", "#7")] if op & 8 else ram
        else:
            targets = [indexed if op & 8 else grom]
        sources = ram if op & 4 else [indexed if op & 2 else grom]
        for i in range(13 if op in (0x30, 0x34, 0x35) else 4):
            n, t, s = sizes[(turn + i) % len(sizes)], targets[(turn + 3 * i) % len(targets)], \
                sources[(turn + 5 * i) % len(sources)]
            name = "MOVE ram+index" if op & 6 == 6 else "MOVE"
            yield name, f"{op:02X}{n[0]}{t[0]}{s[0]}", [f"MOVE {n[1]},{s[1]},{t[1]}"], \
                [f"move {n[2]}, {s[2]}, {t[2]}"]
        turn += 1


def flow(at):
    """Branches, whose text depends on where they are."""
    for to in (0x0000, 0x1FFE):
        to |= at & 0xE000
        for op, name in ((0x40, "BR"), (0x60, "BS")):
            yield name, f"{op | to >> 8 & 0x1F:02X}{to & 0xFF:02X}", [f"{name} 0x{to:04x}"], \
                [f"{name.lower()} >{to:04x}"]
    for op, name in ((5, "B"), (6, "CALL")):
        yield name, f"{op:02X}A123", [f"{name} 0xa123"], [f"{name.lower()} >a123"]


def fmt(at):
    """FMT programs; `at` is the address of the first."""
    simple = [
        ("FE03", "ROW 0x3", "row >03"), ("FF04", "COL 0x4", "col >04"), ("422A", "HCHAR 0x3,0x2a", "hchar >03, >2a"),
        ("632A", "VCHAR 0x4,0x2a", "vchar >04, >2a"), ("80", "COLADD 0x1", "col+ >01"),
        ("9F", "COLADD 0x20", "col+ >20"), ("A5", "ROWADD 0x6", "row+ >06"), ("FC60", "BIAS 0x60", "bias >60"),
        ("FD22", "BIAS @0x8322", "bias @>8322"), ("FDA380", "BIAS V@0x0380", "bias v@>0380"),
        ("E121", "HSTR 0x2,@0x8321", "hmove >02, @>8321"), ("FA21", "HSTR 0x1b,@0x8321", "hmove >1b, @>8321"),
        ("E58E10", "HSTR 0x6,@0x9110", "hmove >06, @>9110")]
    for code, ours, theirs in simple:
        yield "FMT", f"08{code}FB", ["FMT", ours, "FEND"], ["fmt", theirs, "fend"]
        at += SLOT
    for op, name in ((0, "HTEXT"), (0x20, "VTEXT")):
        for text in (b"A", b"ABCDEFGH"):
            yield "FMT", f"08{op + len(text) - 1:02X}{text.hex().upper()}FB", \
                ["FMT", f"{name} 0x{len(text):x},0x{at + 2 + len(text):04x}", "FEND"], \
                ["fmt", f"{name.lower()} '{text.decode()}'", "fend"]
            at += SLOT
    yield "FMT", f"08C180FB{at + 2:04X}FB", ["FMT", "FOR 0x2", "COLADD 0x1", f"FEND 0x{at + 2:04x}", "FEND"], \
        ["fmt", "for >02", "col+ >01", "fend", "fend"]
    at += SLOT
    yield "FMT", f"08C1C280FB{at + 3:04X}FB{at + 2:04X}FB", \
        ["FMT", "FOR 0x2", "FOR 0x3", "COLADD 0x1", f"FEND 0x{at + 3:04x}", f"FEND 0x{at + 2:04x}", "FEND"], \
        ["fmt", "for >02", "for >03", "col+ >01", "fend", "fend", "fend"]


def cases():
    """All cases: (mnemonic, bytes, our lines, lines of xdt99). An unused opcode has no lines."""
    out = [(n, f"{op:02X}", [n], [n.lower()]) for op, n in NONE.items()]
    out += [(n, f"{op:02X}{b:02X}", [f"{n} 0x{b:x}"], [f"{n.lower()} >{b:02x}"])
            for op, n in BYTE.items() for b in (5, 0xF0)]
    for op in range(0x80, 0x98):
        name = "D" * (op & 1) + ONE[op - 0x80 >> 1]
        out += [(name, f"{op:02X}{f[0]}", [f"{name} {f[1]}"], [f"{name.lower()} {f[2]}"]) for f in forms(False)]
    out += two_operand()
    out += moves()
    out += flow(len(out) * SLOT)
    out += fmt(len(out) * SLOT)
    out += [("unused", f"{op:02X}", [], []) for op in UNUSED]
    assert len(out) <= 0x10000 // SLOT and all(len(c[1]) <= 2 * SLOT for c in out)
    return out


def run(tool, *args):
    r = subprocess.run([sys.executable, str(tool), *map(str, args)], stdin=subprocess.DEVNULL, capture_output=True,
                       text=True, errors="replace", timeout=300)
    return r.returncode, r.stdout + r.stderr


def disassembled(xdt99, image, folder):
    """What xdg99 prints for the image: {address: text without its spacing}."""
    (folder / "in.bin").write_bytes(image)
    code, log = run(xdt99 / "xdg99.py", folder / "in.bin", "-a", "0", "-f", "0", "-o", folder / "out.txt")
    if code or not (folder / "out.txt").exists():
        sys.exit(f"xdg99.py failed: {log}")
    lines = {}
    for line in (folder / "out.txt").read_text(errors="replace").splitlines():
        try:
            at = int(line[:4], 16)
        except ValueError:
            continue
        text = " ".join(line[10:].split())
        if text:
            lines[at] = text
    return lines


def assembled(xdt99, batch, folder):
    """The bytes xga99 makes of the text of each case, or its error."""
    source = ["       GROM >0000"]
    for i, (_, _, _, theirs) in batch:
        if i * SLOT % 0x2000 == 0 or len(source) == 1:
            source.append(f"       GROM >{i * SLOT & 0xE000:04X}")
        source.append(f"       AORG >{i * SLOT & 0x1FFF:04X}")
        stack = []
        for n, line in enumerate(theirs):
            label = ""
            if line.startswith("for "):
                stack.append(f"L{i}X{n}")
            elif stack and theirs[n - 1].startswith("for "):
                label = stack[-1]
            if line == "fend" and stack:
                stack.pop()
            source.append(f"{label:<11}{line}")
    (folder / "in.gpl").write_text("\n".join(source) + "\n")
    out = folder / "out.gbc"
    out.unlink(missing_ok=True)
    code, log = run(xdt99 / "xga99.py", folder / "in.gpl", "-q", "-o", out)
    return (out.read_bytes() if not code and out.exists() else None), log


def compare(xdt99):
    all_cases = cases()
    # Known means one thing only: DCOINC without its last 3 bytes, or an opcode xdt99 does not have.
    # These go in an image of their own: what xdg99 makes of the rest of one must not reach the others.
    images = [bytearray(0x10000), bytearray(0x10000)]
    for i, c in enumerate(all_cases):
        code = bytes.fromhex(c[1])
        images[c[0] in KNOWN][i * SLOT:i * SLOT + len(code)] = code
    known, bad, good = Counter(), [], []
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)
        texts = [disassembled(xdt99, bytes(image), folder) for image in images]
        for i, (name, code, ours, theirs) in enumerate(all_cases):
            start, length, lines = i * SLOT, len(code) // 2, texts[name in KNOWN]
            got = [lines[a] for a in range(start, start + length) if a in lines]
            # The zeros after a case read as RTN, so the next one tells the length.
            ends = length == SLOT or lines.get(start + length) == "rtn"
            same = (not got or got[0].startswith("byte")) if not theirs else got == theirs and ends
            if same:
                if theirs:
                    good.append((i, all_cases[i]))
            elif name in KNOWN and got and (got[:1] == theirs if name == "DCOINC" else got[0].startswith("byte")):
                known[name] += 1
            else:
                bad.append(f"xdg99 at >{start:04X} {code}: {'; '.join(ours) or 'unused'} | {'; '.join(got)}")
        binary, log = assembled(xdt99, good, folder)
        if binary is None:
            bad.append(f"xga99 refused the text: {log[:2000]}")
        else:
            for i, (_, code, ours, _) in good:
                got = binary[i * SLOT:i * SLOT + len(code) // 2].hex().upper()
                if got != code:
                    bad.append(f"xga99 at >{i * SLOT:04X} {code}: {'; '.join(ours)} | {got}")
    print("\n".join(bad))
    print(f"{len(all_cases)} cases: {len(good)} instructions the same, {sum(known.values())} known differences, "
          f"{len(bad)} others")
    for name, n in known.items():
        print(f"  {name} {n}: {KNOWN[name]}")
    return 1 if bad else 0


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("--write", type=Path, metavar="FILE", help=f"normally {CASES}")
    g.add_argument("--xdt99", type=Path, metavar="DIR")
    a = p.parse_args()
    if a.xdt99:
        sys.exit(compare(a.xdt99))
    head = ["# GPL bytes and what our language makes of them, one case for each 16 bytes from address 0.",
            "# Written by tools/recon/ti99/gpl_cases.py --write (bead grm-1.12.28); do not edit."]
    a.write.write_text("\n".join(head + [f"{c[1]}|{'; '.join(c[2])}" for c in cases()]) + "\n", newline="\n")


if __name__ == "__main__":
    main()
