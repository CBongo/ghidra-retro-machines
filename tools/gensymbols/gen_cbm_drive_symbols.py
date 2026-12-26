#!/usr/bin/env python3
"""Generate the symbol names of a Commodore drive's DOS from its own source, proven against a real ROM.

  gen_cbm_drive_symbols.py --dos <source dir> <main file> <rom.bin> [--dos ...] [--also-rom <rom.bin>]
                           [--family 1541|1581] [--patched <hex,...>] --out <yaml>

<source dir> is a DOS_15* folder of https://github.com/mist64/cbmsrc (BSO assembler syntax), e.g.
DOS_1541_05 with main file 1541.src, DOS_1541C_03 (the 1541-II), DOS_1571_05 or DOS_1581 with serlib.src, or DOS_1571CR with serlibcr.src. The source has
names but no addresses, so this assembles it and compares every byte with <rom.bin>, the user's own
dump. One difference and nothing is written: a match proves every address.

Only facts leave the source: the address and the identifier (owner's ruling, bead grm-0bh). No
comment, code or prose is copied, and what a name means is said in our own words in the DESCRIBED
table below. Written for bead grm-8ahd.

With several --dos, only names at the same address in every version are kept.
--also-rom is a relative whose source does not match its ROM (the 1540 and 1570): a routine whose first bytes differ there is
dropped, unless that ROM's own reset or interrupt vector points at it.
--patched lists the only addresses allowed to differ, for a ROM that is the source plus patches in place
(1581 ROM 318045-02 against the source of -01: af8c,c160,c161,c162).
--family picks the descriptions: the 1581 shares names with the 1541, not its job queue.

Output: ROM routines (targets of a JSR or JMP, or listed in an address table) and
the DOS's variables (kind `variable`). ROM routines are labels only: hundreds of functions in a ROM the user did not supply would
bury the program's own. Branch targets inside a routine, constants and chip registers are left out.
"""
import argparse
import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "banktest", "py"))
import dis6502  # noqa: E402  # needs the path set above

IO_START = 0x1800  # the VIAs: typed by the descriptor, not named here

# What the names drive code meets most mean, in this project's words.
DESCRIBED = {
    "JOBS": "Job queue, one byte per buffer 0-5 (buffer n is at $0300 + n * $0100). Bit 7 set asks for a job: $80 read, $90 write, $A0 verify, "
            "$B0 find sector, $C0 bump head, $D0 run buffer, $E0 run buffer with motor and head ready. "
            "The answer replaces it: 1 done, 2 and up an error",
    "HDRS": "Track and sector of each job, two bytes per buffer 0-5",
    "HEADER": "Sector header last read: ID, track, sector, checksum",
    "BUFPNT": "Pointer to the buffer the disk controller works on",
    "HDRPNT": "Pointer to the current job's track and sector",
    "CHKSUM": "Checksum of the data block",
    "CMDBUF": "Command text received from the computer",
    "ERRBUF": "Text of the status message",
    "DOREAD": "Read a sector through the job queue and wait",
    "DOWRIT": "Write a sector through the job queue and wait",
    "INITDR": "Initialize the drive: read the BAM",
    "TALK": "Serial bus: send data to the computer", "LISTEN": "Serial bus: take data from the computer",
    "ACPTR": "Serial bus: receive one byte",
    "DSKINT": "Reset: self test and start", "IDLE": "Main loop: wait for work",
    "SYSIRQ": "Interrupt: serial attention, or the disk controller's timer",
    "LCC": "Disk controller: looks through the job queue on every timer interrupt",
    "CNVBIN": "Decode a sector header from GCR", "DSTRT": "Find the sector and the start of its data block",
    "SRCH": "Find the sector's header", "SYNC": "Wait for a sync mark",
    "CHKBLK": "Compute the checksum of the buffer", "WTOBIN": "Decode the buffer back from GCR after a write",
    "BINGCR": "Encode the buffer as GCR for writing", "GCRBIN": "Decode the buffer from GCR after a read",
    "CONHDR": "Build the GCR image of the header to look for",
    "ERRR": "End the job with the result in A", "TURNON": "Motor on", "TRNOFF": "Motor off, after a delay",
    "KILL": "Leave write mode: head back to reading",
}

SERIAL = ("CMDBUF", "ERRBUF", "DOREAD", "DOWRIT", "INITDR", "TALK", "LISTEN", "ACPTR", "DSKINT", "IDLE")
DESCRIBED_BY_FAMILY = {
    "1541": DESCRIBED,
    "1581": {name: DESCRIBED[name] for name in SERIAL} | {
        "JOBS": "Job queue, one byte per job 0-8 (buffer n is at $0300 + n * $0100). Not the 1541's job codes",
        "HDRS": "Track and sector of each job, two bytes per job 0-8",
        "VIRQ": "RAM vector: interrupt", "VNMI": "RAM vector: NMI", "VIDLE": "RAM vector: main loop",
        "VLCC": "RAM vector: disk controller",
    },
}

BRANCHES = {"bpl", "bmi", "bvc", "bvs", "bcc", "bcs", "bne", "beq"}
CODE = {}  # (mnemonic, mode) -> opcode
for _code, (_mn, _mode) in dis6502.OPS.items():
    CODE.setdefault((_mn.lower(), _mode), _code)
MNEMONICS = {mn for mn, _ in CODE}


class Assembler:
    """Two passes over BSO source; `at` is the program counter."""

    def __init__(self, folder):
        self.folder = folder
        self.sym, self.lines, self.macros = {}, [], {}
        self.mem, self.called, self.at, self.final = {}, set(), 0, False
        self.placed, self.variables, self.scope = {}, {}, ""

    def read(self, name):
        path = os.path.join(self.folder, name if name.endswith(".src") else name + ".src")
        macro = None
        with open(path, encoding="latin-1") as f:
            for n, raw in enumerate(f, 1):
                line = strip_comment(raw.rstrip("\r\n\x1a").replace("\t", " "))
                m = re.match(r"\s*\.include\s+(\S+)", line, re.I)
                if m:
                    self.read(m.group(1).lower())
                elif re.match(r"\S+\s+\.macro\b", line, re.I):
                    macro = line.split()[0].lower()
                    self.macros[macro] = []
                elif re.match(r"\s*\.endm\b", line, re.I):
                    macro = None
                elif macro:
                    self.macros[macro].append(line)
                elif line.strip():
                    self.lines.append((f"{name}:{n}", line))

    def value(self, text):
        """An expression: terms joined by + and -, left to right; None while undefined."""
        text = text.strip()
        if "!." in text:  # bitwise AND
            left, right = (self.value(t) for t in text.split("!.", 1))
            return None if left is None or right is None else left & right
        m = re.search(r"([+-])\s*(?=[<>])", text)
        if m and m.start():  # a < or > inside: it takes the rest, the part before stands alone
            left, right = self.value(text[:m.start()]), self.value(text[m.end():])
            return None if left is None or right is None else left + right * (1 if m[1] == "+" else -1)
        if text[:1] in "<>" and text:
            v = self.value(text[1:])
            return None if v is None else (v & 0xFF if text[0] == "<" else v >> 8 & 0xFF)
        total, sign, pos = 0, 1, 0
        term = re.compile(r"\s*(?:'(.)'?|\$([0-9a-fA-F]+)|%([01]+)|(\d+)|(\*)|([A-Za-z_][\w.]*))\s*")
        text = re.sub(r"\b(\d+)\$", lambda m: f"L{m.group(1)}.{self.scope}", text)  # local label
        while pos < len(text):
            m = term.match(text, pos)
            if not m:
                raise ValueError(f"cannot read expression {text!r}")
            ch, hx, bn, dec, star, name = m.groups()
            if name:
                v = self.sym.get(name.lower())
                if v is None:
                    if self.final:
                        raise ValueError(f"undefined {name}")
                    return None
            else:
                v = (ord(ch.upper()) if ch else int(hx, 16) if hx else int(bn, 2) if bn
                     else int(dec) if dec else self.at if star else 0)
            total += sign * v
            pos = m.end()
            if pos < len(text):
                if text[pos] not in "+-":
                    raise ValueError(f"cannot read expression {text!r}")
                sign = 1 if text[pos] == "+" else -1
                pos += 1
        return total

    def emit(self, *data):
        for b in data:
            if self.final:
                self.mem[self.at] = b & 0xFF
            self.at += 1

    def define(self, name, value):
        if value is not None:
            self.sym[name.lower()] = value

    def run(self):
        for self.final in (False, False, True):
            self.at = 0
            self.scope, self.skip = "", False
            for where, line in self.lines:
                try:
                    self.statement(line)
                except (ValueError, KeyError, TypeError) as e:
                    raise SystemExit(f"{where}: {line.strip()}: {e}") from e

    def statement(self, line):
        m = re.match(r"\s*\.(ife|endif)\b(.*)", line, re.I)
        if m:  # .ife: assemble up to .endif only if the expression is zero
            self.skip = m[1].lower() == "ife" and self.value(m[2]) != 0
            return
        if self.skip or not line.strip():
            return
        m = re.match(r"\s*([A-Za-z_][\w.]*)?\s*(\*)?\s*=\s*(.*)$", line)
        if m and (m.group(1) or m.group(2)):
            name, star, expr = m.groups()
            if name and star:  # name *=*+n: the name is where the reserved bytes start
                self.define(name, self.at)
                self.variables[name.lower()] = self.at
            v = self.value(expr)
            if star:
                self.at = v if v is not None else self.at
            else:
                self.define(name, v)
            return
        words = line.split(None, 1)
        if not line[0].isspace() or (words[0].lower() not in MNEMONICS and
                                     words[0][0] != "." and words[0].lower() not in self.macros):
            label = words[0].rstrip(":").lower()
            if label.endswith("$"):
                label = f"L{label[:-1]}.{self.scope}"
            else:
                self.scope = label
                self.placed[label] = self.at
            self.define(label, self.at)
            if len(words) == 1:
                return
            words = words[1].split(None, 1)
        op, arg = words[0].lower(), words[1].strip() if len(words) > 1 else ""
        if op in self.macros:
            for inner in self.macros[op]:
                self.statement(inner)
        elif op in (".byte", ".byt"):
            for item in split_items(arg):
                if re.fullmatch(r"'[^']{2,}'", item) or re.fullmatch(r'"[^"]*"', item):
                    self.emit(*(ord(c.upper()) for c in item[1:-1]))
                else:
                    self.emit(self.value(item) or 0)
        elif op == ".word":
            for item in split_items(arg):
                v = self.value(item) or 0
                if self.final:
                    self.called.add(v)
                self.emit(v, v >> 8)
        elif op[0] != ".":
            self.instruction(op, arg)

    def instruction(self, op, arg):
        if "'" not in arg:  # the operand ends at a space, but for one around an operator
            arg = re.sub(r"\s*([-+,()])\s*", r"\1", arg.split(" (")[0]) if arg[:1] != "(" else arg
            arg = (arg.replace(" ", "") if arg[:1] == "(" else arg.split()[0]) if arg else ""
        a = arg
        low = a.lower()
        if not a or low == "a":
            self.emit(CODE.get((op, "acc"), CODE.get((op, "imp"))))
            return
        if a[0] == "#":
            self.emit(CODE[op, "imm"], self.value(a[1:]) or 0)
            return
        if op in BRANCHES:
            v = self.value(a)
            off = 0 if v is None else v - self.at - 2
            if self.final and not -128 <= off < 128:
                raise ValueError("branch out of range")
            self.emit(CODE[op, "rel"], off)
            return
        for end, zp, ab in ((",x)", "izx", None), ("),y", "izy", None), (")", None, "ind"),
                            (",x", "zpx", "abx"), (",y", "zpy", "aby"), ("", "zp", "abs")):
            if low.endswith(end) and (not end.endswith(")") and "),y" != end or a[0] == "("):
                inner = a[:len(a) - len(end)] if end else a
                v = self.value(inner[1:] if zp in ("izx", "izy") or ab == "ind" else inner)
                break
        short = zp and (op, zp) in CODE and (ab is None or (v is not None and 0 <= v < 0x100))
        if short:
            self.emit(CODE[op, zp], v or 0)
        else:
            v = v or 0
            if self.final and op in ("jsr", "jmp") and ab == "abs":
                self.called.add(v)
            self.emit(CODE[op, ab], v, v >> 8)


def strip_comment(line):
    quote = False
    for i, c in enumerate(line):
        if c == "'" and not quote and line[i + 1:i + 2] == ";":
            quote = True
        elif c == "'":
            quote = False
        elif c == ";" and not quote:
            return line[:i].rstrip()
    return line.rstrip()


def split_items(arg):
    return [m.strip() for m in re.findall(r"""\s*(?:'[^']*'|"[^"]*"|[^,])+""", arg)]


def assemble(folder, main_file, rom_path, patched):
    """The proven (variables, routines) of one DOS version: address -> name."""
    asm = Assembler(folder)
    asm.read(main_file)
    asm.run()
    with open(rom_path, "rb") as f:
        rom = f.read()
    base = 0x10000 - len(rom)
    made = {at: b for at, b in asm.mem.items() if at >= base}
    wrong = [at for at, b in sorted(made.items()) if rom[at - base] != b and at not in patched]
    print(f"{os.path.basename(folder)}: {len(made)} bytes assembled of {len(rom)}, "
          f"{len(wrong)} differ from the ROM" + (f" beside {len(patched)} listed" if patched else "") + (f" (first at ${wrong[0]:04X})" if wrong else ""),
          file=sys.stderr)
    if wrong or not made:
        raise SystemExit("the source does not make this ROM; nothing written")
    variables, routines = {}, {}
    for name, at in asm.variables.items():
        if at < IO_START:
            variables.setdefault(at, name)
    for name, at in asm.placed.items():
        if at in asm.called and at >= base:
            routines.setdefault(at, []).append(name)
    return variables, routines


def drop_unlike(entries, rom_path, reference_path):
    """Drops the routines that do not start alike in both ROMs (see --also-rom)."""
    with open(rom_path, "rb") as f, open(reference_path, "rb") as g:
        rom, ref = f.read(), g.read()
    base = 0x10000 - len(rom)
    vectors = {rom[-4] | rom[-3] << 8, rom[-2] | rom[-1] << 8}
    for at in sorted(entries):
        i = at - base
        if at >= base and rom[i:i + 6] != ref[i:i + 6] and at not in vectors:
            print(f"not in {os.path.basename(rom_path)}: ${at:04X} {entries.pop(at)}", file=sys.stderr)


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--dos", nargs=3, action="append", required=True, metavar=("DIR", "MAIN", "ROM"))
    p.add_argument("--also-rom")
    p.add_argument("--family", choices=sorted(DESCRIBED_BY_FAMILY), default="1541")
    p.add_argument("--patched", default="", help="comma-separated hex addresses")
    p.add_argument("--out", required=True)
    a = p.parse_args()
    patched = {int(x, 16) for x in a.patched.split(",") if x}
    described = DESCRIBED_BY_FAMILY[a.family]
    versions = [assemble(*d, patched) for d in a.dos]
    base = 0x10000 - os.path.getsize(a.dos[0][2])
    first_vars, first_routines = versions[0]
    entries = {}
    for at, name in first_vars.items():
        if all(v.get(at) == name for v, _ in versions):
            entries[at] = name.upper()
    for at, names in first_routines.items():
        common = [n for n in names if all(n in r.get(at, ()) for _, r in versions)]
        if common:
            entries[at] = common[0].upper()
    if a.also_rom:
        drop_unlike(entries, a.also_rom, a.dos[0][2])
    unused = set(described) - set(entries.values())
    if unused:
        raise SystemExit(f"DESCRIBED names nothing: {sorted(unused)}")
    with open(a.out, "w", encoding="utf-8", newline="\n") as f:
        f.write("# generated by tools/gensymbols/gen_cbm_drive_symbols.py -- do not hand-edit\n"
                "# Addresses and historical routine names of Commodore's drive DOS, as facts: no code, comment\n"
                "# or prose of the consulted source is in here. Every address was proven by assembling the source\n"
                "# and comparing it with a real ROM; only names all compared versions share are listed.\n"
                "entries:\n")
        for at, name in sorted(entries.items()):
            note = f', comment: "{described[name]}"' if name in described else ""
            f.write(f"  - {{ addr: 0x{at:04X}, name: {name}, kind: {'label' if at >= base else 'variable'}{note} }}\n")
    print(f"{len(entries)} names written to {a.out}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
