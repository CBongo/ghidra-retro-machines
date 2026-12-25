#!/usr/bin/env python3
"""Makes TMS9900 test vectors by running single instructions on MAME (bead grm-1.12.3).

    python -I tools/vectors/ti9900-vectors.py --mame <mame.exe> --rompath <roms dir>
        [--out build/tms9900-vectors] [--cases 1500] [--seed 1]     # the full set, about 15 s
    python -I tools/vectors/ti9900-vectors.py --sample <full set> [--cases 32]
                                              # writes src/test/resources/tms9900-vectors/

No published set of vectors for this processor was found. MAME is run, not copied: this script and
ti9900-record.lua make up the cases, and the output is what the emulated processor did with them.
It needs the ti99_4a ROM set, because MAME will not start the machine without it, but no ROM byte is
read by a case: the Lua script supplies all of memory. MAME's own folder is not written to.

One file per instruction, <opcode with zero operand fields>.json, in the SingleStepTests shape that
VectorParser reads: registers wp, pc, st; ram as [address, byte]. "initial" holds what the
instruction read, "final" what it wrote. "cru" lists [CRU address, bit, "r" or "w"] in order.

Left out: X (its operand is another instruction), IDLE (it does not finish), XOP 1 (the recorder
uses it to read the state back), and jumps to themselves.
"""

import argparse
import json
import os
import random
import subprocess
import sys
import tempfile
from pathlib import Path

TRAP = 0x2C40
EDGES = [0, 1, 2, 0x7F, 0x80, 0xFF, 0x100, 0x7F00, 0x7FFE, 0x7FFF, 0x8000, 0x8001, 0xFF00, 0xFFFE,
         0xFFFF]

TWO = {0x4000: "SZC", 0x5000: "SZCB", 0x6000: "S", 0x7000: "SB", 0x8000: "C", 0x9000: "CB",
       0xA000: "A", 0xB000: "AB", 0xC000: "MOV", 0xD000: "MOVB", 0xE000: "SOC", 0xF000: "SOCB"}
REGISTER = {0x2000: "COC", 0x2400: "CZC", 0x2800: "XOR", 0x3800: "MPY", 0x3C00: "DIV"}
CRU_MANY = {0x3000: "LDCR", 0x3400: "STCR"}
ONE = {0x04C0: "CLR", 0x0500: "NEG", 0x0540: "INV", 0x0580: "INC", 0x05C0: "INCT", 0x0600: "DEC",
       0x0640: "DECT", 0x06C0: "SWPB", 0x0700: "SETO", 0x0740: "ABS"}
BRANCH = {0x0440: "B", 0x0680: "BL"}
JUMP = dict(zip(range(0x1000, 0x1D00, 0x100),
                "JMP JLT JLE JEQ JHE JGT JNE JNC JOC JNO JL JH JOP".split(), strict=True))
CRU_ONE = {0x1D00: "SBO", 0x1E00: "SBZ", 0x1F00: "TB"}
SHIFT = {0x0800: "SRA", 0x0900: "SRL", 0x0A00: "SLA", 0x0B00: "SRC"}
IMMEDIATE = {0x0200: "LI", 0x0220: "AI", 0x0240: "ANDI", 0x0260: "ORI", 0x0280: "CI"}
STORE = {0x02A0: "STWP", 0x02C0: "STST"}
PLAIN = {0x0360: "RSET", 0x03A0: "CKON", 0x03C0: "CKOF", 0x03E0: "LREX"}
OTHER = {0x02E0: "LWPI", 0x0300: "LIMI", 0x0380: "RTWP", 0x0400: "BLWP", 0x2C00: "XOP"}
NAMES = {**TWO, **REGISTER, **CRU_MANY, **ONE, **BRANCH, **JUMP, **CRU_ONE, **SHIFT, **IMMEDIATE,
         **STORE, **PLAIN, **OTHER}


class Case:
    """One instruction and the memory it needs. Values nobody sets are made up by the recorder."""

    def __init__(self, rnd):
        self.rnd = rnd
        self.mem = {}
        self.block = rnd.choice([b for b in range(0x0400, 0xF400, 0x400)
                                 if not 0x8000 <= b < 0xA000])
        self.pc = self.block + 2 * rnd.randrange(0x88, 0x170)
        self.wp = self.data(64) & 0xFFFE
        self.st = rnd.getrandbits(16) & 0xFE0F
        self.words = []
        self.even = False  # most addresses, for an instruction on words

    def value(self):
        return self.rnd.choice(EDGES) if self.rnd.random() < 0.4 else self.rnd.getrandbits(16)

    def data(self, room=4):
        """An address outside the code block, the vectors, the device ports and the recorder."""
        while True:
            a = self.rnd.randrange(0x80, 0xF700 - room)
            if (0x8400 - room < a < 0xA000 or
                    self.block - room - 2 < a < self.block + 0x402):
                continue
            return a

    def pointer(self):
        if self.rnd.random() < 0.06:
            a = self.wp + self.rnd.randrange(32)  # a register by its address
        else:
            a = self.data()
        return a & 0xFFFE if self.even and self.rnd.random() < 0.85 else a

    def target(self):
        """An even address in the code block, away from the instruction."""
        while True:
            a = self.block + 2 * self.rnd.randrange(0x200)
            if not self.pc - 2 <= a < self.pc + 8:
                return a

    def put(self, address, value):
        self.mem[address & 0xFFFE] = value & 0xFFFF

    def reg(self, n, value):
        self.put(self.wp + 2 * n, value)

    def get_reg(self, n):
        return self.mem.get(self.wp + 2 * n)

    def operand(self, address=None, avoid=()):
        """Picks a mode and register; returns the six-bit field and the operand's address. The
        extension word goes to self.words."""
        rnd = self.rnd
        mode = rnd.randrange(4)
        n = rnd.choice([r for r in range(16) if r not in avoid])
        if mode == 0:
            return n, self.wp + 2 * n
        want = self.pointer() if address is None else address
        if mode == 2:
            if n == 0:
                self.words.append(want)
            else:
                if self.get_reg(n) is None:
                    self.reg(n, self.value())
                self.words.append((want - self.get_reg(n)) & 0xFFFF)
        elif self.get_reg(n) is None:
            self.reg(n, want)
        else:
            want = self.get_reg(n)
        return mode << 4 | n, want

    def fill_operand(self, ea, value):
        if ea & 0xFFFE not in self.mem:
            self.put(ea, value)

    def line(self, name, opcode, salt):
        for i, w in enumerate([opcode, *self.words]):
            self.put(self.pc + 2 * i, w)
        return " ".join([name, f"{self.wp:04x}", f"{self.pc:04x}", f"{self.st:04x}", f"{salt:x}",
                         *(f"{a:04x}={v:04x}" for a, v in self.mem.items())])


def make(base, rnd):
    """Returns (case, opcode) or None if the random choices do not fit together."""
    c = Case(rnd)
    op = base
    c.even = not (base in CRU_MANY or base in TWO and base & 0x1000)
    if base in TWO:
        s, sa = c.operand()
        d, da = c.operand()
        v = c.value()
        c.fill_operand(sa, v)
        c.fill_operand(da, v + rnd.choice([0, 0, 1, -1, 0x100, 0x8000])
                       if rnd.random() < 0.3 else c.value())
        op |= d << 6 | s
        if bad_ea(c, s, sa) or bad_ea(c, d, da):
            return None
    elif base in REGISTER or base in CRU_MANY:
        cru = base in CRU_MANY
        if cru:
            c.reg(12, cru_base(rnd))
        s, sa = c.operand(avoid=(12,) if cru else ())
        d = rnd.randrange(16)
        if base == 0x3C00 and rnd.random() < 0.7:  # a quotient that fits
            divisor = c.value() or 1
            c.fill_operand(sa, divisor)
            if c.get_reg(d) is None:
                c.reg(d, rnd.randrange(divisor))
        c.fill_operand(sa, c.value())
        if not cru and c.get_reg(d) is None:
            c.reg(d, c.value())
        op |= d << 6 | s
        if bad_ea(c, s, sa):
            return None
    elif base in ONE:
        s, sa = c.operand()
        c.fill_operand(sa, c.value())
        op |= s
        if bad_ea(c, s, sa):
            return None
    elif base in BRANCH:
        s, sa = c.operand(c.target() | (rnd.random() < 0.1), avoid=(11,) if base == 0x0680 else ())
        if s < 16:
            c.fill_operand(sa, TRAP)
        op |= s
    elif base in JUMP:
        op |= rnd.choice([d for d in range(256) if d != 0xFF])
    elif base in CRU_ONE:
        c.reg(12, cru_base(rnd))
        op |= rnd.randrange(256)
    elif base in SHIFT:
        n = rnd.randrange(16)
        count = 0 if rnd.random() < 0.25 else rnd.randrange(16)
        c.reg(0, c.value() & 0xFFF0 if rnd.random() < 0.3 else c.value())
        if n:
            c.reg(n, c.value())
        op |= count << 4 | n
    elif base in IMMEDIATE:
        n = rnd.randrange(16)
        v = c.value()
        c.reg(n, v)
        c.words.append(v + rnd.choice([0, 1, -1]) & 0xFFFF if rnd.random() < 0.3 else c.value())
        op |= n
    elif base in STORE:
        op |= rnd.randrange(16)
    elif base == 0x02E0:
        c.words.append(c.data(64))
    elif base == 0x0300:
        c.words.append(rnd.getrandbits(16))
    elif base == 0x0380:
        c.reg(13, c.data(64))
        c.reg(14, c.target() | (rnd.random() < 0.1))
        c.reg(15, rnd.getrandbits(16))
    elif base == 0x0400:
        s, sa = c.operand()
        ea = sa & 0xFFFE
        if ea in c.mem or ea + 2 in c.mem or bad_ea(c, s, sa):
            return None
        wp = c.wp + 2 * rnd.randrange(-16, 16) if rnd.random() < 0.05 else c.data(64)
        if ea - 5 < wp + 26 + 4 and wp + 26 < ea + 4:
            return None  # R13-R15 of the new workspace would replace the vector before it is read
        c.put(ea, wp)
        c.put(ea + 2, c.target() | (rnd.random() < 0.1))
        op |= s
    elif base == 0x2C00:
        s, sa = c.operand()
        n = rnd.choice([i for i in range(16) if i != 1])
        c.put(0x40 + 4 * n, c.data(64))
        c.put(0x42 + 4 * n, c.target() | (rnd.random() < 0.1))
        op |= n << 6 | s
        if bad_ea(c, s, sa):
            return None
    return c, op


def cru_base(rnd):
    """R12 for bits no console device answers: >1300 up, with the unused bits set at random."""
    return rnd.randrange(0x1420, 0x1E00) | rnd.randrange(8) << 13


def bad_ea(c, field, ea):
    """An address that a register already in use led somewhere the case must not touch."""
    return field >= 16 and (ea < 0x80 or 0x83F8 < ea < 0xA000 or ea >= 0xF7F0 or
                            c.block - 4 <= ea < c.block + 0x402)


def generate(path, per_opcode, seed):
    count = 0
    with open(path, "w", encoding="ascii", newline="\n") as out:
        for base in sorted(NAMES):
            rnd = random.Random(seed << 16 | base)
            made = 0
            while made < per_opcode:
                made_case = make(base, rnd)
                if made_case is None:
                    continue
                out.write(made_case[0].line(f"{base:04X}:{made}", made_case[1],
                                            rnd.getrandbits(16)) + "\n")
                made += 1
                count += 1
    return count


def record(mame, rompath, source, result, work, timeout):
    env = dict(os.environ, TI9900_IN=str(source), TI9900_OUT=str(result))
    script = Path(__file__).resolve().with_name("ti9900-record.lua")
    dirs = []
    for o in "cfg nvram input state snapshot diff comment share".split():
        dirs += [f"-{o}_directory", o]
    subprocess.run([mame, "ti99_4a", "-noreadconfig", "-rompath", rompath, "-homepath", ".", *dirs,
                    "-video", "none", "-sound", "none", "-nothrottle", "-skip_gameinfo",
                    "-autoboot_delay", "0", "-autoboot_script", str(script)],
                   cwd=work, env=env, check=True, timeout=timeout)


def ram(words):
    return [pair for a, v in words.items() for pair in ([a, v >> 8], [a + 1, v & 0xFF])]


def convert(source, result, out):
    """Joins the cases with what was logged and writes one file per instruction."""
    files = {}
    with open(source, encoding="ascii") as cases, open(result, encoding="ascii") as results:
        for case, line in zip(cases, results, strict=False):
            name, wp, pc, st, _, *_ = case.split()
            done, wp2, pc2, st2, *log = line.split()
            if done != name:
                sys.exit(f"lost track at {name}: the recorder says {done}")
            first, last, cru = {}, {}, []
            for entry in log:
                address, value = entry[1:].split("=")
                a = int(address, 16)
                if entry[0] in "io":
                    cru.append([a, int(value.split("/")[0], 16) & 1, "r" if entry[0] == "i" else "w"])
                elif entry[0] == "w":
                    last[a] = int(value, 16)
                elif a not in last:
                    first[a] = int(value, 16)
            if min([*first, *last]) < 0x40:
                sys.exit(f"{name} read below >0040: an interrupt, or the case ran away")
            opcode = first[int(pc, 16)]
            j = {"name": f"{opcode:04X} {name.split(':')[1]}",
                 "initial": {"wp": int(wp, 16), "pc": int(pc, 16), "st": int(st, 16),
                             "ram": ram(first)},
                 "final": {"wp": int(wp2, 16), "pc": int(pc2, 16), "st": int(st2, 16),
                           "ram": ram(last)}}
            if cru:
                j["cru"] = cru
            files.setdefault(name.split(":")[0], []).append(j)
        if results.readline().strip() != "END":
            sys.exit("the recorder did not finish")
    write(files, out)


def write(files, out):
    out.mkdir(parents=True, exist_ok=True)
    for name, cases in files.items():
        with open(out / f"{name}.json", "w", encoding="ascii", newline="\n") as f:
            f.write("[\n" + ",\n".join(json.dumps(c, separators=(",", ":")) for c in cases) + "\n]\n")


def sample(full, per_opcode, out):
    files = {}
    for path in sorted(full.glob("*.json")):
        files[path.stem] = json.loads(path.read_text(encoding="ascii"))[:per_opcode]
    if len(files) != len(NAMES):
        sys.exit(f"{full} holds {len(files)} instructions, not {len(NAMES)}")
    write(files, out)
    return sum(map(len, files.values()))


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    p.add_argument("--mame")
    p.add_argument("--rompath")
    p.add_argument("--sample", type=Path)
    p.add_argument("--out", type=Path)
    p.add_argument("--cases", type=int)
    p.add_argument("--seed", type=int, default=1)
    p.add_argument("--timeout", type=int, default=900, help="seconds for MAME")
    a = p.parse_args()
    repo = Path(__file__).resolve().parents[2]
    if a.sample:
        out = a.out or repo / "src/test/resources/tms9900-vectors"
        print(sample(a.sample, a.cases or 32, out), "cases in", out)
        return
    if not (a.mame and a.rompath):
        p.error("--mame and --rompath are needed to record")
    out = a.out or repo / "build/tms9900-vectors"
    with tempfile.TemporaryDirectory() as work:
        source, result = Path(work, "cases.txt"), Path(work, "log.txt")
        count = generate(source, a.cases or 1500, a.seed)
        record(a.mame, a.rompath, source, result, work, a.timeout)
        convert(source, result, out)
    print(count, "cases of", len(NAMES), "instructions in", out)


if __name__ == "__main__":
    main()
