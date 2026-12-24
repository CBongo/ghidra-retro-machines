#!/usr/bin/env python3
"""Independent GPL decoder: follows the code of a TI-99/4A GROM image (bead grm-1.12.6).

Usage: gpl_walk.py [--list] <image.g> [base-hex]

The formats were read from the interpreter in the console ROM (>0060-0900 and its tables at >0BFE and
>0C36). Starts at the entries of each >AA header, follows B, BR, BS, CALL and CASE, and reports the
opcodes, bytes covered, overlaps and illegal opcodes. For checking the SLEIGH module against.
"""
import sys
from collections import Counter

NONE = {0: "RTN", 1: "RTNC", 3: "SCAN", 9: "H", 10: "GT", 11: "EXIT", 12: "CARRY", 13: "OVF", 0x10: "CONT",
        0x11: "EXEC", 0x12: "RTNB", 0x13: "RTGR"}
BYTE = {2: "RAND", 4: "BACK", 7: "ALL", 0xE: "PARSE", 0xF: "XML"}
ONE = "ABS NEG INV CLR FETCH CASE PUSH CZ INC DEC INCT DECT".split()
TWO = "ADD SUB MUL DIV AND OR XOR ST EX CH CHE CGT CGE CEQ CLOG SRA SLL SRL SRC COINC ? I/O SWGR ?".split()
STOP = {"RTN", "RTNC", "EXIT", "B", "CONT", "RTNB"}


class Bad(Exception):
    pass


class Decoder:
    def __init__(self, data, base):
        self.data, self.base = data, base

    def byte(self):
        i = self.pc - self.base
        if not 0 <= i < len(self.data):
            raise Bad(f"outside the image at >{self.pc:04X}")
        self.pc += 1
        return self.data[i]

    def word(self):
        return self.byte() << 8 | self.byte()

    def operand(self):
        b = self.byte()
        if b < 0x80:
            return f"@>{0x8300 + b:04X}"
        w = b << 8 | self.byte()
        a = w & 0xFFF
        if a >= 0xF00:
            a = (a & 0xFF) << 8 | self.byte()
        index = f"(@>{0x8300 + self.byte():04X})" if w & 0x4000 else ""
        space, star = "V" if w & 0x2000 else "", "*" if w & 0x1000 else ""
        shown = a if space and not star else 0x8300 + a & 0xFFFF
        return f"{space}{star}@>{shown:04X}{index}"

    def fmt(self):
        depth, out = 0, []
        while True:
            op = self.byte()
            kind, n = op >> 5, (op & 31) + 1
            if kind < 2:
                self.pc += n
                out.append(f"{'HV'[kind]}TEXT {n}")
            elif kind < 4:
                out.append(f"{'HV'[kind - 2]}CHAR {n},>{self.byte():02X}")
            elif kind < 6:
                out.append(f"{('COL+', 'ROW+')[kind - 4]} {n}")
            elif kind == 6:
                depth += 1
                out.append(f"FOR {n}")
            elif op < 0xFB:
                out.append(f"HSTR {n},{self.operand()}")
            elif op == 0xFB:
                if not depth:
                    return "FMT " + "; ".join([*out, "FEND"])
                depth -= 1
                out.append(f"FEND >{self.word():04X}")
            elif op == 0xFD:
                out.append(f"BIAS {self.operand()}")
            else:
                out.append(f"{ {0xFC: 'BIAS', 0xFE: 'ROW', 0xFF: 'COL'}[op]} >{self.byte():02X}")

    def move(self, op):
        count = f">{self.word():04X}" if op & 1 else self.operand()
        if op & 0x10:
            dest = ("REG " if op & 8 else "") + self.operand()
        else:
            dest = f"G@>{self.word():04X}" + (f"(@>{0x8300 + self.byte():04X})" if op & 8 else "")
        if op & 4:
            source = self.operand()
        else:
            source = f"G@>{self.word():04X}" + (f"(@>{0x8300 + self.byte():04X})" if op & 2 else "")
        return f"MOVE {count},{source},{dest}"

    def at(self, pc):
        """Returns (mnemonic, text, next pc, targets)."""
        self.pc = pc
        op = self.byte()
        if op >= 0xA0:
            name = TWO[op - 0xA0 >> 2]
            if name == "?":
                raise Bad(f"illegal opcode >{op:02X} at >{pc:04X}")
            d = "D" if op & 1 else ""
            dest = self.operand()
            source = self.operand() if not op & 2 else f">{self.word() if d else self.byte():X}"
            more = f",>{self.byte():02X},>{self.word():04X}" if name == "COINC" else ""
            return name, f"{d}{name} {dest},{source}{more}", self.pc, []
        if op >= 0x80:
            if op >= 0x98:
                raise Bad(f"illegal opcode >{op:02X} at >{pc:04X}")
            name = ONE[op - 0x80 >> 1]
            text = f"{'D' if op & 1 else ''}{name} {self.operand()}"
            targets = []
            if name == "CASE":
                a = self.pc
                while a - self.base < len(self.data) and self.data[a - self.base] >> 5 == 2:
                    targets.append(a)
                    a += 2
            return name, text, self.pc, targets
        if op >= 0x40:
            to = pc & 0xE000 | (op & 0x1F) << 8 | self.byte()
            name = "BS" if op >= 0x60 else "BR"
            return name, f"{name} >{to:04X}", self.pc, [to]
        if op >= 0x20:
            return "MOVE", self.move(op), self.pc, []
        if op in (5, 6):
            to = self.word()
            name = "B" if op == 5 else "CALL"
            return name, f"{name} >{to:04X}", self.pc, [to]
        if op == 8:
            return "FMT", self.fmt(), self.pc, []
        if op in BYTE:
            return BYTE[op], f"{BYTE[op]} >{self.byte():02X}", self.pc, []
        if op in NONE:
            return NONE[op], NONE[op], self.pc, []
        raise Bad(f"illegal opcode >{op:02X} at >{pc:04X}")


def entries(d):
    for chip in range(d.base, d.base + len(d.data), 0x2000):
        i = chip - d.base
        if d.data[i] != 0xAA:
            continue
        for slot in (4, 6, 8, 10):
            a = d.data[i + slot] << 8 | d.data[i + slot + 1]
            for _ in range(64):
                k = a - d.base
                if not a or not 0 <= k < len(d.data) - 4:
                    break
                yield d.data[k + 2] << 8 | d.data[k + 3]
                a = d.data[k] << 8 | d.data[k + 1]


def main():
    args = [a for a in sys.argv[1:] if a != "--list"]
    if not args:
        sys.exit(__doc__)
    with open(args[0], "rb") as f:
        d = Decoder(f.read(), int(args[1], 16) if len(args) > 1 else 0x6000)
    todo, seen, bad, origin = list(entries(d)), {}, [], {}
    starts = len(todo)
    while todo:
        pc = todo.pop()
        if pc in seen or not d.base <= pc < d.base + len(d.data):
            continue
        try:
            name, text, following, targets = d.at(pc)
        except Bad as e:
            bad.append(f"{e}, reached from >{origin.get(pc, 0):04X}")
            continue
        seen[pc] = (name, text, following)
        for t in [*targets, *([] if name in STOP else [following])]:
            origin.setdefault(t, pc)
            todo.append(t)
    inside = {a for pc, (_, _, end) in seen.items() for a in range(pc + 1, end)}
    overlaps = sorted(pc for pc in seen if pc in inside)
    covered = len(inside | set(seen))
    print(f"{args[0].rsplit('/', 1)[-1]}: {starts} entries, {len(seen)} instructions, {covered} of "
          f"{len(d.data)} bytes, {len(bad)} illegal, {len(overlaps)} overlaps")
    print("  " + " ".join(f"{k}:{v}" for k, v in Counter(v[0] for v in seen.values()).most_common()))
    for b in bad[:12]:
        print("  " + b)
    for o in overlaps[:12]:
        print(f"  overlap >{o:04X} {seen[o][1]}, from >{origin.get(o, 0):04X}")
    if "--list" in sys.argv:
        for pc in sorted(seen):
            print(f"{pc:04X}  {seen[pc][1]}")


if __name__ == "__main__":
    main()
