#!/usr/bin/env python3
"""TMS9900 disassembler for a raw ROM image (bead grm-1.12.6).

Usage: dis9900.py <image> <base-hex> <start-hex> <end-hex> [start end ...]

Linear, no flow: for reading a known routine such as the GPL interpreter in the TI-99/4A console ROM
without a Ghidra import. Words that are no instruction print as DATA.
"""
import sys

TWO = {4: "SZC", 5: "SZCB", 6: "S", 7: "SB", 8: "C", 9: "CB", 10: "A", 11: "AB", 12: "MOV", 13: "MOVB",
       14: "SOC", 15: "SOCB"}
ONE = "BLWP B X CLR NEG INV INC INCT DEC DECT BL SWPB SETO ABS".split()
JUMP = "JMP JLT JLE JEQ JHE JGT JNE JNC JOC JNO JL JH JOP SBO SBZ TB".split()
THREE = {8: "COC", 9: "CZC", 10: "XOR", 11: "XOP", 12: "LDCR", 13: "STCR", 14: "MPY", 15: "DIV"}


def decode(word, pc):
    """Returns (text, next pc). word(address) gives a word."""
    op = word(pc)
    pc += 2

    def operand(bits):
        nonlocal pc
        mode, r = bits >> 4 & 3, bits & 15
        if mode == 2:
            a = word(pc)
            pc += 2
            return f"@>{a:04X}" + (f"(R{r})" if r else "")
        return (f"R{r}", f"*R{r}", "", f"*R{r}+")[mode]

    if op >= 0x4000:
        s = operand(op)
        return f"{TWO[op >> 12]} {s},{operand(op >> 6)}", pc
    if op >= 0x2000:
        k, field = op >> 10, op >> 6 & 15
        s = operand(op)
        return f"{THREE[k]} {s},{'' if k in (11, 12, 13) else 'R'}{field}", pc
    if op >= 0x1000:
        k, d = op >> 8 & 15, (op & 0xFF) - (op & 0x80) * 2
        return (f"{JUMP[k]} {d}" if k >= 13 else f"{JUMP[k]} >{pc + 2 * d:04X}"), pc
    if 0x0800 <= op < 0x0C00:
        return f"{('SRA', 'SRL', 'SLA', 'SRC')[op >> 8 & 3]} R{op & 15},{op >> 4 & 15}", pc
    if 0x0400 <= op < 0x0780:
        return f"{ONE[op >> 6 & 15]} {operand(op)}", pc
    if op & 0xFFF0 in (0x200, 0x220, 0x240, 0x260, 0x280):
        v = word(pc)
        return f"{('LI', 'AI', 'ANDI', 'ORI', 'CI')[(op - 0x200) >> 5]} R{op & 15},>{v:04X}", pc + 2
    if op & 0xFFF0 in (0x2A0, 0x2C0):
        return f"{'STWP' if op < 0x2C0 else 'STST'} R{op & 15}", pc
    if op in (0x2E0, 0x300):
        return f"{'LWPI' if op == 0x2E0 else 'LIMI'} >{word(pc):04X}", pc + 2
    if op == 0x380:
        return "RTWP", pc
    return f"DATA >{op:04X}", pc


def main():
    if len(sys.argv) < 5:
        sys.exit(__doc__)
    with open(sys.argv[1], "rb") as f:
        data = f.read()
    base = int(sys.argv[2], 16)

    def word(a):
        i = a - base
        return data[i] << 8 | data[i + 1] if 0 <= i < len(data) - 1 else 0

    spans = [int(a, 16) for a in sys.argv[3:]]
    for start, end in zip(spans[::2], spans[1::2], strict=False):
        pc = start
        while pc < end:
            text, following = decode(word, pc)
            print(f"{pc:04X}  {text}")
            pc = following
        print()


if __name__ == "__main__":
    main()
