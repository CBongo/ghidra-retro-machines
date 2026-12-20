"""Decode the threaded bytecode of the early EA C64 loader (EA2.PRG at $C000).  Bead grm-xmd8.

Usage:
  python -I tools/recon/c64/ea_vm.py <loader.prg> START END      decode START..END (hex) as bytecode

Pull the loader off a disk with `d64.py file <image.d64> 'EA"{9d}' <out.prg>`.  The loader runs most
of its logic as a small threaded interpreter; the op table is the owner's (game-music-extraction
c64/acs ldwork.txt).  Address operands are stored XOR $292D, immediates XOR $6B; this prints the
decoded value.  Bytes that are not an op print as `??` (the block may be native code: decode it
with dis_bin.py `prg` instead).  Blocks worth reading:
  $C47C-$C4D2  key setup (EaBootImage.runKeySetup interprets it): two rotating sums, ADC ($C004),
               the key stream pointed at $0800; a crack may replace the sums with loads of a
               literal key (Racing Destruction Set: LD $CA00 / LD $CA01)
  $C240-$C292  after the checksum: the JMP $C2EE operand is decremented by ($C004) then ($C005),
               which is the image's real entry (grm-z4va)
"""
import sys

OPS = {0x00: ("JMP", 2), 0x01: ("AND#", 1), 0x02: ("JSR", 2), 0x03: ("JSRML", 2), 0x04: ("LD#", 1),
       0x05: ("LD", 2), 0x06: ("BEQ", 2), 0x07: ("ST", 2), 0x08: ("SBC#", 1), 0x09: ("JMPML", 2),
       0x0A: ("RTS", 0), 0x0B: ("LD,idx", 2), 0x0C: ("ASL", 0), 0x0D: ("INC", 2), 0x0E: ("ADC", 2),
       0x0F: ("EOR2C", 0), 0x10: ("BNE", 2), 0x11: ("SBC", 2), 0x12: ("BPL", 2), 0x13: ("SETXY", 2)}
ADDR_XOR = 0x292D
IMM_XOR = 0x6B


def decode(prg, start, end):
    base = prg[0] | prg[1] << 8
    mem = prg[2:]
    pc = start
    while pc < end and pc - base < len(mem):
        op = mem[pc - base]
        if op not in OPS:
            yield "%04X  %02X        ??" % (pc, op)
            pc += 1
            continue
        mn, n = OPS[op]
        raw = mem[pc - base:pc - base + 1 + n]
        text = " ".join("%02X" % b for b in raw)
        if n == 0:
            yield "%04X  %-9s %s" % (pc, text, mn)
        elif n == 1:
            yield "%04X  %-9s %s $%02X" % (pc, text, mn, raw[1] ^ IMM_XOR)
        else:
            yield "%04X  %-9s %s $%04X" % (pc, text, mn, (raw[1] | raw[2] << 8) ^ ADDR_XOR)
        pc += 1 + n


if __name__ == "__main__":
    if len(sys.argv) != 4:
        sys.exit(__doc__)
    for line in decode(open(sys.argv[1], "rb").read(), int(sys.argv[2], 16), int(sys.argv[3], 16)):
        print(line)
