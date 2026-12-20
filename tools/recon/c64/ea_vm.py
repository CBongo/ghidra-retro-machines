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
import re
import sys

OPS = {0x00: ("JMP", 2), 0x01: ("AND#", 1), 0x02: ("JSR", 2), 0x03: ("JSRML", 2), 0x04: ("LD#", 1),
       0x05: ("LD", 2), 0x06: ("BEQ", 2), 0x07: ("ST", 2), 0x08: ("SBC#", 1), 0x09: ("JMPML", 2),
       0x0A: ("RTS", 0), 0x0B: ("LD,idx", 2), 0x0C: ("ASL", 0), 0x0D: ("INC", 2), 0x0E: ("ADC", 2),
       0x0F: ("EOR2C", 0), 0x10: ("BNE", 2), 0x11: ("SBC", 2), 0x12: ("BPL", 2), 0x13: ("SETXY", 2)}
ADDR_XOR = 0x292D
IMM_XOR = 0x6B
# The ACS loader's dispatch table (handler offsets from its base, by op).  Another build of the
# loader (Seven Cities of Gold) permutes the ops; matching its table against this one by offset
# recovers which op is which, since the handler bodies keep their layout.
REF_TABLE = (0x00, 0x3C, 0x92, 0x3F, 0x67, 0x75, 0x5D, 0xB5, 0xC6, 0x57, 0xAA, 0x81, 0xC1, 0xDB,
             0xDE, 0xE1, 0xE4, 0xE7, 0xEA, 0xED)
FETCH = re.compile(rb"\xB1\x26\x49(.)\xC8\xD0\x02\xE6\x27\x85\x22\xB1\x26\xC8\xD0\x02\xE6\x27\x49(.)\x85\x23", re.S)
DISPATCH = re.compile(rb"\xBD(..)\x18\x69(.)\x8D..\xA9(.)\x69\x00", re.S)


def params(prg):
    """(ops, addr_xor, imm_xor) read from the loader itself; ACS's where a pattern is not found."""
    base = prg[0] | prg[1] << 8
    mem = bytes(prg[2:])
    ops, axor, ixor = dict(OPS), ADDR_XOR, IMM_XOR
    m = FETCH.search(mem)
    if m:
        axor = m.group(1)[0] | m.group(2)[0] << 8
    d = DISPATCH.search(mem)
    if d:
        tab = (d.group(1)[0] | d.group(1)[1] << 8) - base
        hbase = d.group(3)[0] << 8 | d.group(2)[0]
        table = mem[tab:tab + len(REF_TABLE)]
        if sorted(table) == sorted(REF_TABLE):
            ops = {op: OPS[REF_TABLE.index(v)] for op, v in enumerate(table)}
        # The LD# handler's own EOR # is the immediate key.
        ld = hbase + table[[op for op, v in ops.items() if v[0] == "LD#"][0]] - base if ops else -1
        k = mem.find(b"\x49", ld, ld + 16) if ld >= 0 else -1
        if k >= 0:
            ixor = mem[k + 1]
    return ops, axor, ixor


def decode(prg, start, end):
    ops, addr_xor, imm_xor = params(prg)
    base = prg[0] | prg[1] << 8
    mem = prg[2:]
    pc = start
    while pc < end and pc - base < len(mem):
        op = mem[pc - base]
        if op not in ops:
            yield "%04X  %02X        ??" % (pc, op)
            pc += 1
            continue
        mn, n = ops[op]
        raw = mem[pc - base:pc - base + 1 + n]
        text = " ".join("%02X" % b for b in raw)
        if n == 0:
            yield "%04X  %-9s %s" % (pc, text, mn)
        elif n == 1:
            yield "%04X  %-9s %s $%02X" % (pc, text, mn, raw[1] ^ imm_xor)
        else:
            yield "%04X  %-9s %s $%04X" % (pc, text, mn, (raw[1] | raw[2] << 8) ^ addr_xor)
        pc += 1 + n


if __name__ == "__main__":
    if len(sys.argv) != 4:
        sys.exit(__doc__)
    o, a, i = params(open(sys.argv[1], "rb").read())
    print("; address XOR $%04X, immediate XOR $%02X, ops %s" % (a, i, " ".join(
        "%02X=%s" % (k, v[0]) for k, v in sorted(o.items()) if OPS.get(k) != v) or "as ACS"))
    for line in decode(open(sys.argv[1], "rb").read(), int(sys.argv[2], 16), int(sys.argv[3], 16)):
        print(line)
