"""Corpus scan for the CALLER-SET-POINTER far-call entry (bead grm-gipk.40).

Dragon Power's GxROM $FFE8 is `STA shadow / JSR helper / JMP (P)`, where the helper reads the shadow
and writes the bank register; FarCallCallerPointer resolves it while treating A as the bank
NUMBER without proving that the shadow encodes the bank. grm-gipk.40 is to be done only once a
second title shows this shape, and this scan is how to check for one.

A hit needs all of:
  * the bytes `85 sh 20 lo hi 6c p 00`, with sh not one of the pointer's own cells (p, p+1),
    which rules out plain pointer setup;
  * a helper at hi:lo (the fixed last 16K bank when >= $C000, else the hit's own 16K bank) that is
    a straight-line run to RTS (no branch, jump or call, at most 24 instructions);
  * a read of `sh` in that helper (zp or abs) and a store into $8000-$FFFF (a mapper write).
Hits print one line each, with the helper's disassembly. It checks bytes only and knows nothing
about the mapper, so read each hit before relying on it.

USAGE (from the repo root; ROM dirs come from $GRM_ROM_DIR)
    python -I tools/recon/farcall_shadow_scan.py            # every .nes image in the dirs
    python -I tools/recon/farcall_shadow_scan.py --file a.nes b.nes
"""
import argparse
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import rom6502  # noqa: E402  (path set up just above)
from rom6502 import romlib  # noqa: E402

PAT = re.compile(b'(?=\x85(.)\x20(.)(.)\x6c(.)\x00)', re.DOTALL)
STORES = {'STA', 'STX', 'STY'}


def helper_offset(prg, hit_off, addr):
    """PRG offset of CPU address addr, as seen from code at hit_off (None if not in ROM)."""
    if addr >= 0xc000:
        return len(prg) - 0x4000 + (addr - 0xc000)
    if addr >= 0x8000:
        return (hit_off // 0x4000) * 0x4000 + (addr - 0x8000) % 0x4000
    return None


def check_helper(prg, off, shadow):
    """(reads shadow, writes ROM space, listing) for a straight-line helper, or None."""
    reads = writes = False
    lines = []
    for _ in range(24):
        ins = rom6502.decode(prg, off)
        if ins is None:
            return None
        mn, mode = ins[0], ins[1]
        val = rom6502.operand(ins)
        lines.append('%s %s' % (mn, '' if val is None else '$%x' % val))
        if mn in ('LDA', 'LDX', 'LDY', 'ORA', 'AND', 'ADC') and mode in ('zp', 'abs') and val == shadow:
            reads = True
        if mn in STORES and val is not None and val >= 0x8000 and ins[2] == 3:
            writes = True
        if mn == 'RTS':
            return reads, writes, ' ; '.join(lines)
        if mn in rom6502.TERM or mn.startswith('B') and mode == 'rel' or mn == 'JSR':
            return None
        off += ins[2]
    return None


def scan(path):
    r = romlib.parse_ines(path)
    if r is None:
        return []
    prg = r[1]
    out = []
    for m in PAT.finditer(prg):
        sh, lo, hi, p = (b[0] for b in m.groups())
        if sh in (p, (p + 1) & 0xff):
            continue
        h = helper_offset(prg, m.start(), hi << 8 | lo)
        if h is None:
            continue
        res = check_helper(prg, h, sh)
        if res is None or not (res[0] and res[1]):
            continue
        o = m.start()
        if o >= len(prg) - 0x4000:  # the fixed last bank, at $C000
            cpu = '%04x' % romlib.cpu_of(len(prg), o)
        else:
            cpu = '%02x:%04x' % (o // 0x4000, 0x8000 + o % 0x4000)
        out.append('%s\t%s\tshadow=$%02x ptr=$%02x helper=$%02x%02x\t%s' % (
            os.path.basename(path), cpu, sh, p, hi, lo, res[2]))
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    ap.add_argument('--file', nargs='+', help='scan these images instead of the $GRM_ROM_DIR corpus')
    a = ap.parse_args()
    paths = a.file or list(romlib.rom_files("GRM_ROM_DIR", (".nes",)))
    n = 0
    for path in paths:
        for line in scan(path):
            print(line)
            n += 1
    print('# %d hits in %d images' % (n, len(paths)))


if __name__ == '__main__':
    main()
