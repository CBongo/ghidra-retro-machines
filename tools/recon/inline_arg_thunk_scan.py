#!/usr/bin/env python3
"""Find NES inline-argument far-call thunks in a ROM's fixed (last 16 KiB) PRG bank.

Written for grm-m95 / grm-m95.1 (2026-12-20). The shape is a thunk that pops its return
address and reads its arguments from the bytes after the caller's JSR:

    PLA / STA zp / PLA / STA zp+1 / LDY #1 / LDA (zp),Y ...

dbz2 $D136 and dbz_saiyan $C9C2 read `.byte bank / .word target` that way, switch, call the
target through a pointer, restore and return to the stub's caller. For each match this prints
the pop site, a best-effort entry (the byte after the nearest preceding RTS/RTI/JMP within 16
bytes) and how many `JSR entry` sites the fixed bank holds.

Usage:
  inline_arg_thunk_scan.py <rom.nes> [<rom.nes> ...]
  inline_arg_thunk_scan.py --find <row-id> [<row-id> ...]   (resolve via the real-ROM manifests)

Byte-level only: a match is a lead to decode with tools/banktest/py/dis6502.py, not a verdict.
"""
import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'banktest', 'py'))

POP = re.compile(rb'\x68\x85(.)\x68\x85(.)\xa0\x01\xb1', re.S)


def scan(path):
    with open(path, 'rb') as f:
        d = f.read()
    prg = d[4] * 0x4000
    fixed = d[16 + prg - 0x4000:16 + prg]
    found = 0
    for m in POP.finditer(fixed):
        off = m.start()
        ent = 0xc000 + off
        for k in range(1, 17):
            if off - k >= 0 and fixed[off - k] in (0x60, 0x40, 0x4c):
                ent = 0xc000 + off - k + 1
                break
        sites = fixed.count(bytes([0x20, ent & 0xff, ent >> 8]))
        print('%s: pop at %04x entry~%04x JSR-sites=%d' % (os.path.basename(path), 0xc000 + off,
                                                          ent, sites))
        found += 1
    if not found:
        print('%s: no inline-argument thunk shape' % os.path.basename(path))


def main(argv):
    if not argv:
        print(__doc__)
        return 2
    paths = argv
    if argv[0] == '--find':
        import romlib  # sibling module in tools/banktest/py
        paths = [romlib.find_path(r) for r in argv[1:]]
    for p in paths:
        scan(p)
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
