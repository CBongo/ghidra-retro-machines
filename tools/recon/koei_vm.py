"""Find the bytecode interpreter of Koei's NES games, and compare its opcodes with those of rtk2.

Usage (from the repo root):
  koei_vm.py [<rom.nes>|<folder> ...]     default: the folders in GRM_ROM_DIR, depth 1

Koei compiled C to bytecode for one virtual machine (bead grm-m36q.27, language data/languages/
koeivm.slaspec). A game has it when the routine that starts a bytecode routine is there. For each
image this prints where that is, the opcode table, and the opcodes whose handler is not the same
as in Romance of the Three Kingdoms II: both are walked in step, through jumps and calls, and only
the addresses in ROM may differ. Page B7 (32-bit operations) is compared the same way. The cells in
the zero page may all be higher by the same number, and the interpreter may be in a bank: Win, Lose
or Draw has both (bead grm-m36q.31). What differs there is only how: a multiplication without the
MMC5, other cells for the signs of a division, and cells whose number is an immediate operand.

Images with the same PRG bytes are shown once. The first argument need not be rtk2: it is found
among the images by its table.
"""
import hashlib
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import rom6502  # noqa: E402

ENTRY = re.compile(rb'\x68\x85.\x68\x85.\x68\x85(.)\x68\x85.\xa0\x07\x38\xa5.\xe9\x09', re.S)
FETCH = re.compile(rb'\xb1(.)\xe6\1\xd0\x02\xe6.\xaa\xbd(..)\x85.\xbd(..)\x85.\x6c', re.S)
PAGE = re.compile(rb'\x0a\xaa\xbd(..)\x85.\xbd(..)\x85.\xa9.\x48\xa9.\x48\x6c.\x00', re.S)
LIMIT = 4000


class Game:
    def __init__(self, name, prg):
        self.name, self.prg = name, prg
        m = ENTRY.search(prg)
        self.ok = m is not None
        if not self.ok:
            return
        # the last 16K are at C000; an interpreter in another bank is taken to be at 8000
        self.low = 0xC000 if m.start() >= len(prg) - 0x4000 else 0x8000
        self.bank = m.start() // 0x4000
        self.base = self.bank * 0x4000 - self.low
        self.entry = m.start() - self.base
        self.cells = m[1][0]  # its first cell in the zero page
        f = FETCH.search(prg, m.start())
        self.fetch = f.start() - self.base
        self.lo, self.hi = (int.from_bytes(f[n], 'little') for n in (2, 3))
        p = PAGE.search(prg, m.start())
        self.page = int.from_bytes(p[1], 'little') if p else None

    def at(self, a):
        return self.prg[a + self.base]

    def handler(self, op):
        return self.at(self.lo + op) | self.at(self.hi + op) << 8

    def long(self, n):
        return self.at(self.page + 2 * n) | self.at(self.page + 2 * n + 1) << 8


def first_difference(g, a, h, b):
    """Where the code at a in game g and b in game h stop being the same, or None."""
    work, seen = [(a, b)], {g.fetch: h.fetch, g.fetch - 2: h.fetch - 2}
    while work and len(seen) < LIMIT:
        a, b = work.pop()
        while a not in seen:
            seen[a] = b
            if not (g.low <= a < g.low + 0x4000 and h.low <= b < h.low + 0x4000):
                return None if a == b else (a, b)
            i, k = (rom6502.decode(x.prg, y + x.base) for x, y in ((g, a), (h, b)))
            if i is None or k is None or i[:3] != k[:3]:
                return None if i is None and k is None else (a, b)
            name, mode, size, arg = i
            if mode == 'abs' and name in ('JMP', 'JSR'):
                work.append(tuple(int.from_bytes(x[3], 'little') for x in (i, k)))
            elif mode not in ('imm', 'rel') and arg and not any(arg[1:]) and not any(k[3][1:]):
                if arg[0] - g.cells != k[3][0] - h.cells:  # not the same cell of the zero page
                    return a, b
            elif arg != k[3]:
                rom = len(arg) == 2 and arg[1] >= g.low >> 8 and k[3][1] >= h.low >> 8
                pushed = mode == 'imm' and g.at(a + 2) == 0x48  # a return address
                if not rom and not pushed:
                    return a, b
            elif mode == 'rel':
                to = arg[0] - 256 * (arg[0] > 127) + 2
                work.append((a + to, b + to))
            if name in rom6502.TERM:
                break
            a, b = a + size, b + size
    return None


def images(args):
    for path in args:
        names = sorted(os.listdir(path)) if os.path.isdir(path) else [path]
        for n in names:
            if n.lower().endswith('.nes'):
                with open(os.path.join(path, n), 'rb') as f:
                    b = f.read()
                if b[:4] != b'NES\x1a':
                    continue
                start = 16 + 512 * (b[6] >> 2 & 1)
                yield os.path.basename(n), b[start:start + b[4] * 16384]


def main():
    args = sys.argv[1:]
    if args[:1] in (['-h'], ['--help']):
        sys.exit(__doc__)
    if not args:
        v = os.environ.get('GRM_ROM_DIR', '')
        args = [d.strip() for d in (v.split(';') if ';' in v else v.split()) if os.path.isdir(d.strip())]
    games, seen = [], set()
    for name, prg in images(args):
        digest = hashlib.sha256(prg).digest()
        if digest not in seen:
            seen.add(digest)
            g = Game(name, prg)
            if g.ok:
                games.append(g)
    print(f'{len(seen)} different images, {len(games)} with the interpreter')
    ref = next((g for g in games if (g.entry, g.lo) == (0xE4D1, 0xECE6)), None)
    for g in games:
        page = f'{g.page:04x}' if g.page else 'none'
        print(f'\n{g.name}\n  entry {g.entry:04x}, opcode table {g.lo:04x}/{g.hi:04x}, page B7 {page}'
              f', bank {g.bank}, cells from {g.cells:02x}')
        if ref is None or g is ref:
            continue
        for what, n, get in (('opcodes', range(256), Game.handler), ('page B7', range(1, 0x30), Game.long)):
            if what == 'page B7' and not (g.page and ref.page):
                continue
            bad = [(x, d) for x in n if (d := first_difference(ref, get(ref, x), g, get(g, x)))]
            print(f'  {what} that differ: {len(bad)}', *(f'{x:02x} (at {a:04x}, here {b:04x})' for x, (a, b) in bad[:24]))


if __name__ == '__main__':
    main()
