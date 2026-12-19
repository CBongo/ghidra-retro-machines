#!/usr/bin/env python3
"""bankwarn_defuse.py -- def-use classifier for unresolved bank-store warnings (NES, 6502).

Written for bead grm-2a2a.10.  The owner's hand def-use passes (grm-8iy.5, grm-hum, grm-nqxt,
grm-2pie, grm-hb6.12) all produced the same table by hand: one line per "Bank state becomes
unknown here" warning, giving WHERE the unresolved bank value comes from.  This tool produces it.

For every such warning it looks at the 6502 bytes at the site and walks the straight-line chain
back (rom6502.chain_back, stopping at calls/branches) to what last defined the value:

  imm       LDA #n before the store                (should have resolved: look for a bug)
  table     LDA tbl,X / (zp),Y                     (bank from a table: needs the index)
  cell      LDA $zp / $abs; the cell's direct writers are censused one level further
            (all-imm = a bank-request cell; mixed = shadow/deferred idioms A/B/D)
  transfer  TXA / TYA (follows the register one more step is NOT done; shown as-is)
  pull      PLA (stack save/restore; see docs/bank-source-idioms.md class B)
  computed  AND/ORA/ASL... over another source
  unknown   no defining instruction in the straight-line chain (value flows in from a caller)

Two warning shapes are handled (matched on the warning text):
  * "mechanism write with a genuinely undeterminable value": the site IS the store; the value
    register is the stored one.
  * "call to bank-switch helper FUN_xxxx ...": the site is the JSR; A, X and Y are each traced and
    the nearest definition listed; the helper's own diagnosis (takes NO INBOUND ARGUMENT / latched
    value / argument not recovered) is kept as the detail prefix.
Other warnings are skipped and counted.

usage (ROM = .nes path, or `--find ROW-ID` for a pinned row, resolved from $GRM_ROM_DIR):
  python -I tools/recon/bankwarn_defuse.py --find cv2                # warnings from expected/cv2.dump
  python -I tools/recon/bankwarn_defuse.py --find cv2 --dump F.dump  # or from any dump/log with
                                                                     # `... sample.warn ADDR [..] text` lines
  python -I tools/recon/bankwarn_defuse.py ROM.nes --addr c143,bk3:a1b2   # no dump: classify these sites
                                                                     # as mechanism-write sites
  --summary   only the per-class counts

Output columns: addr  class  detail.  Addresses >= $c000 are the fixed last bank; a switchable
address needs `bkN:addr` (the golden's bare address does not say which bank, so those rows print
class `bank?`).

Limits (recon, not proof): the same as cellxref.py -- a decode chain of <= 24 bytes validated only
by resyncing, no flow across branches/calls, absolute cells matched exactly (no mirrors), indexed
writers not followed.  A `cell` row says who writes the cell, not whether the value is live bank.
"""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cellxref  # noqa: E402
import rom6502  # noqa: E402

WARN = re.compile(r'sample\.warn\s+(\S+)\s+\[[^\]]*\]\s+(Bank state becomes unknown here:.*)')
ZP_W = {0x85: 'A', 0x86: 'X', 0x84: 'Y'}
CHAIN = 24


def parse_dump(path):
    out = []
    skipped = 0
    with open(path, encoding='utf-8', errors='replace') as f:
        for line in f:
            if 'sample.warn' not in line:
                continue
            m = WARN.search(line)
            if m:
                out.append((m.group(1), m.group(2)))
            else:
                skipped += 1
    return out, skipped


def locate(prg, addr):
    """`c143` / `bk3:a1b2` -> PRG offset, or None when the bank cannot be told."""
    n = len(prg)
    bank = None
    if ':' in addr:
        b, addr = addr.split(':')
        bank = int(b.lower().replace('bk', ''))
    a = int(addr, 16)
    if bank is None:
        if a < 0xC000:
            return None
        return n - 0x4000 + (a - 0xC000)
    return bank * 0x4000 + (a & 0x3FFF)


def cell_census(prg, cell):
    """Direct writers of `cell` (zp or abs), grouped by value-source kind: {kind: count}, total."""
    kinds = {}
    for i in range(len(prg) - 2):
        op = prg[i]
        zp = cell < 256 and prg[i + 1] == cell and op in (0x85, 0x86, 0x84)
        ab = op in (0x8D, 0x8E, 0x8C) and prg[i + 1] == (cell & 255) and prg[i + 2] == cell >> 8
        if not (zp or ab):
            continue
        chain = rom6502.chain_back(prg, i, CHAIN, max(0, i - CHAIN))
        if not chain:
            continue
        reg = cellxref.STORES[rom6502.decode(prg, i)[0]]
        kind, _ = cellxref.value_source(prg, chain, reg)
        kinds[kind] = kinds.get(kind, 0) + 1
    return kinds


def describe(prg, kind, src, chain, reg):
    """Class + detail for one traced register."""
    if kind == 'load':
        ins = chain_ins(chain, src)
        cell = rom6502.operand(ins) if ins and ins[1] in ('zp', 'abs') else None
        if cell is not None:
            census = cell_census(prg, cell)
            tot = sum(census.values())
            mix = ', '.join('%d %s' % (v, k) for k, v in sorted(census.items(), key=lambda kv: -kv[1]))
            return 'cell', '%s <- %s; $%02x has %d direct writer(s)%s' % (
                reg, src, cell, tot, (': ' + mix) if mix else '')
    return kind, '%s <- %s' % (reg, src)


def chain_ins(chain, src):
    """The decoded instruction in `chain` whose text starts the value_source text `src`."""
    head = src.split(' ; ')[0]
    for _o, ins in reversed(chain):
        if rom6502.fmt_ins(ins, 0x8000) == head:
            return ins
    return None


def classify(prg, off, text):
    n = len(prg)
    ins = rom6502.decode(prg, off)
    if ins is None:
        return 'unknown', 'no instruction decodes at the site'
    chain = rom6502.chain_back(prg, off, CHAIN, max(0, off - CHAIN))
    if text is None or 'mechanism write' in text:
        if ins[0] not in cellxref.STORES:
            return 'unknown', 'site is %s, not a store' % rom6502.fmt_ins(ins, cellxref.cpu(off, n))
        k, s = cellxref.value_source(prg, chain, cellxref.STORES[ins[0]])
        return describe(prg, k, s, chain, cellxref.STORES[ins[0]])
    m = re.search(r'helper (FUN_[0-9a-f]+)[ ,]+(.*)', text)
    why = ''
    if m:
        why = ('NO INBOUND ARG' if 'NO INBOUND' in text else 'latched value' if 'latched' in text
               else 'arg unrecovered')
    if ins[0] not in ('JSR', 'JMP'):
        return 'unknown', '%s: site is %s, not a JSR/JMP' % (why, rom6502.fmt_ins(ins, cellxref.cpu(off, n)))
    best = None
    parts = []
    for reg in 'AXY':
        k, s = cellxref.value_source(prg, chain, reg)
        if k == 'unknown':
            continue
        d = describe(prg, k, s, chain, reg)
        parts.append('%s=%s' % (reg, d[0]))
        if best is None:
            best = d
    if best is None:
        return 'unknown', '%s: no A/X/Y definition in the straight-line chain before %s' % (
            why, m.group(1) if m else 'the call')
    return best[0], '%s: %s [%s]' % (why, best[1], ' '.join(parts))


def main():
    a = sys.argv[1:]
    if not a:
        sys.exit(__doc__)
    summary = '--summary' in a
    a = [x for x in a if x != '--summary']
    dump = addrs = row = None
    path = None
    while a:
        x = a.pop(0)
        if x == '--find':
            row = a.pop(0)
            path = rom6502.find_rom(row)
        elif x == '--dump':
            dump = a.pop(0)
        elif x == '--addr':
            addrs = a.pop(0).split(',')
        else:
            path = x
    if path is None:
        sys.exit(__doc__)
    r = rom6502.parse_ines(path)
    if r is None:
        sys.exit('not an iNES file: ' + path)
    prg = r[1]
    if addrs:
        sites, skipped = [(x, None) for x in addrs], 0
    else:
        if dump is None:
            if row is None:
                sys.exit('need --dump or --addr when ROM is given by path')
            dump = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'banktest',
                                'realrom', 'expected', row + '.dump')
        sites, skipped = parse_dump(dump)
    rows = []
    for addr, text in sites:
        off = locate(prg, addr)
        if off is None:
            rows.append((addr, 'bank?', 'bare switchable-window address; rerun with bkN:addr'))
            continue
        rows.append((addr,) + classify(prg, off, text))
    counts = {}
    for _, c, _d in rows:
        counts[c] = counts.get(c, 0) + 1
    if not summary:
        for addr, c, d in rows:
            print('%-8s %-9s %s' % (addr, c, d))
    print('# %d site(s): %s%s' % (len(rows), ', '.join('%d %s' % (v, k) for k, v in sorted(
        counts.items(), key=lambda kv: -kv[1])), '; %d non-bank warning(s) skipped' % skipped
        if skipped else ''))


if __name__ == '__main__':
    main()
