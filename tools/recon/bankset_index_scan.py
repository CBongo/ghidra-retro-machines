#!/usr/bin/env python3
"""Corpus scan for BANK-SET INDEX sites (bead grm-mej.5): a RAM cell that selects a whole bank
register configuration through parallel ROM tables.

smb3's 94bb is the worked example:

    94bb: LDY $070a ; LDA $83d6,Y ; STA r6shadow ; LDA $83e9,Y ; STA r7shadow ; JMP $ffbf

A site is a straight-line run (at most 14 instructions, stopping at a branch, RTS, RTI, BRK or
after the first JMP/JSR) that starts with `LDX|LDY abs|zp` of an index cell, then holds TWO OR
MORE indexed loads (`LDA tbl,X|Y`, same index register, distinct table bases) each stored to a
cell that is a likely bank shadow (some `LD? cell` within four instructions of a store to
$5000 or above in the same image) or a mapper register; at least two stores must qualify. A
trailing JSR/JMP is printed as the bank-set helper. `LDA cell ; TAX|TAY` also starts a site.

Per site the scan reports: the index cell; each table base, with whether it lies in a FIXED or
SWITCHABLE window for the row's mapper (the window table below is a heuristic: MMC3 $C000+ is
fixed only in PRG mode 0); each store target; the helper; and the cell's writers in the same ROM
image: CONST (an `LDA|LDX|LDY #imm ; ST? cell` pair, counted per distinct value) and OTHER
(any other store to the cell). A site is RESOLVABLE (by a constant-index plus fixed-table design)
only if a table is FIXED and CONST > 0; the summary line counts those. Bytes only: it knows no
control flow, so CONST says nothing about dominance. Read each hit before relying on it.

USAGE (from the repo root; ROM dirs come from $GRM_ROM_DIR)
    python -I tools/recon/bankset_index_scan.py                # the pinned NES manifest rows
    python -I tools/recon/bankset_index_scan.py --all          # every .nes image in the dirs
    python -I tools/recon/bankset_index_scan.py --file a.nes b.nes
"""
import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import rom6502  # noqa: E402  (path set up just above)
from rom6502 import romlib  # noqa: E402

LOADS = {'LDX': 'X', 'LDY': 'Y'}
STORES = {'STA', 'STX', 'STY'}
STOP = {'RTS', 'RTI', 'BRK'}
MAXINS = 14


def fixed_window(mapper, addr):
    """True if addr's window is not bank-switched under the usual configuration of the mapper."""
    if mapper in (0, 3):
        return True
    if mapper in (7, 11, 34, 66, 79, 140, 144, 145, 146, 148, 232):
        return False                         # 32K switching
    if mapper in (4, 118, 119):
        return addr >= 0xC000                # $E000 fixed; $C000 fixed in PRG mode 0
    if mapper in (5, 19, 21, 22, 23, 24, 25, 26, 69, 85):
        return addr >= 0xE000
    return addr >= 0xC000                    # UxROM/MMC1-style: last 16K fixed


def cell_of(ins):
    return rom6502.operand(ins)


def find_sites(prg):
    """Yield (offset, index reg, cell, [(table, store target)], helper) for each candidate."""
    n = len(prg)
    for o in range(n):
        ins = rom6502.decode(prg, o)
        if ins is None:
            continue
        mn, mode = ins[0], ins[1]
        if mn in LOADS and mode in ('abs', 'zp'):
            reg, cell, i = LOADS[mn], cell_of(ins), o + ins[2]
        elif mn == 'LDA' and mode in ('abs', 'zp'):
            nxt = rom6502.decode(prg, o + ins[2])
            if nxt is None or nxt[0] not in ('TAX', 'TAY'):
                continue
            reg, cell, i = nxt[0][2], cell_of(ins), o + ins[2] + nxt[2]
        else:
            continue
        if cell is None or cell >= 0x8000:
            continue
        pairs, helper, pend = [], None, None
        for _ in range(MAXINS):
            nx = rom6502.decode(prg, i)
            if nx is None:
                break
            m, md = nx[0], nx[1]
            v = cell_of(nx)
            if m == 'LDA' and md == 'ab' + reg.lower():
                pend = v
            elif m == 'LDA':
                pend = None
            elif m in STORES and pend is not None and md in ('abs', 'zp') and m == 'STA':
                pairs.append((pend, v))
                pend = None
            elif m == 'JSR' or m == 'JMP':
                helper = v if md == 'abs' else None
                break
            elif m in STOP or md == 'rel':
                break
            elif m in ('LDX', 'LDY', 'TAX', 'TAY', 'INX', 'INY', 'DEX', 'DEY') and m[-1] == reg:
                break                                   # index clobbered
            i += nx[2]
        if len({t for t, _ in pairs}) >= 2:
            yield o, reg, cell, pairs, helper


def mapper_fed_cells(prg):
    """Cells whose value reaches a mapper-register store: `LD? cell` then, within four straight
    instructions, an absolute store to $5000 or above (the likely bank shadows, byte-level)."""
    fed = set()
    for o in range(len(prg)):
        ins = rom6502.decode(prg, o)
        if ins is None or ins[0] not in ('LDA', 'LDX', 'LDY') or ins[1] not in ('abs', 'zp'):
            continue
        i = o + ins[2]
        for _ in range(4):
            nx = rom6502.decode(prg, i)
            if nx is None or nx[0] in STOP or nx[1] == 'rel':
                break
            v = cell_of(nx)
            if nx[0] in STORES and nx[1] in ('abs', 'abx', 'aby') and v >= 0x5000:
                fed.add(cell_of(ins))
                break
            i += nx[2]
    return fed


def cell_writers(prg, cell):
    """(set of constants stored by LD?#imm;ST? cell, count of other stores to the cell)."""
    consts, other = set(), 0
    zp = cell < 0x100
    for o in range(len(prg)):
        ins = rom6502.decode(prg, o)
        if ins is None or ins[0] not in STORES or cell_of(ins) != cell:
            continue
        if ins[1] not in (('zp', 'abs') if zp else ('abs',)):
            continue
        # a preceding immediate load of the matching register, one instruction back
        got = None
        for back in (2, 3):
            p = rom6502.decode(prg, o - back)
            if p is not None and p[2] == back and p[1] == 'imm' and p[0] in ('LDA', 'LDX', 'LDY'):
                if p[0][2] == ins[0][2]:
                    got = p[3][0]
        if got is None:
            other += 1
        else:
            consts.add(got)
    return consts, other


def scan(path, label):
    r = romlib.parse_ines(path)
    if r is None:
        return [], 0
    mapper, prg = r
    out, resolvable = [], 0
    cache = {}
    fed = mapper_fed_cells(prg)
    for o, reg, cell, pairs, helper in find_sites(prg):
        pairs = [(t, st) for t, st in pairs if t >= 0x8000]     # ROM tables only
        if sum(1 for _, st in pairs if (st in fed and st >= 0x10) or st >= 0x5000) < 2:
            continue
        if cell not in cache:
            cache[cell] = cell_writers(prg, cell)
        consts, other = cache[cell]
        fx = [fixed_window(mapper, t) for t, _ in pairs]
        res = any(fx) and bool(consts)
        resolvable += res
        cpu = ('%04x' % romlib.cpu_of(len(prg), o)) if o >= len(prg) - 0x4000 else \
            '%02x:%04x' % (o // 0x4000, 0x8000 + o % 0x4000)
        tabs = ' '.join('$%04x%s->$%04x' % (t, 'F' if f else 'S', s) for (t, s), f in zip(pairs, fx, strict=True))
        out.append('%s\tm%d\t%s\tidx=%s$%04x\t%s\thelper=%s\tCONST=%s OTHER=%d%s' % (
            label, mapper, cpu, reg, cell, tabs,
            '-' if helper is None else '$%04x' % helper,
            ','.join('%02x' % c for c in sorted(consts)) or '-', other, '\tRESOLVABLE' if res else ''))
    return out, resolvable


def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    g = ap.add_mutually_exclusive_group()
    g.add_argument('--all', action='store_true', help='every .nes image in the $GRM_ROM_DIR dirs')
    g.add_argument('--file', nargs='+', help='scan these images')
    a = ap.parse_args()
    if a.file:
        items = [(p, os.path.basename(p)) for p in a.file]
    elif a.all:
        items = [(p, os.path.basename(p)) for p in romlib.rom_files('GRM_ROM_DIR', ('.nes',))]
    else:
        ids = [f[0] for f in romlib.manifest_rows(['manifest.tsv'])]
        found = romlib.find_many(ids)
        items = [(found[i], i) for i in ids if i in found]
    sites = res = hit = 0
    for path, label in items:
        out, rs = scan(path, label)
        for line in out:
            print(line)
        sites += len(out)
        res += rs
        hit += bool(out)
    print('# %d sites in %d of %d images; %d RESOLVABLE (fixed table + constant store)' % (
        sites, hit, len(items), res))


if __name__ == '__main__':
    main()
