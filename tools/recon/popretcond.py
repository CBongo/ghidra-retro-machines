"""Caller-context survey of CONDITIONAL 6502 pop-return helpers (bead grm-1lk7).

popretscan.py (grm-ed6h) finds helpers that discard their return address (PLA/PLA/RTS) and
labels the ones with a branch before the pops 'cond': they pop on some paths and return normally
on others (Metroid c36b).  The analyzer must decline them.  This tool answers the bead's first
question: at how many JSR sites into a cond helper does the CALLER fix which path is taken?

Method (byte-level, linear decode, 8K-window aliasing, like popretscan):
  helper side  -- abstract interpretation of the helper from its entry over a tiny state: known
                  constants for A/X/Y and known N/Z/C flags (LDx/CMPx/CPx imm, INX/DEX/INY/DEY,
                  TAX/TXA..., SEC/CLC, AND/ORA/EOR imm), plus stack depth (PHA/PHP/PLA/PLP,
                  TSX/INX/INX/TXS = -2).  Conditional branches with known flags go one way, else
                  fork.  Terminal RTS at depth 0 = RETURN, at depth -2 = POP.  JSR/JMP/unknown
                  op/step cap = UNKNOWN.  A site is forced-pop when every path ends in POP,
                  forced-return when every path ends in RETURN, else undecidable.
  caller side  -- for each JSR operand==helper, try every start s up to --back bytes before the
                  JSR whose forward decode lands exactly on the JSR, contains no control
                  transfer, and has no detected branch/JMP/JSR target inside (s, JSR]; simulate
                  from all-unknown and take the constants at the JSR.  Every valid s must agree on
                  the outcome or the site is undecidable.

THIS IS AN ESTIMATE FROM BYTES.  Helper copies are every 8K-aligned alias (upper bound on
sites); the label-detection is conservative and data bytes that look like branches only ever
remove sites (so forced counts are closer to a lower bound than the popretscan figures are to an
upper bound).  Nothing here proves a site on a real flow graph.

Usage (from the repo root; ROM dirs come from $GRM_ROM_DIR, never hardcoded):
    python -I tools/recon/popretcond.py --all-rows
    python -I tools/recon/popretcond.py --find metroid_u -v
    python -I tools/recon/popretcond.py path/to/game.nes
-v lists each forced site (caller run + helper) and each cond helper's outcome with no caller facts.
"""
import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import popretscan  # noqa: E402
import rom6502  # noqa: E402
import romlib  # noqa: E402
import twolevelscan  # noqa: E402

UNK = None
BRANCH_FLAG = {'BCC': ('C', 0), 'BCS': ('C', 1), 'BNE': ('Z', 0), 'BEQ': ('Z', 1),
               'BPL': ('N', 0), 'BMI': ('N', 1)}
CONTROL = {'RTS', 'RTI', 'JMP', 'JSR', 'BRK'}


def nz(st, v):
    st['N'] = None if v is None else v >> 7 & 1
    st['Z'] = None if v is None else int(v == 0)


def step(st, ins):
    """Apply one non-control, non-branch instruction to state dict st (regs A X Y, flags N Z C).
    Returns False if the instruction pushes/pulls (caller handles) -- never; kept simple."""
    mn, mode = ins[0], ins[1]
    imm = ins[3][0] if mode == 'imm' else None
    if mn in ('LDA', 'LDX', 'LDY'):
        r = mn[2]
        st[r] = imm
        nz(st, imm)
    elif mn in ('STA', 'STX', 'STY', 'NOP', 'BIT'):
        if mn == 'BIT':
            st['N'] = st['Z'] = None
    elif mn in ('INX', 'DEX', 'INY', 'DEY'):
        r = mn[2]
        if st[r] is not None:
            st[r] = (st[r] + (1 if mn[:2] == 'IN' else -1)) & 255
        nz(st, st[r])
    elif mn in ('TAX', 'TAY', 'TXA', 'TYA'):
        src = {'TAX': 'A', 'TAY': 'A', 'TXA': 'X', 'TYA': 'Y'}[mn]
        dst = {'TAX': 'X', 'TAY': 'Y', 'TXA': 'A', 'TYA': 'A'}[mn]
        st[dst] = st[src]
        nz(st, st[dst])
    elif mn in ('CMP', 'CPX', 'CPY'):
        r = {'CMP': 'A', 'CPX': 'X', 'CPY': 'Y'}[mn]
        if imm is not None and st[r] is not None:
            st['C'] = int(st[r] >= imm)
            nz(st, (st[r] - imm) & 255)
        else:
            st['N'] = st['Z'] = st['C'] = None
    elif mn == 'SEC':
        st['C'] = 1
    elif mn == 'CLC':
        st['C'] = 0
    elif mn in ('AND', 'ORA', 'EOR'):
        if imm is not None and st['A'] is not None:
            st['A'] = {'AND': st['A'] & imm, 'ORA': st['A'] | imm, 'EOR': st['A'] ^ imm}[mn]
        else:
            st['A'] = None
        nz(st, st['A'])
    elif mn in ('CLD', 'SED', 'CLI', 'SEI', 'CLV'):
        pass
    elif mn in ('PHA', 'PHP'):
        pass
    elif mn == 'PLA':
        st['A'] = None
        st['N'] = st['Z'] = None
    elif mn == 'PLP':
        st['N'] = st['Z'] = st['C'] = None
    else:   # ADC SBC shifts memory ops, INC/DEC mem, TSX, TXS, ... : lose everything touched
        st['A'] = st['X'] = st['Y'] = None
        st['N'] = st['Z'] = st['C'] = None


def helper_outcomes(d, o, init, maxsteps=80):
    """Set of terminal outcomes {'RET','POP','UNK'} of the helper at PRG offset o."""
    out = set()
    work = [(o, dict(init), 0, 0)]
    seen = set()
    n = 0
    while work:
        pc, st, depth, tsx = work.pop()
        while True:
            n += 1
            key = (pc, tuple(sorted(st.items(), key=lambda kv: kv[0])), depth)
            if n > maxsteps * 4:
                out.add('UNK')
                break
            if key in seen:     # reconverged (outcome already recorded) or looping (no exit)
                break
            seen.add(key)
            ins = rom6502.decode(d, pc)
            if ins is None:
                out.add('UNK')
                break
            mn = ins[0]
            if mn == 'RTS':
                out.add('RET' if depth == 0 else 'POP' if depth == -2 else 'UNK')
                break
            if mn in CONTROL:
                out.add('UNK')
                break
            if ins[1] == 'rel':
                tgt = pc + 2 + (ins[3][0] - 256 if ins[3][0] > 127 else ins[3][0])
                fl = BRANCH_FLAG.get(mn)
                if fl is None:       # BVC/BVS: V is never tracked
                    work.append((tgt, dict(st), depth, 0))
                    pc += 2
                    continue
                v = st[fl[0]]
                if v is None:
                    work.append((tgt, dict(st), depth, 0))
                    pc += 2
                elif v == fl[1]:
                    pc = tgt
                else:
                    pc += 2
                continue
            if mn in ('PHA', 'PHP'):
                depth += 1
            elif mn in ('PLA', 'PLP'):
                depth -= 1
            elif mn == 'TSX':
                tsx = 1
            elif mn in ('INX', 'DEX') and tsx:
                tsx = 2 if mn == 'INX' and tsx == 1 else (3 if mn == 'INX' and tsx == 2 else 0)
            elif mn == 'TXS':
                if tsx == 3:
                    depth -= 2
                else:
                    out.add('UNK')
                    break
                tsx = 0
            step(st, ins)
            if mn not in ('INX', 'TSX'):
                tsx = 0 if mn != 'TXS' else tsx
            pc += ins[2]
    return out


def verdict(outs):
    if outs == {'POP'}:
        return 'pop'
    if outs == {'RET'}:
        return 'ret'
    return 'und'


def branch_targets(d, lo, hi):
    """Offsets in [lo, hi] that some byte-level branch/JMP/JSR nearby could target (conservative:
    every byte that looks like a relative-branch opcode counts, as does any JMP/JSR abs whose
    operand aliases the 8K window offset)."""
    t = set()
    for p in range(max(0, lo - 130), min(len(d) - 1, hi + 130)):
        if d[p] in (0x10, 0x30, 0x50, 0x70, 0x90, 0xB0, 0xD0, 0xF0):
            r = d[p + 1]
            t.add(p + 2 + (r - 256 if r > 127 else r))
    return t


def abs_targets(d):
    """{window offset} of every JMP/JSR abs operand in d (byte scan)."""
    s = set()
    for i in range(len(d) - 2):
        if d[i] in (0x20, 0x4C):
            a = d[i + 1] | d[i + 2] << 8
            if a >= 0x8000:
                s.add(a % 0x2000)
    return s


def caller_states(d, j, back, absw):
    """List of state dicts at JSR offset j, one per valid straight-line start (may be empty)."""
    tg = branch_targets(d, j - back, j)
    res = []
    for s in range(max(0, j - back), j):
        i, run, ok = s, [], True
        while i < j:
            ins = rom6502.decode(d, i)
            if ins is None or ins[0] in CONTROL or ins[1] == 'rel':
                ok = False
                break
            run.append((i, ins))
            i += ins[2]
        if not ok or i != j:
            continue
        if any(((p in tg) or (p % 0x2000 in absw)) for p, _ in run[1:]) or \
                (j in tg or j % 0x2000 in absw):
            continue    # a label on the JSR itself or inside the run: another path joins
        st = dict.fromkeys('AXYNZC')
        for _, ins in run:
            step(st, ins)
        res.append(st)
    return res


def survey(d, a, maxn, back):
    hits = popretscan.scan(d, maxn)
    absw = abs_targets(d)
    rows = {'helpers': 0, 'sites': 0, 'pop': 0, 'ret': 0, 'und': 0, 'known': 0}
    ex = []
    for (addr, off), (kind, _body, _n) in sorted(hits.items()):
        if kind != 'cond':
            continue
        rows['helpers'] += 1
        for j in range(len(d) - 2):
            if d[j] != 0x20 or (d[j + 1] | d[j + 2] << 8) != addr:
                continue
            rows['sites'] += 1
            sts = caller_states(d, j, back, absw)
            if any(v is not None for st in sts for v in st.values()):
                rows['known'] += 1     # caller run fixed some register/flag (informational)
            vs = {verdict(helper_outcomes(d, off, st)) for st in sts}
            v = vs.pop() if len(vs) == 1 else 'und'
            rows[v] += 1
            if v == 'pop' and a:
                ex.append((j, addr, off, sts[0]))
    return rows, ex


def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('roms', nargs='*')
    ap.add_argument('--find', action='append', default=[])
    ap.add_argument('--all-rows', action='store_true')
    ap.add_argument('--max', type=int, default=24)
    ap.add_argument('--back', type=int, default=12, help='bytes of caller to scan back')
    ap.add_argument('--examples', type=int, default=3, help='forced-pop examples to list per row')
    ap.add_argument('-v', action='store_true')
    a = ap.parse_args()
    targets = [(p, p) for p in a.roms]
    ids = a.find + (twolevelscan.rows() if a.all_rows else [])
    found = romlib.find_many(ids)
    for rid in ids:
        if rid in found:
            targets.append((rid, found[rid]))
        else:
            print(f'{rid}: ROM not found')
    tot = {'helpers': 0, 'sites': 0, 'pop': 0, 'ret': 0, 'und': 0, 'known': 0}
    rows_with_pop = []
    for name, path in targets:
        r = rom6502.parse_ines(path)
        if r is None:
            continue
        _, d = r
        rows, ex = survey(d, True, a.max, a.back)
        if not rows['helpers']:
            continue
        for k in tot:
            tot[k] += rows[k]
        if rows['pop']:
            rows_with_pop.append((rows['pop'], name))
        print(f'{name}: cond helpers {rows["helpers"]}, sites {rows["sites"]}, forced-pop '
              f'{rows["pop"]}, forced-return {rows["ret"]}, undecidable {rows["und"]} '
              f'(sites with any caller constant: {rows["known"]})')
        for j, addr, off, st in ex[:a.examples if not a.v else None]:
            print(f'   forced-pop: JSR ${addr:04x} at prg {j:05x}  (helper prg {off:05x}) '
                  f'caller state {st}')
    print('TOTAL (byte-level estimate): ' + ', '.join(f'{k} {v}' for k, v in tot.items()))
    rows_with_pop.sort(reverse=True)
    print('rows with most forced-pop sites: ' + ', '.join(f'{n}={c}' for c, n in rows_with_pop[:10]))


if __name__ == '__main__':
    main()
