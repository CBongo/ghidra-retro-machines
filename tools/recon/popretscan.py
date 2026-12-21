"""Byte-level survey of 6502 "pop-return" helpers (bead grm-ed6h).

The shape (Metroid c376):  LDA #$00 / STA $07a1,X / PLA / PLA / RTS
A subroutine that discards its own return address and so returns to its CALLER'S caller. From
the JSR site's point of view such a call does not fall through.

Scan, not a flow walk, and mapping-agnostic: every JSR abs operand A in the PRG is a candidate
entry; each PRG offset o with o % 0x2000 == A % 0x2000 (every common NES window is 8K-aligned)
is walked from o along every path (both arms of each branch, up to --max instructions per path)
to its RTS/RTI/JMP/BRK. The routine is reported if some path ends with a net stack effect of -2
(two more pulls than pushes), counting PLA/PLP as -1, PHA/PHP as +1, and TSX/INX/INX/TXS as -2.
A JSR ends its path as unknown (unknown callee stack effect). Kinds (grm-5l00): 'pure' if every
path pops; 'cond' only if some path reaches an RTS at net 0 (a normal return); 'part' if the
remaining paths could not be followed. Before grm-5l00 any branch made a hit 'cond', so a helper
whose every arm ends PLA/PLA/RTS (kicarus $903e) was mislabelled.
A pulled byte that is then stored or transferred (PLA / STA, PLA / TAX ...) marks the hit 'uses'
-- that is the JumpEngine / inline-argument idiom (InlineJumpTableDispatchAnalyzer), not a
discard.

Usage (run from the repo root; ROM dirs come from $GRM_ROM_DIR, never hardcoded):
    python -I tools/recon/popretscan.py --all-rows
    python -I tools/recon/popretscan.py --find metroid_u -v
    python -I tools/recon/popretscan.py path/to/game.nes ...
Output per row: helpers by kind with their JSR call-site counts; -v lists each helper's body.
"""
import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import rom6502  # noqa: E402
import romlib  # noqa: E402  (rom6502 put tools/banktest on sys.path)
import twolevelscan  # noqa: E402  (shares its NES-row id list)

PUSH = {'PHA': 1, 'PHP': 1, 'PLA': -1, 'PLP': -1}
USE_AFTER_PLA = {'STA', 'TAX', 'TAY', 'AND', 'ORA', 'EOR', 'ADC', 'SBC', 'CMP', 'ASL', 'LSR',
                 'ROL', 'ROR'}


def walk(d, o, maxn):
    """Every path from PRG offset o, both arms of each branch (grm-5l00).

    Yields (outcome, uses, body) per path: 'pop' (RTS/RTI/JMP at net -2), 'normal' (RTS at net 0),
    or 'unknown' (JSR, BRK, undecodable, any other net at a terminator, past maxn instructions on
    one path, or past 16*maxn instructions over all paths). One visited set per entry: a state
    (offset, net, previous mnemonic, uses) reached again yields the outcomes already recorded, so
    it is not walked twice -- per-path sets made the walk exponential in the branch count.
    """
    stack = [(o, 0, None, False, [])]
    visited, budget = set(), 16 * maxn
    while stack:
        i, net, prev, uses, body = stack.pop()
        while True:
            if len(body) >= maxn or budget <= 0:
                yield 'unknown', uses, body
                break
            state = (i, net, prev, uses)
            if state in visited:
                break
            visited.add(state)
            budget -= 1
            ins = rom6502.decode(d, i)
            if ins is None:
                yield 'unknown', uses, body
                break
            mn = ins[0]
            body = body + [(i, ins)]
            if mn in ('RTS', 'RTI', 'JMP', 'BRK'):
                if mn != 'BRK' and net == -2:
                    yield 'pop', uses, body
                elif mn == 'RTS' and net == 0:
                    yield 'normal', uses, body
                else:
                    yield 'unknown', uses, body
                break
            if mn == 'JSR':
                yield 'unknown', uses, body
                break
            if mn in PUSH:
                net += PUSH[mn]
            if prev == 'PLA' and mn in USE_AFTER_PLA:
                uses = True
            if mn == 'TXS' and len(body) >= 4 and \
                    [b[1][0] for b in body[-4:]] == ['TSX', 'INX', 'INX', 'TXS']:
                net -= 2
            prev = mn
            if ins[1] == 'rel':
                rel = ins[3][0]
                target = i + 2 + (rel - 256 if rel >= 0x80 else rel)
                stack.append((target, net, prev, uses, body))
            i += ins[2]


def classify(d, o, maxn):
    """Returns (kind, body) for a pop-return helper at PRG offset o, else None.

    A helper is one where SOME path pops (grm-5l00; before, only the fall-through path was
    decoded). Kind: 'uses' if a popping path consumes a pulled byte; 'pure' if every path pops;
    'cond' only if some path reaches a normal RTS; 'part' if the other paths could not be
    followed (a JSR, an indirect JMP, a loop or the instruction cap). body is the first popping
    path.
    """
    outcomes, uses, body = set(), False, None
    for outcome, u, b in walk(d, o, maxn):
        outcomes.add(outcome)
        if outcome == 'pop':
            uses = uses or u
            if body is None:
                body = b
    if body is None:
        return None
    if uses:
        return 'uses', body
    if outcomes == {'pop'}:
        return 'pure', body
    return ('cond' if 'normal' in outcomes else 'part'), body


def scan(d, maxn):
    """{entry_cpu_addr: (kind, prg_off, body, ncalls)} over every JSR target in d."""
    calls = {}
    for i in range(len(d) - 2):
        if d[i] == 0x20:
            a = d[i + 1] | d[i + 2] << 8
            if a >= 0x8000:
                calls[a] = calls.get(a, 0) + 1
    out, seen = {}, set()
    for a, n in calls.items():
        for o in range(a % 0x2000, len(d), 0x2000):
            r = classify(d, o, maxn)
            # identical bodies at the same CPU address in several banks count once
            key = (a, bytes(d[r[1][0][0]:r[1][-1][0] + r[1][-1][1][2]])) if r else None
            if r and key not in seen:
                seen.add(key)
                out[(a, o)] = (r[0], r[1], n)
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('roms', nargs='*')
    ap.add_argument('--find', action='append', default=[])
    ap.add_argument('--all-rows', action='store_true')
    ap.add_argument('--max', type=int, default=24, help='max instructions decoded per entry')
    ap.add_argument('-v', action='store_true', help='list each helper body')
    a = ap.parse_args()
    targets = [(p, p) for p in a.roms]
    ids = a.find + (twolevelscan.rows() if a.all_rows else [])
    found = romlib.find_many(ids)   # one hashing pass for every row
    for rid in ids:
        if rid in found:
            targets.append((rid, found[rid]))
        else:
            print(f'{rid}: ROM not found')
    tot = {}
    for name, path in targets:
        r = rom6502.parse_ines(path)
        if r is None:
            continue
        _, d = r
        hits = scan(d, a.max)
        if not hits:
            continue
        summ = {}
        for kind, _body, n in hits.values():
            s = summ.setdefault(kind, [0, 0])
            s[0] += 1
            s[1] += n
            t = tot.setdefault(kind, [0, 0, 0])
            t[0] += 1
            t[1] += n
        for k in summ:
            tot[k][2] += 1
        print(f'{name}: ' + ', '.join(f'{k} {v[0]} helper(s)/{v[1]} JSR(s)'
                                      for k, v in sorted(summ.items())))
        if a.v:
            for (addr, off), (kind, body, n) in sorted(hits.items()):
                if kind == 'uses':
                    continue
                text = ' / '.join(rom6502.fmt_ins(ins, addr + (bo - off)) for bo, ins in body)
                print(f'  {kind:4} ${addr:04x} (prg {off:05x}, {n} JSR): {text}')
    print('TOTAL: ' + ', '.join(f'{k} {v[0]} helper(s)/{v[1]} JSR(s) in {v[2]} row(s)'
                                for k, v in sorted(tot.items())))


if __name__ == '__main__':
    main()
