"""Byte-level survey for the ASL-carry two-table dispatch (bead grm-hf5h.19).

The shape (ff1 bank 14, $9059..$9076):
    LDA $16 / ASL A / TAY / BCC L
    LDA $91d3,Y / STA $16 / LDA $91d4,Y / STA $17 / JMP ($0016)     ; carry set: A >= $80
 L: LDA $90d3,Y / STA $16 / LDA $90d4,Y / STA $17 / JMP ($0016)     ; carry clear: A < $80
The carry out of ASL A selects a second table, so the switch index is the full 8-bit A, and
the two tables are one 256-word table when the bases differ by exactly $100.

Scan, not a flow walk: every `ASL A ; TAX|TAY ; BCC|BCS rel` is a candidate, and so is
`ASL A ; BCC|BCS rel` with the same TAX|TAY first on both sides (cv3 W8000_B22 bd30). The first
instruction on each side of the branch is decoded, and an `LDA abs,X|Y` with the same index
register there gives that side's table base.

Usage (run from the repo root; ROM dirs come from $GRM_ROM_DIR, never hardcoded):
    python -I tools/recon/aslcarryscan.py --all-rows
    python -I tools/recon/aslcarryscan.py --find ff1 --find cv3
Output per hit: row, PRG offset, the CPU address if the hit is in the last 16K bank (else '?'),
the index register, the fall-through and taken table bases, their delta, and dispatch=<fall>/<taken>
('jmp' a JMP (abs) byte, 'rts' PHA..RTS bytes, '-' neither, within DISPATCH_WINDOW bytes; a
data lookup shows '-/-'). 'delta=+100' (fall-through minus taken, the carry-set side being the
fall-through of a BCC) with dispatch on both sides marks the ff1 shape: one 9-bit jump table.
"""
import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import rom6502  # noqa: E402,F401  (puts tools/banktest on sys.path)
import romlib  # noqa: E402

TRANSFER = {0xAA: 'X', 0xA8: 'Y'}
LDA_ABS = {0xBD: 'X', 0xB9: 'Y'}
#: How far past each side's table load to look for the dispatch (`JMP (abs)`, or `PHA ... RTS`).
DISPATCH_WINDOW = 16


def rows():
    """Ids of every manifest row with a numeric mapper column (the NES rows)."""
    out = []
    for f in romlib.manifest_rows():
        if len(f) > 3 and f[3].isdigit() and f[0] not in out:
            out.append(f[0])
    return out


def table_at(prg, off, reg):
    """The base of an `LDA abs,<reg>` at PRG offset off, or None."""
    if 0 <= off and off + 2 < len(prg) and LDA_ABS.get(prg[off]) == reg:
        return prg[off + 1] | (prg[off + 2] << 8)
    return None


def dispatch_kind(prg, off):
    """'jmp' if a `JMP (abs)` opcode byte, or 'rts' if a `PHA` then an `RTS` byte, appears within
    DISPATCH_WINDOW bytes of off; else '-'. A byte match, not a decode: an upper bound."""
    window = prg[off: off + DISPATCH_WINDOW]
    if 0x6C in window:
        return 'jmp'
    if 0x48 in window and 0x60 in window[window.index(0x48):]:
        return 'rts'
    return '-'


def scan(prg):
    for i in range(len(prg) - 6):
        if prg[i] != 0x0A:
            continue
        if prg[i + 1] in TRANSFER and prg[i + 2] in (0x90, 0xB0):
            # ASL A / TAX|TAY / Bcc: the transfer comes first (ff1 9059)
            reg, br, rel, fall = TRANSFER[prg[i + 1]], prg[i + 2], prg[i + 3], i + 4
            pre = 0
        elif prg[i + 1] in (0x90, 0xB0) and prg[i + 3] in TRANSFER:
            # ASL A / Bcc / TAX|TAY on each side: the branch comes first (cv3 W8000_B22 bd30)
            reg, br, rel, fall = TRANSFER[prg[i + 3]], prg[i + 1], prg[i + 2], i + 3
            pre = 1
        else:
            continue
        rel = rel - 256 if rel >= 128 else rel
        taken = fall + rel
        if pre:
            if taken >= len(prg) or TRANSFER.get(prg[taken]) != reg:
                continue
            fall, taken = fall + 1, taken + 1
        # Bases can only be compared within the same 16K bank image.
        if taken // 0x4000 != i // 0x4000:
            continue
        a, b = table_at(prg, fall, reg), table_at(prg, taken, reg)
        if a is None or b is None:
            continue
        yield (i, reg, 'BCC' if br == 0x90 else 'BCS', a, b,
               dispatch_kind(prg, fall) + '/' + dispatch_kind(prg, taken))


def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('--all-rows', action='store_true')
    ap.add_argument('--find', action='append', default=[])
    a = ap.parse_args()
    ids = rows() if a.all_rows else a.find
    if not ids:
        ap.error('give --all-rows or --find <row-id>')
    paths = romlib.find_many(ids)
    total = 0
    for rid in ids:
        p = paths.get(rid)
        if not p:
            print(f'{rid}: ROM not found')
            continue
        parsed = romlib.parse_ines(p)
        if not parsed:
            continue
        _, prg = parsed
        for off, reg, br, fall_base, taken_base, disp in scan(prg):
            total += 1
            cpu = romlib.cpu_of(len(prg), off) if off >= len(prg) - 0x4000 else None
            print(f'{rid} prg={off:05x} cpu={cpu:04x}' if cpu is not None
                  else f'{rid} prg={off:05x} cpu=?', end='')
            print(f' {br} idx={reg} fall=${fall_base:04x} taken=${taken_base:04x}'
                  f' delta={fall_base - taken_base:+x} dispatch={disp}')
    print(f'# {total} hit(s) over {len(ids)} row(s)')


if __name__ == '__main__':
    main()
