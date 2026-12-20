"""Corpus scan for runs of same-shape JMP/JSR stubs (bead grm-m06g).

A "stub run" is >= MIN adjacent members of one fixed-stride period whose bytes are identical except
at a few operand positions, and whose period holds a JMP/JSR (or 65816 JML/JSL) with an absolute
target. Plain JMP tables (stride 3), JSR+RTS stubs, and far-call wrappers with a bank-select
sequence (save, LDA #bank, JSR select, JSR slot, restore, RTS) all fall out of the one rule.

Anchors are the JMP/JSR opcodes; for stride L the period window ending at each anchor is compared
across the run, and at most --maxdiff bytes (excluding the anchor operand) may differ (the bank
immediate of a far-call stub is one).

Byte-level only: no disassembly, no Ghidra. For NES and C64 a member counts as "referenced" when
some other JMP/JSR abs in the image names its address, or a little-endian word at its address or
address-1 (RTS dispatch) occurs outside the run. "unreached" members have neither; a banked image's
16K-bank ambiguity makes this approximate (a reference from any bank counts). Relative branches
are not counted, so a member reached only by a branch inside a longer routine reads "unreached"
(Zelda $E967/$EB22, grm-5fa1): confirm with SiteStateProbe before acting on a count. SNES reports
run shape only (no reach count).

USAGE (from the repo root; dirs come from the env vars, never hardcoded)
    python -I tools/recon/stubrunscan.py nes              # every .nes under $GRM_ROM_DIR
    python -I tools/recon/stubrunscan.py snes             # $GRM_SNES_ROM_DIR
    python -I tools/recon/stubrunscan.py c64              # $GRM_C64_ROM_DIR (.prg)
    python -I tools/recon/stubrunscan.py nes --file a.nes --min 4 --maxdiff 2 --verbose
    python -I tools/recon/stubrunscan.py nes --pinned --farcall   # far-call regions, pinned rows only
--farcall finds VARIABLE-length far-call stubs instead (LDA #bank; JSR sel, then a JSR/JMP into
$8000-$BFFF, sites clustered within 96 bytes): dodge's $FA00-$FBF1 stubs are not one fixed stride.
A site counts only when it starts a stub by the seeder's rule (FarCallStubRun.entryBefore: right
after an RTS/RTI/JMP within 16 bytes); inline far calls inside longer routines are left out
(grm-5fa1: they made smb2, ff1 and Bionic Commando look like stub runs). --verbose lists them.
On Windows set PYTHONIOENCODING=utf-8 for C64 file names.
Output: one TSV line per run (image, address range, stride, class, members, unreached, anchors).
"""
import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'banktest', 'py'))
import romlib  # noqa: E402  (path set up just above)
import dis6502  # noqa: E402  (opcode table; same path)

ANCH6502 = {0x4C: 'JMP', 0x20: 'JSR'}
ANCH65816 = {0x4C: 'JMP', 0x20: 'JSR', 0x5C: 'JML', 0x22: 'JSL'}
ALEN = {0x4C: 3, 0x20: 3, 0x5C: 4, 0x22: 4}
MAXL = 24


def classify(prg, a, L, anch, alen):
    """Shape class of a run whose first anchor is at offset a (period L)."""
    nm = anch[prg[a]]
    if L == alen:
        return nm + '-table' if nm in ('JMP', 'JML') else nm + '-seq'
    after = prg[a + alen:a + L]
    if nm in ('JSR', 'JSL') and L - alen <= 1 and after[:1] in (b'\x60', b'\x6b'):
        return nm + '+RTS'
    if nm in ('JMP', 'JML') and L > alen:
        return nm + '+setup'
    return 'wrapped-' + nm


def find_runs(prg, base_of, anch, minrun, maxdiff, valid):
    """Yield (first_anchor_off, L, [anchor offsets]) maximal runs, longest period first claimed."""
    n = len(prg)
    anchors = [i for i in range(n - 3) if prg[i] in anch and valid(prg, i)]
    aset = set(anchors)
    claimed = set()
    out = []
    for L in range(3, MAXL + 1):
        for a in anchors:
            if a in claimed or prg[a] not in anch:
                continue
            if (a - L) in aset and prg[a - L] == prg[a] and (a - L) not in claimed:
                continue                                # not the run's first anchor
            run = [a]
            while True:
                b = run[-1] + L
                if b in aset and prg[b] == prg[a] and b not in claimed:
                    run.append(b)
                else:
                    break
            if len(run) < minrun:
                continue
            al = ALEN[prg[a]]
            # period-window bytes ending at each anchor's end, minus the anchor operand
            w = [a + al - L]
            if w[0] < 0:
                continue
            ref = prg[w[0]:w[0] + L]
            keep = []
            for x in run:
                win = prg[x + al - L:x + al]
                d = sum(1 for k in range(L) if win[k] != ref[k] and not (L - al + 1 <= k < L))
                if d <= maxdiff:
                    keep.append(x)
                else:
                    break
            if len(keep) < minrun:
                continue
            if prg[a] in (0x20, 0x22) and (L == al or not any(c in prg[a + al:a + L] for c in (0x60, 0x6b))):
                continue                                # call sequence / no stub terminator: ordinary code
            if L == al and len({tuple(prg[x:x + al]) for x in keep}) == 1:
                continue                                # identical repeats: padding, not a table
            if len({tuple(prg[x:x + al]) for x in keep}) < max(2, len(keep) // 2):
                continue                                # operands nearly constant: not a table
            out.append((a, L, keep))
            claimed.update(keep)
    return out


def refs_in(prg, anch, alen, base_of, skip_lo, skip_hi):
    """Set of addresses named by abs JMP/JSR operands or LE words (addr, addr-1 variants)."""
    s = set()
    n = len(prg)
    for i in range(n - 2):
        if skip_lo <= i < skip_hi:
            continue
        if prg[i] in (0x4C, 0x20):
            s.add(prg[i + 1] | prg[i + 2] << 8)
        w = prg[i] | prg[i + 1] << 8
        if w >= 0x8000:
            s.add(w)
            s.add((w + 1) & 0xffff)
    return s


def scan_image(name, prg, base_of, cpu_of, anch, minrun, maxdiff, verbose, reach, tmin):
    def valid(p, i):
        if p[i] in (0x4C, 0x20):
            return (p[i + 1] | p[i + 2] << 8) >= tmin
        return True
    runs = find_runs(prg, base_of, anch, minrun, maxdiff, valid)
    lines = []
    for a, L, members in runs:
        al = ALEN[prg[a]]
        cls = classify(prg, a, L, anch, al)
        # entry of each member: the byte after the RTS inside the period if present, else period start
        starts = []
        for x in members:
            s = x + al - L
            tail = prg[x + al:x + L]
            if 0x60 in tail or 0x6b in tail:
                k = min(tail.index(c) for c in (0x60, 0x6b) if c in tail)
                s = x + al + k + 1 - L
            starts.append(s)
        unreached = '-'
        if reach:
            lo, hi = starts[0], members[-1] + L
            r = refs_in(prg, anch, al, base_of, lo, hi)
            addrs = [cpu_of(s) for s in starts]
            unreached = str(sum(1 for ad in addrs if ad not in r))
        tg = ','.join('%x' % (prg[x + 1] | prg[x + 2] << 8) for x in members[:4])
        lines.append('%s\t%s-%s\tL=%d\t%s\tn=%d\tunreached=%s\ttargets=%s%s' % (
            name, '%x' % (cpu_of(starts[0]) if cpu_of else starts[0]),
            '%x' % (cpu_of(members[-1] + L - 1) if cpu_of else members[-1] + L - 1),
            L, cls, len(members), unreached, tg, '...' if len(members) > 4 else ''))
    return lines


MAX_PREFIX = 16  # FarCallStubRun.MAX_PREFIX


def _oplen(op):
    """Length of a documented NMOS opcode (dis6502's table), 0 for an undocumented one."""
    e = dis6502.OPS.get(op)
    return dis6502.MODES[e[1]] if e else 0


def _is_flow(op):
    """FarCallStubRun.isFlow: branches, JMP/JSR/RTS/RTI, BRK."""
    return (op & 0x1f) == 0x10 or op in (0x00, 0x20, 0x40, 0x4c, 0x60, 0x6c)


def entry_before(prg, load):
    """FarCallStubRun.entryBefore (grm-5fa1): the stub entry for a `LDA #bank` at `load`, i.e. the
    nearest e <= load within MAX_PREFIX bytes right after an RTS/RTI/JMP abs, from which a linear
    decode reaches `load` with no flow instruction. None when there is none: the site is an INLINE
    far call inside a longer routine (smb2's main loop, ff1 $C143), not a member of a stub run."""
    for back in range(MAX_PREFIX + 1):
        e = load - back
        if e < 3 or not (prg[e - 1] in (0x60, 0x40) or prg[e - 3] == 0x4c):
            continue
        pos = e
        while pos < load:
            n = _oplen(prg[pos])
            if n == 0 or _is_flow(prg[pos]):
                break
            pos += n
        if pos == load:
            return e
    return None


def farcall_regions(prg, cpu_of, minsites=3, gap=96, window=10, inline=None):
    """Far-call wrapper sites: `LDA #bank ; JSR sel` then, within `window` bytes, a JSR/JMP abs into
    $8000-$BFFF (the switched window). sel is any target seen with >= 3 distinct bank immediates.
    Sites closer than `gap` bytes form a region. Stub entry per entry_before, the seeder's rule; a
    site with none is an inline far call, counted per selector in `inline` (a dict) and left out.
    Returns [(sel, [(entry, bank, slot)...])]."""
    n = len(prg)
    cand = {}
    for i in range(n - 5):
        if prg[i] == 0xA9 and prg[i + 2] == 0x20:
            t = prg[i + 3] | prg[i + 4] << 8
            if t >= 0x8000:
                cand.setdefault(t, []).append(i)
    out = []
    for sel, sites in cand.items():
        sites = [i for i in sites if prg[i + 1] < n // 0x2000]
        if sel < 0xC000 or len({prg[i + 1] for i in sites}) < 3:
            continue
        rows = []
        for i in sites:
            for j in range(i + 5, min(i + 5 + window, n - 2)):
                if prg[j] in (0x20, 0x4C):
                    t = prg[j + 1] | prg[j + 2] << 8
                    if 0x8000 <= t < 0xC000 and t != sel:
                        e = entry_before(prg, i)
                        if e is None:
                            if inline is not None:
                                inline[sel] = inline.get(sel, 0) + 1
                        else:
                            rows.append((e, prg[i + 1], t))
                        break
        rows.sort()
        reg = []
        for r in rows:
            if reg and r[0] - reg[-1][-1][0] <= gap:
                reg[-1].append(r)
            else:
                reg.append([r])
        out.extend((sel, g) for g in reg if len(g) >= minsites)
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    ap.add_argument('platform', choices=['nes', 'snes', 'c64'])
    ap.add_argument('--file', nargs='+')
    ap.add_argument('--min', type=int, default=3, dest='minrun')
    ap.add_argument('--maxdiff', type=int, default=2)
    ap.add_argument('--pinned', action='store_true', help='only images pinned by the platform realrom manifests')
    ap.add_argument('--verbose', action='store_true')
    ap.add_argument('--farcall', action='store_true', help='NES/C64: report far-call wrapper regions instead')
    a = ap.parse_args()
    env, exts = {'nes': ('GRM_ROM_DIR', ('.nes',)), 'snes': ('GRM_SNES_ROM_DIR', ('.sfc', '.smc', '.fig', '.swc')),
                 'c64': ('GRM_C64_ROM_DIR', ('.prg',))}[a.platform]
    paths = a.file or list(romlib.rom_files(env, exts))
    if a.pinned:
        pat = {'nes': ['manifest.tsv', 'manifest-gme.tsv'], 'snes': ['manifest-snes*.tsv'],
               'c64': ['manifest-c64.tsv']}[a.platform]
        shas = {f[2] for f in romlib.manifest_rows(pat) if len(f) > 2}
        shas |= {f[8] for f in romlib.manifest_rows(pat) if len(f) > 8 and f[8]}
        paths = [q for q in paths if romlib._sha(q) in shas]
    total = 0
    for p in paths:
        name = os.path.basename(p)
        if a.platform == 'nes':
            r = romlib.parse_ines(p)
            if r is None:
                continue
            prg = r[1]
            ln = len(prg)
            cpu = (lambda o, ln=ln: romlib.cpu_of(ln, o) if o >= ln - 0x4000 else 0x8000 + o % 0x4000)
            if a.farcall:
                r = refs_in(prg, ANCH6502, 3, None, 0, 0)
                inline = {}
                for sel, g in farcall_regions(prg, cpu, a.minrun, inline=inline):
                    un = sum(1 for e, b, t in g if cpu(e) not in r)
                    slots = {(b, t) for e, b, t in g}
                    print('%s\t%x-%x\tsel=%x\tstubs=%d\tpairs=%d\tunreached=%d\tbanks=%s' % (
                        name, cpu(g[0][0]), cpu(g[-1][0]), sel, len(g), len(slots), un,
                        ','.join(str(x) for x in sorted({b for e, b, t in g}))))
                    total += 1
                if a.verbose:
                    for sel, k in sorted(inline.items()):
                        print('%s\tinline\tsel=%x\tsites=%d' % (name, sel, k))
                continue
            lines = scan_image(name, prg, None, cpu, ANCH6502, a.minrun, a.maxdiff, a.verbose, True, 0x8000)
        elif a.platform == 'c64':
            with open(p, 'rb') as f:
                raw = f.read()
            base = raw[0] | raw[1] << 8
            prg = raw[2:]
            lines = scan_image(name, prg, None, lambda o, b=base: (b + o) & 0xffff, ANCH6502,
                               a.minrun, a.maxdiff, a.verbose, True, 0x0200)
            lines = [l.replace(name, name, 1) for l in lines]
        else:
            with open(p, 'rb') as f:
                raw = f.read()
            if len(raw) % 1024 == 512:
                raw = raw[512:]
            lines = scan_image(name, raw, None, None, ANCH65816, a.minrun, a.maxdiff, a.verbose, False, 0x8000)
        for l in lines:
            print(l)
        total += len(lines)
    print('# %d runs in %d images' % (total, len(paths)))


if __name__ == '__main__':
    main()
