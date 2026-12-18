"""Find JSR print routines that take an inline zero-terminated string, across a C64/PET corpus.

Written for grm-lpjq (generalize grm-1.10.34's InlineStringCallAnalyzer beyond the Apple II).
For every .prg (2-byte load address header) in the given dirs, indexed at depth 1, it groups
JSR abs sites by target and counts the sites followed by a PETSCII text run that is ended by $00
and resumes at a documented opcode. It reports each target with at least --min-sites
conforming sites, how many sites do NOT conform (the analyzer needs all to agree), and whether
the target is inside the image and opens with the inline-print signature (PLA/STA zp,
PLA/STA zp+1 within its first few instructions).

The text rule is the petscii profile proposed for grm-lpjq: printable $20-$5F and $C1-$DA, plus
the standard control codes, which may lead the run; at least 2 printable characters.

Usage:
  python -I tools/recon/inline_string_scan.py [--min-sites N] <dir> [<dir> ...]
  python -I tools/recon/inline_string_scan.py "$GRM_C64_ROM_DIR"      # ';'-separated list ok
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'banktest', 'py'))
from dis6502 import MODES, OPS  # noqa: E402  # shared opcode table, not a copy

CONTROL = {0x05, 0x08, 0x09, 0x0D, 0x0E, 0x11, 0x12, 0x13, 0x14, 0x1C, 0x1D, 0x1E, 0x1F,
           0x81, 0x8D, 0x8E} | set(range(0x90, 0xA0))


def printable(c):
    return 0x20 <= c <= 0x5F or 0xC1 <= c <= 0xDA


def text_run(b, o):
    """Length of the conforming text at offset o (terminator excluded), or -1."""
    n = chars = 0
    while o + n < len(b) and b[o + n] != 0:
        c = b[o + n]
        if printable(c):
            chars += 1
        elif c not in CONTROL:
            return -1
        n += 1
        if n > 255:
            return -1
    if o + n >= len(b) or chars < 2:
        return -1
    return n


def signature(b, base, target):
    """True when the routine at target pops its return address into a ZP pair early on."""
    o = target - base
    if not 0 <= o < len(b):
        return None
    seen = []
    for _ in range(8):
        if o >= len(b) or b[o] not in OPS:
            break
        mn, mode = OPS[b[o]]
        seen.append((mn, mode, b[o + 1] if MODES[mode] > 1 and o + 1 < len(b) else None))
        o += MODES[mode]
    for i in range(len(seen) - 3):
        a, s1, c, s2 = seen[i:i + 4]
        if (a[0] == 'PLA' and s1[0] == 'STA' and s1[1] == 'zp' and c[0] == 'PLA' and
                s2[0] == 'STA' and s2[1] == 'zp' and s2[2] == (s1[2] + 1) & 0xFF):
            return True
    return False


def scan(path, min_sites):
    data = open(path, 'rb').read()
    if len(data) < 4:
        return []
    base = data[0] | data[1] << 8
    b = data[2:]
    sites = {}
    for i in range(len(b) - 2):
        if b[i] != 0x20:
            continue
        t = b[i + 1] | b[i + 2] << 8
        n = text_run(b, i + 3)
        resume = i + 3 + n + 1
        good = n >= 0 and resume < len(b) and b[resume] in OPS
        ok, bad = sites.get(t, (0, 0))
        sites[t] = (ok + 1, bad) if good else (ok, bad + 1)
    out = []
    for t, (ok, bad) in sites.items():
        if ok >= min_sites:
            out.append((t, ok, bad, signature(b, base, t)))
    return out


def main(argv):
    min_sites = 3
    if argv[:1] == ['--min-sites']:
        min_sites, argv = int(argv[1]), argv[2:]
    if not argv:
        print(__doc__)
        return 2
    dirs = [d.strip() for a in argv for d in a.split(';') if d.strip()]
    for d in dirs:
        if not os.path.isdir(d):
            continue
        for name in sorted(os.listdir(d)):
            p = os.path.join(d, name)
            if not (os.path.isfile(p) and name.lower().endswith('.prg')):
                continue
            for t, ok, bad, sig in scan(p, min_sites):
                where = 'outside image' if sig is None else ('PLA/STA sig' if sig else 'in image, no sig')
                print(f"{p}: JSR ${t:04X}  conforming {ok}  non-conforming {bad}  [{where}]")
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
