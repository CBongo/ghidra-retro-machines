"""Map one Forth build's definitions onto another build of the same program.

Written for grm-1.10.22 (Apple II Adventure Construction Set against the C64 build), but nothing
in it is ACS-specific: give each side's images and inner-interpreter handler addresses.

usage:
  forth_xmap.py --src FILE@ADDR [--src FILE@ADDR ...] --dst FILE@ADDR [--dst ...]
                --handlers SRC:DST[,SRC:DST...] --docol SRC:DST --exit SRC
                [--names GAME.yaml] [--out names.tsv]

FILE@ADDR loads a raw file at ADDR; FILE@prg uses the file's own 2-byte load address.
--handlers pairs each source handler (DOCOL, DOCON, DOVAR, DOUSER, ...) with its target address.

Method, in two passes:
 1. Find every definition on both sides (a CFA cell that points at CFA+2, a code word, or at a
    handler) and line the two sequences up with difflib. Each token is the handler kind plus the
    distance to the next definition, so data layout, not code bytes, has to agree. Runs of five
    or more matched definitions become seeds.
 2. Walk each seeded colon pair cell by cell. A source cell that is a known definition votes for
    the target cell in the same position. A walk stops at the source EXIT and is dropped from the
    third cell that contradicts a mapping already held (one or two are inline literals that
    happen to equal a definition address). Repeat to a fixpoint.
Prints coverage and per-region deltas; --out writes source address, target address, vote count,
alternatives and the name from --names (the `forth: names:` block of a game descriptor).
"""
import argparse
import collections
import difflib
import re
import sys


def load(specs):
    mem = bytearray(0x10002)
    valid = bytearray(0x10002)
    for spec in specs:
        path, at = spec.rsplit("@", 1)
        data = open(path, "rb").read()
        if at == "prg":
            base, data = data[0] | data[1] << 8, data[2:]
        else:
            base = int(at, 16)
        data = data[:0x10000 - base]
        mem[base:base + len(data)] = data
        valid[base:base + len(data)] = b"\x01" * len(data)
    return mem, valid


def word(m, a):
    return m[a] | m[a + 1] << 8


def definitions(m, valid, handlers):
    out = []
    for a in range(0x10000 - 1):
        if not (valid[a] and valid[a + 1]):
            continue
        v = word(m, a)
        kind = "CODE" if v == a + 2 else handlers.get(v)
        if kind and not (out and a < out[-1][0] + 2):
            out.append((a, kind))
    return out


def tokens(defs):
    t = []
    for i, (a, k) in enumerate(defs):
        nxt = defs[i + 1][0] if i + 1 < len(defs) else a + 2
        t.append(k if k == "CODE" else "%s:%d" % (k, nxt - a))
    return t


def pairs(text):
    return [tuple(int(x, 16) for x in p.split(":")) for p in text.split(",") if p]


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--src", action="append", required=True)
    ap.add_argument("--dst", action="append", required=True)
    ap.add_argument("--handlers", required=True)
    ap.add_argument("--docol", required=True)
    ap.add_argument("--exit", required=True)
    ap.add_argument("--names")
    ap.add_argument("--out")
    ap.add_argument("--min-run", type=int, default=5)
    a = ap.parse_args()

    src, sval = load(a.src)
    dst, dval = load(a.dst)
    hp = pairs(a.handlers)
    (s_docol, d_docol), = pairs(a.docol)
    s_exit = int(a.exit, 16)
    s_h = {s: "H%04x" % s for s, _ in hp + [(s_docol, d_docol)]}
    d_h = {d: "H%04x" % s for s, d in hp + [(s_docol, d_docol)]}

    sd, dd = definitions(src, sval, s_h), definitions(dst, dval, d_h)
    sm = difflib.SequenceMatcher(None, tokens(sd), tokens(dd), autojunk=False)
    cfa = dict(hp)
    cfa[s_docol] = d_docol
    print("definitions: source %d, target %d" % (len(sd), len(dd)))
    print("aligned runs (>= %d):" % a.min_run)
    for b in sm.get_matching_blocks():
        if b.size >= a.min_run:
            print("  %04x.. -> %04x..  x%-3d delta %+05x" % (sd[b.a][0], dd[b.b][0], b.size, dd[b.b][0] - sd[b.a][0]))
            for i in range(b.size):
                cfa.setdefault(sd[b.a + i][0], dd[b.b + i][0])
    seeded = len(cfa)

    names = {}
    if a.names:
        for mm in re.finditer(r"^    0x([0-9A-Fa-f]{4}): \{name: \"([^\"]+)\"", open(a.names).read(), re.M):
            names.setdefault(int(mm.group(1), 16), mm.group(2))
    sdefs = {x for x, _ in sd} | {x for x in names if sval[x]}
    votes = collections.defaultdict(collections.Counter)
    walked = set()
    for _ in range(50):
        for sa, da in list(cfa.items()):
            if (sa, da) in walked or word(src, sa) != s_docol or word(dst, da) != d_docol:
                continue
            walked.add((sa, da))
            cast = []
            p, q = sa + 2, da + 2
            wrong = 0
            for _ in range(256):
                sv, dv = word(src, p), word(dst, q)
                if sv in sdefs:
                    if sv in cfa and cfa[sv] != dv:
                        # an inline literal can equal a definition address; a third
                        # disagreement means the two bodies are out of step
                        wrong += 1
                        if wrong > 2:
                            cast = None
                            break
                    elif sv not in cfa:
                        cast.append((sv, dv))
                if sv == s_exit:
                    break
                p, q = p + 2, q + 2
            for sv, dv in cast or ():
                votes[sv][dv] += 1
        grew = False
        for sv, cnt in votes.items():
            if sv not in cfa:
                cfa[sv] = cnt.most_common(1)[0][0]
                grew = True
        if not grew:
            break
    print("mapped definitions: %d (%d seeded, %d from threads)" % (len(cfa), seeded, len(cfa) - seeded))
    print("definitions with split votes: %d" % sum(1 for c in votes.values() if len(c) > 1))

    if names:
        hit = sum(1 for x in names if x in cfa)
        print("names mapped: %d of %d" % (hit, len(names)))
    if a.out:
        with open(a.out, "w") as out:
            for x in sorted(set(cfa) | set(names)):
                t = cfa.get(x)
                c = votes.get(x, collections.Counter())
                out.write("%04x\t%s\t%d\t%d\t%s\n" % (x, "%04x" % t if t is not None else "----",
                                                    sum(c.values()), len(c), names.get(x, "")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
