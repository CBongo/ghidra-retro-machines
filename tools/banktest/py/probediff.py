#!/usr/bin/env python3
"""Generic differ for the diagnostic probes' output (bead grm-2a2a.7, from grm-2a2a part 2).

The probes (tools/banktest/{probe,bankprobe}/*Probe.java, run with REALROM_EXTRA_POSTSCRIPT=<X>.java on
realrom-test.sh) print through println, so each line lands in the row's headless log as
  INFO  SiteStateProbe.java> SSP bf19 owner=FUN_becf@becf (GhidraScript)
This tool strips that wrapper and diffs two runs' probe lines, so no per-probe diff script is
needed. `ab-test.sh --probe <Probe.java>` calls it for you; use it directly on two kept
REALROM_WORK_DIR trees too.

  probediff.py extract --script NAME[.java] LOG...
      Print the lines that script emitted, de-wrapped, in log order.

  probediff.py diff [--key N] [--ignore RE]... [--tag T]... [--show N] [--allow-empty]
                    [--script NAME[.java]] A B
      A and B are each a file or a directory. A file is a headless .log (needs --script) or an
      already-extracted .probe file. Directories pair files by basename stem (*.probe, else *.log
      minus batch*.log and *.extract.log); stems on one side only are reported.
      Lines are `TAG key detail...`. The first N whitespace fields (default 2) form the key (a
      `name=value` field contributes only `name`, so a changed value reads as changed); per
      key the lines are compared as MULTISETS, so line order never matters. --ignore replaces each
      regex match with `*` before keying (timings, volatile FUN_ names); --tag restricts to lines
      whose first field is T.

Exit 0 = no difference, 1 = differences, 2 = usage error or an EMPTY side. A side with zero probe
lines for a row is a loud error (the probe probably failed to compile or threw on that ref) and
is never reported as "no difference"; --allow-empty downgrades it to a note.
"""
import argparse
import collections
import os
import re
import sys

WRAP = re.compile(r"^INFO\s+(?P<script>[^\s>]+)>\s?(?P<body>.*?)\s*\(GhidraScript\)\s*$")


def script_name(name):
    return name if name.endswith(".java") else name + ".java"


def extract_lines(path, script):
    """De-wrapped println lines emitted by `script` in a headless log, in order."""
    out = []
    with open(path, encoding="utf-8", errors="replace") as f:
        for raw in f:
            m = WRAP.match(raw.rstrip("\r\n"))
            if m and m.group("script") == script and m.group("body").strip():
                out.append(m.group("body").strip())
    return out


def load(path, script):
    if path.endswith(".log"):
        if not script:
            sys.exit("probediff: %s is a .log; --script NAME.java is required" % path)
        return extract_lines(path, script)
    with open(path, encoding="utf-8", errors="replace") as f:
        return [ln.strip() for ln in f if ln.strip()]


def stems(d):
    probes = {f[:-6]: f for f in os.listdir(d) if f.endswith(".probe")}
    if probes:
        return probes
    return {f[:-4]: f for f in os.listdir(d)
            if f.endswith(".log") and not f.startswith("batch") and not f.endswith(".extract.log")}


def prepare(lines, ignores, tags, nkey):
    """-> {key: Counter(line)} after ignore substitution and tag filtering."""
    groups = collections.defaultdict(collections.Counter)
    for ln in lines:
        for rx in ignores:
            ln = rx.sub("*", ln)
        fields = ln.split()
        if not fields or (tags and fields[0] not in tags):
            continue
        # A `name=value` key field keys on `name`, so a changed value reads as ~changed.
        groups[" ".join(f.split("=", 1)[0] for f in fields[:nkey])][ln] += 1
    return groups


def diff_one(name, la, lb, args, ignores):
    """Print one row's report; return (differs, empty_side)."""
    ga = prepare(la, ignores, args.tag, args.key)
    gb = prepare(lb, ignores, args.tag, args.key)
    empty = [s for s, g in (("A", ga), ("B", gb)) if not g]
    print("-- %s --" % name)
    for s in empty:
        print("   %s: ZERO probe lines -- the probe probably failed to compile or threw on this ref"
              % s)
    added = sorted(set(gb) - set(ga))
    removed = sorted(set(ga) - set(gb))
    changed = sorted(k for k in set(ga) & set(gb) if ga[k] != gb[k])
    tags = sorted({k.split()[0] for k in set(ga) | set(gb)})
    print("   %-14s %8s %8s %7s %9s %8s" % ("tag", "lines A", "lines B", "+added", "-removed", "~changed"))
    for t in tags:
        na = sum(sum(c.values()) for k, c in ga.items() if k.split()[0] == t)
        nb = sum(sum(c.values()) for k, c in gb.items() if k.split()[0] == t)
        print("   %-14s %8d %8d %7d %9d %8d" % (
            t, na, nb, sum(k.split()[0] == t for k in added),
            sum(k.split()[0] == t for k in removed), sum(k.split()[0] == t for k in changed)))
    detail = ([("only in B", k) for k in added] + [("only in A", k) for k in removed]
              + [("changed", k) for k in changed])
    for kind, k in detail[:args.show]:
        print("   [%s] %s" % (kind, k))
        a, b = ga.get(k, collections.Counter()), gb.get(k, collections.Counter())
        for ln in sorted(a - b):
            print("     - " + ln)
        for ln in sorted(b - a):
            print("     + " + ln)
    if len(detail) > args.show:
        print("   ... %d more" % (len(detail) - args.show))
    return bool(detail), empty


def cmd_extract(args):
    status = 0
    for p in args.logs:
        try:
            lines = extract_lines(p, script_name(args.script))
        except OSError as e:
            print("probediff: %s" % e, file=sys.stderr)
            status = 2
            continue
        try:
            for ln in lines:
                print(ln)
        except OSError:  # reader closed the pipe (| head); Windows reports EINVAL, not EPIPE
            sys.stderr.close()
            os._exit(status)
    return status


def cmd_diff(args):
    ignores = [re.compile(r) for r in args.ignore]
    script = script_name(args.script) if args.script else None
    da, db = os.path.isdir(args.a), os.path.isdir(args.b)
    if da != db:
        print("probediff: A and B must both be files or both directories", file=sys.stderr)
        return 2
    if da:
        sa, sb = stems(args.a), stems(args.b)
        pairs = [(s, os.path.join(args.a, sa[s]), os.path.join(args.b, sb[s]))
                 for s in sorted(set(sa) & set(sb))]
        for s in sorted(set(sa) - set(sb)):
            print("-- %s -- only in A" % s)
        for s in sorted(set(sb) - set(sa)):
            print("-- %s -- only in B" % s)
        one_sided = bool(set(sa) ^ set(sb))
    else:
        pairs = [(os.path.basename(args.a) + " vs " + os.path.basename(args.b), args.a, args.b)]
        one_sided = False
    n_diff = 0
    empties = []
    for name, pa, pb in pairs:
        differs, empty = diff_one(name, load(pa, script), load(pb, script), args, ignores)
        n_diff += differs
        empties += ["%s:%s" % (name, s) for s in empty]
    print("PROBEDIFF: %d row(s) compared, %d differ%s%s" % (
        len(pairs), n_diff, ", one-sided stems present" if one_sided else "",
        ", EMPTY probe output on " + " ".join(empties) if empties else ""))
    if empties and not args.allow_empty:
        return 2
    return 1 if (n_diff or one_sided) else 0


def self_test():
    """Synthetic round trip: wrapped log -> extract -> multiset diff."""
    import tempfile
    wrap = "INFO  X.java> %s (GhidraScript)  \r\n"
    with tempfile.TemporaryDirectory() as d:
        paths = []
        for name, body in (("a", ["T k1 v1", "T k2 v2", "T k2 v2", "U z 1"]),
                           ("b", ["U z 1", "T k2 v2", "T k2 v9", "T k3 v3"])):
            p = os.path.join(d, name + ".log")
            with open(p, "w", newline="") as f:
                f.write("INFO  noise (Other)\r\nINFO  Y.java> T k1 other (GhidraScript)  \r\n")
                f.writelines(wrap % ln for ln in body)
            paths.append(p)
        assert extract_lines(paths[0], "X.java") == ["T k1 v1", "T k2 v2", "T k2 v2", "U z 1"]
        ns = argparse.Namespace(key=2, tag=[], show=20, ignore=[], allow_empty=False, script="X",
                                a=paths[0], b=paths[1])
        assert cmd_diff(ns) == 1
        ns.b = paths[0]
        assert cmd_diff(ns) == 0
        ns.ignore = ["v\\d"]
        ns.b = paths[1]
        ns.tag = ["U"]
        assert cmd_diff(ns) == 0
    print("self-test OK")
    return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--self-test", action="store_true")
    sub = ap.add_subparsers(dest="cmd")
    ex = sub.add_parser("extract")
    ex.add_argument("--script", required=True)
    ex.add_argument("logs", nargs="+")
    df = sub.add_parser("diff")
    df.add_argument("--script")
    df.add_argument("--key", type=int, default=2)
    df.add_argument("--ignore", action="append", default=[])
    df.add_argument("--tag", action="append", default=[])
    df.add_argument("--show", type=int, default=20)
    df.add_argument("--allow-empty", action="store_true")
    df.add_argument("a", metavar="A")
    df.add_argument("b", metavar="B")
    args = ap.parse_args()
    if args.self_test:
        return self_test()
    if args.cmd == "extract":
        return cmd_extract(args)
    if args.cmd == "diff":
        return cmd_diff(args)
    ap.print_usage(sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
