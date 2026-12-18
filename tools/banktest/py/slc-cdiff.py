"""Compare two SwitchLabelCensus C dumps (GRM_SLC_CDIR) from two decompiler builds (grm-hf5h.36).

Usage:
  python -I tools/banktest/py/slc-cdiff.py <baseline cdir> <candidate cdir> [--show N]

Each dir holds <program>/<function>@<entry>.c, one file per decompiled switch function, written
by a realrom-test.sh run with REALROM_EXTRA_POSTSCRIPT=SwitchLabelCensus.java GRM_SLC_CDIR=<dir>.
For every function in both dirs whose text differs, it reports whether the change is a pure
REORDER (the same lines, in another order) and, in the candidate, whether every `default:` is the
last label of its switch (no `case` at its indent before the switch's closing brace). It prints a
unified diff of the first N non-reorder or default-not-last functions (--show, default 3).
"""
import difflib
import re
import sys
from pathlib import Path

# --normalize: what moving a case changes besides the order. The case that becomes last loses its
# `break;` and the one before it gains one, and a goto target is named after the first switch case
# that reaches it in print order (switchD_<switch>_caseD_<label>).
SWITCH_LABEL = re.compile(r"\bswitchD_\w+")


def normalized(lines):
    return sorted(SWITCH_LABEL.sub("switchD_*", ln) for ln in lines if ln.strip() != "break;")


def indent(line):
    return len(line) - len(line.lstrip(" "))


def default_not_last(lines):
    """Returns the line numbers of `default:` labels followed by a `case` in the same switch."""
    bad = []
    for i, ln in enumerate(lines):
        if ln.strip() != "default:":
            continue
        k = indent(ln)
        for nxt in lines[i + 1:]:
            s = nxt.strip()
            if not s:
                continue
            if indent(nxt) < k or (indent(nxt) == k and s.startswith("}")):
                break  # the switch's closing brace sits at the case labels' indent
            if indent(nxt) == k and s.startswith("case ") and s.endswith(":"):
                bad.append(i + 1)
                break
    return bad


def main(argv):
    if len(argv) < 3:
        sys.exit(__doc__)
    a, b = Path(argv[1]), Path(argv[2])
    show = int(argv[argv.index("--show") + 1]) if "--show" in argv else 3
    fa = {p.relative_to(a) for p in a.rglob("*.c")}
    fb = {p.relative_to(b) for p in b.rglob("*.c")}
    same = changed = reorder = 0
    odd = []
    notlast = []
    for rel in sorted(fa & fb):
        ta = (a / rel).read_text(encoding="utf-8").splitlines()
        tb = (b / rel).read_text(encoding="utf-8").splitlines()
        nl = default_not_last(tb)
        if nl:
            notlast.append((rel, nl))
        if ta == tb:
            same += 1
            continue
        changed += 1
        if sorted(ta) == sorted(tb):
            reorder += 1
        elif "--normalize" in argv and normalized(ta) == normalized(tb):
            reorder += 1
        else:
            odd.append(rel)
    print("functions: both=%d same=%d changed=%d (reorder-only=%d, other=%d) only-base=%d only-cand=%d"
          % (len(fa & fb), same, changed, reorder, len(odd), len(fa - fb), len(fb - fa)))
    print("candidate default: not last in its switch: %d function(s)" % len(notlast))
    for rel, lines in notlast:
        print("  DEFAULT-NOT-LAST %s lines %s" % (rel, ",".join(map(str, lines[:5]))))
        if "--context" in argv:
            tb = (b / rel).read_text(encoding="utf-8").splitlines()
            for n in lines[:2]:
                for k in range(max(0, n - 4), min(len(tb), n + 12)):
                    print("    %5d %s" % (k + 1, tb[k]))
    for rel in odd:
        print("  NOT-A-REORDER %s" % rel)
    for rel in (odd + [r for r, _ in notlast])[:show]:
        ta = (a / rel).read_text(encoding="utf-8").splitlines()
        tb = (b / rel).read_text(encoding="utf-8").splitlines()
        print("=== %s" % rel)
        for d in difflib.unified_diff(ta, tb, "base", "cand", n=2, lineterm=""):
            print(d)
    return 1 if odd or notlast else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
