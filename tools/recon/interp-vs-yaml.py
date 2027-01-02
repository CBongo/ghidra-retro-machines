#!/usr/bin/env python3
"""Compare what the interpreter analyzer says about opcodes with a list of their known names.

Written for grm-m36q.7: Final Fantasy III's sound driver against akao/ff3.yaml of
game-music-extraction (any file with lines like `0xC4: {semantic: "volume"}` works).

The log is that of a headless run with GRM_INTERP_TRACE=all.

    python -I interp-vs-yaml.py LOG YAML --table 1881

Prints one line per opcode: the known name, and what the analyzer worked out. The verdict looks only
at names whose effect can be told without knowing the driver (`octave_inc` adds 1, `goto` has a
target in the stream): ok, partial (nothing contradicts it, but it is not complete), DIFFERS, or -
when the name promises nothing that can be checked. Exits 1 when an opcode differs.

DIFFERS does not say who is wrong. A driver can handle an opcode somewhere else than in the table:
FF3us does e5 and e7 where it looks ahead to the next note, which the analyzer now knows about
(grm-m36q.17), and their handlers are a bare RET.
"""
import argparse
import re
import sys

# name pattern -> what the text of the analyzer has to contain
FACTS = [
    (r"goto|jump", r"goto|stream address"),
    (r"loop_start|repeat_start|^loop$", r"repeat, "),
    (r"loop_end|repeat_end", r"end of a repeat"),
    (r"halt|^end", r"return to the interpreter's caller"),
    (r"_inc$", r"(\S.*) = \1 \+ 1|\+= 1"),
    (r"_dec$", r"(\S.*) = \1 - 1|-= 1"),
    (r"noise_on|pitchmod_on|echo_on|slur_on|roll_on", r"\| \$|\$\w+ \| "),
    (r"noise_off|pitchmod_off|echo_off|slur_off|roll_off", r"& ~"),
    (r"_off$", r"= 0"),
    (r"_fade$", r" goes to .* ticks?|at each tick"),
    (r"^portamento(_on)?$", r"at each tick"),
    (r"_set$|^volume$|^pan$|^tempo$|^patch|^program|transpose$|detune$", r"= .*arg1"),
    (r"^nop|unused", r""),
]


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("log")
    ap.add_argument("yaml")
    ap.add_argument("--table", required=True, help="address of the handler table, as in the log")
    ap.add_argument("--width", type=int, default=150)
    args = ap.parse_args()

    names = {}
    with open(args.yaml, encoding="utf-8") as f:
        for line in f:
            m = re.match(r'\s*0x([0-9A-Fa-f]+): \{semantic: "(\w+)"', line)
            if m:
                names[int(m[1], 16)] = m[2]
    does, ops = {}, {}
    with open(args.log, encoding="utf-8", errors="replace") as f:
        for line in f:
            m = re.match(r"INTERP-(DOES|OP) (\S+) (\S+) (\w\w) (.*)", line)
            if m and m[3] == args.table:
                (does if m[1] == "DOES" else ops)[int(m[4], 16)] = m[5]
    if not does or not names:
        sys.exit("no opcodes in the log for that table, or no names in the list")

    count = {}
    for op in sorted(does.keys() | names.keys()):
        name, text = names.get(op, "?"), does.get(op, "")
        whole = re.sub(r"^\S+: ", "", text) + " " + ops.get(op, "")
        fact = next((want for pattern, want in FACTS if re.search(pattern, name)), None)
        done = bool(text) and "not worked out" not in text
        if fact is None:
            verdict = "-"
        elif re.search(fact, whole):
            verdict = "ok"
        else:
            verdict = "DIFFERS" if done else "partial"
        count[verdict] = count.get(verdict, 0) + 1
        print(f"{op:02x} {name:16} {verdict:8} {text[:args.width]}")
    print(", ".join(f"{k} {v}" for k, v in sorted(count.items())))
    sys.exit(1 if "DIFFERS" in count else 0)


if __name__ == "__main__":
    main()
