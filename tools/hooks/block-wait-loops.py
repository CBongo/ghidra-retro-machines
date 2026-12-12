"""PreToolUse hook: block unbounded sleep-polling wait loops (bead grm-qell).

Written for grm-qell (incident 2026-11-17, grm-hf5h.24: `until grep -q <marker> <log>; do sleep N;
done` spun for 3+ hours on a gate that had already died). Owner ruling 2026-12-12: BLOCK such
loops unless they carry an explicit bound or catch a termination event. No warn-only mode and no
exemption comment.

Wiring: `.claude/settings.json` and `.codex/hooks.json`, PreToolUse, matcher Bash|PowerShell.
Contract: JSON on stdin (`tool_name`, `tool_input.command`); exit 2 + stderr denies the call and
feeds stderr back to the agent; any other exit lets it through.

    python -I tools/hooks/block-wait-loops.py --self-test     # run the fixture table
    echo '{"tool_name":"Bash","tool_input":{"command":"..."}}' | python -I tools/hooks/block-wait-loops.py

It is a heuristic and fails OPEN: any error in the hook itself lets the command through.

A command is a wait loop when a `while`/`until`/C-style `for` loop (or `watch`, or a PowerShell
`do {} while`) contains `sleep`/`Start-Sleep`. `for x in LIST` loops are finite by construction
and never flagged. A wait loop passes when it has a BOUND (timeout N, $SECONDS or a date
deadline, an incrementing attempt counter) or catches a TERMINATION EVENT (kill -0, ps/pgrep,
wait, tasklist, Get-Process, or a marker grep whose alternation includes a failure word).
"""

import json
import re
import sys

MESSAGE = """BLOCKED by tools/hooks/block-wait-loops.py (bead grm-qell): unbounded sleep-polling wait loop.
A loop that sleeps until a marker appears spins forever if the waited run dies without printing it.
AGENTS.md "Long gates: background them, then WAIT for the notification -- never poll":
  - launch the gate with run_in_background: true, end your turn, and the harness re-invokes you; or
  - use Monitor with a filter that matches EVERY terminal state, e.g. 'SUITE OK|SUITE FAIL|REALROM check:|FAIL|Exception'.
If you truly need an in-command wait, make it pass by adding either:
  - a bound: wrap it in `timeout <N> ...`, check a deadline ($SECONDS / date +%s), or count attempts
    (`for i in $(seq 1 N)`, `[ $i -lt N ]`, `((n++ < N))`); or
  - a termination check: `kill -0 $pid` / pgrep / tasklist / wait, or make the marker grep include
    failure markers, e.g. grep -qE 'SUITE OK|SUITE FAIL|FAIL|Exception|ERROR|died'.
"""

QUOTED = re.compile(r"""'[^']*'|"(?:\\.|[^"\\])*\"""")
# loop keyword in command position (start, after ; & | ( { newline); `for x in` is finite, so only
# C-style `for ((` / `for (;` count. `do {` starts a PowerShell do/while.
LOOP = re.compile(
    r"(?:^|[;&|({\n])\s*(?:(?:while|until)\b|for\s*\(\s*\(?\s*[^)]*;|watch\s)|\bdo\s*\{", re.I
)
SLEEP = re.compile(r"\b(?:sleep|Start-Sleep)\b", re.I)

BOUND = [
    re.compile(r"\btimeout\s+(?:-\S+\s+)*\d"),
    re.compile(r"\$\{?SECONDS\b"),
    re.compile(r"\bdate\s+\+?%?s|\bdate\s+\+%s|Get-Date|Stopwatch|\bdeadline\b", re.I),
    re.compile(r"\bseq\s+\d+|\{\d+\.\.\d+\}|\b\d+\.\.\d+\b"),
]
INCREMENT = re.compile(r"\w\+\+|\+\+\$?\w|\+=\s*\d|\$\(\(\s*\$?\w+\s*\+\s*\d|\blet\b")
COMPARE = re.compile(r"-(?:lt|le|gt|ge)\s+\S*\d|<=?\s*\$?\{?\w*\d|\blt\b")
TERMINATION = [
    re.compile(r"\bkill\s+-0\b"),
    re.compile(r"\b(?:pgrep|tasklist|Get-Process|Wait-Process|wait)\b|\bps\s"),
]
FAIL_WORD = re.compile(r"FAIL|Exception|ERROR|\bexit|died|Killed|abort|crash|Traceback", re.I)
MARKER_ALT = re.compile(r"grep\b[^;\n]*\|[^;\n]*|Select-String\b[^;\n]*\|[^;\n]*", re.I)


def is_wait_loop(command: str) -> bool:
    blanked = QUOTED.sub("''", command)
    m = LOOP.search(blanked)
    if not m:
        return False
    if m.group(0).lstrip(" ;&|({\n").lower().startswith("watch"):
        return True
    return bool(SLEEP.search(blanked, m.start()))


def is_bounded_or_terminated(command: str) -> bool:
    if any(p.search(command) for p in BOUND):
        return True
    if INCREMENT.search(command) and COMPARE.search(command):
        return True
    if any(p.search(command) for p in TERMINATION):
        return True
    for m in MARKER_ALT.finditer(command):
        if FAIL_WORD.search(m.group(0)):
            return True
    return False


def verdict(command: str) -> str:
    """Return 'block' or 'allow'."""
    if is_wait_loop(command) and not is_bounded_or_terminated(command):
        return "block"
    return "allow"


FIXTURES = [
    # (expected, command)
    ("block", "until grep -q 'REALROM check' build/h24/run16.txt; do sleep 30; done"),
    ("block", "while ! grep -q 'SUITE OK' log.txt; do sleep 5; done; cat log.txt"),
    ("block", "until [ -f build/done.flag ]; do sleep 10; done"),
    ("block", "while true; do sleep 60; done"),
    ("block", "watch -n 5 tail -3 log.txt"),
    ("block", "while (!(Select-String -Path log.txt -Pattern 'SUITE OK' -Quiet)) { Start-Sleep 10 }"),
    ("block", "do { Start-Sleep 5 } while (-not (Test-Path done.flag))"),
    ("allow", "timeout 900 bash -c \"until grep -q 'REALROM check' log; do sleep 30; done\""),
    ("block", "until grep -q 'REALROM check' log; do sleep 30; done  # a comment is no bound"),
    ("allow", "until tail -5 log | grep -qE 'SUITE OK|SUITE FAIL'; do sleep 10; done"),
    ("allow", "until grep -qE 'REALROM check|Exception' log; do sleep 10; done"),
    ("allow", "while kill -0 $pid 2>/dev/null; do sleep 5; done"),
    ("allow", "until grep -q DONE log || ! kill -0 $pid; do sleep 5; done"),
    ("allow", "for i in $(seq 1 30); do [ -f f ] && break; sleep 2; done"),
    ("allow", "for i in {1..30}; do [ -f f ] && break; sleep 2; done"),
    ("allow", "n=0; while [ ! -f f ] && [ $n -lt 30 ]; do n=$((n+1)); sleep 2; done"),
    ("allow", "n=0; until [ -f f ]; do ((n++ < 30)) || break; sleep 2; done"),
    ("allow", "start=$SECONDS; until [ -f f ] || [ $((SECONDS-start)) -gt 600 ]; do sleep 5; done"),
    ("allow", "end=$(( $(date +%s) + 600 )); while [ $(date +%s) -lt $end ]; do sleep 5; done"),
    ("allow", "while pgrep -f gradle >/dev/null; do sleep 5; done"),
    ("allow", "while (Get-Process -Id 123 -ErrorAction SilentlyContinue) { Start-Sleep 5 }"),
    ("allow", "$d=(Get-Date).AddMinutes(10); while ((Get-Date) -lt $d -and !(Test-Path f)) { Start-Sleep 5 }"),
    ("allow", "for ($i=0; $i -lt 30; $i++) { if (Test-Path f) { break }; Start-Sleep 2 }"),
    ("allow", "sleep 5"),
    ("allow", "sleep 5 && cat log.txt"),
    ("allow", "while read line; do echo \"$line\"; done < f"),
    ("allow", "for f in a.log b.log; do sleep 1; cat $f; done"),
    ("allow", "echo 'until x; do sleep 1; done' > note.txt"),
    ("allow", "bash tools/banktest/build-and-test.sh check"),
    ("allow", "git log --oneline"),
]


def self_test() -> int:
    bad = 0
    for want, cmd in FIXTURES:
        got = verdict(cmd)
        ok = got == want
        bad += not ok
        print(f"{'ok  ' if ok else 'FAIL'} want={want:<5} got={got:<5} {cmd}")
    print(f"{len(FIXTURES) - bad}/{len(FIXTURES)} fixtures passed")
    return 1 if bad else 0


def main() -> int:
    if "--self-test" in sys.argv:
        return self_test()
    try:
        payload = json.load(sys.stdin)
        if payload.get("tool_name") not in ("Bash", "PowerShell", "shell", "local_shell"):
            return 0
        command = payload.get("tool_input", {}).get("command", "")
        if isinstance(command, list):
            command = " ".join(map(str, command))
        if verdict(str(command)) == "block":
            sys.stderr.write(MESSAGE)
            return 2
    except Exception:  # noqa: BLE001  # fail open: a hook bug must not wedge the agent
        return 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
