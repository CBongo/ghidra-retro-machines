#!/usr/bin/env python3
"""Generate Apple II symbol YAML sets for ghidra-retro-machines from 6502bench SourceGen.

Written for bead grm-1.10.10 (the Apple parallel of gen_c64ref_symbols.py).

Usage:
    python -I tools/gensymbols/gen_apple2_symbols.py <6502bench-checkout> [out_dir] --regs <regs-checkout>

The checkout is a clone of https://github.com/fadden/6502bench (first argument, or
$GRM_6502BENCH_DIR). out_dir defaults to machines/generated. The commit SHA recorded in each
header is read with `git rev-parse HEAD` in the checkout (override with --commit SHA when the
checkout is not a git clone). Other options:
    --regs DIR            a clone of https://github.com/mrkite/regs (or $GRM_REGS_DIR): argument
                          names and types of the IIgs system calls (regs_types.py; grm-1.10.52)
    --exclude-from FILE   a descriptor whose hand-written symbols: addr values are not
                          regenerated (default machines/fragments/apple2-common.yaml, which
                          already names $03F0-$03FE, $BF00 and the hardware vectors).

Source: SourceGen/RuntimeData/Apple/{F8-ROM,Applesoft,DOS33,ProDOS8}.sym65, Apache-2.0
(Copyright 2018 faddenSoft; repo LICENSE and NOTICE.txt). Each generated file's header carries
the URL, commit, license and the NOTICE text, as Apache-2.0 section 4(d) asks.

Sets written (default in machines/fragments/apple2-common.yaml):
    apple2-monitor-rom.yaml    F8-ROM entry points $F800-$FFFF       kind: entry   default on
    apple2-monitor-zp.yaml     F8-ROM zero page $20-$4F              kind: variable  default off
    apple2-applesoft-rom.yaml  Applesoft ROM routines $D000-$F7FF    kind: entry   default off
    apple2-applesoft-zp.yaml   Applesoft zero page                   kind: variable, or label
                               where code is (ZP_CODE)                        default off
    apple2-dos33.yaml          DOS 3.3 vectors, RWTS block           kind: label, or variable
                               for the data (DOS_CODE)                        default on
    apple2-prodos8.yaml        ProDOS 8 global page $BF00-$BFFF      kind: label   default on
    apple2-diskii-slot6.yaml   Disk II slot-6 soft switches $C0E0-$C0EF  kind: label  default on
    apple2gs-io.yaml           IIgs-only registers $C021-$C06F       kind: label   IIgs descriptor only
    apple2gs-calls.yaml        numbers of the Toolbox functions and GS/OS calls, as `lists:` for
                               the enums of apple2gs.yaml (IIgs-ROM.sym65, GSOS.sym65; grm-1.10.48),
                               with argument names and types from regs (grm-1.10.52)
    apple2gs-toolbox-types.yaml  the records and enums those calls use, as `types:` (regs only)

SourceGen does not distinguish ROM versions, so the names are those common to the II+/IIe/IIc
monitor. The $C0xx I/O names are NOT regenerated for the IIe and IIc: Cxxx-IO.sym65 is a union with IIgs and
Disk II names that clash with the hand-written, IIe-TRM-sourced apple2-io set. The IIgs-only
registers ($C021-$C06F, bead grm-1.10.13) are the exception: apple2gs-io.yaml keeps the ones
the hand-written set does not name, plus $C068 (STATEREG; the hand-written set calls it a
$C060 mirror, true on the IIe and not on the IIgs), and is applied to apple2gs.yaml only. Disk II comes
from the separate C08x-DiskII.sym65 instead (grm-1.10.33): it names the slot-BASE addresses
$C080-$C08F; slot n is base + n*$10, so slot 6 is +$60 ($C0E0-$C0EF). Only slot 6 is emitted
(the IIgs registers belong to the future IIgs descriptor). Names keep SourceGen's IWM_ stem with
an _S6 suffix (IWM_MOTOR_ON_S6) so they grep back to the source and cannot be mistaken for the
slot-0 language-card switches at $C080-$C08F that the base addresses coincide with.
"""
import os
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))    # python -I leaves it out
from regs_types import Regs  # noqa: E402  # needs the path above

REGS_URL = "https://github.com/mrkite/regs"
REPO_URL = "https://github.com/fadden/6502bench"
APPLE_DIR = "SourceGen/RuntimeData/Apple"
NOTICE = (
    "This product contains source code or data files from 6502bench.  You can visit the "
    "project web page at https://6502bench.com/ or https://fadden.github.io/6502bench ."
)

# ROM locations that are data (version bytes, tables, constants), not code: kind label, so no
# function is created over them. BAS_CON_* are matched by prefix.
DATA_NAMES = {"MON_VERSION", "MON_ZIDBYTE", "MON_ZIDBYTE2", "MON_RTBL", "MON_TEXT2COPY",
              "BAS_QUARTER"}

# RAM names are `variable`: a byte of data goes under the label where memory has contents, or Ghidra
# tries it as code (grm-oidi, grm-7y4n). These hold code, so they stay plain labels: in zero page the
# USR and function JMPs and the CHRGET routine (TXTPTR is the operand inside it), and DOS's JMPs in
# page 3 and its RWTS entry.
ZP_CODE = [(0x000A, 0x000C), (0x0090, 0x0092), (0x00B1, 0x00C8)]
DOS_CODE = [(0x03D0, 0x03FF), (0xB7B5, 0xB7B5)]

# NAME @ $ADDR [LEN] ;comment    (also accepts decimal addr). '=', '<', '>' lines and
# '@ erase' are constants/directives, not locations.
LINE = re.compile(
    r"^(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s+@\s+(?P<addr>\$[0-9A-Fa-f]+|\d+)"
    r"(?:\s+(?P<len>\$[0-9A-Fa-f]+|\d+))?\s*(?:;(?P<comment>.*))?$"
)


def ram_kind(entries, code):
    """The entries with kind `variable`, but for those in the `code` ranges."""
    return [(a, n, k if any(lo <= a <= hi for lo, hi in code) else "variable", c)
            for a, n, k, c in entries]


def num(text):
    return int(text[1:], 16) if text.startswith("$") else int(text)


def parse_sym65(path):
    out = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        m = LINE.match(raw.strip())
        if not m:
            continue
        comment = (m.group("comment") or "").strip()
        out.append((num(m.group("addr")), m.group("name"), comment))
    return out


def dedupe_names(entries):
    seen = {}
    out = []
    for addr, name, kind, comment in entries:
        if name in seen:
            seen[name] += 1
            name = f"{name}_{seen[name]}"
        else:
            seen[name] = 0
        out.append((addr, name, kind, comment))
    return out


def hand_written_addrs(descriptor):
    """Addresses the descriptor's own symbols: section already names."""
    addrs = set()
    if descriptor is None or not descriptor.is_file():
        return addrs
    in_symbols = False
    for line in descriptor.read_text(encoding="utf-8").splitlines():
        if re.match(r"^[a-z_]+:", line):
            in_symbols = line.startswith("symbols:")
        if in_symbols:
            for m in re.finditer(r"\baddr:\s*(0x[0-9A-Fa-f]+)", line):
                addrs.add(int(m.group(1), 16))
    return addrs


def header(title, sources, sha, changes):
    return [
        f"# {title}",
        "# generated by tools/gensymbols/gen_apple2_symbols.py -- do not hand-edit",
        f"# Source: 6502bench SourceGen {', '.join(sources)} under {APPLE_DIR}/",
        f"# URL:    {REPO_URL}/tree/{sha}/{APPLE_DIR}",
        f"# Commit: {sha}",
        "# License: Apache-2.0 (Copyright 2018 faddenSoft; see the repository LICENSE)",
        f"# NOTICE: {NOTICE}",
        f"# Changes: {changes}.",
    ]


def write_yaml(path, entries, sources, sha, title):
    lines = header(title, sources, sha,
                   "converted from SourceGen .sym65 to this YAML; names and comments kept, "
                   "constants and addresses already named by the descriptor dropped")
    lines.append("entries:")
    for addr, name, kind, comment in entries:
        parts = [f"addr: 0x{addr:04X}", f"name: {name}", f"kind: {kind}"]
        if comment:
            c = comment.replace("\\", "\\\\").replace('"', '\\"')
            parts.append(f'comment: "{c}"')
        lines.append("  - { " + ", ".join(parts) + " }")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


CONSTANT = re.compile(r"^(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s+=\s+\$(?P<value>[0-9A-Fa-f]{4})\b")


def parse_constants(path, tag):
    """(value, name) of the constants under *TAG `tag`; the first name of a value wins."""
    out = {}
    inside = False
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if line.startswith("*TAG"):
            inside = line[4:].strip() == tag
        m = CONSTANT.match(line)
        if inside and m:
            out.setdefault(int(m.group("value"), 16), m.group("name"))
    return sorted(out.items())


# A trailing H is a handle in the source's notation, but this one is a height (grm-1.10.52).
WORDS = {"mnH"}

ARGUMENTS = re.compile(r"=\s+\$(?P<value>[0-9A-Fa-f]{4})\s*;\s*\((?P<args>[^)]*)\)(?P<results>.*)")


def argument_size(arg):
    """Bytes of one argument in the source's notation: Name/4, @pointer, a handle (..H), else a word."""
    size = re.search(r"/(\d+)", arg)
    if size:
        return int(size.group(1))
    return 4 if arg.startswith("@") or (arg.endswith("H") and arg not in WORDS) else 2


def list_size(text):
    """Bytes of a comma-separated list of arguments or results."""
    return sum(argument_size(a.strip()) for a in text.split(",") if a.strip())


def argument_names(args):
    """[(name, kind)] of an argument list; kind is a size in bytes, `pointer` or `handle`."""
    out = []
    for i, arg in enumerate(args, 1):
        name = re.sub(r"/.*", "", arg).lstrip("@").replace("#", "Num")
        name = re.sub(r"\W+", "_", name).strip("_") or f"arg{i}"
        used = {n for n, _ in out}
        unique = name if name not in used else next(
            f"{name}{k}" for k in range(2, 20) if f"{name}{k}" not in used)
        size = argument_size(arg)
        out.append((unique, size if "/" in arg or size == 2 else
                    "pointer" if arg.startswith("@") else "handle"))
    return out


def parse_pops(path, tag):
    """value -> (arguments, result bytes), for the constants under *TAG `tag` with a readable
    argument list. The results follow it after a colon: (Size/4,UserID):Hndl/4."""
    out = {}
    inside = False
    for raw in Path(path).read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if line.startswith("*TAG"):
            inside = line[4:].strip() == tag
        m = ARGUMENTS.search(line)
        if not inside or not m or "..." in m.group("args") or not CONSTANT.match(line):
            continue
        results = re.match(r":([^;\[]*)", m.group("results").strip())
        out.setdefault(int(m.group("value"), 16),
                       (argument_names([a.strip() for a in m.group("args").split(",") if a.strip()]),
                        list_size(results.group(1)) if results else 0))
    return out


def regs_header(sha):
    return [
        f"# Source: mrkite/regs iigs/*.txt, {REGS_URL}/tree/{sha}/iigs",
        f"# Commit: {sha}",
        "# License: BSD-2-Clause, Copyright (c) 2018, Sean Kasun. All rights reserved.",
        "#          (conditions and disclaimer: this repository's NOTICE)",
    ]


def write_types(path, types, sha):
    """The records and enums of `types`, as an include with a `types:` list."""
    lines = ["# Apple IIgs Toolbox and GS/OS records and constants",
             "# generated by tools/gensymbols/gen_apple2_symbols.py -- do not hand-edit",
             *regs_header(sha),
             "# Changes: converted to this YAML; only what a system call uses. A record stops before the",
             "# first field whose size the source does not give.",
             "types:",
             "  - { name: ToolProc, kind: typedef, type: undefined, "
             'comment: "a routine the system calls" }']
    for name, e in types.items():
        if e["kind"] == "enum":
            lines.append(f"  - name: {name}\n    kind: enum\n    size: {e['size']}\n    values:")
            lines += [f"      - {{ value: 0x{v:0{2 * e['size']}X}, name: {n} }}"
                      for v, n in e["values"]]
            continue
        lines.append(f"  - name: {name}\n    kind: {e['kind']}")
        if any("*" in t for _, t, _ in e["fields"]):
            lines.append("    pointer_size: 4")
        union = e["kind"] == "union"
        lines.append("    members:" if union else "    fields:")
        for n, t, offset in e["fields"]:
            at = "" if union else f"offset: 0x{offset:02X}, "
            lines.append(f'      - {{ {at}name: {n}, type: "{t}" }}')
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def write_calls(path, lists, pops, sources, sha, regs, regs_sha):
    lines = header("Apple IIgs system call numbers", sources, sha,
                   "converted from SourceGen .sym65 to this YAML; numbers, names and\n"
                   "# argument sizes only (stack_args: what the call takes off the stack, in the order pushed,\n"
                   "# by size in bytes; results: the bytes of its result, which the caller made room for)")
    lines += ["# Argument names, and types beside or in place of sizes (result_type too), from a second source:",
              *regs_header(regs_sha)]
    lines.append("lists:")
    for name, values in lists:
        lines.append(f"  {name}:")
        for v, n in values:
            size = ""
            if name == "toolbox" and v in pops:
                args = ", ".join(f"{a}: {k}" for a, k in regs.arguments(v, n, pops[v][0]))
                size = f", stack_args: {{ {args} }}" if args else ", pops: 0"
                size += f", results: {pops[v][1]}" if pops[v][1] else ""
                result = regs.result(v, n, pops[v][1])
                size += f", result_type: {result}" if result else ""
            elif name == "gsos":
                size = f", stack_args: {{ params: {regs.gsos_block(v)}, command: 2 }}"
            lines.append(f"    - {{ value: 0x{v:04X}, name: {n}{size} }}")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main():
    args = sys.argv[1:]
    commit = None
    exclude = None
    regs_dir = os.environ.get("GRM_REGS_DIR", "")
    pos = []
    i = 0
    while i < len(args):
        if args[i] == "--commit":
            commit = args[i + 1]
            i += 2
        elif args[i] == "--exclude-from":
            exclude = Path(args[i + 1])
            i += 2
        elif args[i] == "--regs":
            regs_dir = args[i + 1]
            i += 2
        else:
            pos.append(args[i])
            i += 1
    root_arg = pos[0] if pos else os.environ.get("GRM_6502BENCH_DIR", "")
    if not root_arg:
        sys.exit("error: pass a checkout of " + REPO_URL + " or set GRM_6502BENCH_DIR")
    root = Path(root_arg)
    src = root / APPLE_DIR
    if not src.is_dir():
        sys.exit(f"error: {root} has no {APPLE_DIR}")
    if not (Path(regs_dir) / "iigs").is_dir():
        sys.exit("error: pass --regs with a checkout of " + REGS_URL + " or set GRM_REGS_DIR")
    repo = Path(__file__).resolve().parent.parent.parent
    out_dir = Path(pos[1]) if len(pos) > 1 else repo / "machines" / "generated"
    out_dir.mkdir(parents=True, exist_ok=True)
    if exclude is None:
        exclude = repo / "machines" / "fragments" / "apple2-common.yaml"
    if commit is None:
        try:
            commit = subprocess.check_output(
                ["git", "-C", str(root), "rev-parse", "HEAD"], text=True).strip()
        except (OSError, subprocess.CalledProcessError):
            sys.exit("error: not a git checkout; pass --commit SHA")
    taken = hand_written_addrs(exclude)

    def build(entries, kind, keep):
        sel = [(a, n, "label" if n in DATA_NAMES or n.startswith("BAS_CON_") else kind, c)
               for a, n, c in entries if keep(a) and a not in taken]
        sel.sort(key=lambda e: e[0])
        return dedupe_names(sel)

    mon = parse_sym65(src / "F8-ROM.sym65")
    bas = parse_sym65(src / "Applesoft.sym65")
    dos = parse_sym65(src / "DOS33.sym65")
    p8 = parse_sym65(src / "ProDOS8.sym65")

    disk = [(a + 0x60, n + "_S6", c) for a, n, c in parse_sym65(src / "C08x-DiskII.sym65")]

    # IIgs-only: the $C021-$C06F names the IIe set leaves unnamed. $C028 is the IIc Plus ROM
    # bank switch (the IIc descriptor's ROMBANK), not an IIgs register.
    gs = [(a, n, c) for a, n, c in parse_sym65(src / "Cxxx-IO.sym65")
          if 0xC021 <= a <= 0xC06F and a != 0xC028]
    gs_taken = taken - {0xC068}
    gs_entries = sorted(((a, n, "label", c) for a, n, c in gs if a not in gs_taken),
                        key=lambda e: e[0])

    sets = [
        ("apple2-monitor-rom.yaml", build(mon, "entry", lambda a: a >= 0xF800),
         ["F8-ROM.sym65"], "Apple II Monitor ROM entry points"),
        ("apple2-monitor-zp.yaml", ram_kind(build(mon, "label", lambda a: a < 0x100), ZP_CODE),
         ["F8-ROM.sym65"], "Apple II Monitor zero page"),
        ("apple2-applesoft-rom.yaml", build(bas, "entry", lambda a: a >= 0xD000),
         ["Applesoft.sym65"], "Applesoft ROM routines"),
        ("apple2-applesoft-zp.yaml", ram_kind(build(bas, "label", lambda a: a < 0x100), ZP_CODE),
         ["Applesoft.sym65"], "Applesoft zero page"),
        ("apple2-dos33.yaml", ram_kind(build(dos, "label", lambda a: True), DOS_CODE),
         ["DOS33.sym65"], "DOS 3.3 page-3 vectors and RWTS"),
        ("apple2-prodos8.yaml", build(p8, "label", lambda a: True),
         ["ProDOS8.sym65"], "ProDOS 8 system global page"),
        ("apple2-diskii-slot6.yaml", build(disk, "label", lambda a: True),
         ["C08x-DiskII.sym65"], "Apple II Disk II slot-6 soft switches ($C0E0-$C0EF)"),
        ("apple2gs-io.yaml", dedupe_names(gs_entries),
         ["Cxxx-IO.sym65"], "Apple IIgs-only I/O registers ($C021-$C06F)"),
    ]
    for fname, entries, sources, title in sets:
        write_yaml(out_dir / fname, entries, sources, commit, title)
        print(f"{fname}: {len(entries)} entries")
    calls = [
        ("toolbox", parse_constants(src / "IIgs-ROM.sym65", "AppleIIgs-Toolbox-Functions")),
        ("gsos", parse_constants(src / "GSOS.sym65", "AppleIIgs-GSOS-Functions")),
    ]
    pops = parse_pops(src / "IIgs-ROM.sym65", "AppleIIgs-Toolbox-Functions")
    regs = Regs(regs_dir)
    regs_sha = subprocess.check_output(["git", "-C", regs_dir, "rev-parse", "HEAD"], text=True).strip()
    write_calls(out_dir / "apple2gs-calls.yaml", calls, pops, ["IIgs-ROM.sym65", "GSOS.sym65"], commit,
                regs, regs_sha)
    types = regs.reached()
    write_types(out_dir / "apple2gs-toolbox-types.yaml", types, regs_sha)
    print(f"apple2gs-toolbox-types.yaml: {len(types)} types")
    print("apple2gs-calls.yaml: " + ", ".join(f"{len(v)} {n}" for n, v in calls))
    print(f"commit {commit}")


if __name__ == "__main__":
    main()
