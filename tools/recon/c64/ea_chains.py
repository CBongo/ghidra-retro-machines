"""Read EA PirateSlayer / PirateBusters fast-loader chains straight from a .d64 or .g64.  Bead grm-i5zg.

Usage:
  python -I tools/recon/c64/ea_chains.py chain <image> T/S [T/S ...]        follow each chain: blocks, load
        address (sector bytes 2/3 XOR $EA), the bytes it delivers
  python -I tools/recon/c64/ea_chains.py stage <image> T/S OUT.bin [--ram RAM.bin]   write the decoded stage
        (data XOR $EA, without its load address); --ram compares it with a 64K RAM dump (vsf.py ram)
  python -I tools/recon/c64/ea_chains.py calls <image> T/S                  decode the stage and list its
        loader calls LDY #t / LDX #s / LDA #cmd / JSR $0200 (A, Y=track, X=sector, any order)
  python -I tools/recon/c64/ea_chains.py start <image>                      PirateBusters 2.0: derive the first
        chain's T/S from the drive stages on disk (35/13, then each stage it loads and runs)

The drive code of both loader versions streams a chain by the ordinary T/S links, unencrypted on the wire:
the first sector's bytes 2/3 are the load address and the data starts at byte 4, later sectors at byte 2; a
last sector (link track 0) delivers link_sector bytes from byte 2 (drive $03EE sends $0701 then that many).
The C64 side XORs address and data with $EA.  Where a chain starts is set by the drive code, which LOADER
uploads from timer-keyed encrypted bytes (see pirateslayer_trace.py): PirateSlayer 3/0, PirateBusters 2.0
(Bard's Tale I original) 1/1.  The first stage ($C000 on both Bard's Tales) then asks for the rest through
the C64 entry $0200 with A = command, Y = track, X = sector.

PirateBusters 2.0 start (`start`): the uploaded drive code reads 35/13, XORs bytes 4..259 with $AA into drive
$0700 and runs it.  That stage checks a raw signature (track 37 on Bard's Tale I) and on a pass sets
LDA #t STA $18 LDA #s STA $19 and JMP $0203 (load and run the next stage at t/s: 35/14), or, in the last stage,
RTS with the start T/S in $18/$19 (fail paths load $18/$19 from memory instead: 33/0).  Back in the resident
code, Ultimate Wizard's $0348 is INC $19 (start = pass T/S + 1 sector: 1/0 -> 1/1); Bard's Tale I's is
LDA #1 STA $18 STA $19 (1/1 whatever the check said).  Both give pass T/S + 1 sector.  The resident code
itself is not readable statically (LOADER uploads it from CIA-timer-keyed bytes).  A crack that replaces 35/13
with LDA #1 STA $18 LDA #0 STA $19 RTS (uwizrd1p.d64) reads as the same start.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import d64  # noqa: E402
import g64  # noqa: E402


def load_image(path):
    """Sector image bytes in .d64 layout: a .g64 is decoded first (missing sectors zero-filled)."""
    raw = open(path, "rb").read()
    if raw[:8] != b"GCR-1541":
        return raw
    out = bytearray()
    for t in range(1, 36):
        try:
            secs, _ = g64.sectors(g64.full_track(raw, t)[0])
        except ValueError:
            secs = {}
        for s in range(g64.SECTORS[t - 1]):
            v = secs.get(s)
            out += v["data"] if v else bytes(256)
    return bytes(out)


def chain(img, t, s):
    """(load address, delivered bytes still XOR $EA, [(t, s), ...])."""
    out, path, seen = bytearray(), [], set()
    load = None
    while True:
        if (t, s) in seen:
            raise ValueError("chain loops at %d/%d" % (t, s))
        seen.add((t, s))
        path.append((t, s))
        d = d64.sector(img, t, s)
        last = d[0] == 0 or d[0] >= 36
        start = 2
        if load is None:
            load = (d[2] ^ 0xEA) | (d[3] ^ 0xEA) << 8
            start = 4
        out += d[start:2 + d[1]] if last else d[start:]
        if last:
            return load, bytes(out), path
        t, s = d[0], d[1]


def ts(arg):
    t, s = arg.split("/")
    return int(t), int(s)


def calls(stage, load):
    """Loader calls in the stage: (address, A, Y, X) for each JSR $0200 preceded by immediate loads."""
    found = []
    for i in range(len(stage) - 2):
        if stage[i:i + 3] != b"\x20\x00\x02":
            continue
        regs = {}
        j = i - 2
        while j >= 0 and stage[j] in (0xA9, 0xA0, 0xA2) and len(regs) < 3:
            regs.setdefault({0xA9: "A", 0xA0: "Y", 0xA2: "X"}[stage[j]], stage[j + 1])
            j -= 2
        found.append((load + i, regs.get("A"), regs.get("Y"), regs.get("X")))
    return found


def drive_start(img, t=35, s=13, depth=4):
    """(start T/S, [stage T/S ...]) from the PirateBusters 2.0 drive stages; None when the pattern is absent."""
    path = []
    for _ in range(depth):
        path.append((t, s))
        code = bytes(b ^ 0xAA for b in d64.sector(img, t, s)[4:])
        nxt = None
        for i in range(len(code) - 10):
            c = code[i:i + 11]
            if c[0] == 0xA9 and c[2:4] == b"\x85\x18" and c[4] == 0xA9 and c[6:8] == b"\x85\x19":
                if c[8:11] == b"\x4C\x03\x02":
                    nxt = (c[1], c[5])
                    break
                if c[8] == 0x60:
                    return (c[1], c[5] + 1), path
        if nxt is None:
            return None, path
        t, s = nxt
    return None, path


def main(argv):
    if len(argv) < 3 or (len(argv) < 4 and argv[1] != "start"):
        print(__doc__)
        return 2
    cmd, img = argv[1], load_image(argv[2])
    if cmd == "chain":
        for a in argv[3:]:
            load, data, path = chain(img, *ts(a))
            print("%s: %d blocks, load $%04X, %d bytes, ends %d/%d" % (a, len(path), load, len(data), *path[-1]))
    elif cmd == "stage":
        load, data, path = chain(img, *ts(argv[3]))
        dec = bytes(b ^ 0xEA for b in data)
        open(argv[4], "wb").write(dec)
        print("load $%04X, %d bytes, %d blocks" % (load, len(dec), len(path)))
        if "--ram" in argv:
            ram = open(argv[argv.index("--ram") + 1], "rb").read()
            diff = [load + i for i, b in enumerate(dec) if load + i < 0x10000 and ram[load + i] != b]
            print("vs RAM: %d/%d equal; differ at %s" % (len(dec) - len(diff), len(dec),
                                                        " ".join("$%04X" % a for a in diff[:16])))
    elif cmd == "calls":
        load, data, _ = chain(img, *ts(argv[3]))
        dec = bytes(b ^ 0xEA for b in data)
        for addr, a, y, x in calls(dec, load):
            f = (lambda v: "--" if v is None else "%02X" % v)
            line = "$%04X  JSR $0200  A=%s Y=%s X=%s" % (addr, f(a), f(y), f(x))
            if y is not None and x is not None and a is not None and a not in (0x80, 0x90, 0xF0):
                try:
                    cl, cd, cp = chain(img, y, x)
                    line += "   -> chain %d/%d: %d blocks, load $%04X, %d bytes" % (y, x, len(cp), cl, len(cd))
                except ValueError as e:
                    line += "   -> %s" % e
            print(line)
    elif cmd == "start":
        st, path = drive_start(img)
        print("stages %s -> start %s" % (" ".join("%d/%d" % p for p in path),
                                         "%d/%d" % st if st else "not found"))
        if st:
            load, data, cp = chain(img, *st)
            print("chain %d/%d: %d blocks, load $%04X, %d bytes" % (*st, len(cp), load, len(data)))
    else:
        print(__doc__)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
