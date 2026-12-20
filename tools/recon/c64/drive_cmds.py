"""Survey how C64 programs on .d64 images talk to the drive: DOS command strings, forward and reversed.

Bead grm-5c93 (survey of 2026-12-20).  Usage:
  python -I tools/recon/c64/drive_cmds.py [DIR ...] [--list TYPE[:fwd|rev]]
      DIRs default to GRM_C64_ROM_DIR (`;`-separated); each is read at depth 1 for *.d64 (any case).
      Prints, per command type, "files on disks" that contain it forward and stored reversed.
      --list prints the files behind one cell (e.g. --list M-E:rev), with the bytes around the hit.

Types: M-W (upload to drive RAM), M-E (run in drive RAM), M-R (read drive RAM), B-E (drive reads a
sector and runs it, no upload), B-R, B-P, U1/UA (block read into a buffer), U3-U8 (jump vectors into
the buffers), & (run a USR file).  Reversed storage is common: a loader keeps "M-W lo hi n <data>"
backwards so one `LDA table,X / JSR CIOUT / DEX` loop sends it (EA's fast loader 'F'/'L2', SSI's
FAST1.O/FASTL1.O/TURBO, Acrojet's job-queue write).

Limits, read before quoting a number:
  - U3-U8 and & are two-byte patterns that match ordinary data and text: those rows are noise.
  - A reversed hit followed by two letters (ASCII or screen code) is taken for text ("E-MAIL",
    "RE-BOOT") and dropped; a real reversed command is followed by whatever precedes it in memory.
  - Commands assembled byte by byte, or encrypted (EA PirateSlayer), are invisible to a string scan;
    running the loader (grm-5c93) is the real answer.
"""
import glob
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import d64  # noqa: E402

FWD = {
    "M-W": rb"M-W", "M-E": rb"M-E", "M-R": rb"M-R", "B-E": rb"B-E", "B-R": rb"B-R", "B-P": rb"B-P",
    "U1/UA": rb"U[1A]:", "U3-U8": rb"U[3-8C-H][\x00\x0d\"]", "&": rb"\"&|^&",
}
REV = {
    "M-W": rb"W-M", "M-E": rb"E-M", "M-R": rb"R-M", "B-E": rb"E-B", "B-R": rb"R-B", "B-P": rb"P-B",
    "U1/UA": rb":[1A]U",
}


def is_letter(b):
    return 0x41 <= b <= 0x5A or 0x61 <= b <= 0x7A or 0x01 <= b <= 0x1A


def hits(data, pat, reversed_):
    for m in re.finditer(pat, data):
        nxt = data[m.end():m.end() + 2]
        if reversed_ and len(nxt) == 2 and is_letter(nxt[0]) and is_letter(nxt[1]):
            continue
        yield m.start()


def images(dirs):
    seen = set()
    for d in dirs:
        for p in sorted(glob.glob(os.path.join(d, "*.[dD]64"))):
            key = os.path.normcase(os.path.abspath(p))
            if key not in seen:
                seen.add(key)
                yield p


def survey(dirs):
    """{(way, type): [(image, file name, offset, context)]}, image count, file count."""
    found = {}
    n_img = n_file = 0
    for p in images(dirs):
        try:
            img = open(p, "rb").read()
            ents = list(d64.directory(img))
        except (OSError, ValueError, IndexError):
            continue
        n_img += 1
        for e in ents:
            try:
                data = d64.file_bytes(img, e)
            except (ValueError, IndexError):
                continue
            n_file += 1
            for way, table in (("fwd", FWD), ("rev", REV)):
                for name, pat in table.items():
                    for at in hits(data, pat, way == "rev"):
                        found.setdefault((way, name), []).append(
                            (os.path.basename(p), e["name"], at, data[max(0, at - 6):at + 12]))
                        break
    return found, n_img, n_file


def cell(found, way, name):
    rows = found.get((way, name), [])
    return "%d on %d" % (len(rows), len({r[0] for r in rows}))


def main(argv):
    listing = None
    dirs = []
    i = 0
    while i < len(argv):
        if argv[i] == "--list":
            listing = argv[i + 1]
            i += 2
        else:
            dirs.append(argv[i])
            i += 1
    if not dirs:
        dirs = [d.strip() for d in os.environ.get("GRM_C64_ROM_DIR", "").split(";") if d.strip()]
    if not dirs:
        sys.exit(__doc__)
    found, n_img, n_file = survey(dirs)
    if listing:
        name, _, which = listing.partition(":")
        for way in ([which] if which else ["fwd", "rev"]):
            for img, fname, at, ctx in found.get((way, name), []):
                print("%-4s %-28s %-20r %6d %r" % (way, img, fname, at, ctx))
        return
    print("images %d, files %d (cells: files on disks)" % (n_img, n_file))
    print("%-8s %14s %14s" % ("type", "forward", "reversed"))
    for name in FWD:
        print("%-8s %14s %14s" % (name, cell(found, "fwd", name),
                                    cell(found, "rev", name) if name in REV else "-"))


if __name__ == "__main__":
    main(sys.argv[1:])
