"""Extract a file from a DOS 3.3 disk image (.dsk/.do, DOS sector order), optionally from a zip.

Written for grm-1.10.35 (where does Ultima IV's U_LT4 really load?). Prints the catalog, or
writes one file's raw bytes (for a B file: the 4-byte address/length header included, so the
header is visible; pass --strip to drop it). NAME matches the raw name, its ^A form, or the name
with control characters removed.

Usage:
  python -I tools/recon/apple2/dos33_extract.py <image.dsk | archive.zip::member.dsk>          # catalog
  python -I tools/recon/apple2/dos33_extract.py <image> <NAME> <out.bin> [--strip]             # extract

Paths come from arguments only (an image under GRM_APPLE2_ROM_DIR, for instance); nothing is
hardcoded. Standard 35-track, 16-sector images only: no nibble images, no custom formats.
"""
import sys
import zipfile

SECTOR = 256
SECTORS_PER_TRACK = 16
TYPES = {0x00: 'T', 0x01: 'I', 0x02: 'A', 0x04: 'B', 0x08: 'S', 0x10: 'R', 0x20: 'a', 0x40: 'b'}


def read_image(spec):
    if '::' in spec:
        archive, member = spec.split('::', 1)
        with zipfile.ZipFile(archive) as z:
            return z.read(member)
    with open(spec, 'rb') as f:
        return f.read()


def sector(img, track, sec):
    off = (track * SECTORS_PER_TRACK + sec) * SECTOR
    return img[off:off + SECTOR]


def catalog(img):
    vtoc = sector(img, 17, 0)
    t, s = vtoc[1], vtoc[2]
    seen = set()
    while t and (t, s) not in seen:
        seen.add((t, s))
        cat = sector(img, t, s)
        for i in range(7):
            e = cat[0x0B + i * 35:0x0B + (i + 1) * 35]
            if e[0] in (0x00, 0xFF):
                continue
            name = bytes(b & 0x7F for b in e[3:33]).decode('ascii', 'replace').rstrip()
            yield name, e[0], e[1], e[2], int.from_bytes(e[33:35], 'little')
        t, s = cat[1], cat[2]


def file_bytes(img, ts_track, ts_sector):
    out = bytearray()
    t, s = ts_track, ts_sector
    seen = set()
    while t and (t, s) not in seen:
        seen.add((t, s))
        tsl = sector(img, t, s)
        for i in range(122):
            dt, ds = tsl[0x0C + 2 * i], tsl[0x0D + 2 * i]
            if dt == 0 and ds == 0:
                break
            out += sector(img, dt, ds)
        t, s = tsl[1], tsl[2]
    return bytes(out)


def shown(name):
    """A catalog name with control characters as ^A..^_ (Ultima IV hides a Ctrl-A in each)."""
    return ''.join('^' + chr(ord(c) + 0x40) if ord(c) < 0x20 else c for c in name)


def plain(name):
    return ''.join(c for c in name if ord(c) >= 0x20)


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    img = read_image(sys.argv[1])
    if len(sys.argv) == 2:
        for name, t, s, typ, n in catalog(img):
            print(f"{TYPES.get(typ & 0x7F, '?')}{'*' if typ & 0x80 else ' '} {n:3d} T{t:02d}S{s:02d} {shown(name)}")
        return 0
    want, out = sys.argv[2], sys.argv[3]
    for name, t, s, typ, _ in catalog(img):
        if want in (name, shown(name), plain(name)):
            data = file_bytes(img, t, s)
            if (typ & 0x7F) == 0x04:
                addr = int.from_bytes(data[0:2], 'little')
                length = int.from_bytes(data[2:4], 'little')
                print(f"B file: address ${addr:04X} length ${length:04X}")
                data = data[4:4 + length] if '--strip' in sys.argv else data[:4 + length]
            with open(out, 'wb') as f:
                f.write(data)
            print(f"wrote {len(data)} bytes to {out}")
            return 0
    print(f"no file named {want!r}", file=sys.stderr)
    return 1


if __name__ == '__main__':
    sys.exit(main())
