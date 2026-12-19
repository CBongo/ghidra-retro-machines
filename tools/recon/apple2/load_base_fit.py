"""Score candidate load addresses for an Apple II binary by its own call targets (grm-1.10.37).

Written for grm-1.10.37 (warn when a BIN's header address is wrong, as Ultima IV's ULT4 header
says $2800 but BOOT runs it at $4000). The Java loader (AppleLoadAddressFit) uses the same rule;
this tool exists to calibrate its threshold over a corpus and to answer "where does this file
really run?" for one file.

Rule: every byte $20 (JSR abs) or $4C (JMP abs) is read as an opcode, without decoding, so the
site list does not depend on the base. For a candidate base B, a site's target T is "in range"
when B < T < B+len, and a "hit" when the byte just before T (T-1) is $60 (RTS): a routine starts
right after the previous one ends. Bases are page-aligned from $0800 up to the last one where
the image still ends at or below $C000, plus the header's own base.

Usage:
  python -I tools/recon/apple2/load_base_fit.py <file.bin> <header-base-hex> [--top N]
  python -I tools/recon/apple2/load_base_fit.py --dsk <image.dsk | archive.zip::member.dsk>
  python -I tools/recon/apple2/load_base_fit.py --corpus <dir> [<dir> ...]   # every B file in every .dsk/.do/.zip

With --dsk/--corpus, each B file in a DOS 3.3 catalog is scored at its header base. Nothing is
hardcoded: pass directories (GRM_APPLE2_ROM_DIR's entries, for instance) as arguments.
"""
import os
import sys
import zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import dos33_extract  # noqa: E402

RTS, JSR, JMP = 0x60, 0x20, 0x4C
LOW, HIGH = 0x0800, 0xC000


def targets(data):
    out = []
    for i in range(len(data) - 2):
        if data[i] in (JSR, JMP):
            out.append(data[i + 1] | (data[i + 2] << 8))
    return out


def score(data, tgts, base):
    end = base + len(data)
    inrange = hits = 0
    for t in tgts:
        if base < t < end:
            inrange += 1
            if data[t - base - 1] == RTS:
                hits += 1
    return hits, inrange


def candidates(length, header):
    bases = set(range(LOW, HIGH - length + 1, 0x100)) if length <= HIGH - LOW else set()
    bases.add(header)
    return sorted(bases)


def fit(data, header):
    tgts = targets(data)
    rows = [(b,) + score(data, tgts, b) for b in candidates(len(data), header)]
    return rows


def verdict(rows, header):
    """Same rule as AppleLoadAddressFit.better(): returns (best_row, header_row, warn)."""
    hrow = next(r for r in rows if r[0] == header)
    best = max(rows, key=lambda r: (r[1], -abs(r[0] - header)))
    warn = (best[0] != header and best[1] >= 16 and best[1] >= 4 * max(hrow[1], 1)
            and best[1] * 10 >= best[2])
    return best, hrow, warn


def b_files(img):
    """Yield (name, base, data) for each B file of a DOS 3.3 image."""
    if len(img) != 143360:
        return
    try:
        entries = list(dos33_extract.catalog(img))
    except Exception:  # noqa: BLE001  # not a DOS 3.3 image
        return
    for name, t, s, typ, _n in entries:
        if (typ & 0x7F) != 0x04:
            continue
        try:
            raw = dos33_extract.file_bytes(img, t, s)
        except Exception:  # noqa: BLE001  # broken chain: skip
            continue
        name = dos33_extract.shown(name)
        if len(raw) < 4:
            continue
        base = raw[0] | (raw[1] << 8)
        length = raw[2] | (raw[3] << 8)
        data = raw[4:4 + length]
        if len(data) < 64 or base + len(data) > 0x10000:
            continue
        yield name, base, data


def images_in(path):
    low = path.lower()
    if low.endswith(('.dsk', '.do')):
        with open(path, 'rb') as f:
            yield path, f.read()
    elif low.endswith('.zip'):
        try:
            with zipfile.ZipFile(path) as z:
                for m in z.namelist():
                    if m.lower().endswith(('.dsk', '.do')):
                        yield path + '::' + m, z.read(m)
        except zipfile.BadZipFile:
            return


def report(label, name, base, data, always):
    best, hrow, warn = verdict(fit(data, base), base)
    if warn or always:
        print('%s %s::%s len=%d header $%04X %d/%d best $%04X %d/%d' % (
            'WARN' if warn else 'ok  ', label, name, len(data), base, hrow[1], hrow[2],
            best[0], best[1], best[2]))
    return warn


def main(argv):
    if len(argv) >= 2 and argv[0] == '--corpus':
        n = w = 0
        for d in argv[1:]:
            for root, _dirs, files in os.walk(d):
                for f in files:
                    for label, img in images_in(os.path.join(root, f)):
                        for name, base, data in b_files(img):
                            n += 1
                            w += report(label, name, base, data, False)
        print('%d B files scored, %d would warn' % (n, w))
        return 0
    if len(argv) == 2 and argv[0] == '--dsk':
        img = dos33_extract.read_image(argv[1])
        for name, base, data in b_files(img):
            report(argv[1], name, base, data, True)
        return 0
    if len(argv) >= 2:
        with open(argv[0], 'rb') as f:
            data = f.read()
        header = int(argv[1].lstrip('$').replace('0x', ''), 16)
        top = int(argv[3]) if len(argv) >= 4 and argv[2] == '--top' else 8
        rows = fit(data, header)
        for b, h, r in sorted(rows, key=lambda r: -r[1])[:top]:
            print('$%04X %d/%d%s' % (b, h, r, '  (header)' if b == header else ''))
        best, hrow, warn = verdict(rows, header)
        print('verdict: %s' % ('WARN: $%04X fits better' % best[0] if warn else 'no warning'))
        return 0
    print(__doc__)
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
