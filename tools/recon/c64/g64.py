"""Read a 1541 .g64 (raw GCR) image: decode its sectors, dump one, or convert to .d64.  Bead grm-i5zg.

Usage:
  python -I tools/recon/c64/g64.py info <image.g64>              per (full) track: length, speed, sectors found,
                                                                 header/data checksum errors, odd blocks
  python -I tools/recon/c64/g64.py sector <image.g64> <t> <s>    hex dump of one decoded sector (data block)
  python -I tools/recon/c64/g64.py d64 <image.g64> <out.d64>     standard 35-track .d64 of the decoded sectors
                                                                 (missing sectors are zero-filled and reported)
  python -I tools/recon/c64/g64.py raw <image.g64> <t> [n]       first n (default 64) raw GCR bytes of a track
Written for the EA PirateBusters 2.0 boot (Bard's Tale I original): its drive code reads ordinary GCR sectors
(1541 ROM $F934 header encode, $F8E0 decode), so a plain decode recovers what it reads; the protection signature
lives elsewhere on the track and is not interpreted here.

Format: "GCR-1541" (8), version, half-track count, max track size (word); then half-track offsets (dword each,
0 = absent) and the same count of speed-zone dwords.  Each track: length word, then raw GCR bytes.  The track is
a circular bit stream; a sync is >= 10 one bits, and the block after it starts at the next zero bit.
Header block (10 GCR bytes -> 8): $08, checksum, sector, track, id2, id1, $0F, $0F.
Data block (325 GCR bytes -> 260): $07, 256 bytes, checksum (XOR of the 256), 2 pad bytes (not checked:
Bard's Tale I's 18/0 and 18/1 end in an invalid code there).
"""
import struct
import sys

GCR = {0x0A: 0, 0x0B: 1, 0x12: 2, 0x13: 3, 0x0E: 4, 0x0F: 5, 0x16: 6, 0x17: 7,
       0x09: 8, 0x19: 9, 0x1A: 10, 0x1B: 11, 0x0D: 12, 0x1D: 13, 0x1E: 14, 0x15: 15}
SECTORS = [21] * 17 + [19] * 7 + [18] * 6 + [17] * 5


def tracks(img):
    if img[:8] != b"GCR-1541":
        raise ValueError("not a G64 image")
    n = img[9]
    offs = struct.unpack_from("<%dI" % n, img, 12)
    speeds = struct.unpack_from("<%dI" % n, img, 12 + 4 * n)
    out = {}
    for ht, o in enumerate(offs):
        if o:
            ln = struct.unpack_from("<H", img, o)[0]
            out[ht + 2] = (img[o + 2:o + 2 + ln], speeds[ht])   # key: half-track number (2 = track 1)
    return out


def bits(raw):
    """The track as a '0'/'1' string, doubled so blocks that wrap past the end decode whole."""
    s = "".join(format(b, "08b") for b in raw)
    return s + s


def decode(bitstr, start, nbytes):
    """nbytes decoded bytes from the GCR bits at start (nbytes*10 bits); None on an invalid 5-bit code."""
    out = bytearray()
    p = start
    for _ in range(nbytes):
        hi = GCR.get(int(bitstr[p:p + 5], 2))
        lo = GCR.get(int(bitstr[p + 5:p + 10], 2))
        if hi is None or lo is None:
            return None
        out.append(hi << 4 | lo)
        p += 10
    return bytes(out)


def blocks(raw):
    """(bit position, first decoded byte, bitstr) for each block after a sync, in track order (one revolution)."""
    b = bits(raw)
    n = len(raw) * 8
    found = []
    i = 0
    while i < n:
        j = b.find("1111111111", i)
        if j < 0 or j >= n:
            break
        k = b.find("0", j)
        if k < 0:
            break
        found.append(k)
        i = k
    return b, found


def sectors(raw):
    """Decode a track: {sector: dict(track, id, data, hdr_ok, data_ok)} pairing each header with the next data
    block, plus a list of notes for blocks that are neither."""
    b, starts = blocks(raw)
    out, notes = {}, []
    pending = None
    for k in starts:
        first = decode(b, k, 1)
        if first == b"\x08":
            h = decode(b, k, 8)
            if h is None:
                notes.append("bad GCR in header at bit %d" % k)
                pending = None
                continue
            ok = h[1] == (h[2] ^ h[3] ^ h[4] ^ h[5])
            pending = dict(sector=h[2], track=h[3], id=bytes([h[5], h[4]]), hdr_ok=ok)
        elif first == b"\x07":
            d = decode(b, k, 258)   # id, 256 bytes, checksum; the 2 pad bytes may be cut short by the gap
            if pending is None:
                notes.append("data block with no header at bit %d" % k)
                continue
            if d is None:
                notes.append("bad GCR in data of sector %d" % pending["sector"])
                pending = None
                continue
            x = 0
            for c in d[1:257]:
                x ^= c
            pending.update(data=d[1:257], data_ok=x == d[257])
            out.setdefault(pending["sector"], pending)
            pending = None
        else:
            notes.append("block id %s at bit %d" % (first.hex() if first else "??", k))
    return out, notes


def full_track(img, t):
    tr = tracks(img).get(2 * t)
    if tr is None:
        raise ValueError("no track %d" % t)
    return tr


def main(argv):
    if len(argv) < 3:
        print(__doc__)
        return 2
    cmd, img = argv[1], open(argv[2], "rb").read()
    if cmd == "info":
        for ht, (raw, speed) in sorted(tracks(img).items()):
            label = "%d" % (ht // 2) if ht % 2 == 0 else "%d.5" % (ht // 2)
            secs, notes = sectors(raw)
            bad = [s for s, v in secs.items() if not (v["hdr_ok"] and v["data_ok"])]
            print("track %-5s len %5d speed %d  sectors %2d %s%s%s" % (
                label, len(raw), speed, len(secs),
                "".join("%d," % s for s in sorted(secs)).rstrip(","),
                "  BAD " + ",".join(map(str, bad)) if bad else "",
                "  [%d other: %s]" % (len(notes), "; ".join(notes[:3])) if notes else ""))
    elif cmd == "sector":
        t, s = int(argv[3]), int(argv[4])
        secs, _ = sectors(full_track(img, t)[0])
        v = secs.get(s)
        if v is None:
            print("sector %d/%d not found" % (t, s))
            return 1
        print("%d/%d header track %d id %s hdr_ok %s data_ok %s" % (t, s, v["track"], v["id"].hex(),
                                                                  v["hdr_ok"], v["data_ok"]))
        for o in range(0, 256, 16):
            print("%02x: %s" % (o, v["data"][o:o + 16].hex(" ")))
    elif cmd == "d64":
        out = bytearray()
        missing = []
        for t in range(1, 36):
            try:
                secs, _ = sectors(full_track(img, t)[0])
            except ValueError:
                secs = {}
            for s in range(SECTORS[t - 1]):
                v = secs.get(s)
                if v is None:
                    missing.append("%d/%d" % (t, s))
                    out += bytes(256)
                else:
                    out += v["data"]
        open(argv[3], "wb").write(out)
        print("wrote %d bytes; %d sectors missing%s" % (len(out), len(missing),
                                                        ": " + " ".join(missing[:40]) if missing else ""))
    elif cmd == "raw":
        t = int(argv[3])
        n = int(argv[4]) if len(argv) > 4 else 64
        print(full_track(img, t)[0][:n].hex(" "))
    else:
        print(__doc__)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
