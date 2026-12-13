"""EA Apple II disks (Adventure Construction Set): find and undo the per-sector word XOR.

Written for bead grm-1.10.17 (2026-12-12). On ACS Apple disk 1A (and 1B), every 16-bit word of
.dsk FILE sector N (N = track*16 + sector, DOS order as stored in the image) is XORed with N,
little-endian: the even byte with N & $FF, the odd byte with N >> 8. Tracks $0D-$20 of disk 1A
carry it; the boot tracks and T21-T22 do not, and disks 2A/2B are plain. Found by matching the
C64 ACS PRGs (GRM_C64_ROM_DIR) against the image: the data and text are byte-identical apart
from the key, so the C64 files are a known plaintext.

Usage:
  ea_apple_sector_xor.py decrypt <in.dsk> <out.bin>
      apply the XOR to every sector (it is its own inverse); unencrypted tracks come out garbled
  ea_apple_sector_xor.py keys <c64-prg-dir> <in.dsk>
      per image sector, the key pair that maps 12-byte C64 windows onto the image. The key is
      invisible to d2(x)[i] = x[i] ^ x[i+2], so windows are matched in that form first, then
      the key is read back from the raw bytes. A sector the C64 files do not cover prints nothing.
"""
import collections
import glob
import os
import sys

W = 12


def decrypt(d):
    d = bytearray(d)
    for n in range(len(d) // 256):
        for i in range(0, 256, 2):
            d[n * 256 + i] ^= n & 0xFF
            d[n * 256 + i + 1] ^= n >> 8
    return bytes(d)


def d2(x):
    return bytes(x[i] ^ x[i + 2] for i in range(len(x) - 2))


def keys(prgdir, image):
    raw = open(image, "rb").read()
    ri = d2(raw)
    per = collections.defaultdict(collections.Counter)
    for f in sorted(glob.glob(os.path.join(prgdir, "*.PRG")) + glob.glob(os.path.join(prgdir, "*.prg"))):
        data = open(f, "rb").read()
        c = data[2:]
        p = d2(c)
        for i in range(0, len(p) - W, 2):
            win = p[i:i + W]
            if len(set(win)) < 5:
                continue
            j = ri.find(win)
            if j < 0 or ri.find(win, j + 1) >= 0:
                continue
            k = [0, 0]
            for t in range(2):
                k[(j + t) & 1] = raw[j + t] ^ c[i + t]
            per[j // 256][tuple(k)] += 1
    for sec in sorted(per):
        (k0, k1), n = per[sec].most_common(1)[0]
        tot = sum(per[sec].values())
        tag = "" if (k0 | k1 << 8) == sec else "  <-- not the sector index"
        print("T%02XS%X key=$%02X $%02X  %d/%d%s" % (sec // 16, sec % 16, k0, k1, n, tot, tag))


def main():
    if len(sys.argv) == 4 and sys.argv[1] == "decrypt":
        open(sys.argv[3], "wb").write(decrypt(open(sys.argv[2], "rb").read()))
    elif len(sys.argv) == 4 and sys.argv[1] == "keys":
        keys(sys.argv[2], sys.argv[3])
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
