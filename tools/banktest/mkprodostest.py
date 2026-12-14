#!/usr/bin/env python3
"""Generate tiny synthetic ProDOS volumes for the ProdosFileSystem headless fixtures (bead grm-1.10.6).

Usage: mkprodostest.py <output-dir>

Writes three images, each holding exactly one program (the Apple loader imports every member):
  prodosdsk.dsk   140K in DOS sector order: a SYS file PRODOSSYS (type $FF) in subdirectory SUB,
                  so the member path is SUB/PRODOSSYS#FF0000 and the loader starts it at $2000
  prodos2mg.2mg   an 800K volume in a 2IMG wrapper (ProDOS order): a BIN PRODOSBIN, aux $0900
  prodospo.po     an 800K raw .po: a BIN PRODOSPO, aux $6000
Each program is the 16-byte mkappletest.py program with its own tag byte, so the fixtures differ
in content. Entirely synthetic; no real disk content.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bankgen  # noqa: E402
import mkappletest  # noqa: E402

PO = [0, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 15]


class Volume:
    """A ProDOS volume of `total` blocks with seedling files (data of at most 512 bytes)."""

    def __init__(self, name, total):
        self.blk = [bytearray(512) for _ in range(total)]
        self.total = total
        self.next = 6
        self.slots = {2: 1}
        h = self.blk[2]
        h[4] = 0xF0 | len(name)
        h[5:5 + len(name)] = name.encode("ascii")
        h[0x23] = 0x27
        h[0x24] = 0x0D
        h[0x27:0x29] = (3).to_bytes(2, "little")
        h[0x29:0x2B] = total.to_bytes(2, "little")

    def alloc(self):
        b = self.next
        self.next += 1
        return b

    def entry(self, dirkey, storage, name, ftype, key, eof, aux):
        slot = self.slots[dirkey]
        assert slot < 13
        self.slots[dirkey] = slot + 1
        d = self.blk[dirkey]
        o = 4 + slot * 0x27
        d[o] = (storage << 4) | len(name)
        d[o + 1:o + 1 + len(name)] = name.encode("ascii")
        d[o + 0x10] = ftype
        d[o + 0x11:o + 0x13] = key.to_bytes(2, "little")
        d[o + 0x15:o + 0x18] = eof.to_bytes(3, "little")
        d[o + 0x1E] = 0xC3
        d[o + 0x1F:o + 0x21] = aux.to_bytes(2, "little")

    def file(self, dirkey, name, ftype, aux, data):
        assert len(data) <= 512
        key = self.alloc()
        self.blk[key][:len(data)] = data
        self.entry(dirkey, 1, name, ftype, key, len(data), aux)

    def directory(self, dirkey, name):
        key = self.alloc()
        d = self.blk[key]
        d[4] = 0xE0 | len(name)
        d[5:5 + len(name)] = name.encode("ascii")
        d[0x23] = 0x27
        d[0x24] = 0x0D
        self.slots[key] = 1
        self.entry(dirkey, 0xD, name, 0x0F, key, 512, 0)
        return key

    def po(self):
        return b"".join(bytes(b) for b in self.blk)

    def dos_order(self):
        assert self.total == 280
        out = bytearray(280 * 512)
        for n in range(280):
            t, b = divmod(n, 8)
            for half in range(2):
                o = (t * 16 + PO[2 * b + half]) * 256
                out[o:o + 256] = self.blk[n][half * 256:half * 256 + 256]
        return bytes(out)


def two_img(data, blocks):
    """A 2IMG wrapper: ProDOS-order format (1), 64-byte header, data at offset 64."""
    h = bytearray(64)
    h[0:4] = b"2IMG"
    h[4:8] = b"TEST"
    h[8:10] = (64).to_bytes(2, "little")
    h[10:12] = (1).to_bytes(2, "little")
    h[12:16] = (1).to_bytes(4, "little")
    h[20:24] = blocks.to_bytes(4, "little")
    h[24:28] = (64).to_bytes(4, "little")
    h[28:32] = len(data).to_bytes(4, "little")
    return bytes(h) + data


def main():
    outdir = bankgen.outdir_arg(__file__)
    v = Volume("PRODOSFS", 280)
    sub = v.directory(2, "SUB")
    v.file(sub, "PRODOSSYS", 0xFF, 0x0000, mkappletest.program(0x61))
    bankgen.write_bytes(outdir, "prodosdsk.dsk", v.dos_order())
    v = Volume("PRODOS2MG", 1600)
    v.file(2, "PRODOSBIN", 0x06, 0x0900, mkappletest.program(0x62))
    bankgen.write_bytes(outdir, "prodos2mg.2mg", two_img(v.po(), 1600))
    v = Volume("PRODOSPO", 1600)
    v.file(2, "PRODOSPO", 0x06, 0x6000, mkappletest.program(0x63))
    bankgen.write_bytes(outdir, "prodospo.po", v.po())


if __name__ == "__main__":
    main()
