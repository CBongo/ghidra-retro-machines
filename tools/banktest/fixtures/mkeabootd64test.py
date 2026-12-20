#!/usr/bin/env python3
"""Generate a tiny synthetic EA-style boot disk for the EA boot-image fixture (bead grm-t3n.6).

Usage: mkeabootd64test.py <output-dir>

Writes eabootd64test.d64: a 35-track image holding a synthetic 2562-byte "EA loader" (a USR file
so the PRG loader does not import it; the real one is a PRG) and, in raw sectors T1 S0.., a
5-page boot image encrypted with the key the loader's own bytes imply. D64FileSystem must expose
it as the synthetic member "EA_BOOT_0810.prg" loaded at $0800 and entered at $0810: the name
carries the entry the loader computes from the JMP operand at $C2EF minus the end page and the
checksum (grm-z4va). Entirely synthetic; the loader carries only the few machine-code anchor
bytes the derivation reads by shape (key step, rotating sum, operand fetch, dispatch table, LD#
handler, patch and entry bytecode; grm-xmd8).
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bankgen  # noqa: E402
from mkd64test import SECTORS, offset  # noqa: E402

START_PAGE = 0x08
END_PAGE = 0x0D
ENTRY = 0x0810  # inside the image and not the load address, so the name rule is exercised
# The loader's key-setup bytecode at $C47C (EaBootImage.runKeySetup interprets it, grm-xmd8): the
# two rotating sums, ADC ($C004), and the key stream pointed at $0800 (= START_PAGE here, so crypt()
# can start the stream at the load address). Same bytes as EaBootImageTest.KEY_SETUP_BYTECODE.
REF_TABLE = (0x00, 0x3C, 0x92, 0x3F, 0x67, 0x75, 0x5D, 0xB5, 0xC6, 0x57, 0xAA, 0x81, 0xC1, 0xDB,
             0xDE, 0xE1, 0xE4, 0xE7, 0xEA, 0xED)
KEY_SETUP_BYTECODE = (
    0x05, 0x8F, 0x29, 0x01, 0x64, 0x03, 0xB5, 0xE8, 0x04, 0x63, 0x07, 0x01, 0x29, 0x05, 0xCF, 0xE0,
    0x07, 0x2E, 0xF4, 0x04, 0xAB, 0x07, 0x00, 0x29, 0x04, 0x8D, 0x07, 0x03, 0x29, 0x04, 0x69, 0x07,
    0x02, 0x29, 0x03, 0xC6, 0xED, 0x0E, 0x29, 0xE9, 0x07, 0x92, 0xEF, 0x04, 0x62, 0x07, 0x01, 0x29,
    0x04, 0xA8, 0x07, 0x00, 0x29, 0x04, 0x4C, 0x07, 0x03, 0x29, 0x04, 0x69, 0x07, 0x02, 0x29, 0x03,
    0xC6, 0xED, 0x04, 0x6B, 0x07, 0x01, 0x29, 0x04, 0x63, 0x07, 0x00, 0x29, 0x03, 0xFE, 0xED,
)


def put(prg, addr, *vals):
    for i, v in enumerate(vals):
        prg[2 + addr - 0xC000 + i] = v


def rot_sum(mem, start, count):
    a = 0
    for i in range(count):
        carry = (a >> 7) & 1
        a = (((a << 1) & 0xFF) + mem[start + i] + carry) & 0xFF
    return a


def plain_image():
    return bytes((i * 13 + (i >> 8) + 5) & 0xFF for i in range((END_PAGE - START_PAGE) * 256))


def make_loader(checksum):
    prg = bytearray(2562)
    prg[1] = 0xC0
    for i in range(2, len(prg)):
        prg[i] = (i * 31 + 7) & 0xFF
    prg[5], prg[6], prg[7] = START_PAGE, END_PAGE, checksum
    # Native routines, found by shape (key step with its variables $C6BF/$C6C0, rotating sum).
    put(prg, 0xC4D3, 0xEE, 0xBF, 0xC6, 0xAD, 0xBF, 0xC6, 0xCD, 0xC0, 0xC6, 0xF0, 0x01, 0x60, 0xA9,
        0xFF, 0x8D, 0xBF, 0xC6, 0xEE, 0xC0, 0xC6, 0xAD, 0xC0, 0xC6, 0x60)
    put(prg, 0xC4EB, 0xA0, 0x00, 0x98, 0x0A, 0x71, 0x2C, 0xC4, 0x2E, 0xD0, 0x08, 0xC6, 0x2F, 0x10,
        0x04, 0xAD, 0xC0, 0xC6, 0x60, 0x8D, 0xC0, 0xC6)
    # The interpreter: operand fetch (XOR $292D), dispatch table (ACS order), LD# handler (XOR $6B).
    put(prg, 0xC130, 0xB1, 0x26, 0x49, 0x2D, 0xC8, 0xD0, 0x02, 0xE6, 0x27, 0x85, 0x22, 0xB1, 0x26,
        0xC8, 0xD0, 0x02, 0xE6, 0x27, 0x49, 0x29, 0x85, 0x23)
    put(prg, 0xC100, 0xBD, 0x10, 0xC1, 0x18, 0x69, 0x00, 0x8D, 0x00, 0x00, 0xA9, 0xC3, 0x69, 0x00)
    put(prg, 0xC110, *REF_TABLE)
    put(prg, 0xC300 + 0x67 + 3, 0x49, 0x6B)
    # The loader's own stores into the key step: DEC opcode, wrap $F1.
    put(prg, 0xC440, 0x04, 0xA5, 0x07, 0xFE, 0xED, 0x04, 0x9A, 0x07, 0xCD, 0xED)
    put(prg, 0xC47C, *KEY_SETUP_BYTECODE)
    # The tail that decrements the JMP operand at $C2EF by the end page and the checksum.
    put(prg, 0xC240, 0x05, 0x29, 0xE9, 0x02, 0xB5, 0xE8, 0x05, 0x28, 0xE9, 0x02, 0xB5, 0xE8, 0x09,
        0xC3, 0xEB)
    word = (ENTRY + END_PAGE + checksum) & 0xFFFF
    put(prg, 0xC2EE, 0x4C, word & 0xFF, word >> 8)
    return bytes(prg)


def derive_key(loader):
    mem = bytearray(loader[2:])
    mem[0xC4D3 - 0xC000] = 0xCE
    mem[0xC4E0 - 0xC000] = 0xF1
    return (rot_sum(mem, 0x08, 0x2E6) + mem[4]) & 0xFF, rot_sum(mem, 0x309, 0x227)


def crypt(data, load_addr, c6bf, c6c0):
    out = bytearray(data)
    idx = 0
    while True:
        c6bf = (c6bf - 1) & 0xFF
        if c6bf == c6c0:
            c6bf = 0xF1
            c6c0 = (c6c0 + 1) & 0xFF
            key = c6c0
        else:
            key = c6bf
        for _ in range(4):
            for _ in range(2):
                if idx < len(out):
                    out[idx] ^= key
                idx += 1
            key = (((load_addr + idx) >> 8) & 0xFF) ^ 0x7F
        if key == 0 or idx >= len(out):
            return bytes(out)


def build():
    img = bytearray(sum(SECTORS) * 256)
    bam = offset(18, 0)
    img[bam:bam + 3] = bytes((18, 1, 0x41))
    img[offset(18, 1) + 1] = 0xFF
    plain = plain_image()
    loader = make_loader(sum(plain) & 0xFF)
    c6bf, c6c0 = derive_key(loader)
    enc = crypt(plain, START_PAGE << 8, c6bf, c6c0)
    track, sector = 1, 0
    for p in range(len(enc) // 256):
        base = offset(track, sector)
        img[base:base + 256] = enc[p * 256:(p + 1) * 256]
        sector += 1
        if sector == 20:
            sector, track = 0, track + 1
    # Loader file on track 5 onward (clear of the raw boot sectors on tracks 1-2).
    chunks = [loader[i:i + 254] for i in range(0, len(loader), 254)]
    secs = [(5 + i // 21, i % 21) for i in range(len(chunks))]
    for i, chunk in enumerate(chunks):
        base = offset(*secs[i])
        if i + 1 < len(chunks):
            img[base:base + 2] = bytes(secs[i + 1])
        else:
            img[base:base + 2] = bytes((0, len(chunk) + 1))
        img[base + 2:base + 2 + len(chunk)] = chunk
    entry = offset(18, 1)
    img[entry + 2] = 0x83  # closed USR
    img[entry + 3:entry + 5] = bytes(secs[0])
    img[entry + 5:entry + 21] = b"EA2".ljust(16, b"\xa0")
    return bytes(img)


def main():
    outdir = bankgen.outdir_arg(__file__)
    path = bankgen.write_bytes(outdir, "eabootd64test.d64", build())
    print("wrote %s" % path)


if __name__ == "__main__":
    main()
