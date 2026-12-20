"""Disassemble a raw image (or joined drive_XXXX.bin dump) at a base address.  Bead grm-i5zg.

Usage:
  python -I tools/recon/c64/dis_bin.py drive <dumpdir> START LEN     join <dumpdir>/drive_*.bin (the
        trace's --dump output; block address in the name) into one image and disassemble START..+LEN
  python -I tools/recon/c64/dis_bin.py ram <dumpdir>/ram.bin START LEN   disassemble a 64K RAM dump
  python -I tools/recon/c64/dis_bin.py prg <file.prg> START LEN     a PRG placed at its own load address
        (first two bytes), e.g. a loader pulled off a disk with d64.py `file` (grm-xmd8)
START and LEN are hex.  Undocumented opcodes print as .byte.
"""
import glob
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "banktest", "py"))
import dis6502 as D  # noqa: E402


def drive_image(d):
    img = bytearray(0x10000)
    for f in glob.glob(os.path.join(d, "drive_*.bin")):
        a = int(os.path.basename(f)[6:10], 16)
        b = open(f, "rb").read()
        img[a:a + len(b)] = b
    return img


def prg_image(path):
    b = open(path, "rb").read()
    img = bytearray(0x10000)
    a = b[0] | b[1] << 8
    body = b[2:2 + 0x10000 - a]
    img[a:a + len(body)] = body
    return img


def dis(img, start, n):
    pc, end = start, start + n
    while pc < end:
        op = img[pc]
        if op not in D.OPS:
            print("%04X  %02X          .byte $%02X" % (pc, op, op))
            pc += 1
            continue
        mn, mode = D.OPS[op]
        k = D.MODES[mode]
        lo, hi = img[(pc + 1) & 0xFFFF], img[(pc + 2) & 0xFFFF]
        w = lo | hi << 8
        t = {"imp": "", "acc": " A", "imm": " #$%02X" % lo, "zp": " $%02X" % lo, "zpx": " $%02X,X" % lo,
             "zpy": " $%02X,Y" % lo, "izx": " ($%02X,X)" % lo, "izy": " ($%02X),Y" % lo,
             "abs": " $%04X" % w, "abx": " $%04X,X" % w, "aby": " $%04X,Y" % w, "ind": " ($%04X)" % w,
             "rel": " $%04X" % ((pc + 2 + (lo - 256 if lo > 127 else lo)) & 0xFFFF)}[mode]
        raw = " ".join("%02X" % img[(pc + i) & 0xFFFF] for i in range(k))
        print("%04X  %-9s  %s%s" % (pc, raw, mn, t))
        pc += k


if __name__ == "__main__":
    kind, src, s, n = sys.argv[1:5]
    if kind == "drive":
        image = drive_image(src)
    elif kind == "prg":
        image = prg_image(src)
    else:
        image = open(src, "rb").read()
    dis(image, int(s, 16), int(n, 16))
