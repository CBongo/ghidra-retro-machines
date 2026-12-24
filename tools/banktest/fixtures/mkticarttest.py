#!/usr/bin/env python3
"""TI-99/4A cartridge fixtures for TiCartridgeLoader (bead grm-1.12.5).

Usage: mkticarttest.py <output-dir>

  - ticart8.bin   8K ROM with a header: two programs, the second with an odd start address, an interrupt
                  routine, and a word that is no address in the power-up list, which must be ignored
  - titable.c/.d/.g  a cartridge as three dumps: page 0 with an entry table and no header, page 1 with
                  a header of its own, and a GROM
  - tipack.rpk    the same three in a package with a layout.xml
  - tineglist.bin the program list is outside the ROM: refused
  - tinegsize.c   one byte short: refused
  - tineggrom.g   a GROM alone: refused
"""

import io
import os
import sys
import zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bankgen  # noqa: E402

LWPI = "02e08300"
STOP = "10ff"  # JMP to itself
RT = "045b"    # B *R11


def image(size, parts):
    rom = bytearray(size)
    for at, data in parts.items():
        data = bytes.fromhex(data) if isinstance(data, str) else data
        rom[at - 0x6000:at - 0x6000 + len(data)] = data
    return bytes(rom)


def words(*values):
    return b"".join(v.to_bytes(2, "big") for v in values)


def header(power_up=0, programs=0, dsrs=0, subprograms=0, interrupts=0):
    return b"\xaa\x01\x01\x00" + words(power_up, programs, dsrs, subprograms, interrupts)


def entry(following, start, name=""):
    return words(following, start) + bytes([len(name)]) + name.encode("ascii")


def cart8(programs=0x6010):
    return image(0x2000, {
        0x6000: header(power_up=0x1234, programs=programs, interrupts=0x6040),
        0x6010: entry(0x6020, 0x6100, "FIRST"),
        0x6020: entry(0, 0x6181, "GAME TWO"),
        0x6040: entry(0, 0x6200),
        0x6100: LWPI + "06a06140" + STOP,  # BL @>6140
        0x6140: "04c1" + RT,               # CLR R1
        0x6180: "03000000" + LWPI + STOP,  # LIMI 0
        0x6200: "0581" + RT,               # INC R1
    })


def table_page():
    return image(0x2000, {
        0x6010: words(0x6100, 0x6120, 0x0000, 0x6130),  # XML >70 and >71; the 0 ends the table
        0x6100: "04c1" + RT,
        0x6120: "0581" + RT,
        0x6130: "0601" + RT,
    })


def second_page():
    return image(0x2000, {
        0x6000: header(programs=0x6010),
        0x6010: entry(0, 0x6100, "PAGE ONE"),
        0x6100: LWPI + "0720a000" + STOP,  # SETO @>A000
    })


def grom():
    return image(0x1800, {
        0x6000: header(programs=0x6010),
        0x6010: entry(0, 0x6030, "TABLE GAME"),
        0x6030: "0600200f700b",
    })


def package(files, layout):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in [("layout.xml", layout.encode("ascii")), *files.items()]:
            z.writestr(zipfile.ZipInfo(name, (1985, 1, 1, 0, 0, 0)), data)
    return out.getvalue()


LAYOUT = """<?xml version="1.0" encoding="utf-8"?>
<romset version="1.0">
  <resources>
    <rom id="c" file="packc.bin"/>
    <rom id="d" file="packd.bin"/>
    <rom id="g" file="packg.bin"/>
  </resources>
  <configuration>
    <pcb type="paged">
      <socket id="rom_socket" uses="c"/>
      <socket id="rom2_socket" uses="d"/>
      <socket id="grom_socket" uses="g"/>
    </pcb>
  </configuration>
</romset>
"""


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    outdir = sys.argv[1]
    os.makedirs(outdir, exist_ok=True)
    bankgen.write_bytes(outdir, "ticart8.bin", cart8())
    bankgen.write_bytes(outdir, "titable.c", table_page())
    bankgen.write_bytes(outdir, "titable.d", second_page())
    bankgen.write_bytes(outdir, "titable.g", grom())
    bankgen.write_bytes(outdir, "tipack.rpk", package(
        {"packc.bin": table_page(), "packd.bin": second_page(), "packg.bin": grom()}, LAYOUT))
    bankgen.write_bytes(outdir, "tineglist.bin", cart8(programs=0x9000))
    bankgen.write_bytes(outdir, "tinegsize.c", cart8()[:-1])
    bankgen.write_bytes(outdir, "tineggrom.g", grom())


if __name__ == "__main__":
    main()
