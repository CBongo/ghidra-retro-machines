#!/usr/bin/env python3
"""Generate the synthetic Atari binary load file fixtures (bead grm-1.11.3).

Usage: mkataritest.py <output-dir>

Writes into <output-dir> (all synthetic, no real program or ROM content):
  - atarixextest.xex   an INIT routine that a later segment loads over, a segment under the OS ROM, a
                       segment that writes a color register, a repeated $FFFF marker and a RUN address
  - atarixetest.xex    an INIT routine that switches a 130XE extended bank in, then a segment at $4000:
                       picks the 130XE and gets a Warning bookmark
  - atarineg.xex       the last segment is cut short: refused
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bankgen  # noqa: E402

MARKER = b"\xff\xff"
RUNAD = 0x02E0
INITAD = 0x02E2


def word(value):
    return value.to_bytes(2, "little")


def seg(start, data):
    """One segment: start, inclusive end, data."""
    return word(start) + word(start + len(data) - 1) + data


def xextest():
    """1: INIT routine at $3000, LDA #$FE / STA $D301 (OS off) / JSR $3009 / RTS; $3009 LDX #$11 / RTS.

    2: INITAD = $3000. 3 (after a repeated marker): the main program over it at $3000, LDA #$22 /
    STA $80 / JMP $3000, and $EA $60 at $3009 where the first segment had $A2 $11 $60,
    whose last byte stays. 4: $C100 under the OS, LDA #$33 / RTS. 5: $D01A (COLBK) = $94.
    6: RUNAD = $3000.
    """
    title = bytes.fromhex("a9fe" "8d01d3" "200930" "60" "a211" "60")
    main = bytes.fromhex("a922" "8580" "4c0030" "0000" "ea60")
    assert len(title) == 12 and len(main) == 11
    return (MARKER + seg(0x3000, title) + seg(INITAD, word(0x3000)) + MARKER + seg(0x3000, main) +
            seg(0xC100, bytes.fromhex("a93360")) + seg(0xD01A, b"\x94") + seg(RUNAD, word(0x3000)))


def xetest():
    """INIT at $0600: LDA #$E3 / STA $D301 / RTS (extended bank 0 in); then code at $4000; RUN $2000."""
    return (MARKER + seg(0x0600, bytes.fromhex("a9e3" "8d01d3" "60")) + seg(INITAD, word(0x0600)) +
            seg(0x4000, bytes.fromhex("a94460")) + seg(0x2000, bytes.fromhex("200040" "60")) +
            seg(RUNAD, word(0x2000)))


def main():
    outdir = bankgen.outdir_arg(__file__)
    bankgen.write_bytes(outdir, "atarixextest.xex", xextest())
    bankgen.write_bytes(outdir, "atarixetest.xex", xetest())
    bankgen.write_bytes(outdir, "atarineg.xex", xextest()[:-1])


if __name__ == "__main__":
    main()
