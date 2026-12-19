#!/usr/bin/env python3
"""Generate the synthetic Apple II program-loader fixtures (bead grm-1.10.4).

Usage: mkappletest.py <output-dir>

Writes into <output-dir> (all entirely synthetic, no real disk or ROM content):
  - applebintest#060900     ProDOS BIN, aux type $0900: a 16-byte program, loaded at $0900
  - applesystest#FF0000     ProDOS SYS: loads and starts at $2000 whatever its aux type says
  - applebastest#FC0801     ProDOS BAS (Applesoft) at $0801: four lines (HOME, CALL -936, CALL 2103, BRUN, REM) then
                            code at $0837 (grm-1.10.11); no machine-code entry point at load
  - applemlitest#FF0000     ProDOS SYS at $2000 making three ProDOS MLI calls (JSR $BF00 / command / params),
                            then three IIc SmartPort calls (JSR $C50D, grm-1.10.39; imported as a IIc):
                            OPEN ($C8), READ ($CA) and a command byte the MLI enum lacks ($E7) (grm-1.10.9)
  - applebanktest#FF0000    ProDOS SYS at $2000 exercising the soft-switch bank strategy (grm-1.10.8): language card
                            RAM bank 2 and bank 1, ROM, and a write through RAMWRT to auxiliary RAM
  - applestrtest#FF0000     ProDOS SYS at $2000: a JSR to a routine whose bytes are all >= $A0 (code that must stay
                            code), then each Apple II string form in a data region (grm-1.10.12)
  - applesingletest.as      AppleSingle (what cc65 emits) holding a BIN with aux type $4000
  - appleromtest#060900     the BIN again, imported with applerom.bin supplied as the IIe ROM
  - applegstest#060900      BIN at $0900 whose entry is CLC; XCE; REP #$30; RTS: 65816 evidence, so an import with
                            no language chosen picks the IIgs (grm-1.10.13)
  - applerom.bin            16 KiB synthetic IIe ROM, byte[i] = (i ^ (i >> 8)) & 0xFF
  - applerawtest.bin        a raw headerless image, imported with -loader-loadAddress 6000
  - applenegtest#040000     ProDOS TXT ($04): a type the loader does not claim
  - applenegtest.txt        plain text: nothing for the loader to go on
  - appledsktest.dsk        a DOS 3.3 disk holding one B member APPLEDSKTEST (load $2000),
                            drilled into through Dos33FileSystem (built by mkdos33test.py)

The 16-byte program is A9 00 60 01 02 ... 0D everywhere, except that byte 8 is a per-fixture tag.
The tag was a workaround: run-banktest.sh's candidate cache once keyed on the fixture's bytes
alone, so two fixtures with identical content shared one cached dump and the second was blessed
with the first's output. The key now also holds the row name and file name (grm-k160); the tags
stay so the goldens do not move.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bankgen  # noqa: E402
import mkdos33test  # noqa: E402

PROGRAM = bytes((0xA9, 0x00, 0x60)) + bytes(range(1, 14))


def program(tag):
    """PROGRAM with byte 8 (past the 8 bytes the checks read, before the last) set to `tag`."""
    return PROGRAM[:8] + bytes((tag,)) + PROGRAM[9:]


def basic_program():
    """A ProDOS BAS (Applesoft) program at $0801 with real tokens and two CALLs (grm-1.10.11).

        10 HOME : CALL -936          ($FC58, ROM: noted, not marked)
        20 CALL 2103                 (inside the image: a function there)
        30 PRINT CHR$(4)"BRUN GAME"  (the real program, bookmarked)
        40 REM HI

    Tokens are stored without spaces, as Applesoft crunches them, except inside the string and
    the REM. After the $0000 end link comes LDA #0 / RTS at $0837 (2103).
    """
    lines = [
        (10, bytes.fromhex("97" "3a" "8c" "c9") + b"936"),
        (20, bytes.fromhex("8c") + b"2103"),
        (30, bytes.fromhex("ba" "e7") + b'(4)"BRUN GAME"'),
        (40, bytes.fromhex("b2") + b" HI"),
    ]
    out = bytearray()
    at = 0x0801
    for number, text in lines:
        nxt = at + 4 + len(text) + 1
        out += nxt.to_bytes(2, "little") + number.to_bytes(2, "little") + text + b"\x00"
        at = nxt
    out += b"\x00\x00"
    assert 0x0801 + len(out) == 0x0837
    return bytes(out) + bytes.fromhex("a90060")


def mli_program():
    """A ProDOS SYS program at $2000: three MLI calls with inline command and parameter pointer.

    $2000 JSR $BF00 / $C8 / .word $2020 (OPEN); BCS $2018; JSR $BF00 / $CA / .word $2028 (READ);
    JSR $BF00 / $E7 / .word $2038 (a command the enum lacks); RTS; padding; $2018 RTS (the error
    exit); then the three parameter lists at $2020, $2028 and $2038 and a pathname at $2040.
    """
    code = bytes.fromhex("2000bf" "c8" "2020" "b010" "2000bf" "ca" "2820" "2000bf" "e7" "3820" "4c6020")
    code += bytes((0xEA,)) * (0x18 - len(code)) + bytes((0x60,))
    code += bytes((0xEA,)) * (0x20 - len(code))
    code += bytes.fromhex("03" "4020" "0030" "00")  # OPEN: count 3, pathname $2040, buffer $3000, ref
    code += bytes((0x00,)) * (0x28 - len(code))
    code += bytes.fromhex("04" "00" "0040" "0001" "0000")  # READ: count 4, ref, data $4000, count
    code += bytes((0x00,)) * (0x38 - len(code))
    code += bytes.fromhex("01" "5a")  # the unknown call's list: count 1
    code += bytes((0x00,)) * (0x40 - len(code))
    code += bytes((4,)) + b"TEST"
    # IIc SmartPort calls (grm-1.10.39; the row imports as -loader-machine iic), reached by the JMP that ends the MLI calls: $2060 JSR $C50D / $00
    # (STATUS) / .word $2080; $2066 JSR $C50D / $04 (CONTROL) / .word $2090; $206C JSR $C50D / $01
    # (READ_BLOCK) / .word $20A0; $2072 RTS. Their parameter lists follow.
    code += bytes((0xEA,)) * (0x60 - len(code))
    code += bytes.fromhex("200dc5" "00" "8020" "200dc5" "04" "9020" "200dc5" "01" "a020" "60")
    code += bytes((0x00,)) * (0x80 - len(code))
    code += bytes.fromhex("03" "01" "0030" "00")  # STATUS: count 3, unit 1, status list $3000, code 0
    code += bytes((0x00,)) * (0x90 - len(code))
    code += bytes.fromhex("03" "01" "0040" "02")  # CONTROL: count 3, unit 1, control list $4000, code 2
    code += bytes((0x00,)) * (0xA0 - len(code))
    code += bytes.fromhex("03" "01" "0050" "070000")  # READ_BLOCK: count 3, unit 1, buffer $5000, block 7
    return code


def banking_program():
    """A ProDOS SYS program at $2000 whose references must resolve to the live occupant.

    $2000 LDA $C083 / LDA $C083 (language card: read RAM, write RAM, bank 2); $2006 LDA $D123 and
    $2009 STA $D124 (LC2_MAIN); $200C LDA $C082 (read ROM, write protected); $200F LDA $E000 (ROM_E000);
    $2012 STA $C005 (RAMWRT on); $2015 STA $0300 (writes auxiliary RAM) and $2018 LDA $0300 (reads
    main); $201B LDA $C08B (bank 1, RAM); $201E LDA $D123 (LC1_MAIN);
    then four JSRs to helpers that hold the soft-switch accesses (grm-1.10.32), each followed by LDA $D130:
    $2021 helper A $2040 (LC bank 2) -> LC2_MAIN; $2027 helper B $2050 (bank 1) -> LC1_MAIN; $202D helper A
    again -> LC2_MAIN; $2033 helper C $2060 (LDA $C082, ROM) -> RAM; $2039 JMP $2070.
    Display switches (grm-1.10.32 item 4), RAMWRT still on: $2070 STA $C001 (80STORE on);
    $2073 LDA $C055 (PAGE2) / $2076 STA $0400 -> TEXT1_AUX; $2079 LDA $C057 (HIRES) /
    $207C STA $2000 -> HIRES1_AUX; $207F LDA $C054 (PAGE1) / $2082 STA $0400 -> main (80STORE
    beats RAMWRT); $2085 LDA $C056; $2088 STA $C000 (80STORE off); $208B RTS.
    """
    code = bytes.fromhex(
        "ad83c0" "ad83c0" "ad23d1" "8d24d1" "ad82c0" "ad00e0" "8d05c0" "8d0003" "ad0003"
        "ad8bc0" "ad23d1"
        # helper calls (grm-1.10.32): $2021..$2039, helpers at $2040 / $2050 / $2060
        "204020" "ad30d1" "205020" "ad30d1" "204020" "ad30d1" "206020" "ad30d1" "4c7020")
    code += bytes((0xEA,)) * (0x40 - len(code))
    code += bytes.fromhex("ad83c0" "ad83c0" "60")  # $2040 helper A: LC bank 2, RAM read+write
    code += bytes((0xEA,)) * (0x50 - len(code))
    code += bytes.fromhex("ad8bc0" "ad8bc0" "60")  # $2050 helper B: LC bank 1, RAM read+write
    code += bytes((0xEA,)) * (0x60 - len(code))
    code += bytes.fromhex("ad82c0" "60")  # $2060 helper C: ROM read, write protected
    code += bytes((0xEA,)) * (0x70 - len(code))
    code += bytes.fromhex(  # $2070 display switches under 80STORE (grm-1.10.32 item 4)
        "8d01c0" "ad55c0" "8d0004" "ad57c0" "8d0020" "ad54c0" "8d0004" "ad56c0" "8d00c0" "60")
    assert len(code) == 0x8C
    return code


def string_program():
    """A ProDOS SYS program at $2000 holding every Apple II string form after its code.

    $2000 JSR $2030 / RTS. $2010 "HELLO" high-bit, zero-terminated; $2018 "CATCH" as DCI (last
    character $48, bit 7 clear); $2020 "APPLE" high-bit with no terminator, then $01; $2040 a
    length-prefixed pathname "/TEST/DATA" (count $0A). $2030 is code made only of bytes >= $A0
    (LDY #$C1 / LDX #$C8 / LDA ($C5),Y / CMP #$CC / RTS): reached by the JSR, it must stay code.
    """
    out = bytearray(0x50)
    out[0x00:0x04] = bytes.fromhex("20302060")
    out[0x10:0x16] = bytes((0xC8, 0xC5, 0xCC, 0xCC, 0xCF, 0x00))
    out[0x18:0x1D] = bytes((0xC3, 0xC1, 0xD4, 0xC3, 0x48))
    out[0x20:0x26] = bytes((0xC1, 0xD0, 0xD0, 0xCC, 0xC5, 0x01))
    out[0x40:0x4B] = bytes((0x0A,)) + b"/TEST/DATA"
    out[0x30:0x39] = bytes.fromhex("a0c1a2c8b1c5c9cc60")
    return bytes(out)


def apple_single(prodos_type, aux, data):
    """An AppleSingle v2 file: real-name (3), ProDOS File Info (11) and data fork (1) entries."""
    name = b"SINGLE"
    info = (0xC3).to_bytes(2, "big") + prodos_type.to_bytes(2, "big") + aux.to_bytes(4, "big")
    entries = 3
    base = 26 + 12 * entries
    layout = [(3, name), (11, info), (1, data)]
    header = (0x00051600).to_bytes(4, "big") + (0x00020000).to_bytes(4, "big")
    header += bytes(16) + entries.to_bytes(2, "big")
    off = base
    table = b""
    body = b""
    for ident, payload in layout:
        table += ident.to_bytes(4, "big") + off.to_bytes(4, "big") + len(payload).to_bytes(4, "big")
        body += payload
        off += len(payload)
    return header + table + body


def main():
    outdir = bankgen.outdir_arg(__file__)
    bankgen.write_bytes(outdir, "applebintest#060900", program(0x08))
    bankgen.write_bytes(outdir, "applesystest#FF0000", program(0x51))
    bankgen.write_bytes(outdir, "applemlitest#FF0000", mli_program())
    bankgen.write_bytes(outdir, "applebanktest#FF0000", banking_program())
    bankgen.write_bytes(outdir, "applestrtest#FF0000", string_program())
    bankgen.write_bytes(outdir, "applebastest#FC0801", basic_program())
    bankgen.write_bytes(outdir, "applesingletest.as", apple_single(0x06, 0x4000, program(0x08)))
    bankgen.write_bytes(outdir, "appleromtest#060900", program(0x52))
    bankgen.write_bytes(outdir, "applegstest#060900", bytes.fromhex("18fbc23060") + PROGRAM[5:15] + b"\x0d")
    bankgen.write_bytes(outdir, "applerom.bin", bytes((i ^ (i >> 8)) & 0xFF for i in range(0x4000)))
    bankgen.write_bytes(outdir, "applerawtest.bin", program(0x44))
    bankgen.write_bytes(outdir, "applenegtest#040000", b"HELLO, APPLE\r")
    bankgen.write_bytes(outdir, "applenegtest.txt", b"HELLO, APPLE\r")
    bankgen.write_bytes(outdir, "appledsktest.dsk", mkdos33test.build("APPLEDSKTEST", "do"))


if __name__ == "__main__":
    main()
