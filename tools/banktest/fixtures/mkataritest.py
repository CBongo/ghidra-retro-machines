#!/usr/bin/env python3
"""Generate the synthetic Atari binary load file fixtures (bead grm-1.11.3).

Usage: mkataritest.py <output-dir>

Writes into <output-dir> (all synthetic, no real program or ROM content):
  - atarixextest.xex   an INIT routine that a later segment loads over, a segment under the OS ROM, a
                       segment that writes a color register, a repeated $FFFF marker and a RUN address
  - atarixetest.xex    an INIT routine that switches a 130XE extended bank in, then a segment at $4000:
                       picks the 130XE and gets a Warning bookmark
  - ataribanktest.xex  $D301 bank switching on the 800XL: OS off and on by DEC and INC, BASIC on and
                       off by AND and ORA, the self-test ROM, and a call into code under the OS (grm-1.11.6)
  - atarixebanktest.xex  130XE extended banks, and a DEC $D301 inside a called routine (grm-1.11.6)
  - atrtest.atr    a double-density Atari DOS 2 disk holding a text file and ATRTEST.XEX, the same
                   bytes as atarixextest.xex, in sectors that are not in order (grm-1.11.4)
  - atrboot.atr    a single-density boot disk with no file system: four sectors at $0700, the last
                   one reached only by a JSR from the boot continuation (grm-1.11.5). It waits for
                   the trigger, reads sector 5 to $2000 through DSKINV and jumps there; that reads
                   sector 6 to $3000 through SIOV and jumps there (grm-1.11.21)
  - ataritape.cas  a cassette: a boot record, and the program it reads to $2000 through the C:
                   device, with the end of the boot file between them (grm-1.11.16)
  - atariirqtest.xex interrupt handlers installed through SETVBV and by storing a vector
                     (grm-1.11.24), and a timer that must not become code
  - ataridltest.xex  a display list set through SDLSTL: blank lines, two screen addresses, an
                     interrupt, a jump over a 1K boundary (grm-1.11.12); each form of text, and
                     graphics that read as letters (grm-1.11.10)
  - atariciotest.xex calls to CIOV, SIOV and DSKINV with constant blocks, one with a command from
                     memory, and one where two paths meet (grm-1.11.8)
  - ataribasic.bas   a SAVEd BASIC program that calls machine code in every way USR allows
                     (grm-1.11.9)
  - ataricartcopy.car a 128K cartridge that runs from RAM it filled (grm-1.11.25)
  - ataricart8.rom   raw 8K cartridge, started by its header (grm-1.11.11)
  - ataricart16.car  16K cartridge in a .car, with an INIT routine in each half; it calls
                     and reads across the halves
  - ataricart128.car 128K bank-switched cartridge, .car type 14 (grm-1.11.22): the fixed bank calls
                     and reads others, and sets the CPU's NMI vector
  - ataricartneg.car the 16K ROM marked as type 13, a kind that is not mapped: must be refused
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


def banktest():
    """Runs at $2000; each line is one address the checks look at. $C100 holds LDA #$33 / RTS."""
    code = bytes.fromhex(
        "ce01d3"        # 2000 DEC $D301     $FF -> $FE: OS off
        "ad00c0"        # 2003 LDA $C000     RAM_C000
        "8d00d8"        # 2006 STA $D800     RAM_D800
        "2000c1"        # 2009 JSR $C100     code loaded under the OS
        "ee01d3"        # 200C INC $D301     OS on
        "ad00c0"        # 200F LDA $C000     OS_C000
        "ad01d3" "29fd" "8d01d3"  # 2012 2015 2017: BASIC on
        "ad00a0"        # 201A LDA $A000     BASIC
        "ad01d3" "0902" "8d01d3"  # 201D 2020 2022: BASIC off
        "ad00a0"        # 2025 LDA $A000     RAM_A000
        "a97f" "8d01d3"  # 2028 202A: self-test on
        "ad0050"        # 202D LDA $5000     SELFTEST
        "a9ff" "8d01d3" "60")  # 2030 2032 2035
    assert len(code) == 0x36
    return (MARKER + seg(0x2000, code) + seg(0xC100, bytes.fromhex("a93360")) +
            seg(RUNAD, word(0x2000)))


def xebanktest():
    """Runs at $2000 on the 130XE, which the constants $E3 and $EF select."""
    code = bytes.fromhex(
        "a9e3" "8d01d3"  # 2000 2002: extended bank 0
        "200040"        # 2005 JSR $4000     XRAM_0
        "a9ef" "8d01d3"  # 2008 200A: extended bank 3
        "ad0040"        # 200D LDA $4000     XRAM_3
        "a9ff" "8d01d3"  # 2010 2012: main RAM
        "200040"        # 2015 JSR $4000     RAM_4000
        "202020"        # 2018 JSR $2020
        "ad00c0" "60"   # 201B LDA $C000     RAM_C000; 201E
        "ea"
        "ce01d3" "60")  # 2020 DEC $D301 / RTS
    assert len(code) == 0x24
    return MARKER + seg(0x2000, code) + seg(0x4000, b"\x60") + seg(RUNAD, word(0x2000))


def atrdisk(files):
    """A double-density .atr with 128-byte boot sectors. files is a list of (8.3 name, bytes)."""
    sectors = {n: bytearray(256) for n in range(4, 721)}
    free = iter(range(4, 360))
    for number, (name, data) in enumerate(files):
        chunks = [data[i:i + 253] for i in range(0, len(data), 253)]
        chain = [next(free) for _ in chunks][::-1]   # last sector first, to make the links matter
        for i, chunk in enumerate(chunks):
            following = chain[i + 1] if i + 1 < len(chain) else 0
            s = sectors[chain[i]]
            s[:len(chunk)] = chunk
            s[253:] = bytes((number << 2 | following >> 8, following & 0xFF, len(chunk)))
        base, ext = name.split(".")
        entry = bytes((0x42,)) + word(len(chain)) + word(chain[0]) + (
            base.ljust(8) + ext.ljust(3)).encode("ascii")
        sectors[361 + number // 8][number % 8 * 16:number % 8 * 16 + 16] = entry
    sectors[360][0:3] = bytes((2, 0xC3, 0x02))
    body = bytes(384) + b"".join(bytes(sectors[n]) for n in range(4, 721))
    size = len(body) // 16
    return (b"\x96\x02" + word(size & 0xFFFF) + word(256) + bytes((size >> 16,))).ljust(16, b"\0") + body


def bootdisk():
    boot = bytearray(4 * 128)
    boot[0:6] = bytes((0, 4)) + word(0x0700) + word(0x0718)
    boot[0x06:0x13] = bytes.fromhex(
        "208008"        # 0706 JSR $0880
        "a920" "850a"   # 0709 DOSVEC = $0720
        "a907" "850b"
        "18" "60")      # 0711 CLC / RTS: the boot succeeded
    boot[0x18] = 0x60   # 0718 RTS: nothing to initialize
    second = bytes.fromhex(
        "ad8402" "d0fb"                    # 0720 wait until the trigger (STRIG0) is pressed
        "a905" "8d0a03"                    # 0725 sector 5
        "a900" "8d0403" "a920" "8d0503"    # 072A to $2000
        "2053e4" "30fe" "4c0020")          # 0734 JSR DSKINV / BMI * / JMP $2000
    boot[0x20:0x20 + len(second)] = second
    boot[0x180:0x186] = bytes.fromhex("a9008d2f0260")  # 0880 SDMCTL = 0: screen off
    third = bytes.fromhex(
        "a906" "8d0a03" "a930" "8d0503"    # 2000 sector 6 to $3000
        "a940" "8d0303" "2059e4"           # 200A read; JSR SIOV
        "4c0030").ljust(128, b"\0")
    last = bytes.fromhex("200630" "4c0030" "a93360").ljust(128, b"\0")  # 3000 JSR $3006 / JMP $3000
    body = (bytes(boot) + third + last).ljust(720 * 128, b"\0")
    return (b"\x96\x02" + word(len(body) // 16) + word(128)).ljust(16, b"\0") + body


def bootcas():
    """A .cas: a boot record that reads the next file through C: to $2000, whose start is $2000."""
    code = bytes.fromhex(
        "a210"                          # 0606 LDX #$10: IOCB 1
        "a9039d4203a9509d4403a9069d4503"  # OPEN, name at $0650
        "a9049d4a032056e4"              # for reading; JSR CIOV
        "a9079d4203a9009d4403a9209d4503"  # GET CHARACTERS to $2000
        "a9009d4803a9019d49032056e4"    # $100 bytes
        "1860")                         # CLC / RTS: the boot succeeded
    boot = bytearray(128)
    boot[0:6] = bytes((0, 1)) + word(0x0600) + word(0x0640)
    boot[6:6 + len(code)] = code
    boot[0x40:0x43] = bytes.fromhex("4c0020")  # 0640 JMP $2000: the initialization routine
    boot[0x50:0x53] = b"C:\x9b"
    program = bytearray(256)
    program[0:12] = bytes.fromhex(
        "a9008d2f02"            # 2000 SDMCTL = 0
        "a9408d0002" "a920")    # 2005 VDSLST = $2040, an interrupt handler (grm-1.11.32)
    program[12:18] = bytes.fromhex("8d01024c8020")  # 200C ... / JMP $2080
    program[0x40:0x43] = bytes.fromhex("486840")    # 2040 PHA / PLA / RTI
    program[0x80:0x86] = bytes.fromhex("ee00064c8020")  # 2080 INC $0600 / JMP $2080

    def chunk(kind, value, data=b""):
        return kind + word(len(data)) + word(value) + data

    def record(gap, control, data):
        body = b"\x55\x55" + bytes((control,)) + bytes(data).ljust(128, b"\0")
        total = 0
        for b in body:
            total += b
            total = (total & 0xFF) + (total >> 8)
        return chunk(b"data", gap, body + bytes((total,)))

    return (chunk(b"FUJI", 0) + chunk(b"baud", 600) +
            record(20000, 0xFC, boot) + record(250, 0xFE, b"") +
            record(20000, 0xFC, program[:128]) + record(250, 0xFC, program[128:]) +
            record(250, 0xFE, b""))


def irqtest():
    """Runs at $2000. $2130 holds bytes that would decode as code but only a timer count names."""
    code = bytes.fromhex(
        "a000" "a221" "a907" "205ce4"      # 2000 SETVBV: VVBLKD = $2100
        "a920" "8d0002" "a921" "8d0102"    # 2009 VDSLST = $2120
        "a030" "a221" "a901" "205ce4"      # 2013 SETVBV: timer 1 = $2130
        "4c1c20")                          # 201C JMP $201C
    return (MARKER + seg(0x2000, code) + seg(0x2100, bytes.fromhex("e680" "4c62e4")) +
            seg(0x2120, bytes.fromhex("48" "a934" "8d18d0" "68" "40")) +
            seg(0x2130, bytes.fromhex("a90060")) + seg(RUNAD, word(0x2000)))


def dltest():
    """Runs at $2000. The list at $23F0 jumps to $2420; $2500 is set as a list but is not one."""
    code = bytes.fromhex(
        "a9f0" "8d3002" "a923" "8d3102"    # 2000 SDLST = $23F0
        "a200" "a025" "8e02d4" "8c03d4"    # 200A DLIST = $2500
        "ad0026"                           # 2014 LDA $2600: a reference to the text
        "4c1720")                          # 2017 JMP $2017
    first = bytes.fromhex("707070" "420040" "0202" "82" "012024")
    second = bytes.fromhex("5d0050" "0d0d0d" "460060" "41f023")
    screen = bytes(c - 0x20 for c in b"  A LINE OF 40 CHARACTERS".ljust(40)) + b"\x55" * 40
    color = bytes(c - 0x20 | 0x80 for c in b"TWENTY PER LINE".ljust(20))
    text = (b"NEXT FILE PLEASE\x9b" b"D1:GAME.DAT\x9b" b"E:\x9b"
            b"LOA\xc4" b"SAV\xc5" b"RU\xce" b"\x00" b"UUUU\xaa" b"UUU\xaa" b"\x00" b"UUUUUU\x9b")
    return (MARKER + seg(0x2000, code) + seg(0x23F0, first) + seg(0x2420, second) +
            seg(0x2500, bytes(64)) + seg(0x2600, text) + seg(0x4000, screen) +
            seg(0x6000, color) + seg(RUNAD, word(0x2000)))


def ciotest():
    """Runs at $2000; a file name at $2180 and a message at $2190."""
    code = bytes.fromhex(
        # 2000 OPEN #1 for reading, through X
        "a210" "a9039d4203" "a9809d4403" "a9219d4503" "a9049d4a03" "a9009d4b03" "2056e4"
        # 201E GET CHARACTERS #1: 512 bytes to $3000, stored directly
        "a9078d5203" "a9008d54038d5803" "a9308d5503" "a9028d5903" "a210" "2056e4"
        # 203A PUT RECORD #0, the message
        "a200" "a9099d4203" "a9909d4403" "a9219d4503" "a9209d48038a9d4903" "2056e4"
        # 2057 a command from memory: no comment
        "a210" "a5809d4203" "2056e4"
        # 2061 two paths meet at the call: no comment
        "a210" "a9039d4203" "9005" "a9059d4203" "2056e4"
        # 2072 SIO: read sector 720 of D1: to $3200
        "a9318d0003" "a9018d0103" "a9528d0203" "a9408d0303" "a9008d0403" "a9328d0503"
        "a9d08d0a03" "a9028d0b03" "2059e4"
        # 209D DSKINV: write from $3300, the sector number counted up; tried again on an error
        "a9508d0203" "a9008d0403" "a9338d0503" "ee0a03" "2053e4" "30fb"
        # 20B4 the same command, but the retry reads another one: no comment
        "a9528d0203" "2053e4" "a5818d0203" "30f6"
        # 20C3 read sectors from 716 to $2E00 up, until the last one; a failure starts over
        "a9528d0203" "a9008d0403" "a92e8d0503" "a9cc8d0a03" "a9028d0b03"
        "2053e4" "1003" "4cc320" "18ad040369808d0403" "ad050369008d0503"
        "ee0a03" "ad0a03" "c9d1" "d0dd"
        "4cff20")                          # 20FF JMP $20FF
    return (MARKER + seg(0x2000, code) + seg(0x2180, b"D1:GAME.DAT\x9b") +
            seg(0x2190, b"PRESS START\x9b") + seg(RUNAD, word(0x2000)))


def basic_number(n):
    """A whole number below 10000 as a BASIC constant: token, exponent, five bytes of digits."""
    digits = f"{n:04d}"
    pairs = digits if n >= 100 else digits[2:]
    return bytes([0x0E, 0 if n == 0 else 0x3F + len(pairs) // 2]) + bytes.fromhex(pairs.ljust(10, "0"))


def basic_line(number, *statements):
    """Each statement is its bytes from the token on; the length bytes are added."""
    body, at = b"", 3
    for s in statements:
        at += 1 + len(s)
        body += bytes([at]) + s
    return word(number) + bytes([at]) + body


def basictest():
    """Loaded for LOMEM $1CFC, so the file's byte 14 is at $1DFC."""
    h, num = bytes.fromhex, basic_number
    names = b"\xc1" b"\xd8" b"E\xa4" b"\x00"               # A, X, E$
    values = b"".join(bytes([t, i]) + bytes(6) for i, t in enumerate((0, 0, 0x80)))
    code1 = h("68688502" "688502" "a90f8dc602" "60")      # in a literal; ends in RTS
    code2 = h("68a9948dc802" "60")                          # in E$
    usr = h("36812d3f3a")                                   # X=USR(
    lines = [
        basic_line(10, b"\x00MACHINE CODE\x9b"),
        basic_line(20, h("14823b") + num(20) + h("2c16")),
        basic_line(30, h("822e0f").replace(b"\x82", b"\x36\x82") + bytes([len(code2)]) + code2 + h("16")),
        basic_line(40, usr + num(1536) + h("12802c16")),
        basic_line(50, usr + h("433a0f") + bytes([len(code1)]) + code1 + h("2c12802c16")),
        basic_line(60, usr + h("433a822c2c16")),
        basic_line(70, usr + num(1536) + h("25802c16")),
        None,
        basic_line(90, h("0780") + h("22") + num(0) + h("1b"), h("200f034f4b2116")),
        basic_line(32768, h("190f03443a5816")),
    ]
    first = 0x1CFC + 0x100 + len(names) + len(values)
    # Line 80 calls the code of E$ by its address: after 10 and 20, and 7 bytes into line 30.
    at = first + len(lines[0]) + len(lines[1]) + lines[2].index(code2)
    lines[7] = basic_line(80, usr + num(at) + h("2c16"))
    program = b"".join(lines)
    vvt = 0x100 + len(names)
    tab = vvt + len(values)
    header = b"".join(map(word, (0, 0x100, vvt - 1, vvt, tab, tab, tab + len(program))))
    return header + names + values + program


def cart8():
    rom = bytearray(0x2000)
    rom[0:7] = bytes.fromhex("2010a04c00a0ea")   # A000 JSR $A010 / JMP $A000
    rom[0x10:0x17] = bytes.fromhex("ad00808d00d060")  # A010 LDA $8000 (RAM) / STA $D000 / RTS
    rom[0x20] = 0x60                             # A020 INIT: RTS
    rom[0x1FFA:] = word(0xA000) + bytes((0, 0x04)) + word(0xA020)
    return bytes(rom)


def cart16():
    rom = bytearray(0x4000)
    rom[0:6] = bytes.fromhex("2000a04c0080")     # 8000 JSR $A000 / JMP $8000
    rom[0x10] = 0x60                             # 8010 INIT of the lower half
    rom[0x1FFA:0x2000] = word(0x8000) + bytes((0, 0x04)) + word(0x8010)
    rom[0x2000:0x2004] = bytes.fromhex("ad058060")  # A000 LDA $8005 / RTS
    rom[0x2010] = 0x60                           # A010 INIT of the upper half
    rom[0x3FFA:] = word(0x8000) + bytes((0, 0x04)) + word(0xA010)
    return bytes(rom)


def cart128():
    """Sixteen 8K banks. Bank n starts with LDA #n / RTS; bank 15 is the fixed one at $A000."""
    rom = bytearray(b"\xff" * 0x20000)
    for n in range(15):
        rom[n * 0x2000:n * 0x2000 + 3] = bytes((0xA9, n, 0x60))
    fixed = bytes.fromhex(
        "a903" "8d00d5" "200080"           # A000 bank 3; A005 JSR $8000
        "a215" "8effd5" "ad1080"           # A008 bank 5, as only four bits count; A00D LDA $8010
        "a900" "8d00d5" "200080"           # A010 bank 0; A015 JSR $8000
        "a9fe" "8d01d3"                    # A018 OS off
        "a930" "8dfaff" "a9a0" "8dfbff"    # A01D NMI vector = $A030
        "2050a0" "4c2aa0")                 # A027 JSR $A050; A02A JMP $A02A
    rom[0x1E000:0x1E000 + len(fixed)] = fixed
    rom[0x1E030:0x1E035] = bytes.fromhex("48" "e680" "68" "40")  # A030 PHA / INC $80 / PLA / RTI
    rom[0x1E040] = 0x60                    # A040 INIT: RTS
    rom[0x1E050:0x1E067] = bytes.fromhex(  # A050 (grm-1.11.18) a jump table in bank 6
        "a906" "8d00d5" "a581" "0a" "aa"   # bank 6; the number in $81, doubled
        "bd0081" "8584" "bd0181" "8585" "6c8400")  # A063 JMP ($0084)
    for i, handler in enumerate((0x8110, 0x8120, 0x8130)):
        rom[0xC100 + 2 * i:0xC102 + 2 * i] = word(handler)
        at = 0xC000 + handler - 0x8000
        rom[at:at + 3] = bytes((0xA9, 0x60 + i, 0x60))
    rom[0x1FFFA:] = word(0xA000) + bytes((0, 0x04)) + word(0xA040)
    return bytes(rom)


def cartcopy():
    """A 128K cartridge whose program runs from RAM: a page of bank 3 at $E000, under the OS, and one
    at $2000. $3000 is only cleared."""
    rom = bytearray(b"\xff" * 0x20000)
    start = bytes.fromhex(
        "78" "a9008d0ed4" "a93c8d03d3" "a9fe8d01d3"   # A000 no interrupts, OS off
        "a9038d00d5" "a200"                           # A010 bank 3
        "bd00809d00e0" "bd00819d0020"                 # A017 copy
        "a9009d0030" "e8d0ec" "4c00e0")               # A023 clear; A028 loop; A02B JMP $E000
    rom[0x1E000:0x1E000 + len(start)] = start
    rom[0x1E040] = 0x60
    rom[0x6000:0x6100] = bytes.fromhex("200020" "4c03e0").ljust(256, b"\xea")
    rom[0x6100:0x6200] = bytes.fromhex("a942" "8580" "60").ljust(256, b"\xea")
    rom[0x1FFFA:] = word(0xA000) + bytes((0, 0x04)) + word(0xA040)
    return bytes(rom)


def car(kind, rom):
    return b"CART" + kind.to_bytes(4, "big") + sum(rom).to_bytes(4, "big") + bytes(4) + rom


def main():
    outdir = bankgen.outdir_arg(__file__)
    bankgen.write_bytes(outdir, "atarixextest.xex", xextest())
    bankgen.write_bytes(outdir, "atarixetest.xex", xetest())
    bankgen.write_bytes(outdir, "ataribanktest.xex", banktest())
    bankgen.write_bytes(outdir, "atarixebanktest.xex", xebanktest())
    bankgen.write_bytes(outdir, "atrtest.atr", atrdisk([
        ("README.TXT", b"NOT A PROGRAM\x9b" * 40), ("ATRTEST.XEX", xextest())]))
    bankgen.write_bytes(outdir, "atrboot.atr", bootdisk())
    bankgen.write_bytes(outdir, "ataritape.cas", bootcas())
    bankgen.write_bytes(outdir, "atariirqtest.xex", irqtest())
    bankgen.write_bytes(outdir, "ataridltest.xex", dltest())
    bankgen.write_bytes(outdir, "atariciotest.xex", ciotest())
    bankgen.write_bytes(outdir, "ataribasic.bas", basictest())
    bankgen.write_bytes(outdir, "ataricart8.rom", cart8())
    bankgen.write_bytes(outdir, "ataricart16.car", car(2, cart16()))
    bankgen.write_bytes(outdir, "ataricart128.car", car(14, cart128()))
    bankgen.write_bytes(outdir, "ataricartcopy.car", car(14, cartcopy()))
    bankgen.write_bytes(outdir, "ataricartneg.car", car(13, cart16()))
    bankgen.write_bytes(outdir, "atarineg.xex", xextest()[:-1])


if __name__ == "__main__":
    main()
