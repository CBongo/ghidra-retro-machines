#!/usr/bin/env python3
"""TI-99/4A cartridge fixtures for TiCartridgeLoader (bead grm-1.12.5).

Usage: mkticarttest.py <output-dir>

  - ticart8.bin   8K ROM with a header: two programs, the second with an odd start address, an interrupt
                  routine, and a word that is no address in the power-up list, which must be ignored
  - titable.c/.d/.g  a cartridge as three dumps: page 0 with an entry table and no header, page 1 with
                  a header of its own, and a GROM
  - tipack.rpk    the same three in a package with a layout.xml
  - tiinline.bin  calls with argument words after them: BL to a routine that reads them through R11, to one
                  that saves R11 first, to one in the console ROM, a BLWP, and a list with an end marker
  - tilinks.bin   a program's own DSRLNK, GPLLNK and XMLLNK, a routine that is none of them, a file control
                  block, and text with a device name in it (grm-1.12.14)
  - titext.bin    text in both forms: given to a routine in R1 and R2, and after a byte with its length; and graphics
                  that read as letters; tigtext.g the same for GPL's FMT and MOVE (grm-1.12.16)
  - tiwork.bin    two workspaces: a BLWP routine that reads and writes its caller's registers through R13,
                  code between two LWPIs, a register read by its address, and a jump table (grm-1.12.11)
  - tiports.bin   each port and the CRU with constant values, then the same with values that are not (grm-1.12.13)
  - tihelper.bin  helper routines that set the video address: BL with R0, with words after the call, and
                  BLWP; each called with a constant and without (grm-1.12.24)
  - tihook.bin    the interrupt hook >83C4: set to a constant, to a value from RAM, and to 0 (grm-1.12.15)
  - tipage16.bin  two 8K pages: code that switches the page it is in, and goes on in the other one; and a
                  routine kept in both pages, which switches and switches back (grm-1.12.10)
  - tipage12.c/.d  the same 4K in both pages and 4K that is switched: calls to >7000 after a store, after a
                  routine that switches, and from a place that both pages reach (grm-1.12.10)
  - tineglist.bin the program list is outside the ROM: refused
  - tinegsize.c   one byte short: refused
  - tiimage1/2.tfi  a program split over two memory images, each in a TIFILES container; the first calls into
                  the second and into the Editor/Assembler's VSBW (grm-1.12.8)
  - tiobject.v9t  object code in a v9t9 container: relocatable, REF VMBW twice, REF OTHER, DEF START
  - tibasic.tfi   a TI BASIC program; tixbasic.tfi one in Extended BASIC's INT/VAR 254 form that starts machine
                  code with CALL LINK (grm-1.12.17)
  - tinegcut.tfi  tiimage1.tfi without its last sector: refused
  - tigrom.g/.c   a GROM of two chips, imported by itself: programs, a subprogram, and GPL code with a call,
                  MOVE, XML, CASE and FMT; the ROM beside it has the table that XML >70 uses (grm-1.12.7)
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


def inline():
    return image(0x2000, {
        0x6000: header(programs=0x6010),
        0x6010: entry(0, 0x6100, "INLINE"),
        0x6100: LWPI + "06a06200" + "3ff000028300"   # BL @>6200 / DATA >3FF0,>0002,>8300
                + "06a06220" + "0100"                # >610E BL @>6220 / DATA >0100
                + "06a015e0" + "006a"                # >6114 BL @>15E0 / DATA >006A
                + "04206240" + "0008"                # >611A BLWP @>6240 / DATA 8
                + "06a06210" + "04c1" + STOP,        # >6120 BL @>6210, no words / CLR R1 / JMP
        0x6200: "c03bc07bc0bb" + RT,                 # MOV *R11+,R0 / ,R1 / ,R2
        0x6210: "04c5" + RT,
        0x6220: "c28b" + "06a06210" + "c03a" + "045a",  # MOV R11,R10 / BL / MOV *R10+,R0 / B *R10
        0x6240: "83206244" + "c07e" + "0380",        # vector; MOV *R14+,R1 / RTWP
        0x6300: "06a06320" + "61006200ffff",         # not called: a list that ends with >FFFF
        0x6320: "c03b" + "0280ffff" + "16fc" + RT,
    })


def links():
    return image(0x2000, {
        0x6000: header(programs=0x6010),
        0x6010: entry(0, 0x6100, "LINKS"),
        0x6100: LWPI + "04206200" + "0008"           # BLWP @>6200 / DATA 8
                + "04206240" + "0034"                # >610A BLWP @>6240 / DATA >0034
                + "04206280" + "0600"                # >6110 BLWP @>6280 / DATA >0600
                + "042062c0" + "0008"                # >6116 BLWP @>62C0 / DATA 8: another routine
                + "042062d0" + "0008"                # >611C BLWP @>62D0 / DATA 8
                + "06a062f0" + "0003" + STOP,        # >6122 BL @>62F0 / DATA 3
        0x6200: "83206204" + "c17e" + "022c0100" + "0380",  # MOV *R14+,R5 / AI R12,>100 / RTWP
        0x6240: "83206244" + "c17e" + "04600060",           # ... / B @>0060
        0x6280: "83206284" + "c17e" + "c0a50cfa" + "0380",  # ... / MOV @>0CFA(R5),R2 / RTWP
        0x62C0: "832062c4" + "c17e" + "0380",
        0x62D0: "832062d4" + "c30c" + "1604" + "02e083e0" + "02e08320"  # MOV R12,R12 / JNE / LWPI >83E0 / LWPI
                + "058e" + "d83e836d" + "0380",      # INC R14 / MOVB *R14+,@>836D / RTWP
        0x62F0: "c07b" + "c80b62fa" + "04c0" + "04600000",  # MOV *R11+,R1 / MOV R11,@>62FA / CLR R0 / B
        0x6300: b"\x05\x00\x10\x00\x00\x00\x22\x00\x00\x0aDSK1.UTIL1",
        0x6320: b"IS NO PAB: \x07DSK1.MG",
    })


def screen(text):
    """As BASIC keeps it on the screen."""
    return bytes(c + 0x60 for c in text.encode("ascii"))


def text():
    return image(0x2000, {
        0x6000: header(programs=0x6010),
        0x6010: entry(0, 0x6100, "TEXT"),
        0x6100: LWPI + "02000040" + "02016300" + "0202000b" + "06a06200"  # R0 = >40, R1 = >6300, R2 = 11; BL
                + "02016320" + "02020009" + "04206240"                    # >6114 the next one through a BLWP
                + "02016340" + "02020008" + "06a06200" + STOP,            # >6120 graphics
        0x6200: "0580" + "d831" + "8c00" + "0602" + "16fc" + RT,          # MOVB *R1+,@>8C00 / DEC R2 / JNE
        0x6240: "83206244" + "0380",
        0x6300: b"PRESS START",                 # its length is in R2 only
        0x6320: screen("GAME OVER"),
        0x6340: b"DHP`PHD ",                    # graphics that read as letters
        0x6360: b"\x0aHIGH SCORE",
        0x6380: b"\x09" + screen("BAD VALUE"),
        0x63A0: b"\x05QcQcQ",                   # graphics after a byte that could be their length
        0x63C0: b"NOTHING SAYS THIS IS TEXT\xff",
    })


def work():
    return image(0x2000, {
        0x6000: header(programs=0x6010),
        0x6010: entry(0, 0x6100, "WORK"),
        0x6100: LWPI + "02000005" + "04206180"       # LI R0,5 / BLWP @>6180
                + "c8012000" + "c0e08302"            # MOV R1,@>2000 / >6110 MOV @>8302,R3
                + "06a06140" + "06a06200" + STOP,    # BL @>6140 / BL @>6200 / JMP
        0x6140: "c28b" + "02e083e0" + "02000007"     # MOV R11,R10 / LWPI >83E0 / LI R0,7
                + "02e08300" + "0580" + "045a",      # LWPI >8300 / INC R0 / B *R10
        0x6180: "83206190",                          # vector: WP >8320, >6190
        0x6190: "c09d" + "0582" + "cb420002" + "0380",  # MOV *R13,R2 / INC R2 / MOV R2,@2(R13) / RTWP
        0x6200: "02410003" + "0a11"                  # ANDI R1,3 / SLA R1,1
                + "c0a16220" + "0452",               # MOV @>6220(R1),R2 / B *R2
        0x6220: words(0x6230, 0x6234, 0x6238, 0x623C),
        0x6230: "04c0" + RT + "0580" + RT + "0600" + RT + "0700" + RT,
    })


def ports():
    pair = "06c0" + "d8008c02"  # SWPB R0 / MOVB R0,@VDPWA
    return image(0x2000, {
        0x6000: header(programs=0x6010),
        0x6010: entry(0, 0x6100, "PORTS"),
        0x6100: LWPI + "06a06140" + "c020a000" + "c060a002" + "c320a004"  # MOV @>A000,R0 / R1 / R12
                + "06a06200" + STOP,
        0x6140: "02004300" + pair + pair             # video RAM >0300, write
                + "02008717" + pair + pair           # video register 7 = >17
                + "02016012" + "d8019c02" + "06c1" + "d8019c02"  # GROM >6012
                + "02018e0f" + "d8018400" + "06c1" + "d8018400"  # 440 Hz
                + "02016000" + "d8019400"            # speak external
                + "020c0024" + "30c1"                # LI R12,>24 / LDCR R1,3
                + "020c1100" + "1d00" + "1e00" + RT,  # SBO 0 / SBZ 0
        # The same with R0, R1 and R12 from the caller.
        0x6200: pair + pair + "d8019c02" + "06c1" + "d8019c02" + "d8018400" + "d8019400"
                + "30c1" + "1d00" + RT,
    })


def helper():
    write = "d82083018c02" + "d8008c02"  # MOVB @>8301,@VDPWA / MOVB R0,@VDPWA
    return image(0x2000, {
        0x6000: header(programs=0x6010),
        0x6010: entry(0, 0x6100, "HELPER"),
        0x6100: LWPI + "02000300" + "06a06200"       # LI R0,>300 / BL @>6200: write
                + "06a06220" + "0345"                # >610C BL @>6220 / DATA >0345: read
                + "02000360" + "04206240"            # LI R0,>360 / >6116 BLWP @>6240: write
                + "0420" + "6240"                    # >611A again: the BLWP leaves R0 alone
                + "c020a000" + "06a06200"            # MOV @>A000,R0 / >6122 BL @>6200: not constant
                + "06a06280"                         # >6126 BL @>6280: constant inside, comment there
                + "06a062a0" + STOP,                 # >612A BL @>62A0: may not come back
        0x6200: "02604000" + write + RT,             # ORI R0,>4000
        0x6220: "c03b" + write + RT,                 # MOV *R11+,R0
        0x6240: "83206250",
        0x6250: "c01d" + "02604000" + "d82083218c02" + "d8008c02" + "0380",  # MOV *R13,R0 / ORI ...
        0x6280: "c28b" + "02000380" + "06a06200" + "045a",  # >6286 BL @>6200 / B *R10
        0x62A0: "02000300" + "06c0" + "d8008c02" + "06c0" + "d8008c02"
                + "c0a0a002" + "0452",               # MOV @>A002,R2 / B *R2
    })


def hook():
    return image(0x2000, {
        0x6000: header(programs=0x6010),
        0x6010: entry(0, 0x6100, "HOOK"),
        0x6100: LWPI + "02046200" + "c80483c4"  # LI R4,>6200 / >6108 MOV R4,@>83C4
                + "c1206300" + "a120a000" + "c80483c4"  # MOV @>6300,R4 / A @>A000,R4 / >6114 MOV R4,@>83C4
                + "04e083c4" + STOP,             # >6118 CLR @>83C4
        0x6200: "05a083d0" + RT,                 # INC @>83D0; only the hook leads here
        0x6220: "05a083d2" + RT,                 # what the word at >6300 points to: must not be found
        0x6300: "6220",
    })


def paged16():
    both = {0x6200: "07207ffe" + "0694" + "07207ffc" + RT}  # SETO @>7FFE / BL *R4 / SETO @>7FFC / B *R11
    first = image(0x2000, {
        0x6000: header(programs=0x6010),
        0x6010: entry(0, 0x6100, "PAGED"),
        0x6100: LWPI + "04e06002" + "06a07000"    # CLR @>6002 / >6108 not run: BL @>7000
                + "00000000" + "06a06200" + STOP,  # >6110 BL @>6200 / JMP
        0x7000: "04c1" + RT,
        0x7100: "0581" + RT,
        **both,
    })
    second = image(0x2000, {
        0x6108: "06a07100" + "d80b6000" + STOP,   # BL @>7100 / MOVB R11,@>6000 / not run
        0x7100: "0702" + RT,                      # SETO R2
        **both,
    })
    return first + second


def jump_table():
    """>6200: SRL R4,1 / MOV @>6300(R4),R4 / B *R4, with 3 addresses and then a word that is none."""
    return image(0x2000, {
        0x6000: header(programs=0x6010),
        0x6010: entry(0, 0x6100, "JUMP"),
        0x6100: LWPI + "06a06200" + STOP,
        0x6200: "0914" + "c1246300" + "0454",
        0x6300: words(0x6310, 0x6320, 0x6330, 0x701D),
        0x6310: "0581" + RT,
        0x6320: "0582" + RT,
        0x6330: "0583" + RT,
    })


def far_calls():
    """Both pages have two far-call routines: >6200 takes an address, >6240 a number in a table at >6260."""
    both = {
        0x6200: "c13b" + "07206002" + "c80b8370" + "0694" + "07206000" + "c2e08370" + RT,
        0x6240: "c03b" + "c80b8346" + "c80b6000" + "c040" + "0a11" + "c0216260" + "0450",
        0x6280: "c80b6002" + "c2e08346" + RT,  # the way back
    }
    first = image(0x2000, {
        0x6000: header(programs=0x6010),
        0x6010: entry(0, 0x6100, "FAR"),
        0x6100: LWPI + "06a06200" + "7000" + STOP,
        0x6260: words(0x7100, 0x7180),
        0x7180: "0581" + "04606280",
        **both,
    })
    second = image(0x2000, {
        0x7000: "c28b" + "06a06240" + "0001" + "045a",
        **both,
    })
    return first + second


def paged12(second):
    fixed = {
        0x6000: header(programs=0x6010),
        0x6010: entry(0, 0x6100, "HALF"),
        0x6100: LWPI + "06a07100"                 # >6104 BL @>7100: page 0
                + "06a061c0"                      # >6108 BL @>61C0 in page 0
                + "04e06002" + "06a07100"         # CLR @>6002 / >6110 BL @>7100: page 1
                + "06a061c0"                      # >6114 BL @>61C0 in page 1
                + "06a06180" + "06a07120"         # BL @>6180: page 0 / >611C BL @>7120
                + "06a06190" + "06a07120" + STOP,  # BL @>6190: page 1 / >6124 BL @>7120
        0x6180: "04e06000" + RT,
        0x6190: "d80b7ffe" + RT,                  # MOVB R11,@>7FFE
        0x61C0: "c28b" + "06a07140" + "045a",     # MOV R11,R10 / >61C2 BL @>7140 / B *R10
    }
    page = {0x7100: "04c1", 0x7120: "0581", 0x7140: "0601"} if not second else {
        0x7100: "0702", 0x7120: "0582", 0x7140: "0602"}
    return image(0x2000, {**fixed, **{at: code + RT for at, code in page.items()}})


def ti_file(data, flags, reclen, name=None):
    """A TIFILES container, or with a name a v9t9 one. PROGRAM files (flags 1) keep the length in the last sector."""
    sectors = (len(data) + 255) // 256
    end = len(data) % 256 if flags & 1 else 0
    if name:
        head = name.ljust(10).encode("ascii") + bytes([0, 0, flags, 0]) + words(sectors) + bytes([end, reclen])
    else:
        head = b"\x07TIFILES" + words(sectors) + bytes([flags, 0, end, reclen])
    return head.ljust(128, b"\0") + data.ljust(sectors * 256, b"\0")


def memory_image(more, load, code):
    data = bytes.fromhex(code)
    return ti_file(words(0xFFFF if more else 0, len(data) + 6, load) + data, 1, 0)


def split_program():
    # >A000 LWPI / BL @>A110 in the second file / BLWP @>210C / JMP; 256 bytes, so in two sectors
    first = LWPI + "06a0a110" + "0420210c" + STOP
    return (memory_image(True, 0xA000, first.ljust(512, "0")),
            memory_image(False, 0xA100, "00" * 16 + "04c1" + RT))


def basic_text(token, s):
    return bytes([token, len(s)]) + s.encode("ascii")


def basic_program(lines, hidden, big=False):
    """A BASIC program: (number, tokens) for each line, then machine code above them. With big, as INT/VAR 254."""
    top = 0xFFE7 if big else 0x37D7
    bodies = [bytes([len(t) + 1]) + t + b"\0" for _, t in lines]
    start = top + 1 - len(hidden) - sum(map(len, bodies)) - 4 * len(lines)
    end = start + 4 * len(lines) - 1
    at = end + 1
    table = b""
    for (number, _), body in zip(lines, bodies, strict=True):
        table = words(number, at + 1) + table  # the highest line is first
        at += len(body)
    image = table + b"".join(bodies) + hidden
    if not big:
        return ti_file(words(end ^ start, end, start, top) + image, 1, 0)
    records = [b"\xab\xcd" + words(start, end, end ^ start, top)]
    records += [image[i:i + 254] for i in range(0, len(image), 254)]
    sectors = [b""]
    for r in records:
        if len(sectors[-1]) + len(r) + 2 > 256 and sectors[-1]:
            sectors.append(b"")
        sectors[-1] += bytes([len(r)]) + r
    return ti_file(b"".join((s + b"\xff")[:256].ljust(256, b"\0") for s in sectors), 0x82, 254)


def basic_load(at, *values):
    """The tokens of CALL LOAD(at,values)."""
    numbers = b"".join(b"\xb3" + basic_text(0xC8, str(v)) for v in values)
    address = (b"\xc2" if at < 0 else b"") + basic_text(0xC8, str(abs(at)))
    return b"\x9d" + basic_text(0xC8, "LOAD") + b"\xb7" + address + numbers + b"\xb6"


def basic_plain():
    """TI BASIC without machine code. Line 20: IF A$="HI" THEN 40, line 30 REM."""
    return basic_program([
        (10, b"\x9d" + basic_text(0xC8, "CLEAR")),
        (20, b"\x84A$\xbe" + basic_text(0xC7, "HI") + b"\xb0\xc9" + words(40)),
        (30, b"\x9a NOTE"),
        (40, b"\x8b"),
    ], b"")


def basic_link():
    """Extended BASIC that starts code at >FF80 (in the file), code that it writes to >2500, and one in another file."""
    code = bytes.fromhex("04c1" + RT)
    hidden = code.rjust(0xFFE8 - 0xFF80, b"\0")[-4:] + bytes(0xFFE8 - 0xFF84)
    link = b"\x9d" + basic_text(0xC8, "LINK") + b"\xb7"
    return basic_program([
        (100, b"\x9d" + basic_text(0xC8, "INIT") + b"\x82" + basic_load(16376, *b"GO    ", 0xFF, 0x80)),
        (110, basic_load(16368, *b"LOW   ", 0x25, 0x00) + b"\x82" + basic_load(9472, *bytes.fromhex("0702" + RT))),
        (120, link + basic_text(0xC7, "GO") + b"\xb6"),
        (130, link + basic_text(0xC7, "LOW") + b"\xb3A\xb6"),
        (140, link + basic_text(0xC7, "FAR") + b"\xb6"),
    ], hidden, True)


def basic_hidden():
    """Extended BASIC whose LINK("A") at >FF30 copies names and code to low RAM; then LINK("TON"). TOFF is not used."""
    code = bytes.fromhex("c04b" + "04202020" + "04202018" + "0020" + "0451" + "0702" + RT)  # >24F4; TOFF >2502
    names = b"TON   " + words(0x24F4) + b"TOFF  " + words(0x2502)
    mover = bytes.fromhex("c28b"                                  # MOV R11,R10
                          + "0200ff80" + "02012000" + "02020004" + "06a0ff70"
                          + "c020ff8a" + "c0602004" + "c0a0ff88" + "06a0ff70"
                          + "c020ff8e" + "020124f4" + "c0a0ff8c" + "06a0ff70" + "045a")
    copy = bytes.fromhex("cc70" + "0602" + "16fd" + RT)           # MOV *R0+,*R1+ / DEC R2 / JNE / B *R11
    block = words(0x205A, 0x24F4 + len(code), 0x3FF0, 0xAA55, len(names) // 2, 0xFF90, len(code) // 2, 0xFFA0)
    hidden = (mover.ljust(0x40, b"\0") + copy.ljust(0x10, b"\0") + block + names + code).ljust(0xFFE8 - 0xFF30, b"\0")
    link = b"\x9d" + basic_text(0xC8, "LINK") + b"\xb7"
    return basic_program([
        (10, basic_load(16376, *b"A     ", 0xFF, 0x30) + b"\x82" + link + basic_text(0xC7, "A") + b"\xb6"),
        (20, link + basic_text(0xC7, "TON") + b"\xb6"),
    ], hidden)


def disk(files):
    """A 90K disk of (name, TIFILES container, first sectors). The last piece takes what is left of the file."""
    out = bytearray(360 * 256)
    out[0:16] = b"TIDISK".ljust(10) + words(360) + b"\x09DSK"
    for n, (name, container, starts) in enumerate(files):
        out[256 + 2 * n:258 + 2 * n] = words(2 + n)
        data = container[128:]
        pieces = b""
        last = -1
        for i, first in enumerate(starts):
            count = 1 if i < len(starts) - 1 else len(data) // 256 - last - 1
            out[first * 256:(first + count) * 256] = data[(last + 1) * 256:(last + 1 + count) * 256]
            last += count
            pieces += bytes([first & 0xFF, first >> 8 | (last & 0x0F) << 4, last >> 4])
        descriptor = (name.ljust(10).encode("ascii") + bytes([0, 0]) + container[10:12] + container[8:10]
                      + container[12:16]).ljust(28, b"\0") + pieces
        at = (2 + n) * 256
        out[at:at + len(descriptor)] = descriptor
    return bytes(out)


def object_code():
    # BLWP @VMBW / BLWP @VMBW / BL @OTHER / BL @>0012 / JMP; >0012 CLR R1 / B *R11
    records = ["00016DEMO    A0000B0420B0000B0420C0002B06A0B0000B06A0C0012B10FFB04C1B045B7F000F",
               "30006VMBW  3000AOTHER 50000START 7F000F", ":       99/4 AS"]
    return ti_file(b"".join(r.ljust(80).encode("ascii") for r in records), 0, 80, "TIOBJECT")


def basic_object():
    """Extended BASIC that loads XOBJ, and the object code in it: MYSUB B @x / x CLR R1 / B *R11."""
    line = (b"\x9d" + basic_text(0xC8, "INIT") + b"\x82\x9d" + basic_text(0xC8, "LOAD") + b"\xb7"
            + basic_text(0xC7, "DSK1.XOBJ") + b"\xb6")
    link = b"\x9d" + basic_text(0xC8, "LINK") + b"\xb7" + basic_text(0xC7, "MYSUB") + b"\xb6"
    records = ["0000CXOBJ    A0000B0000B0460C0008B0000B04C1B045B7F000F", "50002MYSUB 7F000F", ":       99/4 AS"]
    return (basic_program([(10, line), (20, link)], b""),
            ti_file(b"".join(r.ljust(80).encode("ascii") for r in records), 0, 80))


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


def grom_with_code():
    """Starts two routines: one copied to >8300 with its address before it, one at >A000."""
    return image(0x1800, {
        0x6000: header(programs=0x6010),
        0x6010: entry(0, 0x6030, "CODE GAME"),
        0x6030: "31000a006080" + "0ff0"          # MOVE >A,G@>6080,@>8300; XML >F0
                + "bf00a000" + "3100108f1d006090" + "0ff0" + "0b",  # DST; MOVE to >A000; XML >F0; EXIT
        0x6080: "8302" + "04c0" + RT,
        0x6090: "06a06100" + "04c1" + STOP,      # BL into the cartridge ROM
    })


def grom_alone():
    first = image(0x2000, {
        0x6000: header(programs=0x6010, subprograms=0x6020),
        0x6010: entry(0, 0x6100, "GROM GAME"),
        0x6020: entry(0, 0x6150, "SUB"),
        0x6100: "066140" + "6122" + "310008a3806200" + "0ff0" + "0f70"  # CALL, BS, MOVE, XML >F0, XML >70
                + "8a20" + "4118" + "411c" + "4120"                     # CASE @>8320 and its three BRs
                + "be220100" + "be220200" + "902200",                   # each ends in RTN
        0x6140: "8e2101",                                               # CZ @>8321, RTNC
        0x6150: "08fe03014142fb0b",                                     # FMT: ROW 3, HTEXT "AB"; EXIT
    })
    second = image(0x1800, {
        0x6000: header(programs=0x8010),
        0x6010: entry(0, 0x8030, "SECOND"),
        0x6030: "056100",                                               # B >6100
    })
    return first + second


def grom_text():
    return image(0x1800, {
        0x6000: header(programs=0x6010),
        0x6010: entry(0, 0x6030, "TEXT"),
        0x6030: "08" + "fe03" + "012f20" + "02c1c2c3"         # FMT: ROW 3, HTEXT "/ ", HTEXT in codes of its own
                + "0a" + screen("NEW RECORD!").hex() + "fb"   # HTEXT, 11 characters; end
                + "31000ba0406100"                            # MOVE >B,G@>6100,V@>40
                + "310008a0406120" + "0b",                    # MOVE of graphics; EXIT
        0x6100: b"PLAY AGAIN?" + b"\x01",
        0x6120: b"DHP`PHD ",
        0x6140: b"\x07SCREENS\x00",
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
    bankgen.write_bytes(outdir, "tiinline.bin", inline())
    bankgen.write_bytes(outdir, "tilinks.bin", links())
    bankgen.write_bytes(outdir, "titext.bin", text())
    bankgen.write_bytes(outdir, "tigtext.g", grom_text())
    bankgen.write_bytes(outdir, "tiwork.bin", work())
    bankgen.write_bytes(outdir, "tiports.bin", ports())
    bankgen.write_bytes(outdir, "tihelper.bin", helper())
    bankgen.write_bytes(outdir, "tihook.bin", hook())
    bankgen.write_bytes(outdir, "tipage16.bin", paged16())
    bankgen.write_bytes(outdir, "tijump.bin", jump_table())
    bankgen.write_bytes(outdir, "tifar.bin", far_calls())
    bankgen.write_bytes(outdir, "tipage12.c", paged12(False))
    bankgen.write_bytes(outdir, "tipage12.d", paged12(True))
    bankgen.write_bytes(outdir, "tineglist.bin", cart8(programs=0x9000))
    bankgen.write_bytes(outdir, "tinegsize.c", cart8()[:-1])
    bankgen.write_bytes(outdir, "ticode.c", table_page())
    bankgen.write_bytes(outdir, "ticode.g", grom_with_code())
    one, two = split_program()
    bankgen.write_bytes(outdir, "tiimage1.tfi", one)
    bankgen.write_bytes(outdir, "tiimage2.tfi", two)
    bankgen.write_bytes(outdir, "tinegcut.tfi", one[:-256])
    bankgen.write_bytes(outdir, "tiobject.v9t", object_code())
    bankgen.write_bytes(outdir, "tibasic.tfi", basic_plain())
    bankgen.write_bytes(outdir, "tixbasic.tfi", basic_link())
    bankgen.write_bytes(outdir, "tixhidden.tfi", basic_hidden())
    program, code = basic_object()
    bankgen.write_bytes(outdir, "tixload.tfi", program)
    bankgen.write_bytes(outdir, "XOBJ.tfi", code)
    bankgen.write_bytes(outdir, "tidisk.dsk", disk([("TIDISK1", one, (50, 40)), ("TIDISK2", two, (60,))]))
    bankgen.write_bytes(outdir, "tigrom.g", grom_alone())
    bankgen.write_bytes(outdir, "tigrom.c", table_page())


if __name__ == "__main__":
    main()
