r"""Parse a VICE 3.x .vsf snapshot (C64 / x64sc): module table, CPU, 64K RAM, 1541 RAM, CIA/VIC state.

Bead grm-hqa (spike for a VICE snapshot importer).  Usage:
  python -I tools/recon/c64/vsf.py modules <snap.vsf>            header + module table (name, ver, size, body offset)
  python -I tools/recon/c64/vsf.py cpu <snap.vsf>                MAINCPU registers + clock, the 6510 port ($00/$01)
  python -I tools/recon/c64/vsf.py ram <snap.vsf> OUT.bin        the 64K C64 RAM (C64MEM) -- ALWAYS the RAM, also
                                                                 where ROM/I-O is banked in (ROM is not in the file)
  python -I tools/recon/c64/vsf.py drive <snap.vsf> OUT.bin [N]  the 2K RAM of the 1541 (drive 8 + N, default 0)
                                                                 and the drive CPU registers
  python -I tools/recon/c64/vsf.py chips <snap.vsf>              CIA1/CIA2 registers and the VIC-II register file

Layout (VICE 3.10 x64sc; offsets are into the module BODY, i.e. after its 22-byte header):
  file header (58 bytes): "VICE Snapshot File\x1a" (19), snapshot major, minor, machine name (16, "C64SC"),
    "VICE Version\x1a" (13), VICE major/minor/micro/0 (4), SVN revision dword (4).
  module header (22): name[16], major, minor, size dword (INCLUDING this header).  Modules follow back to back.
  MAINCPU 1.4: CLK qword (8; older snapshot versions have a dword -- not verified here), A, X, Y, SP, PC word,
    P, then lastopcode dword, irq/nmi clocks ...  C64MEM 0.1: CPU port data byte, port direction byte, EXROM,
    GAME, RAM[65536], then 15 bytes of port-latch state (ignored).
  DRIVECPU<n> 1.3: same register layout as MAINCPU at the start; the 2048-byte drive RAM starts at body offset
    92 (found by locating the uploaded drive code $0300 in a snapshot, see grm-hqa), 12 trailing state bytes.
  CIA1/CIA2 2.5: ORA ORB DDRA DDRB TAC(w) TBC(w) TOD(4) SDR IER CRA CRB TAL(w) TBL(w) IFR ... (doc, ch. 9).
  VIC-II 1.3: body[1:48] is the 47 VIC registers $D000-$D02E (checked against known D011/D016/D018 values).
A monitor `dump` snapshot has NO C64ROM module (ROMs omitted); the UI's "save ROM images" option adds C64ROM.
Source for the format: the VICE 3.10 manual (doc/vice.pdf, ch. 9 "Snapshots"), plus empirical checks.
"""
import struct
import sys

MAGIC = b"VICE Snapshot File\x1a"


def parse(data):
    if not data.startswith(MAGIC):
        raise ValueError("not a VICE snapshot (bad magic)")
    hdr = {"major": data[19], "minor": data[20], "machine": data[21:37].rstrip(b"\0").decode("latin-1")}
    hdr["vice"] = None
    if data[37:50] == b"VICE Version\x1a":
        hdr["vice"] = "%d.%d.%d" % tuple(data[50:53])
        hdr["svn"] = struct.unpack("<I", data[54:58])[0]
        pos = 58
    else:
        pos = 37
    mods, order = {}, []
    while pos + 22 <= len(data):
        name = data[pos:pos + 16].rstrip(b"\0").decode("latin-1")
        major, minor, size = data[pos + 16], data[pos + 17], struct.unpack("<I", data[pos + 18:pos + 22])[0]
        if size < 22 or pos + size > len(data):
            raise ValueError("bad module %r at %d (size %d)" % (name, pos, size))
        mods[name] = (major, minor, pos + 22, size - 22)
        order.append(name)
        pos += size
    return hdr, mods, order


def body(data, mods, name):
    if name not in mods:
        raise SystemExit("module %s not in snapshot (have: %s)" % (name, ", ".join(mods)))
    _, _, off, ln = mods[name]
    return data[off:off + ln]


def cpu_regs(b):
    """-> dict from a MAINCPU/DRIVECPU body (clock is 8 bytes from module 1.4 / drive 1.3 on)."""
    clk = struct.unpack("<Q", b[:8])[0]
    a, x, y, sp, pc, p = b[8], b[9], b[10], b[11], struct.unpack("<H", b[12:14])[0], b[14]
    return {"CLK": clk, "A": a, "X": x, "Y": y, "SP": sp, "PC": pc, "P": p}


def fmt_cpu(r):
    flags = "".join(c if r["P"] & (0x80 >> i) else "." for i, c in enumerate("NV-BDIZC"))
    return "CLK=%d A=%02X X=%02X Y=%02X SP=%02X PC=%04X P=%02X [%s]" % (
        r["CLK"], r["A"], r["X"], r["Y"], r["SP"], r["PC"], r["P"], flags)


def c64_ram(data, mods):
    b = body(data, mods, "C64MEM")
    return b[4:4 + 65536], b[0], b[1], b[2], b[3]


def drive_ram(data, mods, n=0):
    b = body(data, mods, "DRIVECPU%d" % n)
    return b[92:92 + 2048], cpu_regs(b)


def cmd_modules(data):
    hdr, mods, order = parse(data)
    print("snapshot format %d.%d  machine=%s  VICE=%s  svn=%s" % (
        hdr["major"], hdr["minor"], hdr["machine"], hdr["vice"], hdr.get("svn")))
    print("%-14s %5s %9s %9s" % ("module", "ver", "body_off", "body_len"))
    for n in order:
        ma, mi, off, ln = mods[n]
        print("%-14s %d.%d  %9d %9d" % (n, ma, mi, off, ln))


def cmd_cpu(data):
    _, mods, _ = parse(data)
    print("MAINCPU " + fmt_cpu(cpu_regs(body(data, mods, "MAINCPU"))))
    _, d, dr, ex, gm = c64_ram(data, mods)
    print("6510 port: $00 (DDR)=%02X  $01 (data)=%02X  EXROM=%d GAME=%d  (banking: (data | ~ddr) & 7 = %d)" % (
        dr, d, ex, gm, (d | ~dr) & 7))


def cia_line(name, b):
    ora, orb, ddra, ddrb = b[0:4]
    tac, tbc = struct.unpack("<HH", b[4:8])
    sdr, ier, cra, crb = b[12], b[13], b[14], b[15]
    tal, tbl = struct.unpack("<HH", b[16:20])
    return ("%s: ORA=%02X ORB=%02X DDRA=%02X DDRB=%02X TA=%04X TB=%04X TOD=%02X:%02X:%02X.%X SDR=%02X IER=%02X "
            "CRA=%02X CRB=%02X latchA=%04X latchB=%04X IFR=%02X" % (
                name, ora, orb, ddra, ddrb, tac, tbc, b[11], b[10], b[9], b[8], sdr, ier, cra, crb, tal, tbl, b[20]))


def cmd_chips(data):
    _, mods, _ = parse(data)
    for n in ("CIA1", "CIA2"):
        print(cia_line(n, body(data, mods, n)))
    v = body(data, mods, "VIC-II")
    print("VIC-II registers $D000-$D02E (VIC-II body[1:48]):")
    for i in range(0, 47, 16):
        print("  $D0%02X: %s" % (i, " ".join("%02X" % x for x in v[1 + i:1 + min(i + 16, 47)])))


def main(argv):
    if len(argv) < 3 or argv[1] not in ("modules", "cpu", "ram", "drive", "chips"):
        print(__doc__)
        return 2
    with open(argv[2], "rb") as f:
        data = f.read()
    cmd = argv[1]
    _, mods, _ = parse(data)
    if cmd == "modules":
        cmd_modules(data)
    elif cmd == "cpu":
        cmd_cpu(data)
    elif cmd == "chips":
        cmd_chips(data)
    elif cmd == "ram":
        ram = c64_ram(data, mods)[0]
        with open(argv[3], "wb") as f:
            f.write(ram)
        print("wrote %d bytes of C64 RAM to %s" % (len(ram), argv[3]))
    else:
        n = int(argv[4]) if len(argv) > 4 else 0
        ram, regs = drive_ram(data, mods, n)
        with open(argv[3], "wb") as f:
            f.write(ram)
        print("wrote %d bytes of 1541 RAM (drive %d) to %s; drive CPU %s" % (len(ram), 8 + n, argv[3], fmt_cpu(regs)))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
