r"""Parse a VICE 3.x .vsf snapshot (C64 / x64sc): module table, CPU, 64K RAM, 1541 RAM, CIA/VIC state.

Bead grm-hqa (spike for a VICE snapshot importer).  Usage:
  python -I tools/recon/c64/vsf.py modules <snap.vsf>            header + module table (name, ver, size, body offset)
  python -I tools/recon/c64/vsf.py cpu <snap.vsf>                MAINCPU registers + clock, the 6510 port ($00/$01)
  python -I tools/recon/c64/vsf.py ram <snap.vsf> OUT.bin        the 64K C64 RAM (C64MEM) -- ALWAYS the RAM, also
                                                                 where ROM/I-O is banked in (ROM is not in the file)
  python -I tools/recon/c64/vsf.py drive <snap.vsf> OUT.bin [U]  the RAM of the drive CPU of unit U (8..11, or the
                                                                 0..3 index; default 8) and its registers
  python -I tools/recon/c64/vsf.py drives <snap.vsf>             every unit 8..11: type, drive CPU, its chip modules
  python -I tools/recon/c64/vsf.py cart <snap.vsf> [OUT.bin]     C64CART: cart type id, EXROM/GAME, the ROM module
  python -I tools/recon/c64/vsf.py chips <snap.vsf>              CIA1/CIA2 registers and the VIC-II register file

Layout (VICE 3.10 x64sc; offsets are into the module BODY, i.e. after its 22-byte header):
  file header (58 bytes): "VICE Snapshot File\x1a" (19), snapshot major, minor, machine name (16, "C64SC"),
    "VICE Version\x1a" (13), VICE major/minor/micro/0 (4), SVN revision dword (4).
  module header (22): name[16], major, minor, size dword (INCLUDING this header).  Modules follow back to back.
  MAINCPU 1.4 (MAINC64CPU 1.5 in VICE builds after 3.10, same layout): CLK qword (8; older snapshot versions have a dword -- not verified here), A, X, Y, SP, PC word,
    P, then lastopcode dword, irq/nmi clocks ...  C64MEM 0.1: CPU port data byte, port direction byte, EXROM,
    GAME, RAM[65536], then 15 bytes of port-latch state (ignored).
  C64MEM EXROM/GAME are VICE's "asserted" flags, i.e. the INVERSE of the CRT header bytes / the electrical level:
    (EXROM,GAME)=(0,0) no cartridge, (1,0) 8K $8000, (1,1) 16K $8000+$A000, (0,1) Ultimax.  They follow the cartridge's
    live state (a game that switches its cart off reads (0,0)), so they are a snapshot-time value, not the CRT header.
  C64CART 0.1: 1 byte 0 with no cartridge; else 66 bytes: 1, cart type id (int32: 0 generic CRT hw ids from the CRT
    spec, -3 generic 8K, -2 generic 16K, -6 Ultimax), GAME, EXROM (same asserted sense as C64MEM), ..., type id again
    as the last dword.  The ROM is in a separate module (CARTGENERIC, CARTGS = 2 bytes + 512K, CARTSUPERGAMES = 4 bytes
    + 64K, ...); generic Ultimax is a 16K window with the 8K in the upper half.
  DRIVE8..DRIVE11 2.0 (always all four present): 145 bytes; the dword at body offset 40 is the VICE drive type as the
    decimal model number (1540/1541/1542(=1541-II)/1570/1571/1581; 0 = no drive); a unit with no true-drive CPU is 0.
    With true drive emulation off the unit body is 2 bytes.  DRIVECPU<n> / chip modules exist only for emulated
    drives, n = unit - 8 (the chips carry the same suffix D<n>; the 1581's FDD module is FDD<4n>).
    FD2000/4000 and the IEEE-488 drives (2031 ...) are not emulated by x64sc in 3.10 (no ROMs here / no -ieee488).
  DRIVECPU<n> 1.3: same register layout as MAINCPU at the start; the drive RAM starts at body offset
    92 (found by locating the uploaded drive code $0300 in a snapshot, see grm-hqa), 12 trailing state bytes; so the
    RAM size is body_len - 104: 2048 for 1540/41/42/70/71, 8192 for the 1581.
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
    return b[92:len(b) - 12], cpu_regs(b)


def unit_index(u):
    """8..11 -> 0..3; 0..3 stay."""
    return u - 8 if u >= 8 else u


def drive_type(data, mods, n):
    """-> VICE drive type (decimal model number, 0 = none) of unit 8 + n from its DRIVE<n+8> module."""
    name = "DRIVE%d" % (8 + n)
    if name not in mods:
        return 0
    b = body(data, mods, name)
    return struct.unpack("<I", b[40:44])[0] if len(b) >= 44 else 0


def drive_type_name(t):
    return {0: "none", 1542: "1541-II"}.get(t, str(t))


def cmd_drives(data):
    _, mods, order = parse(data)
    for n in range(4):
        t = drive_type(data, mods, n)
        has = "DRIVECPU%d" % n in mods
        line = "unit %2d: type %s" % (8 + n, drive_type_name(t))
        if has:
            ram, regs = drive_ram(data, mods, n)
            line += "  RAM %d bytes  %s" % (len(ram), fmt_cpu(regs))
            ext = [k for k in order if k.endswith("D%d" % n) or k == "FDD%d" % (4 * n)]
            line += "  modules: " + " ".join(ext)
        print(line)


def cart_info(data, mods, order):
    """-> dict: present, type id (None if no cart), game/exrom asserted flags, the ROM module name/offset/length."""
    cb = body(data, mods, "C64CART") if "C64CART" in mods else b"\0"
    info = {"present": bool(cb[0]), "type": None, "module": None}
    mem = body(data, mods, "C64MEM")
    info["exrom"], info["game"] = mem[2], mem[3]
    if cb[0] and len(cb) >= 7:
        info["type"] = struct.unpack("<i", cb[1:5])[0]
        info["cart_game"], info["cart_exrom"] = cb[5], cb[6]
    for k in order:
        if k.startswith("CART"):
            info["module"] = k
    return info


def cmd_cart(data, out=None):
    _, mods, order = parse(data)
    ci = cart_info(data, mods, order)
    mode = {(0, 0): "none", (1, 0): "8K at $8000", (1, 1): "16K at $8000/$A000", (0, 1): "Ultimax"}[(ci["exrom"], ci["game"])]
    print("C64MEM EXROM=%d GAME=%d (asserted flags, inverse of the CRT header) -> %s" % (ci["exrom"], ci["game"], mode))
    if not ci["present"]:
        print("no cartridge (C64CART is 1 byte)")
        return
    print("C64CART: type id %d  GAME=%d EXROM=%d" % (ci["type"], ci["cart_game"], ci["cart_exrom"]))
    if ci["module"]:
        ma, mi, off, ln = mods[ci["module"]]
        print("ROM module %s %d.%d: %d bytes at file offset %d" % (ci["module"], ma, mi, ln, off))
        if out:
            with open(out, "wb") as f:
                f.write(body(data, mods, ci["module"]))
            print("wrote the module body to %s (includes any leading register bytes)" % out)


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
    cpu_mod = "MAINC64CPU" if "MAINC64CPU" in mods else "MAINCPU"  # renamed after 3.10 (vice-mcp build: 1.5)
    print(cpu_mod + " " + fmt_cpu(cpu_regs(body(data, mods, cpu_mod))))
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
    if len(argv) < 3 or argv[1] not in ("modules", "cpu", "ram", "drive", "chips", "drives", "cart"):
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
    elif cmd == "drives":
        cmd_drives(data)
    elif cmd == "cart":
        cmd_cart(data, argv[3] if len(argv) > 3 else None)
    elif cmd == "ram":
        ram = c64_ram(data, mods)[0]
        with open(argv[3], "wb") as f:
            f.write(ram)
        print("wrote %d bytes of C64 RAM to %s" % (len(ram), argv[3]))
    else:
        n = unit_index(int(argv[4])) if len(argv) > 4 else 0
        ram, regs = drive_ram(data, mods, n)
        with open(argv[3], "wb") as f:
            f.write(ram)
        print("wrote %d bytes of %s RAM (unit %d) to %s; drive CPU %s" % (
            len(ram), drive_type_name(drive_type(data, mods, n)), 8 + n, argv[3], fmt_cpu(regs)))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
