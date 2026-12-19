"""Trace an Electronic Arts Apple II disk's boot: which tracks land in which pages, where the game starts.

Bead grm-1.10.42.  Usage:
  python -I tools/recon/apple2/ea_boot_trace.py <image.dsk | archive.zip::member.dsk> [--steps N] [--dump DIR]

EA disks (4am/san inc cracks, 140K .dsk in DOS sector order) boot a small BOOT0 at $0800 (byte 0 of
DOS sector 0 = number of physical sectors N, read from track 0) that reads track 2 -> pages
$B0-$BF and track 1 -> pages $A0-$AF, then enters the stage at $A806 (pushed as $A805 and reached by
the RTS at $0A05).  The stage runs a bytecode VM that loads the rest of the game through a disk API
at $BF00/$BCD4.  This tool runs the real 6502 code of BOOT0 and the stage in a small NMOS 6502
interpreter and replaces only the hardware-facing routines with hooks, checked by PC before each
instruction:
  $0C00 (BOOT0 track read: A = track, page table $0C48), $09C8 (seek) and $0A05 (delay) are
        replaced by an RTS (the RTS at $0A05 pops the pushed $A805, which is how BOOT0 enters the stage);
  $BF1F (stage: read the current track mem[$BC0C]>>1, page table $BF64) is done from the image into
        pages mem[$3E]+T[p], then RTS, with $BC0D = 0; $BCD4 (seek) sets $BC0C = A*2; $BD11 (delay) RTS.
  $BF00/$BF1C run natively and reach those hooks.
Physical sector p of a track is DOS sector P2D[p] in the file; it goes to page base + T[p].
Monitor ROM calls (PC >= $D000) are logged and answered with an RTS.  Soft switches in $C000-$C0FF
read 0 (the keyboard $C000 answers $8D once, then 0); the first touch of each is logged.
The run stops on: PC leaving the loader memory ("entered game at $XXXX"), the step budget, BRK, an
undocumented opcode, or a soft switch polled in a tight loop.  The pages the run wrote outside the
loader areas ($0800-$0CFF, $A000-$BFFF) are printed as merged runs, with the track reads that fed them.
"""
import os
import sys
import zipfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "banktest", "py"))
import dis6502 as D  # noqa: E402

P2D = [0, 7, 14, 6, 13, 5, 12, 4, 11, 3, 10, 2, 9, 1, 8, 15]


def read_image(spec):
    if '::' in spec:
        archive, member = spec.split('::', 1)
        with zipfile.ZipFile(archive) as z:
            return z.read(member)
    with open(spec, 'rb') as f:
        return f.read()


class Stop(Exception):
    pass


def in_loader(a):
    return 0x0800 <= a < 0x0D00 or 0xA000 <= a < 0xC000


class Machine:
    def __init__(self, img):
        self.img = img
        self.mem = bytearray(0x10000)
        self.written = bytearray(0x10000)
        self.a = self.x = self.y = 0
        self.s = 0xFF
        self.pc = 0
        self.c = self.z = self.i = self.d = self.v = self.n = 0
        self.steps = 0
        self.switches = {}
        self.kbd_given = False
        self.reads = []      # (track, base, lo_page, hi_page, caller, table)
        self.read_pages = []  # parallel list of sets of pages written
        self.rom_calls = {}
        self.poll = {}
        self.hooks = {
            0x0C00: self.h_boot_read, 0x09C8: self.rts, 0x0A05: self.rts,
            0xBF1F: self.h_stage_read, 0xBCD4: self.h_seek, 0xBD11: self.rts,
        }
        self.dec = {}
        for op, (mn, mode) in D.OPS.items():
            self.dec[op] = (mn, mode, D.MODES[mode])

    # memory
    def rd(self, a):
        if 0xC000 <= a < 0xC100:
            self.touch(a, 'R')
            if a == 0xC000 and not self.kbd_given:
                self.kbd_given = True
                return 0x8D
            return 0
        return self.mem[a]

    def wr(self, a, v):
        if 0xC000 <= a < 0xC100:
            self.touch(a, 'W')
            return
        self.mem[a] = v & 0xFF
        if not in_loader(a):
            self.written[a] = 1

    def touch(self, a, kind):
        k = (a, kind)
        if k not in self.switches:
            self.switches[k] = self.pc
            print("  soft switch $%04X %s first touched at PC=$%04X" % (a, kind, self.pc))
        key = (self.pc, a)
        n = self.poll.get(key, 0) + 1
        self.poll[key] = n
        if n > 200000:
            raise Stop("soft switch $%04X polled %d times from PC=$%04X (spinning)" % (a, n, self.pc))

    def w16(self, a):
        return self.rd(a & 0xFFFF) | self.rd((a + 1) & 0xFFFF) << 8

    def push(self, v):
        self.mem[0x100 + self.s] = v & 0xFF
        self.s = (self.s - 1) & 0xFF

    def pull(self):
        self.s = (self.s + 1) & 0xFF
        return self.mem[0x100 + self.s]

    def getp(self, b=0x20):
        return (self.n << 7 | self.v << 6 | b | self.d << 3 | self.i << 2 | self.z << 1 | self.c)

    def setp(self, p):
        self.n, self.v, self.d, self.i, self.z, self.c = p >> 7 & 1, p >> 6 & 1, p >> 3 & 1, p >> 2 & 1, p >> 1 & 1, p & 1

    # hooks
    def rts(self):
        lo = self.pull()
        hi = self.pull()
        self.pc = ((hi << 8 | lo) + 1) & 0xFFFF

    def caller(self):
        s = self.s
        return ((self.mem[0x100 + ((s + 2) & 0xFF)] << 8 | self.mem[0x100 + ((s + 1) & 0xFF)]) + 1) & 0xFFFF

    def do_read(self, track, table, tag):
        base = self.mem[0x3E]
        pages = set()
        lo, hi = 0xFFFF, 0
        for p in range(16):
            pg = (base + self.mem[table + p]) & 0xFF
            off = (track * 16 + P2D[p]) * 256
            data = self.img[off:off + 256]
            if len(data) < 256:
                raise Stop("track %d beyond image end" % track)
            self.mem[pg * 256:pg * 256 + 256] = data
            if not in_loader(pg * 256):
                for k in range(256):
                    self.written[pg * 256 + k] = 1
            pages.add(pg)
            lo, hi = min(lo, pg), max(hi, pg)
        cl = self.caller()
        self.reads.append((track, base, lo, hi, cl, tag))
        self.read_pages.append(pages)
        print("  READ track %2d base $%02X -> pages $%02X-$%02X (%s) caller $%04X" % (track, base, lo, hi, tag, cl))
        if len(self.reads) > 2000:
            raise Stop("more than 2000 track reads")

    def h_boot_read(self):
        self.do_read(self.a, 0x0C48, "BOOT0 $0C00")
        self.rts()

    def h_stage_read(self):
        self.do_read(self.mem[0xBC0C] >> 1, 0xBF64, "stage $BF1F")
        self.mem[0xBC0D] = 0
        self.rts()

    def h_seek(self):
        self.mem[0xBC0C] = (self.a * 2) & 0xFF
        self.rts()

    # core
    def ea(self, mode, pc):
        m = self.mem
        if mode == 'imm':
            return pc + 1
        lo = m[(pc + 1) & 0xFFFF]
        if mode == 'zp':
            return lo
        if mode == 'zpx':
            return (lo + self.x) & 0xFF
        if mode == 'zpy':
            return (lo + self.y) & 0xFF
        if mode in ('abs', 'abx', 'aby'):
            w = lo | m[(pc + 2) & 0xFFFF] << 8
            return (w + (self.x if mode == 'abx' else self.y if mode == 'aby' else 0)) & 0xFFFF
        if mode == 'izx':
            p = (lo + self.x) & 0xFF
            return m[p] | m[(p + 1) & 0xFF] << 8
        if mode == 'izy':
            return ((m[lo] | m[(lo + 1) & 0xFF] << 8) + self.y) & 0xFFFF
        raise Stop("bad mode " + mode)

    def nz(self, v):
        v &= 0xFF
        self.n = v >> 7
        self.z = int(v == 0)
        return v

    def adc(self, v):
        a, c = self.a, self.c
        t = a + v + c
        self.z = int(t & 0xFF == 0)
        if self.d:
            lo = (a & 15) + (v & 15) + c
            if lo > 9:
                lo += 6
            hi = (a >> 4) + (v >> 4) + (lo > 15)
            t2 = (hi << 4) | (lo & 15)
            self.n = t2 >> 7 & 1
            self.v = int((~(a ^ v) & (a ^ t2) & 0x80) != 0)
            if hi > 9:
                hi += 6
            self.c = int(hi > 15)
            self.a = ((hi << 4) | (lo & 15)) & 0xFF
        else:
            self.v = int((~(a ^ v) & (a ^ t) & 0x80) != 0)
            self.c = int(t > 255)
            self.a = self.nz(t)

    def sbc(self, v):
        a, c = self.a, self.c
        t = a - v - (1 - c)
        self.v = int(((a ^ v) & (a ^ t) & 0x80) != 0)
        self.c = int(t >= 0)
        self.nz(t)
        if self.d:
            lo = (a & 15) - (v & 15) + c - 1
            if lo < 0:
                lo = ((lo - 6) & 15) - 16
            r = (a & 0xF0) - (v & 0xF0) + lo
            if r < 0:
                r -= 0x60
            self.a = r & 0xFF
        else:
            self.a = t & 0xFF

    def cmp(self, r, v):
        t = r - v
        self.c = int(t >= 0)
        self.nz(t)

    def before_exec(self, pc):
        """Platform shortcut before an instruction runs; True when it consumed the step."""
        if pc >= 0xD000:
            self.rom_calls[pc] = self.rom_calls.get(pc, 0) + 1
            if self.rom_calls[pc] == 1:
                print("  ROM call $%04X (answered with RTS)" % pc)
            self.rts()
            return True
        if not (in_loader(pc) or 0xC000 <= pc < 0xD000):
            raise Stop("entered game at $%04X" % pc)
        return False

    def undocumented(self, op, pc):
        """Opcode missing from the documented table: return (mnemonic, mode, size) or raise Stop."""
        raise Stop("undocumented opcode $%02X at PC=$%04X" % (op, pc))

    def step(self):
        pc = self.pc
        h = self.hooks.get(pc)
        if h:
            h()
            return
        if self.before_exec(pc):
            return
        op = self.mem[pc]
        d = self.dec.get(op)
        if d is None:
            d = self.undocumented(op, pc)
        mn, mode, size = d
        self.pc = (pc + size) & 0xFFFF
        m = self.mem
        if mode in ('imp', 'acc'):
            ad = None
        elif mode == 'rel':
            ad = None
        elif mode == 'ind':
            w = m[pc + 1] | m[pc + 2] << 8
            ad = m[w] | m[(w & 0xFF00) | ((w + 1) & 0xFF)] << 8
        else:
            ad = self.ea(mode, pc)
        if mn in ('LDA', 'LDX', 'LDY'):
            v = self.nz(self.rd(ad))
            if mn == 'LDA':
                self.a = v
            elif mn == 'LDX':
                self.x = v
            else:
                self.y = v
        elif mn == 'STA':
            self.wr(ad, self.a)
        elif mn == 'STX':
            self.wr(ad, self.x)
        elif mn == 'STY':
            self.wr(ad, self.y)
        elif mn in ('BPL', 'BMI', 'BVC', 'BVS', 'BCC', 'BCS', 'BNE', 'BEQ'):
            f = {'BPL': not self.n, 'BMI': self.n, 'BVC': not self.v, 'BVS': self.v,
                 'BCC': not self.c, 'BCS': self.c, 'BNE': not self.z, 'BEQ': self.z}[mn]
            if f:
                o = m[pc + 1]
                self.pc = (pc + 2 + (o - 256 if o > 127 else o)) & 0xFFFF
        elif mn == 'JMP':
            self.pc = ad
        elif mn == 'JSR':
            r = (pc + 2) & 0xFFFF
            self.push(r >> 8)
            self.push(r)
            self.pc = ad
        elif mn == 'RTS':
            self.rts()
        elif mn == 'RTI':
            self.setp(self.pull())
            lo = self.pull()
            self.pc = lo | self.pull() << 8
        elif mn == 'BRK':
            raise Stop("BRK at PC=$%04X" % pc)
        elif mn in ('ORA', 'AND', 'EOR'):
            v = self.rd(ad)
            self.a = self.nz(self.a | v if mn == 'ORA' else self.a & v if mn == 'AND' else self.a ^ v)
        elif mn == 'ADC':
            self.adc(self.rd(ad))
        elif mn == 'SBC':
            self.sbc(self.rd(ad))
        elif mn == 'CMP':
            self.cmp(self.a, self.rd(ad))
        elif mn == 'CPX':
            self.cmp(self.x, self.rd(ad))
        elif mn == 'CPY':
            self.cmp(self.y, self.rd(ad))
        elif mn == 'BIT':
            v = self.rd(ad)
            self.z = int(self.a & v == 0)
            self.n = v >> 7
            self.v = v >> 6 & 1
        elif mn in ('ASL', 'LSR', 'ROL', 'ROR', 'INC', 'DEC'):
            v = self.a if mode == 'acc' else self.rd(ad)
            if mn == 'ASL':
                self.c = v >> 7
                v = (v << 1) & 0xFF
            elif mn == 'LSR':
                self.c = v & 1
                v >>= 1
            elif mn == 'ROL':
                c = self.c
                self.c = v >> 7
                v = ((v << 1) | c) & 0xFF
            elif mn == 'ROR':
                c = self.c
                self.c = v & 1
                v = (v >> 1) | c << 7
            elif mn == 'INC':
                v = (v + 1) & 0xFF
            else:
                v = (v - 1) & 0xFF
            self.nz(v)
            if mode == 'acc':
                self.a = v
            else:
                self.wr(ad, v)
        elif mn == 'INX':
            self.x = self.nz(self.x + 1)
        elif mn == 'INY':
            self.y = self.nz(self.y + 1)
        elif mn == 'DEX':
            self.x = self.nz(self.x - 1)
        elif mn == 'DEY':
            self.y = self.nz(self.y - 1)
        elif mn == 'TAX':
            self.x = self.nz(self.a)
        elif mn == 'TAY':
            self.y = self.nz(self.a)
        elif mn == 'TXA':
            self.a = self.nz(self.x)
        elif mn == 'TYA':
            self.a = self.nz(self.y)
        elif mn == 'TSX':
            self.x = self.nz(self.s)
        elif mn == 'TXS':
            self.s = self.x
        elif mn == 'PHA':
            self.push(self.a)
        elif mn == 'PLA':
            self.a = self.nz(self.pull())
        elif mn == 'PHP':
            self.push(self.getp(0x30))
        elif mn == 'PLP':
            self.setp(self.pull())
        elif mn == 'CLC':
            self.c = 0
        elif mn == 'SEC':
            self.c = 1
        elif mn == 'CLD':
            self.d = 0
        elif mn == 'SED':
            self.d = 1
        elif mn == 'CLI':
            self.i = 0
        elif mn == 'SEI':
            self.i = 1
        elif mn == 'CLV':
            self.v = 0
        elif mn == 'NOP':
            pass
        else:
            self.exec_extra(mn, mode, ad, pc)

    def exec_extra(self, mn, mode, ad, pc):
        """Mnemonic the core does not implement; subclasses add undocumented ones."""
        raise Stop("unimplemented %s at PC=$%04X" % (mn, pc))

    def run(self, budget):
        try:
            while self.steps < budget:
                self.steps += 1
                self.step()
            return "step budget (%d) exhausted at PC=$%04X" % (budget, self.pc)
        except Stop as e:
            return str(e)


def runs_of(flags):
    out, start = [], None
    for a in range(0x10001):
        on = a < 0x10000 and flags[a]
        if on and start is None:
            start = a
        elif not on and start is not None:
            out.append((start, a - 1))
            start = None
    return out


def main(argv):
    args = [a for a in argv[1:]]
    steps, dump = 50_000_000, None
    if '--steps' in args:
        i = args.index('--steps')
        steps = int(args[i + 1])
        del args[i:i + 2]
    if '--dump' in args:
        i = args.index('--dump')
        dump = args[i + 1]
        del args[i:i + 2]
    if len(args) != 1:
        print(__doc__)
        return 2
    img = read_image(args[0])
    if len(img) != 143360:
        print("not a 140K image (%d bytes)" % len(img))
        return 1
    m = Machine(img)
    n = max(img[0], 1)
    for p in range(n):
        off = P2D[p] * 256
        m.mem[0x800 + p * 256:0x900 + p * 256] = img[off:off + 256]
    print("BOOT0: %d sectors at $0800" % n)
    m.mem[0x2B] = 0x60
    m.pc = 0x0801
    why = m.run(steps)
    print("STOP after %d steps: %s" % (m.steps, why))
    print("registers: A=%02X X=%02X Y=%02X S=%02X PC=%04X" % (m.a, m.x, m.y, m.s, m.pc))
    print("track reads (%d):" % len(m.reads))
    for t, base, lo, hi, cl, tag in m.reads:
        print("  track %2d base $%02X pages $%02X-$%02X caller $%04X %s" % (t, base, lo, hi, cl, tag))
    if m.rom_calls:
        print("ROM calls: " + ", ".join("$%04X x%d" % kv for kv in sorted(m.rom_calls.items())))
    print("written regions outside loader memory:")
    runs = runs_of(m.written)
    for lo, hi in runs:
        fed = [i for i, ps in enumerate(m.read_pages) if any(lo >> 8 <= pg <= hi >> 8 for pg in ps)]
        src = ", ".join("T%d" % m.reads[i][0] for i in fed) or "code writes"
        print("  $%04X-$%04X  %5d bytes  fed by: %s" % (lo, hi, hi - lo + 1, src))
    if dump:
        os.makedirs(dump, exist_ok=True)
        for lo, hi in runs:
            with open(os.path.join(dump, "run_%04X.bin" % lo), "wb") as f:
                f.write(m.mem[lo:hi + 1])
        with open(os.path.join(dump, "memory.bin"), "wb") as f:
            f.write(m.mem)
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
