"""Trace EA's C64 "PirateSlayer" boot (EA + LOADER on the disk) on the real KERNAL, serial bus hooked.

Bead grm-i5zg.  Usage:
  python -I tools/recon/c64/pirateslayer_trace.py <image.d64> [--kernal F] [--basic F] [--steps N]
                                                  [--dump DIR] [--first-file EA] [--sys HEX] [--key HEX] [--stop-at HEX]
                                                  [--serve-sectors [--loader-fix]] [--timer-phase N] [--dis ADDR:LEN[,ADDR:LEN]]  (hex; disassemble final memory)
  --serve-sectors: after the drive code is uploaded, do not stop at the custom loader's serial bit-bang;
  the C64 routines that clock bytes on the bus ($FD85/$FD87 receive, $FDE3 send, entered by PC) are replaced
  by tools/recon/c64/ea_drive.py, a model of the uploaded drive program that serves T/S chains from the .d64
  (protocol: see that file's docstring).  Each transfer is logged; the run goes on until the next
  unhandled stop.  Addresses are those of EA's loader in $FB00-$FFFF (MARBMAD1, BT2-1 share them).
  --stop-at HEX: stop (before executing it) the first time the CPU is at that PC outside the KERNAL;
  --dump then holds the machine as a VICE snapshot taken at the same PC would (grm-hqa cross-check).
  --loader-fix: also overwrite the five bytes of the loader this CIA model decrypts wrongly (LOADER_FIX
  below) with what WinVICE 2.4 x64sc holds there when the loader first writes $DD00 (PC=$FC71).  The model
  gets 5 of ~4000 bytes wrong, all at a CIA timer reload (latch $504B) straddling the loop's two timer
  reads; they make the loader skip its own command store, so nothing is transferred without them.
  --timer-phase N (default 2 = the 6526 start delay: a timer counts from 2 cycles after the control write) shifts when a started CIA timer begins counting; other values show how
  sensitive a timer-keyed decryption is to the exact start delay; never use it to fix a result.

Runs the C64 KERNAL ROM (kernel.c64, basic.c64 found in GRM_C64_ROM_DIR entries, or --kernal/--basic)
in the NMOS 6502 core of tools/recon/apple2/ea_boot_trace.py (plus LAX/SAX and any other undocumented
opcode the trace hits).  The C64 memory map is modelled (RAM, BASIC/KERNAL ROM and I/O banking by $01,
DDR $00); writes always go to RAM, I/O writes are logged on first touch and not stored.  Serial bus
routines are replaced by PC when the KERNAL is banked in: LISTEN $ED0C, SECOND $EDB9, CIOUT $EDDD,
UNLSN $EDFE, TALK $ED09, TKSA $EDC7, UNTLK $EDEF answer with RTS and ST=0; ACPTR $EE13 returns the next
byte of the file being loaded from the D64 (ST bit 6 on the last byte).  CIOUT bytes between LISTEN and
UNLSN are collected as the drive's input; "M-W"/"M-E" drive commands are decoded, and uploaded drive
code is saved as drive_<addr>.bin under --dump.
The boot starts as a KERNAL LOAD"EA",8,1 from a stub at $C000 (RESTOR first, since reset is not run).
EA overwrites the stack page, so the LOAD's own final RTS carries execution into EA: that is the
autostart.  The run stops on: a $DD00 access (serial bit-banging: a custom loader, reported with the
last PCs and the code around), BRK, a spin on an I/O register, an undocumented opcode not implemented,
the stub being returned to, or the step budget.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "apple2"))
sys.path.insert(0, os.path.join(HERE, "..", "..", "banktest", "py"))
import dis6502 as D  # noqa: E402
import d64  # noqa: E402
import ea_drive  # noqa: E402
from ea_boot_trace import Machine, Stop  # noqa: E402

KERNAL_NAMES = {
    0xFF81: "CINT", 0xFF84: "IOINIT", 0xFF87: "RAMTAS", 0xFF8A: "RESTOR", 0xFF8D: "VECTOR",
    0xFF90: "SETMSG", 0xFF93: "SECOND", 0xFF96: "TKSA", 0xFF99: "MEMTOP", 0xFF9C: "MEMBOT",
    0xFF9F: "SCNKEY", 0xFFA2: "SETTMO", 0xFFA5: "ACPTR", 0xFFA8: "CIOUT", 0xFFAB: "UNTLK",
    0xFFAE: "UNLSN", 0xFFB1: "LISTEN", 0xFFB4: "TALK", 0xFFB7: "READST", 0xFFBA: "SETLFS",
    0xFFBD: "SETNAM", 0xFFC0: "OPEN", 0xFFC3: "CLOSE", 0xFFC6: "CHKIN", 0xFFC9: "CHKOUT",
    0xFFCC: "CLRCHN", 0xFFCF: "CHRIN", 0xFFD2: "CHROUT", 0xFFD5: "LOAD", 0xFFD8: "SAVE",
    0xFFDB: "SETTIM", 0xFFDE: "RDTIM", 0xFFE1: "STOP", 0xFFE4: "GETIN", 0xFFE7: "CLALL",
    0xFFEA: "UDTIM", 0xFFED: "SCREEN", 0xFFF0: "PLOT", 0xFFF3: "IOBASE",
}
SERIAL = {0xED0C: "LISTEN", 0xEDB9: "SECOND", 0xEDDD: "CIOUT", 0xEDFE: "UNLSN",
          0xED09: "TALK", 0xEDC7: "TKSA", 0xEDEF: "UNTLK", 0xEE13: "ACPTR"}

# undocumented opcodes implemented: op -> (mnemonic, mode)
UNDOC = {
    0xA7: ("LAX", "zp"), 0xB7: ("LAX", "zpy"), 0xAF: ("LAX", "abs"), 0xBF: ("LAX", "aby"),
    0xA3: ("LAX", "izx"), 0xB3: ("LAX", "izy"),
    0x9B: ("TAS", "aby"),
    0x87: ("SAX", "zp"), 0x97: ("SAX", "zpy"), 0x8F: ("SAX", "abs"), 0x83: ("SAX", "izx"),
}

for _op in (0x1A, 0x3A, 0x5A, 0x7A, 0xDA, 0xFA):
    UNDOC[_op] = ("NOP", "imp")
for _op in (0x80, 0x82, 0x89, 0xC2, 0xE2):
    UNDOC[_op] = ("NOP", "imm")
for _op in (0x04, 0x44, 0x64):
    UNDOC[_op] = ("NOP", "zp")
for _op in (0x14, 0x34, 0x54, 0x74, 0xD4, 0xF4):
    UNDOC[_op] = ("NOP", "zpx")
UNDOC[0x0C] = ("NOP", "abs")
for _op in (0x1C, 0x3C, 0x5C, 0x7C, 0xDC, 0xFC):
    UNDOC[_op] = ("NOP", "abx")

RMW = ("ASL", "LSR", "ROL", "ROR", "INC", "DEC")
STORES = ("STA", "STX", "STY", "SAX", "TAS")
BRANCH = {"BPL": ("n", 0), "BMI": ("n", 1), "BVC": ("v", 0), "BVS": ("v", 1),
          "BCC": ("c", 0), "BCS": ("c", 1), "BNE": ("z", 0), "BEQ": ("z", 1)}
FIXED = {"BRK": 7, "PHA": 3, "PHP": 3, "PLA": 4, "PLP": 4, "RTS": 6, "RTI": 6, "JSR": 6}


class Cia:
    """Minimal CIA 6526 timers A and B (cycle-counting down-counters), no interrupts delivered."""

    def __init__(self, name):
        self.name = name
        self.latch = [0xFFFF, 0xFFFF]
        self.cnt = [0xFFFF, 0xFFFF]
        self.ctl = [0, 0]
        self.icr = 0
        self.last = 0
        self.phase = 0

    def catch_up(self, now):
        el = now - self.last
        if el <= 0:
            return
        self.last = now
        for t in (0, 1):
            if not self.ctl[t] & 1:
                continue
            if t == 1 and self.ctl[1] & 0x60:
                continue            # timer B counting timer A underflows / CNT: not modelled
            left = el
            while left > 0:
                if left <= self.cnt[t]:
                    self.cnt[t] -= left
                    left = 0
                else:
                    left -= self.cnt[t] + 1
                    self.icr |= 1 << t
                    self.cnt[t] = self.latch[t]
                    if self.ctl[t] & 8:
                        self.ctl[t] &= ~1
                        break
                if self.latch[t] == 0 and self.cnt[t] == 0 and left > 0:
                    left = left % 1      # period 1: avoid a long loop
                    break

    def read(self, reg, now):
        self.catch_up(now)
        if reg in (4, 5, 6, 7):
            v = self.cnt[(reg - 4) >> 1]
            return v >> 8 & 0xFF if reg & 1 else v & 0xFF
        if reg == 0xD:
            v = self.icr
            self.icr = 0
            return v
        if reg == 0xE:
            return self.ctl[0] & ~0x10
        if reg == 0xF:
            return self.ctl[1] & ~0x10
        return 0

    def write(self, reg, v, now):
        self.catch_up(now)
        if reg in (4, 5, 6, 7):
            t = (reg - 4) >> 1
            if reg & 1:
                self.latch[t] = self.latch[t] & 0xFF | v << 8
                if not self.ctl[t] & 1:
                    self.cnt[t] = self.latch[t]
            else:
                self.latch[t] = self.latch[t] & 0xFF00 | v
        elif reg in (0xE, 0xF):
            t = reg - 0xE
            if v & 0x10:
                self.cnt[t] = self.latch[t]
            if v & 1 and not self.ctl[t] & 1:
                self.last = now + self.phase      # diagnostic only: start-delay shift (--timer-phase)
            self.ctl[t] = v & ~0x10


# addr -> byte: x64sc 2.4 memory at the first $DD00 write (PC=$FC71) differs from this trace's
# decryption at exactly these places (outside runtime state): LDA/STA at $FC3F, BVS at $FDDB, $FE10
# operand, JSR at $FE3A, a table byte at $F9A0.
LOADER_FIX = {0xFC3F: 0x8D, 0xFDDB: 0x70, 0xFE10: 0xFB, 0xFE3A: 0x20, 0xF9A0: 0x03}
SERVE_PCS = (0xFC3E, 0x0073, 0xFD85, 0xFD87, 0xFDE3)
STUB = 0xC000
STUB_END = 0xC200
STUB_DONE = 0xC0F0
NAME_AT = 0xC100


class C64Mem:
    """Banked CPU view of the machine; the 6502 core indexes this like a bytearray."""

    def __init__(self, m):
        self.m = m

    def __getitem__(self, a):
        return self.m.read(a & 0xFFFF)

    def __setitem__(self, a, v):
        self.m.ram[a & 0xFFFF] = v & 0xFF
        self.m.written[a & 0xFFFF] = 1


def petscii_name(b):
    return "".join(chr(c) if 0x20 <= c < 0x7F else "{%02x}" % c for c in b)


class C64(Machine):
    stop_at = None

    def __init__(self, img, kernal, basic, dump):
        super().__init__(None)
        self.ram = bytearray(0x10000)
        self.kernal, self.basic = kernal, basic
        self.mem = C64Mem(self)
        self.d64 = img
        self.dump = dump
        self.ddr, self.port = 0x2F, 0x37
        self.raster = 0
        self.d011 = 0
        self.io_touched = {}
        self.io_poll = {}
        self.undoc_seen = {}
        self.ring = []
        self.kcalls = 0
        self.log_lines = 0
        # serial / load state
        self.dir = {e["name"].lower(): e for e in d64.directory(img)}
        self.loading = False
        self.file = None            # bytes of the file being read, 2-byte header included
        self.fname = None
        self.fpos = 0
        self.cmd = None             # (secondary, bytearray) between LISTEN and UNLSN
        self.pending_name = None
        self.prev_ptr = None
        self.left_rom = True
        self.after_load = 0
        self.await_exit = False
        self.phase_loaded = False
        self.loaded_pcs = []
        self.seen_pc = set()
        self.dd00_last = 0x97
        self.vic = [0] * 64
        self.colorram = bytearray(0x400)
        self.ports = {0xDC: [0xFF, 0xFF, 0, 0], 0xDD: [0x97, 0xFF, 0x3F, 0]}   # IOINIT state of CIA2 port A/DDR A
        self.d004_hist = []
        self.cycles = 0
        self.cia = {0xDC: Cia('CIA1'), 0xDD: Cia('CIA2')}
        self.timer_reads = 0
        self.last_timer_read = None   # (pc, instruction count)
        self.timer_xor = {}           # (read pc, eor pc) -> count
        self.timer_read_pcs = {}
        self.insns = 0
        self.phase_count = 0
        self.show_pcs = 40
        self.cur_pc = 0
        self.cur_op = 0
        self.watch_log = 0
        self.low_stores = {}
        self.drive_uploads = []     # (addr, bytes)
        self.prev_in_rom = False
        self.spin = 0
        self.serve_enabled = False
        self.loader_fix = False
        self.serve = None           # ea_drive.EADrive when --serve-sectors
        self.xfer_log = []

    # ---- logging
    def say(self, msg):
        print(msg)
        self.log_lines += 1

    # ---- memory map
    def cfg(self):
        return ((self.port & self.ddr) | (~self.ddr & 0xFF)) & 7

    def read(self, a, side=True):
        if a == 0:
            return self.ddr
        if a == 1:
            return ((self.port & self.ddr) | (~self.ddr & 0x17)) & 0xFF
        c = self.cfg()
        if 0xA000 <= a < 0xC000 and (c & 3) == 3:
            return self.basic[a - 0xA000]
        if a >= 0xE000 and c & 2:
            return self.kernal[a - 0xE000]
        if 0xD000 <= a < 0xE000 and (c & 3) != 0:
            if not c & 4:
                return 0
            return self.io_read(a, side)
        return self.ram[a]

    def io_read(self, a, side):
        if not side:
            return 0
        k = (a, "R")
        if k not in self.io_touched:
            self.io_touched[k] = self.pc
            self.say("  I/O read  $%04X first at PC=$%04X" % (a, self.cur_pc))
        key = (self.cur_pc, a)
        self.io_poll[key] = self.io_poll.get(key, 0) + 1
        if self.io_poll[key] > 100000:
            raise Stop("I/O register $%04X polled %d times from PC=$%04X (spin)" %
                       (a, self.io_poll[key], self.cur_pc))
        if a < 0xD400:
            reg = a & 0x3F
            w = self.vic[reg]
            if reg == 0x12:
                self.raster = (self.raster + 1) & 0xFF
                return self.raster
            if reg == 0x11:
                self.d011 ^= 0x80
                return (w & 0x7F) | self.d011
            if reg <= 0x10 or reg in (0x15, 0x17, 0x1B, 0x1C, 0x1D):
                return w
            if reg in (0x16, 0x18, 0x19, 0x1A):
                return w | {0x16: 0xC0, 0x18: 0x01, 0x19: 0x70, 0x1A: 0xF0}[reg]
            if 0x20 <= reg <= 0x2E:
                return (w & 0x0F) | 0xF0
            if reg >= 0x2F:
                return 0xFF
            return 0               # $D013/14 light pen, $D01E/$D01F collisions (read clears)
        if a < 0xD800:
            if a & 0x1F in (0x19, 0x1A, 0x1B, 0x1C):
                self.say("  SID read $%04X at PC=$%04X (returns 0)" % (a, self.cur_pc))
            return 0
        if a < 0xDC00:
            return self.colorram[a - 0xD800] | 0xF0
        if 0xDC00 <= a < 0xDE00:
            chip, reg = a >> 8, a & 0xF
            if reg < 4:
                if chip == 0xDC and reg < 2:
                    return 0xFF
                if reg < 2:
                    ddr = self.ports[chip][2 + reg]
                    return (self.ports[chip][reg] & ddr) | (~ddr & 0xFF)
                return self.ports[chip][reg]
            v = self.cia[chip].read(reg, self.cycles)
            if reg in (4, 5, 6, 7, 8, 9, 0xA, 0xB):
                self.timer_reads += 1
                self.timer_read_pcs[(self.cur_pc, a)] = self.timer_read_pcs.get((self.cur_pc, a), 0) + 1
                self.last_timer_read = (self.cur_pc, self.insns)
                if self.timer_reads <= 80:
                    self.say("  CIA TIMER READ $%04X -> $%02X at PC=$%04X (cycle %d)" %
                             (a, v, self.cur_pc, self.cycles))
            return v
        return 0

    def rd(self, a):
        return self.read(a & 0xFFFF)

    def wr(self, a, v):
        a &= 0xFFFF
        v &= 0xFF
        c = self.cfg()
        if 0xD000 <= a < 0xE000 and (c & 3) != 0 and c & 4:
            k = (0xD800 if 0xD800 <= a < 0xDC00 else a, "W")
            if k not in self.io_touched:
                self.io_touched[k] = 1
                self.say("  I/O write $%04X = $%02X first at PC=$%04X%s" % (
                    a, v, self.cur_pc, " (color RAM, further writes silent)" if k[0] == 0xD800 else ""))
            if a < 0xD400:
                self.vic[a & 0x3F] = v
                if a & 0x3F == 4:
                    self.d004_hist.append((self.cur_pc, v))
            elif 0xD800 <= a < 0xDC00:
                self.colorram[a - 0xD800] = v & 0x0F
            if 0xDC00 <= a < 0xDE00:
                reg = a & 0xF
                if reg < 4:
                    self.ports[a >> 8][reg] = v
                self.cia[a >> 8].write(reg, v, self.cycles)
                if reg in (4, 5, 6, 7, 0xD, 0xE, 0xF) or 8 <= reg <= 0xB:
                    self.say("  CIA write $%04X = $%02X at PC=$%04X (cycle %d)" % (a, v, self.cur_pc, self.cycles))
            if 0xDD00 <= a < 0xDE00 and (a & 0x0F) == 0:
                # bits 3-5 are the serial lines (ATN/CLK/DATA out); bits 0-1 are the VIC bank
                if v & 0x38 and (v & 0x38) != self.dd00_last & 0x38 and self.serve is None:
                    raise Stop("serial bit-bang: write of $%02X to $DD00 at PC=$%04X" % (v, self.cur_pc))
                self.dd00_last = v
            return
        self.ram[a] = v
        self.written[a] = 1
        if a == 0:
            self.ddr = v
        elif a == 1:
            self.port = v
        if self.loading and self.file is not None:
            self.watch_store(a, v)

    def watch_store(self, a, v):
        # data stores of the KERNAL load: STA ($AE),Y from kernal ROM
        if self.cur_op not in (0x91, 0x81):
            return
        if a < 0x200:
            self.low_stores[a] = (v, self.fpos - 1)
        if a in (0x00, 0x01, 0xAE, 0xAF):
            self.say("  LOAD store: file offset %d (byte $%02X) -> $%04X   [pointer was $%04X]" %
                     (self.fpos - 1, v, a, self.ram[0xAE] | self.ram[0xAF] << 8))

    def push(self, v):
        self.ram[0x100 + self.s] = v & 0xFF
        self.written[0x100 + self.s] = 1
        self.s = (self.s - 1) & 0xFF

    def peek(self, a):
        return self.read(a & 0xFFFF, False)

    # ---- disassembly helper
    def dis(self, pc):
        op = self.peek(pc)
        if op in D.OPS:
            mn, mode = D.OPS[op]
        elif op in UNDOC:
            mn, mode = UNDOC[op]
            mn += "*"
        else:
            return "$%02X ???" % op, 1
        n = D.MODES[mode]
        lo, hi = self.peek(pc + 1), self.peek(pc + 2)
        w = lo | hi << 8
        t = {"imp": "", "acc": " A", "imm": " #$%02X" % lo, "zp": " $%02X" % lo, "zpx": " $%02X,X" % lo,
             "zpy": " $%02X,Y" % lo, "izx": " ($%02X,X)" % lo, "izy": " ($%02X),Y" % lo,
             "abs": " $%04X" % w, "abx": " $%04X,X" % w, "aby": " $%04X,Y" % w,
             "ind": " ($%04X)" % w,
             "rel": " $%04X" % ((pc + 2 + (lo - 256 if lo > 127 else lo)) & 0xFFFF)}[mode]
        return mn + t, n

    # ---- undocumented opcodes
    def undocumented(self, op, pc):
        e = UNDOC.get(op)
        if e is None:
            raise Stop("undocumented opcode $%02X at PC=$%04X (not implemented)" % (op, pc))
        if op not in self.undoc_seen:
            self.undoc_seen[op] = pc
            self.say("  undocumented opcode $%02X %s %s first at PC=$%04X" % (op, e[0], e[1], pc))
        return e[0], e[1], D.MODES[e[1]]

    def exec_extra(self, mn, mode, ad, pc):
        if mn == "LAX":
            self.a = self.x = self.nz(self.rd(ad))
        elif mn == "SAX":
            self.wr(ad, self.a & self.x)
        elif mn == "NOP":
            pass
        elif mn == "TAS":
            self.s = self.a & self.x
            self.wr(ad, self.s & ((self.mem[pc + 2] + 1) & 0xFF))
        else:
            raise Stop("unimplemented %s at PC=$%04X" % (mn, pc))

    # ---- ROM predicates
    def rom_visible(self, pc):
        c = self.cfg()
        if pc >= 0xE000:
            return bool(c & 2)
        if 0xA000 <= pc < 0xC000:
            return (c & 3) == 3
        return False

    def in_kernal(self, pc):
        return pc >= 0xE000 and bool(self.cfg() & 2)

    # ---- per-instruction hook
    def before_exec(self, pc):
        self.cur_pc = pc
        self.cur_op = self.peek(pc)
        if pc == self.stop_at and self.steps > 1 and not self.in_kernal(pc):
            raise Stop("--stop-at: about to execute PC=$%04X" % pc)
        self.ring.append(pc)
        if len(self.ring) > 40:
            del self.ring[0]
        if pc == STUB_DONE:
            raise Stop("LOAD returned into the stub: the autostart model is wrong "
                       "(a=$%02X x=$%02X y=$%02X)" % (self.a, self.x, self.y))
        if self.serve is not None and not self.in_kernal(pc) and pc in SERVE_PCS:
            if self.serve_hook(pc):
                return True
        if len(self.ring) >= 3 and self.ring[-3] == pc:
            self.spin += 1
            if self.spin > 200000:
                raise Stop("two-instruction wait loop at PC=$%04X for %d rounds (a RAM flag that an "
                           "interrupt or the drive would set; IRQs are not modelled)" % (pc, self.spin))
        else:
            self.spin = 0
        rom = self.rom_visible(pc)
        stub = STUB <= pc < STUB_END
        if self.prev_in_rom and not rom and not stub:
            self.on_leave_rom(pc)
        self.prev_in_rom = rom
        if pc == 0xFFE4 and self.key is not None and self.ram[0xC6] == 0:
            # GETIN with an empty buffer: after enough polls, "press" the key once
            # (KERNAL keyboard buffer $0277, count $C6), as a user at a crack intro would.
            self.getin_polls += 1
            if self.getin_polls == 2000:
                self.ram[0x0277] = self.key
                self.ram[0xC6] = 1
                print("  key $%02X pressed (keyboard buffer) after %d empty GETIN polls, PC=$%04X"
                      % (self.key, self.getin_polls, self.ring[-2] if len(self.ring) > 1 else pc))
                self.key = None
        if not rom and not stub and not self.in_kernal(pc):
            self.note_loaded_pc(pc)
        if self.in_kernal(pc):
            if pc in KERNAL_NAMES:
                self.kcall(pc)
            h = SERIAL.get(pc)
            if h:
                self.cycles += 20
                return self.serial(h, pc)
        self.insns += 1
        self.cycles += self.cost(pc)
        self.track_xor(pc)
        return False

    def cost(self, pc):
        op = self.peek(pc)
        e = D.OPS.get(op) or UNDOC.get(op)
        if e is None:
            return 2
        mn, mode = e
        if mn in FIXED:
            return FIXED[mn]
        if mn == "JMP":
            return 3 if mode == "abs" else 5
        lo, hi = self.peek(pc + 1), self.peek(pc + 2)
        if mode == "rel":
            f, want = BRANCH[mn]
            if getattr(self, f) != want:
                return 2
            off = lo - 256 if lo > 127 else lo
            return 3 + ((pc + 2) >> 8 != (pc + 2 + off) >> 8)
        if mode in ("imp", "acc", "imm"):
            return 2
        rmw = mn in RMW
        st = mn in STORES
        if mode == "zp":
            return 5 if rmw else 3
        if mode in ("zpx", "zpy"):
            return 6 if rmw else 4
        if mode == "abs":
            return 6 if rmw else 4
        if mode in ("abx", "aby"):
            if rmw:
                return 7
            if st:
                return 5
            idx = self.x if mode == "abx" else self.y
            return 4 + ((((hi << 8 | lo) & 0xFF) + idx) > 0xFF)
        if mode == "izx":
            return 8 if rmw else 6
        if mode == "izy":
            if rmw:
                return 8
            if st:
                return 6
            return 5 + (((self.ram[lo] + self.y) & 0x1FF) > 0xFF)
        return 2

    def track_xor(self, pc):
        op = self.peek(pc)
        e = D.OPS.get(op)
        if e and e[0] in ("EOR", "ADC", "SBC") and self.last_timer_read is not None:
            rp, n = self.last_timer_read
            if self.insns - n <= 20 and rp != pc:
                k = (rp, pc, e[0])
                self.timer_xor[k] = self.timer_xor.get(k, 0) + 1
            elif self.insns - n > 20:
                self.last_timer_read = None
        elif op == 0x4D or op == 0x0D:
            pass

    def on_leave_rom(self, pc):
        if not self.await_exit:
            return
        what = "after LOAD of %s" % self.fname
        self.phase_count = 0
        self.say("  >> control left ROM at PC=$%04X (%s; S=$%02X A=%02X X=%02X Y=%02X) %s" %
                 (pc, what, self.s, self.a, self.x, self.y, self.dis(pc)[0]))
        self.await_exit = False
        self.left_rom = True

    def note_loaded_pc(self, pc):
        if pc in self.seen_pc:
            return
        self.seen_pc.add(pc)
        self.phase_count += 1
        if self.phase_count <= self.show_pcs:
            text, n = self.dis(pc)
            raw = " ".join("%02X" % self.peek(pc + i) for i in range(n))
            self.say("    new PC %2d: $%04X  %-9s %s" % (self.phase_count, pc, raw, text))

    def kcall(self, pc):
        self.kcalls += 1
        sp = self.s
        ret = ((self.ram[0x100 + ((sp + 2) & 0xFF)] << 8 | self.ram[0x100 + ((sp + 1) & 0xFF)]) + 1) & 0xFFFF
        extra = ""
        if KERNAL_NAMES[pc] == "LOAD":
            extra = self.load_call()
        elif KERNAL_NAMES[pc] in ("SETNAM", "SETLFS"):
            extra = " lfn/len=$%02X dev/ptr=$%02X sa/ptr=$%02X" % (self.a, self.x, self.y)
        if self.kcalls <= 400 and not self.rom_visible(ret - 1):
            self.say("  KERNAL %-6s $%04X from $%04X A=%02X X=%02X Y=%02X%s" %
                     (KERNAL_NAMES[pc], pc, ret, self.a, self.x, self.y, extra))

    def load_call(self):
        n = self.ram[0xB7]
        p = self.ram[0xBB] | self.ram[0xBC] << 8
        name = bytes(self.peek(p + i) for i in range(n))
        self.loading = True
        self.fname = petscii_name(name)
        self.file = None
        self.prev_ptr = None
        self.low_stores = {}
        self.pending_name = None
        return "  name=%r SA=$%02X dev=%d A=%d X/Y=$%04X" % (
            self.fname, self.ram[0xB9], self.ram[0xBA], self.a, self.x | self.y << 8)

    def start_drive_model(self):
        mem = bytearray(0x800)
        for addr, body in self.drive_uploads:
            mem[addr:addr + len(body)] = body
        # the start T/S the (cracked) protection routine leaves: LDA #t STA $06 LDA #s STA $07 at $060B
        k = bytes(mem[0x60B:0x613])
        if k[0] != 0xA9 or k[2:4] != b"\x85\x06" or k[4] != 0xA9 or k[6:8] != b"\x85\x07":
            raise Stop("drive model: uploaded drive code does not match the known layout at $060B: %s" % k.hex(" "))
        if self.loader_fix:
            for a, b in LOADER_FIX.items():
                self.say("  loader fix: $%04X $%02X -> $%02X" % (a, self.ram[a], b))
                self.ram[a] = b
        self.serve = ea_drive.EADrive(self.d64, self.say, (k[1], k[5]))
        self.say("  drive model started: chain from track %d sector %d, %d blocks queued, %d bytes"
                 % (k[1], k[5], len(self.serve.blocks), len(self.serve.out)))

    # ---- --serve-sectors: replace the loader's bit-bang routines by PC
    def serve_hook(self, pc):
        drv = self.serve
        try:
            if pc == 0xFC3E:
                self.say("  loader call: A=$%02X X=$%02X Y=$%02X  (cmd/mode A, sector X, track Y)" % (self.a, self.x, self.y))
                return False
            if pc == 0x0073 and self.peek(0x73) == 0xA9:
                self.say("  loader jumps to $%04X (after $0073 stub: LDA #$37 STA $01 JMP)" %
                         (self.peek(0x78) | self.peek(0x79) << 8))
                return False
            if pc in (0xFD85, 0xFD87):
                y = 0 if pc == 0xFD85 else self.y
                n = 256 - y
                data = drv.recv(n)
                for i, b in enumerate(data):
                    self.ram[0xFB3E + y + i] = b
                    self.written[0xFB3E + y + i] = 1
                self.xfer_log.append(("recv", n, data[:4].hex(" ")))
                if n > 1:
                    self.say("  C64 receives %d bytes: %s ..." % (n, data[:8].hex(" ")))
                self.y = 0
                return self.ret(data[-1])
            if pc == 0xFDE3:
                n = 256 - self.y
                data = bytes(self.ram[0xFB3E + self.y + i] for i in range(n))
                self.say("  C64 sends %d byte(s): %s" % (n, data[:8].hex(" ")))
                drv.send(data)
                self.y = 0
                return self.ret(data[-1])
        except ea_drive.DriveStop as e:
            raise Stop("drive model: %s" % e) from None
        return False

    # ---- serial bus
    def ret(self, a=None):
        if a is not None:
            self.a = self.nz(a)
        self.rts()
        return True

    def lookup(self, name):
        n = name.split(b",")[0]
        if n[:2] == b"0:":
            n = n[2:]
        s = petscii_name(n).lower()
        return self.dir.get(s)

    def serial(self, what, pc):
        if what == "LISTEN":
            self.cmd = [None, bytearray()]
            self.ram[0x90] = 0
            return self.ret()
        if what == "SECOND":
            if self.cmd is not None:
                self.cmd[0] = self.a
            return self.ret()
        if what == "CIOUT":
            if self.cmd is not None:
                self.cmd[1].append(self.a)
            return self.ret()
        if what == "UNLSN":
            self.end_cmd()
            self.ram[0x90] = 0
            return self.ret()
        if what == "TALK":
            self.ram[0x90] = 0
            return self.ret()
        if what == "TKSA":
            self.talk_start()
            self.ram[0x90] = 0
            return self.ret()
        if what == "UNTLK":
            return self.ret()
        if what == "ACPTR":
            return self.acptr()
        return False

    def end_cmd(self):
        if self.cmd is None:
            return
        sec, data = self.cmd
        self.cmd = None
        if sec is None:
            return
        if not data:
            return
        chan = sec & 0x0F
        if self.loading and self.file is None:
            self.pending_name = bytes(data)
            return
        if sec & 0xF0 == 0xF0 and chan != 15:
            self.pending_name = bytes(data)       # OPEN of a data channel: data is the file name
            self.say("  drive: OPEN channel %d name %r" % (chan, petscii_name(data)))
            return
        self.drive_command(sec, bytes(data))

    def drive_command(self, sec, data):
        txt = petscii_name(data[:3])
        if data[:3] == b"M-W" and len(data) >= 6:
            addr = data[3] | data[4] << 8
            cnt = data[5]
            body = data[6:6 + cnt]
            self.drive_uploads.append((addr, bytes(body)))
            self.say("  DRIVE M-W $%04X count %d: %s" % (addr, cnt, body.hex(" ")))
        elif data[:3] == b"M-E" and len(data) >= 5:
            self.say("  DRIVE M-E $%04X" % (data[3] | data[4] << 8))
            if self.serve_enabled and (data[3] | data[4] << 8) == 0x0300:
                self.start_drive_model()
        elif data[:3] == b"M-R" and len(data) >= 5:
            self.say("  DRIVE M-R $%04X count %s" % (data[3] | data[4] << 8,
                                                     data[5] if len(data) > 5 else "?"))
        else:
            self.say("  drive command (sec $%02X): %r %s" % (sec, petscii_name(data), txt))

    def talk_start(self):
        if self.loading and self.file is None:
            n = self.ram[0xB7]
            p = self.ram[0xBB] | self.ram[0xBC] << 8
            name = bytes(self.peek(p + i) for i in range(n))
            self.open_file(name)
        elif self.pending_name is not None and self.file is None:
            self.open_file(self.pending_name)

    def open_file(self, name):
        e = self.lookup(name)
        if e is None:
            self.say("  drive: file %r not found" % petscii_name(name))
            self.file = b""
        else:
            self.file = d64.file_bytes(self.d64, e)
            self.fname = e["name"]
            self.say("  drive: serving %r, %d bytes (load address $%04X)" %
                     (e["name"], len(self.file), self.file[0] | self.file[1] << 8))
        self.fpos = 0

    def acptr(self):
        if self.file is None or self.fpos >= len(self.file):
            self.say("  ACPTR with no file / past the end at PC=$%04X" % self.cur_pc)
            self.ram[0x90] |= 0x42
            return self.ret(0)
        k = self.fpos
        if self.loading and k >= 2:
            ptr = self.ram[0xAE] | self.ram[0xAF] << 8
            if self.prev_ptr is not None and ptr != (self.prev_ptr + 1) & 0xFFFF:
                self.say("  LOAD pointer jumped: offset %d, pointer $%04X (expected $%04X)" %
                         (k, ptr, (self.prev_ptr + 1) & 0xFFFF))
            self.prev_ptr = ptr
        b = self.file[k]
        self.fpos += 1
        last = self.fpos >= len(self.file)
        if last:
            self.ram[0x90] |= 0x40
            start = self.file[0] | self.file[1] << 8
            self.say("  LOAD of %r delivered %d bytes: start $%04X, end $%04X (exclusive, wrapped)" %
                     (self.fname, len(self.file) - 2, start, (start + len(self.file) - 2) & 0xFFFF))
            self.await_exit = True
            self.loading = False
            if self.low_stores:
                lo = sorted(self.low_stores)
                self.say("  stores below $0200 by the load: %d addresses ($%04X-$%04X); "
                         "file offsets %d-%d" % (len(lo), lo[0], lo[-1],
                                                 min(v[1] for v in self.low_stores.values()),
                                                 max(v[1] for v in self.low_stores.values())))
        self.c = 0
        return self.ret(b)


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


def rom_path(name):
    """name in the first GRM_C64_ROM_DIR entry (';'-separated) that holds it; else exit (pass --kernal/--basic)."""
    for d in os.environ.get("GRM_C64_ROM_DIR", "").split(";"):
        d = d.strip()
        if d and os.path.exists(os.path.join(d, name)):
            return os.path.join(d, name)
    sys.exit("%s not found in any GRM_C64_ROM_DIR entry; pass --kernal/--basic" % name)


def main(argv):
    args = list(argv[1:])
    serve = "--serve-sectors" in args
    if serve:
        args.remove("--serve-sectors")
    loader_fix = "--loader-fix" in args
    if loader_fix:
        args.remove("--loader-fix")
    opts = {"--kernal": None,
            "--basic": None,
            "--steps": "20000000", "--dump": None, "--dis": None, "--timer-phase": "2", "--first-file": "EA", "--sys": None, "--key": None, "--stop-at": None}
    for k in list(opts):
        if k in args:
            i = args.index(k)
            opts[k] = args[i + 1]
            del args[i:i + 2]
    if len(args) != 1:
        print(__doc__)
        return 2
    with open(args[0], "rb") as f:
        img = f.read()
    with open(opts["--kernal"] or rom_path("kernel.c64"), "rb") as f:
        kernal = f.read()
    with open(opts["--basic"] or rom_path("basic.c64"), "rb") as f:
        basic = f.read()
    m = C64(img, kernal, basic, opts["--dump"])
    m.key = int(opts["--key"], 16) if opts["--key"] else None
    m.stop_at = int(opts["--stop-at"], 16) if opts["--stop-at"] else None
    m.serve_enabled = serve
    m.loader_fix = loader_fix
    m.getin_polls = 0
    for c in m.cia.values():
        c.phase = int(opts["--timer-phase"])
    name = opts["--first-file"].encode()
    # --sys HEX: after the first LOAD, jump there as BASIC's SYS would (a crack intro's
    # "SYS 2064" line); otherwise the stub's end marker, which an autostart never reaches.
    after = int(opts["--sys"], 16) if opts["--sys"] else STUB_DONE
    m.ram[NAME_AT:NAME_AT + len(name)] = name
    stub = bytes([
        0x20, 0x15, 0xFD,                      # JSR RESTOR
        0xA9, 0x01, 0xA2, 0x08, 0xA0, 0x01,    # LDA #1 LDX #8 LDY #1
        0x20, 0xBA, 0xFF,                      # JSR SETLFS
        0xA9, len(name), 0xA2, NAME_AT & 0xFF, 0xA0, NAME_AT >> 8,
        0x20, 0xBD, 0xFF,                      # JSR SETNAM
        0xA9, 0x00, 0x20, 0xD5, 0xFF,          # LDA #0 JSR LOAD
        0x4C, after & 0xFF, after >> 8])
    m.ram[STUB:STUB + len(stub)] = stub
    m.pc = STUB
    m.s = 0xFF
    print("start: KERNAL LOAD of %r from a stub at $%04X (SA=1, dev 8)%s" % (
        name.decode(), STUB, ", then SYS $%04X" % after if opts["--sys"] else ""))
    why = m.run(int(opts["--steps"]))
    print("STOP after %d steps: %s" % (m.steps, why))
    print("registers: A=%02X X=%02X Y=%02X S=%02X PC=%04X  port=$%02X ddr=$%02X (cfg %d)" %
          (m.a, m.x, m.y, m.s, m.pc, m.port, m.ddr, m.cfg()))
    print("last PCs executed:")
    for pc in m.ring[-24:]:
        print("  $%04X  %s" % (pc, m.dis(pc)[0]))
    base = max(0, m.pc - 16) if m.pc < 0xFFE0 else m.pc
    print("bytes at $%04X: %s" % (base, " ".join("%02X" % m.peek(base + i) for i in range(48))))
    print("KERNAL entry calls logged: %d" % m.kcalls)
    if m.undoc_seen:
        print("undocumented opcodes seen: " + ", ".join(
            "$%02X %s at $%04X" % (op, UNDOC[op][0], pc) for op, pc in sorted(m.undoc_seen.items())))
    print("CIA timer/TOD reads: %d total at %d distinct (PC, register) sites" %
          (m.timer_reads, len(m.timer_read_pcs)))
    for (pc, a), n in sorted(m.timer_read_pcs.items())[:30]:
        print("  PC=$%04X reads $%04X x%d" % (pc, a, n))
    print("timer value used by EOR/ADC/SBC within 20 instructions of a timer read: %d sites" %
          len(m.timer_xor))
    for (rp, ep, mn), n in sorted(m.timer_xor.items())[:30]:
        print("  read at PC=$%04X, %s at PC=$%04X (x%d)" % (rp, mn, ep, n))
    print("CIA state: " + "; ".join("%s ctlA=$%02X ctlB=$%02X latchA=$%04X latchB=$%04X" % (
        c.name, c.ctl[0], c.ctl[1], c.latch[0], c.latch[1]) for c in m.cia.values()))
    print("writes to VIC $D004 before the stop: %s" % (
        ", ".join("$%02X at PC=$%04X" % (v, pc) for pc, v in m.d004_hist[:8]) or "none"))
    print("total cycles modelled: %d" % m.cycles)
    print("drive uploads (M-W): %d" % len(m.drive_uploads))
    for addr, body in m.drive_uploads:
        print("  $%04X  %d bytes" % (addr, len(body)))
    runs = runs_of(m.written)
    print("RAM regions written (%d):" % len(runs))
    for lo, hi in runs:
        print("  $%04X-$%04X  %5d bytes" % (lo, hi, hi - lo + 1))
    if opts["--dis"]:
        # --dis ADDR:LEN[,ADDR:LEN...] linear disassembly of the final memory (hex)
        for part in opts["--dis"].split(","):
            a, n = part.split(":")
            a, n = int(a, 16), int(n, 16)
            end = a + n
            print("disassembly $%04X-$%04X (final memory, linear):" % (a, end - 1))
            while a < end:
                text, size = m.dis(a)
                print("  $%04X  %-9s %s" % (a, " ".join("%02X" % m.peek(a + i) for i in range(size)), text))
                a += size
    d = opts["--dump"]
    if d:
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, "ram.bin"), "wb") as f:
            f.write(m.ram)
        for addr, body in m.drive_uploads:
            with open(os.path.join(d, "drive_%04X.bin" % addr), "wb") as f:
                f.write(body)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
