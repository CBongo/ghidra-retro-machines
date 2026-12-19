"""Model of the EA/PirateSlayer custom 1541 drive code, serving sectors from a .d64.  Bead grm-i5zg.

Not an emulation of the 1541: it reproduces what the uploaded drive program ($0300-$07FF, M-E $0300)
sends over the serial bus, derived by reading that code.  Used by pirateslayer_trace.py --serve-sectors,
which replaces the C64-side bit-bang routines by PC and hands them the bytes this model produces.

Drive program, as read from the upload (both MARBMAD1 and BT2-1 carry the same code):
  * Startup ($0300): the original drive-protection check ($0585 .. $060A, a raw-GCR signature scan) is
    skipped by the crack ($0585 JMP $060B, or LDA #3 STA $06 LDA #0 STA $07 RTS), which leaves track 3
    sector 0 as the start.  The program then streams the file chain beginning there with NO command from
    the C64 (the "$10-class" C64 call just receives it).
  * A chain is followed by the ordinary directory-style T/S links in each sector's first two bytes.
    Every sector is sent as a 256-byte block whose bytes 0/1 are replaced: [start, end, sector[2:]].
    start = 4 for the first block of a chain and 2 for the rest; end = 0 for a full block (the C64 copies
    offsets start..255), and link_sector + 2 for the last (link track 0, or >= 40).  Before the first
    block the two bytes sector[2], sector[3] (the load address, lo then hi) are sent as 2 single-byte
    transfers.  After the last block a terminator block (first byte 0) is sent, read from sector 0 of the
    current track.  Nothing is encrypted on the wire; the C64 XORs load address and data with $EA.
  * Then the program waits for 4-byte commands [cmd, track, sector, cmd^track^sector], acks $89 (bad
    checksum: $A1).  cmd $80 = read one sector: status byte (1 ok), then 256 raw bytes.  cmd $90 = write
    (not modelled), $F0 = drive reset (not modelled), any other value = start streaming the chain at
    (track, sector) as above.
Retries, head stepping and timing are not modelled (the head track is tracked for the terminator block).
"""
import d64


class DriveStop(Exception):
    pass


class EADrive:
    def __init__(self, img, say, start=(3, 0)):
        self.img = img
        self.say = say
        self.out = bytearray()
        self.cmd = bytearray()
        self.head = 18
        self.blocks = []        # (kind, track, sector, link_t, link_s, bytes_delivered_hint)
        self.state = "init-chain"
        self.queue_chain(*start)

    def sec(self, t, s):
        try:
            return bytes(d64.sector(self.img, t, s))
        except ValueError as e:
            raise DriveStop("drive read of bad T/S %d/%d (%s)" % (t, s, e)) from None

    def block(self, sec, start, end):
        b = bytearray(sec)
        b[0], b[1] = start, end
        return bytes(b)

    def queue_chain(self, t, s):
        first = True
        seen = set()
        n = 0
        while True:
            if (t, s) in seen:
                raise DriveStop("chain loops at %d/%d" % (t, s))
            seen.add((t, s))
            d = self.sec(t, s)
            self.head = t
            nt, ns = d[0], d[1]
            if nt == 0 or nt >= 0x28:
                self.out += self.block(d, 2, (ns + 2) & 0xFF)
                self.blocks.append(("last", t, s, nt, ns))
                term = self.sec(self.head, 0)
                self.out += self.block(term, 0, term[1])
                self.say("  drive: chain end after %d blocks, last %d/%d link %d/%d (+terminator from %d/0)"
                         % (n + 1, t, s, nt, ns, self.head))
                return
            if first:
                self.say("  drive: chain starts at %d/%d, load address bytes %02X %02X (^$EA = $%04X)"
                         % (t, s, d[2], d[3], (d[2] ^ 0xEA) | (d[3] ^ 0xEA) << 8))
                self.out += bytes([d[2], d[3]])
                self.out += self.block(d, 4, 0)
                first = False
                self.blocks.append(("first", t, s, nt, ns))
            else:
                self.out += self.block(d, 2, 0)
                self.blocks.append(("mid", t, s, nt, ns))
            n += 1
            t, s = nt, ns

    # --- C64 -> drive
    def send(self, data):
        if self.out and self.state == "init-chain":
            raise DriveStop("C64 sent a command while the drive is still streaming the initial chain "
                            "(%d bytes unread): protocol desync" % len(self.out))
        for b in data:
            self.cmd.append(b)
            if len(self.cmd) == 4:
                c = bytes(self.cmd)
                self.cmd = bytearray()
                self.command(c)

    def command(self, c):
        if c[0] ^ c[1] ^ c[2] != c[3]:
            self.say("  drive: command %s bad checksum -> $A1" % c.hex(" "))
            self.out.append(0xA1)
            return
        self.out.append(0x89)
        self.state = "cmd"
        self.say("  drive: command $%02X track %d sector %d" % (c[0], c[1], c[2]))
        if c[0] == 0x80:
            self.out.append(1)
            self.out += self.sec(c[1], c[2])
            self.head = c[1]
        elif c[0] in (0x90, 0xF0):
            raise DriveStop("drive command $%02X (%s) is not modelled" % (
                c[0], "write sector" if c[0] == 0x90 else "reset"))
        else:
            self.queue_chain(c[1], c[2])

    # --- drive -> C64
    def recv(self, n):
        if len(self.out) < n:
            raise DriveStop("C64 wants %d byte(s) from the drive but it has %d queued" % (n, len(self.out)))
        r = bytes(self.out[:n])
        del self.out[:n]
        return r
