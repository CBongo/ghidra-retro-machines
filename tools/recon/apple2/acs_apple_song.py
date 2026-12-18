"""Decode Apple II Adventure Construction Set song streams (speaker and Mockingboard overlays).

Written for grm-1.10.22 (2026-12-13) from the speaker driver in the owner's title-screen grab
(acs_snap2.bin, $0400-$BFFF). The interpreter is the $0400 module (fetch byte at $063E through
($E2); dispatch at $0418 on the bits of the byte); the $7900 overlay makes the sound ($792F,
voice 0 only on the speaker). Start song: A = song number, JSR $0412 -> $05C1, pointer from a
word table ($8067 in the speaker overlay, $825A in the Mockingboard one; found from $05C1).

Byte grammar (b = the byte; "voice" X is (b >> 2) & 3, and X = 3 means all three):
  1nnnnnnn d        NOTE n on voice d&3; d bits 2-5 = event length in ticks ($068A); d bit 6 =
                    hold (gate $10 instead of the length); d bit 7 = last note of the event: play
                    it. With bit 7 clear the next note (another voice) sounds in the same event.
  000000 00         NOP
  0001 0000 x       TEMPO: $0682 = byte table $7A81[x], $0680 = x
  0000 1000 v       ENVPERIOD: $06A0/1 = word table $7A8E[2v] (AY envelope; speaker overwrites it)
  0000 0100 v       ENVSHAPE: $06A2 = $7A90[v] (AY; speaker overwrites it)
  0000 1100         SLIDETICK: add each voice's slide step to its period, one-tick event
  00 00 xx 10 v     VOLUME voice X = v ($069D+X)
  01 00 xx 10 v     SLIDE voice X step = word table $7A91[2v] (signed)
  00 01 xx 10       NOISE ON voice X   ($069C &= $7A7E[X]; $069C is an AY mixer-register copy)
  00 10 xx 10       NOISE OFF voice X  ($069C |= $7A78[X])
  00 11 xx 10       TONE OFF voice X   ($069C |= $7A75[X]; a NOTE turns its voice's tone back on)
  00 cccc 01 v      COUNTER c = v ($0683+c)
  01 nnnn 11        WAIT n ticks (one-byte event with no note)
  0000 0111         RESETVOICES (periods and slides to 0, mixer $3F, volume $0F)
  0000 1111         END (pointer to the silent stream at $06A3; the player stops)
  0000 0011         BREAK3: when counter 3 is not 0, sound this event and END; else nothing.
                    The Fugue jingles set counter 3 and enter a theme 2 bytes early (song 17 at
                    $7BB5 = `0D 01` + Endless Fantasy), so they stop at its first phrase.
  0000 1011 c lo hi LOOP: decrement counter c; if not 0, jump to hi:lo. "Endless" themes set
                    counter 2 = 2 at their start and LOOP 2 back to that set, so it never ends.

usage: acs_apple_song.py <apple-image@base> [song ...]   (default: every song)
  Prints each song in playback order, simulating the loop counters.
"""
import collections
import re
import sys

START_SONG = re.compile(rb"\x0a\xaa\xbd(..)\x85\xe2\xbd..\x85\xe3", re.S)  # $05C1: ASL; TAX; LDA tbl,X; STA $E2


def song_table(mem):
    """The word table the start-song routine reads: $8067 (speaker), $825A (Mockingboard)."""
    m = START_SONG.search(mem)
    if not m:
        sys.exit("start-song routine (ASL/TAX/LDA tbl,X/STA $E2) not found")
    return m.group(1)[0] | m.group(1)[1] << 8
TITLES = ["Skitter Down", "Woop Woop", "Blastoff", "Blip", "Razz", "Tap", "Kabloom", "Blowie",
          "Kablowie", "Tweeter", "Skitter Up", "Zoop Zoop", "Dusk", "Endless Fantasy",
          "Endless Spy-Mystery", "Endless Sci-Fi", "Endless Suite", "1 Voice Fugue",
          "2 Voice Fugue", "3 Voice Fugue", "Fugue Finale", "Fanfare", "Heroic Theme",
          "Departure", "Travelling", "Battle", "Death Blow", "Dirge", "Return", "Closing"]
NAMES = "C C# D D# E F F# G G# A A# B".split()


def decode(mem, base, pc, starts=(), limit=5000):
    """Yield (addr, bytes, text) in playback order, simulating the loop counters as the player does
    ($05C1 clears them). Stops at END, at a taken BREAK3, or when (address, counters) repeats: an
    endless theme. Entering another song's start is noted and followed."""
    ctr = collections.defaultdict(int)
    states = set()

    def rd(a):
        return mem[a - base] if base <= a < base + len(mem) else None

    for _ in range(limit):
        key = (pc, tuple(sorted(ctr.items())))
        if key in states:
            yield pc, b"", "<repeats from here: endless>"
            return
        states.add(key)
        if pc in starts and len(states) > 1:
            yield pc, b"", "<enters song %d>" % starts[pc]
        b = rd(pc)
        if b is None:
            yield pc, b"", "<outside image>"
            return
        x = (b >> 2) & 3
        vx = "all" if x == 3 else str(x)
        if b & 0x80:
            d = rd(pc + 1)
            n = b & 0x7F
            txt = "NOTE %-3s(%02X) v%d len %d%s%s" % (
                NAMES[n % 12] + str(n // 12), n, d & 3, (d >> 2) & 15,
                " hold" if d & 0x40 else "", "" if d & 0x80 else "  +")
            yield pc, bytes([b, d]), txt
            pc += 2
            continue
        op, size, end = None, 1, False
        if b & 1 == 0 and b & 2:
            k = (b >> 4) & 7
            if k == 0:
                op, size = "VOLUME v%s = $%02X" % (vx, rd(pc + 1)), 2
            elif k == 4:
                op, size = "SLIDE v%s step #%d" % (vx, rd(pc + 1)), 2
            elif k == 1:
                op = "NOISE ON v%s" % vx
            elif k == 2:
                op = "NOISE OFF v%s" % vx
            elif k == 3:
                op = "TONE OFF v%s" % vx
            else:
                op = "?voice-op $%02X" % b
        elif b & 3 == 0:
            op = {0x00: "NOP", 0x0C: "SLIDETICK"}.get(b)
            if b == 0x10:
                op, size = "TEMPO #%d" % rd(pc + 1), 2
            elif b == 0x08:
                op, size = "ENVPERIOD #%d" % rd(pc + 1), 2
            elif b == 0x04:
                op, size = "ENVSHAPE #%d" % rd(pc + 1), 2
            op = op or "?$%02X" % b
        elif b & 3 == 1:
            op, size = "COUNTER %d = %d" % (b >> 2, rd(pc + 1)), 2
            ctr[b >> 2] = rd(pc + 1)
        elif b & 0x40:
            op = "WAIT %d" % ((b >> 2) & 15)
        elif b == 0x07:
            op = "RESETVOICES"
        elif b == 0x0F:
            op, end = "END", True
        elif b == 0x03:
            op = "BREAK3 (taken: song ends)" if ctr[3] else "BREAK3 (not taken)"
            end = bool(ctr[3])
        elif b == 0x0B:
            t = rd(pc + 2) | rd(pc + 3) << 8
            c = rd(pc + 1)
            ctr[c] = (ctr[c] - 1) & 0xFF
            yield pc, bytes(rd(pc + i) for i in range(4)), "LOOP counter %d (now %d) -> $%04X%s" % (
                c, ctr[c], t, "" if ctr[c] else ", falls through")
            pc = t if ctr[c] else pc + 4
            continue
        else:
            op = "?$%02X" % b
        yield pc, bytes(rd(pc + i) for i in range(size)), op
        if end:
            return
        pc += size


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    path, base = sys.argv[1].rsplit("@", 1)
    mem = open(path, "rb").read()
    base = int(base, 16)
    songs = [int(s) for s in sys.argv[2:]] or range(len(TITLES))
    table = song_table(mem)
    print("song table at $%04X" % table)
    ptrs = [mem[table + 2 * i - base] | mem[table + 2 * i + 1 - base] << 8 for i in range(len(TITLES))]
    starts = {p: i for i, p in reversed(list(enumerate(ptrs)))}
    for s in songs:
        a = table + 2 * s - base
        p = mem[a] | mem[a + 1] << 8
        print("== song %d %s at $%04X" % (s, TITLES[s], p))
        for pc, raw, txt in decode(mem, base, p, starts):
            print("  %04X  %-12s %s" % (pc, raw.hex(" "), txt))


if __name__ == "__main__":
    main()
