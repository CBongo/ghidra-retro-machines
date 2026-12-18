"""Compare Adventure Construction Set song streams between the C64 build and an Apple II memory grab.

Written for grm-1.10.22 (2026-12-13). The C64 song table is 30 little-endian pointers at $81E7 in
the decrypted sound module (m-dec.bin, load $8009; song titles and stream format from
acs2midi.pl). The Apple Mockingboard overlay ($7900-$82FF, loaded from disk 1A when a card is
present) carries Endless Fantasy and Endless Suite with the same note bytes but translated commands
and voice headers; the speaker overlay (no card) carries the same two songs reduced to one voice,
so fewer bytes match. For each song this finds where its body lands in the Apple image, then prints a
byte-level alignment so the per-command translation can be read off.

usage: acs_song_compare.py <m-dec.bin> <apple-image@base> [song ...]
  songs are numbers 0-29 (default: every song with at least 8 matched 6-byte windows).
"""
import collections
import difflib
import sys

TABLE, COUNT, END = 0x81E7, 0x1E, 0x8DBB
TITLES = ["Skitter Down", "Woop Woop", "Blastoff", "Blip", "Razz", "Tap", "Kabloom", "Blowie",
          "Kablowie", "Tweeter", "Skitter Up", "Zoop Zoop", "Dusk", "Endless Fantasy",
          "Endless Spy-Mystery", "Endless Sci-Fi", "Endless Suite", "1 Voice Fugue",
          "2 Voice Fugue", "3 Voice Fugue", "Fugue Finale", "Fanfare", "Heroic Theme",
          "Departure", "Travelling", "Battle", "Death Blow", "Dirge", "Return", "Closing"]


def main():
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    c = open(sys.argv[1], "rb").read()
    cl, c = c[0] | c[1] << 8, c[2:]
    path, base = sys.argv[2].rsplit("@", 1)
    m = open(path, "rb").read()
    b = int(base, 16)
    ptr = [c[TABLE + 2 * i - cl] | c[TABLE + 2 * i + 1 - cl] << 8 for i in range(COUNT)]
    ends = sorted(set(ptr + [END]))
    want = [int(x) for x in sys.argv[3:]]
    for j, p in enumerate(ptr):
        ln = ends[ends.index(p) + 1] - p
        body = c[p - cl:p - cl + ln]
        votes = collections.Counter()
        for k in range(max(1, ln - 6)):
            w = body[k:k + 6]
            i = m.find(w)
            if len(set(w)) >= 3 and i >= 0 and m.find(w, i + 1) < 0:
                votes[b + i - (p + k)] += 1
        if not votes or (not want and sum(votes.values()) < 8) or (want and j not in want):
            if not want:
                print("%2d %-20s C64 $%04X len %4d: not in the Apple image" % (j, TITLES[j], p, ln))
            continue
        d = votes.most_common(1)[0][0]
        lo = max(b, p + d - 0x40)
        hi = min(b + len(m), p + d + ln + 0x80)
        sm = difflib.SequenceMatcher(None, body, m[lo - b:hi - b], autojunk=False)
        same = sum(x.size for x in sm.get_matching_blocks())
        print("%2d %-20s C64 $%04X len %4d: %d bytes match near Apple $%04X" % (j, TITLES[j], p, ln, same, p + d))
        for op, i1, i2, j1, j2 in sm.get_opcodes():
            if op == "equal":
                print("     equal   C64 %04X-%04X = Apple %04X-%04X" % (p + i1, p + i2 - 1, lo + j1, lo + j2 - 1))
            else:
                print("     %-7s C64 %04X [%s] Apple %04X [%s]" % (op, p + i1, body[i1:i2].hex(" ")[:48], lo + j1,
                                                                   m[lo - b + j1:lo - b + j2].hex(" ")[:48]))


if __name__ == "__main__":
    main()
