"""Check mulemus.pl's MIDI file against the M.U.L.E. title music driver itself.  Bead grm-1.11.36.

Usage:
  python -I tools/recon/atari8/mule_music_check.py <disk.atr> <theme.mid> [--sounding] [--passes N]

Runs the driver's own 6502 code (init $7C80, then play $7CC6 once per frame) in the interpreter of
tools/recon/apple2/ea_boot_trace.py, and records AUDF/AUDC after each frame.  A note starts in the
frame where a voice's sequence pointer moves and its volume is not 0.  Every note in the MIDI file
must start in the same frame, last as long, and have the pitch that POKEY makes from the registers.
The pitch is measured, not taken from a formula: distortion $C0 is run through a 4-bit shift register.
--sounding: the file was made with -s, so a note ends in the frame where its volume reaches 0.
--passes N: the file was made with -l N.  Exit status 0 when everything matches.
"""
import math
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "apple2"))
from ea_boot_trace import Machine  # noqa: E402

LOAD, INIT, PLAY = 0x7BEF, 0x7C80, 0x7CC6
TICKS = 2  # MIDI ticks per frame
CLOCK = 1789772.5 / 28


class Player(Machine):
    """The interpreter without the Apple disk hooks."""

    def before_exec(self, pc):
        return False


def boot_image(path):
    b = open(path, "rb").read()[16:]
    n = b[1] * 128
    assert b[2] | b[3] << 8 == LOAD, "not the M.U.L.E. disk"
    return b[:n]


def call(m, addr):
    m.s = 0xFF
    m.push(0xFF)
    m.push(0xFE)
    m.pc = addr
    for _ in range(5000):
        if m.pc == 0xFFFF:
            return
        m.step()
    raise SystemExit("driver call to $%04X did not return" % addr)


def poly4_period():
    """The output bits of POKEY's 4-bit shift register."""
    r, out = 0xF, []
    for _ in range(15):
        out.append(r & 1)
        r = r >> 1 | ((r ^ r >> 1) & 1) << 3
    return out


POLY4 = poly4_period()


def midi_pitch(audf, audc):
    step = audf + 1
    kind = audc & 0xE0
    if kind == 0xA0:
        period = 2 * step
    elif kind == 0xC0:
        s = [POLY4[i * step * 28 % 15] for i in range(60)]
        period = step * next(p for p in range(1, 16) if all(s[i] == s[i + p] for i in range(45)))
    else:
        return None
    return 69 + 12 * math.log2(CLOCK / period / 440)


def driver_notes(disk, passes, sounding):
    m = Player(b"")
    b = boot_image(disk)
    m.mem[LOAD:LOAD + len(b)] = b
    m.mem[0x83EE] = 1  # init then returns, instead of moving on to the title's walking figures
    call(m, INIT)
    notes = [[], [], [], []]
    live = [None] * 4
    frame, done = 0, 0
    while done < passes:
        restart = m.mem[0x7C7B] == 0 and m.mem[0xF0] == 0xBB and m.mem[0xF1] == 0x80
        before = [m.mem[0xF0 + 2 * v] | m.mem[0xF1 + 2 * v] << 8 for v in range(4)]
        call(m, PLAY)
        after = [m.mem[0xF0 + 2 * v] | m.mem[0xF1 + 2 * v] << 8 for v in range(4)]
        done += restart
        for v in range(4):
            audf, audc = m.mem[0xD200 + 2 * v], m.mem[0xD201 + 2 * v]
            silent = not audc & 15
            if live[v] and (restart or before[v] != after[v] or sounding and silent):
                live[v][1] = frame - live[v][0]
                live[v] = None
            if before[v] != after[v] and not restart and not silent:
                live[v] = [frame, 0, audf, audc]
                notes[v].append(live[v])
        frame += 1
    return notes, frame


def midi_notes(path):
    b = open(path, "rb").read()
    p, tracks = 14, []
    while p < len(b):
        end = p + 8 + int.from_bytes(b[p + 4:p + 8], "big")
        p += 8
        t, status, on, notes = 0, 0, {}, []

        def var():
            nonlocal p
            v = 0
            while True:
                c = b[p]
                p += 1
                v = v << 7 | c & 127
                if c < 128:
                    return v
        while p < end:
            t += var()
            if b[p] >= 128:
                status = b[p]
                p += 1
            if status == 0xFF:
                p += 1
                n = var()
                p += n
            elif status >> 4 in (8, 9):
                key, vel = b[p], b[p + 1]
                p += 2
                if status >> 4 == 9 and vel:
                    assert key not in on, "note %d started twice" % key
                    on[key] = t
                else:
                    s = on.pop(key)
                    notes.append((s / TICKS, (t - s) / TICKS, key))
            else:
                p += 1 if status >> 4 in (12, 13) else 2
        assert not on
        tracks.append(sorted(notes))
    return tracks[1:]


def main(argv):
    sounding = "--sounding" in argv
    passes = int(argv[argv.index("--passes") + 1]) if "--passes" in argv else 1
    want, frames = driver_notes(argv[0], passes, sounding)
    got = midi_notes(argv[1])
    bad, worst, drums = 0, 0.0, {}
    for v in range(4):
        print("voice %d: driver %d notes, MIDI %d" % (v + 1, len(want[v]), len(got[v])))
        bad += len(want[v]) != len(got[v])
        for w, g in zip(want[v], got[v], strict=False):
            pitch = midi_pitch(w[2], w[3])
            if pitch is None:
                ok = drums.setdefault(w[2], g[2]) == g[2]
            else:
                worst = max(worst, abs(pitch - g[2]))
                ok = abs(pitch - g[2]) < 0.51  # note 38 is 0.50 flat
            if not ok or (w[0], w[1]) != g[:2]:
                bad += 1
                if bad < 10:
                    print("  differs: driver frame %d length %d AUDF $%02X AUDC $%02X; MIDI %s" % (*w, g))
    ok = bad == 0 and len(drums) == len(set(drums.values()))
    print("%d frames; tuning at most %.2f semitones off; noise values %s" % (
        frames, worst, {"$%02X" % k: d for k, d in drums.items()}))
    print("MATCH" if ok else "%d DIFFERENCES" % bad)
    return 0 if ok else 1


if __name__ == "__main__":
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    sys.exit(main(sys.argv[1:]))
