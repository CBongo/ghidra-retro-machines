r"""Boot C64 disks in stock VICE and write a .vsf snapshot of each once its program has finished loading.

Bead grm-5c93.12.  For disks the import's own boot run (C64DiskBootLoader) cannot finish: loaders that talk to
their own code in the drive, and code decrypted with CIA timer values.  Import the .vsf with the
"VICE C64 Snapshot (.vsf)" loader.  Usage:
  python -I tools/recon/c64/vice_boot.py IMAGE_OR_DIR... --out DIR [--seconds N] [--quiet N] [--keys HEX,HEX..]
         [--video ntsc|pal] [--jobs N] [--trace] [--vice PATH/x64sc.exe]
  --out DIR      DIR/<image file name>.vsf, one per disk; VICE's logs and its copy of the disk go to a temporary directory
  --seconds N    give up waiting for the disk to go quiet after N emulated seconds (default 240) and keep the last state
  --quiet N      the drive motor must have been off for N emulated seconds (default 12)
  --keys LIST    PETSCII codes in hex; one is put in the KERNAL's keyboard buffer each time the disk goes quiet, and
                 the wait starts again (a crack intro or title that wants a key: --keys 20).
                 No use for a program that reads the keyboard or joystick hardware itself, as many games do
  --video V      only try this machine.  The default is NTSC (6526 CIAs), then PAL if that ends badly: fast loaders
                 count cycles, and a copy made for one machine can crash on the other (HACKER2.D64 jams on NTSC)
  --trace        print the state at every sample
Exit status: 0 when every disk went quiet; 1 when any ended badly (time limit, jammed CPU, back at the READY prompt).
The snapshot is written in those cases too, from the first machine tried.

When it stops: about every 2 emulated seconds the machine is dumped and read (vsf.py).  "Quiet" is the 1541's motor bit
off: the DOS and custom loaders alike turn the motor on to read, so this needs no address from the user.
It means loading paused, NOT that the game is running: look at the reported PC, and see --keys.
Loader code that the program has overwritten by then is not in the snapshot; for that, stop earlier with vice_snap.py --at.
Repeatable: sampling counts instructions from the KERNAL's first LOAD, and VICE's random autostart delay is off, so the
same disk and options give the same machine state.  The disk is a copy, so a program that writes does not change yours.
Needs VICE 3.10's x64sc ($GRM_VICE).  VICE's own settings are neither read nor written.
"""
import argparse
import concurrent.futures
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import vsf  # noqa: E402

CLOCK = {"ntsc": 1022730, "pal": 985248}  # cycles per second
STEP = 500000  # instructions per sample, about 2 emulated seconds
LOAD = "f4a5"  # the KERNAL's LOAD, which the autostart's LOAD"*",8,1 is the first to reach
JAMS = bytes((0x02, 0x12, 0x22, 0x32, 0x42, 0x52, 0x62, 0x72, 0x92, 0xB2, 0xD2, 0xF2))  # opcodes that stop a 6502
STOPPED = re.compile(rb"\.C:([0-9a-f]{4}) [^\n]*\n\(C:\$[0-9a-f]{4}\) $")
PROMPT = re.compile(rb"\(C:\$[0-9a-f]{4}\) $")


class Monitor:
    """VICE's remote monitor: every command is answered by a prompt, a run also by the line it stopped at."""

    def __init__(self, port, process):
        deadline = time.time() + 15
        while True:
            try:
                self.sock = socket.create_connection(("127.0.0.1", port), 1)
                return
            except OSError:
                if process.poll() is not None or time.time() > deadline:
                    raise RuntimeError("VICE did not start; see its log") from None
                time.sleep(0.05)

    def send(self, command, until=PROMPT, timeout=20):
        self.sock.settimeout(timeout)
        self.sock.sendall(command.encode() + b"\n")
        got = b""
        while not until.search(got):
            try:
                more = self.sock.recv(65536)
            except TimeoutError:
                raise RuntimeError("no answer to %r, only %r" % (command, got[-300:])) from None
            if not more:
                raise RuntimeError("VICE closed the monitor")
            got += more
        return got


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def read_state(path):
    """The parts of a snapshot the stop rule and the report use."""
    with open(path, "rb") as f:
        data = f.read()
    _, mods, _ = vsf.parse(data)
    regs = vsf.cpu_regs(vsf.body(data, mods, "MAINCPU"))
    ram, port, ddr = vsf.c64_ram(data, mods)[:3]
    drive, dregs = vsf.drive_ram(data, mods)
    via2 = vsf.body(data, mods, "VIA2D0")
    # $3A is $FF in BASIC's direct mode; $E5CD-$E5D5 is the KERNAL waiting for a key
    ready = 0xE5CD <= regs["PC"] <= 0xE5D5 and ram[0x3A] == 0xFF
    return {"ready": ready, "clk": regs["CLK"], "pc": regs["PC"], "ram": ram, "port": (port | ~ddr) & 7, "drive": drive,
            "drive_pc": dregs["PC"], "motor": bool(via2[2] & via2[3] & 4)}  # port B, DDRB


def boot(image, args):
    """Boot one disk on each machine to try; returns (went quiet, report text)."""
    lines = ["== " + os.path.basename(image)]
    target = os.path.join(args.out, os.path.basename(image) + ".vsf")
    if os.path.exists(target):
        os.remove(target)
    for video in [args.video] if args.video else ["ntsc", "pal"]:
        ok, why = boot_on(video, image, target, args, lines)
        lines.append("  %s: %s" % (video.upper(), why))
        if ok or ok is None:  # a failure of VICE or of this script says nothing about the other machine
            break
    lines.append("  -> " + (target if os.path.exists(target) else "no snapshot"))
    return bool(ok), "\n".join(lines)


def boot_on(video, image, target, args, lines):
    """Boot on one machine.  A good end replaces the snapshot at target, a bad one only fills a gap.
    Returns (went quiet, why it ended); the first is None when VICE or this script failed."""
    keys = [k for k in args.keys.split(",") if k]
    rate = CLOCK[video]
    with tempfile.TemporaryDirectory(prefix="vice_boot_", ignore_cleanup_errors=True) as tmp:
        disk = os.path.join(tmp, "disk" + os.path.splitext(image)[1].lower())
        shutil.copyfile(image, disk)
        port = free_port()
        cmd = [args.vice, "-config", os.path.join(tmp, "empty.ini"), "-logfile", os.path.join(tmp, "vice.log"),
               "-sounddev", "dummy", "-console", "-seed", "1", "+autostart-delay-random", "-jamaction", "1",
               "-remotemonitor", "-remotemonitoraddress", "ip4://127.0.0.1:%d" % port]
        cmd += ["-pal"] if video == "pal" else ["-ntsc", "-ciamodel", "0"]
        vice = subprocess.Popen(cmd + ["-autostart", disk], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL)
        why = "time limit reached with the drive still running"
        ok = False
        try:
            mon = Monitor(port, vice)
            # The first command stops the machine, which prints a prompt of its own: wait for the answer itself,
            # or every later answer is taken for the one before it and a command can get lost.
            mon.send("stopwatch", re.compile(rb"Stopwatch: *\d+\s*\(C:\$[0-9a-f]{4}\) $"))
            mon.send("break exec " + LOAD)
            mon.send("x", STOPPED)
            mon.send("del 1")
            dump = os.path.join(tmp, "now.vsf").replace("\\", "/")
            start = quiet_since = None
            last = None
            while True:
                mon.send("warp on")  # the end of the autostart turns it off
                mon.send("step %x" % STEP, STOPPED)
                mon.send('dump "%s"' % dump)
                now = read_state(dump)
                start = now["clk"] if start is None else start
                at = (now["clk"] - start) / rate
                if args.trace:
                    changed = sum(a != b for a, b in zip(now["ram"], last["ram"], strict=True)) if last else 0
                    lines.append("  %6.1fs PC %04X port %d drive PC %04X motor %d RAM changed %d" % (
                        at, now["pc"], now["port"], now["drive_pc"], now["motor"], changed))
                if last and now["pc"] == last["pc"] and now["ram"] == last["ram"] and now["ram"][now["pc"]] in JAMS:
                    why = "the CPU jammed at $%04X" % now["pc"]
                    break
                last = now
                if now["motor"]:
                    quiet_since = None
                elif quiet_since is None:
                    quiet_since = at
                elif at - quiet_since >= args.quiet:
                    if now["ready"]:
                        why = "back at the READY prompt"
                        break
                    if not keys:
                        ok, why = True, "drive quiet for %.0f s" % (at - quiet_since)
                        break
                    mon.send("> 0277 " + keys.pop(0))
                    mon.send("> 00c6 01")
                    quiet_since = None
                if at >= args.seconds:
                    break
            if ok or not os.path.exists(target):
                shutil.move(dump, target)
            why += ", %.0f emulated seconds after LOAD; C64 PC $%04X (banking %d), drive PC $%04X" % (
                at, now["pc"], now["port"], now["drive_pc"])
        except (OSError, RuntimeError, ValueError) as e:
            ok, why = None, "FAILED: %s" % e
        finally:
            vice.kill()
            vice.wait()
    return ok, why


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("images", nargs="+")
    p.add_argument("--out", required=True)
    p.add_argument("--seconds", type=float, default=240)
    p.add_argument("--quiet", type=float, default=12)
    p.add_argument("--keys", default="")
    p.add_argument("--video", choices=("ntsc", "pal"))
    p.add_argument("--jobs", type=int, default=min(6, max(1, (os.cpu_count() or 2) // 2)))
    p.add_argument("--trace", action="store_true")
    p.add_argument("--vice", default=os.environ.get("GRM_VICE", ""))
    args = p.parse_args()
    if not os.path.isfile(args.vice):
        p.error("set GRM_VICE (or --vice) to VICE's x64sc")
    images = []
    for i in args.images:
        images += sorted(os.path.join(i, f) for f in os.listdir(i)) if os.path.isdir(i) else [i]
    images = [i for i in images if i.lower().endswith((".d64", ".g64"))]
    for i in images:
        if not os.path.isfile(i):
            p.error("no such file: " + i)
    if not images:
        p.error("no .d64 or .g64 image given")
    args.out = os.path.abspath(args.out)
    os.makedirs(args.out, exist_ok=True)
    good = True
    with concurrent.futures.ThreadPoolExecutor(args.jobs) as pool:
        for ok, text in pool.map(lambda i: boot(i, args), images):
            print(text, flush=True)
            good &= ok
    return 0 if good else 1


if __name__ == "__main__":
    sys.exit(main())
