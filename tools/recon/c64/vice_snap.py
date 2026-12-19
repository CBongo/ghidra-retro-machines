r"""Run VICE 3.10 (x64sc) unattended and write .vsf snapshots when the C64 CPU reaches given PCs.

Bead grm-hqa.  Usage:
  python -I tools/recon/c64/vice_snap.py [image.d64] [--vice PATH/x64sc.exe] [--out DIR]
         [--at HEX=NAME]... [--keyat HEX=KEY]... [--keybuf STR] [--timeout SEC] [--cycles N] [--no-warp] [--keep-open]
         [--vice-arg ARG]... [--show-window]
  --show-window        by default VICE runs with -console (no window); this puts the UI back
  image    optional: omit it to boot to BASIC with no disk autostarted (use --vice-arg for drives/cartridges)
  --vice-arg ARG       pass ARG straight to VICE (repeatable, one token each), e.g. --vice-arg -drive8type
                        --vice-arg 1571 --vice-arg -cartcrt --vice-arg X.crt.  Time-based snapshot: break on a
                        KERNAL/BASIC idle PC, e.g. --at A480=ready (BASIC's READY. input loop, C64-side PC)
  --at 0600=marb_0600   write DIR/marb_0600.vsf the first time the C64 CPU executes $0600 (repeatable;
                        the run ends when ALL the files exist and have stopped growing)
  --at store:DE00=name  the same on a monitor watchpoint: kind is load|store; `store:DE00` fires on the first write to
                        $DE00 (e.g. a cartridge's first bank switch); `#N` skips hits here too.  A C64-side bus access only
  --at EDFE#47=name   the same, but ignore the first 47 hits of that PC (monitor `ignore`), i.e. dump on the 48th
  --keyat FFE4=20     every time the C64 CPU executes that PC, poke the key (hex PETSCII) into the KERNAL keyboard
                        queue ($0277, $C6=1); fires on every hit, so pick a PC only the key-wait loop reaches
  --vice  default: $GRM_VICE (path to x64sc.exe)
Everything goes on the command line, so nothing in the user's vice config is read or written:
-config points at an empty scratch file, -logfile is in DIR, sound is the dummy device, warp is on.
Mechanism (grm-hqa spike): -moncommands file with `break exec A` + `command N "dump \"file\""` +
`x`; the monitor's `quit` cannot be a checkpoint command, so this script ends VICE (the process it
started) once the last snapshot is complete.  The monitor's `dump` writes the same snapshot as the UI.
"""
import os
import subprocess
import sys
import time


def main(argv):
    opts = {"--vice": os.environ.get("GRM_VICE", ""), "--out": ".", "--keybuf": "", "--timeout": "300",
            "--cycles": "20000000000"}
    ats, keyat, flags, pos, extra = [], [], set(), [], []
    i = 0
    while i < len(argv):
        a = argv[i]
        if a == "--keyat":
            keyat.append(argv[i + 1].split("=", 1))
            i += 2
        elif a == "--at":
            ats.append(argv[i + 1].split("="))
            i += 2
        elif a == "--vice-arg":
            extra.append(argv[i + 1])
            i += 2
        elif a in opts:
            opts[a] = argv[i + 1]
            i += 2
        elif a in ("--no-warp", "--keep-open", "--show-window"):
            flags.add(a)
            i += 1
        else:
            pos.append(a)
            i += 1
    if len(pos) > 1 or not ats or not opts["--vice"]:
        print(__doc__)
        return 2
    out = os.path.abspath(opts["--out"])
    os.makedirs(out, exist_ok=True)
    mon, files = [], []
    for n, (addr, name) in enumerate(ats, 1):
        f = os.path.join(out, name + ".vsf").replace("\\", "/")
        files.append(f)
        if os.path.exists(f):
            os.remove(f)
        skip = 0
        if "#" in addr:
            addr, skip = addr.split("#")
        if ":" in addr:
            kind, addr = addr.split(":")
            mon.append("watch %s %s" % (kind, addr))
        else:
            mon.append("break exec %s" % addr)
        if skip:
            mon.append("ignore %d %s" % (n, skip))
        mon.append('command %d "dump \\"%s\\""' % (n, f))
    cp = len(ats)
    for addr, key in keyat:
        # poke the KERNAL keyboard queue ($0277, count $C6) directly: monitor `keybuf` is fed from an alarm
        # and a polling loop that clears $C6 (as BT2-1's intro does) can wipe it before GETIN sees it
        for cmdtext in ("> 0277 %s" % key, "> c6 01"):
            cp += 1
            mon.append("break exec %s" % addr)
            mon.append('command %d "%s"' % (cp, cmdtext))
    mon.append("x")
    monf = os.path.join(out, "vice_snap.mon")
    with open(monf, "w") as fh:
        fh.write("\n".join(mon) + "\n")
    cfg = os.path.join(out, "vice_snap_empty.ini")
    cmd = [opts["--vice"], "-config", cfg, "-logfile", os.path.join(out, "vice_snap.log"),
           "-sounddev", "dummy", "-limitcycles", opts["--cycles"], "-moncommands", monf]
    if "--show-window" not in flags:
        cmd.append("-console")
    if "--no-warp" not in flags:
        cmd.append("-warp")
    if opts["--keybuf"]:
        cmd += ["-keybuf", opts["--keybuf"]]
    cmd += extra
    if pos:
        cmd += ["-autostart", os.path.abspath(pos[0])]
    t0 = time.time()
    p = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    ok, stable = False, 0
    try:
        while time.time() - t0 < float(opts["--timeout"]) and p.poll() is None:
            time.sleep(0.5)
            if all(os.path.exists(f) for f in files):
                sz = sum(os.path.getsize(f) for f in files)
                stable = stable + 1 if sz == getattr(main, "_sz", -1) else 0
                main._sz = sz
                if stable >= 2 and sz > 1000:
                    ok = True
                    break
    finally:
        if p.poll() is None and "--keep-open" not in flags:
            p.terminate()
            try:
                p.wait(10)
            except subprocess.TimeoutExpired:
                p.kill()
    print("%s after %.1fs" % ("snapshots written" if ok else "TIMEOUT/no snapshot", time.time() - t0))
    for f in files:
        print("  %s %s" % (f, os.path.getsize(f) if os.path.exists(f) else "MISSING"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
