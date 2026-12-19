"""Call a running vice-mcp emulator (barryw/vice-mcp: VICE with an MCP server built in) over HTTP.

Bead grm-e9uf.  An OPT-IN research harness for live C64 questions (memory, checkpoints, stepping,
key input, snapshots); never a dependency of the importer or the real-ROM tier, which use stock
VICE (tools/recon/c64/vice_snap.py).

Usage:
  python -I tools/recon/c64/vice_mcp.py start [--port N]        start the emulator headless (background it)
  python -I tools/recon/c64/vice_mcp.py list                    list the server's tools
  python -I tools/recon/c64/vice_mcp.py schema TOOL             a tool's input schema
  python -I tools/recon/c64/vice_mcp.py call TOOL ['JSON']      call a tool, print its result
  python -I tools/recon/c64/vice_mcp.py snap NAME OUT.vsf       vice_snapshot_save, then move the file to OUT.vsf

  start needs GRM_VICE_MCP (the x64sc.exe of the vice-mcp install).  It runs with an empty -config
  file (VICE's own settings stay untouched) on 127.0.0.1 only: the server has no TLS and the token
  is optional, so never bind it elsewhere.  Stop it by killing the process you started.
  GRM_VICE_MCP_URL overrides the endpoint (default http://127.0.0.1:6520/mcp).

Findings (2026-12-19, build reporting "VICE MCP 3.10"):
  - It is built from VICE source newer than the 3.10 release: snapshot modules MAINC64CPU 1.5
    (MAINCPU 1.4 in 3.10, same layout), VIC-IISC 1.4, C64GLUE 1.1, VIAs 2.3, SID 1.6; C64MEM 0.1
    and DRIVECPU0 1.3 unchanged.  vice_snapshot_save writes into %APPDATA%/vice/mcp_snapshots/
    (plus a .json sidecar); `snap` moves both out and removes the folder if it created it empty.
  - Memory banks are the C64's only (cpu, ram, rom, io, cart): no drive-CPU memory or checkpoints.
    Drive RAM comes from a snapshot's DRIVECPU<n> module instead.
  - vice_run_until returns at once; poll vice_registers_get until PC is the target.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import urllib.request

URL = os.environ.get("GRM_VICE_MCP_URL", "http://127.0.0.1:6520/mcp")


def rpc(method, params=None):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}}).encode()
    req = urllib.request.Request(URL, body, {"Content-Type": "application/json",
                                             "Accept": "application/json, text/event-stream"})
    with urllib.request.urlopen(req, timeout=30) as r:
        res = json.loads(r.read().decode())
    if "error" in res:
        raise SystemExit("%s: %s" % (method, res["error"]))
    return res["result"]


def call(tool, args=None):
    """-> the tool's result, JSON-decoded when its text is JSON."""
    content = rpc("tools/call", {"name": tool, "arguments": args or {}}).get("content") or [{}]
    text = content[0].get("text", "")
    try:
        return json.loads(text)
    except ValueError:
        return text


def tools():
    return rpc("tools/list").get("tools", [])


def start(port):
    exe = os.environ.get("GRM_VICE_MCP")
    if not exe:
        sys.exit("set GRM_VICE_MCP to the vice-mcp x64sc.exe")
    cfg = tempfile.NamedTemporaryFile(prefix="vicemcp", suffix=".ini", delete=False)
    cfg.close()
    log = cfg.name[:-4] + ".log"
    print("starting %s on 127.0.0.1:%d (config %s)" % (exe, port, cfg.name), flush=True)
    return subprocess.call([exe, "-config", cfg.name, "-logfile", log, "-sounddev", "dummy",
                            "-mcpserver", "-mcpserverhost", "127.0.0.1", "-mcpserverport", str(port)])


def snap(name, out):
    res = call("vice_snapshot_save", {"name": name, "description": name})
    if not isinstance(res, dict) or "path" not in res:
        sys.exit("snapshot failed: %s" % res)
    src = res["path"]
    shutil.move(src, out)
    side = os.path.splitext(src)[0] + ".json"
    if os.path.exists(side):
        os.remove(side)
    folder = os.path.dirname(src)
    if os.path.isdir(folder) and not os.listdir(folder):
        os.rmdir(folder)
    print("wrote", out)


def main(argv):
    if len(argv) < 2:
        print(__doc__)
        return 2
    cmd = argv[1]
    if cmd == "start":
        port = int(argv[argv.index("--port") + 1]) if "--port" in argv else 6520
        return start(port)
    if cmd == "list":
        for t in tools():
            print(t["name"], "-", (t.get("description") or "").split(". ")[0][:100])
    elif cmd == "schema" and len(argv) == 3:
        for t in tools():
            if t["name"] == argv[2]:
                print(json.dumps(t.get("inputSchema", {}), indent=1))
                return 0
        sys.exit("no tool %s" % argv[2])
    elif cmd == "call" and len(argv) in (3, 4):
        res = call(argv[2], json.loads(argv[3]) if len(argv) == 4 else {})
        print(json.dumps(res, indent=1) if isinstance(res, (dict, list)) else res)
    elif cmd == "snap" and len(argv) == 4:
        snap(argv[2], argv[3])
    else:
        print(__doc__)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
