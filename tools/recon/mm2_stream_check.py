#!/usr/bin/env python3
"""Check the analyzer's Mega Man 2 music commands against the owner's decoder (bead grm-m36q.3).

Usage (from the repo root; needs GRM_ROM_DIR):
  GRM_INTERP_TRACE=all REALROM_WORK_DIR=<new dir> \\
      bash tools/banktest/realrom-test.sh check nes --only megaman2
  cat <new dir>/*.log | grep ^INTERP-CMD > cmds.txt
  mm2_stream_check.py cmds.txt

Walks the 24 songs with the command lengths of do_voice_txt in nes/megaman2/mm2mid.pl
(game-music-extraction repository) and compares the command positions. One deliberate difference:
the interpreter reads a tie ($20-$2F) and the note after it as one command. Exits 1 on a mismatch.
"""
import re
import subprocess
import sys

rom=open(subprocess.run([sys.executable,"tools/banktest/py/dis6502.py","--find","megaman2"],capture_output=True,text=True).stdout.strip(),"rb").read()
bank=rom[0x10+0x30000:0x10+0x34000]
b=lambda a:bank[a-0x8000]; w=lambda a:b(a)|b(a+1)<<8
args={0:1,1:1,2:1,3:1,4:3,5:1,6:0,7:2,8:1,9:0}
want={}
for n in range(24):
    s=w(0x8a50+2*n)
    for k in range(4):
        v=w(s+1+2*k)
        while v:
            if v in want: break
            op=b(v); L=1+args.get(op,0)
            if op==6 or 0x20<=op<0x30: L=1+1+args.get(b(v+1),0)
            want[v]=L
            if op==9 or (op==4 and b(v+1)==0): break
            v+=L
got={}
for l in open(sys.argv[1]):
    m=re.match(r"INTERP-CMD W8000_B12::856a W8000_B12::87c3 W8000_B12::([0-9a-f]{4}) (.*)",l)
    if m: got[int(m[1],16)]=m[2]
print("want",len(want),"got",len(got))
print("only owner",[hex(a) for a in sorted(set(want)-set(got))][:20], len(set(want)-set(got)))
x=sorted(set(got)-set(want)); print("only ours",len(x),[(hex(a),got[a]) for a in x][:20])
sys.exit(want.keys() != got.keys())
