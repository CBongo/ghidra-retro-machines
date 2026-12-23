"""Assemble the test routines of the TMS9900 register-model prototype (bead grm-1.12.1).

Usage: python -I asm.py OUT.bin OUT.labels
Knows only the instructions and addressing modes that the routines in `src` use."""
import re, struct, sys
base = 0xA000
F1 = dict(MOV=0xC000, MOVB=0xD000, A=0xA000, S=0x6000, C=0x8000, CB=0x9000)
F6 = dict(BLWP=0x400, B=0x440, CLR=0x4C0, INC=0x580, INCT=0x5C0, DEC=0x600, BL=0x680)
IM = dict(LI=0x200, AI=0x220, ANDI=0x240, CI=0x280); SH = dict(SRL=0x900, SLA=0xA00)
JJ = dict(JMP=0x10, JEQ=0x13, JGT=0x15, JNE=0x16, JH=0x1B)
src = """
main: LWPI >8300
 LI R0,>2000
 LI R1,>2100
 LI R2,16
 BL @copy
 LI R0,>2100
 LI R1,16
 BL @sum
 MOV R0,@>2200
 BLWP @vec
 MOV R0,@>2204
 JMP main
copy: MOVB *R0+,*R1+
 DEC R2
 JNE copy
 RT
sum: CLR R3
s1: MOVB *R0+,R4
 SRL R4,8
 A R4,R3
 DEC R1
 JNE s1
 MOV R3,R0
 RT
nest: MOV R11,R10
 BL @sum
 SLA R0,1
 B *R10
alias: MOV R0,R1
 AI R1,5
 MOV @>8302,@>2202
 MOV R1,@>8304
 A R2,R1
 MOV R1,R0
 RT
wsub: MOV *R13,R1
 MOV @2(R13),R2
 A R1,R2
 MOV R2,*R13
 RTWP
lowb: MOVB @>8303,R0
 SRL R0,8
 RT
scan: INC R0
 LWPI >83E0
 LI R0,7
 BL @>200E
 LWPI >8300
 A R2,R0
 RT
disp: ANDI R1,3
 SLA R1,1
 MOV @tab(R1),R2
 B *R2
c0: LI R0,1
 RT
c1: LI R0,2
 RT
c2: LI R0,3
 RT
c3: LI R0,4
 RT
vec: DATA >8320,wsub
tab: DATA c0,c1,c2,c3
"""
lab = {}
def num(t): return lab.get(t, 0) if t in lab or re.match(r"[a-z]\w*$", t) else int(t[1:], 16) if t[0] == ">" else int(t)
def ea(t):
    m = re.match(r"R(\d+)$", t)
    if m: return 0, int(m[1]), []
    m = re.match(r"\*R(\d+)(\+?)$", t)
    if m: return (3 if m[2] else 1), int(m[1]), []
    m = re.match(r"@([^(]+)\(R(\d+)\)$", t)
    if m: return 2, int(m[2]), [num(m[1])]
    return 2, 0, [num(t[1:])]
for _ in range(2):
    out = []
    for line in src.strip().splitlines():
        m = re.match(r"(\w+):\s*(.*)|\s+(.*)", line); 
        if m[1]: lab[m[1]] = base + 2 * len(out)
        op, _, a = (m[2] or m[3]).partition(" "); a = [x for x in a.split(",") if x]
        if op in F1: ts, s, x = ea(a[0]); td, d, y = ea(a[1]); out += [F1[op] | td << 10 | d << 6 | ts << 4 | s] + x + y
        elif op in F6: ts, s, x = ea(a[0]); out += [F6[op] | ts << 4 | s] + x
        elif op in IM: out += [IM[op] | int(a[0][1:]), num(a[1])]
        elif op in SH: out += [SH[op] | int(a[1]) << 4 | int(a[0][1:])]
        elif op in JJ: out += [JJ[op] << 8 | ((num(a[0]) - (base + 2 * len(out)) - 2) // 2 & 0xFF)]
        elif op == "RT": out += [0x45B]
        elif op == "RTWP": out += [0x380]
        elif op == "LWPI": out += [0x2E0, num(a[0])]
        elif op == "DATA": out += [num(x) for x in a]
open(sys.argv[1], "wb").write(b"".join(struct.pack(">H", w & 0xFFFF) for w in out))
open(sys.argv[2], "w").write("\n".join("%s %04x" % k for k in lab.items()))
