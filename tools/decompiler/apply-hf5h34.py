"""EXPERIMENTAL candidate (grm-hf5h.34): stacked on candidate 19 (tools/decompiler/apply75ey.py, then
apply-hf5h11.py, apply-hf5h11-c13.py, apply-hf5h20.py, apply-hf5h21.py, apply-w2rm.py,
apply-hf5h36.py). REPLACES tools/decompiler/apply-hf5h31.py (do not stack the two): it is the
guarded form of the same idea. Touches only jumptable.cc, JumpBasicOverride::trialNorm.

PROBLEM. JumpBasicOverride::trialNorm enumerates a trial normalized Varnode from startingvalue
upward and gives up after `tolerance` (10) CONSECUTIVE values whose emulated address is not one of
the override's destinations. A real table can hold a long run of unused (null) entries, and the
switch variable's live values need not start near 0: w_ff3 c077fe (FUN_c07578: CMP #$c6 / BCC
away / SBC #$c6 / ASL / TAX / LDA $c07807,X ... JMP ($002d)) only reaches the switch for
A >= 0xc6, and its 58-entry table has an 18-entry run of $0000. The scan from 0 finds 21 of 27
destinations, trips the tolerance, and the override falls back to the trivial model (ADDRESS
labels). apply-hf5h31.py let a bounded Varnode (NZ mask <= 0xffff) scan past the tolerance, but
that labels whatever values happen to emulate to a destination, including values no path can
deliver: owner-held because it put junk labels on w_ff2 1ee23 (C=7 reads a JSR operand past the
table) and, at candidate 16, printed out-of-guard labels c0..ef on w_ff3 c21b02 (the guard there
is CMP #$f0 / BCC away).

FIX (owner ruling 2026-11-20: continue past the tolerance only on guard-bounded values). Only
when the stock scan has stopped on the tolerance without explaining every destination:
populate the select guards the way JumpBasic::recoverModel does (analyzeGuards from the BRANCHIND's
block), take calcRange(trialvn), and if a guard actually narrowed the trial Varnode's range
(smaller than getInitialRange, i.e. more than its NZ mask / AND / REM bound) and that range has
at most 0x10000 values, rescan EXACTLY that range with no tolerance. Succeed only if every
destination is reached from an in-range value; the labels are then exactly the guard-admitted
values that reach a destination. Otherwise fail as stock does. Units: GuardRecord::valueMatch
decides whether a guard constrains trialvn itself, so a guard on another Varnode (e.g. the
pre-AND byte when trialvn is the shifted index) never applies. selectguards is cleared again
afterwards, so markFoldableGuards/foldInGuards see the override exactly as before. A scan that
completes or ends without tripping the tolerance is byte-identical to candidate 19.

MEASURED 2026-12-01 (sha256 0fe6fb73): shadow realrom check all 78/78; SwitchLabelCensus vs
candidate 19 moves exactly two of 651 sites -- w_ff3 c077fe address -> c6..ff (the 27 non-null
entries; guard CMP #$c6 / BCC) and megaman3 RAM::ce5e address -> d7..d9 (guard CPY #$d7 / BCC,
split table ccef/ccf2+Y = cf66/ce61/cfe0). w_ff2 1ee23/2c048/2c8b6 stay address (no guard: the
index is the function's A parameter). c21b02 at f9dc741's language: apply-hf5h31.py reproduces 48
labels c0..ef, this patch keeps 0..e. WSL datatests 729 / unit 183/204, same as candidate 19.

usage: python -I tools/decompiler/apply-hf5h34.py <decompile cpp dir already patched to candidate 19>
"""
import os
import sys


def edit(path, pairs):
    s = open(path, newline='').read()
    nl = '\r\n' if '\r\n' in s else '\n'
    for old, new in pairs:
        old = old.replace('\n', nl)
        new = new.replace('\n', nl)
        assert s.count(old) == 1, 'anchor not unique/found in %s: %r' % (path, old[:80])
        s = s.replace(old, new, 1)
    open(path, 'w', newline='').write(s)
    print('patched', path)


d = sys.argv[1]
edit(os.path.join(d, 'jumptable.cc'), [(
    '  //  if ((loadpoint != (vector<LoadTable> *)0)&&(total == adset.size()))\n'
    '  //    emul.collectLoadPoints(*loadpoints);\n'
    '  if (total == adset.size())\n'
    '    return opi;\n',
    '  //  if ((loadpoint != (vector<LoadTable> *)0)&&(total == adset.size()))\n'
    '  //    emul.collectLoadPoints(*loadpoints);\n'
    '  if (total == adset.size())\n'
    '    return opi;\n'
    '  // The scan stopped on the miss tolerance.  A table may hold long runs of unused entries, so\n'
    '  // if a guard on the path bounds the trial variable, scan exactly the guard-admitted values.\n'
    '  // Values outside the guard never reach the switch and must not become labels.\n'
    '  if (miss >= tolerance && jumptable != (JumpTable *)0 && jumptable->getIndirectOp() != (PcodeOp *)0) {\n'
    '    CircleRange initrng,guardrng;\n'
    '    analyzeGuards(jumptable->getIndirectOp()->getParent(),-1);\n'
    '    getInitialRange(trialvn,initrng);\n'
    '    calcRange(trialvn,guardrng);\n'
    '    selectguards.clear();\t\t// The override does not fold guards:  leave none behind\n'
    '    if (!guardrng.isEmpty() && guardrng.getSize() < initrng.getSize() && guardrng.getSize() <= 0x10000) {\n'
    '      vector<uintb> gvalues;\n'
    '      vector<Address> gaddrs;\n'
    '      set<Address> gseen;\n'
    '      uintb gval = guardrng.getMin();\n'
    '      do {\n'
    '\tbool ok = true;\n'
    '\ttry {\n'
    '\t  addr = emul.emulatePath(gval,pathMeld,startop,trialvn);\n'
    '\t} catch(LowlevelError &err) {\n'
    '\t  ok = false;\n'
    '\t}\n'
    '\tif (ok) {\n'
    '\t  addr = AddrSpace::addressToByte(addr,spc->getWordSize());\n'
    '\t  Address newaddr(spc,addr);\n'
    '\t  if (adset.find(newaddr) != adset.end()) {\n'
    '\t    gseen.insert(newaddr);\n'
    '\t    gvalues.push_back(gval);\n'
    '\t    gaddrs.push_back(newaddr);\n'
    '\t  }\n'
    '\t}\n'
    '      } while(guardrng.getNext(gval));\n'
    '      if (gseen.size() == adset.size()) {\n'
    '\tvalues = gvalues;\n'
    '\taddrtable = gaddrs;\n'
    '\treturn opi;\n'
    '      }\n'
    '    }\n'
    '  }\n',
)])
