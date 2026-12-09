"""Candidate 25 part (grm-hf5h.40): drop the high-bit alias window of an 8-bit shifted index.
Stacked AFTER apply-hf5h39.py (its window search) and apply-hf5h19.py (candidate 24).

Build: bash tools/decompiler/build-candidate.sh <work> <exe> apply-hf5h21.py apply-w2rm.py
apply-hf5h36.py apply-hf5h34.py apply-949h11.py apply-hf5h35.py apply-hf5h39.py apply-hf5h19.py
apply-hf5h40.py   (candidate 25).  Single-window sites are untouched.

PROBLEM. w_ff2 01ee23, 02c048 and 02c8b6 each do SEC; SBC #k; ASL; TAX; JMP (table,X) with an
8-bit accumulator.  The shift drops bit 7, so the trial values v and v^0x80 reach the same slot
and apply-hf5h39.py labels BOTH windows (1ee23: 0x29..0x3f and 0xa9..0xbf, printed as
"case 0x29: case 0xa9:").  The owner verified (human TODO 1.22, 2026-12-06) that the callers are
guarded by a CMP/BCC sequence at 02bf4f, so the alias values never occur.

THE P-CODE FORM (replayed in decomp_dbg 2026-12-08, trace of every pathMeld op): the path is
    A = SUB21(C,0); v = A + #(-k):1; u = v * #2:1; C' = CONCAT11(B,u); ZEXT23; + table; LOAD ...
i.e. the decompiler keeps the subtraction as an ADD of the 8-bit two's complement and the ASL as
an INT_MULT by 2 (not INT_LEFT), and the multiply's input is v = A - k, NOT A.  In the real
window v = 0..n-1 (no bit lost); in the alias window v = 0x80..0x80+n-1 and the multiply
discards bit 7.

RULE. In the window search, after each successful emulatePath(), look at every INT_LEFT and
INT_MULT-by-a-power-of-two op on the executed part of the path whose amount is a constant c and
whose input is not a constant, read the emulated value of that input (getVarnodeValue(), which
holds the current path's values) and mark the trial value LOST when any of the top c bits of the
input's size is set.  Of the matching windows, keep those in which no value is lost; when
EXACTLY ONE remains and several matched, label only it.  Otherwise (none clean, or several
clean) the previous behaviour (label all windows) stands.  The test needs no knowledge of k, SBC
or the table, and uses the value actually reaching the shift, so it is independent of whether a
rule has folded the subtraction into the shift.

usage: python -I tools/decompiler/apply-hf5h40.py <decompile cpp dir patched through apply-hf5h39.py>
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
edit(os.path.join(d, 'jumptable.cc'), [
    # helper, right after EmulateFunction::emulatePath
    ('  Varnode *invn = pathMeld.getOp(0)->getIn(0);\n'
     '  return getVarnodeValue(invn);\n'
     '}\n',
     '  Varnode *invn = pathMeld.getOp(0)->getIn(0);\n'
     '  return getVarnodeValue(invn);\n'
     '}\n'
     '\n'
     '/// \\brief Did the last emulatePath() shift set bits out of a value?\n'
     '///\n'
     '/// Looks at the executed ops (indices 1 to \\b startpos) of the path for an INT_LEFT, or an INT_MULT\n'
     '/// by a power of two, with a constant amount, and tests whether any of the top bits of its input\n'
     '/// that the shift discards is set.  (grm-hf5h.40: an 8-bit ASL of A-k drops bit 7.)\n'
     '/// \\param emul is the emulator holding the values of the last path\n'
     '/// \\param pathMeld is the set of paths that was emulated\n'
     '/// \\param startpos is the index of the starting op within \\b pathMeld\n'
     '/// \\return \\b true if some shift discards a set bit\n'
     'static bool pathShiftLosesBits(const EmulateFunction &emul,const PathMeld &pathMeld,int4 startpos)\n'
     '\n'
     '{\n'
     '  for(int4 i=1;i<=startpos && i<pathMeld.numOps();++i) {\n'
     '    PcodeOp *op = pathMeld.getOp(i);\n'
     '    OpCode opc = op->code();\n'
     '    if (opc != CPUI_INT_LEFT && opc != CPUI_INT_MULT) continue;\n'
     '    Varnode *amt = op->getIn(1);\n'
     '    Varnode *in0 = op->getIn(0);\n'
     '    if (!amt->isConstant() || in0->isConstant()) continue;\n'
     '    uintb c = amt->getOffset();\n'
     '    if (opc == CPUI_INT_MULT) {\n'
     '      if (c == 0 || (c & (c - 1)) != 0) continue;\n'
     '      uintb sh = 0;\n'
     '      while ((c >> sh) != 1) ++sh;\n'
     '      c = sh;\n'
     '    }\n'
     '    if (c == 0) continue;\n'
     '    uintb mask = calc_mask(in0->getSize());\n'
     '    uintb lostmask = (c >= (uintb)(8 * in0->getSize())) ? mask : (mask ^ (mask >> c));\n'
     '    uintb v;\n'
     '    try {\n'
     '      v = emul.getVarnodeValue(in0);\n'
     '    } catch(LowlevelError &err) {\n'
     '      continue;\n'
     '    }\n'
     '    if ((v & lostmask) != 0)\n'
     '      return true;\n'
     '  }\n'
     '  return false;\n'
     '}\n'),
    ('      vector<bool> hit;\n'
     '      for(uintb k=0;k<count;++k) {\n'
     '\tbool ok = true;\n'
     '\tAddress a;\n'
     '\ttry {\n'
     '\t  addr = emul.emulatePath(startingvalue + k * step,pathMeld,startop,trialvn);\n'
     '\t} catch(LowlevelError &err) {\n'
     '\t  ok = false;\n'
     '\t}\n',
     '      vector<bool> hit;\n'
     '      vector<bool> lost;\n'
     '      for(uintb k=0;k<count;++k) {\n'
     '\tbool ok = true;\n'
     '\tbool lostbits = false;\n'
     '\tAddress a;\n'
     '\ttry {\n'
     '\t  addr = emul.emulatePath(startingvalue + k * step,pathMeld,startop,trialvn);\n'
     '\t  lostbits = pathShiftLosesBits(emul,pathMeld,opi);\n'
     '\t} catch(LowlevelError &err) {\n'
     '\t  ok = false;\n'
     '\t}\n'),
    ('\thit.push_back(ok);\n',
     '\thit.push_back(ok);\n'
     '\tlost.push_back(ok && lostbits);\n'),
    ('      // Several windows are aliases of one table (an 8-bit index whose top bit is shifted\n',
     '      // grm-hf5h.40: of several windows, the alias ones are those in which a shift discards\n'
     '      // set bits (an 8-bit ASL of A-k drops bit 7).  If exactly one window loses nothing,\n'
     '      // it is the real one.\n'
     '      if (starts.size() > 1) {\n'
     '\tvector<size_t> clean;\n'
     '\tfor(size_t w=0;w<starts.size();++w) {\n'
     '\t  bool nolost = true;\n'
     '\t  for(size_t j=starts[w];j<starts[w]+n;++j)\n'
     '\t    if (lost[j]) {\n'
     '\t      nolost = false;\n'
     '\t      break;\n'
     '\t    }\n'
     '\t  if (nolost)\n'
     '\t    clean.push_back(starts[w]);\n'
     '\t}\n'
     '\tif (clean.size() == 1)\n'
     '\t  starts = clean;\n'
     '      }\n'
     '      // Several windows are aliases of one table (an 8-bit index whose top bit is shifted\n'),
])
