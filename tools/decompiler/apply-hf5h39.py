"""Candidate 23c part (grm-hf5h.39): stacked on apply-hf5h35.py (needs its adlist member).

Build: bash tools/decompiler/build-candidate.sh <work> <exe> apply-hf5h21.py apply-w2rm.py
apply-hf5h36.py apply-hf5h34.py apply-949h11.py apply-hf5h35.py apply-hf5h39.py
(candidate 23c, sha256 0e5f622c...). Shadow check all 78/78; versus 23b exactly w_ff2 1ee23,
2c048 and 2c8b6 move (ADDRESS labels -> 46/80/32 C values); WSL datatests/unit identical to c22.

HISTORY. The first version required exactly ONE matching window and was inert (candidate 23b).
A replay showed why: each site is SEC; SBC #k; ASL; TAX with an 8-bit accumulator, so the ASL
drops bit 7 and v and v^0x80 index the same slot. The 16-bit trial Varnode (start 0, nz ffff)
reaches the slot list twice, 0x80 apart (1ee23: 0x29..0x3f and 0xa9..0xbf), with identical
destination sequences. Both are genuine dispatch values, so (owner, 2026-12-06) every window is
labelled when the windows do not overlap and reach the same destinations in the same order.

ROOT CAUSE. A table whose index does not start at 0 -- w_ff2 2c048 (an A/C parameter, slots
C=0x40..0x65) and 2c8b6 (0x70..0x7a) -- makes JumpBasicOverride::trialNorm's scan from
startingvalue miss ten values in a row and give up, so the switch falls back to the trivial model
(ADDRESS labels). grm-hf5h.34's guarded rescan cannot help: the index is a parameter, with no select
guard in the function. Skipping leading misses on its own was ruled a heuristic with no evidence (it
would also label w_ff2 1ee23's junk hit at 7).

THE EVIDENCE. Since grm-hf5h.39's Java half, W65816JumpTableAnalyzer writes its override one
destination per table SLOT (as JumpTableBoundAnalyzer always has), and apply-hf5h35.py keeps that
list (adlist). So the decompiler knows the table's length and the exact multiset of its slots.

FIX. When the override lists more slots than distinct destinations and the scan has not labelled
that many values, emulate the trial Varnode over its range (at most 1024 values from startingvalue)
and look for a window of adlist.size() consecutive values, each reaching a destination, whose
destinations form EXACTLY the listed multiset. All such windows become the labels when they are
aliases (non-overlapping, same destination sequence); none, or windows that disagree, leave the
stock result. The junk hits (1ee23 at 0x7 and 0x87, a JSR operand read past the table) are in no
matching window.

usage: python -I tools/decompiler/apply-hf5h39.py <decompile cpp dir patched through apply-hf5h35.py>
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
    ('  //  if ((loadpoint != (vector<LoadTable> *)0)&&(total == adset.size()))\n'
     '  //    emul.collectLoadPoints(*loadpoints);\n'
     '  if (total == adset.size())\n'
     '    return opi;\n',
     '  // The override lists one destination per table slot.  If that list is not yet labelled,\n'
     '  // the slots may start past startingvalue:  take the one window of consecutive values whose\n'
     '  // destinations are exactly the listed multiset.\n'
     '  if (!slotted && adlist.size() > adset.size() && values.size() < adlist.size() && step != 0) {\n'
     '    uintb top = (nz != 0 && nz <= 0xffff) ? nz : 0xffff;\n'
     '    uintb count = (startingvalue > top) ? 0 : (top - startingvalue) / step + 1;\n'
     '    if (count > 1024) count = 1024;\n'
     '    size_t n = adlist.size();\n'
     '    if (count >= n) {\n'
     '      map<Address,int4> want;\n'
     '      for(int4 i=0;i<adlist.size();++i)\n'
     '\twant[adlist[i]] += 1;\n'
     '      vector<Address> seq;\n'
     '      vector<bool> hit;\n'
     '      for(uintb k=0;k<count;++k) {\n'
     '\tbool ok = true;\n'
     '\tAddress a;\n'
     '\ttry {\n'
     '\t  addr = emul.emulatePath(startingvalue + k * step,pathMeld,startop,trialvn);\n'
     '\t} catch(LowlevelError &err) {\n'
     '\t  ok = false;\n'
     '\t}\n'
     '\tif (ok) {\n'
     '\t  addr = AddrSpace::addressToByte(addr,spc->getWordSize());\n'
     '\t  a = Address(spc,addr);\n'
     '\t  ok = (adset.find(a) != adset.end());\n'
     '\t}\n'
     '\tseq.push_back(a);\n'
     '\thit.push_back(ok);\n'
     '      }\n'
     '      vector<size_t> starts;\n'
     '      for(size_t s=0;s+n<=seq.size();++s) {\n'
     '\tmap<Address,int4> got;\n'
     '\tbool good = true;\n'
     '\tfor(size_t j=s;j<s+n;++j) {\n'
     '\t  if (!hit[j]) {\n'
     '\t    good = false;\n'
     '\t    break;\n'
     '\t  }\n'
     '\t  got[seq[j]] += 1;\n'
     '\t}\n'
     '\tif (good && got == want)\n'
     '\t  starts.push_back(s);\n'
     '      }\n'
     '      // Several windows are aliases of one table (an 8-bit index whose top bit is shifted\n'
     '      // out reaches each slot from two values):  accept them only if they do not overlap and\n'
     '      // reach the same destinations in the same order, and label every value.\n'
     '      bool same = !starts.empty();\n'
     '      for(size_t w=1;same && w<starts.size();++w) {\n'
     '\tif (starts[w] < starts[w-1] + n)\n'
     '\t  same = false;\n'
     '\tfor(size_t j=0;same && j<n;++j)\n'
     '\t  if (seq[starts[w]+j] != seq[starts[0]+j])\n'
     '\t    same = false;\n'
     '      }\n'
     '      if (same) {\n'
     '\tvalues.clear();\n'
     '\taddrtable.clear();\n'
     '\tfor(size_t w=0;w<starts.size();++w) {\n'
     '\t  for(size_t j=starts[w];j<starts[w]+n;++j) {\n'
     '\t    values.push_back(startingvalue + j * step);\n'
     '\t    addrtable.push_back(seq[j]);\n'
     '\t  }\n'
     '\t}\n'
     '\treturn opi;\n'
     '      }\n'
     '    }\n'
     '  }\n'
     '  //  if ((loadpoint != (vector<LoadTable> *)0)&&(total == adset.size()))\n'
     '  //    emul.collectLoadPoints(*loadpoints);\n'
     '  if (total == adset.size())\n'
     '    return opi;\n'),
])
