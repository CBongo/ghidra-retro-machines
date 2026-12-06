"""HELD, NOT IN ANY CANDIDATE (grm-hf5h.39): stacked on apply-hf5h35.py (needs its adlist member).

STATUS 2026-12-06: inert on the corpus. Candidate 23b (23a + this, sha256 9328a4b1...) gave the
same switch labels as 23a on every row (ablation on the snes-analysis rows with the W65816 slot
list live); w_ff2 2c048/2c8b6/1ee23 still print ADDRESS labels. Their override does carry the slot
list (40/23/16 entries, no placeholders), so the exact-multiset window is not found: the likely
cause is that the analyzer's slot numbering (start adopted at an entry offset) does not line up
with the trial Varnode's values. Next step is a request-capture replay of one site, not another
build.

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
destinations form EXACTLY the listed multiset. Exactly one such window becomes the labels; none or
several leave the stock result. 1ee23's slots are the 23 values 0x29..0x3f; the lone junk hit at 7
is in no matching window.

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
     '      size_t start = 0;\n'
     '      int4 windows = 0;\n'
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
     '\tif (good && got == want) {\n'
     '\t  start = s;\n'
     '\t  windows += 1;\n'
     '\t}\n'
     '      }\n'
     '      if (windows == 1) {\n'
     '\tvalues.clear();\n'
     '\taddrtable.clear();\n'
     '\tfor(size_t j=start;j<start+n;++j) {\n'
     '\t  values.push_back(startingvalue + j * step);\n'
     '\t  addrtable.push_back(seq[j]);\n'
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
