"""Candidate 23 part (grm-hf5h.35): stacked on candidate 22 (see build-candidate.sh).

ROOT CAUSE. JumpBasicOverride::trialNorm enumerates the trial normalized Varnode and stops as soon
as every override destination has been seen once, so a table whose LAST slots repeat earlier
handlers loses those slots' labels. Candidate 18 (apply-w2rm.py) extends the scan only when the
table fills the trial Varnode's whole NZ range; a table that does not (a byte index into a
22-entry table, dodge e76c) keeps only the slots up to the last new handler (5 of 22). The census
on grm-hf5h.35 found 29 such NES override sites, 28 of them with no select guard to bound them.

THE SLOT COUNT IS ALREADY SENT. JumpTableBoundAnalyzer writes the override from its per-SLOT case
list; JumpTable.writeOverride makes one case_i label per entry, duplicates included, and
readOverride / BasicOverride.encode send one <dest> per label. Request captures show it (ff1 9069:
80 dests, 8 distinct; rcransom bab3: 6, 4). Only decode/setAddresses fold the list into the
set<Address> adset. This keeps the list as received (adlist).

FIX. When the stock scan completed the set with no miss from 0 and adlist holds more entries than
values were found, keep emulating up to adlist.size() values (inside the trial Varnode's NZ range),
each of which must reach an override destination. Accept the extension only if the emulated
addresses form EXACTLY the received multiset (each destination reached as many times as it was
listed), so the labels reproduce the analyzer's table slot for slot; otherwise the stock result
stands. When it applies, candidate 18's NZ extension is skipped. An override with no duplicate
destinations (user overrides, distinct-target writers) never enters the new block.

encode() emits adlist, so a capture made from this build round-trips the slot multiset.

usage: python -I tools/decompiler/apply-hf5h35.py <decompile cpp dir already patched to candidate 22>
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
edit(os.path.join(d, 'jumptable.hh'), [
    ('  set<Address> adset;\t\t///< Absolute address table (manually specified)\n',
     '  set<Address> adset;\t\t///< Absolute address table (manually specified)\n'
     '  vector<Address> adlist;\t///< The addresses as given, one per table slot (duplicates kept)\n'),
])
edit(os.path.join(d, 'jumptable.cc'), [
    # setAddresses: keep the list as given
    ('{\n'
     '  for(int4 i=0;i<adtable.size();++i)\n'
     '    adset.insert(adtable[i]);\n'
     '}\n',
     '{\n'
     '  for(int4 i=0;i<adtable.size();++i)\n'
     '    adset.insert(adtable[i]);\n'
     '  adlist = adtable;\n'
     '}\n'),
    # clone
    ('  res->adset = adset;\n',
     '  res->adset = adset;\n'
     '  res->adlist = adlist;\n'),
    # encode: one <dest> per slot, as received
    ('  set<Address>::const_iterator iter;\n'
     '\n'
     '  encoder.openElement(ELEM_BASICOVERRIDE);\n'
     '  for(iter=adset.begin();iter!=adset.end();++iter) {\n'
     '    encoder.openElement(ELEM_DEST);\n'
     '    AddrSpace *spc = (*iter).getSpace();\n'
     '    uintb off = (*iter).getOffset();\n',
     '  encoder.openElement(ELEM_BASICOVERRIDE);\n'
     '  for(int4 i=0;i<adlist.size();++i) {\n'
     '    encoder.openElement(ELEM_DEST);\n'
     '    AddrSpace *spc = adlist[i].getSpace();\n'
     '    uintb off = adlist[i].getOffset();\n'),
    # decode
    ('      adset.insert( vData.getAddr() );\n',
     '      adset.insert( vData.getAddr() );\n'
     '      adlist.push_back( vData.getAddr() );\n'),
    # trialNorm: extend to the slot count, before candidate 18's NZ extension
    ('  // Every destination was seen.  If no value missed and the variable is bounded to a small\n'
     '  // range, the table may repeat handlers past the value that completed the set:  label the\n'
     '  // whole range when every remaining value also reaches a destination.\n'
     '  if (total == adset.size() && startingvalue == 0 && nz != 0 &&\n',
     '  // Every destination was seen.  The override lists one destination per table slot, so when\n'
     '  // it lists more than were found, the trailing slots repeat earlier handlers:  label them too,\n'
     '  // but only if the emulated slots reproduce the listed multiset exactly.\n'
     '  bool slotted = false;\n'
     '  if (total == adset.size() && startingvalue == 0 && adlist.size() > values.size() &&\n'
     '      values.size() == val / step && adlist.size() <= 0x10000) {\n'
     '    size_t keep = values.size();\n'
     '    bool full = true;\n'
     '    while(values.size() < adlist.size()) {\n'
     '      if (nz != 0 && val > nz) {\n'
     '\tfull = false;\n'
     '\tbreak;\n'
     '      }\n'
     '      try {\n'
     '\taddr = emul.emulatePath(val,pathMeld,startop,trialvn);\n'
     '      } catch(LowlevelError &err) {\n'
     '\tfull = false;\n'
     '\tbreak;\n'
     '      }\n'
     '      addr = AddrSpace::addressToByte(addr,spc->getWordSize());\n'
     '      Address newaddr(spc,addr);\n'
     '      if (adset.find(newaddr) == adset.end()) {\n'
     '\tfull = false;\n'
     '\tbreak;\n'
     '      }\n'
     '      values.push_back(val);\n'
     '      addrtable.push_back(newaddr);\n'
     '      val += step;\n'
     '    }\n'
     '    if (full) {\n'
     '      map<Address,int4> want,got;\n'
     '      for(int4 i=0;i<adlist.size();++i)\n'
     '\twant[adlist[i]] += 1;\n'
     '      for(int4 i=0;i<addrtable.size();++i)\n'
     '\tgot[addrtable[i]] += 1;\n'
     '      full = (want == got);\n'
     '    }\n'
     '    if (full)\n'
     '      slotted = true;\n'
     '    else {\n'
     '      values.resize(keep);\n'
     '      addrtable.resize(keep);\n'
     '      val = keep * step;\n'
     '    }\n'
     '  }\n'
     '  // Every destination was seen.  If no value missed and the variable is bounded to a small\n'
     '  // range, the table may repeat handlers past the value that completed the set:  label the\n'
     '  // whole range when every remaining value also reaches a destination.\n'
     '  if (!slotted && total == adset.size() && startingvalue == 0 && nz != 0 &&\n'),
])
