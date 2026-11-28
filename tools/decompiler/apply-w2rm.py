"""Candidate 18 (grm-w2rm): stacked on candidate 17 (tools/decompiler/apply-hf5h11.py,
apply-hf5h11-c13.py, apply-hf5h20.py, apply-hf5h21.py).

ROOT CAUSE. JumpBasicOverride::trialNorm enumerates the trial normalized Varnode from startingvalue
and stops as soon as every override destination has been seen once. A table that repeats handlers
is therefore labelled only up to the first value that completes the set: w_ff3 FUN_c25ada,
switch(A & 7) over 8 slots holding 3 distinct handlers, prints case 0 / case 1 / case 2 although
the slots are 0,4 / 1,3,5,6,7 / 2. The override itself cannot carry the repeats: it is a set of
destinations (adset), with no table length.

FIX. When the scan completes the set with no miss from 0, and the trial Varnode's NZ mask bounds
it to a small range, keep emulating up to that bound. If every remaining value also reaches an
override destination, the table covers the variable's whole range: keep all the values (one label
per slot) and mark the model full-range, which suppresses the default case (as the two-leaf model
does), since switchOver would otherwise make the most repeated handler `default:` and drop its
labels. If any value misses, the extension is discarded and the stock result stands, so a bound
the table does not fill (a byte index into an 8-entry table) changes nothing.

usage: python -I tools/decompiler/apply-w2rm.py <decompile cpp dir already patched to candidate 17>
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
    ('  bool isloadnorm;\t\t///< \\b true if the normalized Varnode is a LOAD output found by trialLoadNorm\n',
     '  bool isloadnorm;\t\t///< \\b true if the normalized Varnode is a LOAD output found by trialLoadNorm\n'
     '  bool isfullrange;\t\t///< \\b true if the values cover the normalized Varnode\'s whole range\n'),
    ('  virtual bool suppressDefault(void) const { return istwoleaf; }\n',
     '  virtual bool suppressDefault(void) const { return istwoleaf || isfullrange; }\n'),
])
edit(os.path.join(d, 'jumptable.cc'), [
    # constructor
    ('  istwoleaf = false;\n'
     '  isloadnorm = false;\n'
     '  outerVn = (Varnode *)0;\n'
     '  innerVn = (Varnode *)0;\n'
     '  innerBits = 0;\n',
     '  istwoleaf = false;\n'
     '  isloadnorm = false;\n'
     '  isfullrange = false;\n'
     '  outerVn = (Varnode *)0;\n'
     '  innerVn = (Varnode *)0;\n'
     '  innerBits = 0;\n'),
    # trialNorm: extend a complete, miss-free scan to the variable's bound
    ('  //  if ((loadpoint != (vector<LoadTable> *)0)&&(total == adset.size()))\n'
     '  //    emul.collectLoadPoints(*loadpoints);\n'
     '  if (total == adset.size())\n'
     '    return opi;\n',
     '  // Every destination was seen.  If no value missed and the variable is bounded to a small\n'
     '  // range, the table may repeat handlers past the value that completed the set:  label the\n'
     '  // whole range when every remaining value also reaches a destination.\n'
     '  if (total == adset.size() && startingvalue == 0 && miss == 0 && nz != 0 &&\n'
     '      values.size() == (val - startingvalue) / step && nz / step + 1 <= 1024) {\n'
     '    size_t keep = values.size();\n'
     '    bool full = true;\n'
     '    for(;val <= nz;val += step) {\n'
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
     '    }\n'
     '    if (full)\n'
     '      isfullrange = true;\n'
     '    else {\n'
     '      values.resize(keep);\n'
     '      addrtable.resize(keep);\n'
     '    }\n'
     '  }\n'
     '  //  if ((loadpoint != (vector<LoadTable> *)0)&&(total == adset.size()))\n'
     '  //    emul.collectLoadPoints(*loadpoints);\n'
     '  if (total == adset.size())\n'
     '    return opi;\n'),
    # setupTrivial: the trivial model's values are addresses, not a range
    ('  varnodeIndex = 0;\n'
     '  normalvn = pathMeld.getVarnode(0);\n'
     '  istrivial = true;\n',
     '  varnodeIndex = 0;\n'
     '  normalvn = pathMeld.getVarnode(0);\n'
     '  istrivial = true;\n'
     '  isfullrange = false;\n'),
    # clone
    ('  res->isloadnorm = isloadnorm;\t// Likewise the LOADed normalized Varnode\n',
     '  res->isloadnorm = isloadnorm;\t// Likewise the LOADed normalized Varnode\n'
     '  res->isfullrange = isfullrange;\n'),
    # clear
    ('  istwoleaf = false;\n'
     '  isloadnorm = false;\n'
     '  outerVn = (Varnode *)0;\n'
     '  innerVn = (Varnode *)0;\n'
     '}\n',
     '  istwoleaf = false;\n'
     '  isloadnorm = false;\n'
     '  isfullrange = false;\n'
     '  outerVn = (Varnode *)0;\n'
     '  innerVn = (Varnode *)0;\n'
     '}\n'),
])
