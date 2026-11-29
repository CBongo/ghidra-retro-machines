"""Candidate 19 (grm-hf5h.36): stacked on candidate 18 (tools/decompiler/apply-hf5h11.py,
apply-hf5h11-c13.py, apply-hf5h20.py, apply-hf5h21.py, apply-w2rm.py). Independent of them: it
touches only block.hh/block.cc, so it also applies to stock Ghidra (upstream PR candidate).

PROBLEM. BlockSwitch::finalizePrinting orders the cases with CaseOrder::compare, which sorts by
each case's lowest label, then by fall-thru depth. A default case therefore prints wherever its
smallest label falls. A guard default sorts last only because its sentinel label is large; a
default that JumpTable::switchOver promotes from the most repeated table entry prints mid-switch
(w_ff3 FUN_c25ada: case 0: case 4: / default: / case 2:), against the C convention of a final
default.

FIX. A new CaseOrder::defaultchain flag is set on every case in a fall-thru chain that contains
the default case, and compare sorts those after all others. The whole chain moves together, so
fall-thru stays contiguous (case X: falling into default: moves with it). Order is otherwise
unchanged. PrintC::emitBlockSwitch picks the case that needs no break by position at print time,
so moving the default stays correct.

usage: python -I tools/decompiler/apply-hf5h36.py <decompile cpp dir>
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
edit(os.path.join(d, 'block.hh'), [
    ('    bool isdefault;\t\t///< True if this is formal \\e default case for the switch\n',
     '    bool isdefault;\t\t///< True if this is formal \\e default case for the switch\n'
     '    bool defaultchain;\t\t///< True if this case is in the fall-thru chain holding the \\e default\n'),
    ('  if (a.label != b.label)\n'
     '    return (a.label < b.label);\n'
     '  return (a.depth < b.depth);\n',
     '  if (a.defaultchain != b.defaultchain)\n'
     '    return b.defaultchain;\t\t// The default case (and its fall-thru chain) prints last\n'
     '  if (a.label != b.label)\n'
     '    return (a.label < b.label);\n'
     '  return (a.depth < b.depth);\n'),
])
edit(os.path.join(d, 'block.cc'), [
    ('  curcase.isdefault = switchbl->isDefaultBranch( curcase.outindex );\n',
     '  curcase.isdefault = switchbl->isDefaultBranch( curcase.outindex );\n'
     '  curcase.defaultchain = curcase.isdefault;\n'),
    ('  // Do actual sort of the cases based on label\n',
     '  // Mark every case in the fall-thru chain holding the default, so the chain sorts last intact\n'
     '  for(int4 i=0;i<caseblocks.size();++i) {\n'
     '    if (caseblocks[i].depth != 0) continue;\t// Chain roots only\n'
     '    bool hasdefault = false;\n'
     '    int4 j = i;\n'
     '    for(int4 count=0;j != -1 && count<caseblocks.size();++count) {\n'
     '      if (caseblocks[j].isdefault) hasdefault = true;\n'
     '      j = caseblocks[j].chain;\n'
     '    }\n'
     '    if (!hasdefault) continue;\n'
     '    j = i;\n'
     '    for(int4 count=0;j != -1 && count<caseblocks.size();++count) {\n'
     '      caseblocks[j].defaultchain = true;\n'
     '      j = caseblocks[j].chain;\n'
     '    }\n'
     '  }\n'
     '  // Do actual sort of the cases based on label\n'),
])
