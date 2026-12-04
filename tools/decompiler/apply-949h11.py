"""grm-949h.11: in CANDIDATE 22 (= candidate 21 + this; built by tools/decompiler/build-candidate.sh,
sha256 038e2175...), prepared for install 2026-12-03. On candidate 19 alone it is candidate 20b
(crash fixed, round 4): deadly_towers 142s -> 19s. With Jump Table Bound's stock-resolved pass
(round 6, on by default) 5 realrom rows move, all judged improvements or removed bad-flow
artifacts (smb3 megaman deadly_towers dodge tmnt); see the bead. Candidate 20 regressed 15 rows.
Candidate 20: stacked on candidate 19 (tools/decompiler/apply75ey.py, then
apply-hf5h11.py, apply-hf5h11-c13.py, apply-hf5h20.py, apply-hf5h21.py, apply-w2rm.py,
apply-hf5h36.py). Touches only flow.hh / flow.cc.

PROBLEM. In a 16-bit space an unbounded switch is read to its index's full range (128 or 256
entries) and FlowInfo follows every entry. Bogus entries land on real code elsewhere, reach other
functions' switches, which over-read again: one decompile of megaman dc21 grows to 116k p-code ops
and 355 bad-data sites, every one reachable only through a switch edge (BadFlowDiagnostic, measured
over realrom check all). JumpBasic::sanityCheck already cuts a table at the first target with no
loadable data, but only past a 0xffff distance, which a 16-bit space never reaches -- and cutting the
TABLE would starve Jump Table Bound, which repairs 8 corpus tables (cross-bank, even-cases-only,
leading trim, keyed search) from exactly the entries such a cut drops.

FIX. Keep every table entry and its block edge, but stop WALKING into them from the first entry
whose target has no loadable data: such an entry, and every later one, is deferred; after ordinary
flow (including every other table's followed entries) is exhausted, a deferred target nobody else
reached becomes an artificial bad-data halt (the existing BadDataError path) instead of being
decoded. Only for tables that are not overrides, in spaces of at most 2-byte addresses. The table
Java receives is unchanged, so do Jump Table Bound's inputs.

RESULT (2026-11-30, shadow install, realrom check all). deadly_towers 142s -> 22s (Jump Table Bound
56.7 -> 10.9, relocator 16.4 -> 2.1, stock Decompiler Switch Analysis 65 -> 5.4), but 15 rows move
(cv3 db3 dbz2 deadly_towers dodge dragonpower lwings megaman megaman3 rcproam rcransom smb3 tmnt
ultimaav wizwarr), nearly all LOSING Jump Table Bound's laid tables (dragonpower 14 -> 8 word
arrays, megaman 12 -> 6, lwings 3 -> 1). A rebuilt candidate 19 control passes 78/78, so the patch
is the cause, and gating the prune to our own decompiles only (max_baddata == 0x7fffffff, i.e.
JumpTableBoundAnalyzer's explicit setting) moves the SAME 15 rows.

CAUSE OF THE MOVES (round 3, 2026-12-02): this patch CRASHES the decompile of the function that
owns the switch -- "Low-level Error: Could not find op at target address: (RAM,0x05a0)", thrown by
FlowInfo::target() from collectEdges() for a table entry that never got a p-code op (lwings dc9e
and ec5c, dragonpower 82ac 87a7 8eeb 9067 919d a4ba B3::97df B3::aa4b; GRM_JT_FLOWDIAG=1 now logs
these as BADFLOW-FAIL). Jump Table Bound silently drops an incomplete decompile, and Retro Split
Dispatch Table then claims the switch as its fallback, without word arrays or case labels. So the
lost tables are this bug, not discovery through the pruned walk; fix the crash before judging
the prune.

Build: bash tools/decompiler/build-candidate.sh <work dir> <exe> apply-hf5h21.py apply-w2rm.py
apply-hf5h36.py apply-hf5h34.py apply-949h11.py (candidate 22; drop apply-hf5h34.py for 20b).

usage: python -I tools/decompiler/apply-949h11.py <decompile cpp dir>
"""
import os
import sys

cpp = sys.argv[1]


def sub(name, old, new):
    p = os.path.join(cpp, name)
    with open(p, 'rb') as f:
        s = f.read().decode('latin-1')
    nl = '\r\n' if '\r\n' in s else '\n'
    old = old.replace('\n', nl)
    new = new.replace('\n', nl)
    if s.count(old) != 1:
        sys.exit('anchor not unique/found in %s: %r' % (name, old[:60]))
    s = s.replace(old, new)
    with open(p, 'wb') as f:
        f.write(s.encode('latin-1'))


sub('flow.hh',
    "  vector<Address> addrlist;\t\t///< Addresses to which there is flow\n",
    "  vector<Address> addrlist;\t\t///< Addresses to which there is flow\n"
    "  set<Address> prunedTargets;\t\t///< Jump-table targets past a no-data entry: halt, do not decode\n"
    "  vector<pair<PcodeOp *,Address> > deferredTargets;\t///< Pruned targets awaiting the end of flow\n"
    "  void queueTableTargets(JumpTable *jt);\t///< Follow a table's entries, deferring past a no-data one\n"
    "  void haltDeferredTargets(void);\t///< Halt every deferred target ordinary flow never reached\n")

sub('flow.cc',
    "\tint4 num = jt->numEntries();\n"
    "\tfor(int4 i=0;i<num;++i)\n"
    "\t  newAddress(jt->getIndirectOp(),jt->getAddressByIndex(i));\n"
    "\twhile(!addrlist.empty())\t// Try to fill in as much more as possible\n"
    "\t  fallthru();\n"
    "      }\n"
    "    }\n",
    "\tqueueTableTargets(jt);\n"
    "\twhile(!addrlist.empty())\t// Try to fill in as much more as possible\n"
    "\t  fallthru();\n"
    "      }\n"
    "    }\n"
    "    haltDeferredTargets();\n")

# Candidate 20b (round 3): a partial clone (Funcdata::truncatedFlow, recovering a LATER table)
# clones every earlier table with all its entries, and collectEdges needs an op at each one.
# Deferred entries have none until haltDeferredTargets runs, so candidate 20 threw "Could not find
# op at target address" there. A 'missing' stub (fillinBranchStubs) is not enough: target() finds
# only VISITED addresses. So the clone inherits the deferred list and halts it first thing in
# generateBlocks, as processInstruction would (halt op plus visited record). In the main flow the
# list is already empty by then (generateOps halted it), so nothing changes there.
sub('flow.cc',
    "  addrlist = op2->addrlist;\n",
    "  addrlist = op2->addrlist;\n"
    "  deferredTargets = op2->deferredTargets;\t// Halted in generateBlocks (a partial clone)\n")

sub('flow.cc',
    "void FlowInfo::generateBlocks(void)\n\n{\n",
    "void FlowInfo::generateBlocks(void)\n\n{\n"
    "  haltDeferredTargets();\t// A partial clone's inherited deferrals (grm-949h.11)\n")

sub('flow.cc',
    "  try {\n"
    "    step = glb->translate->oneInstruction(emitter,curaddr); // Generate ops for instruction\n"
    "  }\n",
    "  try {\n"
    "    if (!prunedTargets.empty() && prunedTargets.find(curaddr) != prunedTargets.end())\n"
    "      throw BadDataError(\"Jump table entry past its first target without data\");\n"
    "    step = glb->translate->oneInstruction(emitter,curaddr); // Generate ops for instruction\n"
    "  }\n")

sub('flow.cc',
    "void FlowInfo::newAddress(PcodeOp *from,const Address &to)\n",
    "/// Each entry is followed like any flow target until the first one whose target has no loadable\n"
    "/// data, in a space of at most 2-byte addresses, for a table that is not an override.  That entry\n"
    "/// and every later one are deferred to haltDeferredTargets(): an over-read table's bogus entries\n"
    "/// otherwise walk into other functions' code and their switches (grm-949h.11).  Every entry\n"
    "/// still gets its block edge, and the table itself is unchanged.\n"
    "/// \\param jt is the recovered table\n"
    "void FlowInfo::queueTableTargets(JumpTable *jt)\n"
    "\n"
    "{\n"
    "  int4 num = jt->numEntries();\n"
    "  bool prune = false;\n"
    "  for(int4 i=0;i<num;++i) {\n"
    "    Address addr = jt->getAddressByIndex(i);\n"
    "    if (!prune && !jt->isOverride() && addr.getSpace()->getAddrSize() <= 2) {\n"
    "      uint1 buffer[1];\n"
    "      try {\n"
    "\tglb->loader->loadFill(buffer,1,addr);\n"
    "      } catch(DataUnavailError &err) {\n"
    "\tprune = true;\n"
    "      }\n"
    "    }\n"
    "    if (!prune) {\n"
    "      newAddress(jt->getIndirectOp(),addr);\n"
    "      continue;\n"
    "    }\n"
    "    if (seenInstruction(addr))\n"
    "      newAddress(jt->getIndirectOp(),addr);\t// Already decoded: just mark the block start\n"
    "    else\n"
    "      deferredTargets.push_back(pair<PcodeOp *,Address>(jt->getIndirectOp(),addr));\n"
    "  }\n"
    "}\n"
    "\n"
    "/// Deferred targets that ordinary flow decoded in the meantime are only linked; the rest become\n"
    "/// artificial halts (via processInstruction's BadDataError path) without being decoded.\n"
    "void FlowInfo::haltDeferredTargets(void)\n"
    "\n"
    "{\n"
    "  if (deferredTargets.empty()) return;\n"
    "  vector<pair<PcodeOp *,Address> > pending;\n"
    "  pending.swap(deferredTargets);\n"
    "  for(int4 i=0;i<pending.size();++i) {\n"
    "    const Address &addr = pending[i].second;\n"
    "    if (!seenInstruction(addr))\n"
    "      prunedTargets.insert(addr);\n"
    "    newAddress(pending[i].first,addr);\n"
    "    while(!addrlist.empty())\n"
    "      fallthru();\n"
    "  }\n"
    "}\n"
    "\n"
    "void FlowInfo::newAddress(PcodeOp *from,const Address &to)\n")
print('applied grm-949h.11 (candidate 20)')
