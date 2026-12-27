"""Candidate 26 part (grm-w2sn): heritage ranges never partly overlap a call's stack result.
Stacked AFTER apply-hf5h40.py (candidate 25); touches heritage.cc/.hh only.

PROBLEM. A call with a locked output on the stack gets its output Varnode late: guardCalls(), in the
middle of placeMultiequals()' walk over the disjoint ranges, creates it at its FULL size when the
first range inside the result storage is guarded.  guardCalls() knows two cases, "range inside the
result" and "range contains the result".  A range that partly overlaps the result is
no_containment: the result's bytes in it are lost (an INDIRECT takes their place), and if such a
range comes after the one that created the Varnode, collect() returns a Varnode that sticks out of
the range and buildRefinement() indexes past its array (our wrap patch throws "Varnode outside
refined range"; stock writes out of bounds).  Ranges are walked by unsigned offset, so that order
needs a result that wraps through stack offset 0.  On the 65816 it is common: SP points at a free
byte, so the first byte pushed is offset 0 (Lemmings TOOL027 02202f: a 4-byte result at -3..0,
ranges 0:1, -1:1 and -7:6).

FIX. Make one of the two cases always true.
 1. After the ranges of a stack space are collected, one that partly overlaps the result of a call
    (locked output, known stack offset) is merged with the result's range.
 2. refinement() may cut that range again.  If it cuts inside a result, it also cuts at both ends of
    the result.  The 1-3 clean-up is dropped if it would undo that.
Where nothing partly overlaps, these two change nothing.
 3. The guard itself took byte positions with Address::justifiedContain() and plain subtraction, which
    do not know about a wrap: the byte at offset 0 of a result at -3..0 became SUBPIECE(result,-1),
    which prints as 0, without any error.  It now uses Address::overlap(), which does.

usage: python -I tools/decompiler/apply-w2sn.py <decompile cpp dir patched through apply-hf5h40.py>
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
edit(os.path.join(d, 'heritage.hh'), [
    ('  void add(Address addr,int4 size,uint4 fl);				///< Add a range to the list\n',
     '  void add(Address addr,int4 size,uint4 fl);				///< Add a range to the list\n'
     '  void merge(Address addr,int4 size,uint4 fl);				///< Add a range that may overlap any element\n'),
    ('  void clearStackPlaceholders(HeritageInfo *info);	///< Clear remaining stack placeholder LOADs on any call\n',
     '  void clearStackPlaceholders(HeritageInfo *info);	///< Clear remaining stack placeholder LOADs on any call\n'
     '  bool getStackOutputRange(int4 i,AddrSpace *spc,Address &addr,int4 &size) const;\n'
     '  void coverStackOutputs(AddrSpace *spc);\n'
     '  void collectStackOutputs(const Address &addr,int4 size,vector<pair<int4,int4> > &outputs) const;\n'),
    ('  bool tryOutputStackGuard(FuncCallSpecs *fc,const Address &addr,const Address &transAddr,int4 size,\n'
     '			   int4 outputCharacter,vector<Varnode *> &write);\n',
     '  bool tryOutputStackGuard(PcodeOp *callOp,const Address &addr,int4 size,const Address &retAddr,int4 retSize,\n'
     '			   vector<Varnode *> &write);\n'),
])
edit(os.path.join(d, 'heritage.cc'), [
    # TaskList: the wrap branch of add() becomes a method of its own
    ('  if (wrapsSpace(addr,size)) {\n'
     '    iterator iter = tasklist.begin();\n'
     '    while(iter != tasklist.end()) {\n'
     '      int4 where = (*iter).addr.overlap(0,addr,size);\n'
     '      if (where >= 0) {		// Element starts inside the new range\n'
     '	if (where + (*iter).size > size)\n'
     '	  size = where + (*iter).size;\n'
     '      }\n'
     '      else if ((where = addr.overlap(0,(*iter).addr,(*iter).size)) >= 0) {	// New range starts inside element\n'
     '	if (where + size < (*iter).size)\n'
     '	  size = (*iter).size;\n'
     '	else\n'
     '	  size += where;\n'
     '	addr = (*iter).addr;\n'
     '      }\n'
     '      else {\n'
     '	++iter;\n'
     '	continue;\n'
     '      }\n'
     '      fl |= (*iter).flags;\n'
     '      tasklist.erase(iter);\n'
     '      if ((uintb)size > addr.getSpace()->getHighest())\n'
     '	throw LowlevelError("Heritage range wraps around the whole space");\n'
     '      iter = tasklist.begin();	// The merged range may have grown: rescan (the list shrinks each time)\n'
     '    }\n'
     '    tasklist.emplace_back(addr,size,fl);\n'
     '    return;\n'
     '  }\n',
     '  if (wrapsSpace(addr,size)) {\n'
     '    merge(addr,size,fl);\n'
     '    return;\n'
     '  }\n'),
    ('/// Addresses fed to this method must already be sorted.  If the given range intersects the last range in\n',
     '/// Every element the range overlaps, wherever it is in the list, is replaced by one element that covers\n'
     '/// them all, with the properties of all of them ORed together.  The new element goes to the end.\n'
     '/// \\param addr is the starting address of the given range\n'
     '/// \\param size is the number of bytes in the given range\n'
     '/// \\param fl are the given boolean properties to associate with the range\n'
     'void TaskList::merge(Address addr,int4 size,uint4 fl)\n'
     '\n'
     '{\n'
     '  iterator iter = tasklist.begin();\n'
     '  while(iter != tasklist.end()) {\n'
     '    int4 where = (*iter).addr.overlap(0,addr,size);\n'
     '    if (where >= 0) {		// Element starts inside the new range\n'
     '      if (where + (*iter).size > size)\n'
     '	size = where + (*iter).size;\n'
     '    }\n'
     '    else if ((where = addr.overlap(0,(*iter).addr,(*iter).size)) >= 0) {	// New range starts inside element\n'
     '      if (where + size < (*iter).size)\n'
     '	size = (*iter).size;\n'
     '      else\n'
     '	size += where;\n'
     '      addr = (*iter).addr;\n'
     '    }\n'
     '    else {\n'
     '      ++iter;\n'
     '      continue;\n'
     '    }\n'
     '    fl |= (*iter).flags;\n'
     '    tasklist.erase(iter);\n'
     '    if ((uintb)size > addr.getSpace()->getHighest())\n'
     '      throw LowlevelError("Heritage range wraps around the whole space");\n'
     '    iter = tasklist.begin();	// The merged range may have grown: rescan (the list shrinks each time)\n'
     '  }\n'
     '  tasklist.emplace_back(addr,size,fl);\n'
     '}\n'
     '\n'
     '/// Addresses fed to this method must already be sorted.  If the given range intersects the last range in\n'),
    # guards: every offset is taken relative to the range or the storage, so that a wrap does not matter
    ('  int4 sizeFront = (int4)(retAddr.getOffset() - addr.getOffset());\n'
     '  int4 sizeBack = size - retSize - sizeFront;\n'
     '  PcodeOp *insertPoint = callOp;\n'
     '  Varnode *vnCollect = callOp->getOut();\n',
     '  int4 sizeFront = retAddr.overlap(0,addr,size);	// The range may wrap around offset 0\n'
     '  int4 sizeBack = size - retSize - sizeFront;\n'
     '  PcodeOp *insertPoint = callOp;\n'
     '  Varnode *vnCollect = callOp->getOut();\n'),
    ('    int4 truncateAmount = addr.justifiedContain(size, addr, sizeFront, false);\n',
     '    int4 truncateAmount = addr.isBigEndian() ? size - sizeFront : 0;\n'),
    ('    int4 truncateAmount = addr.justifiedContain(size, addrBack, sizeBack, false);\n',
     '    int4 truncateAmount = addr.isBigEndian() ? 0 : sizeFront + retSize;\n'),
    ('/// \\param fc is the call being guarded\n'
     '/// \\param addr is the starting address of the range being guarded (relative to the caller\'s stack pointer)\n'
     '/// \\param transAddr is the starting address of the range (relative to the callee\'s stack pointer)\n'
     '/// \\param size is the number of bytes in the range\n'
     '/// \\param outputCharacter indicates the type of containment between the guarded range and the return storage\n'
     '/// \\param write is the list of written Varnodes in the range (may be updated)\n'
     '/// \\return \\b true if the range was successfully guarded\n'
     'bool Heritage::tryOutputStackGuard(FuncCallSpecs *fc,const Address &addr,const Address &transAddr,int4 size,\n'
     '				   int4 outputCharacter,vector<Varnode *> &write)\n'
     '{\n'
     '  PcodeOp *callOp = fc->getOp();\n'
     '  if (outputCharacter == ParamEntry::contained_by) {\n'
     '    VarnodeData vData;\n'
     '\n'
     '    if (!fc->getBiggestContainedOutput(transAddr, size, vData))\n'
     '      return false;\n'
     '    Address truncAddr(vData.space,vData.offset);\n'
     '    int4 diff = (int4)(truncAddr.getOffset() - transAddr.getOffset());\n'
     '    truncAddr = addr + diff;		// Convert truncated Address to caller\'s perspective\n'
     '    guardOutputOverlapStack(callOp,addr,size,truncAddr,vData.size,write);\n'
     '    return true;\n'
     '  }\n'
     '  // Reaching here, output exists and contains the heritage range\n'
     '  Address retAddr = fc->getOutput()->getAddress();\n'
     '  int4 diff = (int4)(addr.getOffset() - transAddr.getOffset());\n'
     '  retAddr = retAddr + diff;		// Translate output address to caller perspective\n'
     '  int4 retSize = fc->getOutput()->getSize();\n',
     '/// All addresses are relative to the caller\'s stack pointer, and either range may wrap around offset 0.\n'
     '/// \\param callOp is the call being guarded\n'
     '/// \\param addr is the starting address of the range being guarded\n'
     '/// \\param size is the number of bytes in the range\n'
     '/// \\param retAddr is the starting address of the return storage\n'
     '/// \\param retSize is the number of bytes of return storage\n'
     '/// \\param write is the list of written Varnodes in the range (may be updated)\n'
     '/// \\return \\b true if the range was successfully guarded, \\b false if neither range contains the other\n'
     'bool Heritage::tryOutputStackGuard(PcodeOp *callOp,const Address &addr,int4 size,const Address &retAddr,\n'
     '				   int4 retSize,vector<Varnode *> &write)\n'
     '{\n'
     '  int4 where = addr.overlap(0,retAddr,retSize);	// Position of the range within the return storage\n'
     '  if (where < 0 || where + size > retSize) {\n'
     '    int4 front = retAddr.overlap(0,addr,size);\n'
     '    if (front < 0 || front + retSize > size)\n'
     '      return false;\n'
     '    guardOutputOverlapStack(callOp,addr,size,retAddr,retSize,write);\n'
     '    return true;\n'
     '  }\n'
     '  // Reaching here, output exists and contains the heritage range\n'),
    ('    int4 truncateAmount = retAddr.justifiedContain(retSize, addr, size, false);\n',
     '    int4 truncateAmount = addr.isBigEndian() ? retSize - where - size : where;\n'),
    ('    else if (fc->isStackOutputLock() && tryregister) {\n'
     '      int4 outputCharacter = fc->characterizeAsOutput(transAddr, size);\n'
     '      if (outputCharacter != ParamEntry::no_containment) {\n'
     '	effecttype = EffectRecord::unknown_effect;\n'
     '	if (tryOutputStackGuard(fc, addr, transAddr, size, outputCharacter, write))\n'
     '	  effecttype = EffectRecord::unaffected;	// Range is handled\n'
     '      }\n'
     '    }\n',
     '    else if (fc->isStackOutputLock() && tryregister) {\n'
     '      Address retAddr;\n'
     '      int4 retSize;\n'
     '      if (getStackOutputRange(i,spc,retAddr,retSize) && tryOutputStackGuard(fc->getOp(),addr,size,retAddr,retSize,write))\n'
     '	effecttype = EffectRecord::unaffected;	// Range is handled\n'
     '    }\n'),
    # refinement
    ('  refine.pop_back();				// Remove the fencepost\n',
     '  // A cut inside the return storage of a call forces a cut at both of its ends, so that no element\n'
     '  // overlaps the storage only in part, which guardCalls() cannot handle\n'
     '  vector<pair<int4,int4> > outputs;\n'
     '  collectStackOutputs(addr,size,outputs);\n'
     '  bool change = !outputs.empty();\n'
     '  while(change) {\n'
     '    change = false;\n'
     '    for(uint4 i=0;i<outputs.size();++i) {\n'
     '      int4 first = outputs[i].first;\n'
     '      int4 last = outputs[i].second;\n'
     '      if (refine[first] != 0 && refine[last] != 0) continue;\n'
     '      for(int4 j=first+1;j<last;++j) {\n'
     '	if (refine[j] == 0) continue;\n'
     '	refine[first] = 1;\n'
     '	refine[last] = 1;\n'
     '	change = true;		// The new cuts may be inside other storage\n'
     '	break;\n'
     '      }\n'
     '    }\n'
     '  }\n'
     '  refine.pop_back();				// Remove the fencepost\n'),
    ('  remove13Refinement(refine);\n'
     '  vector<Varnode *> newvn;\n',
     '  if (outputs.empty())\n'
     '    remove13Refinement(refine);\n'
     '  else {\n'
     '    vector<int4> refine13(refine);\n'
     '    remove13Refinement(refine13);\n'
     '    bool partial = false;\n'
     '    for(int4 cut=0;cut < size;cut += refine13[cut]) {\n'
     '      int4 cutend = cut + refine13[cut];\n'
     '      for(uint4 i=0;i<outputs.size();++i) {\n'
     '	int4 first = outputs[i].first;\n'
     '	int4 last = outputs[i].second;\n'
     '	if (cutend <= first || last <= cut) continue;\n'
     '	if (cut <= first && last <= cutend) continue;\n'
     '	if (first <= cut && cutend <= last) continue;\n'
     '	partial = true;\n'
     '      }\n'
     '    }\n'
     '    if (!partial)\n'
     '      refine = refine13;\n'
     '  }\n'
     '  vector<Varnode *> newvn;\n'),
    # the helpers, before placeMultiequals
    ('/// \\brief Perform phi-node placement for the current set of address ranges\n',
     '/// \\brief Get the stack range a call returns its value in, from the point of view of \\b this function\n'
     '///\n'
     '/// \\param i is the index of the call\n'
     '/// \\param spc is the stack space\n'
     '/// \\param addr will hold the starting address of the return storage\n'
     '/// \\param size will hold the number of bytes of return storage\n'
     '/// \\return \\b false if there is no locked output in the space, or the stack offset of the call is unknown\n'
     'bool Heritage::getStackOutputRange(int4 i,AddrSpace *spc,Address &addr,int4 &size) const\n'
     '\n'
     '{\n'
     '  FuncCallSpecs *fc = fd->getCallSpecs(i);\n'
     '  if (!fc->isStackOutputLock() || fc->getSpacebaseOffset() == FuncCallSpecs::offset_unknown)\n'
     '    return false;\n'
     '  ProtoParameter *outparam = fc->getOutput();\n'
     '  if (outparam->getAddress().getSpace() != spc)\n'
     '    return false;\n'
     '  addr = Address(spc,spc->wrapOffset(outparam->getAddress().getOffset() + fc->getSpacebaseOffset()));\n'
     '  size = outparam->getSize();\n'
     '  return true;\n'
     '}\n'
     '\n'
     '/// \\brief Extend ranges that overlap the return storage of a call only in part\n'
     '///\n'
     '/// The output Varnode of a call that returns its value on the stack is not created until its range is\n'
     '/// guarded, so it did not contribute to the disjoint cover.  The guard handles a range that contains the\n'
     '/// return storage, or is contained in it.  Any other range that overlaps the storage is merged with it here.\n'
     '/// \\param spc is the stack space\n'
     'void Heritage::coverStackOutputs(AddrSpace *spc)\n'
     '\n'
     '{\n'
     '  bool change;\n'
     '  do {\n'
     '    change = false;\n'
     '    for(int4 i=0;i<fd->numCalls();++i) {\n'
     '      Address addr;\n'
     '      int4 size;\n'
     '      if (!getStackOutputRange(i,spc,addr,size)) continue;\n'
     '      bool partial = false;\n'
     '      for(TaskList::iterator iter=disjoint.begin();iter!=disjoint.end();++iter) {\n'
     '	const MemRange &range(*iter);\n'
     '	if (range.addr.getSpace() != spc) continue;\n'
     '	int4 where = addr.overlap(0,range.addr,range.size);\n'
     '	if (where >= 0) {\n'
     '	  if (where + size <= range.size) continue;	// Range contains the return storage\n'
     '	  if (where == 0) continue;			// Range is at the start of the return storage\n'
     '	}\n'
     '	else {\n'
     '	  where = range.addr.overlap(0,addr,size);\n'
     '	  if (where < 0 || where + range.size <= size) continue;	// Disjoint or inside the return storage\n'
     '	}\n'
     '	partial = true;\n'
     '	break;\n'
     '      }\n'
     '      if (!partial) continue;\n'
     '      int4 prev = 0;\n'
     '      LocationMap::iterator liter = globaldisjoint.add(addr,size,pass,prev);\n'
     '      uint4 fl = (prev == 0) ? MemRange::new_addresses : (MemRange::old_addresses | MemRange::new_addresses);\n'
     '      disjoint.merge((*liter).first,(*liter).second.size,fl);\n'
     '      change = true;		// The merged range may now overlap other return storage in part\n'
     '    }\n'
     '  } while(change);\n'
     '}\n'
     '\n'
     '/// \\brief Collect the return storage of calls that lies inside the given stack range\n'
     '///\n'
     '/// \\param addr is the starting address of the range\n'
     '/// \\param size is the number of bytes in the range\n'
     '/// \\param outputs will hold the start and end of each return storage, relative to the start of the range\n'
     'void Heritage::collectStackOutputs(const Address &addr,int4 size,vector<pair<int4,int4> > &outputs) const\n'
     '\n'
     '{\n'
     '  if (addr.getSpace()->getType() != IPTR_SPACEBASE) return;\n'
     '  for(int4 i=0;i<fd->numCalls();++i) {\n'
     '    Address outAddr;\n'
     '    int4 outSize;\n'
     '    if (!getStackOutputRange(i,addr.getSpace(),outAddr,outSize)) continue;\n'
     '    int4 where = outAddr.overlap(0,addr,size);\n'
     '    if (where >= 0 && where + outSize <= size)\n'
     '      outputs.emplace_back(where,where + outSize);\n'
     '  }\n'
     '}\n'
     '\n'
     '/// \\brief Perform phi-node placement for the current set of address ranges\n'),
    ('	  warnvn = vn;\n'
     '	}\n'
     '      }\n'
     '    }\n'
     '\n'
     '    if (needwarning) {\n',
     '	  warnvn = vn;\n'
     '	}\n'
     '      }\n'
     '    }\n'
     '    if (info->space->getType() == IPTR_SPACEBASE)\n'
     '      coverStackOutputs(info->space);\n'
     '\n'
     '    if (needwarning) {\n'),
])
