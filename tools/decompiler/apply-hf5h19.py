"""Candidate 24 (grm-hf5h.19): label a switch on a shifted index i<<c by i when the dominating
guards pin the bits the shift discards to ONE nonzero pattern.  Applied on top of candidate 23c
(build-candidate.sh: apply-hf5h21 apply-w2rm apply-hf5h36 apply-hf5h34 apply-949h11 apply-hf5h35
apply-hf5h39), LF or CRLF.

ff1 W8000_B14::9059 is the shape: LDA $16 / ASL A / TAY / BCC 906c, then on the carry-SET side
LDA $91d3,Y / $91d4,Y -> JMP ($0016) at 9069, and on the carry-clear side the same from $90d3 at
9076.  Candidate 12 (apply-hf5h11.py) labels 9076 by A (0..0x7f: the guard proves bit 7 clear)
but declines 9069, where bit 7 is SET: recoverInputBinary returns out>>1, which would label
0..0x7f, so it kept byte-offset labels.  Here shiftStepAllowed intersects, over every CBRANCH on
the dominator path that depends on i, the values of i that reach the switch.  If they all share
one nonzero high pattern hi (here 0x80), it answers 3 and the switch is on i with labels
(out >> c) | hi -- exact, because every reaching i has exactly those high bits.  Two patterns
still decline, as before; all-zero is candidate 12's 'proven low'.  The OR is applied in
labelValue only when the shift's input is the final label Varnode (findUnnormalized undoes the
step if normalization walks past it), and a recovered value with any high bit already set throws
(no label) rather than being OR-ed into a different value.  findPieceShift (the 65816
CONCAT(B, A<<1) form) declines verdict 3.

usage: python -I tools/decompiler/apply-hf5h19.py <decompile cpp dir>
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
    ("""  int4 pieceLoSize;			///< Size in bytes of the low piece of that CONCAT
""",
     """  int4 pieceLoSize;			///< Size in bytes of the low piece of that CONCAT
  uintb shiftHigh;			///< High bits every reaching index has, OR-ed into its labels (0 = none)
  Varnode *shiftInput;			///< Input of the shift whose high bits \\b shiftHigh pins (or null)
"""),
    ("""  int4 shiftStepAllowed(PcodeOp *shiftop,Varnode *invn,int4 pathPos,uintb lowmask) const;""",
     """  int4 shiftStepAllowed(PcodeOp *shiftop,Varnode *invn,int4 pathPos,uintb lowmask,uintb &hi) const;"""),
    ("""switchMask = 0; shiftvn = (Varnode *)0; shiftRevert = false; pieceShift = 0; pieceLoSize = 0; }	///< Construct given a parent JumpTable""",
     """switchMask = 0; shiftvn = (Varnode *)0; shiftRevert = false; pieceShift = 0; pieceLoSize = 0; shiftHigh = 0; shiftInput = (Varnode *)0; }	///< Construct given a parent JumpTable"""),
])

edit(os.path.join(d, 'jumptable.cc'), [
    # findUnnormalized: reset, record verdict 3, undo when normalization walks past the input
    ("""  pieceShift = 0;
  pieceLoSize = 0;
  markModel(true);
""",
     """  pieceShift = 0;
  pieceLoSize = 0;
  shiftHigh = 0;
  shiftInput = (Varnode *)0;
  markModel(true);
"""),
    ("""      if (!exact) {
	int4 res = shiftStepAllowed(normop,testvn,i,lowmask);
	if (res == 0) break;		// Declined: keep the shifted value (offset labels)
	if (res == 1)
	  switchMask = lowmask;
      }
      shiftvn = switchvn;
      switchvn = testvn;
      break;""",
     """      if (!exact) {
	uintb hi = 0;
	int4 res = shiftStepAllowed(normop,testvn,i,lowmask,hi);
	if (res == 0) break;		// Declined: keep the shifted value (offset labels)
	if (res == 1)
	  switchMask = lowmask;
	if (res == 3) {			// Every reaching index has high bits hi (grm-hf5h.19)
	  shiftHigh = hi;
	  shiftInput = testvn;
	}
      }
      shiftvn = switchvn;
      switchvn = testvn;
      break;"""),
    ("""    if (switchvn != testvn) break;
    i += 1;
  }
  if (shiftvn == (Varnode *)0 && countleftright < maxleftright && switchvn->isWritten() &&""",
     """    if (switchvn != testvn) break;
    i += 1;
  }
  if (shiftHigh != 0 && switchvn != shiftInput) {
    // Normalization went on past the shift's input: the high bits would have to be carried back
    // through those steps.  Undo the shift step instead (offset labels, as when it is declined).
    switchvn = shiftvn;
    shiftvn = (Varnode *)0;
    shiftHigh = 0;
    shiftInput = (Varnode *)0;
  }
  if (shiftvn == (Varnode *)0 && countleftright < maxleftright && switchvn->isWritten() &&"""),
    # JumpBasic2 and the two-leaf override do not always run the base routine: reset there too
    ("""  pieceShift = 0;
  pieceLoSize = 0;
  normalvn = pathMeld.getVarnode(varnodeIndex);	// Normalized switch variable""",
     """  pieceShift = 0;
  pieceLoSize = 0;
  shiftHigh = 0;
  shiftInput = (Varnode *)0;
  normalvn = pathMeld.getVarnode(varnodeIndex);	// Normalized switch variable"""),
    ("""  if (istwoleaf) { switchMask = 0; shiftvn = (Varnode *)0; shiftRevert = false; pieceShift = 0; pieceLoSize = 0; return; }""",
     """  if (istwoleaf) { switchMask = 0; shiftvn = (Varnode *)0; shiftRevert = false; pieceShift = 0; pieceLoSize = 0; shiftHigh = 0; shiftInput = (Varnode *)0; return; }"""),
    # findPieceShift: decline verdict 3
    ("""  if ((invn->getNZMask() & ~lowmask) != 0 && !guardsBoundBelow(invn,lowmask)) {
    res = shiftStepAllowed(sop,invn,pathPos,lowmask);
    if (res == 0) return;
  }""",
     """  if ((invn->getNZMask() & ~lowmask) != 0 && !guardsBoundBelow(invn,lowmask)) {
    uintb hi = 0;
    res = shiftStepAllowed(sop,invn,pathPos,lowmask,hi);
    if (res == 0 || res == 3) return;	// Pinned high bits are not carried through the CONCAT form
  }"""),
    # labelValue: OR in the pinned high bits
    ("""    return val >> pieceShift;
  }
  return backup2Switch(fd,val,normalvn,labelVarnode());
}""",
     """    return val >> pieceShift;
  }
  uintb res = backup2Switch(fd,val,normalvn,labelVarnode());
  if (shiftHigh != 0 && !shiftRevert) {
    if ((res & shiftHigh) != 0)
      throw EvaluationError("Recovered index already has the pinned high bits");
    res |= shiftHigh;
  }
  return res;
}"""),
    # shiftStepAllowed: intersect the reaching values over every dependent guard
    ("""/// out, picking one of two tables: grm-hf5h.19).  A CBRANCH that instead sends every such value
/// away from the switch proves the top bits are zero, and \\b i itself is exact.
/// \\param shiftop is the INT_LEFT
/// \\param invn is the shifted input \\b i
/// \\param pathPos is the position of \\b invn in the PathMeld (values nearer the switch come first)
/// \\param lowmask is the mask of the bits of \\b i that survive the shift
/// \\return 0 to decline, 1 to switch on (i & lowmask), 2 to switch on \\b i (proven exact)
int4 JumpBasic::shiftStepAllowed(PcodeOp *shiftop,Varnode *invn,int4 pathPos,uintb lowmask) const
""",
     """/// out, picking one of two tables), unless every value of \\b i reaching the switch has the SAME top
/// bits (grm-hf5h.19): then \\b i is exact once those bits are OR-ed into each label.  A CBRANCH that
/// instead sends every such value away from the switch proves the top bits are zero, and \\b i
/// itself is exact.  A value reaches the switch when every dependent CBRANCH sends it that way.
/// \\param shiftop is the INT_LEFT
/// \\param invn is the shifted input \\b i
/// \\param pathPos is the position of \\b invn in the PathMeld (values nearer the switch come first)
/// \\param lowmask is the mask of the bits of \\b i that survive the shift
/// \\param hi receives the pinned top bits when the answer is 3
/// \\return 0 to decline, 1 to switch on (i & lowmask), 2 to switch on \\b i (proven exact), 3 to
/// switch on \\b i with \\b hi OR-ed into every label
int4 JumpBasic::shiftStepAllowed(PcodeOp *shiftop,Varnode *invn,int4 pathPos,uintb lowmask,uintb &hi) const
"""),
    ("""  const FlowBlock *bl = switchbl;
  bool provenLow = false;
  for(int4 count=0;;++count) {""",
     """  const FlowBlock *bl = switchbl;
  bool guarded = false;
  vector<bool> reaches(calc_mask(1)+1,true);	// Values of i every dependent guard lets through
  for(int4 count=0;;++count) {"""),
    ("""	uintb sideVal = (trueSide != last->isBooleanFlip()) ? 1 : 0;	// Condition value towards the switch
	bool highReaches = false;
	for(uintb v=0;v<=calc_mask(1);++v) {
	  uintb cond;
	  if (!evaluateOn(last->getIn(1),invn,v,6,cond)) return 0;
	  if ((v & ~lowmask) != 0 && ((cond != 0) ? 1 : 0) == sideVal) { highReaches = true; break; }
	}
	if (highReaches) return 0;	// The discarded bits pick the path (e.g. a second table)
	provenLow = true;""",
     """	uintb sideVal = (trueSide != last->isBooleanFlip()) ? 1 : 0;	// Condition value towards the switch
	for(uintb v=0;v<=calc_mask(1);++v) {
	  uintb cond;
	  if (!evaluateOn(last->getIn(1),invn,v,6,cond)) return 0;
	  if (((cond != 0) ? 1 : 0) != sideVal) reaches[v] = false;
	}
	guarded = true;"""),
    ("""    if (bl == shiftbl) break;
    bl = bl->getImmedDom();
    if (bl == (const FlowBlock *)0) return 0;
  }
  return provenLow ? 2 : 1;
}""",
     """    if (bl == shiftbl) break;
    bl = bl->getImmedDom();
    if (bl == (const FlowBlock *)0) return 0;
  }
  if (!guarded) return 1;
  bool any = false;
  uintb pattern = 0;
  for(uintb v=0;v<reaches.size();++v) {
    if (!reaches[v]) continue;
    uintb top = v & ~lowmask;
    if (any && top != pattern) return 0;	// The discarded bits pick the path (several patterns)
    any = true;
    pattern = top;
  }
  if (!any) return 0;			// No value reaches the switch: nothing to label
  if (pattern == 0) return 2;		// Proven low
  hi = pattern;
  return 3;
}"""),
])
