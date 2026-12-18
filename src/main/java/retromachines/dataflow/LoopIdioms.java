/* ###
 * IP: GHIDRA
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package retromachines.dataflow;

import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressOutOfBoundsException;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressIterator;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.FlowType;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceManager;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.function.Function;
import java.util.function.Predicate;

import retromachines.cbm.C64DecryptLoopAnalyzer;
import retromachines.recovery.CopyLoopAnalyzer;
import retromachines.flow.FlowEdges;
import retromachines.flow.MosConstantReferenceAnalyzer;
import retromachines.flow.MosOperands;
/**
 * Shared 6502 loop-idiom recognition helpers used by the run-from-elsewhere family of
 * analyzers ({@link C64DecryptLoopAnalyzer}, grm-1.7.2; {@link CopyLoopAnalyzer},
 * grm-1.7.1). Both recognize the same down-counting indexed loop
 * ({@code LDX #n; loop: LDA base,X; ...; STA base,X; DEX; BPL loop}); they differ only in
 * the per-step transform (an EOR for decrypt, nothing for a verbatim copy) and in whether
 * the load and store share a base (in-place vs relocation). Extracted from
 * {@code C64DecryptLoopAnalyzer} without behavior change so the substrate is defined once
 * and is reusable by future recognizers (the seam is deliberately space/ISA-agnostic).
 */
public final class LoopIdioms {

	// How far back to look for the loop-counter init, and how far past the loop for the
	// jump-into-range; both small because these stubs are tight, local constructs.
	public static final int COUNTER_LOOKBACK = 8;
	private static final int JUMP_LOOKAHEAD = 6;

	private LoopIdioms() {
	}

	/** Whether {@code instr} decrements index register {@code idx} by one ({@code DEX}/{@code DEY}). */
	public static boolean decrements(Instruction instr, Register idx) {
		Integer k = PcodeShapes.incrementOf(instr, idx);
		return k != null && k == -1;
	}

	/** Whether {@code instr} increments index register {@code idx} by one ({@code INX}/{@code INY}). */
	public static boolean increments(Instruction instr, Register idx) {
		Integer k = PcodeShapes.incrementOf(instr, idx);
		return k != null && k == 1;
	}

	/** Whether {@code instr} loads a constant into {@code idx} ({@code LDX #imm}/{@code LDY #imm}). */
	static boolean loadsConstant(Instruction instr, Register idx) {
		return PcodeShapes.constantInto(instr, idx) != null;
	}

	/** Whether {@code instr} is a direct (non-computed, unconditional) jump or call ({@code JMP}/{@code JSR}). */
	static boolean isDirectJumpOrCall(Instruction instr) {
		FlowType ft = instr.getFlowType();
		return (ft.isJump() || ft.isCall()) && !ft.isComputed() && !ft.isConditional();
	}

	/** The single base address of an indexed operand (abs,X / abs,Y / zp,X), or null when the
	 *  operand is not indexed or names more than one base. An indexed operand's base arrives
	 *  as a {@link Scalar} (no static reference is made for a runtime base+index target), so
	 *  this is the inverse of {@link MosOperands#plainAbsoluteTarget}, which handles
	 *  only the unindexed {@link Address} case.
	 *
	 *  <p><b>Banked machines re-home themselves</b> -- worth knowing before anyone "fixes" this.
	 *  The base can only be built in the <em>executing instruction's</em> space, since an operand
	 *  scalar carries no space of its own, and on a banked machine that space is a bank overlay.
	 *  An NES {@code STA $6C90} running from overlay {@code W8000_M3_B1} therefore looks like it
	 *  ought to yield {@code W8000_M3_B1:6c90} -- an offset outside that overlay's own
	 *  {@code 8000-bfff} region, where no block exists, which would defeat the in-place carve and
	 *  silently produce an overlay copy instead. It does not:
	 *  {@code OverlayAddressSpace.getAddress(long)} (:128-134) returns
	 *  {@code baseSpace.getAddress(offset)} whenever {@code contains(offset)} is false, and
	 *  {@code ProgramOverlayAddressSpace.contains} (:90-98) tests the overlay's <em>defined block
	 *  set</em>. So an out-of-overlay offset already arrives as {@code RAM:6c90}, while one that
	 *  really is in the overlay correctly stays there. Verified against
	 *  {@code Ghidra_12.1.2_build}; the {@code nescopytest} fixture pins the outcome end to end. */
	public static Address indexedBase(Instruction instr) {
		Long base = null;
		boolean indexed = false;
		for (Object obj : instr.getOpObjects(0)) {
			if (obj instanceof Register) {
				indexed = true;
			}
			else if (obj instanceof Address a) {
				if (base != null) {
					return null;
				}
				base = a.getOffset();
			}
			else if (obj instanceof Scalar s) {
				if (base != null) {
					return null;
				}
				base = s.getUnsignedValue();
			}
		}
		if (!indexed || base == null) {
			return null;
		}
		try {
			return instr.getMinAddress().getAddressSpace().getAddress(base);
		}
		catch (AddressOutOfBoundsException e) {
			return null;
		}
	}

	/** Where an indexed access's bytes actually land or come from, when the banking analyzer has
	 *  re-homed that access's own reference into another address space -- or null when it has not,
	 *  which is every unbanked operand and the normal case.
	 *
	 *  <p>On a banked machine the base-space block at an access's target is only the <em>home</em>
	 *  occupant of the containing window. A C64 copy loop writing to {@code $E000} targets the RAM
	 *  under the KERNAL ROM, but {@link #indexedBase} can only name {@code base:$E000}, which is
	 *  where the loader put the KERNAL block -- so carving there would shred a ROM image
	 *  (bead grm-bqs). The read side is the same mistake with the polarity flipped (bead grm-9a0):
	 *  a loop reading {@code $D000} with {@code CHAREN} cleared is copying the CHARACTER ROM, but
	 *  {@code base:$D000} is where the loader put the I/O registers, the {@code CHARIO} window's
	 *  home occupant.
	 *
	 *  <p><b>The descriptor alone cannot settle this, and does not have to.</b> Which occupant an
	 *  access reaches is bank-state-dependent in general: a C64 store to {@code $D000} hits the I/O
	 *  registers when I/O is banked in and {@code RAM_D000} when it is not. But
	 *  {@code BankAnnotationAdapter.retargetReferences} has already resolved this instruction against
	 *  the bank state live at this very site and attached a reference to the occupant the access
	 *  actually reaches -- WRITE references from {@code grm-bqs}, READ references too since the
	 *  {@code grm-5tl.9} read-modify-write split. Read that answer instead of deriving a weaker one
	 *  from the descriptor.
	 *
	 *  <p><b>The two polarities are not symmetric, and the asymmetry is the instructive part.</b>
	 *  The descriptor has an {@code on_write} key because a write's destination is
	 *  bank-state-<em>independent</em>: you cannot write to ROM, so a store to {@code $E000} reaches
	 *  {@code RAM_E000} whether the KERNAL is banked in or not, and the occupant can state that fact
	 *  statically. There is deliberately <em>no</em> {@code on_read} key, because a read goes to
	 *  whichever occupant is <em>live</em> -- so the read-side answer is bank-state-dependent by
	 *  nature and only the banking analyzer's per-instruction resolution can supply it. That is why
	 *  a static descriptor walk could never have closed the source half, and why this method is the
	 *  only route to it.
	 *
	 *  <p>Requires the banking analyzer to have run first -- {@link CopyLoopAnalyzer} orders itself
	 *  after it for exactly this reason. If it has not, no such reference exists, the caller keeps
	 *  the base-space target, and behavior is what it was before banked accesses were resolved
	 *  at all.
	 *
	 *  <p>Matched across the <em>whole accessed range</em>, not at {@code base} alone, because an
	 *  indexed access's reference is not guaranteed to land on {@code base}. With
	 *  {@link MosConstantReferenceAnalyzer} enabled it does -- that is what bead grm-phv built --
	 *  but the range match must survive its absence: the analyzer carries a user-facing
	 *  "Reference indexed operand base" option, any analyzer can be switched off entirely, and a
	 *  program analyzed by an older build of this extension keeps the references it was given. In
	 *  those cases the stock behavior applies and a {@code STA $E000,X} over an 8-byte loop yields
	 *  references to {@code $E006}/{@code $E007} rather than to {@code $E000}. Any one of them
	 *  identifies the occupant, since a single instruction accesses the whole range through one
	 *  window, so the range match is correct either way -- do not narrow it to an exact match on
	 *  {@code base}. The returned address re-homes {@code base} into that occupant's space, so the
	 *  caller gets the start of the range and not whichever index was pinned down.
	 *
	 *  <p><b>Deliberately not shared with {@code DescriptorCopyHintAnalyzer.resolveSource}</b>
	 *  (grm-9a0), which answers the same question -- "which occupant do these source bytes really
	 *  live in?" -- by preferring the memory block a descriptor directive <em>names</em> and taking
	 *  its address space. The two are kept separate because the evidence is different in kind:
	 *  there, a human-authored block name and no instruction at all; here, an instruction whose
	 *  reference the banking analyzer has already resolved against the live bank state. Converging
	 *  them would mean either inventing a fake instruction for the descriptor path or weakening this
	 *  one to a descriptor-only derivation -- and the second is impossible in principle, since a
	 *  static descriptor walk cannot settle a bank-state-dependent read (see the asymmetry above,
	 *  and {@code docs/smc-runfromelsewhere-design.md} section 8 open question 3).
	 *
	 *  @param access   the accessing instruction a copy loop is anchored on -- the {@code STA} for
	 *                  the destination, the {@code LDA} for the source
	 *  @param base     that access's base-space target, from {@link #indexedBase}
	 *  @param len      range length in bytes, bounding the range references may fall in
	 *  @param polarity which reference to believe: {@code RefType::isWrite} for a store's
	 *                  destination, {@code RefType::isRead} for a load's source
	 */
	public static Address overlayAccessTarget(Instruction access, Address base, int len,
			Predicate<RefType> polarity) {
		for (Reference ref : access.getReferencesFrom()) {
			if (!polarity.test(ref.getReferenceType())) {
				continue;
			}
			Address to = ref.getToAddress();
			if (!to.getAddressSpace().isOverlaySpace()) {
				continue;
			}
			long delta = to.getOffset() - base.getOffset();
			if (delta >= 0 && delta < len) {
				try {
					return to.getAddressSpace().getAddress(base.getOffset());
				}
				catch (AddressOutOfBoundsException e) {
					return null;
				}
			}
		}
		return null;
	}

	public static Register indexReg(Instruction instr) {
		for (Object obj : instr.getOpObjects(0)) {
			if (obj instanceof Register r) {
				return r;
			}
		}
		return null;
	}

	/** Whether {@code branch} is a conditional jump that targets {@code target}. */
	public static boolean branchTargets(Instruction branch, Address target) {
		FlowType ft = branch.getFlowType();
		if (ft == null || !ft.isJump() || !ft.isConditional()) {
			return false;
		}
		for (Address a : branch.getFlows()) {
			if (a.equals(target)) {
				return true;
			}
		}
		return false;
	}

	/** Walk back from {@code lda} for the {@code LDX/LDY #imm} that seeds index {@code idx}. */
	public static Instruction findCounterInit(Listing listing, Instruction lda, Register idx) {
		if (!isIndexRegister(idx)) {
			return null;
		}
		Instruction cur = listing.getInstructionBefore(lda.getAddress());
		for (int i = 0; i < COUNTER_LOOKBACK && cur != null; i++) {
			if (loadsConstant(cur, idx)) {
				return cur;
			}
			cur = listing.getInstructionBefore(cur.getAddress());
		}
		return null;
	}

	/** How many instructions {@link #findDominatingCounterInit} may visit before giving up. */
	static final int COUNTER_WALK_BUDGET = 96;

	private static boolean isIndexRegister(Register idx) {
		return idx.getName().equalsIgnoreCase("X") || idx.getName().equalsIgnoreCase("Y");
	}

	/**
	 * The {@code LDX/LDY #imm} that seeds {@code idx} on EVERY path into the loop, found by walking
	 * the control-flow graph backwards from the loop head {@code lda} (grm-7pp). The linear
	 * {@link #findCounterInit} only sees an init within a handful of instructions in address order;
	 * a counter loaded once at the top of a routine and consumed by several loops after a
	 * dispatch (db3's {@code LDX #$28} at e66e feeding three loops at e69e/e707/e712 across
	 * branches) is out of its reach even though the length is not in doubt.
	 *
	 * <p>Conservative by construction -- null unless every backward path reaches an immediate load
	 * of the same value without crossing anything that could change the register: any other
	 * writer of it, a call (the callee may clobber it), an entry with no known predecessor (a
	 * function entry or an unreached head: the register arrives from a caller we cannot see), a
	 * computed flow into the path, or running past {@link #COUNTER_WALK_BUDGET}. The loop's own
	 * back edge ({@code loopBranch}) is not a way in. Several distinct inits that agree on the
	 * value are fine; the lowest-addressed is returned.
	 */
	public static Instruction findDominatingCounterInit(Program program, Instruction lda, Register idx,
			Instruction loopBranch) {
		if (!isIndexRegister(idx)) {
			return null;
		}
		Listing listing = program.getListing();
		ReferenceManager refMgr = program.getReferenceManager();
		java.util.ArrayDeque<Instruction> work = new java.util.ArrayDeque<>();
		java.util.Set<Address> seen = new java.util.HashSet<>();
		Instruction best = null;
		Integer value = null;
		work.add(lda);
		seen.add(lda.getAddress());
		boolean first = true;
		while (!work.isEmpty()) {
			Instruction cur = work.poll();
			// Predecessors of cur: the fall-through source and every direct flow reference in.
			List<Instruction> preds = new ArrayList<>();
			Instruction before = listing.getInstructionBefore(cur.getAddress());
			if (before != null && cur.getAddress().equals(before.getFallThrough())) {
				preds.add(before);
			}
			for (Reference ref : refMgr.getReferencesTo(cur.getAddress())) {
				RefType type = ref.getReferenceType();
				if (type.isCall()) {
					return null; // cur is a routine entry: the register comes from a caller
				}
				if (!type.isFlow()) {
					continue;
				}
				if (type.isComputed()) {
					return null;
				}
				Instruction src = listing.getInstructionAt(ref.getFromAddress());
				if (src == null) {
					return null;
				}
				if (!preds.contains(src)) {
					preds.add(src);
				}
			}
			if (preds.isEmpty()) {
				return null; // unreached head or entry point
			}
			for (Instruction p : preds) {
				if (first && loopBranch != null && p.getAddress().equals(loopBranch.getAddress())) {
					continue; // the loop's own back edge
				}
				if (!seen.add(p.getAddress())) {
					continue;
				}
				if (loadsConstant(p, idx)) {
					Long c = PcodeShapes.constantInto(p, idx);
					Integer v = c == null ? null : (int) (c & 0xffffffffL);
					if (v == null || (value != null && !value.equals(v))) {
						return null;
					}
					value = v;
					if (best == null || p.getAddress().compareTo(best.getAddress()) < 0) {
						best = p;
					}
					continue; // this path is settled
				}
				if (PcodeShapes.writesRegister(p, idx) || p.getFlowType().isCall()) {
					return null;
				}
				if (seen.size() > COUNTER_WALK_BUDGET) {
					return null;
				}
				work.add(p);
			}
			first = false;
		}
		return best;
	}

	/** A {@code JMP}/{@code JSR} into {@code [base, base+len)} shortly after the loop, or null. */
	public static Address findJumpIntoRange(Listing listing, Instruction branch, Address base, int len) {
		if (branch == null || branch.getFallThrough() == null) {
			return null;
		}
		Address end;
		try {
			end = base.add(len - 1);
		}
		catch (AddressOutOfBoundsException e) {
			return null;
		}
		Instruction cur = listing.getInstructionAt(branch.getFallThrough());
		for (int i = 0; i < JUMP_LOOKAHEAD && cur != null; i++) {
			if (isDirectJumpOrCall(cur)) {
				Address t = MosOperands.plainAbsoluteTarget(cur);
				if (t != null && t.compareTo(base) >= 0 && t.compareTo(end) <= 0) {
					return cur.getAddress();
				}
			}
			cur = listing.getInstructionAfter(cur.getAddress());
		}
		return null;
	}

	/** A call or jump into a copy's destination range found through the reference manager:
	 *  the instruction that flows in and the address inside the range it lands on. */
	public record FlowInto(Address site, Address target) {
	}

	/**
	 * Any call or jump landing in {@code [base, base+len)} from ANYWHERE in the program, or null
	 * -- the program-wide complement of {@link #findJumpIntoRange}'s local lookahead (grm-k5m).
	 *
	 * <p>The lookahead answers the CHRGET-style shape, where the loop is immediately followed by
	 * a {@code JMP} into what it just copied. The far more common shape on real cartridges is a
	 * boot routine that copies several stubs into RAM and returns, after which the game calls
	 * them at their RAM addresses from arbitrarily far away -- Wizards &amp; Warriors copies three
	 * AxROM bank-switch routines to {@code $0300/$032d/$033d} and calls them from four different
	 * banks. Those calls are exactly the evidence the gate wants ("something jumps into the
	 * destination, so it holds code"); they are just not adjacent to the loop. Ghidra records a
	 * flow reference to the RAM target the moment the calling instruction is disassembled, whether
	 * or not anything is defined at the target, so the reference manager already holds the answer.
	 *
	 * <p>Only DIRECT flow references count: a {@code JMP}/{@code JSR} whose absolute operand IS
	 * the target, the same test the local lookahead applies. The loop's own {@code STA base,X}
	 * carries a write reference into the range and any data access into it is just that --
	 * data -- so neither is evidence of code. Neither is a computed flow: the decompiler's switch
	 * recovery plants {@code COMPUTED_JUMP} references wherever its jump-table read lands, and on
	 * megaman (grm-eyn, the a737 over-read) two of those landed inside copies of work-RAM data,
	 * which the first cut of this test then materialized -- a 3-byte {@code BRK} "function" and a
	 * 20-byte block nothing could disassemble, exactly the harm grm-1.7.6 exists to prevent. A
	 * real caller of a RAM stub is a plain {@code JSR $033d}. Sources inside
	 * {@code [excludeLo, excludeHi]} (the loop itself) are ignored. When several flows land in the
	 * range the LOWEST target is returned, so the materializer's entry point is the earliest
	 * entered byte; the returned site is the instruction that reaches that target.
	 */
	public static FlowInto findFlowIntoRange(Program program, Address base, int len, Address excludeLo,
			Address excludeHi) {
		Address end;
		try {
			end = base.add(len - 1);
		}
		catch (AddressOutOfBoundsException e) {
			return null;
		}
		ReferenceManager refMgr = program.getReferenceManager();
		Listing listing = program.getListing();
		AddressIterator targets =
			refMgr.getReferenceDestinationIterator(new AddressSet(base, end), true);
		while (targets.hasNext()) {
			Address target = targets.next();
			for (Reference ref : refMgr.getReferencesTo(target)) {
				RefType type = ref.getReferenceType();
				if (!(type.isCall() || type.isJump()) || type.isComputed()) {
					continue;
				}
				Address from = ref.getFromAddress();
				if (from.compareTo(excludeLo) >= 0 && from.compareTo(excludeHi) <= 0) {
					continue;
				}
				Instruction site = listing.getInstructionAt(from);
				if (site == null) {
					continue;
				}
				if (!isDirectJumpOrCall(site) ||
					!target.equals(MosOperands.plainAbsoluteTarget(site))) {
					continue;
				}
				return new FlowInto(from, target);
			}
		}
		return null;
	}

	/** The inclusive range {@code [lo, hi]} (both in {@code 0..$FF}, {@code lo <= hi}) an index
	 *  register provably stays within at an indexed access -- {@link #countedLoopIndexRange}. */
	public record IndexRange(int lo, int hi) {

		boolean contains(int v) {
			return v >= lo && v <= hi;
		}
	}

	/** How many instructions a counted loop's body may span, head to back edge inclusive. The
	 *  idioms this models (clear a table, copy a few bytes) are tight; a longer body is declined. */
	static final int COUNTED_LOOP_MAX_BODY = 32;

	/**
	 * The range index register {@code R} (X or Y) provably holds at {@code access} when the access
	 * sits in a COUNTED LOOP (bead grm-mej.15), or {@code null} when that cannot be shown. The
	 * shapes, with {@code n} the counter's value on entry to the loop head {@code L}:
	 * <pre>
	 *   LDX #n / L: ... access ... / DEX / BPL L           X in [0, n]
	 *   LDX #n / L: ... access ... / DEX / BNE L           X in [1, n]    (n = 0: all 256)
	 *   LDX #n / L: ... access ... / INX / BNE L           X in [n, $FF]
	 *   LDX #n / L: ... access ... / INX / CPX #m / BNE L  X in [n, m-1]  (DEX / CPX #m: [m+1, n])
	 *   LDX #n / L: ... access ... / INX / BPL L           X in [n, $7F]  (n &gt;= $80: just n)
	 * </pre>
	 * and the same with Y. A range that would wrap past {@code $FF}/{@code $00} declines rather
	 * than splitting in two.
	 * <p>
	 * <b>What makes it sound.</b> The loop is the contiguous fall-through run from {@code L} to
	 * the backward conditional branch {@code B} that targets it, at most
	 * {@link #COUNTED_LOOP_MAX_BODY} instructions, containing {@code access}, and:
	 * <ul>
	 * <li>no call anywhere in it (a callee may change {@code R});</li>
	 * <li>exactly ONE instruction writes {@code R} -- the step ({@code DEX/DEY/INX/INY}) -- and it
	 * comes after {@code access}, immediately before {@code B} or before a {@code CP<R> #m} that
	 * is, so the flags {@code B} tests are the step's (or the compare's);</li>
	 * <li>the only flow INTO the run is {@code B}'s back edge to {@code L} plus {@code L}'s
	 * fall-through predecessor {@code P}: no reference reaches any other body instruction, and
	 * every flow reference to {@code L} comes from {@code B}. Forward branches OUT are exits and
	 * only ever cut the sequence of values short, so they are allowed;</li>
	 * <li>{@code n} is provable: {@code P} is {@code LD<R> #n}, or {@code P} does not write
	 * {@code R} and {@code valueBefore} proves {@code R}'s value on entry to {@code P}.</li>
	 * </ul>
	 * Then every iteration sees {@code R} = {@code n}, {@code n+d}, ... in order, stopping where
	 * the branch first falls through, which is the range above. "Writes {@code R}" is
	 * {@link PcodeConstantSemantics#writes}: whether the instruction's p-code writes it.
	 *
	 * @param valueBefore {@code R}'s provable constant on entry to an instruction, or null
	 */
	static IndexRange countedLoopIndexRange(Program program, Instruction access,
			Function<Instruction, Integer> valueBefore) {
		Register idx = indexReg(access);
		if (idx == null) {
			return null;
		}
		String rn = idx.getName().toUpperCase(Locale.ROOT);
		if (!rn.equals("X") && !rn.equals("Y")) {
			return null;
		}
		return countedLoopRange(program, access, rn.charAt(0), valueBefore);
	}

	/**
	 * {@link #countedLoopIndexRange} for a NAMED counter register rather than {@code access}'s
	 * index register (bead grm-mej.29): the range {@code reg} (X or Y) provably holds on entry
	 * to {@code access}, same shapes and same soundness conditions. megaman3's {@code ff49}
	 * ({@code LDX #0 / L: STX $8000 / ... / INX / CPX #6 / BNE L}) is the case: the counter is
	 * the STORED value, not an index.
	 */
	static IndexRange countedLoopRange(Program program, Instruction access, char reg,
			Function<Instruction, Integer> valueBefore) {
		CountedLoop loop = countedLoop(program, access, reg, valueBefore);
		return loop == null ? null : loop.range();
	}

	/** A counted loop's head {@code L} and the range its counter holds at every body instruction
	 *  before the step -- {@link #countedLoop}. */
	public record CountedLoop(Address head, IndexRange range) {
	}

	/**
	 * {@link #countedLoopRange} keeping the loop HEAD (bead grm-ml6q): the one join in the body,
	 * where the counter's value is the range's on every iteration. A caller that pins the counter
	 * there (a {@link RegisterEnv} entry stop) can evaluate a body instruction once per value.
	 */
	public static CountedLoop countedLoop(Program program, Instruction access, char reg,
			Function<Instruction, Integer> valueBefore) {
		String rn = String.valueOf(Character.toUpperCase(reg));
		if (!rn.equals("X") && !rn.equals("Y")) {
			return null;
		}
		ConstantSemantics.Loc loc = ConstantSemantics.Loc.ofRegister(rn.charAt(0));
		Listing listing = program.getListing();
		Address accessAddr = access.getMinAddress();

		// Forward from the access to the back edge B: a conditional jump to some L <= access.
		Instruction b = null;
		Address head = null;
		Instruction cur = access;
		for (int i = 0; i < COUNTED_LOOP_MAX_BODY; i++) {
			FlowType ft = cur.getFlowType();
			if (ft.isCall()) {
				return null;
			}
			if (ft.isJump() && ft.isConditional()) {
				for (Address t : cur.getFlows()) {
					if (t.getAddressSpace().equals(accessAddr.getAddressSpace()) &&
						t.compareTo(accessAddr) <= 0) {
						b = cur;
						head = t;
					}
				}
				if (b != null) {
					break;
				}
			}
			cur = fallThroughInstruction(listing, cur);
			if (cur == null) {
				return null;
			}
		}
		if (b == null) {
			return null;
		}

		// The body L..B, contiguous by fall-through.
		List<Instruction> body = new ArrayList<>();
		cur = listing.getInstructionAt(head);
		while (cur != null && body.size() < COUNTED_LOOP_MAX_BODY) {
			body.add(cur);
			if (cur.equals(b)) {
				break;
			}
			cur = fallThroughInstruction(listing, cur);
		}
		if (body.isEmpty() || !body.get(body.size() - 1).equals(b) || !body.contains(access)) {
			return null;
		}
		ReferenceManager refs = program.getReferenceManager();
		Address bAddr = b.getMinAddress();
		Instruction writer = null;
		for (int i = 0; i < body.size(); i++) {
			Instruction in = body.get(i);
			if (in.getFlowType().isCall()) {
				return null;
			}
			for (Reference ref : refs.getReferencesTo(in.getMinAddress())) {
				if (ref.getReferenceType().isFlow() &&
					!(i == 0 && ref.getFromAddress().equals(bAddr))) {
					return null; // a second way into the body
				}
			}
			if (PcodeConstantSemantics.INSTANCE.writes(in, loc)) {
				if (writer != null) {
					return null;
				}
				writer = in;
			}
		}
		if (writer == null) {
			return null; // loop-invariant index: not a counted loop
		}

		// The step and the optional compare, in the last slots before B.
		int stepAt = body.size() - 2;
		Integer compareTo = null;
		if (stepAt > 0 && MosOperands.comparesRegister(body.get(stepAt), rn.charAt(0)) &&
			MosOperands.isImmediateOperand(body.get(stepAt))) {
			compareTo = MosOperands.immediateOperandValue(body.get(stepAt));
			if (compareTo == null) {
				return null;
			}
			stepAt--;
		}
		if (stepAt < 0 || !body.get(stepAt).equals(writer) || body.indexOf(access) >= stepAt) {
			return null;
		}
		int d;
		if (MosOperands.incrementsBy(writer, rn.charAt(0), -1)) {
			d = -1;
		}
		else if (MosOperands.incrementsBy(writer, rn.charAt(0), +1)) {
			d = +1;
		}
		else {
			return null;
		}

		// n: R's value on entry to L along its fall-through predecessor.
		Instruction p = listing.getInstructionBefore(head);
		if (p == null || !FlowEdges.fallsInto(p, head) || p.getFlowType().isCall()) {
			return null;
		}
		Integer n;
		if (MosOperands.isImmediateLoadInto(p, rn.charAt(0))) {
			n = MosOperands.immediateOperandValue(p);
		}
		else if (PcodeConstantSemantics.INSTANCE.writes(p, loc)) {
			return null;
		}
		else {
			n = valueBefore.apply(p);
		}
		if (n == null) {
			return null;
		}
		n &= 0xFF;

		if (MosOperands.isBpl(b) && compareTo == null) {
			if (d < 0) {
				return new CountedLoop(head, new IndexRange(0, n));
			}
			return new CountedLoop(head, n <= 0x7F ? new IndexRange(n, 0x7F) : new IndexRange(n, n));
		}
		if (!MosOperands.isBne(b)) {
			return null;
		}
		// BNE: the body sees n, n+d, ..., and the loop exits when the STEPPED value equals t.
		int t = compareTo == null ? 0 : compareTo & 0xFF;
		int k = ((t - d - n) * d) & 0xFF; // iterations after the first
		if (k == 0xFF) {
			return new CountedLoop(head, new IndexRange(0, 0xFF)); // all 256 values (DEX / BNE entered at 0)
		}
		int lo = d > 0 ? n : n - k;
		int hi = d > 0 ? n + k : n;
		if (lo < 0 || hi > 0xFF) {
			return null; // the sequence wraps: two ranges, not modeled
		}
		return new CountedLoop(head, new IndexRange(lo, hi));
	}

	/** The instruction {@code instr} falls through to, or null when it has no fall-through. */
	private static Instruction fallThroughInstruction(Listing listing, Instruction instr) {
		Address ft = instr.getFallThrough();
		return ft == null ? null : listing.getInstructionAt(ft);
	}
}
