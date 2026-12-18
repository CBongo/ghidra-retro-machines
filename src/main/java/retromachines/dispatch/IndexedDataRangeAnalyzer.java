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
package retromachines.dispatch;

import java.util.ArrayList;
import java.util.List;

import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.data.ArrayDataType;
import ghidra.program.model.data.ByteDataType;
import ghidra.program.model.lang.Processor;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.lang.RegisterValue;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.OffsetReference;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.Msg;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

import retromachines.support.AnalyzerGates;
import retromachines.support.AnalyzerLog;
import retromachines.dataflow.CpuRegs;
import retromachines.descriptor.DescriptorHints;
import retromachines.dataflow.IndexGuardRecovery;
import retromachines.dataflow.IndexLoopRange;
import retromachines.dataflow.IndexWidth;
import retromachines.dataflow.PcodeShapes;
import retromachines.w65816.W65816DataBankAnalyzer;
/**
 * grm-9nxj.41.3: acts on the PROVEN live index range {@code [lo, hi]} of a register-indexed
 * absolute data read ({@code LDA/CMP/ADC.. base,X} or {@code base,Y}) into ROM. Owner ruling
 * 2026-11-25 after the survey beads grm-9nxj.41.1/.2: the evidence is exactly one of
 * <ul>
 * <li><b>G</b>, a {@code CMP #imm / BCC|BCS} guard ({@link IndexGuardRecovery#guardedIndexedLoad}),
 * used only when it gives BOTH ends (a guard that only says {@code reg >= imm} bounds nothing
 * above);</li>
 * <li><b>L</b>, the strong loop proof ({@link IndexLoopRange}): an immediate init, a closing
 * branch on the index register, restores and register-preserving callees allowed.</li>
 * </ul>
 * and nothing else. In particular "the base lands on code" is never evidence (grm-c9d.8), and
 * neither is the same-index family tiling of {@link SplitDispatchTableAnalyzer}. When G and L both
 * prove a range and they differ, the site is declined.
 *
 * <p>At a proven site (operand {@code B}, register range {@code lo..hi}, reads at
 * {@code B+lo .. B+hi}), and only when that span lies in one initialized, non-volatile,
 * non-writable memory block:
 * <ol>
 * <li>{@code lo > 0}: the operand's primary memory reference becomes an {@link OffsetReference}
 * whose BASE is the table start {@code B+lo} and whose offset is {@code -lo}. Verified against
 * Ghidra 12.2: an offset reference is stored by its "to" address {@code = base + offset}, which
 * is still {@code B}, the operand's own value, so analyses reading {@code getToAddress()} see
 * what they saw before; only {@code getBaseAddress()} names the table start. The old plain
 * reference at {@code B} is the one replaced (same from/to/operand, so none is left behind and
 * it stays primary). NOTE: the stock listing does NOT render {@code table-lo} for these
 * operands: {@code CodeUnitFormat} marks up a 6502 {@code abs,X} operand (a {@code Scalar} in a
 * three-element operand list) with the label of the "to" address, and only an offset reference
 * met through an {@code Address} operand or the extended markup goes through
 * {@code getOffsetReferenceRepresentation}.</li>
 * <li>stride 1 only: a byte array over {@code [B+lo, B+hi+1)}, when every byte there is undefined
 * (no instruction, no defined data); anything else skips the sizing and clears nothing. Proven
 * ranges that overlap are merged into one array, and an array already covering the range is left
 * alone.</li>
 * </ol>
 * A doubled index ({@code ASL A / TAX}, register step 2) keeps the reference move but is never
 * sized: it reads every other byte of a word table, whose extent a byte count would misstate.
 *
 * <p><b>Lowest index only (grm-9nxj.41.5, owner ruling 2026-11-29)</b>: a {@code DEX/DEY + BNE}
 * countdown whose init is NOT an immediate cannot give the top of the range, but when the init is
 * nonzero its LOWEST index is exactly 1 (the last pass reads 1 before the branch exits on 0). That
 * is accepted as evidence ({@code loopLo}) for the reference re-anchor ONLY (offset reference on
 * {@code B+lo}); it NEVER sizes an array. The init must be proven nonzero by a forward VALUE-SET
 * evaluation of the one path into the loop ({@link IndexLoopRange}, grm-9nxj.41.6): the register
 * chain back to a load or immediate (through {@code TAX/TXA/TAY/TYA} copies and {@code AND #imm}),
 * the possible values of the root pushed forward, and every {@code BEQ}/{@code BNE}/{@code BMI}/
 * {@code BPL} on the flags of the register they describe filtering the set by the edge taken. A
 * root load from a cell the game descriptor bounds ({@code cell_values}, a per-game hint keyed per
 * RAM cell, {@link DescriptorHints#CELL_VALUES_PROPERTY}) starts as the hinted set (byte loads
 * only; the hint is a claim, applied as stated), any other load as every value. A join, a call, a
 * rewrite of the flags or a set that still holds 0 declines. Same code path on the 6502 family and the 65816.
 *
 * <p><b>Scope</b>: the 6502 family (6502, 6510, undocumented variants), always 8-bit, and the
 * 65816 at either index width (grm-9nxj.41.7). The proofs model an index register of {@code w}
 * bits with wrap mod {@code 2^w}: {@code w = 8} where the X flag is set ({@code ctx_XF = 1}, the
 * registers are {@code XLow}/{@code YLow}), {@code w = 16} where it is clear (the registers are
 * {@code X}/{@code Y}, immediates are two bytes, {@code INX}/{@code DEX} wrap mod 65536, a sign
 * test reads bit 15). The read AND every instruction a proof relies on (guard path, loop body, init
 * chain) must be decoded with ONE index width ({@link IndexWidth#matches}); a mix is declined and
 * counted ({@code declined[widthMixed=N]}), and a read whose X flag is unknown
 * ({@code declined[width=N]}) claims nothing. 65816 traps handled: {@code TAX}/{@code TAY} with
 * X = 0 copy the whole {@code C}, so an 8-bit accumulator guard, mask or constant (M = 1) does not
 * bound a 16-bit index (the copy source is {@code C}, not {@code A}, and the proofs decline);
 * {@code TXA} with M = 1 copies one byte; an {@code abs,X} read can cross from {@code DBR:$FFFF}
 * into the next bank, which the "start and last in one initialized ROM block" check bounds on the
 * 24-bit address; and a sized array is capped at {@link #MAX_ARRAY_BYTES} bytes
 * ({@code arraysSkipped[cap=N]}). The base is the operand's
 * existing data reference ({@link W65816DataBankAnalyzer}'s, whose low 16 bits must equal the
 * operand), which this analyzer's {@code LOW_PRIORITY} runs after. The SPC700 has different
 * mnemonics and operand shapes.
 *
 * <p><b>Priority</b>: {@code LOW_PRIORITY}, after every disassembly- and reference-producing
 * analyzer. This analyzer only ever adds data over bytes that are still undefined, so running
 * early could let a (correct) array win a race against code discovery that would later have
 * turned those bytes into instructions; running last means everything reachable has been
 * disassembled first and the array never competes with code.
 */
public class IndexedDataRangeAnalyzer extends AbstractAnalyzer {

	/** The longest byte table this analyzer lays (grm-9nxj.41.7: a 16-bit range can span a bank). */
	static final int MAX_ARRAY_BYTES = 4096;

	private static final String NAME = "Retro Indexed Data Range";
	private static final String DESCRIPTION =
		"Proves the live index range of an abs,X / abs,Y data read (a CMP/BCC guard or a counted " +
			"loop; 6502 family and 65816, 8- or 16-bit index), anchors the operand's reference on the " +
			"table start (table-N) and sizes the byte table; a countdown from a value-set-proven " +
			"nonzero init only re-anchors (grm-9nxj.41.3, grm-9nxj.41.5, grm-9nxj.41.6, grm-9nxj.41.7).";

	public IndexedDataRangeAnalyzer() {
		super(NAME, DESCRIPTION, AnalyzerType.INSTRUCTION_ANALYZER);
		setPriority(AnalysisPriority.LOW_PRIORITY);
		setDefaultEnablement(true);
		setSupportsOneTimeAnalysis();
	}

	@Override
	public boolean canAnalyze(Program program) {
		if (IndexWidth.is65816(program.getLanguage())) {
			return true; // not is8BitPcode: the 65816's default space is 24-bit
		}
		if (!AnalyzerGates.is8BitPcode(program)) {
			return false;
		}
		Processor processor = program.getLanguage().getProcessor();
		return processor != null &&
			("6502".equals(processor.toString()) || "6510".equals(processor.toString()));
	}

	/** One proven read: the span {@code [start, last]} it can reach and how it was proven. */
	record Proven(Instruction instr, Reference ref, int lo, int step, Address start, Address last,
			String evidence, boolean lowerOnly, boolean ram) {}

	/** What happened to the sites of one run, for the log line (and tests). */
	static final class Counts {
		int sites;
		int proven;
		/** grm-9nxj.41.9: ranges proven inside uninitialized/writable RAM: re-anchored only, never typed. */
		int provenRam;
		int byGuard;
		int byLoop;
		int byLoopLo;
		/** grm-9nxj.41.10: G and L differed and their intersection was used. */
		int byBoth;
		int refsMoved;
		int arraysCreated;
		int declinedDisagree;
		int declinedBlock;
		/** grm-9nxj.41.9 diagnostics: why declinedBlock declined, and refNone split by DBR stamped (NES: unknown). */
		int blkOverflow;
		int blkNoBlock;
		int blkCross;
		int blkVolatile;
		int noneDbrKnown;
		int noneDbrUnknown;
		int declinedRef;
		/** grm-9nxj.41.9: why {@link #declinedRef} declined: no ref / several / not primary DATA / user / low 16 bits differ. */
		int refNone;
		int refMulti;
		int refNotData;
		int refUser;
		int refBank;
		int declinedStride;
		int declinedWidth;
		int declinedWidthMixed;
		int arraysSkippedCovered;
		int arraysSkippedCap;
		int arraysSkippedOverlap;

		@Override
		public String toString() {
			return "sites=" + sites + " proven=" + proven + " provenRam=" + provenRam + " (guard " + byGuard + ", loop " +
				byLoop + ", loopLo " + byLoopLo + ", both " + byBoth + ") refsMoved="+ refsMoved + " arrays=" + arraysCreated +
				" declined[disagree=" + declinedDisagree + " block=" + declinedBlock + "[overflow=" + blkOverflow + " noBlock=" + blkNoBlock + " cross=" + blkCross + " volatile=" + blkVolatile + "] ref=" +
				declinedRef + "[none=" + refNone + "(dbrKnown=" + noneDbrKnown + " dbrUnknown=" + noneDbrUnknown + ") multi=" + refMulti + " notData=" + refNotData + " user=" + refUser + " bank=" + refBank + "] stride=" + declinedStride + " width=" + declinedWidth + " widthMixed=" + declinedWidthMixed +
				"] arraysSkipped[covered=" + arraysSkippedCovered + " overlap=" + arraysSkippedOverlap +
				" cap=" + arraysSkippedCap + "]";
		}
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
			throws CancelledException {
		Counts counts = analyze(program, set, monitor);
		if (counts.sites > 0) {
			AnalyzerLog.info(this, counts.toString());
		}
		return true;
	}

	/** The analysis proper, separate from the analyzer plumbing so tests can read the counts. */
	static Counts analyze(Program program, AddressSetView set, TaskMonitor monitor)
			throws CancelledException {
		Counts counts = new Counts();
		List<Proven> proven = new ArrayList<>();
		for (Instruction instr : program.getListing().getInstructions(set, true)) {
			monitor.checkCancelled();
			Proven p = prove(program, instr, counts);
			if (p != null) {
				proven.add(p);
			}
		}
		for (Proven p : proven) {
			if (p.lo() > 0 && moveReference(program, p)) {
				counts.refsMoved++;
			}
		}
		sizeArrays(program, proven, counts);
		return counts;
	}

	// ------------------------------------------------------------------ evidence

	/** The {@code abs,X}/{@code abs,Y} read shape: one X/Y register, one scalar, 3 bytes. */
	private static Register indexRegister(Instruction instr, long[] baseOut) {
		if (instr.getLength() != 3 || !instr.getFlowType().isFallthrough()) {
			return null;
		}
		Register index = null;
		int indexes = 0;
		int scalars = 0;
		// the 6502 puts base and index in one operand, the 65816 in two ("$9000" and "X")
		for (int op = 0; op < instr.getNumOperands(); op++) {
			for (Object o : instr.getOpObjects(op)) {
				if (o instanceof Register r &&
					(r.getName().equals("X") || r.getName().equals("Y"))) {
					index = r;
					indexes++;
				}
				else if (o instanceof Scalar sc) {
					baseOut[0] = sc.getUnsignedValue();
					scalars++;
				}
			}
		}
		if (indexes == 0 && scalars == 1) {
			char letter = IndexWidth.indexLetter(instr);
			if (letter != 0) {
				CpuRegs regs = CpuRegs.of(instr.getProgram().getLanguage());
				return letter == 'X' ? regs.xIndex() : regs.yIndex();
			}
		}
		return indexes == 1 && scalars == 1 ? index : null;
	}

	/** Diagnostic only (grm-9nxj.41.9): is a DBR value stamped at the instruction? False without a DBR register. */
	private static boolean dbrKnownAt(Program program, Instruction instr) {
		Register dbr = program.getRegister("DBR");
		if (dbr == null) {
			return false;
		}
		RegisterValue rv = program.getProgramContext().getRegisterValue(dbr, instr.getMinAddress());
		return rv != null && rv.hasValue();
	}

	private static final boolean LOG_SITES = "1".equals(System.getenv("GRM_IDR_SITES"));

	/** Diagnostic only: one line per declined site when GRM_IDR_SITES=1. */
	private static void site(Instruction instr, String bucket, Reference ref, MemoryBlock b1,
			MemoryBlock b2, int[] range) {
		if (!LOG_SITES) {
			return;
		}
		Program program = instr.getProgram();
		Register dbr = program.getRegister("DBR");
		RegisterValue rv = dbr == null ? null
				: program.getProgramContext().getRegisterValue(dbr, instr.getMinAddress());
		Msg.info(IndexedDataRangeAnalyzer.class, "IDRSITE " + instr.getMinAddress() + " " + bucket + " | " + instr + " | ref=" +
			(ref == null ? "-" : ref.getToAddress().toString()) + " dbr=" +
			(rv != null && rv.hasValue() ? Long.toHexString(rv.getUnsignedValue().longValue()) : "?") +
			" b1=" + blockDesc(b1) + " b2=" + blockDesc(b2) + " range=" +
			(range == null ? "-" : "[" + range[0] + "," + range[1] + "/" + range[2] + "]"));
	}

	private static String blockDesc(MemoryBlock b) {
		return b == null ? "-" : b.getName() + (b.isWrite() ? "W" : "") + (b.isInitialized() ? "" : "U") +
			(b.isVolatile() ? "V" : "");
	}

	private static Proven prove(Program program, Instruction instr, Counts counts) {
		long[] base = new long[1];
		Register index = indexRegister(instr, base);
		if (index == null || PcodeShapes.dataAccess(instr) != PcodeShapes.DATA_READ ||
			PcodeShapes.writesMemory(instr)) {
			return null;
		}
		counts.sites++;
		// grm-9nxj.41.7: the proofs run at the read's own index width (8, or 16 on the 65816 with
		// X = 0); a read whose X flag is unknown claims nothing
		final int bits = IndexWidth.bits(instr);
		if (bits == 0) {
			counts.declinedWidth++;
			return null;
		}
		final int mask = (1 << bits) - 1;
		// the operand's one memory reference: it is what we re-anchor, and where B really is
		Reference ref = null;
		for (Reference r : instr.getReferencesFrom()) {
			if (!r.isMemoryReference() || r.getOperandIndex() != 0) {
				continue;
			}
			if (ref != null) {
				ref = null; // several memory references on the operand: not the simple shape
				counts.declinedRef++;
				counts.refMulti++;
				return null;
			}
			ref = r;
		}
		if (ref == null || !ref.isPrimary() || !ref.getReferenceType().isData() ||
			ref instanceof OffsetReference || ref.getSource() == SourceType.USER_DEFINED ||
			(ref.getToAddress().getOffset() & 0xffff) != base[0]) {
			if (!(ref instanceof OffsetReference)) {
				counts.declinedRef++;
				if (ref == null) {
					counts.refNone++;
					boolean dbrKnown = dbrKnownAt(program, instr);
					if (dbrKnown) {
						counts.noneDbrKnown++;
					}
					else {
						counts.noneDbrUnknown++;
					}
					site(instr, "none/" + (dbrKnown ? "dbrKnown" : "dbrUnknown"), null, null, null, null);
				}
				else if (!ref.isPrimary() || !ref.getReferenceType().isData()) {
					counts.refNotData++;
				}
				else if (ref.getSource() == SourceType.USER_DEFINED) {
					counts.refUser++;
				}
				else {
					counts.refBank++;
					site(instr, "bank", ref, null, null, null);
				}
			}
			return null;
		}
		// G: a guard that bounds BOTH ends
		int[] g = null;
		IndexGuardRecovery.LoadGuard guard = IndexGuardRecovery.guardedIndexedLoad(program, instr, true);
		if (guard != null && guard.base() == base[0] && guard.range().hi() < mask &&
			guard.range().lo() <= guard.range().hi()) {
			g = new int[] { guard.range().lo(), guard.range().hi(), guard.range().step() };
		}
		// L: the strong loop proof
		int[] l = null;
		IndexLoopRange.Outcome loop = IndexLoopRange.prove(program, instr, index);
		if (loop.proof() != null) {
			l = new int[] { loop.proof().lo(), loop.proof().hi(), loop.proof().step() };
		}
		if (g == null && l == null) {
			if ("widthMixed".equals(loop.declined())) {
				counts.declinedWidthMixed++;
			}
			// grm-9nxj.41.5: only the lowest index is proven (countdown from a locally guarded
			// nonzero init): re-anchor the reference, never size
			Integer loOnly = loop.loOnly();
			if (loOnly == null) {
				return null;
			}
			return lowOnly(instr, ref, loOnly, counts);
		}
		if (g != null && loop.loOnly() != null && g[0] != loop.loOnly()) {
			counts.declinedDisagree++;
			return null;
		}
		int[] r = g != null ? g : l;
		boolean both = false;
		if (g != null && l != null && !java.util.Arrays.equals(g, l)) {
			// grm-9nxj.41.10: G and L are each sound supersets of the indices read, so the read
			// takes only indices both allow; decline only when the lattices cannot be combined
			r = intersect(g, l);
			if (r == null) {
				counts.declinedDisagree++;
				return null;
			}
			both = true;
		}
		if (r[2] != 1 && r[2] != 2) {
			counts.declinedStride++;
			return null;
		}
		Address to = ref.getToAddress();
		Address start;
		Address last;
		try {
			start = to.addNoWrap(r[0]);
			last = to.addNoWrap(r[1]);
		}
		catch (ghidra.program.model.address.AddressOverflowException e) {
			counts.declinedBlock++;
			counts.blkOverflow++;
			site(instr, "block/overflow", ref, null, null, r);
			return null;
		}
		MemoryBlock block = program.getMemory().getBlock(start);
		MemoryBlock lastBlock = program.getMemory().getBlock(last);
		if (block == null || !block.equals(lastBlock) || block.isVolatile()) {
			counts.declinedBlock++;
			String why;
			if (block == null) {
				counts.blkNoBlock++;
				why = "noBlock";
			}
			else if (!block.equals(lastBlock)) {
				counts.blkCross++;
				why = "cross";
			}
			else {
				counts.blkVolatile++;
				why = "volatile";
			}
			site(instr, "block/" + why, ref, block, lastBlock, r);
			return null;
		}
		if (isRam(block)) {
			// grm-9nxj.41.9: a per-slot RAM array. The range is real, so the reference may
			// be re-anchored, but RAM is never typed, sized or labelled
			counts.provenRam++;
			return new Proven(instr, ref, r[0], r[2], start, last, "ram", false, true);
		}
		counts.proven++;
		String evidence;
		if (both) {
			counts.byBoth++;
			evidence = "guard+loop";
		}
		else if (g != null) {
			counts.byGuard++;
			evidence = "guard";
		}
		else {
			counts.byLoop++;
			evidence = "loop";
		}
		return new Proven(instr, ref, r[0], r[2], start, last, evidence, false, false);
	}

	/**
	 * The indices two sound range proofs {@code {lo, hi, step}} both allow, as one range, or null
	 * when it is empty or the two lattices do not combine into one (both steps above 1 and
	 * unequal, or equal steps out of phase). A single surviving index gets step 1.
	 */
	static int[] intersect(int[] a, int[] b) {
		final int step;
		final int phase;
		if (a[2] == 1) {
			step = b[2];
			phase = b[0];
		}
		else if (b[2] == 1 || (a[2] == b[2] && Math.floorMod(a[0] - b[0], a[2]) == 0)) {
			step = a[2];
			phase = a[0];
		}
		else {
			return null;
		}
		// phase is one of the two lows, so it is <= the larger low
		int lo = Math.max(a[0], b[0]);
		int hi = Math.min(a[1], b[1]);
		lo = phase + Math.ceilDiv(lo - phase, step) * step;
		if (hi < lo) {
			return null;
		}
		hi = phase + Math.floorDiv(hi - phase, step) * step;
		return new int[] { lo, hi, lo == hi ? 1 : step };
	}

	/** Uninitialized or writable memory (not volatile, checked by the caller): a RAM array. */
	private static boolean isRam(MemoryBlock block) {
		return !block.isInitialized() || block.isWrite();
	}

	/** The lowest-index-only proof: the table start {@code B+lo} must lie in one ROM block. */
	private static Proven lowOnly(Instruction instr, Reference ref, int lo, Counts counts) {
		Program program = instr.getProgram();
		Address start;
		try {
			start = ref.getToAddress().addNoWrap(lo);
		}
		catch (ghidra.program.model.address.AddressOverflowException e) {
			counts.declinedBlock++;
			counts.blkOverflow++;
			site(instr, "block/overflowLo", ref, null, null, new int[] { lo, lo, 1 });
			return null;
		}
		MemoryBlock block = program.getMemory().getBlock(start);
		if (block == null || block.isVolatile()) {
			counts.declinedBlock++;
			String why;
			if (block == null) {
				counts.blkNoBlock++;
				why = "noBlock";
			}
			else {
				counts.blkVolatile++;
				why = "volatile";
			}
			site(instr, "block/" + why + "Lo", ref, block, null, new int[] { lo, lo, 1 });
			return null;
		}
		if (isRam(block)) {
			counts.provenRam++;
			return new Proven(instr, ref, lo, 1, start, start, "ram", true, true);
		}
		counts.proven++;
		counts.byLoopLo++;
		return new Proven(instr, ref, lo, 1, start, start, "loopLo", true, false);
	}

	// ------------------------------------------------------------------ actions

	/**
	 * Replaces the operand's plain reference to {@code B} with an offset reference based on the
	 * table start: base {@code B+lo}, offset {@code -lo}, so "to" stays {@code B}.
	 */
	private static boolean moveReference(Program program, Proven p) {
		Reference old = p.ref();
		try {
			program.getReferenceManager()
					.addOffsetMemReference(old.getFromAddress(), p.start(), true, -p.lo(),
						old.getReferenceType(), SourceType.ANALYSIS, old.getOperandIndex());
			return true;
		}
		catch (RuntimeException e) {
			return false;
		}
	}

	/** Byte arrays over the merged stride-1 spans whose bytes are all undefined. */
	private static void sizeArrays(Program program, List<Proven> proven, Counts counts) {
		List<Address[]> spans = new ArrayList<>();
		for (Proven p : proven) {
			if (p.step() != 1 || p.lowerOnly() || p.ram()) {
				continue;
			}
			Address s = p.start();
			Address e = p.last();
			boolean merged = false;
			for (Address[] sp : spans) {
				if (sp[0].getAddressSpace().equals(s.getAddressSpace()) &&
					s.compareTo(sp[1]) <= 0 && e.compareTo(sp[0]) >= 0) {
					sp[0] = s.compareTo(sp[0]) < 0 ? s : sp[0];
					sp[1] = e.compareTo(sp[1]) > 0 ? e : sp[1];
					merged = true;
					break;
				}
			}
			if (!merged) {
				spans.add(new Address[] { s, e });
			}
		}
		// a merge can make two earlier spans overlap: repeat until stable
		boolean again = true;
		while (again) {
			again = false;
			for (int i = 0; i < spans.size() && !again; i++) {
				for (int j = i + 1; j < spans.size() && !again; j++) {
					Address[] a = spans.get(i);
					Address[] b = spans.get(j);
					if (a[0].getAddressSpace().equals(b[0].getAddressSpace()) &&
						a[0].compareTo(b[1]) <= 0 && b[0].compareTo(a[1]) <= 0) {
						a[0] = a[0].compareTo(b[0]) < 0 ? a[0] : b[0];
						a[1] = a[1].compareTo(b[1]) > 0 ? a[1] : b[1];
						spans.remove(j);
						again = true;
					}
				}
			}
		}
		Listing listing = program.getListing();
		for (Address[] sp : spans) {
			long len = sp[1].subtract(sp[0]) + 1;
			if (len < 2) {
				continue;
			}
			if (len > MAX_ARRAY_BYTES) {
				counts.arraysSkippedCap++; // a 16-bit range can be huge: never lay a table that long
				continue;
			}
			Data covering = listing.getDefinedDataContaining(sp[0]);
			if (covering != null && covering.getMinAddress().compareTo(sp[0]) <= 0 &&
				covering.getMaxAddress().compareTo(sp[1]) >= 0) {
				counts.arraysSkippedCovered++;
				continue;
			}
			if (!listing.isUndefined(sp[0], sp[1])) {
				counts.arraysSkippedOverlap++;
				continue;
			}
			try {
				CodeUnit cu = listing.createData(sp[0],
					new ArrayDataType(ByteDataType.dataType, (int) len, 1));
				if (cu != null) {
					counts.arraysCreated++;
				}
			}
			catch (ghidra.program.model.util.CodeUnitInsertionException | RuntimeException e) {
				counts.arraysSkippedOverlap++;
			}
		}
	}
}
