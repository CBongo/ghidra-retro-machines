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
import java.util.ArrayDeque;
import java.util.Collection;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;
import java.util.Set;
import java.util.function.IntFunction;

import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.FlowType;
import ghidra.program.model.symbol.Reference;

import retromachines.dataflow.CpuRegs;
import retromachines.flow.EntryReferences;
import retromachines.dataflow.IndexGuard;
import retromachines.dataflow.IndexGuardRecovery;
import retromachines.flow.MosOperands;
import retromachines.dataflow.PcodeShapes;
import retromachines.w65816.dispatch.W65816JumpTables;
import retromachines.w65816.dispatch.W65816RtsTrick;
/**
 * Pure(ish) logic for grm-gipk.7: the 6502 "RTS trick". The dispatcher pushes a target MINUS ONE
 * as two bytes and {@code RTS}es into it, so the {@code RTS} is a computed jump. On the 6502 stock
 * Ghidra treats {@code RTS} as a return, so no switch is ever built, and the targets stay
 * undisassembled unless something else reaches them. Overriding the {@code RTS}'s flow to a branch
 * is not an option: Ghidra's 6502 {@code RTS} p-code does not add the 1 (and {@code JSR} pushes
 * {@code inst_next}, not {@code inst_next-1}, to match), so every recovered target would land one
 * byte early. The recognizer therefore reads the push pair directly, like
 * {@link InlineJumpTableDispatch} does for its inline-table shape.
 *
 * <p><b>The shape.</b> An {@code RTS} whose straight-line predecessors are
 * <pre>
 *   LDA t1,R / PHA / LDA t2,R / PHA / RTS        (R is X or Y)
 * </pre>
 * The first push is the HIGH byte. Branch-free, stack-neutral instructions may sit between the
 * parts (not between an {@code LDA} and its {@code PHA}, which would be free to clobber {@code A})
 * but R must not be written between the two loads. A {@code PLA}/{@code PHP}/{@code PLP}/
 * {@code TXS}/{@code JSR}/branch/jump in the window, or any flow INTO the sequence after its first
 * instruction and before the {@code RTS}, declines the site. Flow into the {@code RTS} itself does
 * not: a path sharing the return brings its own stack (grm-gipk.8).
 * <ul>
 * <li><b>Interleaved</b> when {@code t1 == t2+1}: a word table at {@code t2}, entry {@code i} at
 * {@code t2 + 2i} (the index was doubled upstream). Real instances: adventure_island 8dd1, c6c9,
 * c95c.</li>
 * <li><b>Planar</b> otherwise: low bytes at {@code t2}, high bytes at {@code t1}, entry {@code i} is
 * {@code lo[t2+i] | hi[t1+i] << 8}. The gap {@code t1 - t2} may be NEGATIVE: adventure_island bd50
 * pushes {@code LDA $bd65,X} first, so the hi table sits below the lo table at {@code $bd6d}.</li>
 * </ul>
 * Every target is the table word plus one.
 *
 * <p><b>Other CPUs</b> (grm-gipk.8): the SPC700 spells the same idiom
 * {@code MOV A,!t1+Y / PUSH A / MOV A,!t2+Y / PUSH A / RET}, and its {@code RET} pops the target
 * itself, so the bias is 0 (see {@link Dialect}). The AKAO sound drivers dispatch voice commands
 * this way, interleaved and hi first. The 65816 form (a 16-bit {@code PHA}, grm-gipk.11) is
 * recognized separately, by {@link W65816RtsTrick}.
 *
 * <p><b>A first operand on the way</b> (grm-m36q.7). The N-SPC sound driver and its many
 * relatives look up the command's length after the pushes, and fetch its first operand before the
 * return: {@code ... PUSH A / MOV A,Y / LSR A / MOV Y,A / MOV A,!len+Y / BEQ ret / (fetch a byte) /
 * ret: RET}. The code after the pushes is usually the routine that fetches any byte, so its
 * {@code RET} is an ordinary return as well. {@link #recognizeBranching} takes this form, and the
 * site is then the last {@code PUSH A}, not the {@code RET}: jumps from the {@code RET} would make
 * every handler a part of that routine.
 *
 * <p><b>A handler for some commands only</b> (grm-m36q.18). Chrono Trigger 077d, where the driver
 * looks ahead, tests the high byte and does without a handler when it is 0. It keeps the byte in a
 * cell while it pushes the address that the handler returns to:
 * {@code MOV A,!t1+Y / BEQ none / MOV cell,A / (push an address) / MOV A,cell / PUSH A /
 * MOV A,!t2+Y / PUSH A / RET}. See {@link #parkedLoad}. An entry with the high byte 0 is then an
 * unused slot, a null target.
 *
 * <p><b>The bound</b> ({@link #scan}). Entries are read in order from 0 until the first of
 * <ul>
 * <li>the entry's own table bytes would reach the lowest target seen so far that lies above the
 * table start ({@link Cut#ABOVE_TABLE_TARGET}; targets below the table are ignored, as in
 * {@link InlineJumpTableDispatch#scanTable});</li>
 * <li>the entry's own table bytes would reach the table of command lengths that the dispatch reads
 * with the same number (FF3: 60 commands at $1881, their lengths at $18f9), or there are more
 * entries than lengths between that table and this one (Chrono Trigger: 60 lengths at $15b4, then
 * the table at $15f0);</li>
 * <li>the entry's own table bytes would reach ANOTHER dispatch site's table base that lies above
 * this table's start ({@link Cut#NEIGHBOUR_TABLE}, in the spirit of grm-2m07's
 * {@code JumpTableBound.boundByNeighbourTable}): adventure_island's 8efe table runs straight into
 * the plausible words of 8f8e's, and nothing else would end it. The caller supplies the bases;
 * the word-table start of an interleaved site, the lo and hi base of a planar one;</li>
 * <li>the planar halves would overlap: at most {@code |gap|} entries ({@link Cut#GAP}), capped at
 * 256 (the width of the index register);</li>
 * <li>the target is not usable: unmapped, uninitialized or volatile memory, inside the table's own
 * bytes, mid-instruction, on defined data, or bytes that do not decode as code
 * ({@link Cut#INVALID_TARGET}). A target in a DIFFERENT banked window than the table is kept
 * unjudged and never disassembled (grm-rnf0, as {@link InlineJumpTableDispatch#isCrossWindow});</li>
 * <li>an interleaved table that nothing ended within {@link #MAX_INTERLEAVED_ENTRIES}
 * ({@link Cut#DECLINED}: no length can be trusted, the site is declined).</li>
 * <li>every index an {@code AND #mask / ASL A* / TAX|TAY} directly before the first load allows was
 * read ({@link Cut#MASK}, grm-gipk.8: FF3 0a12 masks with {@code #$0f}, so 16 entries, where the
 * other rules read 49). A masked interleaved table is never {@link Cut#DECLINED}.</li>
 * </ul>
 * Fewer than two kept entries declines. No {@code CMP #n / BCS} guard is looked for.
 *
 * @see RtsTrickDispatchAnalyzer
 */
public final class RtsTrickDispatch {

	/** How many instructions before the {@code RTS} the straight-line window may span. */
	static final int MAX_WINDOW = 10;

	/** How many instructions may lie between the last push and the return, on all paths. */
	private static final int MAX_BRANCHING = 24;

	/** Cap on interleaved entries (the index is a doubled byte, but nothing ends it for sure). */
	static final int MAX_INTERLEAVED_ENTRIES = 128;

	/**
	 * Entries a table must keep, when its entry 0 is unusable, to be read from entry 1 instead
	 * (grm-gipk.13). A command number that starts at 1 leaves slot 0 holding whatever bytes lie
	 * at the table's nominal base (Al Unser, Speed Racer, Cannondale, Pugsley: the byte before
	 * the table, a BRK or a stray word); reading from slot 0 then declined the whole table. The
	 * shifted table must still be ended by a real cut, and must keep this many valid targets,
	 * so a table that is merely garbage at both ends is still declined. Start-side only: the end
	 * side is the ordinary bound. SPC700 only: the evidence is all SPC700, and on the 6502 it laid an
	 * unverified extra table in adventure_island (check nes), so the 6502 keeps the old behaviour.
	 */
	static final int MIN_ONE_BASED_ENTRIES = 4;

	/** Cap on planar entries: the index register is a byte. */
	static final int MAX_PLANAR_ENTRIES = 256;

	private static final int MOV_A_DP = 0xe4;
	private static final int MOV_DP_A = 0xc4;

	private RtsTrickDispatch() {
	}

	/**
	 * The per-CPU spelling of the idiom (grm-gipk.8): the return, the one-byte accumulator push,
	 * the two absolute-indexed accumulator loads, and the BIAS, i.e. what the return adds to the
	 * popped word. The shape and the bound are otherwise the same.
	 */
	public enum Dialect {
		/** 6502 family: {@code LDA abs,X/Y} / {@code PHA} / {@code RTS}, which pops target - 1. */
		MOS6502(1) {
		},
		/**
		 * SPC700: {@code MOV A,!abs+X/Y} / {@code PUSH A} / {@code RET}, which pops the target
		 * itself ({@code pop16(PC)}, no +1). The AKAO drivers' command dispatch (FF3 0a12/0c69, CT
		 * 0e10, Lemmings 1175, Secret of Mana 100e; RtsTrickProbe survey on grm-gipk.8).
		 */
		SPC700(0) {
		};

		/** What the return adds to the popped word (6502 +1, SPC700 0). */
		final int bias;

		Dialect(int bias) {
			this.bias = bias;
		}

		/** The dialect's {@code BRK} opcode, which a driver may use as a placeholder; -1 if none. */
		int trapOpcode() {
			return this == SPC700 ? 0x0f : -1;
		}

		/** True when {@code instr} writes the X (or Y) index register. */
		boolean writesIndex(Instruction instr, boolean x) {
			return PcodeShapes.writesRegister(instr, instr.getProgram().getRegister(x ? "X" : "Y"));
		}

		/** Stack-neutral, branch-free filler allowed between the parts. */
		boolean isNoise(Instruction instr) {
			return isStraight(instr) && !MosOperands.touchesStack(instr);
		}

		/** The SPC700 dialect for that processor; the 6502 one for every other 8-bit language. */
		static Dialect of(Program program) {
			return "SPC700".equals(program.getLanguage().getProcessor().toString()) ? SPC700
					: MOS6502;
		}
	}

	/** Stock Ghidra's 6502 language id, the one whose JSR/RTS pair models only the net call. */
	static final String STOCK_6502_ID = "6502:LE:16:default";

	/** Languages whose JSR was found to push the fall-through address minus one. */
	private static final ConcurrentMap<String, Boolean> JSR_PUSHES_RET_MINUS_1 =
		new ConcurrentHashMap<>();

	/**
	 * What {@code rts} adds to the popped word, grm-a3l7 item 6. The p-code of the return says it
	 * (this repo's 6502 {@code RTS}: +1; SPC700 {@code RET}: 0), so it is used in general. The one
	 * exception is stock Ghidra's {@code 6502:LE:16:default}: its {@code JSR} pushes the return
	 * address itself and its {@code RTS} adds nothing, modelling the net call and return rather
	 * than the hardware stack contents, so the p-code answers 0 while the trick relies on the
	 * hardware +1 ({@link Dialect#bias}). Unless the stock language has since been fixed upstream
	 * the way this repo's languages were (grm-m9nu: JSR pushes inst_next - 1), see
	 * {@link #jsrPushesReturnMinusOne}, in which case the p-code is trusted for stock too.
	 */
	public static Integer returnBias(Program program, Dialect d, Instruction rts) {
		Integer derived = PcodeShapes.returnBias(rts);
		if (derived == null) {
			return null;
		}
		if (STOCK_6502_ID.equals(program.getLanguageID().getIdAsString()) &&
			!jsrPushesReturnMinusOne(program)) {
			return d.bias;
		}
		return derived;
	}

	/**
	 * Whether the program's language models the hardware {@code JSR} (pushes the address of its own
	 * last byte, fall-through minus one), judged from the first real {@code JSR} in the program and
	 * cached per language id once judged. False when there is no {@code JSR} to inspect (not
	 * cached: a later program may have one). Exists so a stock-Ghidra fix of the 6502 JSR/RTS pair
	 * (this repo did it in grm-m9nu) needs no code change here.
	 */
	public static boolean jsrPushesReturnMinusOne(Program program) {
		String id = program.getLanguageID().getIdAsString();
		Boolean known = JSR_PUSHES_RET_MINUS_1.get(id);
		if (known != null) {
			return known;
		}
		InstructionIterator it = program.getListing().getInstructions(true);
		while (it.hasNext()) {
			Instruction i = it.next();
			if (i.getFlowType().isCall() && !i.getFlowType().isComputed() &&
				"JSR".equals(i.getMnemonicString())) {
				Address ft = i.getFallThrough();
				Long pushed = PcodeShapes.pushedWordConstant(i);
				boolean r = ft != null && pushed != null &&
					pushed == ft.getOffset() - 1;
				JSR_PUSHES_RET_MINUS_1.put(id, r);
				return r;
			}
		}
		return false;
	}

	/** How a site's table was ended; see {@link #scan}. */
	enum Cut {
		ABOVE_TABLE_TARGET, GAP, INVALID_TARGET,
		/** The entry's bytes would reach ANOTHER site's table base lying above this table's start. */
		NEIGHBOUR_TABLE, DECLINED,
		/** Every index an {@code AND #mask} before the loads allows was read (grm-gipk.8). */
		MASK,
		/** The index range a dominating {@code CMP A,#imm} guard allows was read (grm-gipk.18). */
		GUARD,
		/**
		 * The entry's position (either plane) carries a reference from outside the table that is
		 * not this dispatch's own, grm-gipk.16.7; see {@link EntryReferences}.
		 */
		ENTRY_REFERENCED
	}

	/**
	 * A recognized push pair: the two table bases, before any bound, the dialect's bias, and the
	 * entry cap an {@code AND #mask} on the index allows (0 when there is none). {@code site} is
	 * the return, or the last push when the way to the return branches. {@code tLengths} is then
	 * the table of command lengths that the code in between reads, or -1. {@code unusedSlots} says
	 * that the code tests for a high byte of 0 and does not go there.
	 */
	record Shape(Address site, int tHi, int tLo, int bias, int maskCap, Address guardLoad,
			int tLengths, boolean unusedSlots) {
		boolean interleaved() {
			return tHi == tLo + 1;
		}

		/** hi - lo: planar gap, possibly negative. Meaningless when interleaved. */
		int gap() {
			return tHi - tLo;
		}
	}

	/**
	 * A bounded site: the table's lo base, the kept targets (word + 1; null for an unused slot) and
	 * why it ended.
	 */
	static final class Site {
		final Shape shape;
		/** The low byte of entry 0 (interleaved: the word table's start). */
		final Address loBase;
		final Cut cut;
		final List<Address> targets;
		/** For {@link Cut#ENTRY_REFERENCED}: {@code from <source> (<kind>)}; else null. */
		final String endNote;

		private Site(Shape shape, Address loBase, Cut cut, List<Address> targets, String endNote) {
			this.shape = shape;
			this.loBase = loBase;
			this.cut = cut;
			this.targets = targets;
			this.endNote = endNote;
		}
	}

	// ---------------------------------------------------------------------
	// Recognizer.
	// ---------------------------------------------------------------------

	/** The push-pair shape ending at {@code rts}, or null when it is not conclusively this idiom. */
	static Shape recognize(Program program, Instruction rts) {
		Dialect d = Dialect.of(program);
		if (!MosOperands.isSubroutineReturn(rts)) {
			return null;
		}
		Instruction[] w = window(program, rts);
		int i = w.length - 2;
		while (i >= 0 && d.isNoise(w[i])) {
			i--;
		}
		return pushes(program, d, w, i, rts, rts);
	}

	/** {@code last} and the straight line of code before it. */
	private static Instruction[] window(Program program, Instruction last) {
		Listing listing = program.getListing();
		ArrayDeque<Instruction> seq = new ArrayDeque<>();
		seq.add(last);
		Instruction cur = last;
		for (int n = 0; n < MAX_WINDOW; n++) {
			Instruction prev = listing.getInstructionBefore(cur.getMinAddress());
			if (prev == null || !cur.getMinAddress().equals(prev.getFallThrough()) ||
				!isStraight(prev)) {
				break;
			}
			seq.addFirst(prev);
			cur = prev;
		}
		return seq.toArray(new Instruction[0]);
	}

	/**
	 * The push-pair shape whose last push is {@code push}, when the code after it branches on its
	 * way to the return, or null. SPC700 only: no 6502 program is known to do this.
	 */
	static Shape recognizeBranching(Program program, Instruction push) {
		Dialect d = Dialect.of(program);
		if (d != Dialect.SPC700 || !isPush(push)) {
			return null;
		}
		Instruction ret = branchesToReturn(program, d, push);
		if (ret == null) {
			return null;
		}
		Instruction[] w = window(program, push);
		Shape s = pushes(program, d, w, w.length - 1, ret, push);
		return s == null ? null
				: new Shape(s.site, s.tHi, s.tLo, s.bias, s.maskCap, s.guardLoad,
					lengthTable(d, push.getNext()), s.unusedSlots);
	}

	/**
	 * The table that the straight line from {@code first} reads with a new index, or -1. The index
	 * is the command's number, which was doubled for the jump table: FF3 halves it again, Chrono
	 * Trigger has kept it.
	 */
	private static int lengthTable(Dialect d, Instruction first) {
		boolean x = false;
		boolean y = false;
		for (Instruction i = first; i != null && isStraight(i); i = i.getNext()) {
			int table = loadOperand(i);
			if (table >= 0) {
				return loadRegister(i) == 'X' ? x ? table : -1 : y ? table : -1;
			}
			x |= d.writesIndex(i, true);
			y |= d.writesIndex(i, false);
		}
		return -1;
	}

	/** The return that all paths from {@code push} come to, with the stack as it is, or null. */
	private static Instruction branchesToReturn(Program program, Dialect d, Instruction push) {
		Listing listing = program.getListing();
		Set<Address> seen = new HashSet<>();
		ArrayDeque<Address> work = new ArrayDeque<>(List.of(push.getMaxAddress().next()));
		Instruction ret = null;
		boolean branches = false;
		while (!work.isEmpty()) {
			Address at = work.remove();
			if (!seen.add(at)) {
				continue;
			}
			Instruction instr = listing.getInstructionAt(at);
			if (instr == null || seen.size() > MAX_BRANCHING) {
				return null;
			}
			FlowType flow = instr.getFlowType();
			if (MosOperands.isSubroutineReturn(instr)) {
				ret = instr;
			}
			else if (d.isNoise(instr)) {
				work.add(instr.getFallThrough());
			}
			else if (flow.isJump() && !flow.isComputed() && instr.getFlows().length == 1) {
				work.add(instr.getFlows()[0]);
				if (flow.isConditional()) {
					branches = true;
					work.add(instr.getMaxAddress().next());
				}
			}
			else {
				return null;
			}
		}
		return branches ? ret : null;
	}

	/** The shape whose last push is {@code w[push2]}, or null; {@code site} gets its references. */
	private static Shape pushes(Program program, Dialect d, Instruction[] w, int push2,
			Instruction rts, Instruction site) {
		int i = push2;
		if (i < 1 || !isPush(w[i])) {
			return null;
		}
		int load2 = i - 1;
		int tLo = loadOperand(w[load2]);
		char reg = loadRegister(w[load2]);
		if (tLo < 0) {
			return null;
		}
		i = load2 - 1;
		while (i >= 0 && d.isNoise(w[i])) {
			if (d.writesIndex(w[i], reg == 'X')) {
				return null; // R changes between the loads
			}
			i--;
		}
		if (i < 1 || !isPush(w[i])) {
			return null;
		}
		int load1 = i - 1;
		Parked parked = d == Dialect.SPC700 ? parkedLoad(program, d, w[load1], reg) : null;
		if (parked != null) {
			for (int k = load1; k <= push2; k++) {
				if (hasNonFallThroughFlowInto(program, w[k].getMinAddress())) {
					return null;
				}
			}
			Integer bias = returnBias(program, d, rts);
			int tHi = loadOperand(parked.load);
			return bias == null || tHi != tLo + 1 ? null
					: new Shape(site.getMinAddress(), tHi, tLo, bias, 0,
						parked.load.getMinAddress(), lengthTable(d, parked.none),
						parked.none != null);
		}
		int tHi = loadOperand(w[load1]);
		if (tHi < 0 || loadRegister(w[load1]) != reg || tHi == tLo) {
			return null;
		}
		// No flow into the sequence between the first load and the last push: a join there could
		// bring a different index or a half-built return address. Anything after the last push may
		// be a join, the return included: another path reaching it brings its own stack, and does
		// not change what this path pushed (CT 0e10, FF3 0c69, SoM 100e share their RET,
		// grm-gipk.8; radical 0c89 and Terranigma 0468 join between the last push and it,
		// grm-gipk.12).
		for (int k = load1 + 1; k <= push2; k++) {
			if (hasNonFallThroughFlowInto(program, w[k].getMinAddress())) {
				return null;
			}
		}
		int mask = maskCap(program, w, load1, reg == 'X', tHi == tLo + 1);
		// grm-gipk.18: SPC700 only (the 6502/65816 dialects have their own cap logic and were not
		// re-gated against caller-side guards); the first load's index may be bounded by a CMP chain.
		Integer bias = returnBias(program, d, rts);
		if (bias == null) {
			return null;
		}
		return new Shape(site.getMinAddress(), tHi, tLo, bias, mask,
			mask == 0 && d == Dialect.SPC700 ? w[load1].getMinAddress() : null, -1, false);
	}

	/**
	 * The load of a high byte that is kept in a cell.
	 *
	 * @param load the load
	 * @param none where the code goes on when the byte is 0; null when that is not tested
	 */
	private record Parked(Instruction load, Instruction none) {}

	/**
	 * The table load whose byte {@code reload} takes from a direct-page cell, or null. Between the
	 * two the code may only push the accumulator, or do what changes neither memory nor the index
	 * register {@code reg}, and nothing may jump in.
	 */
	private static Parked parkedLoad(Program program, Dialect d, Instruction reload, char reg) {
		int cell = directCell(reload, MOV_A_DP);
		Instruction at = reload;
		for (int n = 0; cell >= 0 && n < MAX_WINDOW; n++) {
			Instruction before = before(program, at);
			if (before == null || !isStraight(before) || d.writesIndex(before, reg == 'X')) {
				return null;
			}
			if (directCell(before, MOV_DP_A) == cell) {
				Instruction load = before(program, before);
				Instruction none = null;
				if (load != null && MosOperands.isBeq(load)) {
					none = program.getListing().getInstructionAt(load.getFlows()[0]);
					load = none == null ? null : before(program, load);
				}
				return load == null || loadOperand(load) < 0 || loadRegister(load) != reg ? null
						: new Parked(load, none);
			}
			if (!isPush(before) &&
				(MosOperands.touchesStack(before) || PcodeShapes.writesMemory(before))) {
				return null;
			}
			at = before;
		}
		return null;
	}

	/** The instruction from which alone {@code at} is come to, by falling through; or null. */
	private static Instruction before(Program program, Instruction at) {
		Instruction before = program.getListing().getInstructionBefore(at.getMinAddress());
		return before == null || !at.getMinAddress().equals(before.getFallThrough()) ||
			hasNonFallThroughFlowInto(program, at.getMinAddress()) ? null : before;
	}

	/** The cell of the direct-page move {@code instr} when it has that opcode, else -1. */
	private static int directCell(Instruction instr, int opcode) {
		try {
			return instr.getLength() == 2 && (instr.getByte(0) & 0xff) == opcode
					? instr.getByte(1) & 0xff : -1;
		}
		catch (MemoryAccessException e) {
			return -1;
		}
	}

	/**
	 * The entry cap of {@code AND #mask / ASL A* / TAX|TAY} directly before the first load, or 0
	 * when the index is not masked there (or flow joins after the {@code AND}, bypassing it).
	 */
	private static int maskCap(Program program, Instruction[] w, int load1, boolean x,
			boolean interleaved) {
		int j = load1 - 1;
		Character from = j < 0 ? null : MosOperands.transferSource(w[j], x ? 'X' : 'Y');
		if (from == null || from != 'A' || w[j].getLength() != 1) {
			return 0;
		}
		int shifts = 0;
		j--;
		while (j >= 0 && MosOperands.isAslAccumulator(w[j]) && w[j].getLength() == 1) {
			shifts++;
			j--;
		}
		Long imm = j < 0 ? null : PcodeShapes.bitOpConstant(w[j], CpuRegs.of(
			w[j].getProgram().getLanguage()).acc(), PcodeOp.INT_AND);
		if (imm == null || w[j].getLength() != 2) {
			return 0;
		}
		for (int k = j + 1; k <= load1; k++) {
			if (hasNonFallThroughFlowInto(program, w[k].getMinAddress())) {
				return 0;
			}
		}
		int mask = (int) (imm & 0xff);
		long maxIndex = ((long) mask) << shifts;
		return (int) (interleaved ? maxIndex / 2 + 1 : maxIndex + 1);
	}

	public static boolean isStraight(Instruction instr) {
		FlowType ft = instr.getFlowType();
		return !(ft.isConditional() || ft.isJump() || ft.isCall() || ft.isTerminal() ||
			ft.isComputed()) && instr.getFallThrough() != null;
	}

	/** The one-byte accumulator push ({@code PHA}, {@code PUSH A}). */
	private static boolean isPush(Instruction instr) {
		return instr.getLength() == 1 && MosOperands.stackOp(instr) == MosOperands.StackOp.PUSH_A;
	}

	/** The absolute-indexed accumulator load's 16-bit operand, or -1. */
	private static int loadOperand(Instruction instr) {
		PcodeShapes.IndexedLoad load = indexedAccumulatorLoad(instr);
		if (load == null || instr.getLength() != 3) {
			return -1;
		}
		return (int) (load.base() & 0xffff);
	}

	/** {@code 'X'} or {@code 'Y'} when {@code instr} is the {@code LDA abs,X/Y} accumulator load, else 0. */
	private static char loadRegister(Instruction instr) {
		PcodeShapes.IndexedLoad load = indexedAccumulatorLoad(instr);
		if (load == null || instr.getLength() != 3) {
			return 0;
		}
		return load.index().getName().equals("X") ? 'X' : 'Y';
	}

	private static PcodeShapes.IndexedLoad indexedAccumulatorLoad(Instruction instr) {
		CpuRegs regs = CpuRegs.of(instr.getProgram().getLanguage());
		PcodeShapes.IndexedLoad load = PcodeShapes.indexedLoad(instr);
		if (load == null || !load.dst().equals(regs.acc()) ||
			!(load.index().equals(regs.x()) || load.index().equals(regs.y()))) {
			return null;
		}
		return load;
	}

	public static boolean hasNonFallThroughFlowInto(Program program, Address at) {
		for (Reference ref : program.getReferenceManager().getReferencesTo(at)) {
			if (ref.getReferenceType().isFlow() && !ref.getReferenceType().isFallthrough()) {
				return true;
			}
		}
		return false;
	}

	// ---------------------------------------------------------------------
	// Bound.
	// ---------------------------------------------------------------------

	/**
	 * Reads and bounds the table of {@code shape}; see the class Javadoc. Never throws. Returns null
	 * when the site is declined (a table that is not in initialized memory, fewer than two entries,
	 * or {@link Cut#DECLINED}).
	 */
	static Site scan(Program program, Shape shape) {
		return scan(program, shape, List.of());
	}

	/**
	 * The table bases {@code shape} contributes as neighbour starts for OTHER sites' bounds (see
	 * {@link Cut#NEIGHBOUR_TABLE}), resolved in the RTS's space: the word-table start when
	 * interleaved, else the lo and hi base. Empty when unresolvable.
	 */
	static List<Address> tableBases(Program program, Shape shape) {
		AddressSpace space = shape.site().getAddressSpace();
		Memory memory = program.getMemory();
		List<Address> out = new ArrayList<>();
		out.add(InlineJumpTableDispatch.resolveTarget(space, memory, shape.tLo()));
		if (!shape.interleaved()) {
			out.add(InlineJumpTableDispatch.resolveTarget(space, memory, shape.tHi()));
		}
		return out;
	}

	/** As {@link #scan(Program, Shape)}, also cut at any of {@code neighbourStarts}. */
	static Site scan(Program program, Shape shape, Collection<Address> neighbourStarts) {
		AddressSpace space = shape.site().getAddressSpace();
		Memory memory = program.getMemory();
		boolean interleaved = shape.interleaved();
		Address loBase = InlineJumpTableDispatch.resolveTarget(space, memory, shape.tLo());
		Address hiBase = interleaved ? loBase.add(1)
				: InlineJumpTableDispatch.resolveTarget(space, memory, shape.tHi());
		if (!isReadable(memory, loBase) || !isReadable(memory, hiBase)) {
			return null;
		}
		int stride = interleaved ? 2 : 1;
		int cap = interleaved ? MAX_INTERLEAVED_ENTRIES
				: Math.min(MAX_PLANAR_ENTRIES, Math.abs(shape.gap()));
		boolean masked = shape.maskCap() > 0 && shape.maskCap() <= cap;
		if (masked) {
			cap = shape.maskCap();
		}
		Cut capCut = masked ? Cut.MASK : interleaved ? Cut.DECLINED : Cut.GAP;
		if (shape.guardLoad() != null) {
			// grm-gipk.18: a dominating CMP/branch-chain guard in the caller moves and bounds the table.
			Site guarded = scanGuarded(program, shape, loBase, hiBase, cap, stride, neighbourStarts);
			if (guarded != null) {
				return guarded;
			}
		}
		Site site = scanFrom(program, shape, loBase, hiBase, cap, capCut, neighbourStarts);
		if (site != null || !interleaved || cap <= MIN_ONE_BASED_ENTRIES ||
			Dialect.of(program) != Dialect.SPC700) {
			return site;
		}
		// Entry 0 unusable (see MIN_ONE_BASED_ENTRIES): retry one entry up, the table of a
		// 1-based command number. Only when entry 0 itself is the invalid one.
		Site shifted = scanFrom(program, shape, loBase.add(stride), hiBase.add(stride), cap - 1,
			capCut, neighbourStarts);
		if (shifted == null || shifted.targets.size() < MIN_ONE_BASED_ENTRIES ||
			isValidEntry(program, shape, loBase, hiBase)) {
			return null;
		}
		return shifted;
	}

	/**
	 * The scan restricted to the slots {@link IndexGuardRecovery#guardedIndexedLoad} says the first
	 * load reaches, or null when there is no guard, it does not cover whole entries (an index step
	 * other than the entry width), or the window holds no table. The caller then scans unguarded.
	 */
	private static Site scanGuarded(Program program, Shape shape, Address loBase, Address hiBase,
			int cap, int stride, Collection<Address> neighbourStarts) {
		Instruction load = program.getListing().getInstructionAt(shape.guardLoad());
		IndexGuardRecovery.LoadGuard g =
			load == null ? null : IndexGuardRecovery.guardedIndexedLoad(program, load);
		if (g == null) {
			return null;
		}
		int[] span = IndexGuard.slotSpan(g.range(), stride);
		if (span == null) {
			return null;
		}
		long off = (long) span[0] * stride;
		Address lo;
		Address hi;
		try {
			lo = loBase.add(off);
			hi = hiBase.add(off);
		}
		catch (ghidra.program.model.address.AddressOutOfBoundsException e) {
			return null;
		}
		if (!isReadable(program.getMemory(), lo) || !isReadable(program.getMemory(), hi)) {
			return null;
		}
		return scanFrom(program, shape, lo, hi, Math.min(cap, span[1] - span[0] + 1), Cut.GUARD,
			neighbourStarts);
	}

	/**
	 * Whether entry 0 of the table at {@code loBase}/{@code hiBase} is a usable target.
	 */
	private static boolean isValidEntry(Program program, Shape shape, Address loBase,
			Address hiBase) {
		Memory memory = program.getMemory();
		try {
			int lo = memory.getByte(loBase) & 0xff;
			int hi = memory.getByte(hiBase) & 0xff;
			long target = (lo | (hi << 8)) + shape.bias() & 0xffff;
			return usableTarget(program, shape.site().getAddressSpace(), loBase, target, loBase,
				hiBase, 0, shape.interleaved() ? 2 : 1) != null;
		}
		catch (MemoryAccessException | RuntimeException e) {
			return false;
		}
	}

	private static Site scanFrom(Program program, Shape shape, Address loBase, Address hiBase,
			int cap, Cut capCut, Collection<Address> neighbourStarts) {
		AddressSpace space = shape.site().getAddressSpace();
		Memory memory = program.getMemory();
		boolean interleaved = shape.interleaved();
		int stride = interleaved ? 2 : 1;
		Dialect dialect = Dialect.of(program);
		long tableStart = Math.min(loBase.getOffset(), hiBase.getOffset());
		long nextNeighbour = Long.MAX_VALUE;
		for (Address n : neighbourStarts) {
			if (n.getAddressSpace().equals(loBase.getAddressSpace()) && n.getOffset() > tableStart &&
				!n.equals(loBase) && !n.equals(hiBase)) {
				nextNeighbour = Math.min(nextNeighbour, n.getOffset());
			}
		}

		long numbers = Long.MAX_VALUE;
		if (shape.tLengths() >= 0) {
			// it has no byte for a slot that the jump table does not have
			long lengths = shape.tLengths() + (loBase.getOffset() - shape.tLo()) / stride;
			if (lengths > tableStart) {
				nextNeighbour = Math.min(nextNeighbour, lengths);
			}
			else {
				numbers = tableStart - lengths; // the lengths end where the jump table begins
			}
		}
		long most = numbers;

		// grm-gipk.16.7: references at an entry position that are not this table's or dispatch's own.
		long extentLen = (long) stride * cap;
		List<EntryReferences.Extent> extents = List.of(new EntryReferences.Extent(loBase, extentLen),
			new EntryReferences.Extent(hiBase, extentLen));
		Set<Address> own = Set.of(shape.site());
		IntFunction<EntryReferences.Hit> entryRef = i -> {
			EntryReferences.Hit best = null;
			for (Address pos : interleaved ? List.of(loBase.add(2L * i))
					: List.of(loBase.add(i), hiBase.add(i))) {
				EntryReferences.Hit h = EntryReferences.find(program, pos, extents, own);
				if (h != null && (best == null || (h.strong() && !best.strong()))) {
					best = h;
				}
			}
			return best;
		};

		final long fNextNeighbour = nextNeighbour;
		TableScorer.Result<Address, Cut> walked = TableScorer.walk(cap, (i, before) -> {
			long loOff = loBase.getOffset() + (long) stride * i;
			long hiOff = hiBase.getOffset() + (long) stride * i;
			if (Math.max(loOff, hiOff) >= lowestAbove(tableStart, before)) {
				return TableScorer.Entry.rejected(Cut.ABOVE_TABLE_TARGET);
			}
			if (Math.max(loOff, hiOff) >= fNextNeighbour || i >= most) {
				return TableScorer.Entry.rejected(Cut.NEIGHBOUR_TABLE);
			}
			int lo;
			int hi;
			try {
				lo = memory.getByte(loBase.add((long) stride * i)) & 0xff;
				hi = memory.getByte(hiBase.add((long) stride * i)) & 0xff;
			}
			catch (MemoryAccessException | RuntimeException e) {
				return TableScorer.Entry.rejected(Cut.INVALID_TARGET);
			}
			if (hi == 0 && shape.unusedSlots()) {
				return TableScorer.Entry.accepted(loBase, List.of()); // stands for null
			}
			long target = (lo | (hi << 8)) + shape.bias() & 0xffff;
			Address targetAddr = usableTarget(program, space, loBase, target, loBase, hiBase, i,
				stride);
			if (targetAddr == null) {
				targetAddr = trapTarget(program, dialect, space, target, loBase, hiBase, i, stride);
			}
			if (targetAddr == null) {
				return TableScorer.Entry.rejected(Cut.INVALID_TARGET);
			}
			EntryReferences.Hit hit = i >= 1 ? entryRef.apply(i) : null;
			if (hit != null && hit.strong()) {
				return TableScorer.Entry.rejected(Cut.ENTRY_REFERENCED);
			}
			return TableScorer.Entry.accepted(targetAddr, hit == null ? List.of()
					: List.of(new TableScorer.Term<>(Cut.ENTRY_REFERENCED, W65816JumpTables.LABEL_P)));
		}, TableScorer.HARD_ONLY);
		List<Address> kept = new ArrayList<>(walked.targets());
		kept.replaceAll(t -> t.equals(loBase) ? null : t); // no target is in the table itself
		while (!kept.isEmpty() && (kept.get(kept.size() - 1) == null ||
			isTrap(program, dialect, kept.get(kept.size() - 1)))) {
			kept.remove(kept.size() - 1); // a table never ends on a placeholder
		}
		Cut cut = walked.endedBy() != null ? walked.endedBy() : capCut;
		if (cut == Cut.DECLINED || kept.stream().filter(Objects::nonNull).count() < 2) {
			return null;
		}
		String endNote = null;
		if (cut == Cut.ENTRY_REFERENCED) {
			EntryReferences.Hit h = entryRef.apply(kept.size());
			endNote = h == null ? null : h.describe();
		}
		return new Site(shape, loBase, cut, Collections.unmodifiableList(kept), endNote);
	}

	/**
	 * The target of an unused-command slot (grm-gipk.13): the SPC700 AKAO-family drivers (Al Unser,
	 * Speed Racer) point unused commands at a stray {@code BRK} byte ($0f) laid just before a
	 * handler, which does not decode as a plausible handler but is a deliberate placeholder. Such an
	 * entry is kept so the table runs on to its real end, and a table never ENDS on one (see
	 * {@link #scanFrom}); null for any other implausible target.
	 */
	private static Address trapTarget(Program program, Dialect d, AddressSpace space, long target,
			Address loBase, Address hiBase, int i, int stride) {
		if (d.trapOpcode() < 0) {
			return null;
		}
		long span = (long) stride * i + stride - 1;
		if (inRange(target, loBase.getOffset(), span) || inRange(target, hiBase.getOffset(), span)) {
			return null;
		}
		Memory memory = program.getMemory();
		Address t = InlineJumpTableDispatch.resolveTarget(space, memory, target);
		return isReadable(memory, t) && isTrap(program, d, t) ? t : null;
	}

	private static boolean isTrap(Program program, Dialect d, Address t) {
		try {
			if (d.trapOpcode() < 0 || (program.getMemory().getByte(t) & 0xff) != d.trapOpcode()) {
				return false;
			}
			Instruction in = program.getListing().getInstructionContaining(t);
			return in == null || in.getMinAddress().equals(t); // not mid-instruction
		}
		catch (MemoryAccessException | RuntimeException e) {
			return false;
		}
	}

	/** The lowest of {@code before} lying past {@code tableStart}, else MAX_VALUE. */
	private static long lowestAbove(long tableStart, List<Address> before) {
		long lowest = Long.MAX_VALUE;
		for (Address t : before) {
			if (t.getOffset() > tableStart) {
				lowest = Math.min(lowest, t.getOffset());
			}
		}
		return lowest;
	}

	private static boolean isReadable(Memory memory, Address a) {
		MemoryBlock block = a == null ? null : memory.getBlock(a);
		return block != null && block.isInitialized() && !block.isVolatile();
	}

	/**
	 * The resolved target address, or null when it cannot be a handler entry: inside the table's own
	 * bytes (entries 0..i of either half), outside initialized non-volatile memory, or not plausible
	 * code. A cross-window target is returned without the plausibility judgement.
	 */
	private static Address usableTarget(Program program, AddressSpace space, Address tableAddr,
			long target, Address loBase, Address hiBase, int i, int stride) {
		long span = (long) stride * i + stride - 1;
		if (inRange(target, loBase.getOffset(), span) || inRange(target, hiBase.getOffset(), span)) {
			return null;
		}
		Memory memory = program.getMemory();
		Address t = InlineJumpTableDispatch.resolveTarget(space, memory, target);
		if (!isReadable(memory, t)) {
			return null;
		}
		if (InlineJumpTableDispatch.isCrossWindow(program, tableAddr, t)) {
			return t;
		}
		return InlineJumpTableDispatch.plausibleTarget(program, t) ? t : null;
	}

	private static boolean inRange(long v, long start, long span) {
		return v >= start && v <= start + span;
	}
}
