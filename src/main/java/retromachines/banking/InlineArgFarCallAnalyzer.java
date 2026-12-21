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
package retromachines.banking;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.IntPredicate;
import java.util.function.IntUnaryOperator;
import java.util.function.Predicate;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressOutOfBoundsException;
import ghidra.program.model.address.AddressOverflowException;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.data.ByteDataType;
import ghidra.program.model.data.DataUtilities;
import ghidra.program.model.data.DataUtilities.ClearDataMode;
import ghidra.program.model.data.WordDataType;
import ghidra.program.model.listing.BookmarkType;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

import retromachines.cpu.Nmos6502;
import retromachines.dataflow.PartialInterpreter6502;
import retromachines.dispatch.CalleeFilledJumpPointerAnalyzer;
import retromachines.dispatch.IndirectJumpConstantPointerAnalyzer;
import retromachines.dispatch.SplitDispatchTableAnalyzer;
import retromachines.flow.MosOperands;
import retromachines.flow.PopReturnHelperAnalyzer;
import retromachines.support.AnalyzerCommentRecord;
import retromachines.support.AnalyzerGates;
import retromachines.support.AnalyzerLog;

/**
 * Places the target of an INLINE-ARGUMENT far call (bead grm-m95.1): a {@code JSR thunk} followed
 * by data, {@code .byte bank / .word target}, that the thunk reads through its own return
 * address ({@code PLA/PLA}, then {@code LDA (ret),Y}), switches the bank from, and enters with
 * {@code JMP (P)}. Bandai FCG titles dbz2 ({@code $D136}) and dbz_saiyan ({@code $C9C2}) route
 * about a hundred fixed-bank stubs through one.
 *
 * <p><b>The method.</b> For each {@code JSR} whose callee {@link PopReturnHelperAnalyzer
 * discards the return address} (unwind level 1: the pop-return measurement already says the
 * thunk never falls through), {@link PartialInterpreter6502#runInlineThunk} runs the thunk as if
 * called from that site, with the site's return address on the stack. The inline bytes are
 * ROM, so the interpreter reads them; the run records the bank-mechanism write the thunk makes
 * and the word its {@code JMP (P)} dereferences. Whether a store IS a mechanism write is the
 * banking model's answer ({@link BankContext#isMechanismWrite}), not an address spelled here, and
 * the bank state the written value sets is the strategy's ({@link
 * BankContext#stateForMechanismWrite}), the same deposit {@link FarCallTrampoline} uses.
 *
 * <p><b>Corroboration</b> is {@link FarCallTrampoline}'s: a site is accepted only when the
 * target, read in the destination bank, is a {@code JMP abs}/{@code JSR abs} entry
 * ({@link FarCallTrampoline#landsOnJumpEntry}); otherwise it is declined with a NOTE bookmark.
 * A site whose run reaches more than one distinct target is declined too.
 *
 * <p><b>What is placed.</b> A computed-call reference from the stub's {@code JSR} to the target
 * in the destination overlay (the stub is the one real call site of that target; the shared
 * {@code JMP (P)} would collect every target of the program), the target is disassembled, the
 * three inline bytes become data (byte, word), and the {@code JSR} gets an EOL comment.
 * Runs after the pop-return fix has stopped each {@code JSR}'s fall-through.
 *
 * <p><b>The second shape: a ZERO-PAGE-PARAMETER thunk (bead grm-m95.3).</b> dbz_datach ({@code
 * $CC0B}, 249 sites) passes the far call's offset and bank in zero page: {@code LDA #off / STA $58 /
 * LDA #bank / STA $59 / JSR thunk}. The thunk saves the live bank, switches ({@code STA $8008}),
 * reads the target word from the NEW bank's table at {@code $8001,Y}, enters it with {@code JMP
 * ($005A)} and returns normally, so it never discards its return address and the pop-return
 * measurement does not select it. It is selected instead by a gate: an all-unknown run from the
 * callee's entry reaches a mechanism write, reads the switchable window, and then takes an indirect {@code
 * JMP (abs)}, with the bank and target unknown (memoized per callee, run under a small state cap). Each {@code JSR} to such
 * a callee is seeded from its caller's straight-line preamble: {@link #preambleStart} walks back
 * over fall-through-only instructions that nothing else flows into, and {@link
 * PartialInterpreter6502#runFarCallFrom} runs from there through the {@code JSR} into the thunk,
 * so the stores to {@code $58}/{@code $59} seed the cells the thunk reads and anything the
 * preamble leaves unknown stays unknown (the site is then declined with a NOTE). After the
 * thunk's mechanism write, ROM reads go through the bank that write selected ({@link
 * #bankedReader}), so the table word is the destination bank's.
 *
 * <p>Corroboration differs, because the table holds plain code pointers, not {@code JMP} entries:
 * the target must resolve into the window the write switched (not the fixed bank, RAM or
 * {@code $0000}), the word must have been read after the switch, and the bytes there must decode
 * documented NMOS instructions with no {@code BRK} or undocumented opcode, up to {@link
 * #MIN_TARGET_INSTRUCTIONS} of them or the first {@code RTS}/{@code RTI}/{@code JMP}/{@code JSR}
 * ({@link #decodesAsCode}). A single distinct target is required, as for the inline shape. What is placed
 * is the same computed-call reference, target disassembly and EOL comment, but there are no inline
 * bytes to lay as data and the {@code JSR}'s fall-through is left alone.
 */
public class InlineArgFarCallAnalyzer extends AbstractAnalyzer {

	private static final String NAME = "Retro Inline-Argument Far Call";
	private static final String DESCRIPTION =
		"Evaluates a JSR to an inline-argument far-call thunk (bank and target bytes after the " +
			"JSR) per call site and places the target in the destination bank's overlay " +
			"(grm-m95.1).";

	static final String BOOKMARK_CATEGORY = "Inline-arg far call";
	/** A seeded run member's note, apart from {@link #BOOKMARK_CATEGORY} so a decline still lands. */
	static final String RUN_CATEGORY = "Inline-arg far-call stub run";
	/** A declined zero-page-parameter site's note (grm-m95.3). */
	static final String ZP_CATEGORY = "Zero-page-param far call";
	/** Most instructions walked back from a zero-page-parameter {@code JSR} to seed its run. */
	static final int MAX_PREAMBLE = 16;
	/** State cap of the zero-page-parameter selection gate (the real thunk needs a few dozen). */
	static final int GATE_STATES = 2_000;
	/** State cap of a per-site zero-page-parameter run. */
	static final int SITE_STATES = 20_000;
	/** Legal instructions a zero-page-parameter target must decode as. */
	static final int MIN_TARGET_INSTRUCTIONS = 4;
	static final String COMMENT_PREFIX = "far call -> ";
	/**
	 * Inline bytes laid as data per site: {@code .byte bank / .word target}, the dbz layout. Fixed
	 * for now; a thunk with another layout still gets its call placed (the interpreter reads
	 * whatever it reads), but only these three bytes are typed. Derive it from the run's
	 * {@code (ret),Y} reads when a second layout turns up.
	 */
	static final int INLINE_BYTES = 3;

	public InlineArgFarCallAnalyzer() {
		super(NAME, DESCRIPTION, AnalyzerType.INSTRUCTION_ANALYZER);
		setPriority(AnalysisPriority.REFERENCE_ANALYSIS);
		setDefaultEnablement(true);
		setSupportsOneTimeAnalysis();
	}

	@Override
	public boolean canAnalyze(Program program) {
		return AnalyzerGates.is8BitPcode(program) && BankContext.isBankedImport(program);
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
			throws CancelledException {
		BankContext ctx = BankContext.forProgram(program);
		if (ctx == null) {
			return false;
		}
		Listing listing = program.getListing();
		Predicate<Address> discards = PopReturnHelperAnalyzer.discardsReturnAddress(program);
		Map<Address, Boolean> memo = new HashMap<>();
		Map<Address, Gate> gates = new HashMap<>();
		Set<Address> thunks = new HashSet<>();
		ZpPass zp = new ZpPass();
		int placed = 0;
		int declined = 0;
		Map<Address, List<Address>> anchors = new LinkedHashMap<>();
		// Seeding a far-call table disassembles new code, and callers in it are placed only by
		// another sweep; sweep again here until a round seeds nothing new (bounded), rather than
		// rely on the framework re-running this analyzer on its own additions (grm-m95.4).
		for (int round = 0; round < MAX_ROUNDS; round++) {
			int entriesBefore = zp.entries;
			anchors.clear();
			// The zero-page-parameter thunks: gated callees that do not themselves CALL another
			// gated callee (a wrapper that sets $58/$59 and JSRs the thunk passes the gate through
			// its nested call, but its own JSR is not the far call; the inner one is).
			Set<Integer> gatedOffsets = new HashSet<>();
			for (Instruction jsr : listing.getInstructions(true)) {
				Address callee = MosOperands.isJsr(jsr) ? calleeOf(jsr) : null;
				if (callee != null && !memo.computeIfAbsent(callee, a -> discards.test(a)) &&
					gates.computeIfAbsent(callee, a -> gate(program, ctx, jsr, a)).passes()) {
					gatedOffsets.add((int) callee.getOffset());
				}
			}
			thunks.clear();
			for (Map.Entry<Address, Gate> g : gates.entrySet()) {
				if (g.getValue().passes() &&
					g.getValue().calls().stream().noneMatch(gatedOffsets::contains)) {
					thunks.add(g.getKey());
				}
			}
			for (Instruction jsr : listing.getInstructions(true)) {
				monitor.checkCancelled();
				if (!MosOperands.isJsr(jsr)) {
					continue;
				}
				Address callee = calleeOf(jsr);
				if (callee == null) {
					continue;
				}
				Address[] flows = { callee };
				if (!memo.computeIfAbsent(flows[0], a -> discards.test(a))) {
					if (thunks.contains(flows[0])) {
						switch (resolveZeroPage(program, ctx, jsr, flows[0], zp, monitor)) {
							case PLACED -> placed++;
							case DECLINED -> declined++;
							default -> {
							}
						}
					}
					continue;
				}
				Result r = resolve(program, ctx, jsr, flows[0], monitor);
				switch (r) {
					case PLACED -> placed++;
					case DECLINED -> declined++;
					default -> {
					}
				}
				if (r == Result.PLACED || (r == Result.NONE && hasComputedCall(jsr))) {
					anchors.computeIfAbsent(flows[0], t -> new ArrayList<>()).add(jsr.getMinAddress());
				}
			}
			if (zp.entries == entriesBefore) {
				break;
			}
		}
		// Stub runs (grm-m95.2): the unreached members of a run an accepted stub anchors.
		int seeded = 0;
		for (Map.Entry<Address, List<Address>> e : anchors.entrySet()) {
			for (Address member : runMembers(program, e.getKey(), e.getValue())) {
				monitor.checkCancelled();
				Instruction jsr = seedMember(program, member);
				if (jsr == null) {
					continue;
				}
				seeded++;
				switch (resolve(program, ctx, jsr, e.getKey(), monitor)) {
					case PLACED -> placed++;
					case DECLINED -> declined++;
					default -> {
					}
				}
			}
		}
		if (placed > 0 || declined > 0 || zp.tables > 0) {
			AnalyzerLog.info(this, "placed " + placed + " inline-argument far call(s), declined " +
				declined + "; " + seeded + " unreached stub(s) of an anchored run seeded; " +
				zp.tables + " zero-page-parameter table(s) seeded, " + zp.entries + " entr(ies); " +
				zp.visited + " zero-page site(s) visited, silent: " + zp.silent);
		}
		return placed > 0 || zp.entries > 0;
	}

	/** Fewest stubs in a run before its unreached members are seeded (as {@link FarCallStubRun}). */
	static final int MIN_RUN = 3;
	/** A stub: the 3-byte {@code JSR thunk} and its inline bytes. */
	static final int STUB_STRIDE = 3 + INLINE_BYTES;

	/**
	 * The members of every run of stubs {@code JSR thunk / inline bytes} at a fixed
	 * {@link #STUB_STRIDE} that contains one of {@code anchors}, each run read off the bytes of
	 * its anchor's block in both directions until the pattern breaks; runs shorter than
	 * {@link #MIN_RUN} give nothing. dbz2 {@code $C830-$CA99} is one run of 103, of which static
	 * flow reaches 36 (grm-m95.2): the rest are entered from banked code and tables nothing
	 * reaches yet, so a run is the evidence that they are stubs, as in {@link FarCallStubRun}.
	 */
	static Set<Address> runMembers(Program program, Address thunk, List<Address> anchors) {
		Set<Address> members = new LinkedHashSet<>();
		Set<Address> done = new HashSet<>();
		for (Address anchor : anchors) {
			if (!done.add(anchor)) {
				continue;
			}
			MemoryBlock block = program.getMemory().getBlock(anchor);
			if (block == null) {
				continue;
			}
			List<Address> run = new ArrayList<>();
			run.add(anchor);
			for (int dir : new int[] { -1, 1 }) {
				Address a = anchor;
				while (true) {
					Address next;
					try {
						next = a.addNoWrap(dir * (long) STUB_STRIDE);
					}
					catch (AddressOverflowException ex) {
						break;
					}
					if (!isStub(block, next, thunk)) {
						break;
					}
					run.add(next);
					done.add(next);
					a = next;
				}
			}
			if (run.size() >= MIN_RUN) {
				members.addAll(run);
			}
		}
		return members;
	}

	private static boolean isStub(MemoryBlock block, Address at, Address thunk) {
		if (!block.contains(at) || !block.contains(at.add(STUB_STRIDE - 1))) {
			return false;
		}
		try {
			return (block.getByte(at) & 0xff) == 0x20 &&
				(block.getByte(at.add(1)) & 0xff) == (thunk.getOffset() & 0xff) &&
				(block.getByte(at.add(2)) & 0xff) == ((thunk.getOffset() >> 8) & 0xff);
		}
		catch (MemoryAccessException ex) {
			return false;
		}
	}

	/**
	 * Disassembles the {@code JSR} of an unreached run member and makes it a function, when all
	 * of its bytes are undefined and no function body holds it; returns the {@code JSR}, or null
	 * when the member is already reached or its bytes are taken (never cleared: a member something
	 * else decoded is left to that decode).
	 */
	private static Instruction seedMember(Program program, Address member) {
		Listing listing = program.getListing();
		if (listing.getInstructionAt(member) != null ||
			listing.getFunctionContaining(member) != null) {
			return null;
		}
		for (int k = 0; k < STUB_STRIDE; k++) {
			CodeUnit cu = listing.getCodeUnitContaining(member.add(k));
			if (cu == null || cu instanceof Instruction || (cu instanceof Data d && d.isDefined())) {
				return null;
			}
		}
		AddressSet jsrBytes = new AddressSet(member, member.add(2));
		new DisassembleCommand(jsrBytes, jsrBytes, false).applyTo(program);
		Instruction jsr = listing.getInstructionAt(member);
		if (jsr == null || !MosOperands.isJsr(jsr)) {
			return null;
		}
		AutoAnalysisManager.getAnalysisManager(program).createFunction(member, false);
		program.getBookmarkManager().setBookmark(member, BookmarkType.NOTE, RUN_CATEGORY,
			"stub of an inline-argument far-call run, seeded from the run (no static caller)");
		return jsr;
	}

	/**
	 * The one address a {@code JSR} calls directly (its non-computed call reference), or null.
	 * Not {@code getFlows()}: a placed far call carries its computed target there as well.
	 */
	private static Address calleeOf(Instruction jsr) {
		Address callee = null;
		for (Reference ref : jsr.getReferencesFrom()) {
			RefType t = ref.getReferenceType();
			if (t.isCall() && !t.isComputed()) {
				if (callee != null && !callee.equals(ref.getToAddress())) {
					return null;
				}
				callee = ref.getToAddress();
			}
		}
		return callee;
	}

	private static AddressSpace spaceOf(Instruction i) {
		return i.getMinAddress().getAddressSpace();
	}

	/**
	 * The selection gate of the zero-page-parameter shape: a run from {@code thunk} with
	 * everything unknown reaches a mechanism write, then reads the switchable window ({@link #windowTest}), then an indirect
	 * {@code JMP (abs)} (a bank-switch helper whose table is in the fixed bank, or that jumps through a RAM pointer it
	 * never loaded from the new bank, is not this shape).
	 * {@code via} is the first {@code JSR} to it, only to pick the address space and block the
	 * ROM reads are seen from.
	 */
	private static Gate gate(Program program, BankContext ctx, Instruction via, Address thunk) {
		MemoryBlock block = program.getMemory().getBlock(via.getMinAddress());
		if (block == null) {
			return new Gate(false, Set.of());
		}
		Listing listing = program.getListing();
		AddressSpace space = spaceOf(via);
		AddressSpace dflt = program.getAddressFactory().getDefaultAddressSpace();
		PartialInterpreter6502.FarCallOutcome out = PartialInterpreter6502.runFarCallFrom(
			homeAndFixedRom(program, space, block), null,
			(int) thunk.getOffset(), -1, mechanismTest(ctx, listing, space, dflt),
			windowTest(program, dflt), GATE_STATES);
		return new Gate(!out.declined() && out.indirectAfterMech() && out.bankedWordRead(),
			out.calledTargets());
	}

	/** A callee's gate outcome and every {@code JSR} target its all-unknown run executed. */
	private record Gate(boolean passes, Set<Integer> calls) {}

	/**
	 * The ROM view of a caller at {@code space}/{@code block}: its own block's bytes in the
	 * switchable window, and the FIXED bank (and anything else outside every window) from the
	 * default space. {@link CalleeFilledJumpPointerAnalyzer#romOf} alone answers unknown for the
	 * fixed bank when the caller sits in a banked overlay (the overlay space's address resolves to
	 * another block), which hides the thunk from every caller in unreached banked code.
	 */
	private static IntUnaryOperator homeAndFixedRom(Program program, AddressSpace space,
			MemoryBlock block) {
		AddressSpace dflt = program.getAddressFactory().getDefaultAddressSpace();
		IntUnaryOperator home = CalleeFilledJumpPointerAnalyzer.romOf(program, space, block);
		IntPredicate window = windowTest(program, dflt);
		Memory memory = program.getMemory();
		return addr -> {
			int a = addr & 0xffff;
			if (window.test(a)) {
				return home.applyAsInt(a);
			}
			MemoryBlock b = memory.getBlock(dflt.getAddress(a));
			if (b == null || !b.isInitialized() || b.isVolatile() || b.isWrite()) {
				return -1;
			}
			try {
				return memory.getByte(dflt.getAddress(a)) & 0xff;
			}
			catch (MemoryAccessException e) {
				return -1;
			}
		};
	}

	/**
	 * Whether a 16-bit address is in a switchable window: its home block is overlapped by another
	 * bank's overlay ({@link SplitDispatchTableAnalyzer#isBanked}). The fixed bank is not, so a
	 * table there (MMC1's {@code $C51F}) is not "read from the new bank".
	 */
	private static IntPredicate windowTest(Program program, AddressSpace dflt) {
		Map<MemoryBlock, Boolean> memo = new HashMap<>();
		return addr -> {
			MemoryBlock b = program.getMemory().getBlock(dflt.getAddress(addr & 0xffff));
			return b != null &&
				memo.computeIfAbsent(b, k -> SplitDispatchTableAnalyzer.isBanked(program, k));
		};
	}

	private static IntPredicate mechanismTest(BankContext ctx, Listing listing,
			AddressSpace space, AddressSpace dflt) {
		return pc -> {
			Instruction w = instructionAtOffset(listing, space, dflt, pc);
			return w != null && ctx.isMechanismWrite(w);
		};
	}

	/**
	 * The first instruction of the straight-line run ending at {@code jsr}: walks back over
	 * instructions in the same block that only fall through to their successor and that nothing
	 * else flows into (the first instruction of the run may be a branch target; a label or
	 * incoming jump into the middle ends it), at most {@link #MAX_PREAMBLE} of them.
	 */
	static Instruction preambleStart(Program program, Instruction jsr) {
		MemoryBlock block = program.getMemory().getBlock(jsr.getMinAddress());
		Instruction cur = jsr;
		for (int n = 0; n < MAX_PREAMBLE && !hasIncomingFlow(cur); n++) {
			Instruction prev = cur.getPrevious();
			if (prev == null || block == null || !block.contains(prev.getMinAddress()) ||
				!prev.getFlowType().isFallthrough() ||
				!cur.getMinAddress().equals(prev.getFallThrough())) {
				break;
			}
			cur = prev;
		}
		return cur;
	}

	private static boolean hasIncomingFlow(Instruction instr) {
		ReferenceIterator refs = instr.getReferenceIteratorTo();
		while (refs.hasNext()) {
			RefType t = refs.next().getReferenceType();
			if (t.isFlow() && !t.isFallthrough()) {
				return true;
			}
		}
		return false;
	}

	/**
	 * ROM reads once the run has recorded a mechanism write ({@link
	 * PartialInterpreter6502.BankedRom}): an address in a switchable window reads the byte of the
	 * bank the write's value selected; anything the state does not place (the fixed bank, RAM)
	 * reads as the plain home view; and a write of an unknown value reads the home view too (the
	 * run then records an unknown bank and its result is declined, never used).
	 */
	private static PartialInterpreter6502.BankedRom bankedReader(Program program, BankContext ctx,
			Listing listing, AddressSpace space, AddressSpace dflt, IntUnaryOperator plain,
			Map<Long, BankState> stateMemo) {
		Memory memory = program.getMemory();
		return (mechPc, mechValue, addr) -> {
			if (mechValue < 0) {
				return plain.applyAsInt(addr);
			}
			long key = (long) (mechPc & 0xffff) << 16 | (mechValue & 0xff) | ((long) space.getSpaceID() << 32);
			BankState state;
			if (stateMemo.containsKey(key)) {
				state = stateMemo.get(key);
			}
			else {
				Instruction w = instructionAtOffset(listing, space, dflt, mechPc);
				state = w == null ? null : ctx.stateForMechanismWrite(w, mechValue);
				stateMemo.put(key, state);
			}
			if (state == null) {
				return plain.applyAsInt(addr);
			}
			Address r = ctx.resolveUnder(state, dflt.getAddress(addr & 0xffff));
			if (r == null) {
				return plain.applyAsInt(addr);
			}
			MemoryBlock b = memory.getBlock(r);
			if (b == null || !b.isInitialized() || b.isVolatile()) {
				return -1;
			}
			try {
				return memory.getByte(r) & 0xff;
			}
			catch (MemoryAccessException e) {
				return -1;
			}
		};
	}

	/**
	 * Whether the bytes at {@code target} decode as code: from the target, every instruction is a
	 * documented NMOS one (no {@code BRK}, nothing undocumented), until either
	 * {@link #MIN_TARGET_INSTRUCTIONS} instructions have decoded or an {@code RTS}/{@code RTI}/{@code
	 * JMP}/{@code JSR} has (that instruction included, and its operand bytes not inspected: a
	 * routine may be a lone {@code RTS}, or a {@code JSR} followed by inline data). At least one.
	 */
	static boolean decodesAsCode(Program program, Address target) {
		Memory memory = program.getMemory();
		MemoryBlock block = memory.getBlock(target);
		if (block == null || !block.isInitialized()) {
			return false;
		}
		Address at = target;
		try {
			for (int n = 1; n <= MIN_TARGET_INSTRUCTIONS; n++) {
				int op = memory.getByte(at) & 0xff;
				int len = Nmos6502.length(op);
				if (len == 0) {
					return false;
				}
				if (op == 0x60 || op == 0x40 || op == 0x4c || op == 0x6c || op == 0x20 ||
					n == MIN_TARGET_INSTRUCTIONS) {
					return true;
				}
				at = at.add(len);
				if (!block.contains(at)) {
					return false;
				}
			}
		}
		catch (MemoryAccessException | AddressOutOfBoundsException e) {
			return false;
		}
		return false;
	}

	/** One pass's shared state for the zero-page shape: memoized bank states, tables already
	 *  seeded (per thunk and bank), and what was seeded. */
	private static final class ZpPass {
		final Map<Long, BankState> stateMemo = new HashMap<>();
		final Set<Long> seeded = new HashSet<>();
		int tables;
		int entries;
		/** Sites left silent (not placed, no NOTE), by reason: diagnostics for the log line. */
		final Map<String, Integer> silent = new java.util.TreeMap<>();
		/** Zero-page sites visited (gated callee), placed or not. */
		int visited;
	}

	/** The most entries one far-call table is allowed to have (a runaway bound; dbz's is 19). */
	static final int MAX_TABLE_ENTRIES = 128;
	/** Most sweeps of one {@code added} call (each seeds tables the previous round's placements found). */
	static final int MAX_ROUNDS = 8;

	/**
	 * Seeds the far-call table the placed site {@code hit} read its target from (bead grm-m95.4).
	 * Provenance: among the window addresses the run read after the switch, the entry address E
	 * whose word in the switched bank is the target; used only when unique. The table's bounds
	 * are then found from E alone: walk back in steps of 2 while the previous entry is 0 or a
	 * pointer into the window (and in E's block), then walk forward from there while the address is
	 * below the lowest nonzero pointer seen (the first routine starts where the table ends), stopping
	 * at the first nonzero entry outside the window. Every nonzero entry whose target decodes as
	 * code in that bank is disassembled and made a function, its entry typed as a word with a DATA
	 * reference to it and an EOL comment. Once per (thunk, bank) and pass; idempotent over passes.
	 */
	private void seedTable(Program program, BankContext ctx, Address thunk, ZpPass zp,
			PartialInterpreter6502.FarCallHit hit, Set<Integer> reads,
			PartialInterpreter6502.BankedRom banked, IntPredicate window, BankState state,
			AddressSpace dflt) {
		if (reads == null) {
			return;
		}
		int lo = hit.target() & 0xff;
		int hi = hit.target() >> 8;
		Integer e = null;
		for (int r : reads) {
			if (reads.contains(r + 1) && banked.read(hit.mechPc(), hit.mechValue(), r) == lo &&
				banked.read(hit.mechPc(), hit.mechValue(), r + 1) == hi) {
				if (e != null) {
					return; // ambiguous provenance: no seeding evidence from this site
				}
				e = r;
			}
		}
		if (e == null) {
			return;
		}
		long key = thunk.getOffset() << 16 | hit.mechValue();
		if (!zp.seeded.add(key)) {
			return;
		}
		MemoryBlock home = program.getMemory().getBlock(dflt.getAddress(e));
		java.util.function.IntFunction<Integer> word = a -> {
			int l = banked.read(hit.mechPc(), hit.mechValue(), a);
			int h = banked.read(hit.mechPc(), hit.mechValue(), a + 1);
			return l < 0 || h < 0 ? null : l | h << 8;
		};
		int min = hit.target();
		int base = e;
		while (true) {
			int prev = base - 2;
			if (prev < 0 || !window.test(prev) || !window.test(prev + 1) ||
				!java.util.Objects.equals(home,
					program.getMemory().getBlock(dflt.getAddress(prev)))) {
				break;
			}
			Integer w = word.apply(prev);
			if (w == null || (w != 0 && !window.test(w))) {
				break;
			}
			base = prev;
			if (w != 0) {
				min = Math.min(min, w);
			}
		}
		List<int[]> entries = new ArrayList<>();
		for (int a = base; a + 1 < min && window.test(a) && entries.size() < MAX_TABLE_ENTRIES; a += 2) {
			Integer w = word.apply(a);
			if (w == null || (w != 0 && !window.test(w))) {
				break;
			}
			entries.add(new int[] { a, w });
			if (w != 0) {
				min = Math.min(min, w);
			}
		}
		boolean hasE = false;
		for (int[] en : entries) {
			hasE |= en[0] == e;
		}
		if (!hasE) {
			return;
		}
		zp.tables++;
		Listing listing = program.getListing();
		for (int k = 0; k < entries.size(); k++) {
			int[] en = entries.get(k);
			Address at = ctx.resolveUnder(state, dflt.getAddress(en[0]));
			if (at == null || en[1] == 0) {
				continue;
			}
			Address target = ctx.resolveUnder(state, dflt.getAddress(en[1]));
			if (target == null || !decodesAsCode(program, target)) {
				continue;
			}
			try {
				if (listing.getInstructionContaining(at) == null &&
					listing.getDefinedDataContaining(at) == null) {
					DataUtilities.createData(program, at, WordDataType.dataType, 2,
						ClearDataMode.CLEAR_ALL_UNDEFINED_CONFLICT_DATA);
				}
			}
			catch (Exception ex) {
				// something else owns the entry's bytes: leave it
			}
			boolean has = false;
			for (Reference ref : program.getReferenceManager().getReferencesFrom(at)) {
				has |= ref.getToAddress().equals(target);
			}
			if (!has) {
				program.getReferenceManager().addMemoryReference(at, target, RefType.DATA,
					SourceType.ANALYSIS, 0);
			}
			AnalyzerCommentRecord.append(program, at, CommentType.EOL, "far-call table entry " + k +
				" of bank $" + Integer.toHexString(hit.mechValue()) + " via " + thunk + " (grm-m95.4)",
				"far-call table entry ");
			if (listing.getInstructionAt(target) == null) {
				AddressSet one = new AddressSet(target, target);
				new DisassembleCommand(one, null, true).applyTo(program);
				AutoAnalysisManager.getAnalysisManager(program).createFunction(target, false);
				zp.entries++;
			}
		}
	}

	private Result resolveZeroPage(Program program, BankContext ctx, Instruction jsr, Address thunk,
			ZpPass zp, TaskMonitor monitor) throws CancelledException {
		Map<Long, BankState> stateMemo = zp.stateMemo;
		Listing listing = program.getListing();
		AddressSpace space = spaceOf(jsr);
		AddressSpace dflt = program.getAddressFactory().getDefaultAddressSpace();
		MemoryBlock block = program.getMemory().getBlock(jsr.getMinAddress());
		Address after = jsr.getMaxAddress().next();
		if (block == null || after == null) {
			return Result.NONE;
		}
		monitor.checkCancelled();
		zp.visited++;
		IntUnaryOperator plain = homeAndFixedRom(program, space, block);
		Instruction start = preambleStart(program, jsr);
		PartialInterpreter6502.BankedRom banked =
			bankedReader(program, ctx, listing, space, dflt, plain, stateMemo);
		IntPredicate window = windowTest(program, dflt);
		PartialInterpreter6502.FarCallOutcome out = PartialInterpreter6502.runFarCallFrom(plain,
			banked, (int) start.getMinAddress().getOffset(), (int) after.getOffset(),
			mechanismTest(ctx, listing, space, dflt), window, SITE_STATES);
		if (out.declined()) {
			return declineZp(program, jsr, "the thunk run exceeded its state cap");
		}
		Set<Address> targets = new LinkedHashSet<>();
		Integer bank = null;
		PartialInterpreter6502.FarCallHit placedHit = null;
		BankState placedState = null;
		Map<Address, PartialInterpreter6502.FarCallHit> hitOfTarget = new LinkedHashMap<>();
		String failure = null;
		// Only a failure that says the site IS this shape and cannot be placed is worth a NOTE:
		// the gate is a shape test, and an ordinary bank-switch helper that reads a table in the
		// new bank also passes it, so its "not determined" is silence, not a finding.
		boolean noteWorthy = false;
		for (PartialInterpreter6502.FarCallHit hit : out.hits()) {
			Instruction write = instructionAtOffset(listing, space, dflt, hit.mechPc());
			if (write == null || hit.mechValue() < 0) {
				failure = "the bank is not known at this site (the preamble leaves it unknown)";
				noteWorthy = true;
				continue;
			}
			BankState state = ctx.stateForMechanismWrite(write, hit.mechValue());
			if (state == null) {
				failure = "bank value $" + Integer.toHexString(hit.mechValue()) +
					" does not pin the mechanism's bank field";
				continue;
			}
			if (!out.readAfterMech().contains(hit)) {
				failure = "the target word was not read after the bank switch";
				continue;
			}
			Address homeTarget = dflt.getAddress(hit.target());
			Address target = hit.target() == 0 ? null : ctx.resolveUnder(state, homeTarget);
			if (target == null) {
				failure = "destination " + homeTarget + " is not in the switched window under " + state;
				continue;
			}
			if (!decodesAsCode(program, target)) {
				noteWorthy = true;
				failure = "target " + target + " (bank $" + Integer.toHexString(hit.mechValue()) +
					") does not decode as code";
				continue;
			}
			targets.add(target);
			hitOfTarget.putIfAbsent(target, hit);
			bank = hit.mechValue();
			placedHit = hit;
			placedState = state;
		}
		if (targets.isEmpty()) {
			if (failure == null) {
				if (!out.unknownBank()) {
					zp.silent.merge(out.indirectAfterMech() ? "no hit (target word unknown)" : "no jump reached", 1,
						Integer::sum);
					return Result.NONE;
				}
				failure = "the bank is not known at this site (the preamble leaves it unknown)";
				noteWorthy = true;
			}
			if (!noteWorthy) {
				zp.silent.merge(failure, 1, Integer::sum);
			}
			return noteWorthy ? declineZp(program, jsr, failure) : Result.NONE;
		}
		if (targets.size() > 1) {
			Result dispatched = placeTableDispatch(program, jsr, out, plain, hitOfTarget,
				space, dflt, monitor);
			if (dispatched != null) {
				return dispatched;
			}
			return declineZp(program, jsr, "the thunk reaches " + targets.size() + " targets " + targets);
		}
		Address target = targets.iterator().next();
		seedTable(program, ctx, thunk, zp, placedHit, out.windowReads().get(placedHit), banked,
			window, placedState, dflt);
		if (hasComputedRef(jsr, target)) {
			return Result.NONE;
		}
		IndirectJumpConstantPointerAnalyzer.applyTarget(program, listing, jsr, target, monitor);
		AnalyzerCommentRecord.append(program, jsr.getMinAddress(), CommentType.EOL,
			COMMENT_PREFIX + "bank $" + Integer.toHexString(bank) + " " + target, COMMENT_PREFIX);
		AnalyzerLog.debug(this, "zero-page-param far call at " + jsr.getMinAddress() + " -> " + target);
		return Result.PLACED;
	}

	/** Prefix of the EOL comment a table dispatch leaves on its {@code JMP (P)} (grm-m95.6). */
	static final String DISPATCH_PREFIX = "table dispatch -> ";

	/** A hit's table provenance: the entry address read for its bank and for its pointer word. */
	private record Slot(PartialInterpreter6502.FarCallHit hit, int bankAt, int pointerAt) {}

	/**
	 * The BANK-TABLE + POINTER-TABLE DISPATCH shape (bead grm-m95.6, rygar {@code $C15B}): one
	 * {@code JMP (P)} that, over a loop of slots, is entered once per slot with that slot's bank
	 * written to the mechanism and that slot's handler word in {@code P}. The run executes the
	 * loop with a concrete index, so each hit's bank and pointer are the SAME iteration's, and the
	 * loop's own compare bounds the index; what the run cannot say is where the two tables are, so
	 * that is read off the fixed-bank addresses each path read: the pointer entry is the unique
	 * word pair equal to the target, the bank entry the unique other byte equal to the bank (not the
	 * mechanism's own bus-conflict read). The proof of one shared index is arithmetic: entry
	 * offsets must satisfy {@code (pointerAt - pointerBase) / 2 == bankAt - bankBase} for every
	 * slot. Anything ambiguous or inconsistent returns null (the caller then declines as before).
	 * Places a computed reference from the {@code JMP (P)} to every live slot's target (a null
	 * pointer is a skipped slot), a comment, and types the entries read as byte and word data
	 * with a reference from each word to its handler. Returns null when the shape is not proven,
	 * PLACED when something new was added, NONE when it was all there already.
	 */
	private Result placeTableDispatch(Program program, Instruction jsr,
			PartialInterpreter6502.FarCallOutcome out, IntUnaryOperator plain,
			Map<Address, PartialInterpreter6502.FarCallHit> hitOfTarget, AddressSpace space,
			AddressSpace dflt, TaskMonitor monitor) throws CancelledException {
		Listing listing = program.getListing();
		Integer jumpPc = null;
		for (PartialInterpreter6502.FarCallHit h : out.hits()) {
			if (jumpPc != null && jumpPc != h.jumpPc()) {
				return null;
			}
			jumpPc = h.jumpPc();
		}
		Instruction jump = jumpPc == null ? null : instructionAtOffset(listing, space, dflt, jumpPc);
		if (jump == null || !"JMP".equals(jump.getMnemonicString()) ||
			!jump.getFlowType().isComputed()) {
			return null;
		}
		Set<PartialInterpreter6502.FarCallHit> live = new HashSet<>(hitOfTarget.values());
		List<Slot> slots = new ArrayList<>();
		for (PartialInterpreter6502.FarCallHit h : out.hits()) {
			Slot slot = slotOf(h, out, plain);
			if (slot == null) {
				if (live.contains(h)) {
					return null;
				}
				continue;
			}
			slots.add(slot);
		}
		int pointerBase = Integer.MAX_VALUE;
		int bankBase = Integer.MAX_VALUE;
		for (Slot sl : slots) {
			pointerBase = Math.min(pointerBase, sl.pointerAt());
			bankBase = Math.min(bankBase, sl.bankAt());
		}
		Set<Integer> indices = new HashSet<>();
		for (Slot sl : slots) {
			int p = sl.pointerAt() - pointerBase;
			if ((p & 1) != 0 || p / 2 != sl.bankAt() - bankBase || !indices.add(p / 2)) {
				return null;
			}
		}
		if (!slots.stream().map(Slot::hit).collect(java.util.stream.Collectors.toSet())
				.containsAll(live)) {
			return null;
		}
		int added = 0;
		for (Map.Entry<Address, PartialInterpreter6502.FarCallHit> e : hitOfTarget.entrySet()) {
			monitor.checkCancelled();
			if (!hasComputedRef(jump, e.getKey())) {
				IndirectJumpConstantPointerAnalyzer.applyTarget(program, listing, jump, e.getKey(),
					monitor);
				added++;
			}
		}
		for (Slot sl : slots) {
			typeEntry(program, dflt, sl.bankAt(), ByteDataType.dataType, 1, null);
			Address target = null;
			for (Map.Entry<Address, PartialInterpreter6502.FarCallHit> e : hitOfTarget.entrySet()) {
				if (e.getValue().equals(sl.hit())) {
					target = e.getKey();
				}
			}
			typeEntry(program, dflt, sl.pointerAt(), WordDataType.dataType, 2, target);
		}
		AnalyzerCommentRecord.append(program, jump.getMinAddress(), CommentType.EOL,
			DISPATCH_PREFIX + hitOfTarget.size() + " live slot(s); bank table $" +
				Integer.toHexString(bankBase) + ", pointer table $" + Integer.toHexString(pointerBase) +
				" (grm-m95.6)",
			DISPATCH_PREFIX);
		AnalyzerLog.debug(this, "table dispatch at " + jump.getMinAddress() + ": " +
			hitOfTarget.size() + " slot(s) from the call at " + jsr.getMinAddress());
		return added > 0 ? Result.PLACED : Result.NONE;
	}

	/** The unique bank and pointer entries a hit's run read in the fixed bank, or null. */
	private static Slot slotOf(PartialInterpreter6502.FarCallHit h,
			PartialInterpreter6502.FarCallOutcome out, IntUnaryOperator plain) {
		Set<Integer> reads = out.fixedReads().get(h);
		Integer mechAddr = out.mechAddrs().get(h);
		if (reads == null || mechAddr == null || h.mechValue() < 0) {
			return null;
		}
		List<Integer> pointers = new ArrayList<>();
		for (int r : reads) {
			if (reads.contains(r + 1) && plain.applyAsInt(r) == (h.target() & 0xff) &&
				plain.applyAsInt(r + 1) == (h.target() >> 8)) {
				pointers.add(r);
			}
		}
		if (pointers.size() != 1) {
			return null;
		}
		int pointer = pointers.get(0);
		List<Integer> banks = new ArrayList<>();
		for (int r : reads) {
			if (r != mechAddr && r != pointer && r != pointer + 1 &&
				plain.applyAsInt(r) == h.mechValue()) {
				banks.add(r);
			}
		}
		return banks.size() == 1 ? new Slot(h, banks.get(0), pointer) : null;
	}

	/** Types a table entry as data (if nothing else owns its bytes) and refs a word to its handler. */
	private static void typeEntry(Program program, AddressSpace dflt, int at,
			ghidra.program.model.data.DataType type, int len, Address target) {
		Listing listing = program.getListing();
		Address a = dflt.getAddress(at);
		try {
			if (listing.getInstructionContaining(a) == null &&
				listing.getDefinedDataContaining(a) == null) {
				DataUtilities.createData(program, a, type, len,
					ClearDataMode.CLEAR_ALL_UNDEFINED_CONFLICT_DATA);
			}
		}
		catch (Exception ex) {
			return; // something else owns the entry's bytes: leave it
		}
		if (target == null) {
			return;
		}
		for (Reference ref : program.getReferenceManager().getReferencesFrom(a)) {
			if (ref.getToAddress().equals(target)) {
				return;
			}
		}
		program.getReferenceManager().addMemoryReference(a, target, RefType.DATA,
			SourceType.ANALYSIS, 0);
	}

	private Result declineZp(Program program, Instruction jsr, String reason) {
		if (program.getBookmarkManager().getBookmark(jsr.getMinAddress(), BookmarkType.NOTE,
			ZP_CATEGORY) != null) {
			return Result.NONE;
		}
		program.getBookmarkManager().setBookmark(jsr.getMinAddress(), BookmarkType.NOTE, ZP_CATEGORY,
			"declined as a zero-page-parameter far call: " + reason);
		return Result.DECLINED;
	}

	private static boolean hasComputedCall(Instruction site) {
		for (Reference ref : site.getReferencesFrom()) {
			if (ref.getReferenceType().isComputed() && ref.getReferenceType().isCall()) {
				return true;
			}
		}
		return false;
	}

	private enum Result { PLACED, DECLINED, NONE }

	private Result resolve(Program program, BankContext ctx, Instruction jsr, Address thunk,
			TaskMonitor monitor) throws CancelledException {
		Listing listing = program.getListing();
		AddressSpace space = jsr.getMinAddress().getAddressSpace();
		MemoryBlock block = program.getMemory().getBlock(jsr.getMinAddress());
		Address after = jsr.getMaxAddress().next();
		if (block == null || after == null) {
			return Result.NONE;
		}
		AddressSpace dflt = program.getAddressFactory().getDefaultAddressSpace();
		PartialInterpreter6502.FarCallOutcome out = PartialInterpreter6502.runInlineThunk(
			CalleeFilledJumpPointerAnalyzer.romOf(program, space, block),
			(int) thunk.getOffset(), (int) jsr.getMaxAddress().getOffset(), pc -> {
				Instruction w = instructionAtOffset(listing, space, dflt, pc);
				return w != null && ctx.isMechanismWrite(w);
			});
		if (out.declined()) {
			return decline(program, jsr, "the thunk run exceeded its state cap");
		}
		if (out.hits().isEmpty()) {
			return Result.NONE; // a return-discarding helper that is not an inline-argument far call
		}
		Set<Address> targets = new LinkedHashSet<>();
		Integer bank = null;
		String failure = null;
		for (PartialInterpreter6502.FarCallHit hit : out.hits()) {
			Instruction write = instructionAtOffset(listing, space, dflt, hit.mechPc());
			if (write == null || hit.mechValue() < 0) {
				failure = "the thunk's bank value is not known at this site";
				continue;
			}
			BankState state = ctx.stateForMechanismWrite(write, hit.mechValue());
			if (state == null) {
				failure = "bank value $" + Integer.toHexString(hit.mechValue()) +
					" does not pin the mechanism's bank field";
				continue;
			}
			Address homeTarget = dflt.getAddress(hit.target());
			Address target = ctx.resolveUnder(state, homeTarget);
			if (target == null) {
				failure = "destination " + homeTarget + " is not determined by bank state " + state;
				continue;
			}
			if (!FarCallTrampoline.landsOnJumpEntry(program, target)) {
				failure = "target " + target + " (bank $" + Integer.toHexString(hit.mechValue()) +
					") is not a JMP/JSR entry";
				continue;
			}
			targets.add(target);
			bank = hit.mechValue();
		}
		if (targets.isEmpty()) {
			return decline(program, jsr, failure == null ? "no corroborated target" : failure);
		}
		if (targets.size() > 1) {
			return decline(program, jsr, "the thunk reaches " + targets.size() + " targets " + targets);
		}
		Address target = targets.iterator().next();
		boolean fresh = !hasComputedRef(jsr, target);
		layInline(program, after);
		if (fresh) {
			IndirectJumpConstantPointerAnalyzer.applyTarget(program, listing, jsr, target, monitor);
			AnalyzerCommentRecord.append(program, jsr.getMinAddress(), CommentType.EOL,
				COMMENT_PREFIX + "bank $" + Integer.toHexString(bank) + " " + target, COMMENT_PREFIX);
			AnalyzerLog.debug(this, "inline-arg far call at " + jsr.getMinAddress() + " -> " + target);
			return Result.PLACED;
		}
		return Result.NONE;
	}

	private static Instruction instructionAtOffset(Listing listing, AddressSpace space,
			AddressSpace dflt, int pc) {
		Instruction i = listing.getInstructionAt(space.getAddress(pc & 0xffff));
		return i != null ? i : listing.getInstructionAt(dflt.getAddress(pc & 0xffff));
	}

	private static boolean hasComputedRef(Instruction site, Address target) {
		for (Reference ref : site.getReferencesFrom()) {
			if (ref.getToAddress().equals(target) && ref.getReferenceType().isComputed()) {
				return true;
			}
		}
		return false;
	}

	/** The three inline bytes stop decoding as code: {@code byte}, {@code word}. */
	private static void layInline(Program program, Address after) {
		Listing listing = program.getListing();
		try {
			for (int k = 0; k < INLINE_BYTES; k++) {
				Instruction covering = listing.getInstructionContaining(after.add(k));
				if (covering != null &&
					PopReturnHelperAnalyzer.clearable(program, covering.getMinAddress())) {
					listing.clearCodeUnits(covering.getMinAddress(), covering.getMaxAddress(),
						false);
				}
			}
			DataUtilities.createData(program, after, ByteDataType.dataType, 1,
				ClearDataMode.CLEAR_ALL_UNDEFINED_CONFLICT_DATA);
			DataUtilities.createData(program, after.add(1), WordDataType.dataType, 2,
				ClearDataMode.CLEAR_ALL_UNDEFINED_CONFLICT_DATA);
		}
		catch (Exception e) {
			// an instruction something else flows into still covers the bytes: leave it
		}
	}

	private Result decline(Program program, Instruction jsr, String reason) {
		if (program.getBookmarkManager().getBookmark(jsr.getMinAddress(), BookmarkType.NOTE,
			BOOKMARK_CATEGORY) != null) {
			return Result.NONE;
		}
		program.getBookmarkManager().setBookmark(jsr.getMinAddress(), BookmarkType.NOTE,
			BOOKMARK_CATEGORY, "declined as an inline-argument far call: " + reason);
		return Result.DECLINED;
	}
}
