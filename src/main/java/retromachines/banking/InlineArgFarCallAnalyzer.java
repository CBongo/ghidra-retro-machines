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
import java.util.function.Predicate;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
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
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Reference;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

import retromachines.dataflow.PartialInterpreter6502;
import retromachines.dispatch.CalleeFilledJumpPointerAnalyzer;
import retromachines.dispatch.IndirectJumpConstantPointerAnalyzer;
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
		int placed = 0;
		int declined = 0;
		Map<Address, List<Address>> anchors = new LinkedHashMap<>();
		for (Instruction jsr : listing.getInstructions(true)) {
			monitor.checkCancelled();
			if (!MosOperands.isJsr(jsr)) {
				continue;
			}
			Address[] flows = jsr.getFlows();
			if (flows.length != 1 ||
				!memo.computeIfAbsent(flows[0], a -> discards.test(a))) {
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
		if (placed > 0 || declined > 0) {
			AnalyzerLog.info(this, "placed " + placed + " inline-argument far call(s), declined " +
				declined + "; " + seeded + " unreached stub(s) of an anchored run seeded");
		}
		return placed > 0;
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
