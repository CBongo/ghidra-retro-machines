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

import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Set;
import java.util.function.Predicate;

import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.data.ByteDataType;
import ghidra.program.model.data.DataUtilities;
import ghidra.program.model.data.DataUtilities.ClearDataMode;
import ghidra.program.model.data.WordDataType;
import ghidra.program.model.listing.BookmarkType;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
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
			switch (resolve(program, ctx, jsr, flows[0], monitor)) {
				case PLACED -> placed++;
				case DECLINED -> declined++;
				default -> {
				}
			}
		}
		if (placed > 0 || declined > 0) {
			AnalyzerLog.info(this, "placed " + placed + " inline-argument far call(s), declined " +
				declined);
		}
		return placed > 0;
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
