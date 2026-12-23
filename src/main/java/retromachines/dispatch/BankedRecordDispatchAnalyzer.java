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

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.Analyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.lang.Register;
import ghidra.program.model.lang.RegisterValue;
import ghidra.program.model.listing.BookmarkType;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.ContextChangeException;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.ProgramContext;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

import retromachines.support.AnalyzerGates;
import retromachines.support.AnalyzerLog;
import retromachines.w65816.W65816WidthEffects;
import retromachines.banking.BankContext;
import retromachines.banking.FarCallTrampolineAnalyzer;
/**
 * Places the targets of a bank-qualified record dispatch (grm-gipk.45; logic, idiom, bounds and
 * declines in {@link BankedRecordDispatch}): a {@code JMP (P)} whose pointer and bank come from
 * 3-byte {@code (bank, lo, hi)} records, the bank committed by a helper the dispatch calls.
 *
 * <p><b>Per site</b>, for a {@code JMP (P)} that carries no computed reference yet: lays the
 * records as a byte array with an end-of-line comment naming the record count, adds a {@link
 * RefType#COMPUTED_JUMP} mnemonic reference from the {@code JMP} to every placed target,
 * disassembles each one not yet code (flowing the {@code JMP}'s context register, as {@link
 * TwoLevelPointerDispatchAnalyzer} does) and schedules a function there. The table is laid
 * before any target is disassembled, so disassembly cannot run over it. A site that has the
 * shape but cannot be resolved is declined with a NOTE bookmark (category {@value
 * #BOOKMARK_CATEGORY}) saying why; the bookmark is removed if a later round resolves it. A site
 * whose helper is not disassembled yet gets no verdict and is offered again.
 *
 * <p><b>Switch override.</b> As for the two-level dispatch (grm-gipk.24): written now when a
 * function already holds the {@code JMP}, else deferred to {@link
 * JumpTableOverrideRelocatorAnalyzer}, which calls {@link #writeDeferredOverride}.
 *
 * <p><b>When it runs.</b> Beside {@link FarCallTrampolineAnalyzer}, after reference analysis,
 * rescanning every indirect jump (the helper may be disassembled after the {@code JMP}); the
 * placement is idempotent. Gated on a banked-board import of a 6502-family language.
 */
public class BankedRecordDispatchAnalyzer extends AbstractAnalyzer {

	private static final String NAME = "Retro Banked Record Dispatch";
	private static final String DESCRIPTION =
		"Places the targets of a JMP (P) dispatch through (bank, lo, hi) records whose bank a " +
			"helper commits from a RAM cell, each in its own bank's overlay (grm-gipk.45).";

	static final String BOOKMARK_CATEGORY = "Banked record dispatch";

	public BankedRecordDispatchAnalyzer() {
		super(NAME, DESCRIPTION, AnalyzerType.INSTRUCTION_ANALYZER);
		setPriority(AnalysisPriority.REFERENCE_ANALYSIS);
		setDefaultEnablement(true);
		setSupportsOneTimeAnalysis();
	}

	@Override
	public boolean canAnalyze(Program program) {
		return (AnalyzerGates.is6502OrSpc700(program) || W65816WidthEffects.applies(program)) &&
			BankContext.isBankedImport(program);
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
			throws CancelledException {
		BankContext ctx = BankContext.forProgram(program);
		if (ctx == null) {
			return false;
		}
		Listing listing = program.getListing();
		List<BankedRecordDispatch.Shape> shapes = new ArrayList<>();
		InstructionIterator it = listing.getInstructions(true);
		while (it.hasNext()) {
			monitor.checkCancelled();
			Instruction instr = it.next();
			if (!IndirectJumpConstantPointer.isIndirectJumpSite(instr) ||
				hasComputedReference(instr)) {
				continue;
			}
			BankedRecordDispatch.Shape shape = BankedRecordDispatch.match(program, instr);
			if (shape != null) {
				shapes.add(shape);
			}
		}
		boolean changed = false;
		for (BankedRecordDispatch.Shape shape : shapes) {
			monitor.checkCancelled();
			BankedRecordDispatch.Resolution r = BankedRecordDispatch.resolve(program, ctx, shape);
			if (r.pending()) {
				continue;
			}
			if (r.declined() != null) {
				if (program.getBookmarkManager().getBookmark(shape.jmp(), BookmarkType.NOTE,
					BOOKMARK_CATEGORY) == null) {
					program.getBookmarkManager().setBookmark(shape.jmp(), BookmarkType.NOTE,
						BOOKMARK_CATEGORY, "declined as a banked record dispatch: " + r.declined());
					changed = true;
				}
				AnalyzerLog.info(this, "site " + shape.jmp() + ": declined, " + r.declined());
				continue;
			}
			apply(program, listing, shape, r, monitor, log);
			changed = true;
		}
		return changed;
	}

	private static boolean hasComputedReference(Instruction instr) {
		for (Reference ref : instr.getReferencesFrom()) {
			if (ref.getReferenceType().isComputed()) {
				return true;
			}
		}
		return false;
	}

	private void apply(Program program, Listing listing, BankedRecordDispatch.Shape shape,
			BankedRecordDispatch.Resolution r, TaskMonitor monitor, MessageLog log)
			throws CancelledException {
		Instruction jmp = listing.getInstructionAt(shape.jmp());
		if (jmp == null) {
			return;
		}
		var stale = program.getBookmarkManager().getBookmark(shape.jmp(), BookmarkType.NOTE,
			BOOKMARK_CATEGORY);
		if (stale != null) {
			program.getBookmarkManager().removeBookmark(stale);
		}
		int count = r.records().size();
		if (JumpTableArrays.layBytes(program, shape.table(), BankedRecordDispatch.STRIDE * count)) {
			listing.setComment(shape.table(), CommentType.EOL,
				count + " (bank, lo, hi) records read by the dispatch at " + shape.jmp());
		}
		else {
			AnalyzerLog.warn(this, log, "site " + shape.jmp() + ": could not lay the " + count +
				" records at " + shape.table());
		}
		ProgramContext programContext = program.getProgramContext();
		Register baseContextRegister = programContext.getBaseContextRegister();
		RegisterValue siteContext = null;
		if (baseContextRegister != null) {
			siteContext = programContext.getFlowValue(
				programContext.getRegisterValue(baseContextRegister, jmp.getMinAddress()));
		}
		AutoAnalysisManager analysisManager = AutoAnalysisManager.getAnalysisManager(program);
		List<Address> targets = new ArrayList<>(BankedRecordDispatch.targets(r.records()));
		for (Address t : targets) {
			monitor.checkCancelled();
			jmp.addMnemonicReference(t, RefType.COMPUTED_JUMP, SourceType.ANALYSIS);
			if (listing.getInstructionAt(t) == null) {
				try {
					InlineJumpTableDispatchAnalyzer.setTargetContext(program, programContext, t,
						siteContext);
				}
				catch (ContextChangeException e) {
					continue; // another thread raced the same target; leave it alone
				}
				DisassembleCommand cmd = new DisassembleCommand(new AddressSet(t), null, true);
				cmd.applyTo(program);
				InlineJumpTableDispatchAnalyzer.followDroppedFlows(program, listing,
					cmd.getDisassembledAddressSet(), monitor);
			}
			analysisManager.createFunction(t, false);
		}
		Function owner = program.getFunctionManager().getFunctionContaining(jmp.getMinAddress());
		if (owner != null) {
			TwoLevelPointerDispatchAnalyzer.writeOverride(this, program, owner, jmp.getMinAddress(),
				targets, log);
		}
		AnalyzerLog.info(this, "site " + shape.jmp() + ": " + count + " record(s) at " +
			shape.table() + ", " + targets.size() + " target(s); ended: " + r.endNote());
	}

	/**
	 * The deferred half of the switch override: called by {@link
	 * JumpTableOverrideRelocatorAnalyzer} for each computed jump in a newly created function.
	 * Writes the override when {@code jmp} is a dispatch this analyzer resolved (it is still the
	 * recognized shape, and carries {@code ANALYSIS} computed-jump references) and has none yet.
	 *
	 * @return whether an override was written
	 */
	static boolean writeDeferredOverride(Analyzer analyzer, Program program, Function function,
			Instruction jmp, MessageLog log) {
		Address at = jmp.getMinAddress();
		if (JumpTableBoundAnalyzer.alreadyOverridden(program, function, at)) {
			return false;
		}
		List<Address> targets = new ArrayList<>();
		for (Reference ref : jmp.getReferencesFrom()) {
			if (RefType.COMPUTED_JUMP.equals(ref.getReferenceType()) &&
				ref.getSource() == SourceType.ANALYSIS) {
				targets.add(ref.getToAddress());
			}
		}
		if (targets.isEmpty() || BankedRecordDispatch.match(program, jmp) == null) {
			return false;
		}
		return TwoLevelPointerDispatchAnalyzer.writeOverride(analyzer, program, function, at,
			targets, log);
	}
}
