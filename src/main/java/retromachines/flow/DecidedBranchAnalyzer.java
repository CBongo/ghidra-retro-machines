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
package retromachines.flow;

import java.util.Set;

import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.plugin.core.clear.ClearFlowAndRepairCmd;
import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.disassemble.Disassembler;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.lang.Processor;
import ghidra.program.model.listing.Bookmark;
import ghidra.program.model.listing.BookmarkManager;
import ghidra.program.model.listing.BookmarkType;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

import retromachines.support.AnalyzerLog;
import retromachines.dispatch.InlineJumpTableDispatchAnalyzer;
import retromachines.dataflow.StoredValueScanner;
/**
 * Removes the dead fall-through of a conditional branch whose flag is provably set by the
 * instruction before it, and clears the code that only that fall-through reached (grm-kdgv, the
 * listing half of grm-uurl):
 * <pre>
 *   ebef  LDA #$00
 *   ebf1  STA $2006
 *   ebf2  BEQ $EC34   ; Z is always set, so this is always taken
 *   ebf4  .byte ...   ; a palette table -- Ghidra decoded it as code, ending in BRK
 * </pre>
 * The decision is {@link StoredValueScanner#knownBranchOutcome}, the same state-free test the
 * Z2 writer census already uses to skip the impossible successor. For a branch it decides TAKEN,
 * this sets a fall-through override of "none" on the branch -- the record
 * {@link BranchAlwaysPairAnalyzer} keeps for the pair case -- so flow, function bodies and the
 * decompiler stop there. Then, when nothing else flows to the old fall-through address, it
 * clears the code reached only from it ({@link ClearFlowAndRepairCmd}, Ghidra's own "Clear Flow
 * and Repair", which keeps any block something outside the cleared flow still reaches).
 *
 * <p><b>Why it is sound.</b> knownBranchOutcome only decides a branch whose flag setter sits in
 * the same straight-line run with no join in between, so no other path can bring different
 * flags to it. The clear is guarded separately: a FLOW reference, a reference from defined
 * pointer data, an entry point, a function or a non-default label at the fall-through address
 * means something else runs it, and then only the override is set.
 *
 * <p><b>Clearing is a reachability statement, not a data claim.</b> The cleared bytes are often
 * live code in the running game: a multi-entry chain like tmnt's bank 4 {@code b786 LDA #$10 /
 * BNE $b794 / b78a LDA #$11 / BNE $b794 / ...} is entered at each LDA. The listing holds what
 * the analysis has shown reachable (owner ruling, 2026-10-13), so an entry nothing reaches is
 * cleared; but an entry a recognized table points at IS reached. tmnt's are: they are entries of
 * the JumpEngine table at {@code b579 JSR $C702} ({@code $B5A2 = b786, b78a, ...}), which
 * {@link InlineJumpTableDispatchAnalyzer} lays as pointers -- hence the pointer guard
 * (grm-x51h).
 *
 * <p>Provably NOT-taken branches are left alone: Ghidra has no override that drops a
 * conditional branch's target flow. 6502/6510 only: knownBranchOutcome reads Z/N from the low
 * byte, which a 16-bit 65816 accumulator or index register does not honour.
 *
 * @see <a href="urn:bead:grm-kdgv">grm-kdgv</a>
 */
public class DecidedBranchAnalyzer extends AbstractAnalyzer {

	private static final String NAME = "Retro Decided Branch";
	private static final String DESCRIPTION =
		"Removes the dead fall-through after a 6502 conditional branch whose flag is provably " +
			"set by the preceding instruction (LDA #0 / BEQ), and clears code reached only " +
			"from it (grm-kdgv).";

	/** The 8-bit 6502-family ISAs; see the class comment for why the 65816 is excluded. */
	private static final Set<String> SUPPORTED_PROCESSORS = Set.of("6502", "6510");

	public DecidedBranchAnalyzer() {
		super(NAME, DESCRIPTION, AnalyzerType.INSTRUCTION_ANALYZER);
		// Beside BranchAlwaysPairAnalyzer: straight after disassembly, before functions are laid
		// down and before anything reasons about which function contains a store.
		setPriority(AnalysisPriority.BLOCK_ANALYSIS.before());
		setDefaultEnablement(true);
		setSupportsOneTimeAnalysis();
	}

	@Override
	public boolean canAnalyze(Program program) {
		Processor processor = program.getLanguage().getProcessor();
		return processor != null && SUPPORTED_PROCESSORS.contains(processor.toString());
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
			throws CancelledException {
		Listing listing = program.getListing();
		AddressSet clearStarts = new AddressSet();
		int removed = 0;
		for (Instruction branch : listing.getInstructions(set, true)) {
			monitor.checkCancelled();
			if (!isDecidedTaken(program, branch)) {
				continue;
			}
			Address dead = branch.getFallThrough();
			branch.setFallThrough(null);
			removed++;
			dropStaleError(program, dead);
			if (deadCodeStart(program, dead)) {
				clearStarts.add(dead);
				AnalyzerLog.info(this, branch.getMinAddress() + " " + branch +
					" is always taken; clearing flow from " + dead);
			}
			// A function laid down before this ran still has the old body; recompute it.
			Function function = program.getFunctionManager().getFunctionContaining(
				branch.getMinAddress());
			if (function != null) {
				CreateFunctionCmd.fixupFunctionBody(program, function, monitor);
			}
		}
		if (!clearStarts.isEmpty()) {
			// Not clearing data: a defined table in the dead region is someone's claim, not ours.
			new ClearFlowAndRepairCmd(clearStarts, false, false, true).applyTo(program, monitor);
		}
		if (removed > 0) {
			AnalyzerLog.info(this, "removed " + removed + " dead fall-through(s) after a " +
				"decided branch; cleared flow from " + clearStarts.getNumAddresses() +
				" of them");
		}
		return true;
	}

	/** Whether {@code branch} is a conditional branch provably taken, with a live fall-through
	 *  still to remove. Package access for tests. */
	static boolean isDecidedTaken(Program program, Instruction branch) {
		if (!branch.getFlowType().isConditional() || !branch.hasFallthrough() ||
			branch.isFallThroughOverridden()) {
			return false;
		}
		return Boolean.TRUE.equals(StoredValueScanner.knownBranchOutcome(program, branch));
	}

	/**
	 * Whether the instruction at {@code dead} -- the old fall-through of a decided branch -- is
	 * reached by nothing else, so the code from there may be cleared. Any flow reference, a
	 * reference from defined pointer data, an entry point, a function, or a label someone named
	 * keeps it.
	 *
	 * <p>The pointer case is grm-x51h: {@link InlineJumpTableDispatchAnalyzer} lays a JumpEngine
	 * table's entries as pointer data (DATA references) and only SCHEDULES a function at each
	 * target, which lands after this analyzer's priority. A table entry that linear disassembly
	 * of an earlier entry already decoded as a fall-through (tmnt's {@code b78a}) is therefore
	 * reached at this point by nothing but its pointer.
	 */
	public static boolean deadCodeStart(Program program, Address dead) {
		return dead != null && program.getListing().getInstructionAt(dead) != null &&
			unreached(program, dead);
	}

	/**
	 * Removes the disassembler's error bookmark at {@code dead}, an old fall-through that did not
	 * decode, unless something else flows there. The flow the error reports no longer exists: Congo
	 * Bongo's {@code a482 LDX #0 / a484 BEQ $a46b / a486 .byte $87} (grm-1nuu). Where the bytes did
	 * decode, clearing the code removes any such bookmark itself.
	 */
	static void dropStaleError(Program program, Address dead) {
		if (dead == null || program.getListing().getInstructionAt(dead) != null ||
			!unreached(program, dead)) {
			return;
		}
		BookmarkManager bookmarks = program.getBookmarkManager();
		Bookmark error = bookmarks.getBookmark(dead, BookmarkType.ERROR,
			Disassembler.ERROR_BOOKMARK_CATEGORY);
		if (error != null) {
			bookmarks.removeBookmark(error);
		}
	}

	private static boolean unreached(Program program, Address dead) {
		if (program.getSymbolTable().isExternalEntryPoint(dead) ||
			program.getFunctionManager().getFunctionAt(dead) != null) {
			return false;
		}
		for (Reference ref : program.getReferenceManager().getReferencesTo(dead)) {
			if (ref.getReferenceType().isFlow() || isFromPointer(program, ref)) {
				return false;
			}
		}
		for (Symbol symbol : program.getSymbolTable().getSymbols(dead)) {
			if (symbol.getSource() != SourceType.DEFAULT) {
				return false;
			}
		}
		return true;
	}

	/** Whether {@code ref} is a memory reference made by a defined pointer, i.e. a table that
	 *  names its destination as an address code is entered at. */
	private static boolean isFromPointer(Program program, Reference ref) {
		if (!ref.isMemoryReference()) {
			return false;
		}
		Data data = program.getListing().getDataAt(ref.getFromAddress());
		return data != null && data.isPointer();
	}
}
