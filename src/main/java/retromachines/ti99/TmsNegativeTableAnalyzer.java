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
package retromachines.ti99;

import java.util.LinkedHashSet;
import java.util.Set;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.data.DataUtilities;
import ghidra.program.model.data.PointerDataType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.util.CodeUnitInsertionException;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

import retromachines.flow.PopReturnHelperAnalyzer;
import retromachines.support.AnalyzerGates;
import retromachines.support.AnalyzerLog;

/**
 * Gives a jump through a {@link TmsNegativeTable} its targets, before the stock switch analyzer does
 * (bead grm-1.12.26). That one leaves a jump alone that has computed references.
 */
public class TmsNegativeTableAnalyzer extends AbstractAnalyzer {

	private static final String NAME = "TMS9900 Downward Jump Tables";
	private static final String DESCRIPTION =
		"Finds the targets of a jump whose table is indexed downwards from its last entry (grm-1.12.26).";

	/** Creates the analyzer. */
	public TmsNegativeTableAnalyzer() {
		super(NAME, DESCRIPTION, AnalyzerType.INSTRUCTION_ANALYZER);
		// The stock switch analyzer runs at CODE_ANALYSIS.
		setPriority(AnalysisPriority.CODE_ANALYSIS.before());
		setDefaultEnablement(true);
		setSupportsOneTimeAnalysis();
	}

	@Override
	public boolean canAnalyze(Program program) {
		return AnalyzerGates.isTms9900(program);
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
			throws CancelledException {
		Listing listing = program.getListing();
		AddressSet targets = new AddressSet();
		Set<Function> functions = new LinkedHashSet<>();
		for (Instruction jump : listing.getInstructions(set, true)) {
			monitor.checkCancelled();
			if (!jump.getFlowType().isComputed() || !jump.getFlowType().isJump() || hasTargets(jump)) {
				continue;
			}
			AddressSpace space = jump.getAddress().getAddressSpace();
			TmsNegativeTable table = TmsNegativeTable.at(TiPages.words(program, space),
				(int) jump.getAddress().getOffset(),
				at -> listing.getInstructionContaining(space.getAddress(at)) != null,
				to -> isCode(program, space.getAddress(to)));
			if (table != null) {
				targets.add(mark(program, jump, space, table, log));
				Function f = program.getFunctionManager().getFunctionContaining(jump.getAddress());
				if (f != null) {
					functions.add(f);
				}
			}
		}
		if (!targets.isEmpty()) {
			new DisassembleCommand(targets, null, true).applyTo(program, monitor);
			// A function that is there already ends at the jump.
			PopReturnHelperAnalyzer.fixBodies(program, functions, monitor);
		}
		return true;
	}

	private static boolean hasTargets(Instruction jump) {
		for (Reference r : jump.getReferencesFrom()) {
			if (r.getReferenceType().isComputed()) {
				return true;
			}
		}
		return false;
	}

	private static boolean isCode(Program program, Address at) {
		MemoryBlock block = program.getMemory().getBlock(at);
		return block != null && block.isInitialized() && !block.isVolatile();
	}

	private AddressSet mark(Program program, Instruction jump, AddressSpace space, TmsNegativeTable table,
			MessageLog log) {
		Set<Address> targets = new LinkedHashSet<>();
		int at = table.start();
		for (int entry : table.entries()) {
			Address a = space.getAddress(at);
			if (DataUtilities.isUndefinedRange(program, a, a.add(1))) {
				try {
					program.getListing().createData(a, PointerDataType.dataType, 2);
				}
				catch (CodeUnitInsertionException e) {
					log.appendMsg(NAME + ": " + a + ": " + e.getMessage());
				}
			}
			if (table.isTarget(entry)) {
				targets.add(space.getAddress(entry));
			}
			at += 2;
		}
		AddressSet all = new AddressSet();
		for (Address t : targets) {
			program.getReferenceManager()
					.addMemoryReference(jump.getAddress(), t, RefType.COMPUTED_JUMP, SourceType.ANALYSIS,
						Reference.MNEMONIC);
			all.add(t);
		}
		AnalyzerLog.info(this, jump.getAddress() + ": table of " + table.entries().size() + " entries at " +
			space.getAddress(table.start()));
		return all;
	}
}
