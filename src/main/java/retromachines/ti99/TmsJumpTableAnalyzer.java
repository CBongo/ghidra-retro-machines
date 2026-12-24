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

import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.database.function.OverlappingFunctionException;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.data.DataUtilities;
import ghidra.program.model.data.PointerDataType;
import ghidra.program.model.data.WordDataType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.pcode.EquateSymbol;
import ghidra.program.model.pcode.JumpTable;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.util.CodeUnitInsertionException;
import ghidra.util.exception.CancelledException;
import ghidra.util.exception.InvalidInputException;
import ghidra.util.task.TaskMonitor;

import retromachines.dispatch.JumpTableBoundAnalyzer;
import retromachines.flow.ContiguousFunctionJumpAnalyzer;
import retromachines.flow.PopReturnHelperAnalyzer;
import retromachines.support.AnalyzerGates;
import retromachines.support.AnalyzerLog;

/**
 * Gives a computed jump its targets from the table in the program, before the stock switch analyzer
 * does (beads grm-1.12.26 and grm-1.12.37). That one leaves a jump alone that has computed references.
 * {@link TmsNegativeTable} and {@link TmsJumpTable} read the tables.
 */
public class TmsJumpTableAnalyzer extends AbstractAnalyzer {

	private static final String NAME = "TMS9900 Jump Tables";
	private static final String DESCRIPTION =
		"Finds the targets of a computed jump in the table that the code uses (grm-1.12.26, grm-1.12.37).";

	/** Creates the analyzer. */
	public TmsJumpTableAnalyzer() {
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
		AddressSet jumps = new AddressSet();
		Set<Function> functions = new LinkedHashSet<>();
		for (Instruction jump : listing.getInstructions(set, true)) {
			monitor.checkCancelled();
			if (!jump.getFlowType().isComputed() || !jump.getFlowType().isJump()) {
				continue;
			}
			jumps.add(jump.getAddress());
			if (hasTargets(jump)) {
				continue;
			}
			Table table = find(program, jump);
			if (table != null) {
				targets.add(mark(program, jump, table, log));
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
			for (Function f : functions) {
				override(program, f, log);
			}
		}
		if (!jumps.isEmpty()) {
			AutoAnalysisManager.getAnalysisManager(program).scheduleOneTimeAnalysis(new Cases(), jumps);
		}
		return true;
	}

	/**
	 * Gives the function of a jump the cases that are in no function, also where the stock analyzer found
	 * them. Ghidra leaves such cases when it makes or repairs a function that shares code with this one:
	 * that takes all code between the two entries. This takes no code from other functions.
	 */
	private static final class Cases extends AbstractAnalyzer {

		Cases() {
			super(NAME + " (Cases)", DESCRIPTION, AnalyzerType.INSTRUCTION_ANALYZER);
			// Before the analyzers that go through the functions.
			setPriority(AnalysisPriority.FUNCTION_ANALYSIS.before());
		}

		@Override
		public boolean canAnalyze(Program program) {
			return AnalyzerGates.isTms9900(program);
		}

		@Override
		public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
				throws CancelledException {
			for (Instruction jump : program.getListing().getInstructions(set, true)) {
				Function f = program.getFunctionManager().getFunctionContaining(jump.getAddress());
				if (f == null || jump.getFlows().length == 0) {
					continue;
				}
				AddressSet free = new AddressSet(
					CreateFunctionCmd.getFunctionBody(program, f.getEntryPoint(), false, monitor));
				free.delete(f.getBody());
				for (Iterator<Function> i = program.getFunctionManager().getFunctionsOverlapping(free); i.hasNext();) {
					free = free.subtract(i.next().getBody());
				}
				if (free.isEmpty()) {
					continue;
				}
				try {
					f.setBody(free.union(f.getBody()));
				}
				catch (OverlappingFunctionException e) {
					log.appendMsg(NAME + ": " + f.getEntryPoint() + ": " + e.getMessage());
				}
			}
			return true;
		}
	}

	/**
	 * A table in the program.
	 *
	 * @param start its first word
	 * @param words how many words it has, 0 for a row of jumps
	 * @param targets where the jump goes
	 * @param pointers whether the words are addresses
	 */
	private record Table(int start, int words, List<Integer> targets, boolean pointers) {
	}

	private static Table find(Program program, Instruction jump) {
		int at = (int) jump.getAddress().getOffset();
		View view = new View(program, jump.getAddress().getAddressSpace());
		TmsNegativeTable down = TmsNegativeTable.at(view::word, at, view::isCode, view::isInitialized);
		if (down != null) {
			return new Table(down.start(), down.entries().size(),
				down.entries().stream().filter(down::isTarget).distinct().toList(), true);
		}
		TmsJumpTable up = TmsJumpTable.at(view, at);
		return up == null ? null
				: new Table(up.start(), up.words(), up.targets(),
					up.words() > 0 && up.targets().contains(view.word(up.start())));
	}

	/**
	 * Gives the decompiler the tables of the jumps in {@code function}, where a user has not done so. An
	 * override labels the cases, and while the stock scan for contiguous functions is on, it tries again
	 * and again to make a function of the first one, which fails because of the label
	 * ({@link ContiguousFunctionJumpAnalyzer}). The loaders turn that scan off.
	 */
	static void override(Program program, Function function, MessageLog log) {
		if (function.isThunk() || function.isExternal() ||
			program.getOptions(Program.ANALYSIS_PROPERTIES)
					.getBoolean(ContiguousFunctionJumpAnalyzer.STOCK_ASSUME_CONTIGUOUS, true)) {
			return;
		}
		for (Instruction jump : program.getListing().getInstructions(function.getBody(), true)) {
			if (!jump.getFlowType().isComputed() || !jump.getFlowType().isJump() ||
				JumpTableBoundAnalyzer.alreadyOverridden(program, function, jump.getAddress())) {
				continue;
			}
			Table table = find(program, jump);
			if (table == null) {
				continue;
			}
			ArrayList<Address> targets = new ArrayList<>();
			table.targets().forEach(t -> targets.add(jump.getAddress().getNewAddress(t)));
			try {
				new JumpTable(jump.getAddress(), targets, true, EquateSymbol.FORMAT_DEFAULT)
						.writeOverride(function);
			}
			catch (InvalidInputException e) {
				log.appendMsg(NAME + ": " + jump.getAddress() + ": " + e.getMessage());
			}
		}
	}

	private static boolean hasTargets(Instruction jump) {
		for (Reference r : jump.getReferencesFrom()) {
			if (r.getReferenceType().isComputed()) {
				return true;
			}
		}
		return false;
	}

	private static final class View implements TmsJumpTable.View {

		private final Program program;
		private final AddressSpace space;
		private Set<Integer> starts;

		View(Program program, AddressSpace space) {
			this.program = program;
			this.space = space;
		}

		@Override
		public boolean isStart(int address) {
			if (starts == null) {
				starts = TmsJumpTable.starts(this::word);
			}
			return starts.contains(address);
		}

		@Override
		public int word(int address) {
			return isInitialized(address) ? TiPages.words(program, space).applyAsInt(address) : -1;
		}

		@Override
		public int before(int address) {
			Instruction i = program.getListing().getInstructionBefore(space.getAddress(address));
			return i == null || !i.getAddress().getAddressSpace().equals(space) ||
				i.getAddress().getOffset() + i.getLength() != address ? -1 : (int) i.getAddress().getOffset();
		}

		@Override
		public boolean isCode(int address) {
			return program.getListing().getInstructionContaining(space.getAddress(address)) != null;
		}

		boolean isInitialized(int address) {
			MemoryBlock block =
				address < 0 || address > 0xFFFF ? null : program.getMemory().getBlock(space.getAddress(address));
			return block != null && block.isInitialized() && !block.isVolatile();
		}
	}

	/** Types the table and gives {@code jump} its targets. */
	private AddressSet mark(Program program, Instruction jump, Table table, MessageLog log) {
		AddressSpace space = jump.getAddress().getAddressSpace();
		int start = table.start();
		int count = table.words();
		for (int at = start; at < start + 2 * count; at += 2) {
			Address a = space.getAddress(at);
			if (DataUtilities.isUndefinedRange(program, a, a.add(1))) {
				try {
					program.getListing()
							.createData(a, table.pointers() ? PointerDataType.dataType : WordDataType.dataType, 2);
				}
				catch (CodeUnitInsertionException e) {
					log.appendMsg(NAME + ": " + a + ": " + e.getMessage());
				}
			}
		}
		Set<Address> targets = new LinkedHashSet<>();
		table.targets().forEach(t -> targets.add(space.getAddress(t)));
		AddressSet all = new AddressSet();
		for (Address t : targets) {
			program.getReferenceManager()
					.addMemoryReference(jump.getAddress(), t, RefType.COMPUTED_JUMP, SourceType.ANALYSIS,
						Reference.MNEMONIC);
			all.add(t);
		}
		AnalyzerLog.info(this, jump.getAddress() + ": " + targets.size() + " targets, " +
			(count == 0 ? "a row of jumps" : count + " words at " + space.getAddress(start)));
		return all;
	}
}
