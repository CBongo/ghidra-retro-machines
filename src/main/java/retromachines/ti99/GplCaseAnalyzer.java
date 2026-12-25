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
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressOverflowException;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

import retromachines.dispatch.TwoLevelPointerDispatchAnalyzer;
import retromachines.flow.PopReturnHelperAnalyzer;
import retromachines.support.AnalyzerGates;
import retromachines.support.AnalyzerLog;

/**
 * Gives GPL's {@code CASE} its targets (bead grm-1.12.6). {@code CASE} skips two bytes for each count
 * of its operand, into a row of two-byte {@code BR} instructions. It clears the condition, so every
 * one of them jumps. The row ends at the first thing that is not a {@code BR}.
 * <p>
 * It runs after functions exist, because the decompiler reads the targets from an override that is
 * stored with the function.
 */
public class GplCaseAnalyzer extends AbstractAnalyzer {

	private static final String NAME = "TI-99/4A GPL CASE";
	private static final String DESCRIPTION =
		"Gives each GPL CASE the row of BR instructions after it as its targets (grm-1.12.6).";
	/** The operand is a byte in nearly all code, and a row this long would fill a sixteenth of a GROM. */
	private static final int MOST = 256;

	public GplCaseAnalyzer() {
		super(NAME, DESCRIPTION, AnalyzerType.INSTRUCTION_ANALYZER);
		setPriority(AnalysisPriority.FUNCTION_ANALYSIS.after());
		setDefaultEnablement(true);
		setSupportsOneTimeAnalysis();
	}

	@Override
	public boolean canAnalyze(Program program) {
		return AnalyzerGates.isGpl(program);
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
			throws CancelledException {
		Map<Instruction, List<Address>> cases = addTargets(program, set, monitor);
		for (Map.Entry<Instruction, List<Address>> e : cases.entrySet()) {
			Address at = e.getKey().getMinAddress();
			Function owner = program.getFunctionManager().getFunctionContaining(at);
			if (owner != null) {
				PopReturnHelperAnalyzer.fixBodies(program, Set.of(owner), monitor);
				TwoLevelPointerDispatchAnalyzer.writeOverride(this, program, owner, at, e.getValue(),
					log);
			}
		}
		if (!cases.isEmpty()) {
			AnalyzerLog.info(this, "gave " + cases.size() + " CASE instruction(s) their targets");
		}
		return true;
	}

	/**
	 * Gives each CASE in {@code set} its row as targets. {@link GplInlineBytesAnalyzer} does this first,
	 * right after disassembly: Ghidra's switch analyzer leaves a jump with targets alone, and would
	 * otherwise take the operand for any byte and run far past the row. The decompiler's override is
	 * written later, as it needs the function.
	 */
	static Map<Instruction, List<Address>> addTargets(Program program, AddressSetView set,
			TaskMonitor monitor) throws CancelledException {
		Map<Instruction, List<Address>> cases = new LinkedHashMap<>();
		for (Instruction instr : program.getListing().getInstructions(set, true)) {
			monitor.checkCancelled();
			if (instr.getFlowType().isJump() && instr.getFlowType().isComputed()) {
				List<Address> row = row(program, instr.getMaxAddress().next());
				cases.put(instr, row);
			}
		}
		addTargets(program, cases, monitor);
		return cases;
	}

	/** Disassembles each row and makes it the targets of its instruction. */
	static void addTargets(Program program, Map<Instruction, List<Address>> cases, TaskMonitor monitor) {
		if (cases.isEmpty()) {
			return;
		}
		AddressSet rows = new AddressSet();
		cases.values().forEach(row -> row.forEach(rows::add));
		new DisassembleCommand(rows, null, true).applyTo(program, monitor);
		cases.forEach((instr, row) -> {
			for (Address target : row) {
				// An XML goes on to its first one, and a jump there would replace that reference.
				if (!target.equals(instr.getFallThrough())) {
					instr.addMnemonicReference(target, RefType.COMPUTED_JUMP, SourceType.ANALYSIS);
				}
			}
		});
	}

	/** The addresses of the BR instructions from {@code start}, right after a CASE. */
	static List<Address> row(Program program, Address start) {
		List<Address> row = new ArrayList<>();
		try {
			Address at = start;
			while (at != null && row.size() < MOST && (program.getMemory().getByte(at) & 0xE0) == 0x40) {
				row.add(at);
				at = at.addNoWrap(2);
			}
		}
		catch (MemoryAccessException | AddressOverflowException e) {
			// The row runs to the end of the image.
		}
		return row;
	}
}
