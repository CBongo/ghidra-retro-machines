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

import java.io.IOException;

import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

import retromachines.support.AnalyzerCommentRecord;
import retromachines.support.AnalyzerGates;
import retromachines.support.AnalyzerLog;

/**
 * Says which machine code {@code XML >nn} runs (bead grm-1.12.7). The number picks a word in one of
 * sixteen tables, {@link TiGrom#xmlCell}. The instruction gets a reference to that word and a comment
 * with the address in it, when the image has it: the cartridge's own tables, and the console's when a
 * console ROM is loaded. The code itself is in the cartridge's other Program.
 */
public class GplXmlAnalyzer extends AbstractAnalyzer {

	static final String MARKER = "xml: ";
	private static final String NAME = "TI-99/4A GPL XML";
	private static final String DESCRIPTION =
		"Comments each GPL XML instruction with the machine-code address that it runs (grm-1.12.7).";

	public GplXmlAnalyzer() {
		super(NAME, DESCRIPTION, AnalyzerType.INSTRUCTION_ANALYZER);
		setPriority(AnalysisPriority.DISASSEMBLY.after());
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
		AddressSpace cpu = program.getAddressFactory().getAddressSpace(TiGromLoader.CPU_SPACE);
		TiConsoleRoutines console = null;
		try {
			console = new TiConsoleRoutines();
		}
		catch (IOException e) {
			AnalyzerLog.warn(this, log, "The console's routines have no names: " + e.getMessage());
		}
		for (Instruction instr : program.getListing().getInstructions(set, true)) {
			monitor.checkCancelled();
			if (!instr.getMnemonicString().equals("XML")) {
				continue;
			}
			int number = (int) instr.getScalar(0).getUnsignedValue();
			String known = console == null ? null : console.xml(number);
			Address cell = cpu.getAddress(TiGrom.xmlCell(number));
			String text;
			try {
				text = String.format("machine code at >%04X, from >%04X",
					program.getMemory().getShort(cell) & 0xFFFF, cell.getOffset());
			}
			catch (MemoryAccessException e) {
				text = String.format("machine code at the address in >%04X", cell.getOffset());
			}
			AnalyzerCommentRecord.append(program, instr.getMinAddress(), CommentType.EOL,
				MARKER + (known == null ? text : known), MARKER);
			if (program.getMemory().contains(cell)) {
				instr.addOperandReference(0, cell, RefType.READ, SourceType.ANALYSIS);
			}
		}
		return true;
	}
}
