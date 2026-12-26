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
package retromachines.recovery;

import java.util.Map;
import java.util.TreeMap;

import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressIterator;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceManager;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * On a machine whose descriptor declares {@code system.runtime_code: expected}, marks every
 * flow into memory the image does not fill with a {@value RuntimeCode#CATEGORY} note, in place
 * of the disassembler's Error (bead grm-9nxj.82; the rule and why it is per machine are
 * in {@link RuntimeCode}). Chrono Trigger's NMI {@code JML $000500} into its RAM trampoline and
 * Final Fantasy III's {@code JML $7E5000} into code copied to work RAM are the shape. A refusal
 * whose target has image bytes (a byte-mapped ROM mirror) stays an Error.
 *
 * <p>A flow to an external entry point (the IIgs Toolbox at {@code $E10000}, a ROM routine the
 * machine descriptor names) loses its Error and gets no note: the system's own code is there, not
 * code the program placed.
 */
public class RuntimeCodeFlowAnalyzer extends AbstractAnalyzer {

	private static final String NAME = "Runtime Code Flows";
	private static final String DESCRIPTION =
		"On machines whose software places code at run time, replaces the Error bookmark for a " +
			"flow into memory the image does not fill with a note (grm-9nxj.82).";

	public RuntimeCodeFlowAnalyzer() {
		super(NAME, DESCRIPTION, AnalyzerType.INSTRUCTION_ANALYZER);
		setPriority(AnalysisPriority.LOW_PRIORITY.after().after().after());
		setDefaultEnablement(true);
		setSupportsOneTimeAnalysis();
	}

	@Override
	public boolean canAnalyze(Program program) {
		return RuntimeCode.expected(program);
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
			throws CancelledException {
		for (Map.Entry<Address, Address> e : flowsWithoutImage(program, monitor).entrySet()) {
			monitor.checkCancelled();
			if (program.getSymbolTable().isExternalEntryPoint(e.getValue())) {
				RuntimeCode.clearRefusals(program, e.getKey());
				RuntimeCode.unnote(program, e.getKey());
			}
			else {
				RuntimeCode.note(program, e.getKey(), e.getValue());
			}
		}
		return true;
	}

	/**
	 * Each instruction that flows into memory with no image bytes, with its lowest such target.
	 * Read from the references, not from the disassembler's refusals: it refuses a target once per
	 * pass, at whichever site it reached first, so the refused site varies from run to run
	 * (grm-f6t7).
	 */
	private static Map<Address, Address> flowsWithoutImage(Program program, TaskMonitor monitor)
			throws CancelledException {
		Map<Address, Address> out = new TreeMap<>();
		ReferenceManager rm = program.getReferenceManager();
		for (MemoryBlock block : program.getMemory().getBlocks()) {
			if (!RuntimeCode.hasNoImage(program, block.getStart())) {
				continue;
			}
			AddressIterator targets = rm.getReferenceDestinationIterator(
				new AddressSet(block.getStart(), block.getEnd()), true);
			for (Address to : targets) {
				monitor.checkCancelled();
				for (Reference r : rm.getReferencesTo(to)) {
					RefType type = r.getReferenceType();
					Address from = r.getFromAddress();
					if (type.isFlow() && !type.isFallthrough() &&
						program.getListing().getInstructionAt(from) != null) {
						out.merge(from, to, (a, b) -> a.compareTo(b) <= 0 ? a : b);
					}
				}
			}
		}
		return out;
	}
}
