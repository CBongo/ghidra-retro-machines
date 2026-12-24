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

import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

import retromachines.support.AnalyzerGates;

/**
 * Tells the decompiler the tables that {@link TmsJumpTableAnalyzer} finds, when a function is made
 * around such a jump (bead grm-1.12.37). Without that the C shows the decompiler's own guess, and the
 * stock switch analyzer adds it to the references when it reads the function because of another jump.
 */
public class TmsJumpTableOverrideAnalyzer extends AbstractAnalyzer {

	private static final String NAME = "TMS9900 Jump Table Overrides";
	private static final String DESCRIPTION =
		"Gives the decompiler the jump tables that TMS9900 Jump Tables finds (grm-1.12.37).";

	/** Creates the analyzer. */
	public TmsJumpTableOverrideAnalyzer() {
		super(NAME, DESCRIPTION, AnalyzerType.FUNCTION_ANALYZER);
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
		for (Function f : program.getFunctionManager().getFunctions(set, true)) {
			monitor.checkCancelled();
			TmsJumpTableAnalyzer.override(program, f, log);
		}
		return true;
	}
}
