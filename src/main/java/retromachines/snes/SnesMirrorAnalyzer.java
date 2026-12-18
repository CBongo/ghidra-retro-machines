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
package retromachines.snes;

import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Program;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Copies the names and data types on SNES canonical addresses to the other addresses that show the
 * same bytes (grm-9nxj.64), so the decompiler prints the user's name wherever the code reads the
 * memory. See {@link SnesMirrors} for the rules. This is the analysis-time pass (headless gets it
 * too, and the one-time action re-runs it by hand); {@link SnesMirrorPlugin} keeps the copies in
 * step with later GUI edits.
 */
public class SnesMirrorAnalyzer extends AbstractAnalyzer {

	private static final String NAME = "SNES Mirror Labels";
	private static final String DESCRIPTION =
		"Copies labels and data types on a SNES address to every other address showing the same " +
			"memory (work RAM in the system banks, I-RAM, BW-RAM, ROM mirrors) so the decompiler " +
			"prints the name wherever the code reads it. Active with the loader's 'Canonicalize " +
			"references' option (grm-9nxj.64).";

	public SnesMirrorAnalyzer() {
		super(NAME, DESCRIPTION, AnalyzerType.BYTE_ANALYZER);
		// After the table-laying and labelling analyzers (IndexedDataRange runs at LOW_PRIORITY).
		setPriority(AnalysisPriority.LOW_PRIORITY.after());
		setDefaultEnablement(true);
		setSupportsOneTimeAnalysis();
	}

	@Override
	public boolean canAnalyze(Program program) {
		return SnesMirrors.applies(program);
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor,
			MessageLog log) throws CancelledException {
		SnesMirrors.syncAll(program, monitor);
		return true;
	}
}
