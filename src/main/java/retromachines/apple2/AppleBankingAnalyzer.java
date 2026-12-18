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
package retromachines.apple2;

import ghidra.program.model.listing.Program;

import retromachines.banking.BoardBankAnalyzer;
import retromachines.descriptor.DescriptorHints;
import retromachines.banking.strategy.SoftSwitchBankSwitchStrategy;
/**
 * The Apple II instantiation of the {@link BoardBankAnalyzer} engine (bead grm-1.10.8): gates on
 * programs imported by {@link AppleProgramLoader} and reads the machine descriptor the loader
 * recorded (IIe, enhanced IIe or IIc), so the machine the user chose with {@code -loader-machine}
 * is the one analyzed. The Apple banking switches are {@code soft-switch} mechanisms
 * ({@link SoftSwitchBankSwitchStrategy}); all logic lives in the engine and that strategy.
 */
public class AppleBankingAnalyzer extends BoardBankAnalyzer {

	/** Package-visible so tests can name this analyzer's option namespace. */
	static final String NAME = "Apple II Bank State";
	private static final String DESCRIPTION =
		"Tracks the Apple II soft-switch state (language card, auxiliary memory, slot ROM) " +
			"along control flow and retargets references into banked windows so they point " +
			"at the occupant actually being read or written, not just the loader's home RAM.";

	/** Creates the Apple II banking analyzer. */
	public AppleBankingAnalyzer() {
		super(NAME, DESCRIPTION);
	}

	/** Returns the loader name accepted by this analyzer. */
	@Override
	protected String getLoaderName() {
		return AppleProgramLoader.NAME;
	}

	/** Returns the descriptor the Apple loader recorded for this program, or {@code null}. */
	@Override
	protected String getMapPath(Program program) {
		return program.getOptions(Program.PROGRAM_INFO)
				.getString(DescriptorHints.MAP_PATH_PROPERTY, null);
	}
}
