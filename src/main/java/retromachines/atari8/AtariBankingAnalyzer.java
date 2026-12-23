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
package retromachines.atari8;

import ghidra.program.model.listing.Program;

import retromachines.banking.BoardBankAnalyzer;
import retromachines.banking.strategy.RegisterWriteBankSwitchStrategy;
import retromachines.descriptor.DescriptorHints;

/**
 * The Atari XL/XE instantiation of the {@link BoardBankAnalyzer} engine (bead grm-1.11.6): port B of
 * the PIA ({@code $D301}) is a {@code register-write} mechanism
 * ({@link RegisterWriteBankSwitchStrategy}), and the machine is the one {@link AtariProgramLoader}
 * recorded. It does not run on a 400/800, where {@code $D301} is joystick ports 3 and 4 and nothing
 * is banked.
 */
public class AtariBankingAnalyzer extends BoardBankAnalyzer {

	private static final String NAME = "Atari XL/XE Bank State";
	private static final String DESCRIPTION =
		"Tracks the Atari XL/XE memory control port ($D301) along control flow and retargets " +
			"references into banked windows (OS, BASIC and self-test ROM, the RAM under them, 130XE " +
			"extended RAM) so they point at the occupant actually being read, written or executed.";

	/** Creates the Atari banking analyzer. */
	public AtariBankingAnalyzer() {
		super(NAME, DESCRIPTION);
	}

	/** Returns the loader name accepted by this analyzer. */
	@Override
	protected String getLoaderName() {
		return AtariProgramLoader.NAME;
	}

	/** Both Atari loaders make the same memory map. */
	@Override
	public boolean canAnalyze(Program program) {
		return AtariProgramLoader.imported(program);
	}

	/** Returns the descriptor the loader recorded, or {@code null} on a 400/800. */
	@Override
	protected String getMapPath(Program program) {
		String path = program.getOptions(Program.PROGRAM_INFO)
				.getString(DescriptorHints.MAP_PATH_PROPERTY, null);
		return AtariProgramLoader.Machine.A800.mapPath().equals(path) ? null : path;
	}
}
