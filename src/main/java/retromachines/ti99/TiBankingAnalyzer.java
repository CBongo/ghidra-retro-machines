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

import ghidra.program.model.listing.Program;

import retromachines.banking.BoardBankAnalyzer;
import retromachines.banking.strategy.AddressLatchBankSwitchStrategy;

/**
 * The TI-99/4A instantiation of the {@link BoardBankAnalyzer} engine (bead grm-1.12.10), for cartridges
 * that keep 4K at &gt;6000 and switch the 4K at &gt;7000 (Extended BASIC). The page follows from the address
 * of a write to the ROM ({@link AddressLatchBankSwitchStrategy}).
 * <p>
 * Not for cartridges that switch all 8K. There the code is always in a page itself, so the page is
 * known without following it, and a routine that returns has put its caller's page back.
 * {@link TiPageSwitchAnalyzer} does what is needed.
 */
public class TiBankingAnalyzer extends BoardBankAnalyzer {

	private static final String NAME = "TI-99/4A Cartridge Page State";
	private static final String DESCRIPTION =
		"Tracks which cartridge ROM page is at >7000-7FFF along control flow, for cartridges with the " +
			"same 4K at >6000 in every page, and retargets references to that page (grm-1.12.10).";

	public TiBankingAnalyzer() {
		super(NAME, DESCRIPTION);
	}

	@Override
	protected String getLoaderName() {
		return TiCartridgeLoader.LOADER_NAME;
	}

	@Override
	public boolean canAnalyze(Program program) {
		return super.canAnalyze(program) && getMapPath(program) != null;
	}

	/** Null for other cartridges. */
	@Override
	protected String getMapPath(Program program) {
		TiPages pages = TiPages.of(program);
		return pages == null || !pages.mapPath().equals(TiPages.MAP_12K) ? null : pages.mapPath();
	}
}
