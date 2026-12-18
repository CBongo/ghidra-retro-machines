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

import java.util.ArrayList;
import java.util.List;

import ghidra.MiscellaneousPluginPackage;
import ghidra.app.plugin.PluginCategoryNames;
import ghidra.app.plugin.ProgramPlugin;
import ghidra.framework.model.DomainObjectChangedEvent;
import ghidra.framework.model.DomainObjectListener;
import ghidra.framework.plugintool.PluginInfo;
import ghidra.framework.plugintool.PluginTool;
import ghidra.framework.plugintool.util.PluginStatus;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Program;
import ghidra.program.util.ProgramChangeRecord;
import ghidra.program.util.ProgramEvent;

import retromachines.recovery.RunFromElsewherePlugin;
/**
 * Keeps the mirrored labels and data types of {@link SnesMirrors} in step with GUI edits: a rename,
 * a delete, or a new label or data type on a SNES canonical address reaches the other addresses
 * showing the same memory, as the analysis-time {@link SnesMirrorAnalyzer} did at import.
 *
 * <p><b>A pure adapter, like {@link RunFromElsewherePlugin}</b> (no GUI test harness reaches it,
 * docs/testing.md). All logic is {@link SnesMirrors#syncAt}; {@link #changedAddresses} is the one
 * piece of event handling and is a static method the tests call directly.
 */
//@formatter:off
@PluginInfo(
	status = PluginStatus.STABLE,
	packageName = MiscellaneousPluginPackage.NAME,
	category = PluginCategoryNames.ANALYSIS,
	shortDescription = "SNES Mirror Labels",
	description = SnesMirrorPlugin.DESCRIPTION
)
//@formatter:on
public class SnesMirrorPlugin extends ProgramPlugin implements DomainObjectListener {

	static final String DESCRIPTION =
		"Keeps labels and data types on SNES canonical addresses (work RAM, I-RAM, BW-RAM, ROM) " +
			"mirrored onto the other addresses that show the same memory, as edits are made, so " +
			"the decompiler prints your name wherever the code reads it.";

	/** Creates the plugin for the given tool. */
	public SnesMirrorPlugin(PluginTool tool) {
		super(tool);
	}

	@Override
	protected void programActivated(Program program) {
		program.addListener(this);
	}

	@Override
	protected void programDeactivated(Program program) {
		program.removeListener(this);
	}

	@Override
	public void domainObjectChanged(DomainObjectChangedEvent ev) {
		Program program = currentProgram;
		if (program == null || !SnesMirrors.applies(program)) {
			return;
		}
		List<Address> at = changedAddresses(ev);
		if (at.isEmpty()) {
			return;
		}
		int tx = program.startTransaction("Sync SNES mirror labels");
		try {
			SnesMirrors.syncAt(program, at);
		}
		finally {
			program.endTransaction(tx, true);
		}
	}

	/** The addresses of the symbol and code-unit changes in {@code ev}, for {@link SnesMirrors}. */
	static List<Address> changedAddresses(DomainObjectChangedEvent ev) {
		List<Address> out = new ArrayList<>();
		for (var rec : ev) {
			if (rec instanceof ProgramChangeRecord pcr && rec.getEventType() instanceof ProgramEvent pe &&
				SnesMirrors.isRelevant(pe) && pcr.getStart() != null) {
				out.add(pcr.getStart());
			}
		}
		return out;
	}
}
