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
// Diagnostic written for grm-c9d.13 (who seeds the spca_lufia Error bookmarks). Materializes and
// analyzes the recovered SPC700 upload repeatedly, each time with ONE enabled analyzer turned off
// (plus a baseline), and prints which seed instructions still exist and the Error count.
// Run like SpcAnalysisProbe.java (see its header); GRM_PROBE_OUT names the output file and
// GRM_SEEDS is a comma list of hex addresses (default 087d,10c4,14ba,1cf0,0655).
//@category RetroMachines.Test

import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.app.script.GhidraScript;
import ghidra.framework.options.Options;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.listing.Program;

import retromachines.spc700.SpcProgramMaterializer;
import retromachines.spc700.SpcUploadRecovery;
import retromachines.dataflow.StopConditions;

public class SpcSeedBisect extends GhidraScript {

	@Override
	protected void run() throws Exception {
		if (!SpcUploadRecovery.isSnesRom(currentProgram)) {
			return;
		}
		StopConditions stop = StopConditions.builder()
				.instructionFuel(SpcUploadRecovery.DEFAULT_FUEL).wallClockMillis(150_000L).build();
		SpcUploadRecovery.Result r = new SpcUploadRecovery(currentProgram).recover(stop, monitor);
		if (r.blocks().isEmpty()) {
			return;
		}
		String[] seeds = System.getenv().getOrDefault("GRM_SEEDS", "087d,10c4,14ba,1cf0,0655")
				.split(",");
		java.util.List<String> names = new java.util.ArrayList<>();
		names.add(null);
		ProgramDB first = SpcProgramMaterializer.build(r, "probe", this, true, monitor);
		try {
			Options o = first.getOptions(Program.ANALYSIS_PROPERTIES);
			AutoAnalysisManager.getAnalysisManager(first).initializeOptions();
			for (String n : o.getOptionNames()) {
				if (!n.contains(".") && o.getType(n) == ghidra.framework.options.OptionType.BOOLEAN_TYPE &&
					o.getBoolean(n, false)) {
					names.add(n);
				}
			}
		}
		finally {
			first.release(this);
		}
		try (java.io.PrintWriter out =
			new java.io.PrintWriter(System.getenv("GRM_PROBE_OUT"), "UTF-8")) {
			for (String off : names) {
				ProgramDB spc = SpcProgramMaterializer.build(r, "probe", this, true, monitor);
				try {
					AutoAnalysisManager mgr = AutoAnalysisManager.getAnalysisManager(spc);
					int tx = spc.startTransaction("analyze");
					try {
						mgr.initializeOptions();
						if (off != null) {
							spc.getOptions(Program.ANALYSIS_PROPERTIES).setBoolean(off, false);
						}
						mgr.reAnalyzeAll(null);
						mgr.startAnalysis(monitor);
					}
					finally {
						spc.endTransaction(tx, true);
					}
					StringBuilder sb = new StringBuilder("BISECT off=" + off);
					for (String s : seeds) {
						var a = spc.getAddressFactory().getDefaultAddressSpace()
								.getAddress(Long.parseLong(s, 16));
						sb.append(' ').append(s).append('=')
								.append(spc.getListing().getInstructionAt(a) != null ? "I" : "-");
					}
					int errs = 0;
					var bi = spc.getBookmarkManager().getBookmarksIterator("Error");
					while (bi.hasNext()) {
						bi.next();
						errs++;
					}
					sb.append(" errors=").append(errs).append(" instrs=")
							.append(spc.getListing().getNumInstructions());
					out.println(sb);
					out.flush();
				}
				finally {
					spc.release(this);
				}
			}
		}
	}
}
