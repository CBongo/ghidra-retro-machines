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
// Diagnostic probe written for grm-c9d.13 (spca_lufia data-as-code). Not part of any gate.
// Recovers the SPC700 upload from the cartridge, materializes and analyzes it exactly as
// SpcAnalysisRealRomDump.java does, then prints, for every "run" start (an instruction that does
// not fall through from the previous instruction): the references TO it (type + source), any
// bookmarks on it, and the data type defined there; plus the memory blocks and the references
// FROM each computed-jump site. Run (cartridge imported -noanalysis, in an absolute-path postScript):
//   REALROM_EXTRA_POSTSCRIPT=<abs path>/SpcAnalysisProbe.java bash tools/banktest/realrom-test.sh \
//     check snes-spc-analysis --only spca_lufia --no-build
// with GRM_PROBE_OUT=<file> naming where the PROBE lines are written (the headless log is
// discarded on a passing row). Delete the row's build/realrom-cache entry first or the cache
// serves the old dump and the script never runs. The script must sit in tools/banktest to be found.
//@category RetroMachines.Test

import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.app.script.GhidraScript;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.listing.Bookmark;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Reference;

import retromachines.spc700.SpcProgramMaterializer;
import retromachines.spc700.SpcUploadRecovery;
import retromachines.dataflow.StopConditions;

public class SpcAnalysisProbe extends GhidraScript {

	private java.io.PrintWriter out;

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
		ProgramDB spc = SpcProgramMaterializer.build(r, "probe", this, true, monitor);
		out = new java.io.PrintWriter(System.getenv("GRM_PROBE_OUT"), "UTF-8");
		try {
			AutoAnalysisManager mgr = AutoAnalysisManager.getAnalysisManager(spc);
			int tx = spc.startTransaction("analyze");
			try {
				mgr.initializeOptions();
				mgr.reAnalyzeAll(null);
				mgr.startAnalysis(monitor);
			}
			finally {
				spc.endTransaction(tx, true);
			}
			for (MemoryBlock b : spc.getMemory().getBlocks()) {
				out.println("PROBE block " + b.getName() + " " + b.getStart() + "-" +
					b.getEnd() + " init=" + b.isInitialized());
			}
			InstructionIterator it = spc.getListing().getInstructions(true);
			Instruction prev = null;
			while (it.hasNext()) {
				Instruction in = it.next();
				boolean fall = prev != null && prev.getFallThrough() != null &&
					prev.getFallThrough().equals(in.getMinAddress());
				if (!fall) {
					StringBuilder sb = new StringBuilder("PROBE start " + in.getMinAddress() + " " + in);
					for (Reference ref : spc.getReferenceManager().getReferencesTo(in.getMinAddress())) {
						sb.append(" <").append(ref.getFromAddress()).append(":")
								.append(ref.getReferenceType()).append(":")
								.append(ref.getSource());
					}
					for (Bookmark bm : spc.getBookmarkManager().getBookmarks(in.getMinAddress())) {
						sb.append(" BM[").append(bm.getTypeString()).append(" ")
								.append(bm.getComment()).append("]");
					}
					out.println(sb);
				}
				prev = in;
			}
			for (long a : new long[] { 0x43d, 0x45d, 0x494, 0x1664, 0x17f7, 0x655, 0x5c5 }) {
				var ad = spc.getAddressFactory().getDefaultAddressSpace().getAddress(a);
				Data d = spc.getListing().getDefinedDataContaining(ad);
				out.println("PROBE at " + ad + " instr=" +
					spc.getListing().getInstructionContaining(ad) + " data=" + d + " refsTo=" +
					spc.getReferenceManager().getReferenceCountTo(ad));
			}
			var di = spc.getListing().getDefinedData(true);
			while (di.hasNext()) {
				Data d = di.next();
				long o = d.getMinAddress().getOffset();
				if (o >= 0x400) {
					out.println("PROBE data " + d.getMinAddress() + " " + d.getDataType().getName() + " len " + d.getLength());
				}
			}
			java.util.Iterator<String> bt = java.util.List.of("Analysis", "Warning", "Info", "Error").iterator();
			while (bt.hasNext()) {
				String t = bt.next();
				var bi = spc.getBookmarkManager().getBookmarksIterator(t);
				int n = 0;
				while (bi.hasNext()) {
					Bookmark b = bi.next();
					if (n++ < 40) {
						out.println("PROBE bm " + t + " " + b.getAddress() + " " + b.getCategory() + ": " + b.getComment());
					}
				}
				out.println("PROBE bmcount " + t + " " + n);
			}
			InstructionIterator it2 = spc.getListing().getInstructions(true);
			while (it2.hasNext()) {
				Instruction in = it2.next();
				if (in.getFlowType().isComputed()) {
					StringBuilder sb = new StringBuilder("PROBE computed " + in.getMinAddress() + " " + in);
					for (Reference ref : in.getReferencesFrom()) {
						sb.append(" >").append(ref.getToAddress()).append(":")
								.append(ref.getReferenceType()).append(":").append(ref.getSource());
					}
					out.println(sb);
				}
			}
		}
		finally {
			out.close();
			spc.release(this);
		}
	}
}
