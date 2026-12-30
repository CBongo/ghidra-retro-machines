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
// Read-only golden dump for the SPC700 AUTO-ANALYSIS rows of the OPTIONAL, opt-in real-ROM tier
// (tools/banktest/realrom-test.sh check snes-spc-analysis), bead grm-gipk.10.
//
// No other tier analyzes SPC700 code: the `snes-spc` rows only hash the recovered upload blocks.
// This script recovers the sound-driver upload (SpcUploadRecovery), materializes the SPC700
// program IN MEMORY (SpcProgramMaterializer, never saved, released afterwards), runs
// auto-analysis on it and prints a census: instruction and function counts, every computed
// jump/call with its resolved-target count, the RET/RETI sites a RET-trick analyzer resolved
// (with their targets), and the Error bookmark count. The cartridge itself is imported
// -noanalysis; the analysis that matters here runs on the materialized program from this script.
//
// NO ROM BYTES are emitted, only counts and addresses. Everything is sorted by address; there
// are no timings and no paths, so the dump is deterministic.
//@category RetroMachines.Test

package dump;

import support.RealRomDumpSupport;

import java.util.ArrayList;
import java.util.List;
import java.util.TreeMap;

import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.app.script.GhidraScript;
import ghidra.app.script.GhidraState;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.listing.Bookmark;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.symbol.FlowType;
import ghidra.program.model.symbol.Reference;

import retromachines.spc700.SpcProgramMaterializer;
import retromachines.spc700.SpcUploadRecovery;
import retromachines.dataflow.StopConditions;

public class SpcAnalysisRealRomDump extends GhidraScript {

	@Override
	protected void run() throws Exception {
		// Work BEFORE the fence: recovery and analysis log through Msg, and anything printed
		// between BEGIN and END would be carved into the dump.
		List<String> lines = new ArrayList<>();
		lines.add("REALROM language " + currentProgram.getLanguageID().getIdAsString());
		if (!SpcUploadRecovery.isSnesRom(currentProgram)) {
			lines.add("REALROM spca not a SNES cartridge");
			emit(lines);
			return;
		}
		StopConditions stop = StopConditions.builder()
				.instructionFuel(SpcUploadRecovery.DEFAULT_FUEL).wallClockMillis(150_000L).build();
		SpcUploadRecovery.Result r = new SpcUploadRecovery(currentProgram).recover(stop, monitor);
		lines.add("REALROM spca recovery stop " + r.stop() + " blocks " + r.blocks().size() +
			" entry " + (r.entry() < 0 ? "NONE" : String.format("%04x", r.entry())));
		if (System.getenv("GRM_SPC_SURVEY") != null) {
			survey(r, lines);
		}
		if (r.blocks().isEmpty()) {
			lines.add("REALROM spca program NONE");
			emit(lines);
			return;
		}
		ProgramDB spc = SpcProgramMaterializer.build(r, currentProgram.getName() + ".spca", this,
			true, monitor);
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
			census(spc, lines);
			listRange(spc, lines);
			decompileAt(spc, lines);
			runProbes(spc);
			if (System.getenv("GRM_SPC_PWRITERS") != null) {
				lines.addAll(RealRomDumpSupport.spcPWriters(spc));   // grm-c9d.11
			}
			if (System.getenv("GRM_SPC_ERRORS") != null) {
				// Diagnostic, off by default (grm-c9d.10): each Error bookmark's address and text,
				// and those that analyzers leave, such as why a function is said not to return
				for (String type : List.of("Error", "Analysis")) {
					var bi = spc.getBookmarkManager().getBookmarksIterator(type);
					while (bi.hasNext()) {
						Bookmark b = bi.next();
						lines.add(type.toUpperCase() + "BM " + b.getAddress() + " " +
							b.getCategory() + ": " + b.getComment());
					}
				}
			}
		}
		finally {
			spc.release(this);
		}
		emit(lines);
	}

	/**
	 * Diagnostic lines for the grm-1.7.8 survey, emitted only when GRM_SPC_SURVEY is set (so the
	 * committed goldens never carry them): strategy, steps, re-arm count, per-block session and
	 * issuer, and with GRM_SPC_SURVEY=hex each block's first 32 bytes.
	 */
	private void survey(SpcUploadRecovery.Result r, List<String> lines) {
		lines.add("SURVEY strategy " + r.strategy() + " steps " + r.steps() + " rearms " +
			r.rearms() + " entries " + r.entries());
		for (retromachines.spc700.SpcIplModel.Block b : r.blocks()) {
			StringBuilder sb = new StringBuilder(String.format(
				"SURVEY block %d session %d dest %04x len %04x issuer %06x", b.ordinal(),
				b.session(), b.dest(), b.length(), b.issuerPc()));
			if ("hex".equals(System.getenv("GRM_SPC_SURVEY"))) {
				byte[] d = b.bytes();
				sb.append(" ");
				for (int i = 0; i < d.length; i++) {
					sb.append(String.format("%02x", d[i] & 0xFF));
				}
			}
			lines.add(sb.toString());
		}
	}

	/**
	 * GRM_SPC_POSTSCRIPT=Probe.java[;Other.java]: runs those scripts with the in-memory SPC700
	 * program as currentProgram, off by default (grm-etbh.4). REALROM_EXTRA_POSTSCRIPT cannot see
	 * that program; it gets the cartridge. Their output goes to the log, before the dump's fence.
	 */
	private void runProbes(ProgramDB spc) throws Exception {
		String names = System.getenv("GRM_SPC_POSTSCRIPT");
		if (names == null || names.isBlank()) {
			return;
		}
		for (String name : names.split(";")) {
			runScript(name.trim(), new String[0],
				new GhidraState(null, null, spc, null, null, null));
		}
	}

	/** GRM_SPC_LIST=lo-hi (hex): diagnostic instruction listing of that range, off by default. */
	private void listRange(ProgramDB spc, List<String> lines) {
		String range = System.getenv("GRM_SPC_LIST");
		if (range == null) {
			return;
		}
		String[] p = range.split("-");
		long lo = Long.parseLong(p[0], 16);
		long hi = Long.parseLong(p[1], 16);
		InstructionIterator it = spc.getListing().getInstructions(true);
		while (it.hasNext()) {
			Instruction in = it.next();
			long at = in.getMinAddress().getOffset();
			if (at >= lo && at <= hi) {
				lines.add("LIST " + in.getMinAddress() + " " + in);
			}
		}
	}

	/**
	 * GRM_SPC_DECOMP=addr (hex): diagnostic decompile of the function containing that address,
	 * off by default (grm-c9d.10). Prints the decompiler's error message, its recovered jump
	 * tables, and the C text, each line prefixed DECOMP.
	 */
	private void decompileAt(ProgramDB spc, List<String> lines) {
		String at = System.getenv("GRM_SPC_DECOMP");
		if (at == null) {
			return;
		}
		ghidra.program.model.address.Address a =
			spc.getAddressFactory().getDefaultAddressSpace().getAddress(Long.parseLong(at, 16));
		ghidra.program.model.listing.Function f = spc.getFunctionManager().getFunctionContaining(a);
		if (f == null) {
			lines.add("DECOMP no function contains " + a);
			return;
		}
		ghidra.app.decompiler.DecompInterface di = new ghidra.app.decompiler.DecompInterface();
		try {
			di.toggleJumpLoads(true);
			di.openProgram(spc);
			ghidra.app.decompiler.DecompileResults res = di.decompileFunction(f, 60, monitor);
			lines.add("DECOMP function " + f.getEntryPoint() + " completed " +
				res.decompileCompleted() + " error " + res.getErrorMessage().replace('\n', '|'));
			if (res.getHighFunction() != null) {
				for (ghidra.program.model.pcode.JumpTable jt : res.getHighFunction()
						.getJumpTables()) {
					lines.add("DECOMP jumptable " + jt.getSwitchAddress() + " cases " +
						jt.getCases().length);
				}
			}
			if (res.getDecompiledFunction() != null) {
				for (String s : res.getDecompiledFunction().getC().split("\n")) {
					lines.add("DECOMP " + s);
				}
			}
		}
		finally {
			di.dispose();
		}
	}

	private void census(ProgramDB spc, List<String> lines) {
		Listing listing = spc.getListing();
		int instructions = 0;
		int inNoFunction = 0; // grm-jq6i: switch cases that lost their function showed nowhere
		// Address-sorted: the instruction iterator is address ordered already, TreeMap makes the
		// invariant explicit for the sites.
		TreeMap<Long, String> computed = new TreeMap<>();
		TreeMap<Long, String> retSites = new TreeMap<>();
		int computedSites = 0;
		int computedResolved = 0;
		InstructionIterator it = listing.getInstructions(true);
		while (it.hasNext()) {
			Instruction in = it.next();
			instructions++;
			if (spc.getFunctionManager().getFunctionContaining(in.getMinAddress()) == null) {
				inNoFunction++;
			}
			FlowType ft = in.getFlowType();
			String mn = in.getMnemonicString().toUpperCase();
			boolean isRet = mn.equals("RET") || mn.equals("RETI");
			List<Long> targets = new ArrayList<>();
			for (Reference ref : in.getReferencesFrom()) {
				if (ref.getReferenceType().isComputed() && ref.getReferenceType().isFlow()) {
					targets.add(ref.getToAddress().getOffset());
				}
			}
			targets.sort(Long::compare);
			long at = in.getMinAddress().getOffset();
			// the last PUSH of a pushed target stands for the RET, when that is shared (grm-m36q.7)
			if (isRet || mn.equals("PUSH")) {
				if (!targets.isEmpty()) {
					retSites.put(at, mn + " n=" + targets.size() + " " + hexList(targets));
				}
				continue;
			}
			if (!ft.isComputed() || ft.isTerminal()) {
				continue;
			}
			computedSites++;
			if (!targets.isEmpty()) {
				computedResolved++;
			}
			computed.put(at, (ft.isCall() ? "call" : "jump") + " " + mn + " n=" + targets.size() +
				(targets.isEmpty() ? "" : " " + hexList(targets)));
		}
		int functions = 0;
		FunctionIterator fi = spc.getFunctionManager().getFunctions(true);
		while (fi.hasNext()) {
			fi.next();
			functions++;
		}
		int errors = 0;
		var bi = spc.getBookmarkManager().getBookmarksIterator("Error");
		while (bi.hasNext()) {
			Bookmark b = bi.next();
			if (b != null) {
				errors++;
			}
		}
		lines.add("REALROM spca instructions " + instructions);
		lines.add("REALROM spca functions " + functions);
		lines.add("REALROM spca instructions.inNoFunction " + inNoFunction);
		lines.add("REALROM spca bookmarks.error " + errors);
		lines.add("REALROM spca computed sites=" + computedSites + " withTargets=" + computedResolved);
		for (var e : computed.entrySet()) {
			lines.add(String.format("REALROM spca computed %04x %s", e.getKey(), e.getValue()));
		}
		lines.add("REALROM spca retTrick sites=" + retSites.size());
		for (var e : retSites.entrySet()) {
			lines.add(String.format("REALROM spca retTrick %04x %s", e.getKey(), e.getValue()));
		}
		RealRomDumpSupport.interpreters(spc).forEach(l -> lines.add("REALROM spca " + l));
	}

	private static String hexList(List<Long> v) {
		StringBuilder sb = new StringBuilder();
		for (long x : v) {
			if (sb.length() > 0) {
				sb.append(' ');
			}
			sb.append(String.format("%04x", x));
		}
		return sb.toString();
	}

	private void emit(List<String> lines) {
		RealRomDumpSupport out = new RealRomDumpSupport(this, currentProgram);
		out.begin();
		for (String line : lines) {
			println(line);
		}
		out.end();
	}
}
