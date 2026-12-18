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
package retromachines.flow;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.util.PseudoDisassembler;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.JumpTable;
import ghidra.program.model.pcode.PcodeBlock;
import ghidra.program.model.pcode.PcodeBlockBasic;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.util.Msg;

/**
 * DIAGNOSTIC ONLY (grm-949h.11): with {@code GRM_JT_FLOWDIAG=1}, every one of our switch
 * decompiles logs one {@code BADFLOW} line saying where its bad-data sites are and how they were
 * reached, to find a class of bad flow we could stop following.
 *
 * <p>A bad-data site is where the decompiler could not get p-code and planted an artificial halt
 * (flow.cc {@code artificialHalt}): a RETURN op at an address that is in no memory block, in an
 * uninitialized one, or initialized but undecodable. Each is classified by that, and by whether it
 * is reachable from the entry without crossing an indirect-branch (switch) edge: one that is not
 * is there only because some recovered table sent flow to it. Each recovered table is listed with
 * its case count and where its targets land. Unset, nothing is computed or logged.
 */
public final class BadFlowDiagnostic {

	public static final boolean ENABLED = System.getenv("GRM_JT_FLOWDIAG") != null;

	private BadFlowDiagnostic() {
	}

	/** Under the diagnostic, our decompiles must return the syntax tree to be classified. */
	public static void configure(DecompInterface ifc) {
		if (ENABLED) {
			ifc.toggleSyntaxTree(true);
		}
	}

	/** Logs {@code results}' BADFLOW line, when enabled; a decompile that did not complete logs
	 *  a BADFLOW-FAIL line with the decompiler's message instead (grm-949h.11: candidate 20's
	 *  failed decompiles were otherwise silent, and read as another analyzer winning a race). */
	public static void note(DecompileResults results) {
		if (!ENABLED || results == null) {
			return;
		}
		if (!results.decompileCompleted()) {
			Function f = results.getFunction();
			Msg.info(BadFlowDiagnostic.class, "BADFLOW-FAIL " +
				(f == null ? "?" : f.getProgram().getName() + " " + f.getEntryPoint()) +
				" timedOut=" + results.isTimedOut() + " cancelled=" + results.isCancelled() +
				" msg=" + String.valueOf(results.getErrorMessage()).replaceAll("\\s+", " ").trim());
			return;
		}
		HighFunction hf = results.getHighFunction();
		Function function = results.getFunction();
		if (hf == null || function == null) {
			return;
		}
		try {
			Msg.info(BadFlowDiagnostic.class, line(function.getProgram(), function, hf));
		}
		catch (RuntimeException e) {
			Msg.info(BadFlowDiagnostic.class, "BADFLOW " + function.getEntryPoint() + " failed: " +
				e);
		}
	}

	private static String line(Program program, Function function, HighFunction hf) {
		List<PcodeBlockBasic> blocks = hf.getBasicBlocks();
		Set<PcodeBlock> direct = directlyReachable(blocks, function.getEntryPoint());
		int[] all = new int[3];
		int[] viaSwitch = new int[3];
		int ops = 0;
		for (PcodeBlockBasic b : blocks) {
			var it = b.getIterator();
			while (it.hasNext()) {
				PcodeOp op = it.next();
				ops++;
				if (op.getOpcode() != PcodeOp.RETURN) {
					continue;
				}
				Address at = op.getSeqnum().getTarget();
				int kind = badKind(program, at);
				if (kind < 0) {
					continue;
				}
				all[kind]++;
				if (!direct.contains(b)) {
					viaSwitch[kind]++;
				}
			}
		}
		StringBuilder sb = new StringBuilder("BADFLOW ").append(program.getName()).append(' ')
				.append(function.getEntryPoint()).append(" blocks=").append(blocks.size())
				.append(" ops=").append(ops).append(" bad=").append(sum(all)).append(kinds(all))
				.append(" viaSwitchOnly=").append(sum(viaSwitch)).append(kinds(viaSwitch))
				.append(" tables=");
		JumpTable[] tables = hf.getJumpTables();
		if (tables == null || tables.length == 0) {
			sb.append('-');
		}
		else {
			for (int i = 0; i < tables.length; i++) {
				Address[] cases = tables[i].getCases();
				int[] k = new int[3];
				int good = 0;
				int firstNoData = -1;
				for (int j = 0; j < cases.length; j++) {
					int kind = badKind(program, cases[j]);
					if (kind < 0) {
						good++;
					}
					else {
						k[kind]++;
						if (kind < 2 && firstNoData < 0) {
							firstNoData = j;
						}
					}
				}
				sb.append(i == 0 ? "" : ",").append(tables[i].getSwitchAddress()).append(':')
						.append(cases.length).append(":ok").append(good).append(kinds(k))
						.append(":fnd").append(firstNoData);
			}
		}
		return sb.toString();
	}

	/** 0 no block, 1 uninitialized, 2 initialized but undecodable; -1 decodes. */
	private static int badKind(Program program, Address at) {
		MemoryBlock block = program.getMemory().getBlock(at);
		if (block == null) {
			return 0;
		}
		if (!block.isInitialized()) {
			return 1;
		}
		if (program.getListing().getInstructionAt(at) != null) {
			return -1;
		}
		try {
			return new PseudoDisassembler(program).disassemble(at) == null ? 2 : -1;
		}
		catch (Exception e) {
			return 2;
		}
	}

	private static Set<PcodeBlock> directlyReachable(List<PcodeBlockBasic> blocks, Address entry) {
		Set<PcodeBlock> seen = new HashSet<>();
		Deque<PcodeBlock> work = new ArrayDeque<>();
		for (PcodeBlockBasic b : blocks) {
			if (b.contains(entry)) {
				work.add(b);
				break;
			}
		}
		if (work.isEmpty() && !blocks.isEmpty()) {
			work.add(blocks.get(0));
		}
		while (!work.isEmpty()) {
			PcodeBlock b = work.poll();
			if (!seen.add(b)) {
				continue;
			}
			PcodeOp last = b instanceof PcodeBlockBasic bb ? bb.getLastOp() : null;
			if (last != null && last.getOpcode() == PcodeOp.BRANCHIND) {
				continue;
			}
			List<PcodeBlock> outs = new ArrayList<>();
			for (int i = 0; i < b.getOutSize(); i++) {
				outs.add(b.getOut(i));
			}
			work.addAll(outs);
		}
		return seen;
	}

	private static int sum(int[] k) {
		return k[0] + k[1] + k[2];
	}

	private static String kinds(int[] k) {
		return "[none" + k[0] + ",uninit" + k[1] + ",undec" + k[2] + "]";
	}
}
