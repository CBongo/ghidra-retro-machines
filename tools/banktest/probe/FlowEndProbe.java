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
// Narrow probe (grm-9nxj.71): WHERE DOES DECODED FLOW STOP? For a title whose analysis reaches
// far less code than a sibling, lists every place the listing's control flow ends other than a
// plain return, one "FLOWEND <kind> <site> ..." line each:
//   callstop   a call whose fall-through has no instruction (the callee was judged no-return, or
//              the fall-through was cleared) -- the callee and whether it is flagged no-return;
//              a JMP/BRA with a call-type flow override (a tail call) shows here too, see ft=
//   unresolved a computed jump/call with no flow target at all
//   deadflow   a flow target that is not an instruction: outside memory, in a non-executable or
//              byte-mapped block, or simply undecoded
// plus "FLOWEND noreturn <entry>" for every no-return function and its call count, and a
// "FLOWEND total" line. Bounded by GRM_FLOWEND_MAX lines per kind (default 200).
// Run as REALROM_EXTRA_POSTSCRIPT, or through snes-rom-sweep.sh --script FlowEndProbe.java
// --analysis. Read-only.
//@category RetroMachines.Probe

package probe;

import java.util.HashMap;
import java.util.Map;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.FlowType;
import ghidra.program.model.symbol.Reference;

public class FlowEndProbe extends GhidraScript {

	private final Map<String, Integer> counts = new HashMap<>();
	private int max;

	@Override
	protected void run() throws Exception {
		String m = System.getenv("GRM_FLOWEND_MAX");
		max = m == null || m.isBlank() ? 200 : Integer.parseInt(m.trim());
		Listing listing = currentProgram.getListing();
		InstructionIterator it = listing.getInstructions(true);
		while (it.hasNext()) {
			Instruction ins = it.next();
			FlowType ft = ins.getFlowType();
			if (ft.isCall()) {
				Address next = ins.getMaxAddress().next();
				if (next != null && listing.getInstructionAt(next) == null &&
					ins.getFallThrough() == null) {
					StringBuilder sb = new StringBuilder();
					for (Address t : ins.getFlows()) {
						Function f = getFunctionAt(t);
						sb.append(' ').append(t).append(f != null && f.hasNoReturn() ? "(noret)" : "");
					}
					// ft names a JMP/BRA carrying a call-type flow override, which lands here too.
					emit("callstop", ins, "ft=" + ft + " ->" + sb);
				}
			}
			if (ft.isComputed()) {
				boolean any = ins.getFlows().length > 0;
				for (Reference r : ins.getReferencesFrom()) {
					any |= r.getReferenceType().isFlow();
				}
				if (!any) {
					emit("unresolved", ins, "");
				}
			}
			for (Address t : ins.getFlows()) {
				if (listing.getInstructionAt(t) != null) {
					continue;
				}
				MemoryBlock b = currentProgram.getMemory().getBlock(t);
				String why = b == null ? "no-memory"
						: b.isMapped() ? "mapped:" + b.getName()
						: !b.isExecute() ? "noexec:" + b.getName()
						: "undecoded:" + b.getName();
				emit("deadflow", ins, "-> " + t + " " + why);
			}
		}
		for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
			if (f.hasNoReturn()) {
				int calls = 0;
				for (Reference r : getReferencesTo(f.getEntryPoint())) {
					calls += r.getReferenceType().isCall() ? 1 : 0;
				}
				emitRaw("noreturn", "FLOWEND noreturn " + f.getEntryPoint() + " calls=" + calls);
			}
		}
		println("FLOWEND total instrs=" + listing.getNumInstructions() + " " + counts);
	}

	private void emit(String kind, Instruction ins, String rest) {
		Function f = getFunctionContaining(ins.getAddress());
		emitRaw(kind, "FLOWEND " + kind + " " + ins.getAddress() + " " + ins + " fn=" +
			(f == null ? "-" : f.getEntryPoint().toString()) + " " + rest);
	}

	private void emitRaw(String kind, String line) {
		int n = counts.merge(kind, 1, Integer::sum);
		if (n <= max) {
			println(line);
		}
	}
}
