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
// Written for grm-1.12.38/.42: which instructions are in no function, and which code leads to them?
// One line per run of such instructions: its range, how many, and every flow into it from outside
// the run with the function the flow comes from ("-" for none). Any platform; read-only.
// Run as a postScript, or as REALROM_EXTRA_POSTSCRIPT. Lines start with ORPHAN.
//@category RetroMachines.Probe
package probe;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressRange;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.symbol.Reference;

public class OrphanCodeProbe extends GhidraScript {

	@Override
	protected void run() throws Exception {
		AddressSet orphans = new AddressSet();
		int count = 0;
		for (Instruction in : currentProgram.getListing().getInstructions(true)) {
			if (getFunctionContaining(in.getMinAddress()) == null) {
				orphans.add(in.getMinAddress(), in.getMaxAddress());
				count++;
			}
		}
		for (AddressRange run : orphans) {
			StringBuilder from = new StringBuilder();
			int n = 0;
			for (Instruction in : currentProgram.getListing().getInstructions(new AddressSet(run), true)) {
				n++;
				Address fall = in.getFallFrom();
				if (fall != null && !run.contains(fall)) {
					from.append(" fall:").append(describe(fall));
				}
				for (Reference r : currentProgram.getReferenceManager().getReferencesTo(in.getMinAddress())) {
					if (!run.contains(r.getFromAddress())) {
						from.append(' ').append(r.getReferenceType()).append(':')
								.append(describe(r.getFromAddress())).append(">").append(in.getMinAddress());
					}
				}
			}
			println("ORPHAN " + currentProgram.getName() + " " + run.getMinAddress() + "-" +
				run.getMaxAddress() + " " + n + from);
		}
		println("ORPHAN total " + currentProgram.getName() + " none=" + count + " instructions=" +
			currentProgram.getListing().getNumInstructions() + " functions=" +
			currentProgram.getFunctionManager().getFunctionCount() + " errors=" +
			currentProgram.getBookmarkManager().getBookmarkCount("Error"));
	}

	private String describe(Address a) {
		Function f = getFunctionContaining(a);
		return a + "(" + (f == null ? "-" : f.getEntryPoint().toString()) + ")";
	}
}
