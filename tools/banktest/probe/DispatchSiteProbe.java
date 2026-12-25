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
// Written for grm-gipk.15/.17: what did analysis make of the 65816 return dispatches?
// Prints, for every RTS/RTL with a "65816 R.. trick" comment and for each address in GRM_SITES
// (comma list of hex addresses): the instruction, the tracked DBR there, the comment, and the
// flow targets; then how many instructions have each tracked DBR, and the totals of the program
// (instructions, functions, Error bookmarks).
//   bash tools/banktest/snes-rom-sweep.sh --analysis --script probe/DispatchSiteProbe.java --list <roms>
// Output lines start with DSITE, in <out>/logs/NNNN.log.
//@category RetroMachines.Test
package probe;

import java.util.TreeMap;
import java.util.TreeSet;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.symbol.Reference;

import retromachines.w65816.W65816TrackedDbr;

public class DispatchSiteProbe extends GhidraScript {

	@Override
	protected void run() throws Exception {
		TreeSet<Address> sites = new TreeSet<>();
		String named = System.getenv("GRM_SITES");
		if (named != null && !named.isBlank()) {
			for (String s : named.split(",")) {
				sites.add(currentProgram.getAddressFactory().getDefaultAddressSpace()
						.getAddress(Long.parseLong(s.trim(), 16)));
			}
		}
		for (Instruction in : currentProgram.getListing().getInstructions(true)) {
			String c = in.getComment(CommentType.EOL);
			if (c != null && c.contains(" trick ")) {
				sites.add(in.getMinAddress());
			}
		}
		for (Address a : sites) {
			Instruction in = currentProgram.getListing().getInstructionAt(a);
			if (in == null) {
				println("DSITE " + a + " no instruction");
				continue;
			}
			StringBuilder t = new StringBuilder();
			for (Reference r : in.getReferencesFrom()) {
				if (r.getReferenceType().isFlow()) {
					t.append(' ').append(r.getToAddress());
				}
			}
			int dbr = W65816TrackedDbr.at(currentProgram, a);
			String c = in.getComment(CommentType.EOL);
			println("DSITE " + a + " " + in + " dbr=" + (dbr < 0 ? "?" : Integer.toHexString(dbr)) +
				" in " + currentProgram.getFunctionManager().getFunctionContaining(a) +
				" | " + (c == null ? "" : c.replace('\n', ' ')) + " |" + t);
		}
		TreeMap<Integer, Integer> banks = new TreeMap<>();
		for (Instruction in : currentProgram.getListing().getInstructions(true)) {
			banks.merge(W65816TrackedDbr.at(currentProgram, in.getMinAddress()), 1, Integer::sum);
		}
		StringBuilder h = new StringBuilder();
		banks.forEach((b, n) -> h.append(b < 0 ? " ?" : String.format(" %02x", b)).append('=').append(n));
		println("DSITE instructions by tracked DBR" + h);
		println("DSITE totals instructions " + currentProgram.getListing().getNumInstructions() +
			" functions " + currentProgram.getFunctionManager().getFunctionCount() + " errors " +
			currentProgram.getBookmarkManager().getBookmarkCount("Error"));
	}
}
