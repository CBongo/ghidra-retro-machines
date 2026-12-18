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
// Per-block census of an analysed SNES program's references (bead grm-9nxj.64): for every
// instruction, its non-flow memory references are counted by the memory block they land in
// (`SRBC data <block> <n>`), flow references likewise (`SRBC flow <block> <n>`), then totals,
// Error bookmarks, instruction and function counts. Used to measure what SnesCanonical moves:
// diff the SRBC lines of a before and an after run. Read-only. Run as REALROM_EXTRA_POSTSCRIPT
// (snes-analysis rows) with REALROM_WORK_DIR=<dir>; output is in <dir>/<id>.log.

package census;

import java.util.Map;
import java.util.TreeMap;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Reference;

public class SnesRefBlockCensus extends GhidraScript {

	@Override
	protected void run() throws Exception {
		Map<String, Integer> data = new TreeMap<>();
		Map<String, Integer> flow = new TreeMap<>();
		Map<String, Integer> lowKinds = new TreeMap<>();
		int ins = 0;
		int dataTotal = 0;
		int flowTotal = 0;
		InstructionIterator it = currentProgram.getListing().getInstructions(true);
		while (it.hasNext()) {
			Instruction in = it.next();
			ins++;
			for (Reference r : in.getReferencesFrom()) {
				if (!r.isMemoryReference()) {
					continue;
				}
				MemoryBlock b = currentProgram.getMemory().getBlock(r.getToAddress());
				String name = b == null ? "(none)" : b.getName();
				if (r.getReferenceType().isFlow()) {
					flow.merge(name, 1, Integer::sum);
					flowTotal++;
				}
				else {
					data.merge(name, 1, Integer::sum);
					if (name.startsWith("LOWRAM")) {
						lowKinds.merge(r.getReferenceType() + "/" + r.getSource() + "/" +
							in.getMnemonicString() + "/" + (r.getClass().getSimpleName()), 1,
							Integer::sum);
					}
					dataTotal++;
				}
			}
		}
		lowKinds.forEach((k, v) -> println("SRBC lowram-kind " + k + " " + v));
		data.forEach((k, v) -> println("SRBC data " + k + " " + v));
		flow.forEach((k, v) -> println("SRBC flow " + k + " " + v));
		int errors = 0;
		var bi = currentProgram.getBookmarkManager().getBookmarksIterator("Error");
		while (bi.hasNext()) {
			bi.next();
			errors++;
		}
		println("SRBC total data " + dataTotal);
		println("SRBC total flow " + flowTotal);
		println("SRBC instructions " + ins);
		println("SRBC functions " + currentProgram.getFunctionManager().getFunctionCount());
		println("SRBC errors " + errors);
	}
}
