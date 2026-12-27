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
// Every reference that analysis made from an instruction, and every defined data item, one line each,
// so that two builds can be compared when a change may add references or data (bead grm-1.10.52:
// types on system call arguments; the instruction list does not show it). Any platform; read-only.
//
//   bash tools/recon/apple2/omf-sweep.sh OUTDIR --post dump/ReferenceListDump.java
//   REALROM_EXTRA_POSTSCRIPT=ReferenceListDump.java REALROM_WORK_DIR=<dir> \
//     bash tools/banktest/realrom-test.sh check --only <id> <set>
//
// Output: `REFL <from> <to> <type> op=<n>` and `DATL <addr> <type> <length>` to <dir>/<id>.refl, and
// `REFL refs=<n> data=<n>` in the log.

package dump;

import support.ProbeSupport;

import java.io.PrintWriter;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.symbol.Reference;

public class ReferenceListDump extends GhidraScript {

	@Override
	protected void run() throws Exception {
		int refs = 0;
		int data = 0;
		String out = ProbeSupport.outPath(currentProgram, ".refl");
		try (PrintWriter w = new PrintWriter(out, "UTF-8")) {
			for (Instruction i : currentProgram.getListing().getInstructions(true)) {
				for (Reference r : i.getReferencesFrom()) {
					w.println("REFL " + r.getFromAddress() + " " + r.getToAddress() + " " +
						r.getReferenceType() + " op=" + r.getOperandIndex());
					refs++;
				}
			}
			for (Data d : currentProgram.getListing().getDefinedData(true)) {
				w.println("DATL " + d.getAddress() + " " + d.getDataType().getName() + " " + d.getLength());
				data++;
			}
		}
		println("REFL refs=" + refs + " data=" + data + " -> " + out);
	}
}
