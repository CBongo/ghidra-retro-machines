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
// Every pointer data item in the program (top level, and the elements of pointer arrays), one
// PTRC line each: its address, raw bytes, target, what the target is (function entry /
// instruction / data / undefined / unmapped), and who references the pointer (instruction or
// data). Then a PTRC summary by target kind. Written for grm-9nxj.62 to measure stock
// OperandReferenceAnalyzer's "References to Pointers" option on the 65816: run once as is and
// once with
//   REALROM_EXTRA_PRESCRIPT="SetAnalyzerOption.java analyzer:Reference option:References_to_Pointers value:false"
// and diff the PTRC p lines (sort them first). A pointer onto a function entry is an unknowable
// way in for the DP/DBR entry seed solvers, so the funcEntry count is the damaging one.
// Run as REALROM_EXTRA_POSTSCRIPT with REALROM_WORK_DIR=<dir>; lines in <dir>/<id>.log. Read-only.
//@category RetroMachines.Test

package census;

import java.util.Map;
import java.util.TreeMap;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.DataIterator;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.symbol.Reference;

public class PointerCensus extends GhidraScript {

	private final Map<String, Integer> kinds = new TreeMap<>();
	private int total;

	@Override
	protected void run() throws Exception {
		Listing listing = currentProgram.getListing();
		DataIterator it = listing.getDefinedData(true);
		while (it.hasNext() && !monitor.isCancelled()) {
			visit(it.next(), listing);
		}
		StringBuilder sb = new StringBuilder("PTRC summary total=" + total);
		for (Map.Entry<String, Integer> e : kinds.entrySet()) {
			sb.append(' ').append(e.getKey()).append('=').append(e.getValue());
		}
		println(sb.toString());
	}

	private void visit(Data d, Listing listing) {
		if (d.isPointer()) {
			report(d, listing);
			return;
		}
		if (d.isArray()) {
			for (int i = 0; i < d.getNumComponents(); i++) {
				Data c = d.getComponent(i);
				if (c == null || !c.isPointer()) {
					return; // not a pointer array
				}
				report(c, listing);
			}
		}
	}

	private void report(Data d, Listing listing) {
		total++;
		Object v = d.getValue();
		Address to = v instanceof Address a ? a : null;
		String kind;
		if (to == null || !currentProgram.getMemory().contains(to)) {
			kind = "unmapped";
		}
		else if (currentProgram.getFunctionManager().getFunctionAt(to) != null) {
			kind = "funcEntry";
		}
		else if (listing.getInstructionAt(to) != null) {
			kind = "instruction";
		}
		else if (listing.getInstructionContaining(to) != null) {
			kind = "insideInstruction";
		}
		else if (listing.getDefinedDataContaining(to) != null) {
			kind = "data";
		}
		else {
			kind = "undefined";
		}
		kinds.merge(kind, 1, Integer::sum);
		StringBuilder bytes = new StringBuilder();
		try {
			for (byte b : d.getBytes()) {
				bytes.append(String.format("%02x", b & 0xff));
			}
		}
		catch (Exception e) {
			bytes.append('?');
		}
		int fromInsn = 0;
		int fromData = 0;
		String firstFrom = "-";
		for (Reference r : getReferencesTo(d.getAddress())) {
			if (listing.getInstructionAt(r.getFromAddress()) != null) {
				fromInsn++;
			}
			else {
				fromData++;
			}
			if (firstFrom.equals("-")) {
				firstFrom = r.getFromAddress().toString();
			}
		}
		println("PTRC p " + d.getAddress() + " bytes=" + bytes + " to=" + (to == null ? "-" : to) +
			" kind=" + kind + " refsFromInsn=" + fromInsn + " refsFromData=" + fromData +
			" firstFrom=" + firstFrom + " parentArray=" + (d.getParent() != null));
	}
}
