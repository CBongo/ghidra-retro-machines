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
// Do decompiled Apple IIgs system calls show the arguments and results their functions declare
// (bead grm-1.10.49)? Decompiles every function that calls one in the TOOLBOX or GSOS overlay. One
// line per call that differs from the declaration:
//   SCARG <addr> <tool> declared=<sizes> shown=<sizes> result=<declared>/<shown>
// Then up to 25 calls as C (`SCARG C <addr> <statement>`), and `SCARG total calls=<n> match=<n>
// args_differ=<n> result_differ=<n> undecompiled=<functions>`. A result the caller drops has no size
// shown and is not a difference. Read-only.

package probe;

import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

import ghidra.app.decompiler.ClangNode;
import ghidra.app.decompiler.ClangStatement;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Parameter;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.PcodeOpAST;
import ghidra.program.model.symbol.Reference;

public class SystemCallArgProbe extends GhidraScript {

	private static final Set<String> SPACES = Set.of("TOOLBOX", "GSOS");
	private static final int SAMPLES = 25;

	@Override
	protected void run() throws Exception {
		Set<Function> callers = new TreeSet<>((a, b) -> a.getEntryPoint().compareTo(b.getEntryPoint()));
		for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
			if (SPACES.contains(f.getEntryPoint().getAddressSpace().getName())) {
				for (Reference r : getReferencesTo(f.getEntryPoint())) {
					Function caller = getFunctionContaining(r.getFromAddress());
					if (caller != null) {
						callers.add(caller);
					}
				}
			}
		}
		int calls = 0;
		int match = 0;
		int args = 0;
		int results = 0;
		int failed = 0;
		int samples = 0;
		DecompInterface ifc = new DecompInterface();
		try {
			ifc.openProgram(currentProgram);
			for (Function caller : callers) {
				DecompileResults r = ifc.decompileFunction(caller, 30, monitor);
				if (r.getHighFunction() == null) {
					failed++;
					continue;
				}
				TreeMap<Address, String> text = new TreeMap<>();
				statements(r.getCCodeMarkup(), text);
				var ops = r.getHighFunction().getPcodeOps();
				while (ops.hasNext()) {
					PcodeOpAST op = ops.next();
					if (op.getOpcode() != PcodeOp.CALL) {
						continue;
					}
					Function tool = getFunctionAt(op.getInput(0).getAddress());
					if (tool == null ||
						!SPACES.contains(tool.getEntryPoint().getAddressSpace().getName())) {
						continue;
					}
					calls++;
					Address at = op.getSeqnum().getTarget();
					List<Integer> declared = new ArrayList<>();
					for (Parameter p : tool.getParameters()) {
						declared.add(p.getLength());
					}
					List<Integer> shown = new ArrayList<>();
					for (int i = 1; i < op.getNumInputs(); i++) {
						shown.add(op.getInput(i).getSize());
					}
					int result = Math.max(0, tool.getReturn().getLength());
					int got = op.getOutput() == null ? 0 : op.getOutput().getSize();
					boolean argsDiffer = !declared.equals(shown);
					boolean resultDiffers = got != 0 && got != result;
					args += argsDiffer ? 1 : 0;
					results += resultDiffers ? 1 : 0;
					if (argsDiffer || resultDiffers) {
						println("SCARG " + at + " " + tool.getName() + " declared=" + declared +
							" shown=" + shown + " result=" + result + "/" + got);
					}
					else {
						match++;
					}
					if (samples < SAMPLES && text.containsKey(at) && !declared.isEmpty()) {
						samples++;
						println("SCARG C " + at + " " + text.get(at));
					}
				}
			}
		}
		finally {
			ifc.dispose();
		}
		println("SCARG total calls=" + calls + " match=" + match + " args_differ=" + args +
			" result_differ=" + results + " undecompiled=" + failed);
	}

	private static void statements(ClangNode node, TreeMap<Address, String> text) {
		if (node instanceof ClangStatement s && s.getPcodeOp() != null) {
			text.put(s.getPcodeOp().getSeqnum().getTarget(), s.toString());
			return;
		}
		for (int i = 0; node != null && i < node.numChildren(); i++) {
			statements(node.Child(i), text);
		}
	}
}
