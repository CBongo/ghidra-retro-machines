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
// Narrow probe (grm-9nxj.72): for every UNRESOLVED pointer jump (JML [dp] / JMP (dp) with no flow
// target) -- or just GRM_SITES=a,b,... -- print whether it is a one-instruction thunk or the tail
// of a longer routine, every reference to it (and to its function entry), and for each CALL/JUMP
// caller the GRM_BACK (default 25) instructions preceding it in address order with E/M/X context.
// Lines are prefixed "PTC". "<-flow" marks an instruction that has a non-fall-through flow into
// it (a join the pointer-store walk cannot cross). GRM_BODY=1 also lists the jump's function body. Run through snes-rom-sweep.sh --script
// PointerThunkCallerProbe.java --analysis. Read-only.
//@category RetroMachines.Probe

package bankprobe;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.List;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.symbol.Reference;

public class PointerThunkCallerProbe extends GhidraScript {
	private Listing listing;

	private String ctx(Instruction in) {
		StringBuilder sb = new StringBuilder();
		for (String n : new String[] { "ctx_MF", "ctx_XF" }) {
			Register r = currentProgram.getRegister(n);
			BigInteger v = r == null ? null : in.getValue(r, false);
			sb.append(n.charAt(4)).append(v == null ? "?" : v.toString());
		}
		return sb.toString();
	}

	private String bytes(Instruction in) {
		StringBuilder sb = new StringBuilder();
		try {
			for (byte b : in.getBytes()) {
				sb.append(String.format("%02x", b & 0xff));
			}
		}
		catch (Exception e) {
			sb.append("??");
		}
		return sb.toString();
	}

	private boolean flowInto(Instruction in) {
		Instruction p = listing.getInstructionBefore(in.getMinAddress());
		for (Reference r : currentProgram.getReferenceManager().getReferencesTo(in.getMinAddress())) {
			if (r.getReferenceType().isFlow()) {
				if (p != null && r.getFromAddress().equals(p.getMinAddress()) &&
					r.getReferenceType().isFallthrough()) {
					continue;
				}
				return true;
			}
		}
		return false;
	}

	private void dumpBack(Address from, int n) {
		List<Instruction> l = new ArrayList<>();
		Instruction c = listing.getInstructionBefore(from);
		for (int i = 0; i < n && c != null; i++) {
			l.add(0, c);
			c = listing.getInstructionBefore(c.getMinAddress());
		}
		for (Instruction in : l) {
			println("PTC       " + in.getMinAddress() + " " + String.format("%-10s", bytes(in)) +
				" " + String.format("%-22s", in) + " " + ctx(in) + (flowInto(in) ? " <-flow" : ""));
		}
	}

	private void refs(Address a, int back, String label) {
		for (Reference r : currentProgram.getReferenceManager().getReferencesTo(a)) {
			if (!r.getReferenceType().isFlow()) {
				continue;
			}
			Instruction src = listing.getInstructionAt(r.getFromAddress());
			if (src == null || r.getReferenceType().isFallthrough()) {
				continue;
			}
			Function sf = currentProgram.getFunctionManager().getFunctionContaining(r.getFromAddress());
			println("PTC     " + label + " caller " + r.getFromAddress() + " " + r.getReferenceType() +
				" " + src + " " + ctx(src) + " callerFn=" + (sf == null ? "NONE" : sf.getEntryPoint()));
			dumpBack(src.getMinAddress(), back);
			println("PTC       " + src.getMinAddress() + " " + src + "   <== CALL");
		}
	}

	@Override
	protected void run() throws Exception {
		listing = currentProgram.getListing();
		String bs = System.getenv("GRM_BACK");
		int back = bs == null || bs.isBlank() ? 25 : Integer.parseInt(bs.trim());
		String sites = System.getenv("GRM_SITES");
		List<Instruction> jumps = new ArrayList<>();
		if (sites != null && !sites.isBlank()) {
			for (String s : sites.split(",")) {
				Instruction in = listing.getInstructionAt(toAddr(s.trim()));
				if (in != null) {
					jumps.add(in);
				}
			}
		}
		else {
			InstructionIterator it = listing.getInstructions(true);
			while (it.hasNext()) {
				Instruction in = it.next();
				if (in.getFlowType().isJump() && in.getFlowType().isComputed() &&
					in.getFlows().length == 0 && in.getNumOperands() == 1) {
					String op = in.getDefaultOperandRepresentation(0);
					if (op.startsWith("[") || (op.startsWith("(") && !op.contains(","))) {
						jumps.add(in);
					}
				}
			}
		}
		for (Instruction j : jumps) {
			Function f = currentProgram.getFunctionManager().getFunctionContaining(j.getMinAddress());
			Instruction prev = listing.getInstructionBefore(j.getMinAddress());
			boolean fall = prev != null && j.getMinAddress().equals(prev.getFallThrough());
			boolean entry = f != null && f.getEntryPoint().equals(j.getMinAddress());
			println("PTC JUMP " + j.getMinAddress() + " " + j + " " + ctx(j) + " fn=" +
				(f == null ? "NONE" : f.getEntryPoint()) + " bodyAddrs=" +
				(f == null ? 0 : f.getBody().getNumAddresses()) + " fallsFromPrev=" + fall +
				" pureThunk=" + (entry && f.getBody().getNumAddresses() <= 4));
			if (System.getenv("GRM_BODY") != null && f != null) {
				for (Instruction b : listing.getInstructions(f.getBody(), true)) {
					println("PTC     body " + b.getMinAddress() + " " + bytes(b) + " " + b + " " + ctx(b));
				}
			}
			refs(j.getMinAddress(), back, "jumpAddr");
			if (f != null && !entry) {
				refs(f.getEntryPoint(), back, "fnEntry " + f.getEntryPoint());
			}
		}
		println("PTC total " + jumps.size());
	}
}
