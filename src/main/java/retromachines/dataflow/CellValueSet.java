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
package retromachines.dataflow;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.symbol.Reference;

import retromachines.flow.FlowEdges;
import retromachines.dispatch.IndirectJumpConstantPointer;
import retromachines.dispatch.SplitDispatchTableAnalyzer;
/**
 * A small backward value-set walk (bead grm-gipk.34.5): the set of constant byte values a
 * zero-page or absolute cell can hold when an instruction executes, or {@code null} to decline.
 *
 * <p>The walk goes over the reverse control-flow graph from the instruction: an instruction's
 * predecessors are its fall-through predecessor and every instruction whose branch or
 * {@code JMP abs} targets it. A direct (non-indexed) {@code STA/STX/STY} of the cell defines it as
 * the value of that register at that point, found by the same walk for the register:
 * {@code LDA/LDX/LDY #imm} is a constant, {@code TAX/TAY/TXA/TYA} redirects to the source
 * register, any other write of the register declines. Joins take the union. Anything that could
 * write the cell without being placeable declines: an indexed or indirect store, a read-modify-write
 * of the cell, {@code JSR}, any computed flow, and bytes that are not decoded. A function entry,
 * an external entry point, or an address with a call or computed reference is a place control may
 * arrive from anywhere, so it declines too. A (instruction, query) pair already on the current path
 * contributes nothing: a loop must still pass through a definition to reach any value.
 * Bounded by {@link #MAX_VISITED} instructions per query and {@link #MAX_VALUES} values.
 */
public final class CellValueSet {

	/** Most distinct instructions one query visits. */
	static final int MAX_VISITED = 128;

	/** Most steps one query takes in all (an instruction reached along several paths is revisited,
	 *  so this bounds a diamond-heavy walk that the distinct-instruction limit does not). */
	static final int MAX_STEPS = 4096;

	/** Most distinct values a result may hold. */
	static final int MAX_VALUES = 16;

	private record Key(Address at, String reg, long cell) {}

	private final Program program;
	private final Listing listing;
	private final Set<Key> onPath = new HashSet<>();
	private final Set<Address> visited = new HashSet<>();
	private int steps;

	private CellValueSet(Program program) {
		this.program = program;
		this.listing = program.getListing();
	}

	/**
	 * The values {@code cell} (a zero-page or absolute address) can hold when {@code at} is about
	 * to execute, or null when the walk declines or finds no definition.
	 */
	public static Set<Integer> valuesBefore(Program program, Instruction at, long cell) {
		CellValueSet walker = new CellValueSet(program);
		Set<Integer> values = walker.before(at, null, cell);
		return values == null || values.isEmpty() ? null : values;
	}

	/** Values of the register {@code reg} (or of {@code cell} when {@code reg} is null) before
	 *  {@code at}; null declines; an empty set means only cycles were found. */
	private Set<Integer> before(Instruction at, String reg, long cell) {
		Key key = new Key(at.getMinAddress(), reg, cell);
		if (onPath.contains(key)) {
			return Set.of();
		}
		visited.add(at.getMinAddress());
		if (visited.size() > MAX_VISITED || ++steps > MAX_STEPS) {
			return null;
		}
		List<Instruction> preds = predecessors(at);
		if (preds == null) {
			return null;
		}
		onPath.add(key);
		try {
			Set<Integer> union = new LinkedHashSet<>();
			for (Instruction p : preds) {
				Set<Integer> v = after(p, reg, cell);
				if (v == null) {
					return null;
				}
				union.addAll(v);
				if (union.size() > MAX_VALUES) {
					return null;
				}
			}
			return union;
		}
		finally {
			onPath.remove(key);
		}
	}

	/** The values after {@code p} executes. */
	private Set<Integer> after(Instruction p, String reg, long cell) {
		if (p.getFlowType().isCall() || p.getFlowType().isComputed() || p.getFlowType().isTerminal()) {
			return null; // a call may write anything; computed or terminal flow is not placeable
		}
		int op = opcode(p);
		if (op < 0) {
			return null;
		}
		if (reg != null) {
			return registerAfter(p, op, reg, cell);
		}
		String stored = null;
		try {
			if (op == 0x85 || op == 0x86 || op == 0x84) {
				if ((p.getByte(1) & 0xff) == cell) {
					stored = op == 0x85 ? "A" : op == 0x86 ? "X" : "Y";
				}
			}
			else if (op == 0x8d || op == 0x8e || op == 0x8c) {
				if (((p.getByte(1) & 0xff) | (p.getByte(2) & 0xff) << 8) == cell) {
					stored = op == 0x8d ? "A" : op == 0x8e ? "X" : "Y";
				}
			}
		}
		catch (MemoryAccessException e) {
			return null;
		}
		if (stored != null) {
			return before(p, stored, 0);
		}
		if (!SplitDispatchTableAnalyzer.cannotWriteCell(p, op, cell)) {
			return null;
		}
		return before(p, null, cell);
	}

	private Set<Integer> registerAfter(Instruction p, int op, String reg, long cell) {
		Set<String> written = IndirectJumpConstantPointer.writtenRegisters(program, p);
		if (!written.contains(reg)) {
			return before(p, reg, cell);
		}
		try {
			if ((op == 0xa9 && reg.equals("A")) || (op == 0xa2 && reg.equals("X")) ||
				(op == 0xa0 && reg.equals("Y"))) {
				return Set.of(p.getByte(1) & 0xff);
			}
		}
		catch (MemoryAccessException e) {
			return null;
		}
		String source = switch (op) {
			case 0xaa -> reg.equals("X") ? "A" : null;
			case 0xa8 -> reg.equals("Y") ? "A" : null;
			case 0x8a -> reg.equals("A") ? "X" : null;
			case 0x98 -> reg.equals("A") ? "Y" : null;
			default -> null;
		};
		return source == null ? null : before(p, source, 0);
	}

	/**
	 * The instructions control can arrive at {@code at} from, or null when it can arrive from
	 * somewhere unknown (a function entry, an external entry point, a call or computed reference,
	 * an undecoded source) or from nowhere at all.
	 */
	private List<Instruction> predecessors(Instruction at) {
		Address addr = at.getMinAddress();
		if (program.getFunctionManager().getFunctionAt(addr) != null ||
			program.getSymbolTable().isExternalEntryPoint(addr)) {
			return null;
		}
		List<Instruction> preds = new ArrayList<>();
		Instruction ft = FlowEdges.fallThroughPredecessor(listing, at);
		if (ft != null) {
			preds.add(ft);
		}
		for (Reference ref : program.getReferenceManager().getReferencesTo(addr)) {
			if (!ref.getReferenceType().isFlow()) {
				continue;
			}
			if (ref.getReferenceType().isCall() || ref.getReferenceType().isComputed()) {
				return null;
			}
			Instruction from = listing.getInstructionAt(ref.getFromAddress());
			if (from == null) {
				return null;
			}
			if (!preds.contains(from)) {
				preds.add(from);
			}
		}
		return preds.isEmpty() ? null : preds;
	}

	private static int opcode(Instruction instr) {
		try {
			return instr.getByte(0) & 0xff;
		}
		catch (MemoryAccessException e) {
			return -1;
		}
	}
}
