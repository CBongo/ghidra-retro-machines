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
package retromachines.dispatch;

import java.util.ArrayDeque;
import java.util.Collection;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.SortedMap;
import java.util.SortedSet;
import java.util.TreeMap;
import java.util.TreeSet;

import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.symbol.Reference;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Finds where a program reads and writes the state of an interpreter's voices (bead grm-m36q.5):
 * the memory at a constant distance from the voice index, or from a pointer to the voice's block.
 *
 * <p>Registers are followed on p-code from every routine and handler. A value is a number, the
 * voice index plus a number, or what a pair of cells points at plus a number. The index is known
 * where a handler begins, and wherever the program stores X in, or loads it from, the cell in which
 * the interpreter keeps it.
 *
 * <p>A call is taken to keep the voice index, and to change the other registers. The result is
 * evidence for data types and comments, never for code.
 */
final class StateWalk {

	/** How a routine or handler uses one place. */
	static final class Use {
		final SortedSet<Address> reads = new TreeSet<>();
		final SortedSet<Address> writes = new TreeSet<>();

		private void add(Address at, boolean write) {
			(write ? writes : reads).add(at);
		}
	}

	private enum Kind {
		/** Not known, plus {@code n}. */
		ANY,
		/** The number {@code n}. */
		NUMBER,
		/** The voice index plus {@code n}. */
		INDEX,
		/** The byte in {@code cell}, plus {@code n}. */
		BYTE,
		/** That byte as the high one of a word. */
		HIGH,
		/** What the word in {@code cell} points at, plus {@code n}. */
		POINTER,
		/** The stack pointer at the start of the routine, plus {@code n}. */
		STACK
	}

	private record Value(Kind kind, int cell, int n) {

		boolean isNumber() {
			return kind == Kind.NUMBER;
		}

		Value plus(int by) {
			return new Value(kind, cell, kind == Kind.NUMBER ? n + by & 0xffff : n + by);
		}
	}

	private static final Value UNKNOWN = new Value(Kind.ANY, 0, 0);
	private static final int STACK_CELLS = 0x10000;
	private static final int BUDGET = 200_000;

	/** Registers by offset, and memory that has a known value by address. */
	private record State(Address at, Map<Long, Value> registers, Map<Integer, Value> memory) {

		State to(Address next) {
			return new State(next, new HashMap<>(registers), new HashMap<>(memory));
		}
	}

	private final Program program;
	private final StreamWalker.Cpu cpu;
	private final Set<Integer> savedIndex;
	/** How far the index is from one voice to the next. */
	private final int stride;
	private final Register x;
	private final Register sp;
	private final Set<Long> kept = new HashSet<>();
	private final Map<List<Object>, State> joined = new HashMap<>();
	private final Deque<State> work = new ArrayDeque<>();
	private Map<Long, Value> uniques = new HashMap<>();

	/** The uses by the distance from the voice index: the address for voice 0. */
	final SortedMap<Integer, Use> byIndex = new TreeMap<>();
	/** The same for an index that is not known. */
	final SortedMap<Integer, Use> byAny = new TreeMap<>();
	/** The uses through a pointer, by its cell and then by the distance. */
	final Map<Integer, SortedMap<Integer, Use>> byPointer = new HashMap<>();
	/** The uses of plain cells by their address. */
	final SortedMap<Integer, Use> byCell = new TreeMap<>();
	/** Constants stored in a cell, and the instructions that do it. */
	final Map<Integer, SortedMap<Address, Integer>> constants = new HashMap<>();
	/** What is added to a cell in place, and the instructions that do it. */
	final Map<Integer, SortedMap<Address, Integer>> steps = new HashMap<>();

	/**
	 * Creates a walk.
	 *
	 * @param program the program
	 * @param cpu what the walks know about it
	 * @param savedIndex the cells that hold the voice index
	 * @param stride how far the index is from one voice to the next
	 */
	StateWalk(Program program, StreamWalker.Cpu cpu, Set<Integer> savedIndex, int stride) {
		this.program = program;
		this.cpu = cpu;
		this.savedIndex = savedIndex;
		this.stride = stride;
		x = program.getRegister("X");
		sp = program.getCompilerSpec().getStackPointer();
		for (String name : List.of("A", "X", "Y", "C", "CF", "D", "PF")) {
			Register r = program.getRegister(name);
			if (r != null) {
				kept.add(key(r));
			}
		}
	}

	/**
	 * Follows the code from some places.
	 *
	 * @param from where routines begin
	 * @param indexed whether X is the voice index there
	 * @param monitor checked for each instruction
	 * @throws CancelledException if the monitor is cancelled
	 */
	void run(Collection<Address> from, boolean indexed, TaskMonitor monitor)
			throws CancelledException {
		for (Address at : from) {
			State s = new State(at, new HashMap<>(), new HashMap<>());
			cpu.zeros().forEach(r -> s.registers.put(key(r), number(0)));
			for (int i = 0; i < sp.getMinimumByteSize(); i++) {
				s.registers.put(key(sp) + i, UNKNOWN);
			}
			s.registers.put(key(sp), new Value(Kind.STACK, 0, 0));
			if (indexed) {
				s.registers.put(key(x), new Value(Kind.INDEX, 0, 0));
			}
			work.add(s);
		}
		int budget = BUDGET;
		while (!work.isEmpty() && budget-- > 0) {
			monitor.checkCancelled();
			step(work.remove());
		}
		work.clear();
	}

	private static long key(Register r) {
		return r.getOffset();
	}

	private static Value number(int n) {
		return new Value(Kind.NUMBER, 0, n);
	}

	/** Joins a state with those that came to the same place; false when that changes nothing. */
	private State join(State s) {
		// a routine can be called with the voice index in X, and elsewhere with something else
		Value index = s.registers.getOrDefault(key(x), UNKNOWN);
		List<Object> key = List.of(s.at, index.kind == Kind.INDEX ? index : UNKNOWN);
		State before = joined.get(key);
		if (before == null) {
			joined.put(key, s.to(s.at));
			return s;
		}
		boolean changed = before.registers.entrySet()
				.removeIf(e -> !e.getValue().equals(s.registers.get(e.getKey())));
		changed |= before.memory.entrySet()
				.removeIf(e -> !e.getValue().equals(s.memory.get(e.getKey())));
		return changed ? before.to(s.at) : null;
	}

	private void step(State in) {
		State s = join(in);
		Instruction instr = s == null ? null : program.getListing().getInstructionAt(s.at);
		if (instr == null) {
			return;
		}
		uniques = new HashMap<>();
		PcodeOp[] ops = cpu.pcode(instr);
		for (int i = 0; i < ops.length; i++) {
			PcodeOp op = ops[i];
			boolean branch = op.getOpcode() == PcodeOp.BRANCH;
			if (branch || op.getOpcode() == PcodeOp.CBRANCH) {
				if (op.getInput(0).isConstant()) { // within the instruction
					Value cond = branch ? number(1) : read(s, op.getInput(1));
					i += cond.isNumber() && cond.n != 0 ? (int) op.getInput(0).getOffset() - 1 : 0;
				}
				continue;
			}
			run(s, op);
		}
		boolean call = instr.getFlowType().isCall();
		for (Reference r : instr.getReferencesFrom()) {
			if (r.getReferenceType().isFlow() && !r.getReferenceType().isIndirect()) {
				work.add(s.to(r.getToAddress()));
			}
		}
		if (instr.getFallThrough() == null) {
			return;
		}
		State next = s.to(instr.getFallThrough());
		if (call) {
			Value index = next.registers.get(key(x));
			next.registers.clear();
			next.memory.keySet().removeIf(c -> c < STACK_CELLS);
			cpu.zeros().forEach(r -> next.registers.put(key(r), number(0)));
			next.registers.put(key(sp), s.registers.getOrDefault(key(sp), UNKNOWN));
			if (index != null && index.kind == Kind.INDEX) {
				next.registers.put(key(x), index);
			}
		}
		work.add(next);
	}

	// ---------------------------------------------------------------- p-code

	private Value read(State s, Varnode v) {
		if (v.isConstant()) {
			return number((int) v.getOffset() & 0xffff);
		}
		if (v.isAddress()) {
			return load(s, number((int) v.getOffset() & 0xffff), v.getSize());
		}
		Map<Long, Value> from = v.isRegister() ? s.registers : uniques;
		Value low = from.getOrDefault(v.getOffset(), UNKNOWN);
		if (v.isRegister() && v.getSize() == 2 && low.kind != Kind.STACK) {
			Value high = from.getOrDefault(v.getOffset() + 1, UNKNOWN);
			return low.isNumber() && high.isNumber() ? number(low.n | high.n << 8) : UNKNOWN;
		}
		return v.getSize() == 1 && low.isNumber() ? number(low.n & 0xff)
				: v.getSize() == 1 && low.kind == Kind.POINTER ? UNKNOWN : low;
	}

	private void write(State s, Varnode v, Value value) {
		if (v == null) {
			return;
		}
		if (v.isAddress()) {
			store(s, number((int) v.getOffset() & 0xffff), value, v.getSize());
		}
		else if (v.isUnique()) {
			uniques.put(v.getOffset(), value);
		}
		else if (v.isRegister() && v.getOffset() == key(sp)) {
			s.registers.put(v.getOffset(), value.kind == Kind.STACK ? value : UNKNOWN);
		}
		else if (v.isRegister()) {
			for (int i = 0; i < v.getSize(); i++) {
				if (kept.contains(v.getOffset() + i)) {
					Value part = value.isNumber() ? number((value.n >> (8 * i)) & 0xff)
							: v.getSize() == 1 ? value : UNKNOWN;
					// one step on, it is the index of the next voice, and as good as that of this one
					s.registers.put(v.getOffset() + i, part.kind == Kind.INDEX
							? new Value(Kind.INDEX, 0, Math.floorMod(part.n, stride)) : part);
				}
			}
		}
	}

	private void run(State s, PcodeOp op) {
		Varnode out = op.getOutput();
		switch (op.getOpcode()) {
			case PcodeOp.LOAD -> write(s, out, load(s, read(s, op.getInput(1)), out.getSize()));
			case PcodeOp.STORE -> store(s, read(s, op.getInput(1)), read(s, op.getInput(2)),
				op.getInput(2).getSize());
			case PcodeOp.CALL, PcodeOp.CALLIND, PcodeOp.BRANCHIND, PcodeOp.RETURN -> {
				// the flow is followed by references
			}
			default -> write(s, out, compute(s, op));
		}
	}

	private Value compute(State s, PcodeOp op) {
		Value a = read(s, op.getInput(0));
		if (op.getNumInputs() == 1) {
			return op.getOpcode() == PcodeOp.COPY || op.getOpcode() == PcodeOp.INT_ZEXT ? a
					: UNKNOWN;
		}
		Value b = read(s, op.getInput(1));
		if (a.isNumber() && !b.isNumber() && op.getOpcode() != PcodeOp.INT_SUB) {
			Value swap = a;
			a = b;
			b = swap;
		}
		int mask = op.getOutput() != null && op.getOutput().getSize() == 1 ? 0xff : 0xffff;
		switch (op.getOpcode()) {
			case PcodeOp.INT_ADD:
				return !b.isNumber() ? UNKNOWN
						: a.isNumber() ? number(a.n + b.n & mask)
								: a.plus(mask == 0xff || a.kind == Kind.INDEX || a.kind == Kind.ANY
										? b.n : (short) b.n);
			case PcodeOp.INT_SUB:
				return b.isNumber() ? a.isNumber() ? number(a.n - b.n & mask) : a.plus(-b.n)
						: UNKNOWN;
			case PcodeOp.INT_OR:
				return or(a, b);
			case PcodeOp.INT_AND:
				// the page of a direct page address
				return !b.isNumber() ? UNKNOWN
						: a.isNumber() ? number(a.n & b.n)
								: a.kind == Kind.INDEX && b.n == 0xff00 ? number(a.n & 0xff00)
										: UNKNOWN;
			case PcodeOp.INT_LEFT:
				return !b.isNumber() ? UNKNOWN
						: a.isNumber() ? number(a.n << b.n & mask)
								: b.n == 8 && a.kind == Kind.BYTE && a.n == 0
										? new Value(Kind.HIGH, a.cell, 0) : UNKNOWN;
			case PcodeOp.SUBPIECE:
				return b.n == 0 ? a : UNKNOWN;
			default:
				return UNKNOWN;
		}
	}

	private static Value or(Value a, Value b) {
		if (b.isNumber()) {
			return a.isNumber() ? number(a.n | b.n) : b.n == 0 ? a : a.plus(b.n);
		}
		Value low = a.kind == Kind.BYTE ? a : b;
		Value high = a.kind == Kind.BYTE ? b : a;
		return low.kind == Kind.BYTE && low.n == 0 && high.kind == Kind.HIGH &&
			high.cell == low.cell + 1 ? new Value(Kind.POINTER, low.cell, 0) : UNKNOWN;
	}

	private Value load(State s, Value at, int size) {
		note(s.at, at, size, false);
		if (at.kind == Kind.STACK) {
			return size == 1 ? s.memory.getOrDefault(STACK_CELLS + at.n, UNKNOWN) : UNKNOWN;
		}
		if (!at.isNumber()) {
			return UNKNOWN;
		}
		if (size == 2) {
			Value low = s.memory.get(at.n);
			Value high = s.memory.get(at.n + 1);
			boolean copy = low != null && high != null && low.kind == Kind.BYTE &&
				high.kind == Kind.BYTE && high.cell == low.cell + 1 && low.n == 0 && high.n == 0;
			return new Value(Kind.POINTER, copy ? low.cell : at.n, 0);
		}
		if (savedIndex.contains(at.n)) {
			return new Value(Kind.INDEX, 0, 0);
		}
		return s.memory.getOrDefault(at.n, new Value(Kind.BYTE, at.n, 0));
	}

	private void store(State s, Value at, Value value, int size) {
		note(s.at, at, size, true);
		if (at.kind == Kind.STACK) {
			s.memory.put(STACK_CELLS + at.n, size == 1 ? value : UNKNOWN);
			return;
		}
		if (!at.isNumber()) {
			return; // taken to miss the cells
		}
		for (int i = 0; i < size; i++) {
			Value part = value.isNumber() ? number((value.n >> (8 * i)) & 0xff)
					: size == 1 ? value : UNKNOWN;
			int cell = at.n + i;
			if (part.isNumber()) {
				constants.computeIfAbsent(cell, k -> new TreeMap<>()).put(s.at, part.n);
			}
			else if (part.kind == Kind.BYTE && part.cell == cell && part.n != 0) {
				steps.computeIfAbsent(cell, k -> new TreeMap<>()).put(s.at, (int) (byte) part.n);
			}
			if (part.kind == Kind.BYTE && part.n == 0 && part.cell != cell) {
				s.memory.put(cell, part); // a copy of a pointer
			}
			else {
				s.memory.remove(cell);
			}
			if (savedIndex.contains(cell) && part.kind != Kind.INDEX) {
				s.registers.put(key(x), new Value(Kind.INDEX, 0, 0));
			}
		}
	}

	private void note(Address at, Value place, int size, boolean write) {
		Map<Integer, Use> to = switch (place.kind) {
			case INDEX -> byIndex;
			case NUMBER -> byCell;
			case ANY -> place.n == 0 ? null : byAny;
			case POINTER -> byPointer.computeIfAbsent(place.cell, k -> new TreeMap<>());
			default -> null;
		};
		if (to != null) {
			for (int i = 0; i < size; i++) {
				int key = place.kind == Kind.POINTER ? place.n + i : place.n + i & 0xffff;
				to.computeIfAbsent(key, k -> new Use()).add(at, write);
			}
		}
	}

	/** {@return the entries of the routines in the memory block of {@code at}} */
	static Set<Address> routinesNear(Program program, Address at) {
		Set<Address> out = new TreeSet<>();
		MemoryBlock block = program.getMemory().getBlock(at);
		if (block != null) {
			for (Function f : program.getFunctionManager()
					.getFunctions(new AddressSet(block.getStart(),
						block.getEnd()), true)) {
				out.add(f.getEntryPoint());
			}
		}
		return out;
	}
}
