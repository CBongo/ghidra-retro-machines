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
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.SortedSet;
import java.util.TreeSet;

import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressOutOfBoundsException;
import ghidra.program.model.address.AddressOverflowException;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.symbol.Reference;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Finds embedded bytecode interpreters: game scripts, virtual machines, music drivers (bead
 * grm-ljnv). Reads the listing only; {@link BytecodeInterpreterAnalyzer} writes the result.
 *
 * <p><b>The dispatch.</b> From each byte loaded through a pointer cell shortly before a computed
 * jump, the byte is followed on p-code until it selects the target of a jump. The stack is kept as
 * memory at known addresses, so these are all the same case: {@code JMP (q)} after two table loads,
 * the {@code RTS} trick, a jump instruction built in RAM, and a table inline after the {@code JSR}
 * (the popped return address is a constant). A routine that only fetches the byte is followed into
 * its callers. Romance of the Three Kingdoms II {@code E517}: {@code LDA ($06),Y / INC $06 / ... /
 * TAX / LDA $ECE6,X / STA $00 / LDA $EDE6,X / STA $01 / JMP ($0000)}.
 *
 * <p><b>The handlers.</b> Each table entry that is code runs the same way, to see what it does to
 * the stream pointer ({@link Effect}). An object state machine also jumps through a table indexed
 * by a byte loaded through a pointer. What it does not do is advance that pointer and then load it
 * from the bytes it points at, so {@link Interpreter#isInterpreter} asks for both.
 *
 * <p><b>Heuristic, by design.</b> Values are symbolic, a branch on an unknown flag takes both
 * arms, and a store through an unknown pointer is taken to miss the cells in use. A result is
 * therefore evidence for a comment, never for a change to the listing. Not found: a stream whose
 * position is an index added to a fixed base before each fetch (Dragon Power {@code 87C2}), a
 * chain of compares in place of a table, and handlers that are not disassembled. About nine in
 * ten hits of the byte-level survey with the same rules ({@code tools/recon/interpscan.py}) were
 * interpreters.
 */
final class InterpreterDetector {

	/** What a handler does to the stream pointer. */
	enum Effect {
		/** Jumps to an address it read from the stream: a call of native code. */
		NATIVE("native call"),
		/** Loads the stream pointer from the stream. */
		GOTO("goto"),
		/** Jumps through the stream pointer: native code goes on after an inline stream. */
		RESUME("resume native code"),
		/** Copies the stream pointer elsewhere, as a call or the start of a repeat does. */
		SAVE("save pointer"),
		/** Loads the stream pointer from somewhere other than the stream. */
		LOAD("load pointer"),
		/** Moves the stream pointer on. */
		ADVANCE("advance");

		final String label;

		Effect(String label) {
			this.label = label;
		}
	}

	/** The fewest handlers a dispatch needs. */
	private static final int MIN_HANDLERS = 3;

	private static final int FETCH_STEPS = 60;
	private static final int FETCH_BUDGET = 300;
	private static final int HANDLER_STEPS = 160;
	private static final int HANDLER_BUDGET = 700;
	private static final int MAX_CALLERS = 60;
	private static final int BACK_STEPS = 60;
	private static final int BACK_NODES = 3000;

	/** Cell keys: a memory offset, or one of these tags with an offset. */
	private static final long INDEXED = 1L << 32;
	private static final long REGISTER = 1L << 33;
	private static final long UNIQUE = 1L << 34;

	/** Where each run's stack starts; nothing it did not push is above it. */
	private static final long STACK_TOP = 0x1e0;

	/**
	 * One dispatch on a byte of a stream.
	 *
	 * @param fetch the instruction that loads the byte
	 * @param jump the jump the byte selects
	 * @param cell the offset of the stream pointer
	 * @param indexed whether the pointer is picked by an index register, one per voice or task
	 * @param table the first byte of the table (its low bytes)
	 * @param highTable the first high byte
	 * @param handlers handler by opcode, in table order
	 * @param slots whether the opcodes are only slot numbers, the byte having been masked
	 * @param effects the opcodes that have each effect
	 * @param advances whether the dispatch code itself moves the pointer on
	 */
	record Interpreter(Address fetch, Address jump, long cell, boolean indexed, Address table,
			Address highTable, Map<Integer, Address> handlers, boolean slots,
			Map<Effect, SortedSet<Integer>> effects, boolean advances) {

		/** {@return the opcodes whose handler has {@code effect}, perhaps none} */
		SortedSet<Integer> opcodes(Effect effect) {
			return effects.getOrDefault(effect, new TreeSet<>());
		}

		private boolean has(Effect effect) {
			return !opcodes(effect).isEmpty();
		}

		/** Whether the stream pointer moves on, and some handler treats it as a program counter. */
		boolean isInterpreter() {
			boolean moves =
				advances || opcodes(Effect.ADVANCE).size() * 2 > handlers.size();
			return handlers.size() >= MIN_HANDLERS && moves &&
				(has(Effect.GOTO) || has(Effect.NATIVE) || has(Effect.RESUME) ||
					(has(Effect.SAVE) && has(Effect.LOAD)));
		}
	}

	// ---------------------------------------------------------------- symbolic values

	private enum Kind {
		/** Unknown, plus the constant {@code a}. */
		UNKNOWN,
		CONST,
		/** An unknown flag bit: ignored when added as a carry. */
		FLAG,
		/** What cell {@code a} held at the start, plus {@code b}; not exact when {@code c} is 1. */
		START,
		/** The 16-bit pointer in cell {@code a}, plus anything. */
		POINTER,
		/**
		 * {@code a + c * (byte + b) + d} for the fetched byte; {@code c} is negative for a
		 * complemented byte, and {@code lo} is set once bits have been masked or shifted out.
		 */
		FETCHED,
		/** The table byte at {@code a}, chosen by the fetched byte (the rest as above). */
		TABLE,
		/** A byte read from the stream by a handler. */
		STREAM,
		/** Two bytes, plus {@code a}. */
		PAIR
	}

	private record Val(Kind kind, long a, long b, long c, long d, Val lo, Val hi) {
		static final Val UNKNOWN = of(Kind.UNKNOWN, 0);
		static final Val FLAG = of(Kind.FLAG, 0);
		static final Val STREAM = of(Kind.STREAM, 0);
		static final Val FETCHED = new Val(Kind.FETCHED, 0, 0, 1, 0, null, null);

		/** {@return a value of a kind that needs only one number} */
		static Val of(Kind kind, long a) {
			return new Val(kind, a, 0, 0, 0, null, null);
		}

		/** {@return the constant {@code v}} */
		static Val konst(long v) {
			return of(Kind.CONST, v);
		}

		/** {@return what {@code cell} held at the start, plus {@code delta}} */
		static Val start(long cell, long delta, boolean exact) {
			return new Val(Kind.START, cell, delta, exact ? 0 : 1, 0, null, null);
		}

		/** {@return whether this is of kind {@code k}} */
		boolean is(Kind k) {
			return kind == k;
		}

		/** {@return whether this is the constant {@code v}} */
		boolean isConst(long v) {
			return kind == Kind.CONST && a == v;
		}

		/** Whether the value still depends on which byte was fetched. */
		boolean follows() {
			return is(Kind.FETCHED) || is(Kind.TABLE) ||
				(is(Kind.PAIR) && (lo.follows() || hi.follows()));
		}
	}

	private static Val pair(Val lo, Val hi) {
		if (lo.is(Kind.CONST) && hi.is(Kind.CONST)) {
			return Val.konst(lo.a | hi.a << 8);
		}
		if (lo.is(Kind.FETCHED) && hi.is(Kind.CONST)) {
			return new Val(Kind.FETCHED, lo.a + (hi.a << 8), lo.b, lo.c, lo.d, lo.lo, null);
		}
		return new Val(Kind.PAIR, 0, 0, 0, 0, lo, hi);
	}

	private static Val byteOf(Val v, int i) {
		return switch (v.kind) {
			case CONST -> Val.konst((v.a >> (8 * i)) & 0xff);
			case FETCHED -> i > 0 ? Val.konst(v.a >> 8 & 0xff)
					: v.c == 1 ? new Val(Kind.FETCHED, 0, v.a + v.b + v.d & 0xff, 1, 0, v.lo, null)
							: new Val(Kind.FETCHED, 0, v.b, v.c, v.a + v.d, v.lo, null);
			case PAIR -> v.a != 0 ? Val.UNKNOWN : i == 0 ? v.lo : v.hi;
			case POINTER -> Val.start(v.a + i, 0, false);
			case UNKNOWN, FLAG, START, TABLE, STREAM -> i == 0 ? v : Val.konst(0);
		};
	}

	/** The pointer cell {@code v} was built from, or -1. */
	private static long pointerCell(Val v) {
		if (v.is(Kind.POINTER)) {
			return v.a;
		}
		if (v.is(Kind.PAIR) && v.lo.is(Kind.START) && v.hi.is(Kind.START) &&
			v.hi.a == v.lo.a + 1 && (v.lo.a & REGISTER) == 0) {
			return v.lo.a;
		}
		return -1;
	}

	private static Val add(Val x, Val y, int size, long pointer) {
		long mask = size == 1 ? 0xff : 0xffff;
		if (x.is(Kind.CONST) && y.is(Kind.CONST)) {
			return Val.konst(x.a + y.a & mask);
		}
		if (y.is(Kind.FLAG)) {
			return x;
		}
		if (x.is(Kind.FLAG)) {
			return y;
		}
		if (x.is(Kind.CONST)) {
			return add(y, x, size, pointer);
		}
		long cell = size == 1 ? -1 : pointerCell(x) >= 0 ? pointerCell(x) : pointerCell(y);
		if (cell >= 0) {
			return Val.of(Kind.POINTER, cell);
		}
		if (y.is(Kind.CONST)) {
			return switch (x.kind) {
				case FETCHED -> size > 1
						? new Val(Kind.FETCHED, x.a + y.a & mask, x.b, x.c, x.d, x.lo, null)
						: x.c == 1 && x.d == 0
								? new Val(Kind.FETCHED, 0, x.b + y.a & 0xff, 1, 0, x.lo, null)
								: new Val(Kind.FETCHED, 0, x.b, x.c, x.d + (byte) y.a, x.lo, null);
				case PAIR -> x.hi.isConst(0) ? add(x.lo, y, size, pointer)
						: new Val(Kind.PAIR, x.a + y.a & mask, 0, 0, 0, x.lo, x.hi);
				case START -> Val.start(x.a, x.b + y.a & mask, x.c == 0);
				case UNKNOWN -> Val.of(Kind.UNKNOWN, x.a + y.a & mask);
				case STREAM -> x;
				default -> Val.UNKNOWN;
			};
		}
		if (x.is(Kind.FETCHED) && x.equals(y)) {
			return scale(x, 1);
		}
		// a pointer byte plus something unknown is still that pointer, moved
		for (Val v : new Val[] { x, y }) {
			if (v.is(Kind.START) && (v.a == pointer || v.a == pointer + 1)) {
				return Val.start(v.a, 0, false);
			}
		}
		return x.is(Kind.START) ? Val.start(x.a, 0, false)
				: y.is(Kind.START) ? Val.start(y.a, 0, false) : Val.UNKNOWN;
	}

	private static Val scale(Val v, long shift) {
		return new Val(Kind.FETCHED, 0, v.b, v.c << shift, v.d << shift, v.lo, null);
	}

	/** The fetched byte with bits masked or shifted out: it still selects, by slot. */
	private static Val masked(Val v) {
		return new Val(Kind.FETCHED, v.a, v.b, v.c, v.d, Val.FLAG, null);
	}

	// ---------------------------------------------------------------- one run

	/** A point on one path. */
	private static final class State {
		Address at;
		int steps;
		final Map<Long, Val> cells;
		/** Return addresses pushed so far, by offset: they carry the bank an offset loses. */
		final Map<Long, Address> returns;

		State(Address at) {
			this.at = at;
			cells = new HashMap<>();
			returns = new HashMap<>();
		}

		State(State o, Address at) {
			this.at = at;
			steps = o.steps + 1;
			cells = new HashMap<>(o.cells);
			returns = new HashMap<>(o.returns);
		}
	}

	private record Hit(Address jump, Val lo, Val hi, long bias, AddressSpace space,
			boolean advances) {}

	private record Fetched(Map<Long, Val> registers, boolean advances) {}

	/** Follows a fetched byte ({@code handler} false) or one handler over all paths. */
	private final class Run {
		final Address fetch;
		final long pointer;
		final boolean handler;
		final boolean alreadyAdvanced;
		final List<Hit> hits = new ArrayList<>();
		final Set<Effect> effects = new HashSet<>();
		final Set<Fetched> fetched = new LinkedHashSet<>();
		private final Set<List<Object>> seen = new HashSet<>();
		private final Deque<State> work = new ArrayDeque<>();
		private Map<Long, Val> uniques = new HashMap<>();

		Run(Address fetch, long pointer, boolean handler, boolean alreadyAdvanced) {
			this.fetch = fetch;
			this.pointer = pointer;
			this.handler = handler;
			this.alreadyAdvanced = alreadyAdvanced;
		}

		/** Runs every path from {@code start}, up to the budget. */
		void go(Address start, Map<Long, Val> registers) {
			State first = new State(start);
			first.cells.putAll(registers);
			write(first, REGISTER | sp.getOffset(), 2, Val.konst(STACK_TOP));
			if (decimal != null) {
				first.cells.put(REGISTER | decimal.getOffset(), Val.konst(0));
			}
			work.push(first);
			int budget = handler ? HANDLER_BUDGET : FETCH_BUDGET;
			int maxSteps = handler ? HANDLER_STEPS : FETCH_STEPS;
			while (!work.isEmpty() && budget-- > 0) {
				State s = work.pop();
				if (s.steps < maxSteps) {
					step(s);
				}
			}
		}

		private boolean atBottom(State s) {
			return read(s, REGISTER | sp.getOffset(), 2).isConst(STACK_TOP);
		}

		/** Whether the stream pointer, or the index register it is read with, has moved. */
		private boolean advanced(State s) {
			for (Val v : s.cells.values()) {
				if (v.is(Kind.START) && (v.b != 0 || v.c != 0) && (v.a == pointer ||
					(index != null && v.a == (REGISTER | index.getOffset())))) {
					return true;
				}
			}
			return alreadyAdvanced;
		}

		private void end(State s) {
			if (handler && advanced(s)) {
				effects.add(Effect.ADVANCE);
			}
		}

		private void step(State s) {
			Instruction instr = listing.getInstructionAt(s.at);
			if (instr == null) {
				end(s);
				return;
			}
			boolean atFetch = s.at.equals(fetch);
			if (handler && atFetch && atBottom(s)) {
				end(s);
				return;
			}
			if (!seen.add(List.of(s.at, s.cells.hashCode()))) {
				return;
			}
			if (!handler && s.steps > 0 && s.cells.values().stream().noneMatch(Val::follows)) {
				return;
			}
			uniques = new HashMap<>();
			PcodeOp[] ops = pcode(instr);
			for (int i = 0; i < ops.length; i++) {
				PcodeOp op = ops[i];
				switch (op.getOpcode()) {
					case PcodeOp.BRANCH, PcodeOp.CBRANCH -> {
						boolean conditional = op.getOpcode() == PcodeOp.CBRANCH;
						Val cond = conditional ? read(s, op.getInput(1)) : Val.konst(1);
						Varnode to = op.getInput(0);
						if (to.isConstant()) { // inside the instruction
							if (cond.is(Kind.CONST) && cond.a != 0) {
								i += (int) to.getOffset() - 1;
							}
							continue;
						}
						if (!cond.isConst(0)) {
							branch(s, instr);
						}
						if (cond.is(Kind.CONST) && cond.a != 0) {
							return;
						}
					}
					case PcodeOp.CALL -> {
						call(s, instr);
						return;
					}
					case PcodeOp.BRANCHIND, PcodeOp.CALLIND -> {
						jump(s, instr, operand(s, op.getInput(0)));
						return;
					}
					case PcodeOp.RETURN -> {
						leave(s, instr, operand(s, op.getInput(0)));
						return;
					}
					case PcodeOp.CALLOTHER -> {
						if (op.getOutput() != null) {
							write(s, op.getOutput(), Val.UNKNOWN);
						}
					}
					case PcodeOp.STORE -> write(s, cellAt(operand(s, op.getInput(1))),
						op.getInput(2).getSize(), operand(s, op.getInput(2)));
					case PcodeOp.LOAD -> write(s, op.getOutput(),
						load(s, instr, operand(s, op.getInput(1)), op.getOutput().getSize(),
							atFetch && s.steps == 0));
					default -> {
						if (op.getOutput() != null) {
							write(s, op.getOutput(), evaluate(s, op));
						}
					}
				}
			}
			Address next = instr.getFallThrough();
			if (next == null) {
				end(s);
				return;
			}
			s.at = next;
			s.steps++;
			work.push(s);
		}

		private void branch(State s, Instruction instr) {
			Address[] flows = instr.getFlows();
			if (flows.length != 1) {
				return;
			}
			if (!builtJump(s, instr, flows[0])) {
				work.push(new State(s, flows[0]));
			}
		}

		/** A jump to RAM that holds a jump instruction this path has built. */
		private boolean builtJump(State s, Instruction instr, Address to) {
			if (listing.getInstructionAt(to) != null) {
				return false;
			}
			Val target = read(s, to.getOffset() + 1, 2);
			if (target.is(Kind.PAIR)) {
				jump(s, instr, target);
			}
			return true;
		}

		private void call(State s, Instruction instr) {
			Address next = instr.getFallThrough();
			Address after = instr.getMaxAddress().next();
			Address[] flows = instr.getFlows();
			if (flows.length == 1 && after != null &&
				listing.getInstructionAt(flows[0]) != null) {
				State in = new State(s, flows[0]);
				in.returns.put(after.getOffset(), after);
				in.returns.put(after.getOffset() - 1, after);
				work.push(in);
				return;
			}
			if (flows.length == 1) {
				builtJump(s, instr, flows[0]);
			}
			if (next != null) { // not followed: it may change any register
				State over = new State(s, next);
				write(over, REGISTER | sp.getOffset(), 2, Val.konst(STACK_TOP));
				for (Register r : general) {
					over.cells.put(REGISTER | r.getOffset(), Val.UNKNOWN);
				}
				work.push(over);
			}
		}

		private void leave(State s, Instruction instr, Val to) {
			if (to.is(Kind.CONST)) {
				Address back = s.returns.get(to.a);
				if (back == null) {
					back = in(instr.getMinAddress().getAddressSpace(), to.a);
				}
				if (back != null) {
					work.push(new State(s, back));
				}
				return;
			}
			if (to.is(Kind.PAIR) && !to.lo.is(Kind.START)) {
				jump(s, instr, to);
				return;
			}
			end(s);
			if (!handler) {
				Map<Long, Val> registers = new HashMap<>();
				for (Register r : general) {
					registers.put(REGISTER | r.getOffset(),
						read(s, REGISTER | r.getOffset(), 1));
				}
				if (registers.values().stream().anyMatch(v -> v.is(Kind.FETCHED))) {
					fetched.add(new Fetched(registers, advanced(s)));
				}
			}
		}

		private void jump(State s, Instruction instr, Val to) {
			if (to.is(Kind.CONST)) {
				Address[] flows = instr.getFlows();
				Address at = flows.length == 1 ? flows[0]
						: in(instr.getMinAddress().getAddressSpace(), to.a);
				if (at != null) {
					work.push(new State(s, at));
				}
			}
			else if (to.is(Kind.PAIR) && to.lo.is(Kind.TABLE) && to.hi.is(Kind.TABLE)) {
				AddressSpace space = instr.getMinAddress().getAddressSpace();
				for (Address back : s.returns.values()) {
					if (Math.abs(back.getOffset() - to.lo.a) <= 2) {
						space = back.getAddressSpace(); // the table follows the call
					}
				}
				hits.add(new Hit(instr.getMinAddress(), to.lo, to.hi, to.a, space, advanced(s)));
			}
			else if (handler && to.is(Kind.PAIR) && to.lo.is(Kind.STREAM) &&
				to.hi.is(Kind.STREAM)) {
				effects.add(Effect.NATIVE);
				end(s);
			}
			else if (handler) {
				if (pointerCell(to) == pointer) {
					effects.add(Effect.RESUME);
				}
				end(s);
			}
		}

		// ------------------------------------------------------------ cells

		private Val load(State s, Instruction instr, Val at, int size, boolean first) {
			long cell = pointerCell(at);
			if (cell >= 0) {
				if (first && cell == pointer) {
					return size == 1 ? Val.FETCHED : Val.UNKNOWN;
				}
				return handler && cell == pointer
						? size == 1 ? Val.STREAM : pair(Val.STREAM, Val.STREAM) : Val.UNKNOWN;
			}
			if (at.is(Kind.FETCHED)) {
				boolean down = at.c < 0; // slot 0 is then the opcode that makes the index 0
				Val lo = new Val(Kind.TABLE, at.a + (down ? 0 : at.d) & 0xffff, at.b, at.c,
					down ? at.d : 0, at.lo, null);
				return size == 1 ? lo
						: pair(lo, new Val(Kind.TABLE, lo.a + 1, lo.b, lo.c, lo.d, lo.lo, null));
			}
			if (at.is(Kind.CONST) && size <= 2 && !s.cells.containsKey(at.a)) {
				Val fixed = fixedBytes(instr, at.a, size);
				if (fixed != null) {
					return fixed;
				}
			}
			long key = cellAt(at);
			return key < 0 ? Val.UNKNOWN : read(s, key, size);
		}

		private Val read(State s, Varnode vn) {
			if (vn.isConstant()) {
				return Val.konst(vn.getOffset() & (vn.getSize() == 1 ? 0xff : 0xffff));
			}
			return read(s, key(vn), vn.getSize());
		}

		private Val read(State s, long key, int size) {
			if (size > 2) {
				return Val.UNKNOWN;
			}
			Val lo = cell(s, key);
			return size == 1 ? lo : pair(lo, cell(s, key + 1));
		}

		private Val cell(State s, long key) {
			if ((key & UNIQUE) != 0) {
				return uniques.getOrDefault(key, Val.UNKNOWN);
			}
			Val v = s.cells.get(key);
			return v != null ? v : flags.contains(key) ? Val.FLAG : Val.start(key, 0, true);
		}

		private void write(State s, Varnode vn, Val v) {
			write(s, key(vn), vn.getSize(), v);
		}

		private void write(State s, long key, int size, Val v) {
			if (key < 0) {
				return;
			}
			if ((key & UNIQUE) != 0) {
				if (size <= 2) {
					uniques.put(key, byteOf(v, 0));
					if (size == 2) {
						uniques.put(key + 1, byteOf(v, 1));
						// a sum such as PAIR + 1 has no exact bytes; keep it whole
						whole(key, v);
					}
				}
				return;
			}
			for (int i = 0; i < Math.min(size, 2); i++) {
				Val part = byteOf(v, i);
				if ((key & REGISTER) == 0 && handler) {
					note(key + i, part);
				}
				s.cells.put(key + i, part);
			}
		}

		/** Words held in a temporary, whose value is more than its two bytes. */
		private void whole(long key, Val v) {
			uniques.put(key | INDEXED, v);
		}

		private void note(long key, Val v) {
			boolean ours = v.is(Kind.START) && (v.a == pointer || v.a == pointer + 1);
			if (key == pointer || key == pointer + 1) {
				if (v.is(Kind.STREAM)) {
					effects.add(Effect.GOTO);
				}
				else if (ours) {
					effects.add(Effect.ADVANCE);
				}
				else {
					effects.add(Effect.LOAD);
				}
			}
			else if (ours) {
				effects.add(Effect.SAVE);
			}
		}

		private Val evaluate(State s, PcodeOp op) {
			int size = op.getOutput().getSize();
			Val x = operand(s, op.getInput(0));
			Val y = op.getNumInputs() > 1 ? operand(s, op.getInput(1)) : Val.UNKNOWN;
			switch (op.getOpcode()) {
				case PcodeOp.COPY, PcodeOp.INT_ZEXT:
					return x;
				case PcodeOp.SUBPIECE:
					return size == 1 && y.is(Kind.CONST) && y.a < 2 ? byteOf(x, (int) y.a)
							: y.isConst(0) ? x : Val.UNKNOWN;
				case PcodeOp.PIECE:
					return size == 2 ? pair(y, x) : Val.UNKNOWN;
				case PcodeOp.INT_ADD:
					return add(x, y, size, pointer);
				case PcodeOp.INT_SUB:
					return y.is(Kind.CONST) ? add(x, Val.konst(-y.a & 0xffff), size, pointer)
							: y.is(Kind.FLAG) ? x
									: x.is(Kind.CONST) && y.is(Kind.FETCHED) && size == 1
											? new Val(Kind.FETCHED, 0, y.b, -y.c, x.a - y.d, y.lo,
												null)
											: add(Val.UNKNOWN, x, size, pointer);
				case PcodeOp.INT_LEFT:
					if (!y.is(Kind.CONST)) {
						return Val.UNKNOWN;
					}
					if (size == 2 && y.a == 8) {
						return pair(Val.konst(0), byteOf(x, 0));
					}
					return x.is(Kind.CONST) ? Val.konst(x.a << y.a & (size == 1 ? 0xff : 0xffff))
							: x.is(Kind.FETCHED) && size == 1 && y.a < 4 ? scale(x, y.a)
									: Val.UNKNOWN;
				case PcodeOp.INT_RIGHT:
					return x.is(Kind.CONST) && y.is(Kind.CONST) ? Val.konst(x.a >> y.a)
							: y.isConst(7) ? Val.FLAG
									: x.is(Kind.FETCHED) && size == 1 ? masked(x) : Val.UNKNOWN;
				case PcodeOp.INT_OR:
					if (size == 2 && byteOf(x, 1).isConst(0) && byteOf(y, 0).isConst(0)) {
						return pair(byteOf(x, 0), byteOf(y, 1));
					}
					return x.is(Kind.CONST) && y.is(Kind.CONST) ? Val.konst(x.a | y.a)
							: Val.UNKNOWN;
				case PcodeOp.INT_AND:
					return x.is(Kind.CONST) && y.is(Kind.CONST) ? Val.konst(x.a & y.a)
							: x.isConst(0) || y.isConst(0) ? Val.konst(0)
									: x.is(Kind.FETCHED) && y.is(Kind.CONST) ? masked(x)
											: Val.UNKNOWN;
				case PcodeOp.INT_XOR:
					return x.is(Kind.CONST) && y.is(Kind.CONST) ? Val.konst(x.a ^ y.a)
							: Val.UNKNOWN;
				case PcodeOp.INT_EQUAL:
					return x.is(Kind.CONST) && y.is(Kind.CONST) ? Val.konst(x.a == y.a ? 1 : 0)
							: Val.FLAG;
				case PcodeOp.INT_NOTEQUAL:
					return x.is(Kind.CONST) && y.is(Kind.CONST) ? Val.konst(x.a != y.a ? 1 : 0)
							: Val.FLAG;
				case PcodeOp.BOOL_NEGATE:
					return x.is(Kind.CONST) ? Val.konst(x.a == 0 ? 1 : 0) : Val.FLAG;
				case PcodeOp.INT_SLESS:
					return x.is(Kind.CONST) && y.is(Kind.CONST) && op.getInput(0).getSize() == 1
							? Val.konst((byte) x.a < (byte) y.a ? 1 : 0) : Val.FLAG;
				case PcodeOp.INT_CARRY, PcodeOp.INT_LESS, PcodeOp.INT_LESSEQUAL,
						PcodeOp.INT_SLESSEQUAL, PcodeOp.INT_SCARRY, PcodeOp.INT_SBORROW,
						PcodeOp.BOOL_AND, PcodeOp.BOOL_OR, PcodeOp.BOOL_XOR:
					return Val.FLAG;
				default:
					return Val.UNKNOWN;
			}
		}

		private Val operand(State s, Varnode vn) {
			if (vn.isUnique() && vn.getSize() == 2) {
				Val v = uniques.get(key(vn) | INDEXED);
				if (v != null) {
					return v;
				}
			}
			return read(s, vn);
		}
	}

	// ---------------------------------------------------------------- program facts

	private final Program program;
	private final Listing listing;
	private final TaskMonitor monitor;
	private final Register sp;
	private final Register decimal;
	/** The register a stream is read with: {@code (p),Y}. */
	private final Register index;
	private final List<Register> general = new ArrayList<>();
	private final Set<Long> flags = new HashSet<>();
	private final Map<Address, PcodeOp[]> pcodes = new HashMap<>();

	private InterpreterDetector(Program program, TaskMonitor monitor) {
		this.program = program;
		this.monitor = monitor;
		listing = program.getListing();
		sp = program.getCompilerSpec().getStackPointer();
		decimal = program.getRegister("D");
		index = program.getRegister("Y");
		for (String name : List.of("A", "X", "Y")) {
			Register r = program.getRegister(name);
			if (r != null) {
				general.add(r);
			}
		}
		for (String name : List.of("C", "Z", "N", "V", "I", "B")) {
			Register r = program.getRegister(name);
			if (r != null) {
				flags.add(REGISTER | r.getOffset());
			}
		}
	}

	/**
	 * Every dispatch on a stream byte in the program that has enough handlers, whether or not it
	 * {@link Interpreter#isInterpreter qualifies}.
	 *
	 * @param program the program to read
	 * @param monitor checked between dispatches
	 * @return the dispatches, in address order of the computed jumps they were found from
	 * @throws CancelledException if the monitor is cancelled
	 */
	static List<Interpreter> find(Program program, TaskMonitor monitor)
			throws CancelledException {
		InterpreterDetector d = new InterpreterDetector(program, monitor);
		return d.sp == null || d.general.isEmpty() ? List.of() : d.find();
	}

	private List<Interpreter> find() throws CancelledException {
		Map<List<Object>, Interpreter> out = new LinkedHashMap<>();
		Set<Address> tried = new HashSet<>();
		for (Address jump : computedJumps()) {
			for (Instruction load : loadsBefore(jump)) {
				monitor.checkCancelled();
				if (!tried.add(load.getMinAddress())) {
					continue;
				}
				long cell = streamPointer(load);
				if (cell < 0) {
					continue;
				}
				for (Hit hit : follow(load.getMinAddress(), cell)) {
					List<Object> key = List.of(hit.jump, hit.lo.a, hit.space.getName());
					Interpreter had = out.get(key);
					if (had == null || !had.isInterpreter()) {
						Interpreter now = describe(load.getMinAddress(), cell, hit);
						if (now != null) {
							out.put(key, now);
						}
					}
				}
			}
		}
		return new ArrayList<>(out.values());
	}

	private List<Address> computedJumps() throws CancelledException {
		List<Address> out = new ArrayList<>();
		for (Instruction instr : listing.getInstructions(true)) {
			monitor.checkCancelled();
			if (instr.getFlowType().isComputed() ||
				(instr.getFlowType().isTerminal() && instr.getReferencesFrom().length > 0)) {
				out.add(instr.getMinAddress());
			}
		}
		return out;
	}

	/** The instructions a fetch for the jump at {@code jump} can be: before it, or in a callee. */
	private Set<Instruction> loadsBefore(Address jump) {
		Set<Instruction> out = new LinkedHashSet<>();
		Map<Address, Integer> depth = new HashMap<>();
		Deque<Address> queue = new ArrayDeque<>();
		depth.put(jump, 0);
		queue.add(jump);
		while (!queue.isEmpty() && depth.size() < BACK_NODES) {
			Address at = queue.remove();
			Instruction instr = listing.getInstructionAt(at);
			int d = depth.get(at);
			if (instr == null) {
				continue;
			}
			out.add(instr);
			if (instr.getFlowType().isCall() && instr.getFlows().length == 1) {
				Function callee =
					program.getFunctionManager().getFunctionAt(instr.getFlows()[0]);
				if (callee != null && callee.getBody().getNumAddresses() <= 64) {
					for (Instruction i : listing.getInstructions(callee.getBody(), true)) {
						out.add(i);
					}
				}
			}
			if (d >= BACK_STEPS) {
				continue;
			}
			Instruction before = listing.getInstructionBefore(at);
			if (before != null && at.equals(before.getFallThrough()) &&
				depth.putIfAbsent(before.getMinAddress(), d + 1) == null) {
				queue.add(before.getMinAddress());
			}
			for (Reference r : program.getReferenceManager().getReferencesTo(at)) {
				if (r.getReferenceType().isFlow() &&
					depth.putIfAbsent(r.getFromAddress(), d + 1) == null) {
					queue.add(r.getFromAddress());
				}
			}
		}
		return out;
	}

	/** The pointer cell {@code instr} loads one byte through, or -1. */
	private long streamPointer(Instruction instr) {
		boolean loads = false;
		for (PcodeOp op : pcode(instr)) {
			loads |= op.getOpcode() == PcodeOp.LOAD && op.getOutput().getSize() == 1;
		}
		if (!loads || instr.getFallThrough() == null || !instr.getFlowType().isFallthrough()) {
			return -1;
		}
		Run probe = new Run(instr.getMinAddress(), -1, false, false);
		State s = new State(instr.getMinAddress());
		long found = -1;
		for (PcodeOp op : pcode(instr)) {
			if (op.getOpcode() == PcodeOp.LOAD) {
				Val at = probe.operand(s, op.getInput(1));
				if (op.getOutput().getSize() == 1 && pointerCell(at) >= 0) {
					found = pointerCell(at);
				}
				probe.write(s, op.getOutput(),
					probe.load(s, instr, at, op.getOutput().getSize(), false));
			}
			else if (op.getOutput() != null) {
				probe.write(s, op.getOutput(), probe.evaluate(s, op));
			}
		}
		return found;
	}

	private List<Hit> follow(Address load, long cell) {
		Run run = new Run(load, cell, false, false);
		run.go(load, Map.of());
		List<Hit> hits = new ArrayList<>(run.hits);
		if (run.fetched.isEmpty()) {
			return hits;
		}
		Function routine = program.getFunctionManager().getFunctionContaining(load);
		if (routine == null) {
			return hits;
		}
		int callers = 0;
		for (Reference r : program.getReferenceManager()
				.getReferencesTo(routine.getEntryPoint())) {
			Instruction call = listing.getInstructionAt(r.getFromAddress());
			if (!r.getReferenceType().isCall() || call == null || call.getFallThrough() == null ||
				callers++ >= MAX_CALLERS) {
				continue;
			}
			for (Fetched f : run.fetched) {
				Run after = new Run(load, cell, false, f.advances);
				after.go(call.getFallThrough(), f.registers);
				hits.addAll(after.hits);
			}
		}
		return hits;
	}

	private Interpreter describe(Address load, long cell, Hit hit) {
		Address low = in(hit.space, hit.lo.a);
		Address high = in(hit.space, hit.hi.a);
		if (low == null || high == null || low.equals(high)) {
			return null;
		}
		long apart = Math.abs(high.getOffset() - low.getOffset());
		boolean down = hit.lo.c < 0;
		boolean slots = hit.lo.lo != null;
		int scale = (int) Math.abs(hit.lo.c);
		int stride = apart == 1 ? Math.max(2, scale) : scale;
		int limit = apart == 1 ? 256 / stride : (int) Math.min(256, apart);
		Map<Integer, Address> handlers = new LinkedHashMap<>();
		for (int slot = 0; slot < limit; slot++) {
			Address target = target(hit, low, high, (long) slot * stride);
			if (target != null) {
				long index = down ? hit.lo.d / scale - slot : slot;
				handlers.put(slots ? slot : (int) (index - hit.lo.b & 0xff), target);
			}
			else if (apart == 1 && !handlers.isEmpty()) {
				break; // the end of a word table; a planar one may skip unused slots
			}
		}
		if (handlers.size() < MIN_HANDLERS) {
			return null;
		}
		Map<Address, Set<Effect>> byHandler = new HashMap<>();
		Map<Effect, SortedSet<Integer>> effects = new HashMap<>();
		handlers.forEach((opcode, handler) -> {
			Set<Effect> found = byHandler.computeIfAbsent(handler, h -> {
				Run run = new Run(load, cell, true, false);
				run.go(h, Map.of());
				return run.effects;
			});
			for (Effect e : found) {
				effects.computeIfAbsent(e, x -> new TreeSet<>()).add(opcode);
			}
		});
		return new Interpreter(load, hit.jump, cell & 0xffff, (cell & INDEXED) != 0, low, high,
			handlers, slots, effects, hit.advances);
	}

	/** The code a table slot leads to, or null. */
	private Address target(Hit hit, Address low, Address high, long offset) {
		long word;
		try {
			int lo = program.getMemory().getByte(low.addNoWrap(offset)) & 0xff;
			int hi = program.getMemory().getByte(high.addNoWrap(offset)) & 0xff;
			word = (lo + (hi << 8) + hit.bias) & 0xffff;
		}
		catch (MemoryAccessException | AddressOverflowException e) {
			return null;
		}
		// the references name the bank, when another analyzer has settled it
		for (Reference r : program.getReferenceManager().getReferencesFrom(hit.jump)) {
			if (r.getToAddress().getOffset() == word &&
				listing.getInstructionAt(r.getToAddress()) != null) {
				return r.getToAddress();
			}
		}
		Address to = in(hit.space, word);
		return to != null && listing.getInstructionAt(to) != null ? to : null;
	}

	private PcodeOp[] pcode(Instruction instr) {
		return pcodes.computeIfAbsent(instr.getMinAddress(), a -> instr.getPcode());
	}

	private static Address in(AddressSpace space, long offset) {
		try {
			return space.getAddress(offset);
		}
		catch (AddressOutOfBoundsException e) {
			return null;
		}
	}

	/** Bytes no program can change, read from {@code instr}'s own bank; else null. */
	private Val fixedBytes(Instruction instr, long offset, int size) {
		Address at = in(instr.getMinAddress().getAddressSpace(), offset);
		MemoryBlock block = at == null ? null : program.getMemory().getBlock(at);
		if (block == null || !block.isInitialized() || block.isWrite() || block.isVolatile()) {
			return null;
		}
		try {
			Val lo = Val.konst(program.getMemory().getByte(at) & 0xff);
			return size == 1 ? lo
					: pair(lo, Val.konst(program.getMemory().getByte(at.next()) & 0xff));
		}
		catch (MemoryAccessException e) {
			return null;
		}
	}

	private static long key(Varnode vn) {
		return vn.getOffset() | (vn.isRegister() ? REGISTER : vn.isUnique() ? UNIQUE : 0);
	}

	/** The cell an address value names, or -1. An unknown index gets a cell of its own. */
	private static long cellAt(Val at) {
		Val v = at.is(Kind.PAIR) && at.hi.isConst(0) ? at.lo : at;
		return switch (v.kind) {
			case CONST -> v.a;
			case UNKNOWN -> v.a > 0 ? v.a | INDEXED : -1;
			case START -> v.b > 0 ? v.b | INDEXED : -1;
			default -> -1;
		};
	}
}
