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
import java.util.EnumSet;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.SortedMap;
import java.util.SortedSet;
import java.util.TreeMap;
import java.util.TreeSet;

import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressOutOfBoundsException;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.symbol.Reference;

import retromachines.dispatch.BytecodeOpcode.Effect;
import retromachines.dispatch.BytecodeOpcode.End;
import retromachines.dispatch.BytecodeOpcode.EndKind;
import retromachines.dispatch.BytecodeOpcode.Operand;
import retromachines.dispatch.InterpreterDetector.Interpreter;
import retromachines.dispatch.StreamValue.Kind;

/**
 * Runs 6502-family and SPC700 code on symbolic values, to follow a byte fetched from a stream to
 * the jump it selects, or to see what a handler does to the stream pointer (beads grm-ljnv,
 * grm-m36q.1). Used by {@link InterpreterDetector}, which states what the results may be used for.
 *
 * <p>Every path is taken up to a budget; a branch on an unknown flag forks, and each side then
 * knows the flag. The stack is memory at known addresses. A handler starts in the state of the
 * dispatch that jumps to it, so the distance the pointer has moved when the next opcode is fetched
 * is the length of the opcode, whoever moved it.
 */
final class StreamWalker {

	private static final int FETCH_STEPS = 60;
	private static final int FETCH_BUDGET = 600;
	private static final int HANDLER_STEPS = 600;
	private static final int HANDLER_BUDGET = 4000;
	/** How far after the opcode a byte still counts as read from the stream. */
	private static final int NEAR = 32;
	/** A longer table is still one command when it is read with no larger gap than this. */
	private static final int GAP = 8;
	private static final int MAX_LENGTH = 0x400;
	/** How many instructions a pointer is loaded with. */
	private static final int COPY_REACH = 6;
	/** The most handlers of a jump table that is not the interpreter's own. */
	private static final int MAX_CASES = 16;
	/** The words an opcode can reach as the index: a biased table begins before its data. */
	private static final int MAX_SLOTS = 256;

	/** Cell keys: a memory offset, or one of these tags with an offset. */
	static final long INDEXED = 1L << 32;
	static final long REGISTER = 1L << 33;
	private static final long UNIQUE = 1L << 34;
	/** A cell reached through the pointer in another cell; the distance is in bits 40 to 47. */
	static final long THROUGH = 1L << 60;
	static final int THROUGH_SHIFT = 40;

	/** Where the stack is at the fetch; nothing the interpreter did not push is above it. */
	private static final long STACK_LOW = 0xe0;
	/** ADDW and SUBW add in four bytes, to see the carry; only the low word is kept here. */
	private static final int WIDE = 4;
	private static final long STACK_PAGE = 0x100;

	/** {@return whether the program is for the SPC700} */
	static boolean isSpc700(Program program) {
		return "SPC700".equals(program.getLanguage().getProcessor().toString());
	}

	/** What the walks need to know about the program. */
	static final class Cpu {
		final Program program;
		final Listing listing;
		final Register sp;
		/** The register a stream is read with: {@code (p),Y}. */
		final Register index;
		private final Register accumulator;
		private final List<Register> general = new ArrayList<>();
		private final Set<Long> flags = new HashSet<>();
		private final Map<Address, PcodeOp[]> pcodes = new HashMap<>();
		private final Map<Address, Boolean> selecting = new HashMap<>();
		private final Map<Long, Map<Long, Long>> saved = new HashMap<>();
		/** The bytes that stay as they are loaded. */
		final FixedBytes fixed;
		/** The registers that hold 0 all the time: decimal mode, and the SPC700's page flag. */
		private final List<Register> zeros = new ArrayList<>();
		/** What the stack pointer holds at the fetch: the 6502's has the page in it. */
		private final long stackTop;
		private final boolean spc700;
		private final long carry;

		Cpu(Program program) {
			this.program = program;
			listing = program.getListing();
			sp = program.getCompilerSpec().getStackPointer();
			index = program.getRegister("Y");
			accumulator = program.getRegister("A");
			for (String name : List.of("A", "X", "Y")) {
				Register r = program.getRegister(name);
				if (r != null) {
					general.add(r);
				}
			}
			spc700 = isSpc700(program);
			for (String name : List.of("C", "Z", "N", "V", "I", "B", "H")) {
				Register r = program.getRegister(spc700 ? name + "F" : name);
				if (r != null) {
					flags.add(REGISTER | r.getOffset());
				}
			}
			Register c = program.getRegister(spc700 ? "CF" : "C");
			carry = c == null ? -1 : register(c);
			Register zero = program.getRegister(spc700 ? "PF" : "D");
			if (zero != null) {
				zeros.add(zero);
			}
			stackTop = spc700 ? STACK_LOW : STACK_PAGE | STACK_LOW;
			fixed = new FixedBytes(program);
		}

		/** {@return the registers that hold 0 all the time} */
		List<Register> zeros() {
			return zeros;
		}

		private void clear(State s) {
			zeros.forEach(r -> s.cells.put(register(r), StreamValue.konst(0)));
		}

		/**
		 * {@return whether {@code instr} completes a pushed address that a return then goes to: its
		 * references are the targets}
		 */
		boolean selects(Instruction instr) {
			return selecting.computeIfAbsent(instr.getMinAddress(), a -> {
				if (instr.getFlowType().isFallthrough()) {
					for (Reference r : instr.getReferencesFrom()) {
						if (r.getReferenceType().isJump() && r.getReferenceType().isComputed()) {
							return true;
						}
					}
				}
				return false;
			});
		}

		/**
		 * {@return the cell pairs that the pointer in {@code cell} is loaded from somewhere in the
		 * program, low byte to high byte: where a voice's position is kept between two ticks}
		 */
		Map<Long, Long> saved(long cell) {
			Map<Long, Long> known = saved.get(cell);
			if (known != null) {
				return known;
			}
			Map<Long, Long> found = new HashMap<>();
			for (long at = cell; cell <= 0xffff && at <= cell + 1; at++) {
				Address to = program.getAddressFactory().getDefaultAddressSpace().getAddress(at);
				for (Reference r : program.getReferenceManager().getReferencesTo(to)) {
					Instruction store = listing.getInstructionAt(r.getFromAddress());
					Instruction after = store == null || !r.getReferenceType().isWrite() ||
						store.getFallThrough() == null ? null
								: listing.getInstructionAt(store.getFallThrough());
					if (after != null) {
						Stream s = trace(this, after, cell, false, COPY_REACH, false);
						if (s.isCopy()) {
							found.put(s.homeLo, s.homeHi);
						}
					}
				}
			}
			saved.put(cell, found);
			return found;
		}

		/** {@return whether the program has the registers a walk needs} */
		boolean usable() {
			return sp != null && index != null && accumulator != null;
		}

		/** {@return the p-code of {@code instr}, kept for the next path} */
		PcodeOp[] pcode(Instruction instr) {
			return pcodes.computeIfAbsent(instr.getMinAddress(), a -> instr.getPcode());
		}
	}

	/**
	 * Where a stream's position is kept.
	 *
	 * @param fetch the instruction that loads the opcode
	 * @param cell the cell pair {@code fetch} reads through
	 * @param homeLo the cell the low byte of the position was loaded from; {@code cell} itself when
	 *            it is not a copy
	 * @param homeHi the same for the high byte
	 * @param index the cell or register whose value is added to the pointer, or -1
	 * @param start the constant added in its place
	 * @param usesY whether {@code fetch} adds Y at all: the SPC700's {@code [dp+X]} does not
	 * @param stepped the cells of the position that the code before {@code fetch} has already moved
	 *            on, with what they hold at the fetch
	 */
	record Stream(Address fetch, long cell, long homeLo, long homeHi, long index, int start,
			boolean usesY, Map<Long, StreamValue> stepped) {

		/** {@return whether {@code cell} is only a working copy} */
		boolean isCopy() {
			return homeLo != cell;
		}

		private boolean isHome(long key) {
			return key == homeLo || key == homeHi;
		}

		/** {@return where the position is kept, in words} */
		String describe() {
			StringBuilder sb = new StringBuilder(cellName(homeLo));
			if (isCopy()) {
				sb.append(" (copied to ").append(cellName(cell)).append(')');
			}
			if (index >= 0 && (index & REGISTER) == 0) {
				sb.append(" plus ").append(cellName(index));
			}
			return sb.toString();
		}
	}

	/** {@return a cell key in words: {@code $06}, {@code $0782 indexed}, {@code ($ec)+4}} */
	static String cellName(long key) {
		if ((key & THROUGH) != 0) {
			return "(" + cellName(key & (INDEXED | 0xffff)) + ")+" + (key >> THROUGH_SHIFT & 0xff);
		}
		return String.format("$%02x", key & 0xffff) + ((key & INDEXED) != 0 ? " indexed" : "");
	}

	/** A point on one path. */
	static final class State {
		private Address at;
		private int steps;
		private boolean viaSite;
		/** Whether the opcode has been fetched, and the last stream byte read, on real bytes. */
		private boolean fetched;
		private long lastRead = -1;
		/** The last instruction that {@link Cpu#selects} the target of a return, or null. */
		private Address selector;
		/** The number that the carry says the opcode is at least, or -1. */
		private long carryMeans = -1;
		/** The least opcode that gets here, as far as a comparison says. */
		private long least;
		private final Map<Long, StreamValue> cells;
		/** Return addresses pushed so far, by offset: they carry the bank an offset loses. */
		private final Map<Long, Address> returns;

		State(Address at) {
			this.at = at;
			cells = new HashMap<>();
			returns = new HashMap<>();
		}

		State(State o, Address at) {
			this.at = at;
			steps = o.steps + 1;
			viaSite = o.viaSite;
			fetched = o.fetched;
			lastRead = o.lastRead;
			selector = o.selector;
			carryMeans = o.carryMeans;
			least = o.least;
			cells = new HashMap<>(o.cells);
			returns = new HashMap<>(o.returns);
		}
	}

	/**
	 * A jump the fetched byte selects.
	 *
	 * @param least the least opcode that gets there
	 */
	record Hit(Address jump, StreamValue lo, StreamValue hi, long bias, AddressSpace space,
			boolean advances, State state, Address callSite, int least) {}

	private final Cpu cpu;
	private final Listing listing;
	private final Stream stream;
	private final boolean handler;
	/** The call of the fetch routine that got this opcode, when there is such a routine. */
	private final Address callSite;
	/** Where opcodes are fetched: the loads, or the calls of the fetch routine. */
	private final Set<Address> sites = new HashSet<>();
	private final Set<Address> afterSites = new HashSet<>();

	final List<Hit> hits = new ArrayList<>();
	/** States in which a fetch routine returns to its caller with the byte. */
	final List<State> returned = new ArrayList<>();
	final Set<Effect> effects = EnumSet.noneOf(Effect.class);
	final SortedMap<Integer, Operand> operands = new TreeMap<>();
	final Set<End> ends = new HashSet<>();
	/** Every instruction some path has come to, before it fetches the next opcode. */
	final Set<Address> code = new HashSet<>();
	private boolean complete = true;
	/** Whether some path stores the position where the pointer is loaded from, and returns. */
	private boolean saves;
	/** The ends of the paths that return without doing so, and those of the others. */
	private final Set<End> unsaved = new HashSet<>();
	private final Set<End> certain = new HashSet<>();
	/** The interpreter's own jump, which is no case of a handler, or null. */
	private Address dispatch;

	private final Set<List<Object>> seen = new HashSet<>();
	private final Map<List<Object>, Map<Long, StreamValue>> joined = new HashMap<>();
	private final Deque<State> work = new ArrayDeque<>();
	private Map<Long, StreamValue> uniques = new HashMap<>();
	/** The instruction being run. */
	private Address current;
	/** Set when one command is run on its real bytes. */
	private Real real;
	/** The opcode, when the dispatch is run for one of them; else -1. */
	private int opcode = -1;
	/** The handler that the dispatch of that opcode is to come to, and its states there. */
	private Address aim;
	private final List<State> arrived = new ArrayList<>();

	/**
	 * Creates a walk.
	 *
	 * @param cpu the program
	 * @param stream the stream whose byte or pointer is followed
	 * @param handler whether a handler is run, not the dispatch
	 * @param callSite the call that fetches an opcode, or null when no routine does it
	 * @param more other places that fetch an opcode for the same dispatch
	 */
	StreamWalker(Cpu cpu, Stream stream, boolean handler, Address callSite, Set<Address> more) {
		this.cpu = cpu;
		listing = cpu.listing;
		this.stream = stream;
		this.handler = handler;
		this.callSite = callSite;
		sites.addAll(more);
		sites.add(callSite == null ? stream.fetch : callSite);
		for (Address at : sites) {
			Instruction instr = listing.getInstructionAt(at);
			if (instr != null && instr.getFallThrough() != null) {
				afterSites.add(instr.getFallThrough());
			}
		}
	}

	/** An operand word whose value the handler uses as an address. */
	record Word(int lo, int hi, Operand use, long value) {}

	/** What a walk over real bytes needs, and what it finds. */
	static final class Real {
		/** The bank the stream is in, and the command's offset there. */
		private final AddressSpace space;
		private final long at;
		private final Interpreter interpreter;
		private final boolean seeking;
		/** Where the stream can go on, by offset; without the ends that load a saved position. */
		final SortedSet<Long> next = new TreeSet<>();
		final Set<Word> words = new LinkedHashSet<>();
		/** The handler the table led to, or null when the dispatch dealt with the byte itself. */
		Address handler;
		/** Where a path was first given up, or null. */
		Address lostAt;
		/** The stream positions kept in other cells at the end, as a call does. */
		final Set<Long> saved = new HashSet<>();
		/** The memory cells the handler read whose value is not known. */
		final SortedSet<Long> inputs = new TreeSet<>();
		/** The offset of the farthest operand byte read so far. */
		private long reach;

		private Real(Interpreter interpreter, AddressSpace space, long at, boolean seeking) {
			this.interpreter = interpreter;
			this.space = space;
			this.at = at;
			this.seeking = seeking;
		}
	}

	/**
	 * Runs the interpreter on one command.
	 *
	 * @param cpu the program
	 * @param i the interpreter
	 * @param at the command's opcode
	 * @return the finished walk; {@link #real} has the result
	 */
	static StreamWalker run(Cpu cpu, Interpreter i, Address at) {
		return run(cpu, i, at, Map.of(), 0);
	}

	/**
	 * Runs the interpreter on one command, with a value for some memory cells.
	 *
	 * @param cpu the program
	 * @param i the interpreter
	 * @param at the command's opcode
	 * @param given the values, by cell
	 * @param reach how far the command is known to go
	 * @return the finished walk; {@link #real} has the result
	 */
	static StreamWalker run(Cpu cpu, Interpreter i, Address at, Map<Long, Integer> given,
			int reach) {
		StreamWalker w = new StreamWalker(cpu, i.stream(), true, i.callSite(), i.sites());
		w.real = new Real(i, at.getAddressSpace(), at.getOffset(), false);
		Address from = beginOf(i);
		w.real.reach = reach;
		State s = new State(from);
		given.forEach((cell, value) -> s.cells.put(cell, StreamValue.konst(value)));
		w.placeAt(s, at.getOffset() - i.stream().start, 0);
		w.go(s, from);
		return w;
	}

	/** {@return where a run of one command begins} */
	static Address beginOf(Interpreter i) {
		return i.callSite() != null ? i.callSite() : i.stream().fetch();
	}

	/**
	 * What the interpreter has in memory, and in the index register, when it is about to fetch the
	 * opcode at {@code at}.
	 *
	 * @param cpu the program
	 * @param i the interpreter
	 * @param at the command's opcode
	 * @return the bytes, by cell; null when the position is kept where no fixed address reaches it
	 */
	static Map<Long, Integer> cellsAt(Cpu cpu, Interpreter i, Address at) {
		Map<Long, Integer> cells = positionAt(cpu, i, at.getOffset(), 0);
		boolean fixed =
			cells.keySet().stream().allMatch(c -> c <= 0xffff || c == register(cpu.index));
		return fixed ? cells : null;
	}

	/**
	 * The cells that hold the position when the opcode at {@code offset} is about to be fetched,
	 * also those that no fixed address reaches ({@link #INDEXED}, {@link #THROUGH}).
	 *
	 * @param cpu the program
	 * @param i the interpreter
	 * @param offset the command's opcode
	 * @param index how much of it the index holds, when the stream has one
	 * @return the bytes, by cell
	 */
	static Map<Long, Integer> positionAt(Cpu cpu, Interpreter i, long offset, int index) {
		StreamWalker w = new StreamWalker(cpu, i.stream(), true, i.callSite(), i.sites());
		State s = new State(beginOf(i));
		w.placeAt(s, offset - i.stream().start - index, index);
		Map<Long, Integer> cells = new HashMap<>();
		s.cells.forEach((cell, v) -> cells.put(cell, (int) v.a()));
		return cells;
	}

	/**
	 * The offsets at which the stream can start when {@code call} enters the interpreter: known
	 * when the position is made from the return address.
	 *
	 * @param cpu the program
	 * @param i the interpreter
	 * @param call the calling instruction
	 * @return the offsets
	 */
	static SortedSet<Long> startsFrom(Cpu cpu, Interpreter i, Address call) {
		StreamWalker w = new StreamWalker(cpu, i.stream(), true, i.callSite(), i.sites());
		w.real = new Real(i, call.getAddressSpace(), -1, true);
		w.go(new State(call), call);
		return w.real.next;
	}

	/** {@return this, with the interpreter's own jump: a handler that comes to it goes on there} */
	StreamWalker of(Address jump) {
		dispatch = jump;
		return this;
	}

	/** {@return the result of a walk over real bytes} */
	Real real() {
		return real;
	}

	/** Puts a known position in the cells it is kept in, as they are where the walk begins. */
	private void placeAt(State s, long home, int index) {
		if (callSite != null) { // the fetch routine makes the copy and steps the home
			putWord(s, stream.homeLo, stream.homeHi, home);
			if (stream.index >= 0) {
				s.cells.put(stream.index, StreamValue.konst(index));
			}
			return;
		}
		StreamValue lo = stream.stepped.get(stream.homeLo);
		putWord(s, stream.homeLo, stream.homeHi, home + (lo == null ? 0 : (byte) lo.b()));
		if (stream.isCopy()) {
			putWord(s, stream.cell, next(stream.cell), home);
		}
		if (stream.index >= 0) {
			StreamValue y = stream.stepped.get(stream.index);
			s.cells.put(stream.index, StreamValue.konst(index + (y == null ? 0 : y.b()) & 0xff));
		}
		if (stream.usesY) {
			s.cells.put(register(cpu.index),
				StreamValue.konst(stream.index >= 0 ? index : stream.start));
		}
	}

	private static void putWord(State s, long lo, long hi, long value) {
		s.cells.put(lo, StreamValue.konst(value & 0xff));
		s.cells.put(hi, StreamValue.konst(value >> 8 & 0xff));
	}

	/** {@return whether every path was followed to an end} */
	boolean isComplete() {
		return complete;
	}

	/** {@return the state at the fetch: the working copy and the index are the opcode's} */
	State atFetch() {
		State s = new State(stream.fetch);
		s.cells.putAll(stream.stepped);
		if (stream.isCopy()) {
			s.cells.put(stream.cell, StreamValue.start(stream.homeLo, 0, true));
			s.cells.put(next(stream.cell), StreamValue.start(stream.homeHi, 0, true));
		}
		if (stream.usesY) {
			s.cells.put(register(cpu.index), stream.index >= 0
					? StreamValue.start(stream.index, 0, true) : StreamValue.konst(stream.start));
		}
		return s;
	}

	/** {@return the state after a fetch routine has returned to {@code at}} */
	static State resumedAt(State routine, Address at) {
		State s = new State(routine, at);
		s.steps = 0;
		return s;
	}

	/**
	 * The state in which the dispatch enters the handler of one opcode. It can depend on the
	 * opcode: many music drivers fetch the first operand before they jump, if there is one.
	 *
	 * @param cpu the program
	 * @param stream the stream
	 * @param callSite the call that fetches the opcode, or null
	 * @param opcode the opcode
	 * @param handler its handler
	 * @return the state, or null when the dispatch cannot be followed or can come there in several
	 */
	static State entering(Cpu cpu, Stream stream, Address callSite, int opcode, Address handler) {
		StreamWalker w = new StreamWalker(cpu, stream, false, null, Set.of());
		w.opcode = opcode;
		w.aim = callSite == null ? handler : null;
		w.go(w.atFetch(), stream.fetch);
		List<State> found = w.arrived;
		if (callSite != null) {
			for (State s : w.returned) {
				StreamWalker after = new StreamWalker(cpu, stream, false, callSite, Set.of());
				after.opcode = opcode;
				after.aim = handler;
				after.go(s, cpu.listing.getInstructionAt(callSite).getFallThrough());
				found.addAll(after.arrived);
			}
		}
		Set<List<Object>> positions = new HashSet<>();
		found.forEach(s -> positions.add(w.position(s)));
		return positions.size() == 1 ? found.get(0) : null;
	}

	/** What the fetch adds to the pointer. */
	private StreamValue added(State s) {
		return stream.usesY ? cell(s, register(cpu.index)) : StreamValue.konst(stream.start);
	}

	/** What tells apart two states at the same place, as far as the stream goes. */
	List<Object> position(State s) {
		return List.of(s.lastRead, cell(s, stream.homeLo), stream.index < 0 ? StreamValue.UNKNOWN
				: cell(s, stream.index), added(s).is(Kind.CONST));
	}

	/** Runs every path from {@code first}, up to the budget. */
	void go(State from, Address at) {
		State first = new State(from, at);
		first.steps = 0;
		if (!handler || real != null) {
			write(first, register(cpu.sp), 2, StreamValue.konst(cpu.stackTop));
		}
		if (handler && real == null) {
			for (int k = 1; k <= first.lastRead; k++) {
				note(k, Operand.BYTE); // the dispatch has fetched it for the handler
			}
		}
		cpu.clear(first);
		work.add(first);
		int budget = handler ? HANDLER_BUDGET : FETCH_BUDGET;
		int maxSteps = handler ? HANDLER_STEPS : FETCH_STEPS;
		while (!work.isEmpty()) {
			State s = work.remove(); // shortest first: the far end of one must not starve another
			if (budget-- <= 0 || s.steps >= maxSteps) {
				current = s.at;
				lost();
				continue;
			}
			step(s);
		}
	}

	/**
	 * Runs the straight line that leads to the fetch, to see where the pointer comes from.
	 *
	 * @param cpu the program
	 * @param fetch the instruction that loads the opcode
	 * @param cell the pointer it reads through
	 * @param usesIndex whether it adds the index register
	 * @param back how many instructions to start before it
	 * @param firstPass whether only the first pass of a loop counts: a jump from behind the fetch
	 *            is then no other way in
	 * @return the stream
	 */
	static Stream trace(Cpu cpu, Instruction fetch, long cell, boolean usesIndex, int back,
			boolean firstPass) {
		Address at = fetch.getMinAddress();
		Stream plain = new Stream(at, cell, cell, next(cell),
			usesIndex ? register(cpu.index) : -1, 0, usesIndex, Map.of());
		Deque<Instruction> line = new ArrayDeque<>();
		Instruction i = fetch;
		while (line.size() < back) {
			Instruction before = cpu.listing.getInstructionBefore(i.getMinAddress());
			if (before == null || !i.getMinAddress().equals(before.getFallThrough())) {
				break;
			}
			line.push(before);
			i = before;
		}
		StreamWalker w = new StreamWalker(cpu, plain, false, null, Set.of());
		State s = new State(at);
		cpu.clear(s);
		for (Instruction instr : line) {
			w.uniques = new HashMap<>();
			if (isJumpedTo(cpu, instr.getMinAddress(), firstPass ? at : null)) {
				cpu.general.forEach(r -> s.cells.remove(register(r))); // not only from above
			}
			if (instr.getFlowType().isCall()) {
				w.forgetRegisters(s);
			}
			else if (instr.getFlowType().isFallthrough()) {
				PcodeOp[] ops = cpu.pcode(instr);
				for (int n = 0; n < ops.length; n++) {
					n += w.skip(s, ops[n]);
					w.data(s, instr, ops[Math.min(n, ops.length - 1)], false);
				}
			}
		}
		StreamValue lo = w.cell(s, cell);
		StreamValue hi = w.cell(s, next(cell));
		boolean copied = isWhole(lo) && isWhole(hi) && lo.a() != hi.a();
		StreamValue y = w.cell(s, register(cpu.index));
		long index = -1;
		int start = 0;
		if (usesIndex) {
			index = isWhole(y) ? y.a() : register(cpu.index);
			if (y.is(Kind.CONST)) {
				index = -1;
				start = (int) y.a();
			}
		}
		// LDY idx / INC idx / LDA (p),Y: the saved position is past the opcode before it is read
		Map<Long, StreamValue> stepped = new HashMap<>();
		for (long key : copied ? new long[] { lo.a(), hi.a(), index } : new long[] { index }) {
			StreamValue v =
				key >= 0 && (key & REGISTER) == 0 ? w.cell(s, key) : StreamValue.UNKNOWN;
			if (v.is(Kind.START) && v.a() == key && v.moved()) {
				stepped.put(key, v);
			}
		}
		return new Stream(at, cell, copied ? lo.a() : cell, copied ? hi.a() : next(cell), index,
			start, usesIndex, stepped);
	}

	/** Whether something jumps to {@code at}, not counting what is behind {@code loop}. */
	private static boolean isJumpedTo(Cpu cpu, Address at, Address loop) {
		for (Reference r : cpu.program.getReferenceManager().getReferencesTo(at)) {
			if (r.getReferenceType().isFlow() &&
				(loop == null || r.getFromAddress().compareTo(loop) < 0)) {
				return true;
			}
		}
		return false;
	}

	/** Whether {@code v} is still exactly what a memory cell held. */
	private static boolean isWhole(StreamValue v) {
		return v.is(Kind.START) && !v.moved() && v.d() == 0 && (v.a() & REGISTER) == 0;
	}

	/** {@return whether {@code instr} loads a byte from memory at an address it works out} */
	static boolean loadsByte(Cpu cpu, Instruction instr) {
		for (PcodeOp op : cpu.pcode(instr)) {
			if (op.getOpcode() == PcodeOp.LOAD && op.getOutput().getSize() == 1) {
				return true;
			}
		}
		return false;
	}

	/** {@return whether {@code instr} uses the register that streams are read with} */
	static boolean usesIndex(Cpu cpu, Instruction instr) {
		for (PcodeOp op : cpu.pcode(instr)) {
			for (Varnode in : op.getInputs()) {
				if (in.isRegister() && in.getOffset() == cpu.index.getOffset()) {
					return true;
				}
			}
		}
		return false;
	}

	/**
	 * The pointer cell an instruction loads one byte through.
	 *
	 * @param cpu the program
	 * @param instr the instruction
	 * @return the cell, or -1
	 */
	static long pointerCell(Cpu cpu, Instruction instr) {
		StreamWalker w = new StreamWalker(cpu,
			new Stream(instr.getMinAddress(), -1, -1, -1, register(cpu.index), 0, true, Map.of()),
			false, null, Set.of());
		State s = new State(instr.getMinAddress());
		cpu.clear(s);
		long found = -1;
		for (PcodeOp op : cpu.pcode(instr)) {
			if (op.getOpcode() == PcodeOp.LOAD && op.getOutput().getSize() == 1) {
				StreamValue at = w.pointer(w.operand(s, op.getInput(1)));
				if (at != null) {
					found = at.a();
				}
			}
			w.data(s, instr, op, false);
		}
		return found;
	}

	// ---------------------------------------------------------------- control flow

	private boolean atTop(State s) {
		return read(s, register(cpu.sp), 2).isConst(cpu.stackTop);
	}

	/** Whether the position has moved since the fetch. */
	private boolean advanced(State s) {
		for (StreamValue v : s.cells.values()) {
			if (v.is(Kind.START) && v.moved() && (stream.isHome(v.a()) || v.a() == stream.index)) {
				return true;
			}
		}
		StreamValue y = added(s); // a constant index may be what moves
		return stream.index < 0 && y.is(Kind.CONST) && y.a() != stream.start;
	}

	/** How far {@code lo}, {@code hi} plus the index {@code y} is from the opcode. */
	private End position(StreamValue lo, StreamValue hi, StreamValue y) {
		if (lo.is(Kind.STREAM) && hi.is(Kind.STREAM)) {
			return lo.b() == 0 ? new End(EndKind.GOTO, (int) lo.a()) : new End(EndKind.LOST, 0);
		}
		if (!lo.is(Kind.START) || lo.a() != stream.homeLo) {
			return new End(EndKind.LOAD, 0);
		}
		if (lo.d() > 0) {
			return new End(EndKind.GOTO, (int) lo.d() - 1);
		}
		if (!lo.isExact() || !hi.is(Kind.START) ||
			(hi.a() != stream.homeHi && !isSavedPage(hi))) {
			return new End(EndKind.LOST, 0);
		}
		int moved = (byte) lo.b();
		if (lo.hasIndex()) {
			return y.is(Kind.CONST) ? new End(EndKind.NEXT, moved + (byte) y.a())
					: new End(EndKind.LOST, 0);
		}
		if (stream.index >= 0) {
			if (y.is(Kind.CONST)) {
				return new End(EndKind.LOAD, 0); // back to the start of the block
			}
			if (!y.isExact() || y.a() != stream.index) {
				return new End(EndKind.LOST, 0);
			}
			return new End(EndKind.NEXT, moved + (byte) y.b());
		}
		return y.is(Kind.CONST) ? new End(EndKind.NEXT, moved + (int) y.a() - stream.start)
				: new End(EndKind.LOST, 0);
	}

	/**
	 * Whether {@code hi} is the high byte of a saved position that was left alone. ADC lo, STA lo,
	 * BCC skips the high byte of the copy when there is no carry: it is the same already.
	 */
	private boolean isSavedPage(StreamValue hi) {
		return hi.is(Kind.START) && !hi.moved() && hi.d() == 0 &&
			cpu.saved(stream.cell).containsValue(hi.a());
	}

	/**
	 * Whether the position is not stored where the pointer is loaded from when the interpreter
	 * returns. That matters when only the index register has moved, which does not outlive this.
	 */
	private boolean isUnsaved(State s) {
		StreamValue lo = cell(s, stream.homeLo);
		return stream.index == register(cpu.index) && lo.is(Kind.START) &&
			lo.a() == stream.homeLo && !lo.moved() && lo.d() == 0 &&
			cpu.saved(stream.cell).keySet().stream().noneMatch(s.cells::containsKey);
	}

	/** {@return whether a path of this handler saves the position before it returns} */
	boolean saves() {
		return saves;
	}

	/**
	 * Takes back the ends of the paths that return without saving the position. To be called when
	 * other handlers save it, so that the caller does not. Such a path has stopped the voice, but
	 * only when the handler has another that goes on.
	 */
	void dropUnsaved() {
		if (!unsaved.isEmpty() && certain.stream().anyMatch(e -> e.kind() == EndKind.NEXT)) {
			ends.retainAll(certain);
			ends.add(new End(EndKind.YIELD, 0));
		}
	}

	/** The position in its home: what the interpreter finds when it comes back to this stream. */
	private End home(State s) {
		End e = position(cell(s, stream.homeLo), cell(s, stream.homeHi), stream.index >= 0
				? cell(s, stream.index) : StreamValue.konst(stream.start));
		return e.kind() == EndKind.NEXT ? new End(EndKind.YIELD, e.value()) : e;
	}

	private void end(End e) {
		if (handler) {
			ends.add(e);
			certain.add(e);
			if (e.value() != 0 && (e.kind() == EndKind.NEXT || e.kind() == EndKind.YIELD)) {
				effects.add(Effect.ADVANCE);
			}
			if (e.kind() == EndKind.GOTO) {
				effects.add(Effect.GOTO);
				note(e.value(), Operand.STREAM);
			}
		}
	}

	private void lost() {
		complete = false;
		if (real != null && real.lostAt == null) {
			real.lostAt = current;
		}
	}

	/** Whether a walk over real bytes has come to the next fetch, or for the first time to one. */
	private boolean reachesNextReal(State s) {
		if (real.seeking) {
			if (sites.contains(s.at)) {
				endReal(cell(s, stream.cell), cell(s, next(stream.cell)),
					added(s), s);
				return true;
			}
			return false;
		}
		if (!atTop(s)) {
			return false;
		}
		if (!s.fetched) {
			s.fetched = afterSites.contains(s.at);
			return false;
		}
		if (sites.contains(s.at)) {
			if (callSite != null) {
				homeReal(s);
			}
			else {
				endReal(cell(s, stream.cell), cell(s, next(stream.cell)),
					added(s), s);
			}
			return true;
		}
		if (afterSites.contains(s.at) && s.lastRead >= 0) {
			operands.remove((int) (s.lastRead - real.at)); // the handler fetched the next opcode
			real.next.add(s.lastRead);
			return true;
		}
		return false;
	}

	private void homeReal(State s) {
		endReal(cell(s, stream.homeLo), cell(s, stream.homeHi), stream.index >= 0
				? cell(s, stream.index) : StreamValue.konst(stream.start), s);
	}

	private void endReal(StreamValue lo, StreamValue high, StreamValue y, State s) {
		StreamValue hi = lo.is(Kind.CONST) && isSavedPage(high)
				? StreamValue.konst((real.at - stream.start) >> 8 & 0xff) : high;
		if (lo.is(Kind.CONST) && hi.is(Kind.CONST) && y.is(Kind.CONST)) {
			if (hi.a() == 0) {
				return; // no stream in page 0: the end of one is marked so
			}
			real.next.add((lo.a() | hi.a() << 8) + y.a() & 0xffff);
			noteWord(StreamValue.pair(lo, hi), Operand.STREAM);
			keepSaved(s);
			return;
		}
		StreamValue home = cell(s, stream.homeLo);
		if (stream.isCopy() && home.is(Kind.CONST) && !lo.equals(home)) {
			homeReal(s); // the copy now belongs to another voice
			return;
		}
		if (!lo.is(Kind.START) || (lo.a() & REGISTER) != 0) {
			lost();
		}
	}

	/** Remembers the stream positions other cells hold at the end. */
	private void keepSaved(State s) {
		s.cells.forEach((key, lo) -> {
			if ((key & REGISTER) == 0 && lo.is(Kind.CONST) && !stream.isHome(key) &&
				key != stream.cell) {
				StreamValue hi = s.cells.get(next(key));
				if (hi != null && hi.is(Kind.CONST)) {
					real.saved.add(lo.a() | hi.a() << 8);
				}
			}
		});
	}

	private void noteWord(StreamValue v, Operand use) {
		if (real != null && v.is(Kind.CONST) && v.b() > 0 && v.c() > 0) {
			real.words.add(new Word((int) v.b(), (int) v.c(), use, v.a()));
			note((int) v.b(), use);
			note((int) v.c(), use);
		}
	}

	private void atNextFetch(State s) {
		StreamValue lo = cell(s, stream.cell);
		StreamValue hi = cell(s, next(stream.cell));
		End e = position(lo, hi, added(s));
		if (e.kind() == EndKind.LOAD && stream.isCopy() && !lo.is(Kind.CONST)) {
			End kept = home(s); // the copy now belongs to another voice
			end(kept.kind() == EndKind.YIELD ? kept : e);
			return;
		}
		end(e);
	}

	/** Whether this is the next opcode's fetch, which ends a handler's path. */
	private boolean reachesNext(State s) {
		if (real != null) {
			return reachesNextReal(s);
		}
		if (callSite == null ? sites.contains(s.at) && atTop(s)
				: s.viaSite && s.at.equals(stream.fetch)) {
			atNextFetch(s);
			return true;
		}
		if (callSite != null && s.viaSite && afterSites.contains(s.at) && atTop(s)) {
			return true; // fetched in another way, as from video memory: the stream is not there
		}
		// or the dispatch is entered after its fetch, with a byte the handler has read itself
		if (afterSites.contains(s.at) && atTop(s)) {
			StreamValue a = cell(s, register(cpu.accumulator));
			if (a.is(Kind.STREAM) && a.b() == 0 && a.c() == 0) {
				operands.remove((int) a.a()); // it was the next opcode, not an operand
				end(new End(EndKind.NEXT, (int) a.a()));
				return true;
			}
		}
		return false;
	}

	/**
	 * Joins {@code s} with the paths that came here before with the same stack and position: a cell
	 * they do not agree on is unknown from here on. Without this, each unknown flag in a handler
	 * doubles the paths.
	 *
	 * @return false if that adds nothing, so the path can end
	 */
	private boolean joins(State s) {
		List<Object> key = new ArrayList<>(List.of(s.at, s.fetched, s.lastRead));
		for (long cell : new long[] { stream.homeLo, stream.homeHi, stream.index }) {
			key.add(cell < 0 ? StreamValue.UNKNOWN : cell(s, cell));
		}
		key.add(read(s, register(cpu.sp), 2));
		Map<Long, StreamValue> stack = new TreeMap<>();
		s.cells.forEach((cell, v) -> {
			if (cell >= STACK_PAGE && cell < STACK_PAGE + 0x100) {
				stack.put(cell, v);
			}
		});
		key.add(stack);
		Map<Long, StreamValue> before = joined.get(key);
		if (before == null) {
			joined.put(key, new HashMap<>(s.cells));
			return true;
		}
		Set<Long> cells = new HashSet<>(before.keySet());
		cells.addAll(s.cells.keySet());
		boolean changed = false;
		for (long cell : cells) {
			StreamValue old = before.get(cell);
			if (old == null || !old.equals(s.cells.get(cell))) {
				StreamValue none =
					cpu.flags.contains(cell) ? StreamValue.FLAG : StreamValue.UNKNOWN;
				changed |= !none.equals(old);
				before.put(cell, none);
			}
		}
		s.cells.putAll(before);
		return changed;
	}

	private void step(State s) {
		current = s.at;
		if (s.steps > 0 && s.at.equals(aim)) {
			arrived.add(s);
			return;
		}
		Instruction instr = listing.getInstructionAt(s.at);
		if (instr == null) {
			lost();
			return;
		}
		if (cpu.selects(instr)) {
			s.selector = s.at;
		}
		if (handler && reachesNext(s)) {
			return;
		}
		// the cells themselves, not their hash: that differs from run to run, and can collide
		if (real != null ? !joins(s)
				: !seen.add(List.of(s.at, s.viaSite, Map.copyOf(s.cells)))) {
			return;
		}
		if (!handler && opcode < 0 && s.steps > 0 &&
			s.cells.values().stream().noneMatch(StreamValue::follows)) {
			return;
		}
		if (handler && callSite != null && sites.contains(s.at) && atTop(s)) {
			s.viaSite = true;
		}
		if (!s.viaSite) {
			code.add(s.at);
		}
		uniques = new HashMap<>();
		PcodeOp[] ops = cpu.pcode(instr);
		for (int i = 0; i < ops.length; i++) {
			PcodeOp op = ops[i];
			switch (op.getOpcode()) {
				case PcodeOp.BRANCH, PcodeOp.CBRANCH -> {
					if (op.getInput(0).isConstant()) {
						i += skip(s, op) - 1;
						continue;
					}
					StreamValue cond = op.getOpcode() == PcodeOp.CBRANCH
							? read(s, op.getInput(1)) : StreamValue.konst(1);
					if (!cond.isConst(0)) {
						branch(s, instr, cond);
					}
					if (cond.is(Kind.CONST) && cond.a() != 0) {
						return;
					}
					learn(s, cond, false);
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
				default -> data(s, instr, op, s.at.equals(stream.fetch) && s.steps == 0);
			}
		}
		Address next = instr.getFallThrough();
		if (next == null) {
			lost();
			return;
		}
		s.at = next;
		s.steps++;
		work.add(s);
	}

	/** How many operations a branch inside an instruction jumps; 1 when it does not. */
	private int skip(State s, PcodeOp op) {
		boolean branch = op.getOpcode() == PcodeOp.BRANCH;
		if ((!branch && op.getOpcode() != PcodeOp.CBRANCH) || !op.getInput(0).isConstant()) {
			return branch || op.getOpcode() == PcodeOp.CBRANCH ? 1 : 0;
		}
		StreamValue cond = branch ? StreamValue.konst(1) : read(s, op.getInput(1));
		return cond.is(Kind.CONST) && cond.a() != 0 ? (int) op.getInput(0).getOffset() : 1;
	}

	/** After a branch on a flag, each side knows it. */
	private void learn(State s, StreamValue cond, boolean taken) {
		if (cond.is(Kind.FLAG) && cond.a() != 0) {
			boolean set = taken == (cond.b() == 0);
			s.cells.put(cond.a(), StreamValue.konst(set ? 1 : 0));
			if (cond.a() == cpu.carry && set) {
				s.least = Math.max(s.least, s.carryMeans);
			}
		}
	}

	/** The number that the plain opcode is at least when the comparison {@code op} holds, or -1. */
	private long comparedWith(State s, PcodeOp op) {
		if (op.getOpcode() != PcodeOp.INT_LESSEQUAL) {
			return -1;
		}
		StreamValue number = operand(s, op.getInput(0));
		StreamValue v = narrow(operand(s, op.getInput(1)));
		return number.is(Kind.CONST) && v.equals(StreamValue.FETCHED) ? number.a() : -1;
	}

	private void branch(State s, Instruction instr, StreamValue cond) {
		Address[] flows = instr.getFlows();
		if (flows.length != 1) {
			lost();
			return;
		}
		if (!builtJump(s, instr, flows[0])) {
			State to = new State(s, flows[0]);
			learn(to, cond, true);
			work.add(to);
		}
	}

	/** A jump to RAM that holds a jump instruction this path has built. */
	private boolean builtJump(State s, Instruction instr, Address to) {
		if (listing.getInstructionAt(to) != null) {
			return false;
		}
		StreamValue target = read(s, to.getOffset() + 1, 2);
		if (target.is(Kind.PAIR) && pointer(target) == null) {
			jump(s, instr, target);
		}
		else {
			lost(); // what was there before is no jump that this path has built
		}
		return true;
	}

	private void call(State s, Instruction instr) {
		Address next = instr.getFallThrough();
		Address after = instr.getMaxAddress().next();
		Address[] flows = instr.getFlows();
		if (flows.length == 1 && after != null && listing.getInstructionAt(flows[0]) != null) {
			State in = new State(s, flows[0]);
			in.returns.put(after.getOffset(), after);
			in.returns.put(after.getOffset() - 1, after);
			work.add(in);
			return;
		}
		if (flows.length == 1) {
			builtJump(s, instr, flows[0]);
		}
		lost(); // the callee is not followed: it may change anything
		if (next != null) {
			State over = new State(s, next);
			StreamValue sp = read(over, register(cpu.sp), 2);
			write(over, register(cpu.sp), 2, add(sp, StreamValue.konst(2), 2));
			forgetRegisters(over);
			work.add(over);
		}
	}

	private void forgetRegisters(State s) {
		for (Register r : cpu.general) {
			s.cells.put(register(r), StreamValue.UNKNOWN);
		}
	}

	private void leave(State s, Instruction instr, StreamValue to) {
		if (to.is(Kind.CONST)) {
			Address back = s.returns.get(to.a());
			if (back == null && real != null && resumesNative(to.a())) {
				return;
			}
			if (back == null && entersHandler(s, instr, to)) {
				return;
			}
			if (back == null) {
				back = in(instr.getMinAddress().getAddressSpace(), to.a());
			}
			if (back == null) {
				lost();
				return;
			}
			work.add(new State(s, back));
			return;
		}
		if (to.is(Kind.PAIR) && !to.lo().is(Kind.START)) {
			jump(s, instr, to);
			return;
		}
		if (handler) {
			returns(s);
			return;
		}
		for (Register r : cpu.general) {
			if (opcode >= 0 || cell(s, register(r)).is(Kind.FETCHED)) {
				returned.add(s);
				return;
			}
		}
	}

	/** The interpreter returns to its caller. */
	private void returns(State s) {
		if (real == null) {
			End e = home(s);
			if (isUnsaved(s)) {
				boolean known = certain.contains(e);
				end(e);
				unsaved.add(e);
				if (!known) {
					certain.remove(e);
				}
			}
			else {
				end(e);
				saves |= cpu.saved(stream.cell).keySet().stream().anyMatch(s.cells::containsKey);
			}
		}
		else if (!real.seeking) {
			homeReal(s);
		}
	}

	/** The instruction that says where the jump or return {@code instr} goes. */
	private static Address selectorOf(State s, Instruction instr) {
		return s.selector != null && instr.getFlowType().isTerminal() ? s.selector
				: instr.getMinAddress();
	}

	/** Whether the dispatch of a command on real bytes jumps to a handler, where the path goes on. */
	private boolean entersHandler(State s, Instruction instr, StreamValue to) {
		if (real == null || real.seeking || real.handler != null ||
			!selectorOf(s, instr).equals(real.interpreter.jump())) {
			return false;
		}
		for (BytecodeOpcode o : real.interpreter.opcodes()) {
			if (o.handler().getOffset() == to.a()) {
				real.handler = o.handler();
				work.add(new State(s, o.handler()));
				return true;
			}
		}
		return false;
	}

	private void jump(State s, Instruction instr, StreamValue to) {
		if (real != null && to.is(Kind.CONST) && !real.seeking) {
			if (to.b() > 0 && to.c() > 0) {
				noteWord(to, Operand.NATIVE);
				comeBack(s);
				return;
			}
			if (resumesNative(to.a())) {
				return;
			}
			if (entersHandler(s, instr, to)) {
				return;
			}
		}
		if (to.is(Kind.CONST)) {
			Address[] flows = instr.getFlows();
			Address at = flows.length == 1 ? flows[0]
					: in(instr.getMinAddress().getAddressSpace(), to.a());
			if (at == null) {
				lost();
				return;
			}
			work.add(new State(s, at));
		}
		else if (to.is(Kind.PAIR) && to.lo().is(Kind.TABLE) && to.hi().is(Kind.TABLE)) {
			AddressSpace space = instr.getMinAddress().getAddressSpace();
			for (Address back : s.returns.values()) {
				if (Math.abs(back.getOffset() - to.lo().a()) <= 2) {
					space = back.getAddressSpace(); // the table follows the call
				}
			}
			hits.add(new Hit(selectorOf(s, instr), to.lo(), to.hi(), to.a(), space, advanced(s),
				new State(s, s.at), callSite, (int) s.least));
			if (!handler || to.a() != 0 || !followsCases(s, instr, to.lo().a(), MAX_SLOTS)) {
				lost();
			}
		}
		else if (handler && to.is(Kind.PAIR) && to.lo().is(Kind.STREAM) &&
			to.hi().is(Kind.STREAM)) {
			effects.add(Effect.NATIVE);
			note(to.lo(), Operand.NATIVE);
			note(to.hi(), Operand.NATIVE);
			comeBack(s);
		}
		else if (handler) {
			StreamValue p = pointer(to);
			if (p != null && p.a() == stream.homeLo) {
				effects.add(Effect.RESUME);
				end(new End(EndKind.RESUME, 0));
			}
			else if (p != null && p.a() < 0x10000 && returnOf(s) != null) {
				// from an indexed cell it would be the interpreter itself, called again
				effects.add(Effect.NATIVE_COMPUTED);
				comeBack(s);
			}
			else if (p == null || (p.a() & ~0xffff) != INDEXED ||
				!followsCases(s, instr, p.a() & 0xffff, MAX_CASES)) {
				lost();
			}
		}
	}

	/**
	 * Goes on at every target of a jump through the table at {@code table}, when they are known and
	 * all among its first {@code slots} words.
	 */
	private boolean followsCases(State s, Instruction instr, long table, int slots) {
		Set<Address> targets = new LinkedHashSet<>();
		for (Reference r : instr.getReferencesFrom()) {
			if (r.getReferenceType().isJump() && r.getReferenceType().isComputed()) {
				targets.add(r.getToAddress());
			}
		}
		Set<Long> words = new HashSet<>();
		for (int n = 0; n < slots; n++) {
			StreamValue word = fixedBytes(instr, table + 2L * n, 2);
			if (word != null) {
				words.add(word.a());
			}
		}
		// a jump that several tables share has targets that are not of this one
		if (selectorOf(s, instr).equals(dispatch) || targets.isEmpty() ||
			targets.size() > MAX_CASES ||
			!targets.stream().allMatch(t -> words.contains(t.getOffset()))) {
			return false;
		}
		targets.forEach(t -> work.add(new State(s, t)));
		return true;
	}

	/** Whether a jump goes to the bytes after the command: native code follows the stream. */
	private boolean resumesNative(long to) {
		if (to <= real.at || to >= real.at + NEAR || real.at < 0) {
			return false;
		}
		effects.add(Effect.RESUME);
		return true;
	}

	private static long stackCell(long sp) {
		return STACK_PAGE | (sp & 0xff);
	}

	/** Where a return goes now, if the handler itself has made the call; else null. */
	private Address returnOf(State s) {
		StreamValue sp = read(s, register(cpu.sp), 2);
		StreamValue back = sp.is(Kind.CONST) ? read(s, stackCell(sp.a() + 1), 2)
				: StreamValue.UNKNOWN;
		return back.is(Kind.CONST) ? s.returns.get(back.a()) : null;
	}

	/** Native code called from the stream returns to whoever jumped to it. */
	private void comeBack(State s) {
		Address to = returnOf(s);
		if (to == null) {
			returns(s);
			return;
		}
		State after = new State(s, to);
		write(after, register(cpu.sp), 2,
			StreamValue.konst(read(s, register(cpu.sp), 2).a() + 2));
		forgetRegisters(after);
		work.add(after);
	}

	// ---------------------------------------------------------------- data

	/** Runs one operation that does not change the flow. */
	private void data(State s, Instruction instr, PcodeOp op, boolean first) {
		switch (op.getOpcode()) {
			case PcodeOp.BRANCH, PcodeOp.CBRANCH, PcodeOp.CALL, PcodeOp.BRANCHIND, PcodeOp.CALLIND,
					PcodeOp.RETURN -> {
				// not data
			}
			case PcodeOp.CALLOTHER -> {
				if (op.getOutput() != null) {
					write(s, op.getOutput(), StreamValue.UNKNOWN);
				}
			}
			case PcodeOp.STORE -> {
				StreamValue at = operand(s, op.getInput(1));
				noteAddress(at);
				write(s, cellAt(at), op.getInput(2).getSize(), operand(s, op.getInput(2)));
			}
			case PcodeOp.LOAD -> write(s, op.getOutput(), load(s, instr,
				operand(s, op.getInput(1)), op.getOutput().getSize(), first));
			default -> {
				if (op.getOutput() != null) {
					if (op.getOutput().isRegister() && key(op.getOutput()) == cpu.carry) {
						s.carryMeans = comparedWith(s, op);
					}
					write(s, op.getOutput(), evaluate(s, op));
				}
			}
		}
	}

	private void note(StreamValue v, Operand use) {
		if (v.is(Kind.STREAM) && v.b() == 0) {
			note((int) v.a(), use);
		}
	}

	private void note(int offset, Operand use) {
		if (handler && offset > 0) {
			operands.merge(offset, use, (x, y) -> x.compareTo(y) >= 0 ? x : y);
		}
	}

	private void noteAddress(StreamValue at) {
		noteWord(at, Operand.ADDRESS);
		if (at.is(Kind.PAIR) && at.lo().is(Kind.STREAM) && at.hi().is(Kind.STREAM)) {
			note(at.lo(), Operand.ADDRESS);
			note(at.hi(), Operand.ADDRESS);
		}
		else if (at.is(Kind.STREAM) && at.d() != 0) {
			note(at, Operand.INDEX);
		}
	}

	private StreamValue load(State s, Instruction instr, StreamValue at, int size, boolean first) {
		StreamValue p = pointer(at);
		if (p != null && p.a() == stream.homeLo) {
			boolean known = p.isExact() && (p.d() == 1) == (stream.index >= 0);
			long offset = p.b() - (stream.index >= 0 ? 0 : stream.start);
			if (!handler) {
				if (size == 1 && (first || (known && offset == 0))) {
					return opcode < 0 ? StreamValue.FETCHED : StreamValue.konst(opcode);
				}
				if (size > 1 || !known || offset < 0 || offset >= NEAR) {
					return StreamValue.UNKNOWN;
				}
				s.lastRead = Math.max(s.lastRead, offset);
				return StreamValue.stream(offset, true);
			}
			StreamValue v = StreamValue.stream((short) offset, known);
			note(v, Operand.BYTE);
			if (!known) {
				lost();
			}
			return size == 1 ? v
					: StreamValue.pair(v, StreamValue.stream((short) offset + 1, known));
		}
		if (at.is(Kind.FETCHED)) {
			boolean down = at.c() < 0; // slot 0 is then the opcode that makes the index 0
			StreamValue lo = new StreamValue(Kind.TABLE, at.a() + (down ? 0 : at.d()) & 0xffff,
				at.b(), at.c(), down ? at.d() : 0, at.lo(), null);
			return size == 1 ? lo : StreamValue.pair(lo, new StreamValue(Kind.TABLE, lo.a() + 1,
				lo.b(), lo.c(), lo.d(), lo.lo(), null));
		}
		noteAddress(at);
		if (real != null && at.is(Kind.CONST) && size == 1) {
			StreamValue v = realByte(s, at.a());
			if (v != null) {
				return v;
			}
		}
		if (at.is(Kind.CONST) && size <= 2 && !s.cells.containsKey(at.a())) {
			StreamValue fixed = fixedBytes(instr, at.a(), size);
			if (fixed != null) {
				return fixed;
			}
		}
		long key = cellAt(at);
		return key < 0 ? StreamValue.UNKNOWN : read(s, key, size);
	}

	/** A byte of the stream, or of the bank it is in; null when it has none there. */
	private StreamValue realByte(State s, long offset) {
		Address at = in(real.space, offset);
		long distance = offset - real.at;
		boolean near = real.at >= 0 && distance >= 0 &&
			distance < Math.min(Math.max(NEAR, real.reach + GAP), MAX_LENGTH);
		MemoryBlock block = at == null ? null : cpu.program.getMemory().getBlock(at);
		if (block == null || !block.isInitialized() || (!near && !cpu.fixed.contains(at))) {
			return null;
		}
		try {
			long value = cpu.program.getMemory().getByte(at) & 0xff;
			if (!near) {
				return StreamValue.konst(value);
			}
			s.lastRead = offset;
			real.reach = Math.max(real.reach, distance);
			note((int) distance, Operand.BYTE);
			return new StreamValue(Kind.CONST, value, distance, 0, 0, null, null);
		}
		catch (MemoryAccessException e) {
			return null;
		}
	}

	private StreamValue read(State s, Varnode vn) {
		if (vn.isConstant()) {
			return StreamValue.konst(vn.getOffset() & (vn.getSize() == 1 ? 0xff : 0xffff));
		}
		return read(s, key(vn), vn.getSize());
	}

	private StreamValue read(State s, long key, int size) {
		if (size > 2 && (size != WIDE || (key & UNIQUE) == 0)) {
			return StreamValue.UNKNOWN;
		}
		StreamValue lo = cell(s, key);
		return size == 1 ? lo : StreamValue.pair(lo, cell(s, next(key)));
	}

	private StreamValue cell(State s, long key) {
		if ((key & UNIQUE) != 0) {
			return uniques.getOrDefault(key, StreamValue.UNKNOWN);
		}
		StreamValue v = s.cells.get(key);
		if (cpu.flags.contains(key) && (v == null || v.is(Kind.FLAG))) {
			return StreamValue.of(Kind.FLAG, key);
		}
		if (v == null && real != null && real.handler != null && key < STACK_PAGE) {
			real.inputs.add(key);
		}
		return v != null ? v : StreamValue.start(key, 0, true);
	}

	private void write(State s, Varnode vn, StreamValue v) {
		write(s, key(vn), vn.getSize(), v);
	}

	/** Byte {@code i} of {@code v}; of a pointer, what its cell held and how far that has moved. */
	private StreamValue part(StreamValue v, int i) {
		if (!v.is(Kind.POINTER) || v.d() != 0) {
			return v.part(i);
		}
		// the carry is left out, as on the path on which INC lo / BNE skips INC hi
		long hi = v.a() == stream.homeLo ? stream.homeHi : next(v.a());
		return new StreamValue(Kind.START, i == 0 ? v.a() : hi, i == 0 ? v.b() & 0xff : 0, v.c(),
			0, null, null);
	}

	private void write(State s, long key, int size, StreamValue v) {
		if (key < 0) {
			return;
		}
		if ((key & UNIQUE) != 0) {
			if (size <= 2 || size == WIDE) {
				uniques.put(key, part(v, 0));
				if (size > 1) {
					uniques.put(key + 1, part(v, 1));
					uniques.put(key | INDEXED, v); // a sum such as a pair plus 1 has no exact bytes
				}
			}
			return;
		}
		for (int i = 0; i < Math.min(size, 2); i++) {
			long to = i == 0 ? key : next(key);
			StreamValue part = part(v, i);
			if ((key & REGISTER) == 0 && handler) {
				noteStore(to, part);
			}
			s.cells.put(to, part.is(Kind.FLAG) ? StreamValue.FLAG : part);
		}
	}

	private void noteStore(long key, StreamValue v) {
		boolean position = v.is(Kind.START) && stream.isHome(v.a());
		if (stream.isHome(key)) {
			if (v.is(Kind.STREAM)) {
				effects.add(Effect.GOTO);
				note(v, Operand.STREAM);
			}
			else if (!position) {
				effects.add(Effect.LOAD);
			}
			else if (v.d() > 0) {
				effects.add(Effect.GOTO);
				note((int) v.d() - 1, Operand.STREAM);
			}
			else if (v.moved()) {
				effects.add(Effect.ADVANCE);
			}
		}
		else if (position && key != stream.cell && key != next(stream.cell)) {
			effects.add(Effect.SAVE);
		}
	}

	private StreamValue operand(State s, Varnode vn) {
		if (vn.isUnique() && vn.getSize() > 1) {
			StreamValue v = uniques.get(key(vn) | INDEXED);
			if (v != null) {
				return v;
			}
		}
		return read(s, vn);
	}

	/** {@code v} as a pointer held in two cells, or null. */
	private StreamValue pointer(StreamValue v) {
		if (v.is(Kind.POINTER)) {
			return v;
		}
		if (v.is(Kind.PAIR) && v.a() == 0 && v.lo().is(Kind.START) && v.hi().is(Kind.START)) {
			long lo = v.lo().a();
			long hi = v.hi().a();
			if ((lo & REGISTER) == 0 &&
				(hi == next(lo) || (lo == stream.homeLo && hi == stream.homeHi))) {
				return new StreamValue(Kind.POINTER, lo, (byte) v.lo().b(),
					v.lo().c() | (v.lo().d() != 0 ? 1 : 0), v.lo().hasIndex() ? 1 : 0, null, null);
			}
		}
		return null;
	}

	/** The low byte of a word whose high byte is 0, else {@code v}. */
	private static StreamValue narrow(StreamValue v) {
		return v.is(Kind.PAIR) && v.a() == 0 && v.hi().isConst(0) ? v.lo() : v;
	}

	private StreamValue add(StreamValue a, StreamValue b, int size) {
		StreamValue x = narrow(a);
		StreamValue y = narrow(b);
		long mask = size == 1 ? 0xff : 0xffff;
		if (x.is(Kind.CONST) && y.is(Kind.CONST)) {
			return StreamValue.konst(x.a() + y.a() & mask);
		}
		if (x.is(Kind.FLAG) || y.is(Kind.FLAG)) {
			StreamValue v = x.is(Kind.FLAG) ? y : x;
			if (real != null && v.is(Kind.CONST)) {
				return StreamValue.UNKNOWN; // the carry decides
			}
			// a carry into the low byte moves the position by a byte; into the high byte it is the
			// low byte's own carry
			return v.is(Kind.START) && (v.a() == stream.homeLo || v.a() == stream.index)
					? inexact(v) : v;
		}
		if (x.is(Kind.CONST)) {
			return add(y, x, size);
		}
		StreamValue p = size == 1 ? null : pointer(x);
		StreamValue q = size == 1 || p != null ? null : pointer(y);
		if (p != null || q != null) {
			return offset(p != null ? p : q, p != null ? y : x);
		}
		if (y.is(Kind.CONST)) {
			return addConstant(x, y.a(), size, mask);
		}
		if (x.is(Kind.FETCHED) && x.equals(y)) {
			return x.scaled(1);
		}
		// a pointer byte plus something unknown is still that pointer, moved
		if (x.is(Kind.START) && stream.isHome(x.a())) {
			return movedBy(x, y);
		}
		if (y.is(Kind.START) && stream.isHome(y.a())) {
			return movedBy(y, x);
		}
		return x.is(Kind.START) ? inexact(x) : y.is(Kind.START) ? inexact(y) : StreamValue.UNKNOWN;
	}

	/** A byte of the position plus {@code by}, which may be an operand: a relative jump. */
	private StreamValue movedBy(StreamValue v, StreamValue by) {
		if (stream.index >= 0 && by.a() == stream.index && by.isExact() && by.d() == 0 &&
			v.isExact() && v.d() == 0 && !v.hasIndex()) {
			return new StreamValue(Kind.START, v.a(), v.b() + by.b() & 0xff, 0, 0,
				StreamValue.FLAG, null);
		}
		long operand = by.is(Kind.STREAM) && by.b() == 0 ? by.a() + 1 : 0;
		return new StreamValue(Kind.START, v.a(), v.b(), 1, operand, null, null);
	}

	private static StreamValue inexact(StreamValue v) {
		return new StreamValue(v.kind(), v.a(), 0, 1, v.d(), null, null);
	}

	/** Pointer {@code p} plus an index. */
	private StreamValue offset(StreamValue p, StreamValue by) {
		if (p.a() != stream.homeLo && by.is(Kind.PAIR) && by.lo().is(Kind.STREAM) &&
			by.hi().is(Kind.STREAM)) {
			// a stream word plus what the song is moved by, which some cells hold
			return StreamValue.pair(changed(by.lo()), changed(by.hi()));
		}
		if (by.is(Kind.CONST)) {
			return new StreamValue(Kind.POINTER, p.a(), (short) (p.b() + by.a()), p.c(),
				p.d(), null, null);
		}
		if (stream.index >= 0 && p.d() == 0 && by.is(Kind.START) && by.a() == stream.index) {
			return new StreamValue(Kind.POINTER, p.a(), p.b() + (byte) by.b(), p.c() | by.c(), 1,
				null, null);
		}
		return new StreamValue(Kind.POINTER, p.a(), 0, 1, 0, null, null);
	}

	private static StreamValue changed(StreamValue v) {
		return new StreamValue(Kind.STREAM, v.a(), v.b(), 1, v.d(), null, null);
	}

	private StreamValue addConstant(StreamValue x, long n, int size, long mask) {
		return switch (x.kind()) {
			case FETCHED -> size > 1
					? new StreamValue(Kind.FETCHED, x.a() + n & mask, x.b(), x.c(), x.d(), x.lo(),
						null)
					: x.c() == 1 && x.d() == 0
							? new StreamValue(Kind.FETCHED, 0, x.b() + n & 0xff, 1, 0, x.lo(), null)
							: new StreamValue(Kind.FETCHED, 0, x.b(), x.c(), x.d() + (byte) n,
								x.lo(), null);
			case PAIR -> x.hi().isConst(0) ? add(x.lo(), StreamValue.konst(n), size)
					: new StreamValue(Kind.PAIR, x.a() + n & mask, 0, 0, 0, x.lo(), x.hi());
			case START -> new StreamValue(Kind.START, x.a(), x.b() + n & mask, x.c(), x.d(),
				x.lo(), null);
			case UNKNOWN -> StreamValue.of(Kind.UNKNOWN, x.a() + n & mask);
			case STREAM -> n == 0 && size == 1 ? x
					: new StreamValue(Kind.STREAM, x.a(), x.b(), 1, size > 1 ? 1 : 0, null, null);
			default -> StreamValue.UNKNOWN;
		};
	}

	private StreamValue evaluate(State s, PcodeOp op) {
		int size = op.getOutput().getSize();
		StreamValue x = operand(s, op.getInput(0));
		StreamValue y = op.getNumInputs() > 1 ? operand(s, op.getInput(1)) : StreamValue.UNKNOWN;
		switch (op.getOpcode()) {
			case PcodeOp.INT_ZEXT:
				// the SPC700's addresses are put together from a page and an index
				return cpu.spc700 && size == 2 && size(op) == 1 && !x.is(Kind.CONST)
						? StreamValue.pair(x, StreamValue.konst(0)) : x;
			case PcodeOp.COPY:
				return x;
			case PcodeOp.SUBPIECE:
				return size == 1 && y.is(Kind.CONST) && y.a() < 2 ? part(x, (int) y.a())
						: y.isConst(0) ? x : StreamValue.UNKNOWN;
			case PcodeOp.PIECE:
				return size == 2 ? StreamValue.pair(y, x) : StreamValue.UNKNOWN;
			case PcodeOp.INT_ADD:
				return add(x, y, size);
			case PcodeOp.INT_SUB:
				return y.is(Kind.CONST) ? add(x, StreamValue.konst(-y.a() & 0xffff), size)
						: y.is(Kind.FLAG) ? add(x, y, size)
								: x.is(Kind.CONST) && y.is(Kind.FETCHED) && size == 1
										? new StreamValue(Kind.FETCHED, 0, y.b(), -y.c(),
											x.a() - y.d(), y.lo(), null)
										: add(StreamValue.UNKNOWN, x, size);
			case PcodeOp.INT_LEFT:
				if (!y.is(Kind.CONST)) {
					return StreamValue.UNKNOWN;
				}
				if (size == 2 && y.a() == 8) {
					return StreamValue.pair(StreamValue.konst(0), x.part(0));
				}
				return x.is(Kind.CONST)
						? StreamValue.konst(x.a() << y.a() & (size == 1 ? 0xff : 0xffff))
						: x.is(Kind.FETCHED) && size == 1 && y.a() < 4 ? x.scaled(y.a())
								: StreamValue.UNKNOWN;
			case PcodeOp.INT_RIGHT:
				return x.is(Kind.CONST) && y.is(Kind.CONST) ? StreamValue.konst(x.a() >> y.a())
						: size == 2 && y.isConst(8)
								? StreamValue.pair(part(x, 1), StreamValue.konst(0))
						: y.isConst(7) ? StreamValue.FLAG
								: x.is(Kind.FETCHED) && size == 1 ? x.masked()
										: StreamValue.UNKNOWN;
			case PcodeOp.INT_OR:
				if (size == 2 && x.part(1).isConst(0) && y.part(0).isConst(0)) {
					return StreamValue.pair(x.part(0), y.part(1));
				}
				if (size == 2 && y.part(1).isConst(0) && x.part(0).isConst(0)) {
					return StreamValue.pair(y.part(0), x.part(1));
				}
				return x.is(Kind.CONST) && y.is(Kind.CONST) ? StreamValue.konst(x.a() | y.a())
						: StreamValue.UNKNOWN;
			case PcodeOp.INT_AND:
				if (cpu.spc700 && size == 2 && y.isConst(0xff00)) {
					return StreamValue.pair(StreamValue.konst(0), part(x, 1));
				}
				return x.is(Kind.CONST) && y.is(Kind.CONST) ? StreamValue.konst(x.a() & y.a())
						: x.isConst(0) || y.isConst(0) ? StreamValue.konst(0)
								: x.is(Kind.FETCHED) && y.is(Kind.CONST) ? x.masked()
										: StreamValue.UNKNOWN;
			case PcodeOp.INT_XOR:
				return x.is(Kind.CONST) && y.is(Kind.CONST) ? StreamValue.konst(x.a() ^ y.a())
						: StreamValue.UNKNOWN;
			case PcodeOp.INT_NEGATE: // in the carry of SBC
				return x.is(Kind.CONST) ? StreamValue.konst(~x.a() & (size == 1 ? 0xff : 0xffff))
						: StreamValue.UNKNOWN;
			case PcodeOp.INT_EQUAL:
				return equal(x, y);
			case PcodeOp.INT_NOTEQUAL:
				return negated(equal(x, y));
			case PcodeOp.BOOL_NEGATE:
				return negated(x);
			case PcodeOp.INT_SLESS:
				return x.is(Kind.CONST) && y.is(Kind.CONST) && size(op) == 1
						? StreamValue.konst((byte) x.a() < (byte) y.a() ? 1 : 0) : StreamValue.FLAG;
			case PcodeOp.INT_CARRY:
				return x.is(Kind.CONST) && y.is(Kind.CONST)
						? StreamValue.konst(x.a() + y.a() > (size(op) == 1 ? 0xff : 0xffff) ? 1 : 0)
						: x.isConst(0) || y.isConst(0) ? StreamValue.konst(0) : StreamValue.FLAG;
			case PcodeOp.INT_LESS:
				return size(op) != WIDE && x.is(Kind.CONST) && y.is(Kind.CONST)
						? StreamValue.konst(x.a() < y.a() ? 1 : 0) : StreamValue.FLAG;
			case PcodeOp.INT_LESSEQUAL:
				return x.is(Kind.CONST) && y.is(Kind.CONST)
						? StreamValue.konst(x.a() <= y.a() ? 1 : 0) : StreamValue.FLAG;
			case PcodeOp.BOOL_OR:
				return x.isConst(0) ? y : y.isConst(0) ? x
						: x.isConst(1) || y.isConst(1) ? StreamValue.konst(1) : StreamValue.FLAG;
			case PcodeOp.INT_SLESSEQUAL, PcodeOp.INT_SCARRY, PcodeOp.INT_SBORROW,
					PcodeOp.BOOL_AND, PcodeOp.BOOL_XOR:
				return StreamValue.FLAG;
			default:
				return StreamValue.UNKNOWN;
		}
	}

	private static StreamValue equal(StreamValue x, StreamValue y) {
		if (x.is(Kind.CONST) && y.is(Kind.CONST)) {
			return StreamValue.konst(x.a() == y.a() ? 1 : 0);
		}
		// "C == 0" is how a branch on a clear flag is written
		return x.is(Kind.FLAG) && y.isConst(0) ? negated(x)
				: x.is(Kind.FLAG) && y.isConst(1) ? x : StreamValue.FLAG;
	}

	private static StreamValue negated(StreamValue v) {
		return v.is(Kind.CONST) ? StreamValue.konst(v.a() == 0 ? 1 : 0)
				: v.is(Kind.FLAG) ? new StreamValue(Kind.FLAG, v.a(), 1 - v.b(), 0, 0, null, null)
						: StreamValue.FLAG;
	}

	private static int size(PcodeOp op) {
		return op.getInput(0).getSize();
	}

	// ---------------------------------------------------------------- cells

	/** {@return the address, or null when the space has none there} */
	static Address in(AddressSpace space, long offset) {
		try {
			return space.getAddress(offset);
		}
		catch (AddressOutOfBoundsException e) {
			return null;
		}
	}

	/** Bytes the program does not change, read from {@code instr}'s own bank; else null. */
	private StreamValue fixedBytes(Instruction instr, long offset, int size) {
		Address at = in(instr.getMinAddress().getAddressSpace(), offset);
		if (at == null || !cpu.fixed.contains(at)) {
			return null;
		}
		try {
			byte[] bytes = new byte[size];
			return cpu.program.getMemory().getBytes(at, bytes) != size ? null
					: StreamValue.konst(
						(bytes[0] & 0xff) | (size == 1 ? 0 : (bytes[1] & 0xff) << 8));
		}
		catch (MemoryAccessException e) {
			return null;
		}
	}

	/** {@return the cell key of {@code r}} */
	static long register(Register r) {
		return REGISTER | r.getOffset();
	}

	private static long key(Varnode vn) {
		return vn.getOffset() | (vn.isRegister() ? REGISTER : vn.isUnique() ? UNIQUE : 0);
	}

	/** The cell after {@code key}. */
	private static long next(long key) {
		return (key & THROUGH) != 0 ? key + (1L << THROUGH_SHIFT) : key + 1;
	}

	/** The cell an address value names, or -1. An unknown index gets a cell of its own. */
	private long cellAt(StreamValue at) {
		StreamValue p = pointer(at);
		if (p != null) {
			boolean field = p.isExact() && p.d() == 0 && p.b() >= 0 && p.b() < 0xff &&
				(p.a() & ~(INDEXED | 0xffff)) == 0;
			return field ? THROUGH | p.b() << THROUGH_SHIFT | p.a() : -1;
		}
		StreamValue v = at.is(Kind.PAIR) && at.hi().isConst(0) ? at.lo() : at;
		return switch (v.kind()) {
			case CONST -> v.a();
			case UNKNOWN -> v.a() > 0 ? v.a() | INDEXED : -1;
			case START -> v.b() > 0 ? v.b() | INDEXED : -1;
			default -> -1;
		};
	}
}
