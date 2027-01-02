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
import java.util.BitSet;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Random;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.stream.Collectors;

import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Reference;

import retromachines.banking.BankContext;
import retromachines.cpu.Nmos6502;
import retromachines.dispatch.InterpreterDetector.Interpreter;

/**
 * Runs the handlers of an interpreter on made-up states, to see what they do (bead grm-m36q.4).
 * {@link OpcodeMeanings} explains the results.
 *
 * <p><b>A run</b> begins where the interpreter fetches an opcode and ends where it fetches the
 * next one, returns to its caller, or leaves for native code that it does not come back from. RAM
 * holds junk, and so do the operands. The stream is placed in memory that the program does not
 * load. A routine that the stream calls is not run: it returns at once.
 *
 * <p><b>Junk that finds things out.</b> Purely random numbers are never equal, zero or small. So
 * some runs have words that are all alike, or small, or at the edge of a range, or next to a
 * number the handler compares with. After every fourth run, the run is done again with two bytes
 * made equal, or nearly, that it has compared. A cell the handler uses as a pointer mostly holds a
 * pointer to memory of its own.
 *
 * <p><b>Runs that do not count.</b> When a junk pointer leads to the interpreter's own cells, or
 * two pointers to the same byte, the run shows an accident and is dropped. The same goes for an
 * index with which the position is in another of the interpreter's cells.
 */
final class HandlerRuns implements Nmos6502.Bus {

	static final int COUNT = 256;
	private static final int PROBES = 32;
	/** So many operands, and so many cells, are tried with every value. */
	private static final int MAX_INPUTS = 8;
	private static final int SIBLINGS = 32;
	/** So often a value is tried with other junk around it. */
	private static final int TRIES = 16;
	/** The same when the value before did not work either. */
	private static final int TRIES_AGAIN = 6;
	private static final int CROSSED_TRIES = 4;
	private static final int MAX_STEPS = 12_000;
	private static final int DISPATCH_STEPS = 200;
	/** So many bytes from the opcode on belong to the stream. */
	static final int STREAM = 48;
	private static final int STACK_TOP = 0xe0;
	private static final int STACK_BOTTOM = 0x180;
	private static final int STACK_END = 0x1e2;
	/** The opcodes of MOVW YA,dp, MOVW dp,YA and SUBW YA,dp. */
	private static final int MOVW_LOAD = 0xba;
	private static final int MOVW_STORE = 0xda;
	private static final int SUBW = 0x9a;
	/** The SPC700's window on the registers of its sound chip. */
	private static final int DSP_ADDRESS = 0xf2;
	private static final int DSP_DATA = 0xf3;
	/** A cell that chooses the stream is less than this. */
	private static final int STREAMS = 4;
	/** The index into a block is mostly small, and now and then about to pass 0x80. */
	private static final int SMALL_INDEX = 0x60;
	private static final int[] EDGES = { 0, 1, 0xff, 0x100, 0x7fff, 0x8000, 0xfffe, 0xffff };

	/** The way a run ended. */
	enum End {
		/** At the fetch of the next opcode. */
		NEXT,
		/** Back in the interpreter's caller. */
		RETURN,
		/** In code outside the interpreter, which does not come back. */
		JUMP,
		/** Not within the steps allowed. */
		LONG,
		/** At something that cannot be run, or in a bank that is not known. */
		LOST
	}

	/** The kinds of byte a run can be given. */
	enum Input {
		/** The operand at an offset. */
		OPERAND,
		/** The cell at an address. */
		CELL,
		/** One of the bytes that a run reads at addresses of its own, by their order. */
		FAR
	}

	/** One byte that a run is given in place of junk. */
	record Patch(Input input, int which, int value) {}

	/** What one run did. Addresses are those the processor sees. */
	final class Run {
		/** Which run it is: the junk depends on nothing else. */
		final int seed;
		/** Where the opcode is. */
		int at;
		/** Where the block starts that the interpreter's index counts from; else the same. */
		int base;
		/** The index register at the start. */
		int x;
		/** The same at the load of the opcode. */
		private int xAtFetch;
		End end;
		/** Where the next opcode is; 0 when the stream has ended, -1 when it is not known. */
		int next = -1;
		/** The address of the native routine it called or jumped to, or -1. */
		int target = -1;
		/** Whether pointers met where they should not. */
		boolean crossed;
		/** The opcode and the operands, by offset; 0 stands for the opcode. */
		final int[] stream = new int[STREAM];
		/** The farthest stream byte that was read. */
		int reach;
		/** What it wrote last, by address. */
		final Map<Integer, Integer> writes = new HashMap<>();
		/** The addresses it read before it wrote them. */
		final Set<Integer> reads = new HashSet<>();
		/** The addresses it read after it wrote them. */
		final Set<Integer> reread = new HashSet<>();
		/** The addresses an instruction names itself, without an index. */
		final Set<Integer> direct = new HashSet<>();
		private int[] mode = {};
		/** The byte it was given on purpose, or null. */
		Patch patch;
		/** What some bytes of memory hold in place of junk. */
		private Map<Integer, Integer> given = Map.of();
		/** The bytes that were compared: two values, and the address of the second or -1. */
		private final List<int[]> compared = new ArrayList<>();
		/** The addresses the stream's position is kept at. */
		private Set<Integer> position = Set.of();
		/** Which way each branch went the first time. */
		final Map<Integer, Boolean> branches = new HashMap<>();
		/** The address that each instruction read data from the first time. */
		final Map<Integer, Integer> readAt = new TreeMap<>();
		/** Whether what the program loads into memory that can be written counts as unknown. */
		private boolean doubtful;
		/** What it wrote first, by address. */
		final Map<Integer, Integer> first = new HashMap<>();

		private Run(int seed) {
			this.seed = seed;
		}

		/** {@return what is at {@code addr} before the run} */
		int before(int addr) {
			return initial(this, addr & 0xffff);
		}

		/** {@return whether {@code addr} belongs to the position, or to the processor's stack} */
		boolean isPosition(int addr) {
			return position.contains(addr) || (addr >= STACK_BOTTOM && addr <= STACK_END) ||
				(dsp >= 0 && (addr == DSP_ADDRESS || addr == DSP_DATA));
		}

		/** {@return what is at {@code addr} after the run} */
		int after(int addr) {
			Integer v = writes.get(addr & 0xffff);
			return v != null ? v : before(addr);
		}
	}

	private final Interpreter interpreter;
	private final StreamWalker.Cpu walker;
	private final Program program;
	private final BankedView view;
	private final HandlerCpu cpu;
	private final Set<Integer> sites = new HashSet<>();
	private final Set<Integer> afterSites = new HashSet<>();
	/** Where the interpreter's own work before a fetch begins. */
	private final Set<Integer> heads = new HashSet<>();
	private final int begin;
	/** The loads that fetch an opcode. */
	private final Set<Integer> loads = new HashSet<>();
	private final boolean indexed;
	/** The cells in which the interpreter keeps the index register while a handler uses it. */
	private final Set<Integer> savedIndex;
	/** The cells that a fetch works the index register out from. */
	private final Set<Integer> chosenBy = new HashSet<>();
	/** The cells that hold 0 all the time. */
	private final Set<Integer> zeros = new HashSet<>();
	/** The page that stands for the sound chip's registers, or -1. */
	private int dsp = -1;
	/** The bytes each byte value stands for: the handler it leads to, or -1. */
	private final int[] handlers = new int[256];
	/** Loaded bytes that cannot change, by page; an empty array where there are none. */
	private final int[][] rom = new int[0x100][];
	/** Whether a page is in memory that can be written. */
	private final Map<Integer, Boolean> writable = new HashMap<>();
	private final List<Integer> pages = new ArrayList<>();
	/** Cells that hold the low byte of a pointer to the state of the stream. */
	private final Set<Integer> blocks = new HashSet<>();
	/** The same for any pointer the handler uses. */
	private final Set<Integer> pointers = new HashSet<>();
	/** Whether a pointer that a run uses is remembered: the junk depends on it. */
	private boolean learning;
	/** Indirect jumps that always go to the same place: part of the handler. */
	private final Set<Integer> fixedJumps = new HashSet<>();
	/** The code of the handler, as far as the walk has followed it. */
	private final Set<Integer> own = new HashSet<>();
	private final Set<Integer> numbers = new TreeSet<>();
	/** The cells that hold the position, for each position that has come up. */
	private final Map<List<Integer>, Map<Long, Integer>> positions = new HashMap<>();
	/** The handler instructions that were run, by address. */
	final Set<Integer> covered = new HashSet<>();

	/** An operand to change in the next run, and its value; or null. */
	private int[] patched;
	private Map<Integer, Integer> patchedCells = Map.of();

	// the run of the moment
	private Run run;
	private Map<Integer, Integer> memory = new HashMap<>();
	private final Map<Integer, Integer> owners = new HashMap<>();
	private Set<Integer> position = Set.of();
	/** Those of them whose address depends on the index register. */
	private final Set<Integer> indexedPosition = new HashSet<>();
	private int[] mode = {};
	private int codeAt;
	private int codeSize;
	private int pointerLeft;
	private int owner;
	private boolean stacking;
	private int lastRead;
	private int lastStream;
	private boolean recording;
	private boolean lost;

	/**
	 * Prepares to run an interpreter.
	 *
	 * @param program the program
	 * @param interpreter the interpreter
	 */
	HandlerRuns(Program program, Interpreter interpreter) {
		this.program = program;
		this.interpreter = interpreter;
		walker = new StreamWalker.Cpu(program);
		cpu = HandlerCpu.of(program, this);
		view = new BankedView(program, BankContext.forProgram(program));
		view.reset(interpreter.jump(), interpreter.stream().fetch(), interpreter.table());
		begin = offset(StreamWalker.beginOf(interpreter));
		loads.add(offset(interpreter.stream().fetch()));
		for (Address site : interpreter.sites()) {
			sites.add(offset(site));
			afterSites.add(offset(program.getListing().getInstructionAt(site).getFallThrough()));
		}
		if (interpreter.callSite() == null) {
			loads.addAll(sites);
		}
		sites.add(begin);
		List<Set<Address>> code = new ArrayList<>();
		interpreter.opcodes()
				.stream()
				.collect(Collectors.toMap(BytecodeOpcode::handler, BytecodeOpcode::code,
					(x, y) -> x))
				.values()
				.forEach(code::add);
		OtherFetches.heads(walker, interpreter.stream(), StreamWalker.beginOf(interpreter), code)
				.forEach(a -> heads.add(offset(a)));
		boolean usesX = false;
		for (long cell : StreamWalker.positionAt(walker, interpreter, 0x1234, 0).keySet()) {
			if ((cell & StreamWalker.INDEXED) != 0) {
				usesX = true;
			}
			if ((cell & StreamWalker.THROUGH) != 0) {
				blocks.add((int) cell & 0xffff);
			}
		}
		indexed = usesX;
		savedIndex = indexed ? savedIndex() : Set.of();
		for (int page = 2; page < 0xff; page++) {
			Address at = view.locate(page << 8);
			MemoryBlock block = at == null ? null : program.getMemory().getBlock(at);
			if (romPage(page).length == 0 && (block == null || !block.isVolatile()) &&
				!walker.fixed.isUsed(page)) {
				pages.add(page);
			}
		}
		if (StreamWalker.isSpc700(program) && !pages.isEmpty()) {
			List<Integer> free = new ArrayList<>(pages);
			free.removeAll(namedPages());
			dsp = free.isEmpty() ? -1 : free.get(free.size() - 1);
			pages.removeIf(page -> page == dsp);
			findZeros();
		}
		if (indexed) {
			findChosenBy();
		}
		pointers.addAll(blocks);
		for (int b = 0; b < 256; b++) {
			handlers[b] = handlerOf(b);
		}
	}

	/**
	 * Notes the words in page 0 that are 0, that no instruction writes by name, and that something
	 * is subtracted from: Nintendo's driver changes a sign that way. A write with an index does
	 * not count, because a loop that clears memory or reads the ports comes to them too.
	 */
	private void findZeros() {
		AddressSpace space = program.getAddressFactory().getDefaultAddressSpace();
		for (Instruction i : program.getListing().getInstructions(true)) {
			if (!isOpcode(i, MOVW_LOAD) || !isOpcode(i.getNext(), SUBW)) {
				continue;
			}
			int word = operand(i);
			try {
				if (program.getMemory().getShort(space.getAddress(word)) == 0 &&
					!isWritten(space, word)) {
					zeros.addAll(List.of(word, word + 1));
				}
			}
			catch (MemoryAccessException e) {
				return; // not a snapshot: what page 0 holds is not known
			}
		}
	}

	/** {@return whether an instruction names a word as a place to write to} */
	private boolean isWritten(AddressSpace space, int word) {
		for (int a = Math.max(0, word - 1); a <= word + 1; a++) {
			for (Reference r : program.getReferenceManager().getReferencesTo(space.getAddress(a))) {
				Instruction i = program.getListing().getInstructionAt(r.getFromAddress());
				// from the byte before, only a word reaches it
				if (r.getReferenceType().isWrite() && i != null &&
					(a >= word || isOpcode(i, MOVW_STORE))) {
					return true;
				}
			}
		}
		return false;
	}

	private static boolean isOpcode(Instruction i, int opcode) {
		try {
			return i != null && (i.getByte(0) & 0xff) == opcode;
		}
		catch (MemoryAccessException e) {
			return false;
		}
	}

	/** The number after the opcode, or -1. */
	private static int operand(Instruction i) {
		try {
			byte[] b = i.getBytes();
			return b.length < 2 ? -1 : (b[1] & 0xff) | (b.length < 3 ? 0 : (b[2] & 0xff) << 8);
		}
		catch (MemoryAccessException e) {
			return -1;
		}
	}

	/** The pages that some instruction names an address in. */
	private Set<Integer> namedPages() {
		Set<Integer> out = new HashSet<>();
		for (Instruction i : program.getListing().getInstructions(true)) {
			try {
				if (i.getLength() == 3) {
					int page = i.getByte(2) & 0xff;
					out.add(page);
					out.add(page + 1); // with an index
				}
			}
			catch (MemoryAccessException e) {
				out.add(0); // not an instruction that can be read: it names nothing
			}
		}
		return out;
	}

	/** {@return whether the program has the SPC700's sound chip} */
	boolean hasDsp() {
		return dsp >= 0;
	}

	/** Whether {@code addr} stands for a register of the sound chip. */
	boolean isDsp(int addr) {
		return dsp >= 0 && (addr >> 8 & 0xff) == dsp;
	}

	/** {@return {@code f} with the sound chip's registers in place of what stands for them} */
	Formula named(Formula f) {
		return dsp < 0 ? f : f.replace(p -> {
			if (p.op() == Formula.Op.CELL8 && isDsp(p.n())) {
				return Formula.of(Formula.Op.DSP, p.n() & 0xff);
			}
			Formula at = p.op() == Formula.Op.LOAD8 && p.x().op() == Formula.Op.ADD ? p.x() : null;
			return at != null && at.y().op() == Formula.Op.NUMBER && isDsp(at.y().n())
					? Formula.of(Formula.Op.DSP, Formula.plus(at.x(), at.y().n() & 0xff)) : p;
		});
	}

	/** {@return whether what a cell can hold is known, so that no other value is tried} */
	private boolean isGiven(int addr) {
		return chosenBy.contains(addr) || zeros.contains(addr);
	}

	/** Notes the cells that X comes from at the fetch, when the fetch sets X itself. */
	private void findChosenBy() {
		Run r = new Run(0);
		r.mode = new int[5];
		mode = r.mode;
		r.at = -STREAM;
		Set<Integer> read = new HashSet<>();
		Set<Integer> seen = new HashSet<>();
		for (int x = 1; x < 3; x++) {
			seen.add(xAtFetch(r, x, read));
		}
		if (seen.size() == 1) { // whatever X was before
			chosenBy.addAll(read);
		}
	}

	/** The index register when the opcode is loaded; {@code read} gets the cells it has read. */
	private int xAtFetch(Run r, int x, Set<Integer> read) {
		start(r);
		cpu.setX(x);
		int found = x;
		for (int n = 0; n < DISPATCH_STEPS; n++) {
			if (loads.contains(cpu.pc())) {
				found = cpu.x();
				break;
			}
			lastRead = -1;
			int op = romByte(cpu.pc());
			if (!step()) {
				break;
			}
			if (lastRead >= 0 && !stacking && cpu.access(op) == HandlerCpu.Access.NAMED) {
				read.add(lastRead);
			}
		}
		r.writes.clear();
		return found;
	}

	/** The cells that handlers load X from, when nothing but X is ever stored there. */
	private Set<Integer> savedIndex() {
		Set<Integer> loaded = new HashSet<>();
		Set<Integer> stored = new HashSet<>();
		Set<Address> code = new HashSet<>();
		interpreter.opcodes().forEach(o -> code.addAll(o.code()));
		for (Instruction i : program.getListing().getInstructions(true)) {
			int cell = operand(i);
			int op;
			try {
				op = i.getByte(0) & 0xff;
			}
			catch (MemoryAccessException e) {
				continue;
			}
			if (cpu.loadsX(op) && code.contains(i.getMinAddress())) {
				loaded.add(cell);
			}
			else if (cpu.storesX(op)) {
				stored.add(cell);
			}
		}
		loaded.retainAll(stored);
		AddressSpace space = program.getAddressFactory().getDefaultAddressSpace();
		loaded.removeIf(cell -> {
			for (Reference r : program.getReferenceManager()
					.getReferencesTo(space.getAddress(cell))) {
				Instruction i = program.getListing().getInstructionAt(r.getFromAddress());
				if (i != null && r.getReferenceType().isWrite() && !storesX(i)) {
					return true;
				}
			}
			return false;
		});
		return loaded;
	}

	private boolean storesX(Instruction i) {
		try {
			return cpu.storesX(i.getByte(0) & 0xff);
		}
		catch (MemoryAccessException e) {
			return false;
		}
	}

	private static int offset(Address a) {
		return (int) a.getOffset() & 0xffff;
	}

	/** {@return whether the interpreter can be run at all} */
	boolean usable() {
		return pages.size() >= 8;
	}

	/** {@return the bytes that lead to the handler of {@code opcode}} */
	List<Integer> bytesFor(BytecodeOpcode opcode) {
		int to = offset(opcode.handler());
		if (!interpreter.slots()) {
			return handlers[opcode.opcode()] == to ? List.of(opcode.opcode()) : List.of();
		}
		List<Integer> out = new ArrayList<>();
		for (int b = 0; b < 256; b++) {
			if (handlers[b] == to) {
				out.add(b);
			}
		}
		return out;
	}

	/**
	 * {@return the instructions of a handler that are not only reached by way of the
	 * interpreter's own work}
	 */
	Set<Address> ownCode(BytecodeOpcode opcode) {
		if (heads.isEmpty()) {
			return opcode.code();
		}
		Set<Address> found = new HashSet<>(List.of(opcode.handler()));
		Deque<Address> work = new ArrayDeque<>(found);
		while (!work.isEmpty()) {
			Address at = work.remove();
			Instruction i = program.getListing().getInstructionAt(at);
			if (i == null || heads.contains(offset(at))) {
				continue;
			}
			List<Address> next = new ArrayList<>(List.of(i.getFlows()));
			if (i.getFallThrough() != null) {
				next.add(i.getFallThrough());
			}
			for (Reference r : i.getReferencesFrom()) {
				if (r.getReferenceType().isFlow()) {
					next.add(r.getToAddress());
				}
			}
			next.stream().filter(opcode.code()::contains).filter(found::add).forEach(work::add);
		}
		found.retainAll(opcode.code());
		found.removeIf(a -> heads.contains(offset(a)));
		return found;
	}

	/** {@return the cells that hold the index register while a handler uses it} */
	Set<Integer> indexCells() {
		return savedIndex;
	}

	/** {@return whether the interpreter keeps the state of several streams, by the X register} */
	boolean isIndexed() {
		return indexed;
	}

	/**
	 * Runs the handler of an opcode.
	 *
	 * @param opcode the opcode
	 * @return the runs, dropped ones not included
	 */
	List<Run> runsOf(BytecodeOpcode opcode) {
		List<Integer> bytes = bytesFor(opcode);
		if (bytes.isEmpty()) {
			return List.of();
		}
		numbers.clear();
		own.clear();
		opcode.code().forEach(a -> own.add(offset(a)));
		fixedJumps.clear();
		pointers.clear();
		pointers.addAll(blocks);
		learning = true;
		// twice: what an indirect jump hides can use more pointers
		for (int pass = 0; pass < 2; pass++) {
			Map<Integer, Set<Integer>> jumps = new HashMap<>();
			for (int seed = 0; seed < PROBES; seed++) {
				run(seed, bytes, jumps);
			}
			jumps.forEach((pc, to) -> {
				if (to.size() == 1) {
					fixedJumps.add(pc);
				}
			});
		}
		learning = false;
		covered.clear();
		List<Run> all = new ArrayList<>();
		for (int seed = 0; seed < COUNT; seed++) {
			Run r = run(seed, bytes, new HashMap<>());
			all.add(seed % 4 == 3 ? again(r, bytes) : r);
		}
		all.removeIf(r -> r.crossed || r.end == End.LONG);
		return all;
	}

	/** {@return the bytes that the dispatch deals with itself: they come to no handler} */
	List<Integer> directBytes() {
		List<Integer> out = new ArrayList<>();
		for (int b = 0; b < 256; b++) {
			if (handlers[b] < 0) {
				out.add(b);
			}
		}
		return out;
	}

	/** Gets ready for {@link #direct}: finds the pointers that the code for {@code bytes} uses. */
	void learnDirect(List<Integer> bytes) {
		numbers.clear();
		own.clear();
		fixedJumps.clear();
		pointers.clear();
		pointers.addAll(blocks);
		learning = true;
		for (int pass = 0; pass < 2; pass++) {
			Map<Integer, Set<Integer>> jumps = new HashMap<>();
			for (int seed = 0; seed < 4 * PROBES; seed++) {
				run(seed, bytes, jumps);
			}
			jumps.forEach((pc, to) -> {
				if (to.size() == 1) {
					fixedJumps.add(pc);
				}
			});
		}
		learning = false;
		numbers.clear();
	}

	/**
	 * Runs the dispatch on a byte that comes to no handler. Runs with the same {@code seed} differ
	 * in that byte only.
	 */
	Run direct(int b, int seed) {
		return run(seed, List.of(b), new HashMap<>());
	}

	/**
	 * Runs code that is not in a handler, such as what the driver does at every tick.
	 *
	 * @param seed the junk depends on it
	 * @param pc where to start
	 * @param x the X register there
	 * @param y the Y register there, or -1 for junk
	 * @param given what some bytes of memory hold in place of junk
	 * @param steps the most instructions to run
	 * @return what it did until it returned, came to a fetch, or had run so many instructions
	 */
	Run from(int seed, int pc, int x, int y, Map<Integer, Integer> given, int steps) {
		patchedCells = given;
		Run r = prepare(seed, List.of(interpreter.opcodes().get(0).opcode()));
		patchedCells = Map.of();
		r.doubtful = true; // the other voices' fields have no store of their own
		r.x = x;
		cpu.setX(x);
		cpu.setPc(pc);
		if (y >= 0) {
			cpu.setY(y);
		}
		recording = true;
		r.end = End.LONG;
		for (int n = 0; n < steps; n++) {
			int op = romByte(cpu.pc());
			if (op < 0) {
				r.end = End.LOST;
				break;
			}
			if (cpu.isReturn(op) && cpu.s() >= STACK_TOP) {
				r.end = End.RETURN;
				break;
			}
			if (loads.contains(cpu.pc())) {
				r.end = End.NEXT;
				break;
			}
			if (!step()) {
				r.end = End.LOST;
				break;
			}
		}
		recording = false;
		return r;
	}

	/**
	 * Runs the handler with every value of every byte it has read.
	 *
	 * @param opcode the opcode
	 * @param base its runs so far
	 * @param cells the addresses that are cells
	 * @param untried gets the values with which every run takes too long
	 * @return the runs that count
	 */
	List<Run> everyValue(BytecodeOpcode opcode, List<Run> base, Set<Integer> cells,
			Map<Patch, BitSet> untried) {
		List<Integer> bytes = bytesFor(opcode);
		int reach = 0;
		int most = 0;
		Set<Integer> read = new TreeSet<>();
		for (Run r : base) {
			reach = Math.max(reach, r.reach);
			most = Math.max(most, farReads(r, cells).size());
			for (int a : r.reads) {
				if (cells.contains(a) && romByte(a) < 0 && !isGiven(a)) {
					read.add(a);
				}
			}
		}
		List<Run> out = new ArrayList<>();
		for (int v = 0; v < 0x100; v++) {
			for (int k = 1; k <= Math.min(reach, MAX_INPUTS); k++) {
				out.add(finished(v + k, bytes, new Patch(Input.OPERAND, k, v), cells, untried));
			}
			int n = 0;
			for (int c : read) {
				if (n++ < MAX_INPUTS) {
					out.add(finished(v + n, bytes, new Patch(Input.CELL, c, v), cells, untried));
				}
			}
			for (int j = 0; j < Math.min(most, MAX_INPUTS / 2); j++) {
				out.add(finished(v + j, bytes, new Patch(Input.FAR, j, v), cells, untried));
			}
		}
		out.removeIf(Objects::isNull);
		return out;
	}

	/** A run with {@code p} that counts, or null. */
	private Run finished(int seed, List<Integer> bytes, Patch p, Set<Integer> cells,
			Map<Patch, BitSet> untried) {
		boolean tooLong = false;
		BitSet before = untried.get(new Patch(p.input(), p.which(), 0));
		int tries = before != null && p.value() > 0 && before.get(p.value() - 1)
				? TRIES_AGAIN : TRIES;
		for (int n = 0; n < tries; n++) {
			Run r = given(seed + 1000 * n, bytes, p, cells);
			if (r == null) {
				return null;
			}
			if (!r.crossed && r.end != End.LONG) {
				return r;
			}
			tooLong |= !r.crossed;
			if (!tooLong && n == CROSSED_TRIES) {
				return null; // it points into the cells: that is no property of the handler
			}
		}
		if (tooLong) {
			untried.computeIfAbsent(new Patch(p.input(), p.which(), 0), k -> new BitSet())
					.set(p.value());
		}
		return null;
	}

	/**
	 * Runs that have the special byte of {@code odd} and are otherwise different.
	 *
	 * @param opcode the opcode
	 * @param odd a run with a patch
	 * @param cells the addresses that are cells
	 * @return the runs that count, {@code odd} included
	 */
	List<Run> like(BytecodeOpcode opcode, Run odd, Set<Integer> cells) {
		List<Integer> bytes = bytesFor(opcode);
		List<Run> out = new ArrayList<>(List.of(odd));
		for (int n = 1; n <= 4 * SIBLINGS && out.size() <= SIBLINGS; n++) {
			Run r = given(odd.seed + 1000 * n, bytes, odd.patch, cells);
			if (r != null && !r.crossed && r.end != End.LONG) {
				out.add(r);
			}
		}
		return out;
	}

	private List<Integer> farReads(Run r, Set<Integer> cells) {
		List<Integer> out = new ArrayList<>();
		for (int a : new TreeSet<>(r.reads)) {
			if (!cells.contains(a) && romByte(a) < 0) {
				out.add(a);
			}
		}
		return out;
	}

	private Run given(int seed, List<Integer> bytes, Patch p, Set<Integer> cells) {
		switch (p.input()) {
			case OPERAND -> patched = new int[] { p.which(), p.value() };
			case CELL -> patchedCells = Map.of(p.which(), p.value());
			case FAR -> {
				List<Integer> far = farReads(run(seed, bytes, new HashMap<>()), cells);
				if (far.size() <= p.which()) {
					return null;
				}
				patchedCells = Map.of(far.get(p.which()), p.value());
			}
		}
		Run r = run(seed, bytes, new HashMap<>());
		r.patch = p;
		patched = null;
		patchedCells = Map.of();
		return r;
	}

	// ---------------------------------------------------------------- one run

	/** The handler that byte {@code b} selects, or -1. */
	private int handlerOf(int b) {
		Set<Integer> known = new HashSet<>();
		interpreter.opcodes().forEach(o -> known.add(offset(o.handler())));
		run = prepare(0, List.of(b));
		for (int n = 0; n < DISPATCH_STEPS && !lost; n++) {
			if (n > 0 && known.contains(cpu.pc())) {
				return cpu.pc();
			}
			if (!step()) {
				return -1;
			}
		}
		return -1;
	}

	/** Does {@code r} again, with two bytes made equal or nearly so that it has compared. */
	private Run again(Run r, List<Integer> bytes) {
		if (r.compared.isEmpty()) {
			return r;
		}
		int[] c = r.compared.get((r.seed >> 4) % r.compared.size());
		int near = switch (r.seed >> 2 & 3) {
			case 0 -> 1;
			case 1 -> 0xff;
			default -> 0;
		};
		patched = null;
		for (int k = 1; k <= r.reach && patched == null; k++) {
			if (r.stream[k] == c[0] || r.stream[k] == c[1]) {
				patched = new int[] { k, (r.stream[k] == c[0] ? c[1] : c[0]) + near & 0xff };
			}
		}
		Map<Integer, Integer> given = Map.of();
		if (patched == null) {
			if (c[2] < 0 || romByte(c[2]) >= 0 || isGiven(c[2])) {
				return r;
			}
			given = Map.of(c[2], c[0] + near & 0xff);
		}
		patchedCells = given;
		Run second = run(r.seed, bytes, new HashMap<>());
		patched = null;
		patchedCells = Map.of();
		return second;
	}

	private Run prepare(int seed, List<Integer> bytes) {
		Random random = new Random(seed * 7919L + 17);
		Run r = new Run(seed);
		r.mode = new int[] { random.nextInt(8), random.nextInt(6), random.nextInt(0x10000),
			random.nextInt(0x100), random.nextInt(4) };
		mode = r.mode;
		// of four pages, the stream has the first, and may run into the second
		int page = usable() ? pages.get(4 * random.nextInt(pages.size() / 4)) : 2;
		int low = random.nextInt(4) == 0 ? 0xf8 + random.nextInt(8) : random.nextInt(0xd0);
		r.at = page << 8 | low;
		int index = interpreter.stream().index() < 0 ? 0 : random.nextInt(4) > 0
				? random.nextInt(SMALL_INDEX) : 0x80 - random.nextInt(8);
		r.base = r.at - index & 0xffff;
		r.x = indexed ? random.nextInt(0x40) : random.nextInt(0x100);
		for (int k = 1; k < STREAM; k++) {
			r.stream[k] = operand(random, k);
		}
		r.stream[0] = bytes.get(random.nextInt(bytes.size()));
		if (patched != null) {
			r.stream[patched[0]] = patched[1];
		}
		r.given = patchedCells;
		r.xAtFetch = chosenBy.isEmpty() ? r.x : xAtFetch(r, r.x, new HashSet<>());
		start(r);
		cpu.setA(random.nextInt(0x100));
		cpu.setX(r.x);
		cpu.setY(random.nextInt(0x100));
		cpu.setFlags(random.nextInt(4));
		place(r.at, index);
		r.position = position;
		return r;
	}

	private void start(Run r) {
		run = r;
		memory = r.writes;
		owners.clear();
		lost = false;
		recording = false;
		lastStream = -1;
		position = Set.of();
		cpu.setS(STACK_TOP);
		cpu.setPc(begin);
	}

	/** Puts the position in the cells it is kept in, {@code index} of it in the index. */
	private void place(int at, int index) {
		Map<Integer, Integer> cells = positionOf(run, at, index);
		position = new HashSet<>(cells.keySet());
		indexedPosition.clear();
		positions.get(List.of(at, index)).keySet().forEach(cell -> {
			if ((cell & StreamWalker.INDEXED) != 0 && (cell & StreamWalker.THROUGH) == 0) {
				indexedPosition.add((int) (cell & 0xffff) + run.xAtFetch);
			}
		});
		cells.forEach((addr, v) -> {
			if (addr < 0) {
				cpu.setY(v);
			}
			else {
				memory.put(addr, v);
			}
		});
	}

	/** The addresses the position is kept at, with its bytes; -1 stands for the Y register. */
	private Map<Integer, Integer> positionOf(Run r, int at, int index) {
		Map<Integer, Integer> out = new HashMap<>();
		positions.computeIfAbsent(List.of(at, index),
			k -> StreamWalker.positionAt(walker, interpreter, at, index))
				.forEach((cell, v) -> {
			if (cell == StreamWalker.register(walker.index)) {
				out.put(-1, v);
				return;
			}
			out.put(resolve(r, cell), v);
		});
		return out;
	}

	/** The address of a cell of the position in this run. */
	private static int resolve(Run r, long cell) {
		int addr = (int) (cell & 0xffff) + ((cell & StreamWalker.INDEXED) != 0 ? r.xAtFetch : 0);
		if ((cell & StreamWalker.THROUGH) != 0) {
			int field = (int) (cell >> StreamWalker.THROUGH_SHIFT & 0xff);
			addr = (r.before(addr) | r.before(addr + 1) << 8) + field;
		}
		return addr & 0xffff;
	}

	/** Where the stream goes on by what its cells hold now, or -1. */
	private int kept(Run r) {
		StreamWalker.Stream s = interpreter.stream();
		long y = StreamWalker.register(walker.index);
		if ((s.homeLo() & StreamWalker.REGISTER) != 0 || !s.stepped().isEmpty() ||
			(s.index() != y && s.index() >= 0 && (s.index() & StreamWalker.REGISTER) != 0)) {
			return -1;
		}
		int index = s.index() < 0 ? s.start() : s.index() == y ? cpu.y()
				: peek(resolve(r, s.index()));
		return (peek(resolve(r, s.homeLo())) | peek(resolve(r, s.homeHi())) << 8) + index &
			0xffff;
	}

	private Run run(int seed, List<Integer> bytes, Map<Integer, Set<Integer>> jumps) {
		Run r = prepare(seed, bytes);
		int handler = handlers[r.stream[0]];
		boolean inside = false;
		boolean loaded = false;
		Deque<int[]> calls = new ArrayDeque<>();
		r.end = End.LONG;
		recording = true;
		for (int n = 0; n < MAX_STEPS; n++) {
			int pc = cpu.pc();
			inside |= handler < 0 ? loaded : n > 0 && pc == handler;
			loaded |= loads.contains(pc);
			if (inside) {
				covered.add(pc);
				if (cpu.s() == STACK_TOP && (sites.contains(pc) || heads.contains(pc))) {
					r.end = End.NEXT;
					recording = false;
					r.next = nextFetch();
					if (r.next < 0 && !sites.contains(pc)) {
						r.next = kept(r); // the interpreter does something else first
					}
					return r;
				}
				if (cpu.s() == STACK_TOP && afterSites.contains(pc) && lastStream > r.at &&
					cpu.a() == r.stream[lastStream - r.at]) {
					r.end = End.NEXT; // the handler has fetched the next opcode itself
					covered.remove(pc);
					r.next = lastStream;
					return r;
				}
			}
			int op = romByte(pc);
			if (op < 0) {
				r.end = End.LOST;
				return r;
			}
			if (cpu.isCall(op)) {
				calls.push(new int[] { cpu.s(), pc + 3 - cpu.returnBias() });
			}
			if (cpu.isReturn(op)) {
				while (!calls.isEmpty() && cpu.s() > calls.peek()[0]) {
					calls.pop();
				}
				if (cpu.s() >= STACK_TOP) {
					r.end = End.RETURN;
					Integer at = home(r.at);
					r.next = at == null ? -1 : at;
					return r;
				}
				int to = stackWord();
				if (!calls.isEmpty() && calls.peek()[0] == cpu.s() + 2 &&
					calls.peek()[1] == to) {
					calls.pop();
				}
				else if (inside && !own.contains(to + cpu.returnBias() & 0xffff) &&
					leaves(pc, to + cpu.returnBias() & 0xffff, jumps)) {
					cpu.setS(cpu.s() + 2);
					if (!comesBack(r, to + cpu.returnBias() & 0xffff, calls)) {
						return r;
					}
					continue;
				}
			}
			if (inside && cpu.isIndirectJump(op)) {
				int low = cpu.jumpCell(romByte(pc + 1) | romByte(pc + 2) << 8);
				r.direct.add(low);
				int to = peek(low) | peek(low + 1) << 8;
				if (leaves(pc, to, jumps)) {
					owner = -1;
					stacking = false;
					note(low, false);
					note(low + 1, false);
					if (!comesBack(r, to, calls)) {
						return r;
					}
					continue;
				}
			}
			boolean number = cpu.comparesNumber(op);
			if (number) {
				numbers.add(romByte(pc + 1));
			}
			int register = cpu.comparedRegister(op);
			if (!step()) {
				r.end = End.LOST;
				return r;
			}
			if (inside && cpu.isBranch(op)) {
				r.branches.putIfAbsent(pc, cpu.pc() != (pc + cpu.length(op) & 0xffff));
			}
			if (inside && register >= 0) {
				r.compared.add(new int[] { register, number ? romByte(pc + 1) : peek(lastRead),
					number ? -1 : lastRead });
			}
		}
		return r;
	}

	private int stackWord() {
		return peek(0x100 | (cpu.s() + 1 & 0xff)) | peek(0x100 | (cpu.s() + 2 & 0xff)) << 8;
	}

	/** Whether the jump at {@code pc} leaves the interpreter. */
	private boolean leaves(int pc, int to, Map<Integer, Set<Integer>> jumps) {
		if (fixedJumps.contains(pc)) {
			return false;
		}
		jumps.computeIfAbsent(pc, p -> new HashSet<>()).add(to);
		return true;
	}

	/** A native routine returns at once, with junk in the registers. */
	private boolean comesBack(Run r, int to, Deque<int[]> calls) {
		if (r.target >= 0) {
			r.end = End.LOST; // it does this more than once
			return false;
		}
		r.target = to;
		if (calls.isEmpty() || cpu.s() + 2 != calls.peek()[0]) {
			r.end = End.JUMP;
			return false;
		}
		calls.pop();
		cpu.setPc(stackWord() + cpu.returnBias() & 0xffff);
		cpu.setS(cpu.s() + 2);
		cpu.setA(junk(0x10001));
		cpu.setX(junk(0x10002));
		cpu.setY(junk(0x10003));
		return true;
	}

	/** Goes on to the load of the next opcode, and says where it loads from. */
	private int nextFetch() {
		Map<Integer, Integer> kept = memory;
		memory = new HashMap<>(kept);
		int found = -1;
		for (int n = 0; n < DISPATCH_STEPS; n++) {
			int pc = cpu.pc();
			if (!step()) {
				break;
			}
			if (loads.contains(pc)) {
				found = lastRead;
				break;
			}
		}
		memory = kept;
		return found;
	}

	private boolean step() {
		int op = romByte(cpu.pc());
		if (op < 0) {
			return false;
		}
		HandlerCpu.Access access = cpu.access(op);
		boolean indirect = access == HandlerCpu.Access.POINTER;
		stacking = access == HandlerCpu.Access.STACK;
		codeAt = cpu.pc();
		codeSize = Math.max(1, cpu.length(op));
		pointerLeft = indirect ? 2 : 0;
		owner = indirect ? cpu.pointerCell(op, romByte(cpu.pc() + 1))
				: access == HandlerCpu.Access.NAMED ? -1 : -2;
		return cpu.step() && !lost;
	}

	// ---------------------------------------------------------------- several commands

	/**
	 * Runs a script.
	 *
	 * @param script the bytes, by address
	 * @param start where it starts; memory holds 0 otherwise, except for pointers
	 * @param max how many commands to run
	 * @return the address of each command that was begun
	 */
	List<Integer> play(Map<Integer, Integer> script, int start, int max) {
		pointers.clear();
		pointers.addAll(blocks);
		Run r = new Run(0);
		r.mode = new int[] { -1, 0, 0, 0, 0 };
		mode = r.mode;
		r.at = -STREAM;
		r.base = r.at;
		r.x = 0;
		start(r);
		memory.putAll(script);
		cpu.setA(0);
		cpu.setX(0);
		cpu.setY(0);
		cpu.setFlags(0);
		place(start, 0);
		List<Integer> out = new ArrayList<>();
		int limit = max * DISPATCH_STEPS;
		boolean next = false;
		for (int n = 0; n < limit; n++) {
			int pc = cpu.pc();
			next |= cpu.s() == STACK_TOP && sites.contains(pc);
			if (cpu.s() >= STACK_TOP && cpu.isReturn(romByte(pc))) {
				Integer at = home(start);
				if (at == null || at == 0) {
					return out;
				}
				start(r); // the caller calls again when the stream's time has come
				cpu.setX(0);
				place(at, 0);
				continue;
			}
			if (!step()) {
				return out;
			}
			if (next && loads.contains(pc)) {
				next = false;
				out.add(lastRead);
				if (out.size() > max) {
					return out;
				}
			}
		}
		return out;
	}

	/** The position in its home, 0 when the stream has ended, or null when it is not known. */
	private Integer home(int like) {
		Map<Integer, Integer> cells = positionOf(run, like, 0);
		StreamWalker.Stream s = interpreter.stream();
		if (s.index() >= 0 || (s.homeLo() & StreamWalker.REGISTER) != 0) {
			return null;
		}
		int lo = -1;
		for (int addr : new TreeSet<>(cells.keySet())) {
			if (addr >= 0 && cells.containsKey(addr + 1)) {
				lo = addr;
				break;
			}
		}
		if (lo < 0) {
			return null;
		}
		int at = peek(lo) | peek(lo + 1) << 8;
		return at < 0x200 ? Integer.valueOf(0) : Integer.valueOf(at + s.start());
	}

	/** {@return a page for a script: the program loads nothing there or in the next} */
	int scriptPage() {
		return pages.get(4);
	}

	// ---------------------------------------------------------------- memory

	/** {@return the loaded byte at {@code addr}, or -1 when there is none that cannot change} */
	int loadedByte(int addr) {
		return romByte(addr & 0xffff);
	}

	/** {@return the same for a word, low byte first} */
	int loadedWord(int addr) {
		int low = loadedByte(addr);
		int high = loadedByte(addr + 1);
		return low < 0 || high < 0 ? -1 : low | high << 8;
	}

	/** {@return whether the program loads a byte at {@code addr} that cannot change} */
	boolean isLoaded(int addr) {
		return romByte(addr) >= 0;
	}

	private int[] romPage(int page) {
		if (rom[page] == null) {
			rom[page] = load(page);
		}
		return rom[page];
	}

	/** {@return whether {@code addr} is in memory that the program can change} */
	boolean isWritable(int addr) {
		return writable.computeIfAbsent(addr >> 8 & 0xff, page -> {
			Address at = view.locate(page << 8);
			MemoryBlock block = at == null ? null : program.getMemory().getBlock(at);
			return block == null || block.isWrite();
		});
	}

	private int[] load(int page) {
		Address at = view.locate(page << 8);
		MemoryBlock block = at == null ? null : program.getMemory().getBlock(at);
		if (block == null || !block.isInitialized() || block.isVolatile() ||
			!walker.fixed.anyIn(at, 0x100)) {
			return new int[0];
		}
		byte[] bytes = new byte[0x100];
		int[] out = new int[0x100];
		try {
			int n = program.getMemory().getBytes(at, bytes);
			for (int i = 0; i < 0x100; i++) {
				out[i] = i < n && walker.fixed.contains(at.add(i)) ? bytes[i] & 0xff : -1;
			}
		}
		catch (MemoryAccessException e) {
			return new int[0];
		}
		return out;
	}

	/** A loaded byte, or -1: code is never taken from junk. */
	private int romByte(int addr) {
		int[] page = romPage(addr >> 8 & 0xff);
		return page.length == 0 ? -1 : page[addr & 0xff];
	}

	private int initial(Run r, int addr) {
		int k = addr - r.at;
		if (k >= 0 && k < STREAM) {
			return r.stream[k];
		}
		Integer given = r.given.get(addr);
		if (given != null && r.doubtful) {
			return given;
		}
		int loaded = r.doubtful && isWritable(addr) ? -1 : romByte(addr);
		if (loaded >= 0) {
			return loaded;
		}
		if (given != null) {
			return given;
		}
		if (savedIndex.contains(addr)) {
			return r.x;
		}
		if (zeros.contains(addr)) {
			return 0;
		}
		run = r;
		mode = r.mode;
		if (chosenBy.contains(addr)) {
			return Math.floorMod(hash(addr), STREAMS);
		}
		return junk(addr);
	}

	private int hash(int a) {
		int h = (a * 0x9E3779B1 ^ (run.seed + 1) * 0x85EBCA6B) * 0xC2B2AE35;
		return h ^ h >>> 15;
	}

	/** What an unknown byte holds in this run. */
	private int junk(int a) {
		if (mode[0] < 0) {
			return pointerByte(a, 0);
		}
		if (mode[4] != 0) {
			int p = pointerByte(a, -1);
			if (p >= 0) {
				return p;
			}
		}
		int h = hash(a);
		boolean odd = (a & 1) == (mode[3] & 1);
		return switch (mode[0]) {
			case 0, 1, 2 -> h & 0xff;
			case 3 -> odd ? mode[2] >> 8 : mode[2] & 0xff; // all words are equal
			case 4 -> odd ? mode[2] >> 8 : h & 0xff; // the high bytes are
			case 5 -> odd ? 0 : Math.floorMod(h, 4);
			case 6 -> odd ? 0 : Math.floorMod(h, 24);
			default -> {
				int edge = EDGES[Math.floorMod(hash(a + (odd ? 0 : 1)), EDGES.length)];
				yield odd ? edge >> 8 : edge & 0xff;
			}
		};
	}

	/** A byte of a pointer to memory of its own, or {@code other} when {@code a} is in none. */
	private int pointerByte(int a, int other) {
		if (pointers.contains(a - 1)) {
			return usable() ? pages.get(4 * Math.floorMod(hash(a), pages.size() / 4) + 2) : 3;
		}
		return pointers.contains(a) ? hash(a) & 0xff : other;
	}

	private int operand(Random random, int k) {
		int any = random.nextInt(0x100);
		boolean odd = (k & 1) == 1;
		List<Integer> near = List.copyOf(numbers);
		return switch (mode[1]) {
			case 0, 1 -> any;
			case 2 -> any % 4;
			case 3 -> k > 1 && !odd ? 0 : any % 24; // a small word
			case 4 -> odd ? mode[2] & 0xff : mode[2] >> 8;
			default -> near.isEmpty() ? any
					: near.get(any % near.size()) + random.nextInt(3) - 1 & 0xff;
		};
	}

	private int peek(int addr) {
		return memory.containsKey(addr) && view.isMultiplier(addr)
				? view.product(addr, this::stored) : stored(addr);
	}

	private int stored(int addr) {
		Integer v = memory.get(addr & 0xffff);
		return v != null ? v : initial(run, addr & 0xffff);
	}

	/** Notes that the run reads or writes data at {@code addr}. */
	private void note(int addr, boolean write) {
		if (!recording || stacking) {
			return;
		}
		int k = addr - run.at;
		if (k >= 0 && k < STREAM) {
			run.crossed |= write;
			run.reach = Math.max(run.reach, k);
			lastStream = addr;
			return;
		}
		run.crossed |= owner >= 0 &&
			(addr < 0x200 || (position.contains(addr) && !blocks.contains(owner)));
		// no real index puts the position into a cell with a name of its own
		run.crossed |= owner == -1 && indexedPosition.contains(addr);
		if (position.contains(addr) || (!write && savedIndex.contains(addr))) {
			return;
		}
		if (!write) {
			(run.writes.containsKey(addr) ? run.reread : run.reads).add(addr);
		}
		if (owner == -1) {
			run.direct.add(addr);
		}
		if (owner != -2) {
			Integer old = owners.put(addr, owner);
			run.crossed |= old != null && old != owner && (write || run.writes.containsKey(addr));
		}
	}

	@Override
	public int read(int addr) {
		if (addr >= codeAt && addr < codeAt + codeSize) {
			int b = romByte(addr);
			lost |= b < 0;
			return Math.max(b, 0);
		}
		if (pointerLeft > 0) {
			pointerLeft--;
			if (recording && !position.contains(addr)) {
				run.direct.add(addr);
				if (!run.writes.containsKey(addr)) {
					run.reads.add(addr);
					if (pointerLeft == 1 && learning) {
						pointers.add(addr);
					}
				}
				else {
					run.reread.add(addr);
				}
			}
			return peek(addr);
		}
		int at = register(addr);
		lastRead = at;
		note(at, false);
		if (recording && !stacking && !position.contains(at) &&
			(at < run.at || at >= run.at + STREAM)) {
			run.readAt.putIfAbsent(codeAt, at);
		}
		return peek(at);
	}

	/** The byte that stands for the sound chip's register when {@code addr} is the way to it. */
	private int register(int addr) {
		if (dsp < 0 || addr != DSP_DATA || stacking || owner != -1) {
			return addr;
		}
		owner = -2; // which register it is differs from run to run
		return dsp << 8 | peek(DSP_ADDRESS);
	}

	@Override
	public void write(int address, int value) {
		int addr = register(address);
		if (view.switchedBy(addr, value)) {
			view.reset(interpreter.jump(), interpreter.stream().fetch(), interpreter.table());
			lost = true;
			run.crossed |= owner >= 0;
			return;
		}
		if (!stacking) {
			note(addr, true);
			if (recording) {
				run.first.putIfAbsent(addr, value);
			}
			if (!recording || run.at < 0 || addr < run.at || addr >= run.at + STREAM) {
				memory.put(addr, value);
			}
			return;
		}
		memory.put(addr, value);
	}
}
