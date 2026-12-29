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
import java.util.Arrays;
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
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

import retromachines.banking.BankContext;
import retromachines.banking.BankState;
import retromachines.cpu.Nmos6502;
import retromachines.dispatch.BytecodeOpcode.Effect;
import retromachines.dispatch.BytecodeStreams.Command;
import retromachines.dispatch.InterpreterDetector.Interpreter;

/**
 * Finds the native calls in a stream that switch a bank and jump into it (bead grm-m36q.11).
 * Romance of the Three Kingdoms II, bank 31 {@code E031}: {@code 8E E0 00}, {@code 62}, {@code 62},
 * {@code E9 E6 EE 06} pushes bank E0, window 2 and system call 2, and calls the routine that makes
 * system calls. That one puts the bank in the window and jumps to its first byte, {@code A000}.
 *
 * <p><b>Method.</b> What a command pushes only its handler knows, so the interpreter itself is
 * run, on the commands before the call and then the call, until it executes code in a bank that the
 * run has switched in. Each way to the call is run by itself, as two branches of a script can push
 * different banks. It is followed back to a command that has several ways on, that calls, or that
 * cannot be run.
 *
 * <p><b>What is not known.</b> RAM and registers hold junk at the start, and each call is run
 * several times with different junk. A target counts only if no run that gets anywhere does
 * something else: then nothing unknown has decided it. A run is given up, and says nothing, when
 * it reads a banked window whose bank is not known, or writes to ROM: junk has led it astray.
 *
 * <p>Only boards whose bank registers take a whole number in one write are covered
 * ({@link BankContext#afterWrite}).
 */
final class BytecodeFarCalls implements Nmos6502.Bus {

	private static final int MAX_BEFORE = 16;
	private static final int MAX_LINES = 16;
	private static final int MAX_STEPS = 10_000;
	private static final int RUNS = 6;
	/** So many runs must agree; the others can have lost their way. */
	private static final int MIN_AGREE = 3;
	private static final int STACK_TOP = 0xe0;
	private static final int PAGE = 0x100;

	/** How a run ended, when it did not end in another bank. */
	private enum End {
		/** The call came back, or did not within the budget. */
		NOTHING,
		/** The run needed a byte nobody knows. */
		LOST
	}

	private final Program program;
	private final Memory memory;
	private final Interpreter interpreter;
	private final BytecodeStreams streams;
	private final StreamWalker.Cpu walker;
	private final BankContext banks;
	private final Set<Integer> fetches = new HashSet<>();
	/** The commands that only go on at an address, by that address. */
	private final Map<Address, List<Command>> gotos = new HashMap<>();
	/** The addresses where a stream starts, or a command with several ways on can go. */
	private final Set<Address> open = new HashSet<>();

	// one run
	private final Nmos6502 cpu = new Nmos6502(this, true);
	private final int[] ram = new int[0x10000];
	/** The run that last wrote each byte of {@link #ram}: any other byte is junk. */
	private final int[] written = new int[0x10000];
	private int number;
	/** Where each page is, under the banks of the moment; found when first used. */
	private final Address[] pages = new Address[PAGE];
	private final boolean[] looked = new boolean[PAGE];
	private int junk;
	private Address stream;
	private BankState state;
	private boolean lost;
	/** How many commands it has begun. */
	private int fetched;

	private BytecodeFarCalls(Program program, Interpreter interpreter, BytecodeStreams streams,
			BankContext banks) {
		this.program = program;
		this.interpreter = interpreter;
		this.streams = streams;
		this.banks = banks;
		memory = program.getMemory();
		walker = new StreamWalker.Cpu(program);
		interpreter.sites().forEach(a -> fetches.add((int) a.getOffset()));
		fetches.add((int) StreamWalker.beginOf(interpreter).getOffset());
		open.addAll(streams.starts.keySet());
		for (Command c : streams.commands.values()) {
			if (c.last() && c.jumps().size() == 1 && !isNative(c)) {
				gotos.computeIfAbsent(c.jumps().get(0), a -> new ArrayList<>()).add(c);
			}
			else {
				open.addAll(c.jumps());
			}
		}
	}

	/**
	 * Finds the calls into other banks.
	 *
	 * @param program the program
	 * @param interpreter the interpreter
	 * @param streams its streams, already followed
	 * @param commands the commands to look at
	 * @param monitor checked for each call
	 * @return the addresses each such command jumps to
	 * @throws CancelledException if the monitor is cancelled
	 */
	static SortedMap<Address, SortedSet<Address>> find(Program program, Interpreter interpreter,
			BytecodeStreams streams, Collection<Command> commands, TaskMonitor monitor)
			throws CancelledException {
		SortedMap<Address, SortedSet<Address>> found = new TreeMap<>();
		BankContext banks = BankContext.forProgram(program);
		if (banks == null) {
			return found;
		}
		BytecodeFarCalls calls = new BytecodeFarCalls(program, interpreter, streams, banks);
		for (Command c : commands) {
			monitor.checkCancelled();
			if (isNative(c)) {
				SortedSet<Address> to = calls.targetsOf(c);
				if (!to.isEmpty()) {
					found.put(c.at(), to);
				}
			}
		}
		return found;
	}

	private static boolean isNative(Command c) {
		return c.opcode() != null && c.opcode().effects().contains(Effect.NATIVE);
	}

	/**
	 * The commands that run right before {@code call}, and the call: one line for each way there.
	 * Two branches that end in a goto to the call, or just before it, can push different things.
	 */
	private List<List<Command>> linesTo(Command call) {
		List<List<Command>> done = new ArrayList<>();
		Deque<List<Command>> work = new ArrayDeque<>();
		work.add(List.of(call));
		while (!work.isEmpty()) {
			List<Command> line = work.remove();
			Address at = line.get(0).at();
			List<Command> before = new ArrayList<>(gotos.getOrDefault(at, List.of()));
			Command above = above(at);
			if (above != null) {
				before.add(above);
			}
			if (line.size() > MAX_BEFORE || before.isEmpty() || open.contains(at) ||
				work.size() + done.size() + before.size() > MAX_LINES) {
				done.add(line);
				continue;
			}
			for (Command c : before) {
				List<Command> longer = new ArrayList<>(line);
				longer.add(0, c);
				work.add(longer);
			}
		}
		return done;
	}

	/** The command that ends at {@code at}, if it can only go on there. */
	private Command above(Address at) {
		SortedMap<Address, Command> before = streams.commands.headMap(at);
		Command c = before.isEmpty() ? null : before.get(before.lastKey());
		return c == null || !c.at().hasSameAddressSpace(at) ||
			at.subtract(c.at()) != c.length() || c.last() || !c.jumps().isEmpty() || isNative(c)
					? null
					: c;
	}

	private SortedSet<Address> targetsOf(Command call) {
		SortedSet<Address> found = new TreeSet<>();
		for (List<Command> line : linesTo(call)) {
			Address to = targetOf(line);
			if (to != null) {
				found.add(to);
			}
		}
		return found;
	}

	/** Where the last command of {@code line} jumps, if nothing unknown decides it. */
	private Address targetOf(List<Command> path) {
		List<Command> line = path;
		while (true) {
			Address found = null;
			int agree = 0;
			int stuck = 0;
			for (junk = 0; junk < RUNS; junk++) {
				Object end = run(line.get(0).at(), line.size());
				if (end == End.NOTHING || (found != null && end instanceof Address &&
					!found.equals(end))) {
					return null;
				}
				if (end instanceof Address to) {
					found = to;
					agree++;
				}
				else if (fetched < line.size()) {
					stuck = Math.max(stuck, fetched);
				}
			}
			if (agree >= MIN_AGREE) {
				return found;
			}
			if (stuck == 0) {
				return null;
			}
			// a command before the call needs what nobody knows: begin after it
			line = line.subList(stuck, line.size());
		}
	}

	/**
	 * Runs {@code count} commands from {@code at}.
	 *
	 * @return the address in another bank that the last of them jumps to, or an {@link End}
	 */
	private Object run(Address at, int count) {
		Map<Long, Integer> cells = StreamWalker.cellsAt(walker, interpreter, at);
		if (cells == null) {
			return End.LOST;
		}
		number++;
		stream = at;
		state = banks.fixedState();
		Arrays.fill(looked, false);
		lost = false;
		cpu.setA(junkAt(0x10001));
		cpu.setX(junkAt(0x10002));
		cpu.setY(junkAt(0x10003));
		cpu.setS(STACK_TOP);
		cells.forEach((cell, value) -> {
			if (cell == StreamWalker.register(walker.index)) {
				cpu.setY(value);
			}
			else {
				poke((int) (cell & 0xffff), value);
			}
		});
		cpu.setPc((int) StreamWalker.beginOf(interpreter).getOffset());
		fetched = 0;
		MemoryBlock from = null;
		for (int n = 0; n < MAX_STEPS; n++) {
			int pc = cpu.pc();
			if (fetches.contains(pc) && ++fetched > count) {
				return End.NOTHING;
			}
			Address here = locate(pc);
			MemoryBlock block = here == null ? null : memory.getBlock(here);
			if (block == null) {
				return End.LOST;
			}
			if (fetched == count && from != null && !block.equals(from) &&
				banks.resolveFixed(here) == null && here.equals(banks.resolveUnder(state, here))) {
				return here;
			}
			from = block;
			if (!cpu.step() || lost) {
				return End.LOST;
			}
		}
		return fetched < count ? End.LOST : End.NOTHING;
	}

	/**
	 * What an unknown byte holds in this run. Two bytes side by side may be a pointer, which should
	 * lead to RAM: so the high bytes are 2 to 7, at odd addresses in half of the runs and at even
	 * ones in the others, and the rest is anything.
	 */
	private int junkAt(int a) {
		int h = (a * 0x9E3779B1 ^ (junk + 1) * 0x85EBCA6B) * 0xC2B2AE35;
		h ^= h >>> 15;
		return (a & 1) == (junk & 1) ? 2 + Math.floorMod(h, 6) : h & 0xff;
	}

	// ---------------------------------------------------------------- memory

	/** The loaded byte the processor sees at {@code offset}, or null if its bank is not known. */
	private Address locate(int offset) {
		int page = offset >> 8;
		if (!looked[page]) {
			looked[page] = true;
			pages[page] = find(page << 8);
		}
		return pages[page] == null ? null : pages[page].add(offset & 0xff);
	}

	private Address find(int offset) {
		Address base = program.getAddressFactory().getDefaultAddressSpace().getAddress(offset);
		Address banked = banks.resolveUnder(state, base);
		if (banked != null) {
			return banked;
		}
		// while a stream runs, its bank and the interpreter's are mapped
		for (Address known : new Address[] { stream, interpreter.jump() }) {
			Address at = StreamWalker.in(known.getAddressSpace(), offset);
			MemoryBlock block = memory.getBlock(known);
			if (at != null && block != null && block.contains(at)) {
				return at;
			}
		}
		MemoryBlock block = memory.getBlock(base);
		return block == null || SplitDispatchTableAnalyzer.isBanked(program, block) ? null : base;
	}

	private int peek(int addr) {
		return written[addr] == number ? ram[addr] : junkAt(addr);
	}

	private void poke(int addr, int value) {
		ram[addr] = value;
		written[addr] = number;
	}

	@Override
	public int read(int addr) {
		Address at = locate(addr);
		if (at == null) { // no memory there, or a window whose bank is not known
			lost |= memory.getBlock(program.getAddressFactory().getDefaultAddressSpace()
					.getAddress(addr)) != null;
			return peek(addr);
		}
		MemoryBlock block = memory.getBlock(at);
		if (block == null || !block.isInitialized() || block.isWrite() || block.isVolatile()) {
			return peek(addr);
		}
		try {
			return memory.getByte(at) & 0xff;
		}
		catch (MemoryAccessException e) {
			lost = true;
			return 0;
		}
	}

	@Override
	public void write(int addr, int value) {
		BankState after = banks.afterWrite(state, addr, value);
		if (after != null) {
			state = after;
			Arrays.fill(looked, false);
			return;
		}
		Address at = locate(addr);
		MemoryBlock block = at == null ? null : memory.getBlock(at);
		lost |= block != null && block.isInitialized() && !block.isWrite() && !block.isVolatile();
		poke(addr, value);
	}
}
