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
 * <p><b>Longer ways.</b> When the call switches a bank and unknown memory decides where it goes,
 * the bank can be an argument or a local of the routine (grm-m36q.15): bank 24 {@code 8003} there is
 * "call the first routine of this bank". The way is then followed further back, past branches and
 * from the start of a stream to the commands that call it, until it settles the target. On such a
 * way a branch goes where the way goes, whatever its condition; a call has to arrive by itself.
 * The search is bounded, so there can be targets that it does not find.
 *
 * <p><b>What is not known.</b> RAM and registers hold junk at the start, and each call is run
 * several times with different junk. A target counts only if no run that gets anywhere does
 * something else: then nothing unknown has decided it. A run is given up, and says nothing, when
 * it reads a banked window whose bank is not known, or writes to ROM: junk has led it astray.
 *
 * <p><b>Switching only.</b> System call 3 of that game puts a bank in a window and comes back, and
 * the stream then calls into that window. For such a command {@link Switch} tells what it changes.
 *
 * <p>Only boards whose bank registers take a whole number in one write are covered
 * ({@link BankContext#afterWrite}).
 */
final class BytecodeFarCalls implements Nmos6502.Bus {

	private static final int MAX_BEFORE = 16;
	private static final int MAX_LINES = 16;
	/** How long a way past branches and callers may be, and how many are tried for one call. */
	private static final int MAX_WAY = 48;
	private static final int MAX_WAYS = 64;
	private static final int MAX_STEPS = 10_000;
	private static final int RUNS = 6;
	/** So many runs must agree; the others can have lost their way. */
	private static final int MIN_AGREE = 3;
	private static final int STACK_TOP = 0xe0;

	/**
	 * What a native call does to the banks.
	 *
	 * @param touched the bits it sets
	 * @param after the ones of them whose value is known
	 */
	record Switch(int touched, BankState after) {

		/** {@return what can be said when it is either this or {@code other}} */
		Switch or(Switch other) {
			return other == null ? this
					: new Switch(touched | other.touched, BankState.merge(after, other.after));
		}
	}

	/**
	 * What the runs have shown.
	 *
	 * @param targets for each command that jumps into a bank, the addresses, each with the banks
	 *            that are switched in on the way there
	 * @param switches what the commands do to the banks that switch and come back
	 * @param undecided the commands that switch a bank and for which some way is not settled:
	 *            more callers can tell more
	 */
	record Found(SortedMap<Address, SortedMap<Address, Switch>> targets,
			Map<Address, Switch> switches, Set<Address> undecided) {}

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
	private final BankedView view;
	private final Set<Integer> fetches = new HashSet<>();
	/** The commands that only go on at an address, by that address. */
	private final Map<Address, List<Command>> gotos = new HashMap<>();
	/** The addresses where a stream starts, or a command with several ways on can go. */
	private final Set<Address> open = new HashSet<>();
	/** The commands from which a stream can go on at an address, by that address. */
	private final Map<Address, List<Command>> jumpers = new HashMap<>();
	/** The commands that call the routine of a stream, by the start of the stream. */
	private final Map<Address, List<Command>> callers = new HashMap<>();

	// one run
	private final Nmos6502 cpu = new Nmos6502(this, true);
	private final int[] ram = new int[0x10000];
	/** The run that last wrote each byte of {@link #ram}: any other byte is junk. */
	private final int[] written = new int[0x10000];
	private int number;
	private int junk;
	private boolean lost;
	/** How many commands it has begun. */
	private int fetched;
	/** What the runs of one line did to the banks, or null: nothing. */
	private Switch switched;
	/** Whether a run of one line got to the call and switched a bank there. */
	private boolean reached;
	/** Whether a run of one line jumped into another bank. */
	private boolean jumped;

	private BytecodeFarCalls(Program program, Interpreter interpreter, BytecodeStreams streams,
			BankContext banks) {
		this.program = program;
		this.interpreter = interpreter;
		this.streams = streams;
		this.banks = banks;
		memory = program.getMemory();
		view = new BankedView(program, banks);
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
			if (!isNative(c)) {
				c.jumps().forEach(to -> jumpers.computeIfAbsent(to, a -> new ArrayList<>()).add(c));
			}
			for (Address start : streams.startsCalledBy(c)) {
				callers.computeIfAbsent(start, a -> new ArrayList<>()).add(c);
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
	 * @return what they do
	 * @throws CancelledException if the monitor is cancelled
	 */
	static Found find(Program program, Interpreter interpreter,
			BytecodeStreams streams, Collection<Command> commands, TaskMonitor monitor)
			throws CancelledException {
		Found found = new Found(new TreeMap<>(), new HashMap<>(), new TreeSet<>());
		BankContext banks = BankContext.forProgram(program);
		if (banks == null) {
			return found;
		}
		BytecodeFarCalls calls = new BytecodeFarCalls(program, interpreter, streams, banks);
		for (Command c : commands) {
			monitor.checkCancelled();
			if (isNative(c)) {
				calls.run(c, found);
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
		Command c = endingAt(at);
		return c == null || !c.jumps().isEmpty() ? null : c;
	}

	/** The command that ends at {@code at}, if it can go on there and is no native call. */
	private Command endingAt(Address at) {
		SortedMap<Address, Command> before = streams.commands.headMap(at);
		Command c = before.isEmpty() ? null : before.get(before.lastKey());
		return c == null || !c.at().hasSameAddressSpace(at) ||
			at.subtract(c.at()) != c.length() || c.last() || isNative(c) ? null : c;
	}

	/** The commands that can run right before {@code at}, those that call it among them. */
	private List<Command> before(Address at) {
		List<Command> before = new ArrayList<>(jumpers.getOrDefault(at, List.of()));
		Command above = endingAt(at);
		if (above != null) {
			before.add(above);
		}
		before.addAll(callers.getOrDefault(at, List.of()));
		return before;
	}

	/**
	 * Follows a way to a call further back, until each way there settles the target. The shortest
	 * way from each command is tried, no other.
	 *
	 * @return whether some way that was tried settles nothing
	 */
	private boolean goBack(List<Command> line, Found found) {
		Address call = line.get(line.size() - 1).at();
		Set<Address> seen = new HashSet<>();
		line.forEach(c -> seen.add(c.at()));
		Deque<List<Command>> work = new ArrayDeque<>();
		work.add(line);
		int tried = 0;
		boolean unsettled = false;
		while (!work.isEmpty()) {
			List<Command> way = work.remove();
			List<Command> before = before(way.get(0).at());
			unsettled |= before.isEmpty() || way.size() >= MAX_WAY || tried >= MAX_WAYS;
			for (Command c : before) {
				if (way.size() >= MAX_WAY || tried >= MAX_WAYS || !seen.add(c.at())) {
					continue;
				}
				tried++;
				List<Command> longer = new ArrayList<>(way);
				longer.add(0, c);
				Address to = targetOf(longer);
				if (to == null) {
					work.add(longer);
				}
				else {
					found.targets.computeIfAbsent(call, a -> new TreeMap<>())
							.merge(to, switched, Switch::or);
				}
			}
		}
		return unsettled;
	}

	private void run(Command call, Found found) {
		for (List<Command> line : linesTo(call)) {
			Address to = targetOf(line);
			if (to != null) {
				found.targets.computeIfAbsent(call.at(), a -> new TreeMap<>())
						.merge(to, switched, Switch::or);
				continue;
			}
			// one that comes back with a bank switched is no call, unless other runs went there
			boolean search = switched == null ? reached : jumped;
			if (switched != null) {
				found.switches.merge(call.at(), switched, Switch::or);
			}
			if (search && goBack(line, found)) {
				found.undecided.add(call.at());
			}
		}
	}

	/**
	 * Where the last command of {@code line} jumps, if nothing unknown decides it. Otherwise null,
	 * and {@link #switched} tells what the command does to the banks before it comes back.
	 */
	private Address targetOf(List<Command> path) {
		List<Command> line = path;
		while (true) {
			Address found = null;
			int agree = 0;
			int stuck = 0;
			boolean back = false;
			switched = null;
			reached = false;
			jumped = false;
			for (junk = 0; junk < RUNS; junk++) {
				Object end = run(line);
				jumped |= end instanceof Address;
				reached |= fetched >= line.size() && !view.state().equals(banks.fixedState());
				if (end == End.NOTHING && switched != null) {
					back = true; // the other runs tell whether it is always the same bank
					continue;
				}
				if (end == End.NOTHING || (found != null && end instanceof Address &&
					!found.equals(end))) {
					switched = null;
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
			if (back) {
				return null;
			}
			if (agree >= MIN_AGREE) {
				return found;
			}
			switched = null;
			if (stuck == 0) {
				return null;
			}
			// a command before the call needs what nobody knows: begin after it
			line = line.subList(stuck, line.size());
		}
	}

	/**
	 * Runs the commands of {@code line}.
	 *
	 * @return the address in another bank that the last of them jumps to, or an {@link End}
	 */
	private Object run(List<Command> line) {
		int count = line.size();
		Address at = line.get(0).at();
		Map<Long, Integer> cells = StreamWalker.cellsAt(walker, interpreter, at);
		if (cells == null) {
			return End.LOST;
		}
		number++;
		// while a stream runs, its bank and the interpreter's are mapped
		view.reset(at, interpreter.jump(), line.get(count - 1).at());
		lost = false;
		cpu.setA(junkAt(0x10001));
		cpu.setX(junkAt(0x10002));
		cpu.setY(junkAt(0x10003));
		cpu.setS(STACK_TOP);
		place(cells);
		cpu.setPc((int) StreamWalker.beginOf(interpreter).getOffset());
		fetched = 0;
		MemoryBlock from = null;
		for (int n = 0; n < MAX_STEPS; n++) {
			int pc = cpu.pc();
			if (fetches.contains(pc) && ++fetched > count) {
				noteSwitch(isAfter(line.get(count - 1)));
				return End.NOTHING;
			}
			if (fetches.contains(pc) && fetched > 1 && !isAt(line.get(fetched - 1).at())) {
				Command last = line.get(fetched - 2);
				Address next = line.get(fetched - 1).at();
				if (isNative(last) || !(last.jumps().contains(next) || endsAt(last, next))) {
					return End.LOST;
				}
				place(StreamWalker.cellsAt(walker, interpreter, next));
			}
			Address here = view.locate(pc);
			MemoryBlock block = here == null ? null : memory.getBlock(here);
			if (block == null || (written[pc] != number && isRam(block))) {
				return End.LOST; // code that nobody has put there
			}
			if (fetched == count && from != null && !block.equals(from) &&
				banks.resolveFixed(here) == null &&
				here.equals(banks.resolveUnder(view.state(), here))) {
				noteSwitch(true);
				return here;
			}
			from = block;
			if (!cpu.step() || lost) {
				return End.LOST;
			}
		}
		noteSwitch(false);
		return fetched < count ? End.LOST : End.NOTHING;
	}

	/** Adds what this run has done to the banks; their state counts only if {@code sure}. */
	private void noteSwitch(boolean sure) {
		BankState fixed = banks.fixedState();
		BankState now = view.state();
		int touched = now.knownMask() & ~(fixed.knownMask() & ~(fixed.bits() ^ now.bits()));
		if (touched != 0) {
			switched = new Switch(touched, sure ? now.restrictedTo(touched) : BankState.unknown())
					.or(switched);
		}
	}

	private static boolean endsAt(Command c, Address at) {
		return !c.last() && c.at().hasSameAddressSpace(at) && at.subtract(c.at()) == c.length();
	}

	/** Puts the stream position in its cells. */
	private void place(Map<Long, Integer> cells) {
		cells.forEach((cell, value) -> {
			if (cell == StreamWalker.register(walker.index)) {
				cpu.setY(value);
			}
			else {
				poke((int) (cell & 0xffff), value);
			}
		});
	}

	/** Whether the interpreter is about to fetch what follows {@code c}, not another stream. */
	private boolean isAfter(Command c) {
		return isAt(
			streams.resolve(c.at().getAddressSpace(), c.at().getOffset() + c.length()));
	}

	/** Whether the interpreter is about to fetch the byte at {@code next}. */
	private boolean isAt(Address next) {
		Map<Long, Integer> cells =
			next == null ? null : StreamWalker.cellsAt(walker, interpreter, next);
		return cells != null && cells.entrySet()
				.stream()
				.allMatch(e -> e.getValue() == (e.getKey() == StreamWalker.register(walker.index)
						? cpu.y()
						: peek((int) (e.getKey() & 0xffff))));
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

	private int peek(int addr) {
		return written[addr] == number ? ram[addr] : junkAt(addr);
	}

	private void poke(int addr, int value) {
		ram[addr] = value;
		written[addr] = number;
	}

	@Override
	public int read(int addr) {
		Address at = view.locate(addr);
		if (at == null) { // no memory there, or a window whose bank is not known
			lost |= memory.getBlock(program.getAddressFactory().getDefaultAddressSpace()
					.getAddress(addr)) != null;
			return peek(addr);
		}
		MemoryBlock block = memory.getBlock(at);
		if (block == null || isRam(block)) {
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

	private static boolean isRam(MemoryBlock block) {
		return !block.isInitialized() || block.isWrite() || block.isVolatile();
	}

	@Override
	public void write(int addr, int value) {
		if (view.switchedBy(addr, value)) {
			return;
		}
		Address at = view.locate(addr);
		MemoryBlock block = at == null ? null : memory.getBlock(at);
		lost |= block != null && block.isInitialized() && !block.isWrite() && !block.isVolatile();
		poke(addr, value);
	}
}
