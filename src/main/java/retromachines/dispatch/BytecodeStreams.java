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
import java.util.Collection;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.SortedMap;
import java.util.SortedSet;
import java.util.TreeMap;
import java.util.TreeSet;

import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressOutOfBoundsException;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.data.Undefined;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Reference;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

import retromachines.banking.BankContext;
import retromachines.descriptor.DescriptorHints.StatedStreams;
import retromachines.dispatch.BytecodeBanks.Outcome;
import retromachines.dispatch.BytecodeBanks.Settled;
import retromachines.dispatch.BytecodeOpcode.Effect;
import retromachines.dispatch.BytecodeOpcode.EndKind;
import retromachines.dispatch.BytecodeOpcode.LengthKind;
import retromachines.dispatch.BytecodeOpcode.Operand;
import retromachines.dispatch.InterpreterDetector.Interpreter;
import retromachines.dispatch.StreamWalker.Word;
import retromachines.koei.KoeiRoutineAnalyzer;

/**
 * Follows the streams of one interpreter, command by command (bead grm-m36q.3). Reads the program
 * only; {@link BytecodeStreamWriter} puts the result in the listing.
 *
 * <p><b>One command.</b> {@link StreamWalker#run} runs the interpreter on the command's own bytes
 * and says where the stream can go on. That covers jumps in any encoding, and bytes that the
 * dispatch deals with itself, such as notes. When the opcode's length is proven and it does not
 * jump, one run per opcode is enough.
 *
 * <p><b>Starts.</b> A stream that follows the call of the interpreter is found by itself. Others
 * come from the game descriptor.
 *
 * <p><b>Where it stops.</b> At a command whose length is not proven, and at bytes that are already
 * code or data. Nothing after that is guessed.
 */
final class BytecodeStreams {

	/** An inline stream starts at most this far after the call. */
	private static final int INLINE = 16;
	private static final int MAX_COMMANDS = 200_000;
	private static final int MAX_ROUTINES = 128;
	private static final int JSR = 0x20;
	private static final int JMP = 0x4c;

	/**
	 * One command of a stream.
	 *
	 * @param at its opcode
	 * @param length its length in bytes
	 * @param opcode the opcode, or null when the dispatch deals with the byte itself
	 * @param operands the use of its operand bytes, by offset
	 * @param words the operand words that are addresses
	 * @param jumps where else the stream can go on
	 * @param last whether the stream does not go on after it
	 */
	record Command(Address at, int length, BytecodeOpcode opcode,
			SortedMap<Integer, Operand> operands, List<Word> words, List<Address> jumps,
			boolean last) {}

	/** The start of a stream: its name, or null, and the address of the word that leads to it. */
	record Start(Address at, String name, Address from) {}

	/**
	 * A song: a record of a stated table, with a stream for each part.
	 *
	 * @param table the name of the table
	 * @param name the name of the song
	 * @param at where the record is
	 * @param parts the starts, by the name of the part; one stream can be in several songs
	 */
	record Song(String table, String name, Address at, Map<String, Address> parts) {}

	/** What is the same each time an opcode is used. */
	private record Fixed(int length, BytecodeOpcode opcode, SortedMap<Integer, Operand> operands,
			List<Word> words) {}

	private final Program program;
	private final Listing listing;
	private final Interpreter interpreter;
	private final StreamWalker.Cpu cpu;
	private final BankContext banks;
	private final TaskMonitor monitor;

	final SortedMap<Address, Command> commands = new TreeMap<>();
	final Map<Address, Start> starts = new LinkedHashMap<>();
	/** The routines whose calls have a stream right after them. */
	final SortedSet<Address> inlineEntries = new TreeSet<>();
	/** Table words that lead to a record with stream addresses in it. */
	final SortedMap<Address, Address> records = new TreeMap<>();
	/** The songs, in the order of their tables. */
	final List<Song> songs = new ArrayList<>();
	/** Where a stream could not be followed further, and why. */
	final SortedMap<Address, String> stops = new TreeMap<>();
	/** The routines that only call the interpreter, by the call: where the stream starts. */
	final SortedMap<Address, Address> stubs = new TreeMap<>();
	/** The commands that switch a bank and jump into it, with the addresses they jump to. */
	final SortedMap<Address, SortedMap<Address, BytecodeFarCalls.Switch>> farCalls =
		new TreeMap<>();
	/** The native calls that switch a bank and come back. */
	final Map<Address, BytecodeFarCalls.Switch> bankSwitches = new HashMap<>();
	/** The native calls into a bank for which more callers can tell more. */
	private final Set<Address> undecided = new TreeSet<>();
	/** The commands that call a computed address, with the words in ROM that can give it. */
	private final Map<Address, Set<BytecodeFarCalls.Words>> words = new HashMap<>();
	/** The same commands: the routines, by the words that lead to them (grm-m36q.16). */
	final SortedMap<Address, SortedMap<Address, Address>> routines = new TreeMap<>();
	/** The commands after which the stream goes on in another banked window: the offsets there. */
	final SortedMap<Address, SortedSet<Long>> crossings = new TreeMap<>();
	/** What only the callers know: the banks of other windows. */
	private Outcome settled = Outcome.NOTHING;
	private final Map<Address, Address> otherWindow;
	/** The cell that each opcode with a table of cases goes by, by opcode. */
	final SortedMap<Integer, Integer> switches = new TreeMap<>();
	private final Set<Address> followed = new HashSet<>();
	private final Map<Integer, Fixed> known = new HashMap<>();

	/**
	 * Finds where the streams of {@code interpreter} start.
	 *
	 * @param program the program
	 * @param interpreter the interpreter
	 * @param monitor checked for each command
	 * @throws CancelledException if the monitor is cancelled
	 */
	BytecodeStreams(Program program, Interpreter interpreter, TaskMonitor monitor)
			throws CancelledException {
		this.program = program;
		this.interpreter = interpreter;
		this.monitor = monitor;
		listing = program.getListing();
		cpu = new StreamWalker.Cpu(program);
		banks = banksOf(program, interpreter);
		otherWindow =
			banks == null ? Map.of() : KoeiRoutineAnalyzer.callsIntoOtherWindow(program);
		findInline();
		findStated();
	}

	/** {@return the banks as they are while the interpreter runs, or null without banks} */
	static BankContext banksOf(Program program, Interpreter interpreter) {
		BankContext banks = BankContext.forProgram(program);
		return banks == null || interpreter.stated() == null ? banks
				: banks.withInitial(interpreter.stated().home());
	}

	/**
	 * Follows the streams that it has not followed yet, then looks where their native calls lead.
	 * Bytes that are code by now are left alone, so code decoded from the streams themselves has
	 * to be gone.
	 *
	 * @return the commands that are new, and those whose native call now leads elsewhere
	 * @throws CancelledException if the monitor is cancelled
	 */
	Collection<Command> follow() throws CancelledException {
		Set<Address> old = Set.copyOf(commands.keySet());
		Outcome before = settled;
		Map<Address, SortedMap<Address, Address>> called = Map.copyOf(routines);
		Map<Address, Set<Address>> far = new HashMap<>();
		farCalls.forEach((at, to) -> far.put(at, Set.copyOf(to.keySet())));
		Deque<Address> work = new ArrayDeque<>(starts.keySet());
		work.removeIf(a -> !followed.add(a));
		do {
			Set<Address> done = Set.copyOf(commands.keySet());
			while (!work.isEmpty() && commands.size() < MAX_COMMANDS) {
				monitor.checkCancelled();
				follow(work.remove(), work);
			}
			List<Command> fresh =
				commands.values().stream().filter(c -> !done.contains(c.at())).toList();
			words.putAll(
				BytecodeFarCalls.findWords(program, interpreter, this, fresh, monitor));
			findRoutines();
			findFarCalls(fresh);
			if (banks != null) {
				do {
					settled = BytecodeBanks.settle(program, this, banks, otherWindow, monitor);
				}
				while (findFarCalls(undecided.stream().map(a -> commands.get(a)).toList()));
			}
			settled.ahead().values().forEach(work::addAll);
			work.removeIf(a -> commands.containsKey(a) || stops.containsKey(a));
		}
		while (!work.isEmpty() && commands.size() < MAX_COMMANDS);
		return commands.values()
				.stream()
				.filter(c -> !old.contains(c.at()) ||
					(farCalls.containsKey(c.at()) &&
						!farCalls.get(c.at()).keySet().equals(far.get(c.at()))) ||
					!Objects.equals(routines.get(c.at()), called.get(c.at())) ||
					!Objects.equals(before.ahead().get(c.at()), ahead(c)) || c.words()
							.stream()
							.map(w -> wordAt(c, w))
							.anyMatch(a -> !Objects.equals(before.calls().get(a),
								settled.calls().get(a))))
				.toList();
	}

	/**
	 * Reads the tables of routines. No length is stated, so each routine has to be a function or
	 * one that calls the interpreter: only few bytes in a ROM look like that. A table ends before
	 * another one, before the first of its own routines, and at bytes that are something else.
	 */
	private void findRoutines() {
		Set<Address> tables = new HashSet<>();
		words.values().forEach(all -> all.forEach(w -> tables.add(w.at())));
		words.forEach((call, all) -> {
			SortedMap<Address, Address> found = new TreeMap<>();
			for (BytecodeFarCalls.Words w : all) {
				SortedMap<Address, Address> some = routinesAt(commands.get(call), w, tables);
				if (!w.indexed() || some.size() > 1) {
					found.putAll(some);
				}
			}
			if (found.isEmpty()) {
				routines.remove(call);
			}
			else {
				routines.put(call, found);
			}
		});
	}

	private SortedMap<Address, Address> routinesAt(Command call, BytecodeFarCalls.Words from,
			Set<Address> tables) {
		SortedMap<Address, Address> found = new TreeMap<>();
		Address end = null;
		Address at = from.at();
		for (int n = 0; n < (from.indexed() ? MAX_ROUTINES : 1); n++) {
			if ((n > 0 && tables.contains(at)) || (end != null && at.compareTo(end) >= 0) ||
				listing.getInstructionContaining(at) != null || isInCommand(at)) {
				break;
			}
			Address to = word(at);
			to = to == null ? null
					: certainTarget(call, new Word(0, 0, Operand.NATIVE, to.getOffset()));
			if (to == null || (stubAt(to) == null &&
				program.getFunctionManager().getFunctionAt(to) == null)) {
				break;
			}
			found.put(at, to);
			if (to.hasSameAddressSpace(at) && to.compareTo(at) > 0 &&
				(end == null || to.compareTo(end) < 0)) {
				end = to;
			}
			Address next = StreamWalker.in(at.getAddressSpace(), at.getOffset() + 2);
			if (next == null) {
				break;
			}
			at = next;
		}
		return found;
	}

	/** {@return whether a command has been found that {@code at} is a part of} */
	boolean isInCommand(Address at) {
		SortedMap<Address, Command> before = commands.headMap(at);
		Command c = commands.containsKey(at) || before.isEmpty() ? commands.get(at)
				: commands.get(before.lastKey());
		return c != null && c.at().hasSameAddressSpace(at) && at.subtract(c.at()) < c.length();
	}

	/** Runs these calls; {@return whether one has a target that was not known} */
	private boolean findFarCalls(Collection<Command> calls) throws CancelledException {
		BytecodeFarCalls.Found found =
			BytecodeFarCalls.find(program, interpreter, this, calls, monitor);
		boolean more = false;
		for (Address at : found.targets().keySet()) {
			SortedMap<Address, BytecodeFarCalls.Switch> to = found.targets().get(at);
			SortedMap<Address, BytecodeFarCalls.Switch> old = farCalls.put(at, to);
			more |= old == null || !old.keySet().equals(to.keySet());
		}
		bankSwitches.putAll(found.switches());
		calls.forEach(c -> undecided.remove(c.at()));
		undecided.addAll(found.undecided());
		return more;
	}

	/** {@return the routines at the computed addresses that {@code c} calls} */
	Collection<Address> routinesOf(Command c) {
		return routines.getOrDefault(c.at(), Collections.emptySortedMap()).values();
	}

	/** {@return the starts of the streams whose routines {@code c} calls} */
	Set<Address> startsCalledBy(Command c) {
		Set<Address> called = new HashSet<>(routinesOf(c));
		c.words().forEach(w -> called.add(nativeTarget(c, w)));
		if (farCalls.containsKey(c.at())) {
			called.addAll(farCalls.get(c.at()).keySet());
		}
		Set<Address> found = new HashSet<>();
		for (Address routine : called) {
			// a word that is no native call gives null
			AddressSet stub = routine == null ? null : stubAt(routine);
			if (stub != null) {
				stub.forEach(r -> found
						.addAll(stubs.subMap(r.getMinAddress(), r.getMaxAddress()).values()));
			}
		}
		return found;
	}

	/** {@return whether {@code c} calls a routine that calls the one its parameters choose} */
	boolean isFarCall(Command c) {
		return farCalls.containsKey(c.at()) && !farCalls.get(c.at()).isEmpty();
	}

	/** {@return the calls of the interpreter that have a stream after them, by that stream} */
	Map<Address, SortedSet<Address>> callsByStart() {
		Map<Address, SortedSet<Address>> found = new HashMap<>();
		stubs.forEach(
			(call, start) -> found.computeIfAbsent(start, s -> new TreeSet<>()).add(call));
		return found;
	}

	/** {@return the commands that can run from {@code start} on, not those of called streams} */
	Collection<Command> commandsFrom(Address start) {
		SortedMap<Address, Command> found = new TreeMap<>();
		Deque<Address> work = new ArrayDeque<>(List.of(start));
		while (!work.isEmpty()) {
			Address at = work.remove();
			Command c = commands.get(at);
			if (c == null || found.putIfAbsent(at, c) != null) {
				continue;
			}
			work.addAll(c.jumps());
			Address next = c.last() ? null : onward(at, at.getOffset() + c.length());
			if (next != null) {
				work.add(next);
			}
		}
		return found.values();
	}

	/**
	 * Looks for streams again, after more code has been found.
	 *
	 * @return whether there are new ones
	 * @throws CancelledException if the monitor is cancelled
	 */
	boolean findMore() throws CancelledException {
		int before = starts.size();
		findInline();
		return starts.size() > before;
	}

	// ---------------------------------------------------------------- starts

	/** Streams right after a call of the interpreter: the return address gives the position. */
	private void findInline() throws CancelledException {
		SortedSet<Address> entries = new TreeSet<>();
		for (Address site : interpreter.sites()) {
			Function f = program.getFunctionManager().getFunctionContaining(site);
			if (f != null) {
				entries.add(f.getEntryPoint());
			}
		}
		for (Address entry : entries) {
			for (Reference r : program.getReferenceManager().getReferencesTo(entry)) {
				monitor.checkCancelled();
				Address call = r.getFromAddress();
				Instruction instr = listing.getInstructionAt(call);
				if (instr == null || !r.getReferenceType().isCall()) {
					continue;
				}
				SortedSet<Long> at = StreamWalker.startsFrom(cpu, interpreter, call);
				long after = at.size() == 1 ? at.first() - instr.getMaxAddress().getOffset() : 0;
				if (after > 0 && after <= INLINE) {
					Address start = resolve(call.getAddressSpace(), at.first());
					if (start != null) {
						starts.putIfAbsent(start, new Start(start, null, null));
						inlineEntries.add(entry);
						stubs.putIfAbsent(call, start);
					}
				}
			}
		}
	}

	private void findStated() {
		if (interpreter.stated() == null) {
			return;
		}
		for (StatedStreams s : interpreter.stated().streams()) {
			MemoryBlock block =
				s.block() == null ? null : program.getMemory().getBlock(s.block());
			AddressSpace space = block != null ? block.getStart().getAddressSpace()
					: s.block() == null ? interpreter.table().getAddressSpace() : null;
			if (space == null) {
				continue;
			}
			if (s.count() == 0) {
				state(resolve(space, s.at()), s.name(), null);
			}
			for (int n = 0; n < s.count(); n++) {
				Address entry = resolve(space, s.at() + 2L * n);
				Address to = word(entry);
				String name = s.name() + String.format("_%02x", n);
				if (to != null && s.fields().isEmpty()) {
					state(to, name, entry);
				}
				else if (to != null) {
					records.put(entry, to);
					Map<String, Address> parts = new LinkedHashMap<>();
					songs.add(new Song(s.name(), name, to, parts));
					for (Map.Entry<Integer, String> field : s.fields().entrySet()) {
						Address from = resolve(space, to.getOffset() + field.getKey());
						Address start = word(from);
						state(start, name + "_" + field.getValue(), from);
						if (start != null) {
							parts.put(field.getValue(), start);
						}
					}
				}
			}
		}
	}

	private void state(Address at, String name, Address from) {
		if (at != null) {
			starts.putIfAbsent(at, new Start(at, name, from));
		}
	}

	/** The address the word at {@code from} holds, or null: 0 stands for none. */
	private Address word(Address from) {
		if (from == null) {
			return null;
		}
		try {
			int lo = program.getMemory().getByte(from) & 0xff;
			int hi = program.getMemory().getByte(from.next()) & 0xff;
			return hi == 0 ? null : resolve(from.getAddressSpace(), lo | hi << 8);
		}
		catch (MemoryAccessException e) {
			return null;
		}
	}

	/** {@return the loaded address at {@code offset}, seen from {@code space}, or null} */
	Address resolve(AddressSpace space, long offset) {
		AddressSpace base = program.getAddressFactory().getDefaultAddressSpace();
		for (AddressSpace s : List.of(space, base)) {
			Address at = StreamWalker.in(s, offset);
			MemoryBlock block = at == null ? null : program.getMemory().getBlock(at);
			if (block != null && block.isInitialized()) {
				return at;
			}
		}
		return null;
	}

	/**
	 * The native routine a word of a command leads to, or null if that is not certain (bead
	 * grm-m36q.6). While a stream runs, the bank it is in and the bank of the interpreter are both
	 * mapped. In any other banked window the word is an address in a bank nobody has settled,
	 * unless the game descriptor says that the window's bank never changes, or the callers of the
	 * stream do ({@link BytecodeBanks}).
	 *
	 * @param c the command
	 * @param w one of its words
	 * @return the routine's address, perhaps not disassembled yet
	 */
	Address nativeTarget(Command c, Word w) {
		Settled s = settled(c, w);
		return s != null ? s.to() : certainTarget(c, w);
	}

	/** {@return where a word leads whose bank only the callers know, or null} */
	Settled settled(Command c, Word w) {
		return settled.calls().get(wordAt(c, w));
	}

	/** {@return where the stream goes on in another window after {@code c}, or null} */
	SortedSet<Address> ahead(Command c) {
		return settled.ahead().get(c.at());
	}

	/** {@return where a word of a command leads that is a stream address, or null} */
	Address streamTarget(Command c, Word w) {
		SortedSet<Long> crossed = crossings.get(c.at());
		if (crossed == null || !crossed.contains(w.value())) {
			return resolve(c.at().getAddressSpace(), w.value());
		}
		return ahead(c) == null ? null
				: ahead(c).stream()
						.filter(a -> a.getOffset() == w.value())
						.findFirst()
						.orElse(null);
	}

	/**
	 * The address at {@code offset} when the stream goes on there from {@code at}. In another
	 * banked window it depends on the bank there: then null, and {@link #crossings} has the offset.
	 */
	private Address onward(Address at, long offset) {
		Address to = resolve(at.getAddressSpace(), offset);
		MemoryBlock block = to == null ? null : program.getMemory().getBlock(to);
		if (block == null || block.contains(at) ||
			!SplitDispatchTableAnalyzer.isBanked(program, block)) {
			return to;
		}
		Address fixed = banks == null ? null : banks.resolveFixed(to);
		if (fixed == null) {
			crossings.computeIfAbsent(at, a -> new TreeSet<>()).add(offset);
		}
		return fixed;
	}

	/** {@return where a word of a command is} */
	static Address wordAt(Command c, Word w) {
		return c.at().add(Math.min(w.lo(), w.hi()));
	}

	/** {@link #nativeTarget}, without asking the callers. */
	Address certainTarget(Command c, Word w) {
		if (w.use() != Operand.NATIVE) {
			return null;
		}
		Address to = resolve(c.at().getAddressSpace(), w.value());
		if (to == null) {
			return null;
		}
		MemoryBlock block = program.getMemory().getBlock(to);
		if (block.contains(c.at()) || block.contains(interpreter.jump()) ||
			!SplitDispatchTableAnalyzer.isBanked(program, block)) {
			return to;
		}
		return banks == null ? null : banks.resolveFixed(to);
	}

	/**
	 * The instructions of a routine that only calls the interpreter, perhaps after a jump, or null
	 * for any other. The stream follows the call.
	 *
	 * @param routine its first byte, perhaps not disassembled yet
	 */
	AddressSet stubAt(Address routine) {
		AddressSet stub = new AddressSet();
		Address at = routine;
		for (int n = 0; n < 2 && at != null; n++) {
			try {
				int opcode = program.getMemory().getByte(at) & 0xff;
				int target = program.getMemory().getShort(at.add(1)) & 0xffff;
				stub.add(at, at.add(2));
				if (opcode == JSR) {
					return inlineEntries.stream().anyMatch(e -> e.getOffset() == target) ? stub
							: null;
				}
				at = opcode == JMP ? resolve(at.getAddressSpace(), target) : null;
			}
			catch (MemoryAccessException | AddressOutOfBoundsException e) {
				return null; // at the end of the loaded bytes
			}
		}
		return null;
	}

	// ---------------------------------------------------------------- commands

	private void follow(Address from, Deque<Address> work) throws CancelledException {
		Address at = from;
		while (at != null && !commands.containsKey(at) && !stops.containsKey(at)) {
			monitor.checkCancelled();
			SortedMap<Address, Command> before = commands.headMap(at);
			if (!before.isEmpty()) {
				Command c = commands.get(before.lastKey());
				if (c.at().hasSameAddressSpace(at) && at.subtract(c.at()) < c.length()) {
					stops.put(at, "inside another command");
					return;
				}
			}
			Command c = isFree(at, 1) ? read(at) : null;
			if (c == null) {
				stops.putIfAbsent(at, "the bytes are already code or data");
				return;
			}
			SortedMap<Address, Command> after = commands.tailMap(at);
			if (!isFree(at, c.length()) || (!after.isEmpty() &&
				after.firstKey().hasSameAddressSpace(at) &&
				after.firstKey().subtract(at) < c.length())) {
				stops.put(at, "its operands are already code, data or another command");
				return;
			}
			commands.put(at, c);
			work.addAll(c.jumps());
			at = c.last() ? null : onward(at, at.getOffset() + c.length());
		}
	}

	/**
	 * Whether nothing has been defined at {@code a}. The {@code undefined1} that stock analysis
	 * puts where an instruction reads does not count: false code decoded from bytecode leaves many.
	 */
	static boolean isFree(Listing listing, Address a) {
		Data d = listing.getDefinedDataContaining(a);
		return listing.getInstructionContaining(a) == null &&
			(d == null || Undefined.isUndefined(d.getDataType()));
	}

	/** Whether no code or data has been defined there, other than what an earlier run laid. */
	private boolean isFree(Address at, int length) {
		for (int i = 0; i < length; i++) {
			Address a = at.add(i);
			Data d = listing.getDefinedDataContaining(a);
			if (!isFree(listing, a) && (d == null || !BytecodeStreamWriter.isOurs(d))) {
				return false;
			}
		}
		return true;
	}

	/** The command at {@code at}; null, with the reason in {@link #stops}, if it is not certain. */
	private Command read(Address at) {
		int number;
		try {
			number = program.getMemory().getByte(at) & 0xff;
		}
		catch (MemoryAccessException e) {
			stops.put(at, "no bytes");
			return null;
		}
		Fixed fixed = known.get(number);
		if (fixed != null) {
			return new Command(at, fixed.length(), fixed.opcode(), fixed.operands(),
				valuesOf(fixed.words(), at), List.of(), false);
		}
		StreamWalker w = StreamWalker.run(cpu, interpreter, at);
		StreamWalker.Real real = w.real();
		BytecodeOpcode o = opcodeOf(real.handler, number);
		if (o == null && real.handler == null && !w.isComplete()) {
			stops.put(at, String.format("byte %02x: its code could not be followed past %s", number,
				real.lostAt));
			return null;
		}
		int length = lengthOf(o, w);
		boolean sure = o != null && o.isSure();
		if (!sure && !w.isComplete()) {
			BytecodeSwitch table = BytecodeSwitch.find(cpu, interpreter, at, w);
			if (table != null) {
				if (o != null) {
					switches.put(o.opcode(), table.cell());
				}
				return switchAt(at, o, table);
			}
			stops.put(at, "opcode " + (o == null ? String.format("%02x", number) : o.title()) +
				" has no proven length: its code could not be followed past " + real.lostAt);
			return null;
		}
		long after = at.getOffset() + length;
		boolean jumps = o != null && o.effects().contains(Effect.GOTO);
		boolean calls = o != null && o.effects().contains(Effect.SAVE);
		// a complete run knows more than the model: a repeat with count 0 never goes on
		boolean goesOn = real.next.contains(after) || (calls && real.saved.contains(after)) ||
			(sure && !w.isComplete() && (o.lengthKind() == LengthKind.SKIPPED ||
				o.ends().stream().anyMatch(e -> e.value() == length &&
					(e.kind() == EndKind.NEXT || e.kind() == EndKind.YIELD))));
		List<Address> to = new ArrayList<>();
		for (long next : real.next) {
			if (next > at.getOffset() && next < after) {
				stops.put(at, "opcode " + String.format("%02x", number) + " goes on inside itself");
				return null;
			}
			Address target = next == after ? null : onward(at, next);
			if (next != after && next != at.getOffset() && target != null) {
				to.add(target);
			}
		}
		SortedMap<Integer, Operand> operands = new TreeMap<>(w.operands.headMap(length));
		if (o != null) {
			for (Map.Entry<Integer, Operand> e : o.operands().headMap(length).entrySet()) {
				operands.putIfAbsent(e.getKey(), e.getValue());
			}
		}
		List<Word> words = w.isComplete() || !real.words.isEmpty()
				? real.words.stream().filter(x -> Math.max(x.lo(), x.hi()) < length).toList()
				: List.of();
		boolean same = o == null ? operands.isEmpty() && to.isEmpty() : sure && !jumps;
		if (same && goesOn) {
			known.put(number, new Fixed(length, o, operands, words));
			to = List.of();
		}
		return new Command(at, length, o, operands, words, to, !goesOn);
	}

	private Command switchAt(Address at, BytecodeOpcode o, BytecodeSwitch table) {
		Address after = resolve(at.getAddressSpace(), at.getOffset() + table.length());
		SortedSet<Address> to = new TreeSet<>();
		for (Word w : table.words()) {
			Address target = onward(at, w.value());
			if (target != null && !target.equals(at)) {
				to.add(target);
			}
		}
		boolean goesOn = after != null && to.remove(after);
		return new Command(at, table.length(), o, table.operands(), table.words(),
			List.copyOf(to), !goesOn);
	}

	private static int lengthOf(BytecodeOpcode o, StreamWalker w) {
		if (o != null && (o.isSure() || o.lengthKind() == LengthKind.READ)) {
			return o.length();
		}
		return w.operands.isEmpty() ? 1 : w.operands.lastKey() + 1;
	}

	private BytecodeOpcode opcodeOf(Address handler, int number) {
		BytecodeOpcode found = null;
		for (BytecodeOpcode o : interpreter.opcodes()) {
			if (o.handler().equals(handler)) {
				if (o.opcode() == number) {
					return o;
				}
				found = found == null ? o : found;
			}
		}
		return found;
	}

	private List<Word> valuesOf(List<Word> words, Address at) {
		List<Word> out = new ArrayList<>();
		for (Word w : words) {
			try {
				long value = (program.getMemory().getByte(at.add(w.lo())) & 0xff) |
					(program.getMemory().getByte(at.add(w.hi())) & 0xff) << 8;
				out.add(new Word(w.lo(), w.hi(), w.use(), value));
			}
			catch (MemoryAccessException e) {
				// a command at the end of the loaded bytes
			}
		}
		return out;
	}
}
