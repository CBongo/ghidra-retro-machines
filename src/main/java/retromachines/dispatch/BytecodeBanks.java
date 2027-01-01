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
import java.util.Collections;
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
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.symbol.Reference;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

import retromachines.banking.BankContext;
import retromachines.banking.BankState;
import retromachines.dispatch.BytecodeFarCalls.Switch;
import retromachines.dispatch.BytecodeOpcode.Operand;
import retromachines.dispatch.BytecodeStreams.Command;
import retromachines.dispatch.StreamWalker.Word;

/**
 * Carries the banks along the streams, from the callers of a routine to its commands (bead
 * grm-m36q.12). Romance of the Three Kingdoms II, bank 2 at {@code A000}: {@code AC E5 96} calls
 * {@code 96E5}, in the other window. The streams of that bank are only called from bank 1 at
 * {@code 8000}, or from streams that are, so bank 1 is still there.
 *
 * <p><b>Method.</b> The state at a command is, for each bank bit, which of 0, 1 and "not known" can
 * arrive there. A command passes it on. A far call, and a native call that only switches, put in
 * what {@link BytecodeFarCalls} saw them do. A call into a routine that calls the interpreter
 * passes it to the stream there. A stream starts with "not known" if some caller is not one of
 * these commands, or if it has none. Each call that this settles is one more caller, so it is done
 * again until nothing more comes up.
 *
 * <p><b>What it takes.</b> A call counts as settled when all that arrives is one bank. When the
 * known callers agree and others are not known, the routine there must also be one that calls the
 * interpreter: only few bytes in a ROM look like that.
 *
 * <p><b>Assumed.</b> A native call comes back with the banks as they were, unless the run of it
 * shows a switch.
 */
final class BytecodeBanks {

	private static final int JMP = 0x4c;
	private static final SortedSet<Long> NONE = Collections.emptySortedSet();
	/** Each round settles at least one more call; a chain of banks is never this long. */
	private static final int MAX_ROUNDS = 32;

	/**
	 * Where a call leads that depends on the callers.
	 *
	 * @param to the routine
	 * @param by how that is known
	 */
	record Settled(Address to, By by) {}

	/** How the bank of a call is known. */
	enum By {
		/** Every caller is known, and has this bank there. */
		ALL_CALLERS,
		/** The known callers have it there. */
		KNOWN_CALLERS,
		/** The game is one that we know, and other calls from the same bank have it there. */
		OTHER_CALLS
	}

	/**
	 * What the callers settle.
	 *
	 * @param calls where native calls lead, by the address of the word
	 * @param ahead where a stream goes on in another window, by the command before
	 */
	record Outcome(Map<Address, Settled> calls, Map<Address, SortedSet<Address>> ahead) {
		static final Outcome NOTHING = new Outcome(Map.of(), Map.of());
	}

	/** For each bank bit, what can arrive: the bits that can be 0, be 1, and be not known. */
	private record Banks(int zeros, int ones, int unknown) {

		static Banks of(BankState s) {
			return new Banks(s.knownMask() & ~s.bits(), s.knownMask() & s.bits(), ~s.knownMask());
		}

		Banks or(Banks b) {
			return new Banks(zeros | b.zeros, ones | b.ones, unknown | b.unknown);
		}

		Banks after(Switch s) {
			return s == null ? this : with(s.touched(), s.after());
		}

		/** These, with the bits in {@code mask} as in {@code s}. */
		Banks with(int mask, BankState s) {
			Banks b = of(s);
			return new Banks((zeros & ~mask) | (b.zeros & mask), (ones & ~mask) | (b.ones & mask),
				(unknown & ~mask) | (b.unknown & mask));
		}

		/** The bits on which all agree, or all whose bank is known. */
		BankState agreed(boolean all) {
			int known = (zeros ^ ones) & (all ? ~unknown : ~0);
			return new BankState(known, ones & known);
		}
	}

	private final Program program;
	private final BytecodeStreams streams;
	private final BankContext banks;
	/** Where calls lead that something else has settled, by the address of the word. */
	private final Map<Address, Address> known;
	private final TaskMonitor monitor;
	/** The calls whose bank only the callers know: the command and the word, by the word. */
	private final SortedMap<Address, Command> open = new TreeMap<>();
	private final Map<Address, Word> words = new HashMap<>();
	/** Which stream a routine starts, by each address it can be called at. */
	private final Map<Address, Address> streamOf = new HashMap<>();
	/** The routines that machine code calls: with which banks is not known here. */
	private final Set<Address> calledByCode = new HashSet<>();
	private final Map<AddressSpace, BankState> residence = new HashMap<>();

	/** Where the open calls lead: what a round uses to find more callers. */
	private final SortedMap<Address, Address> edges = new TreeMap<>();
	private Map<Address, Banks> arriving = new HashMap<>();
	private final Deque<Address> work = new ArrayDeque<>();

	private BytecodeBanks(Program program, BytecodeStreams streams, BankContext banks,
			Map<Address, Address> known, TaskMonitor monitor) {
		this.program = program;
		this.streams = streams;
		this.banks = banks;
		this.known = known;
		this.monitor = monitor;
	}

	/**
	 * Settles the calls whose bank only the callers know, and where a stream goes on in another
	 * window. The second needs every caller: nothing there would show that a bank is wrong.
	 *
	 * @param program the program
	 * @param streams the streams, with what their native calls do to the banks
	 * @param banks the banks of the program
	 * @param known where calls lead for which the callers do not decide, by the address of the word
	 * @param monitor checked for each command
	 * @return where they lead; those that are not settled are left out
	 * @throws CancelledException if the monitor is cancelled
	 */
	static Outcome settle(Program program, BytecodeStreams streams,
			BankContext banks, Map<Address, Address> known, TaskMonitor monitor)
			throws CancelledException {
		return new BytecodeBanks(program, streams, banks, known, monitor).settle();
	}

	private Outcome settle() throws CancelledException {
		for (Command c : streams.commands.values()) {
			for (Word w : c.words()) {
				if (w.use() == Operand.NATIVE && streams.certainTarget(c, w) == null &&
					streams.resolve(c.at().getAddressSpace(), w.value()) != null) {
					open.put(BytecodeStreams.wordAt(c, w), c);
					words.put(BytecodeStreams.wordAt(c, w), w);
				}
			}
		}
		if (open.isEmpty() && streams.crossings.isEmpty()) {
			return Outcome.NOTHING;
		}
		findRoutines();
		Map<Address, Settled> settled = Map.of();
		for (int n = 0; n < MAX_ROUNDS; n++) {
			flow();
			settled = settledNow();
			int before = edges.size();
			settled.forEach((at, s) -> edges.putIfAbsent(at, s.to()));
			if (edges.size() == before) {
				break;
			}
		}
		return new Outcome(settled, ahead());
	}

	private Map<Address, SortedSet<Address>> ahead() {
		Map<Address, SortedSet<Address>> ahead = new HashMap<>();
		streams.crossings.forEach((at, offsets) -> {
			Banks b = arriving.get(at);
			if (b == null) {
				return;
			}
			BankState state = b.after(streams.bankSwitches.get(at)).agreed(true);
			for (long offset : offsets) {
				Address base = program.getAddressFactory().getDefaultAddressSpace()
						.getAddress(offset);
				Address to = banks.resolveUnder(state, base);
				if (to != null && program.getMemory().contains(to)) {
					ahead.computeIfAbsent(at, a -> new TreeSet<>()).add(to);
				}
			}
		});
		return ahead;
	}

	private Map<Address, Settled> settledNow() {
		Map<Address, Settled> settled = new HashMap<>();
		open.forEach((at, c) -> {
			Banks b = arriving.get(c.at());
			Address to = streams.resolve(c.at().getAddressSpace(), words.get(at).value());
			if (b == null || to == null) {
				return;
			}
			Address sure = banks.resolveUnder(b.agreed(true), to);
			Address likely = sure != null ? sure : banks.resolveUnder(b.agreed(false), to);
			if (likely != null && program.getMemory().contains(likely) &&
				(sure != null || (streams.stubAt(likely) != null && !known.containsKey(at)))) {
				settled.put(at,
					new Settled(likely, sure != null ? By.ALL_CALLERS : By.KNOWN_CALLERS));
			}
		});
		known.forEach((at, to) -> {
			if (open.containsKey(at)) {
				settled.putIfAbsent(at, new Settled(to, By.OTHER_CALLS));
			}
		});
		return settled;
	}

	/** Finds by which addresses each stream is called, and which of them machine code calls. */
	private void findRoutines() {
		Listing listing = program.getListing();
		streams.stubs.forEach((call, start) -> {
			streamOf.put(call, start);
			for (Reference r : program.getReferenceManager().getReferencesTo(call)) {
				Address from = r.getFromAddress();
				Instruction i = listing.getInstructionAt(from);
				if (i == null || !r.getReferenceType().isFlow()) {
					continue; // a stream's own reference is on data
				}
				if (isJump(from)) {
					streamOf.put(from, start);
				}
				else {
					calledByCode.add(start);
				}
			}
		});
		for (Map.Entry<Address, Address> e : streamOf.entrySet()) {
			for (Reference r : program.getReferenceManager().getReferencesTo(e.getKey())) {
				if (r.getReferenceType().isFlow() &&
					!streamOf.containsKey(r.getFromAddress()) &&
					listing.getInstructionAt(r.getFromAddress()) != null) {
					calledByCode.add(e.getValue());
				}
			}
		}
	}

	private boolean isJump(Address at) {
		try {
			return (program.getMemory().getByte(at) & 0xff) == JMP;
		}
		catch (MemoryAccessException e) {
			return false;
		}
	}

	/** One round: carries the banks from the starts to every command. */
	private void flow() throws CancelledException {
		arriving = new HashMap<>();
		Set<Address> called = new HashSet<>();
		for (Command c : streams.commands.values()) {
			for (Address routine : routinesOf(c)) {
				called.add(routine);
			}
		}
		Set<Address> unsure = new HashSet<>(streams.starts.keySet());
		// a routine reached through a jump is called at the jump
		streams.stubs.forEach((call, start) -> {
			List<Address> at = new ArrayList<>();
			streamOf.forEach((routine, s) -> {
				if (s.equals(start) && !routine.equals(call)) {
					at.add(routine);
				}
			});
			boolean known = at.isEmpty() ? called.contains(call) : called.containsAll(at);
			if (known && !calledByCode.contains(start)) {
				unsure.remove(start);
			}
		});
		Banks nothing = Banks.of(banks.fixedState());
		for (Address start : unsure) {
			arrive(start, nothing);
		}
		while (!work.isEmpty()) {
			monitor.checkCancelled();
			Address at = work.remove();
			pass(streams.commands.get(at), arriving.get(at));
		}
	}

	private void pass(Command c, Banks here) {
		SortedMap<Address, Switch> far = streams.farCalls.get(c.at());
		if (far != null) {
			far.forEach((to, how) -> call(to, here.after(how)));
		}
		for (Address routine : routinesOf(c)) {
			if (far == null || !far.containsKey(routine)) {
				call(routine, here);
			}
		}
		Banks after = here.after(streams.bankSwitches.get(c.at()));
		long next = c.at().getOffset() + c.length();
		if (!c.last() && !streams.crossings.getOrDefault(c.at(), NONE).contains(next)) {
			arrive(streams.resolve(c.at().getAddressSpace(), next), after);
		}
		c.jumps().forEach(to -> arrive(to, after));
		if (streams.ahead(c) != null) {
			streams.ahead(c).forEach(to -> arrive(to, after));
		}
	}

	/** The routines that a command calls, as far as they are known. */
	private List<Address> routinesOf(Command c) {
		List<Address> found = new ArrayList<>();
		for (Word w : c.words()) {
			Address to = streams.certainTarget(c, w);
			to = to != null ? to : edges.get(BytecodeStreams.wordAt(c, w));
			if (to != null) {
				found.add(to);
			}
		}
		found.addAll(streams.routinesOf(c));
		SortedMap<Address, Switch> far = streams.farCalls.get(c.at());
		if (far != null) {
			found.addAll(far.keySet());
		}
		return found;
	}

	private void call(Address routine, Banks with) {
		Address start = streamOf.get(routine);
		if (start != null) {
			arrive(start, with);
		}
	}

	private void arrive(Address at, Banks with) {
		if (at == null || !streams.commands.containsKey(at)) {
			return;
		}
		// its own bank is there, whatever came along
		BankState own = residence.computeIfAbsent(at.getAddressSpace(),
			s -> banks.withMapped(at, BankState.unknown()));
		Banks now = with.with(own.knownMask(), own);
		Banks before = arriving.get(at);
		Banks all = before == null ? now : before.or(now);
		if (!all.equals(before)) {
			arriving.put(at, all);
			work.add(at);
		}
	}
}
