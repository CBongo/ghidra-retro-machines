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
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.SortedMap;
import java.util.TreeMap;
import java.util.TreeSet;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;

import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.Reference;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

import retromachines.dispatch.InterpreterDetector.Interpreter;

/**
 * The timers that a sound driver on the SPC700 sets up (bead grm-m36q.33). A timer counts to the
 * number in $FA, $FB or $FC and then adds 1 to what $FD, $FE or $FF gives when it is read. Bits 0
 * to 2 of $F1 turn the timers on. Timers 0 and 1 count every 125 microseconds, timer 2 eight times
 * as often.
 *
 * @param timers the timers that the code sets up or reads, by number
 */
record DriverTimers(List<Timer> timers) {

	/**
	 * One timer.
	 *
	 * @param number 0, 1 or 2
	 * @param targets the numbers it is set to count to, with the instructions that set each
	 * @param unknownAt the instructions that set it to a number that is not worked out
	 * @param held the number in the memory that the program was loaded with, or -1: in a snapshot,
	 *            what the timer was set to last
	 * @param enabledAt the instructions that turn it on
	 * @param readAt the instructions that read how often it has come round
	 */
	record Timer(int number, SortedMap<Integer, Set<Address>> targets, Set<Address> unknownAt,
			int held, Set<Address> enabledAt, Set<Address> readAt) {

		/** {@return the time in microseconds from one count to the next with this target} */
		double period(int target) {
			return (target == 0 ? 0x100 : target) * (number == 2 ? FAST : SLOW);
		}
	}

	private static final int CONTROL = 0xf1;
	private static final int TARGET = 0xfa;
	private static final int COUNTER = 0xfd;
	private static final int TIMERS = 3;
	private static final int MAX_BACK = 64;
	private static final double SLOW = 125;
	private static final double FAST = 15.625;

	/**
	 * Finds the timers.
	 *
	 * @param program a program for the SPC700
	 * @param i its interpreter
	 * @param monitor checked while the code is followed
	 * @return the timers
	 * @throws CancelledException if the monitor is cancelled
	 */
	static DriverTimers of(Program program, Interpreter i, TaskMonitor monitor)
			throws CancelledException {
		StateWalk walk = new StateWalk(program, new StreamWalker.Cpu(program), Set.of(), 1);
		walk.run(StateWalk.routinesNear(program, i.jump()), false, monitor);
		List<Timer> out = new ArrayList<>();
		for (int n = 0; n < TIMERS; n++) {
			SortedMap<Integer, Set<Address>> targets = new TreeMap<>();
			Set<Address> unknown = new TreeSet<>();
			StateWalk.Use target = walk.byCell.get(TARGET + n);
			for (Address at : target == null ? Set.<Address> of() : target.writes) {
				Set<Integer> values = stored(program, at);
				if (values.isEmpty()) {
					unknown.add(at);
				}
				values.forEach(v -> targets.computeIfAbsent(v, k -> new TreeSet<>()).add(at));
			}
			int bit = 1 << n;
			Set<Address> on = new TreeSet<>();
			walk.constants.getOrDefault(CONTROL, new TreeMap<>()).forEach((at, v) -> {
				if ((v & bit) != 0) {
					on.add(at);
				}
			});
			StateWalk.Use counter = walk.byCell.get(COUNTER + n);
			Set<Address> read = counter == null ? Set.of() : counter.reads;
			if (target != null || !on.isEmpty() || !read.isEmpty()) {
				out.add(new Timer(n, targets, unknown, held(program, TARGET + n), on, read));
			}
		}
		return new DriverTimers(out);
	}

	/** What the loaded memory holds at {@code cell}; 0 says nothing. */
	private static int held(Program program, int cell) {
		try {
			int value = program.getMemory()
					.getByte(program.getAddressFactory().getDefaultAddressSpace()
							.getAddress(cell)) & 0xff;
			return value == 0 ? -1 : value;
		}
		catch (MemoryAccessException e) {
			return -1; // not a snapshot
		}
	}

	/**
	 * The numbers that an instruction can store. Its register is followed back on every path to
	 * where it is loaded; empty when one of them does not load a number.
	 */
	private static Set<Integer> stored(Program program, Address at) {
		Instruction store = program.getListing().getInstructionAt(at);
		Register from = null;
		for (Object o : store.getInputObjects()) {
			if (o instanceof Register r && List.of("A", "X", "Y").contains(r.getName())) {
				from = r;
			}
		}
		Scalar number = scalar(store);
		if (from == null || number != null) {
			return number == null ? Set.of() : Set.of((int) number.getUnsignedValue());
		}
		Set<Integer> out = new TreeSet<>();
		Set<Address> seen = new HashSet<>();
		Deque<Address> work = new ArrayDeque<>(before(program, store));
		if (work.isEmpty()) {
			return Set.of();
		}
		while (!work.isEmpty()) {
			Address a = work.remove();
			if (!seen.add(a)) {
				continue;
			}
			Instruction i = program.getListing().getInstructionAt(a);
			if (seen.size() > MAX_BACK || i.getFlowType().isCall()) {
				return Set.of();
			}
			if (List.of(i.getResultObjects()).contains(from)) {
				Scalar loaded = i.getMnemonicString().equals("MOV") ? scalar(i) : null;
				if (loaded == null) {
					return Set.of();
				}
				out.add((int) loaded.getUnsignedValue());
				continue;
			}
			List<Address> earlier = before(program, i);
			if (earlier.isEmpty()) {
				return Set.of(); // the start of the routine
			}
			work.addAll(earlier);
		}
		return out;
	}

	/** The number that the last operand of an instruction is, as in MOV A,#$10; or null. */
	private static Scalar scalar(Instruction i) {
		int last = i.getNumOperands() - 1;
		return last < 1 || !i.toString().contains(",#") ? null
				: i.getScalar(last);
	}

	private static List<Address> before(Program program, Instruction i) {
		List<Address> out = new ArrayList<>();
		if (i.getFallFrom() != null) {
			out.add(i.getFallFrom());
		}
		for (Reference r : program.getReferenceManager().getReferencesTo(i.getMinAddress())) {
			if (r.getReferenceType().isFlow() &&
				program.getListing().getInstructionAt(r.getFromAddress()) != null) {
				out.add(r.getFromAddress());
			}
		}
		return out;
	}

	/** {@return the timers for a {@link DriverProfile}} */
	JsonArray json() {
		JsonArray out = new JsonArray();
		for (Timer t : timers) {
			JsonObject one = new JsonObject();
			one.addProperty("timer", t.number);
			JsonArray targets = new JsonArray();
			t.targets.forEach((target, at) -> {
				JsonObject set = new JsonObject();
				set.addProperty("target", target);
				set.addProperty("period_us", t.period(target));
				set.add("set_at", texts(at));
				targets.add(set);
			});
			one.add("targets", targets);
			if (!t.unknownAt.isEmpty()) {
				one.add("target_not_worked_out_at", texts(t.unknownAt));
			}
			if (t.held >= 0) {
				JsonObject held = new JsonObject();
				held.addProperty("target", t.held);
				held.addProperty("period_us", t.period(t.held));
				one.add("in_loaded_memory", held);
			}
			one.add("enabled_at", texts(t.enabledAt));
			one.add("read_at", texts(t.readAt));
			out.add(one);
		}
		return out;
	}

	private static JsonArray texts(Set<Address> all) {
		JsonArray out = new JsonArray();
		all.forEach(a -> out.add(a.toString()));
		return out;
	}
}
