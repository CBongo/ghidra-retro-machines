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
package retromachines.ti99;

import java.util.ArrayDeque;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;

/**
 * Where the workspace pointer is at each instruction (bead grm-1.12.11). Reads the Program, changes
 * nothing.
 * <p>
 * Inside a function WP is followed along the flow: {@code LWPI} sets it, a {@code BL} leaves it as the
 * called routine does, and {@code BLWP} puts it back. Where two paths meet with different values it
 * is unknown. A function's own WP at entry comes from all the places that call it, or from its vector.
 */
final class TmsWorkspaces {

	/** The console starts cartridge code, by menu or by XML, in the GPL interpreter's workspace. */
	static final int GPL_WORKSPACE = 0x83E0;
	/** WP is not known. */
	static final int UNKNOWN = -1;
	/** While following a function: the WP that it was entered with. */
	private static final int ENTRY = -2;
	/** No path found yet. */
	private static final int NONE = -3;
	private static final int MAX_ROUNDS = 12;

	/** One function. */
	static final class Routine {
		final Function function;
		final Map<Address, Integer> wp = new TreeMap<>();
		private int exit = NONE;
		private int entry = NONE;
		/** All its code runs in the second register file, because all its callers do. */
		boolean second;
		/** The workspace of the code that uses the second register file, or {@link #NONE}. */
		private int other = NONE;
		/** WP at places in the middle that other functions jump to. */
		private final Map<Address, Integer> inflow = new HashMap<>();

		Routine(Function function) {
			this.function = function;
		}

		/** WP at entry, or {@link #UNKNOWN}. */
		int entry() {
			return entry < 0 ? UNKNOWN : entry;
		}

		/** The entry, and the places in the middle that other functions jump to. */
		Set<Address> starts() {
			Set<Address> all = new HashSet<>(inflow.keySet());
			all.add(function.getEntryPoint());
			return all;
		}

		private int resolved(int value) {
			return value == ENTRY ? entry() : value;
		}

		/** WP before the instruction at {@code a}, or {@link #UNKNOWN}. */
		int at(Address a) {
			Integer v = wp.get(a);
			return v == null ? UNKNOWN : resolved(v);
		}

		/** The workspaces told apart in this function; an unknown one counts as the function's own. */
		private int group(int value) {
			int known = resolved(value);
			return value == ENTRY || known == UNKNOWN || known == entry() ? ENTRY : known;
		}

		/** As {@link TmsWorkspaces#join}, where {@link #ENTRY} and its value are the same thing. */
		private int joined(int a, int b) {
			int other = a == ENTRY ? b : a;
			if ((a == ENTRY || b == ENTRY) && a != b && other >= 0) {
				if (entry == other) {
					return ENTRY;
				}
				if (entry == NONE) {
					return other; // true if it is entered with that, which the next round knows
				}
			}
			return join(a, b);
		}

		/** Whether the instruction at {@code a} uses the second register file. */
		boolean inSecond(Address a) {
			Integer v = wp.get(a);
			return second || (v != null && other != NONE && group(v) == other);
		}
	}

	private final Program program;
	private final Map<Address, Routine> routines = new LinkedHashMap<>();
	/** Entry addresses that a call or jump was seen to reach, with the instructions. */
	private final Map<Address, Set<Address>> sites = new HashMap<>();
	private int unseparated;

	/**
	 * @param program the program
	 * @param entries the WP of routines that are entered from outside or through a vector;
	 *            {@link #UNKNOWN} where several vectors disagree
	 */
	TmsWorkspaces(Program program, Map<Address, Integer> entries) {
		this.program = program;
		for (Function f : program.getFunctionManager().getFunctions(true)) {
			if (!f.isExternal() && !f.isThunk()) {
				routines.put(f.getEntryPoint(), new Routine(f));
			}
		}
		// What a routine leaves in WP can depend on what it is entered with, and that on what others
		// leave. So assume values, work both out, and repeat until they agree with the assumption.
		boolean settled = false;
		for (int i = 0; !settled && i < MAX_ROUNDS; i++) {
			Map<Address, Integer> assumed = assumptions();
			round(entries);
			settled = assumed.equals(assumptions());
		}
		if (!settled) {
			for (Routine r : routines.values()) {
				r.entry = UNKNOWN;
				r.inflow.replaceAll((a, wp) -> UNKNOWN);
			}
			round(entries);
		}
		routines.forEach((a, r) -> separate(r, entries.containsKey(a)));
		spread(entries.keySet());
	}

	private Map<Address, Integer> assumptions() {
		Map<Address, Integer> all = new HashMap<>();
		routines.forEach((a, r) -> {
			all.put(a, r.entry);
			all.putAll(r.inflow);
		});
		return all;
	}

	private void round(Map<Address, Integer> entries) {
		boolean changed = true;
		for (int i = 0; changed && i < MAX_ROUNDS; i++) {
			changed = false;
			for (Routine r : routines.values()) {
				int before = r.exit;
				follow(r);
				changed |= before != r.exit;
			}
		}
		for (Routine r : routines.values()) {
			r.entry = entries.getOrDefault(r.function.getEntryPoint(), NONE);
			r.inflow.clear();
		}
		enterAll();
		// A loop that is only ever jumped into: what it is entered with is what the jump brings.
		boolean seeded = false;
		for (Routine r : routines.values()) {
			if (r.entry == NONE && !r.inflow.isEmpty()) {
				r.entry = r.inflow.values().stream().reduce(NONE, TmsWorkspaces::join);
				seeded = true;
			}
		}
		if (seeded) {
			enterAll();
		}
	}

	/** Joining only ever goes from nothing to a value to unknown, so this ends. */
	private void enterAll() {
		boolean changed;
		do {
			changed = false;
			for (Routine r : routines.values()) {
				changed |= enter(r);
			}
		}
		while (changed);
	}

	Iterable<Routine> routines() {
		return routines.values();
	}

	Routine routine(Address entry) {
		return routines.get(entry);
	}

	/** Functions with more workspaces than the two register files can hold. */
	int unseparated() {
		return unseparated;
	}

	private static int join(int a, int b) {
		if (a == NONE || a == b) {
			return b;
		}
		return b == NONE ? a : UNKNOWN;
	}

	static int word(Program program, Address a) {
		try {
			return program.getMemory().getShort(a) & 0xFFFF;
		}
		catch (MemoryAccessException e) {
			return -1;
		}
	}

	static TmsCode decode(Program program, Instruction ins) {
		Address a = ins.getAddress();
		return TmsCode.at(at -> at < 0 || at > 0xFFFE ? -1
				: word(program, a.getAddressSpace().getAddress(at)),
			(int) a.getOffset());
	}

	private void follow(Routine r) {
		r.wp.clear();
		r.exit = NONE;
		Deque<Address> todo = new ArrayDeque<>();
		reach(r, r.function.getEntryPoint(), ENTRY, todo);
		r.inflow.forEach((a, wp) -> reach(r, a, wp, todo));
		while (!todo.isEmpty()) {
			Address at = todo.pop();
			Instruction ins = program.getListing().getInstructionAt(at);
			TmsCode c = ins == null ? null : decode(program, ins);
			if (c == null) {
				continue;
			}
			int wp = r.wp.get(at);
			if (c.isLwpi()) {
				wp = c.immediate() & 0xFFFE;
			}
			boolean call = c.isBl();
			boolean leaves = !ins.hasFallthrough() && !c.isBlwp() && !call;
			for (Address to : ins.getFlows()) {
				Routine other = routines.get(to);
				if (other != null && other != r) {
					sites.computeIfAbsent(to, k -> new HashSet<>()).add(at);
				}
				if (call) {
					wp = after(other, wp);
				}
				else if (!c.isBlwp()) {
					if (r.function.getBody().contains(to)) {
						leaves = false;
						reach(r, to, wp, todo);
					}
					else {
						leaves = false;
						leave(r, after(other, wp));
					}
				}
			}
			if (leaves) {
				leave(r, wp);
			}
			Address next = ins.getFallThrough();
			if (next != null && r.function.getBody().contains(next)) {
				reach(r, next, wp, todo);
			}
		}
	}

	/**
	 * The routine ends with this WP. When it has set the console's own workspace, it does not go back
	 * to its caller but to the console, by {@code B @>0070} or with the return address that the
	 * program was started with (Parsec, >7CD0).
	 */
	private static void leave(Routine r, int wp) {
		if (wp != GPL_WORKSPACE || r.entry == GPL_WORKSPACE) {
			r.exit = r.joined(r.exit, wp);
		}
	}

	/** WP after a call to {@code callee}, or after a jump to it that ends there. */
	private static int after(Routine callee, int wp) {
		return callee == null || callee.exit == NONE || callee.exit == ENTRY ? wp : callee.exit;
	}

	private static void reach(Routine r, Address to, int wp, Deque<Address> todo) {
		Integer had = r.wp.get(to);
		int now = r.joined(had == null ? NONE : had, wp);
		if (had == null || had != now) {
			r.wp.put(to, now);
			todo.push(to);
		}
	}

	/** Passes WP on to the routines that {@code r} calls. */
	private boolean enter(Routine r) {
		boolean changed = false;
		for (Map.Entry<Address, Integer> e : r.wp.entrySet()) {
			if (e.getValue() == ENTRY && r.entry == NONE) {
				continue; // nothing is known to call it yet
			}
			for (Address to : callsFrom(e.getKey())) {
				Routine callee = routines.get(to);
				if (callee == null) {
					changed |= enterMiddle(r, to, r.resolved(e.getValue()));
				}
				if (callee == null || (callee == r && e.getValue() == ENTRY)) {
					continue;
				}
				int now = join(callee.entry, r.resolved(e.getValue()));
				changed |= now != callee.entry;
				callee.entry = now;
			}
		}
		return changed;
	}

	/** A jump from {@code r} to an address inside another function, but not to its entry. */
	private boolean enterMiddle(Routine r, Address to, int wp) {
		Function f = program.getFunctionManager().getFunctionContaining(to);
		Routine other = f == null ? null : routines.get(f.getEntryPoint());
		if (other == null || other == r) {
			return false;
		}
		int had = other.inflow.getOrDefault(to, NONE);
		int now = join(had, wp);
		other.inflow.put(to, now);
		return had != now;
	}

	private Address[] callsFrom(Address at) {
		Instruction ins = program.getListing().getInstructionAt(at);
		TmsCode c = ins == null ? null : decode(program, ins);
		return c == null || c.isBlwp() || c.isLwpi() ? new Address[0] : ins.getFlows();
	}

	/**
	 * Picks the code that gets the second register file. The function's own workspace keeps the
	 * first one if the function returns in it, because its parameters are there. A routine that is
	 * started from outside has none, so there the workspace with the most code keeps it.
	 */
	private void separate(Routine r, boolean started) {
		Map<Integer, Integer> size = new HashMap<>();
		boolean returnsHere = false;
		for (Map.Entry<Address, Integer> e : r.wp.entrySet()) {
			Instruction ins = program.getListing().getInstructionAt(e.getKey());
			TmsCode c = ins == null ? null : decode(program, ins);
			if (c == null || c.isLwpi() || c.op() == 0x0300) {
				continue;
			}
			int group = r.group(e.getValue());
			size.merge(group, 1, Integer::sum);
			returnsHere |= group == ENTRY && ins.getFlowType().isTerminal();
		}
		if (size.size() < 2) {
			return;
		}
		int main = returnsHere && !started && size.containsKey(ENTRY) ? ENTRY : largest(size, NONE);
		r.other = largest(size, main);
		if (size.size() > 2) {
			unseparated++;
		}
	}

	private static int largest(Map<Integer, Integer> size, int except) {
		int best = NONE;
		for (Map.Entry<Integer, Integer> e : size.entrySet()) {
			if (e.getKey() != except && (best == NONE || e.getValue() > size.get(best) ||
				(e.getValue().equals(size.get(best)) && e.getKey() == ENTRY))) {
				best = e.getKey();
			}
		}
		return best;
	}

	/** A routine that is only called from code in the second register file goes there as a whole. */
	private void spread(Set<Address> entered) {
		boolean changed = true;
		while (changed) {
			changed = false;
			for (Routine r : routines.values()) {
				Address entry = r.function.getEntryPoint();
				Set<Address> from = sites.get(entry);
				if (r.second || r.other != NONE || from == null || entered.contains(entry)) {
					continue;
				}
				if (from.stream().allMatch(this::isSecond)) {
					r.second = true;
					changed = true;
				}
			}
		}
	}

	private boolean isSecond(Address at) {
		Function f = program.getFunctionManager().getFunctionContaining(at);
		Routine r = f == null ? null : routines.get(f.getEntryPoint());
		return r != null && r.inSecond(at);
	}
}
