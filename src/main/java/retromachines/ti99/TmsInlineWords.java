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
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.function.IntUnaryOperator;

/**
 * How many bytes of arguments follow a call to a TMS9900 routine (bead grm-1.12.23). Pure logic.
 * <p>
 * {@code BL} leaves the return address in R11. A routine that takes arguments after the call reads
 * them with {@code *R11+} and goes back with {@code B *R11}, past them. {@code BLWP} leaves the
 * address in R14 of the new workspace, and {@code RTWP} goes back.
 * <p>
 * The routine's code is followed along every path. For each register and each memory cell with a fixed
 * address that holds the return address, the distance it has moved is kept. The answer is the
 * distance at the return, and only when every return that was reached has the same one: a routine
 * that loops over its arguments, or that takes a different number on different paths, has none.
 * <p>
 * The return address is also followed through a stack that the program keeps in a register. When no
 * count holds for every call, the routine is followed with the words of the call at hand: they can
 * give the length of a text after them, or be a list that ends with a certain one (grm-1.12.44).
 * <p>
 * Paths that leave the readable memory, or return through something not followed, say nothing.
 * A routine called on the way is assumed to keep the caller's registers other than R11, and R14 in a
 * {@code BLWP} routine: what it does to that is worked out, because it can take words of its own there
 * (grm-1.12.35).
 */
final class TmsInlineWords {

	/** The count is not known. */
	static final int UNKNOWN = -1;
	static final int MAX_BYTES = 32;
	private static final int MAX_TEXT = 512;
	private static final int MAX_LOOP_STEPS = 6000;
	private static final int MAX_STEPS = 3000;
	private static final int MAX_DEPTH = 6;
	private static final int LINK = 11;
	/** Keys of the state: 0-15 for registers, and this plus the address for memory cells. */
	private static final int CELL = 0x10000;
	/** Key of R14 in the workspace of a {@code BLWP} routine that has gone on in another one. */
	private static final int AWAY = -2;
	private static final int RETURN = 14;
	/** Where the console's GPL interpreter goes on. A copy of GPLLNK ends there, and comes back later. */
	private static final int INTERPRETER = 0x0060;
	/** Key, in the values, of the result that the next conditional jump tests. */
	private static final int FLAGS = -1;
	/** Key of a slot, 16 bits below which are the register and the offset, of a stack in a register. */
	private static final int SLOT = 0x1000000;
	/** Added to R14's distance in {@link #movesReturn}, to tell it from R11's. */
	private static final int OTHER = 0x100000;

	private final IntUnaryOperator memory;
	private final IntUnaryOperator known;
	private final Map<Integer, Integer> done = new HashMap<>();
	private final Map<Integer, Integer> moves = new HashMap<>();
	/** Where the words of the call at hand are, or {@link #UNKNOWN}. */
	private int arguments = UNKNOWN;

	/**
	 * @param memory gives the word at an even address, or a negative number where there is none
	 * @param known gives the bytes that a routine outside {@code memory} takes, or {@link #UNKNOWN}
	 */
	TmsInlineWords(IntUnaryOperator memory, IntUnaryOperator known) {
		this.memory = memory;
		this.known = known;
	}

	/** Bytes after a {@code BL} to {@code entry}, or {@link #UNKNOWN}. */
	int afterBl(int entry) {
		return count(entry, LINK, 0);
	}

	/**
	 * Bytes after the call whose words are at {@code words}, or {@link #UNKNOWN}. For a routine without
	 * a count for every call.
	 *
	 * @param entry the routine
	 * @param blwp whether {@code BLWP} called it
	 */
	int afterCall(int entry, int words, boolean blwp) {
		if (memory.applyAsInt(entry) < 0) {
			return UNKNOWN;
		}
		arguments = words;
		try {
			return walk(entry, blwp ? RETURN : LINK, 0);
		}
		finally {
			arguments = UNKNOWN;
		}
	}

	/** The routine that the vector at {@code vector} starts, or {@link #UNKNOWN}. */
	int started(int vector) {
		int entry = memory.applyAsInt((vector + 2) & 0xFFFE);
		return entry < 0 || (entry & 1) != 0 ? UNKNOWN : entry;
	}

	/** Bytes after a {@code BLWP} through the vector at {@code vector}, or {@link #UNKNOWN}. */
	int afterBlwp(int vector) {
		int entry = memory.applyAsInt((vector + 2) & 0xFFFE);
		return entry < 0 || (entry & 1) != 0 ? UNKNOWN : count(entry, 14, 0);
	}

	/**
	 * A place in a routine.
	 *
	 * @param held distances by key
	 * @param stacks how far a register that holds a stack has moved since the first push
	 * @param values the numbers in registers that come from the words of the call at hand
	 */
	private record State(int pc, TreeMap<Integer, Integer> held, TreeMap<Integer, Integer> stacks,
			TreeMap<Integer, Integer> values) {
	}

	private static int slot(int r, int offset) {
		return SLOT + (r << 16) + (offset & 0xFFFF);
	}

	private int count(int entry, int link, int depth) {
		int key = entry << 4 | link;
		Integer before = done.get(key);
		if (before != null) {
			return before;
		}
		if (memory.applyAsInt(entry) < 0) {
			return link == LINK ? known.applyAsInt(entry) : UNKNOWN;
		}
		if (depth > MAX_DEPTH) {
			return UNKNOWN;
		}
		done.put(key, UNKNOWN); // a routine that calls itself
		int n = walk(entry, link, depth);
		done.put(key, n);
		return n;
	}

	private int walk(int entry, int link, int depth) {
		Deque<State> todo = new ArrayDeque<>();
		Set<State> seen = new HashSet<>();
		TreeMap<Integer, Integer> start = new TreeMap<>();
		start.put(link, 0);
		todo.push(new State(entry, start, new TreeMap<>(), new TreeMap<>()));
		boolean oneCall = arguments != UNKNOWN && depth == 0;
		int answer = UNKNOWN;
		int farthest = 0;
		int steps = 0;
		while (!todo.isEmpty()) {
			State s = todo.pop();
			if (s.held.isEmpty() || !seen.add(s)) {
				continue;
			}
			if (++steps > (oneCall ? MAX_LOOP_STEPS : MAX_STEPS)) {
				return UNKNOWN;
			}
			Step step = new Step(s, depth);
			step.blwp = link == RETURN;
			step.oneCall = oneCall;
			step.run();
			for (int distance : step.held.values()) {
				farthest = Math.max(farthest, distance);
			}
			if (step.returned != UNKNOWN) {
				if (step.returned == TOO_FAR || (answer != UNKNOWN && answer != step.returned)) {
					return UNKNOWN;
				}
				answer = step.returned;
			}
			for (int to : step.next) {
				if (to >= 0) {
					todo.push(new State(to & 0xFFFE, step.held, step.stacks, step.values));
				}
			}
		}
		// A path that read more and was then lost: a list with an end marker.
		return farthest > answer + (oneCall ? 1 : 0) ? UNKNOWN : answer;
	}

	/**
	 * How far the routine at {@code entry}, called with {@code BL}, moves R14, or {@link #UNKNOWN} when
	 * that differs. No way to a return counts as not at all.
	 */
	private int movesReturn(int entry, int depth) {
		Integer before = moves.get(entry);
		if (before != null) {
			return before;
		}
		if (depth > MAX_DEPTH || memory.applyAsInt(entry) < 0) {
			return 0;
		}
		moves.put(entry, 0); // a routine that calls itself
		Deque<State> todo = new ArrayDeque<>();
		Set<State> seen = new HashSet<>();
		TreeMap<Integer, Integer> start = new TreeMap<>();
		start.put(LINK, 0);
		start.put(RETURN, OTHER);
		todo.push(new State(entry, start, new TreeMap<>(), new TreeMap<>()));
		Set<Integer> answers = new HashSet<>();
		while (!todo.isEmpty() && seen.size() < MAX_STEPS) {
			State s = todo.pop();
			if (!seen.add(s)) {
				continue;
			}
			Step step = new Step(s, depth);
			step.blwp = true; // so that what it calls counts too
			step.run();
			if (step.returned != UNKNOWN) {
				Integer h = step.held.get(RETURN);
				answers.add(h == null ? UNKNOWN : h - OTHER);
			}
			for (int to : step.next) {
				if (to >= 0) {
					todo.push(new State(to & 0xFFFE, step.held, step.stacks, step.values));
				}
			}
		}
		int n = answers.isEmpty() ? 0 : answers.size() == 1 ? answers.iterator().next() : UNKNOWN;
		moves.put(entry, n);
		return n;
	}

	private static final int TOO_FAR = -2;

	/** One instruction. */
	private final class Step {
		private final TreeMap<Integer, Integer> held;
		private final TreeMap<Integer, Integer> stacks;
		private final TreeMap<Integer, Integer> values;
		/** Whether the words of one call decide. */
		private boolean oneCall;
		/** Set by {@link #operand}: the register that points to the operand, or -1. */
		private int pointer;
		/** Set by {@link #operand}: the key of the stack slot that the operand is, if it is one. */
		private int place;
		private final int depth;
		/** Whether this is a routine that {@code BLWP} started, so that R14 is where it returns to. */
		private boolean blwp;
		private int pc;
		private int returned = UNKNOWN;
		private int[] next = {};
		/** Set by {@link #operand}: the state key of the operand, or -1. */
		private int key;
		/** Set by {@link #operand}: the distance of the address, for an operand reached through one. */
		private int through;

		Step(State s, int depth) {
			held = new TreeMap<>(s.held);
			stacks = new TreeMap<>(s.stacks);
			values = new TreeMap<>(s.values);
			pc = s.pc;
			this.depth = depth;
		}

		private int fetch() {
			int w = memory.applyAsInt(pc);
			pc = pc + 2 & 0xFFFF;
			return w;
		}

		/**
		 * Reads one general operand and does its auto-increment.
		 *
		 * @return the operand's address when it is fixed, else -1
		 */
		private int operand(int bits, int size) {
			int mode = bits >> 4 & 3;
			int r = bits & 15;
			key = -1;
			through = UNKNOWN;
			pointer = -1;
			switch (mode) {
				case 0 -> key = r;
				case 2 -> {
					int a = fetch();
					if (r == 0) {
						key = CELL + (a & 0xFFFE);
						return a;
					}
					Integer h = held.get(r);
					through = h == null ? UNKNOWN : h + (short) a;
				}
				default -> {
					Integer h = held.get(r);
					pointer = r;
					place = slot(r, stacks.getOrDefault(r, 0));
					if (h != null) {
						through = h;
					}
					if (mode == 3) {
						move(r, size);
					}
				}
			}
			return -1;
		}

		private void move(int k, int by) {
			Integer h = held.get(k);
			if (h != null) {
				held.put(k, h + by);
			}
			stacks.computeIfPresent(k, (r, offset) -> offset + by);
			values.remove(k);
		}

		/** Something else is stored at {@code k}. */
		private void forget(int k) {
			held.remove(k);
			values.remove(k);
			if (stacks.remove(k) != null) {
				held.keySet().removeIf(s -> s >= SLOT && (s - SLOT) >> 16 == k);
			}
		}

		private void leave(int distance) {
			if (oneCall && distance >= 0 && distance <= MAX_TEXT) {
				returned = distance & ~1; // the CPU ignores the lowest bit
				return;
			}
			returned = distance < 0 || distance > MAX_BYTES || (distance & 1) != 0 ? TOO_FAR : distance;
		}

		void run() {
			int w = fetch();
			if (w < 0) {
				return;
			}
			if (w < 0x1000 || w >= 0x2000) {
				values.remove(FLAGS);
			}
			if (w >= 0x4000) {
				twoOperands(w);
			}
			else if (w >= 0x2000) {
				// COC, CZC, XOR, XOP, LDCR, STCR, MPY, DIV: the register operand is in bits 6-9.
				int op = w >> 10;
				operand(w, op == 0x0C || op == 0x0D ? 1 + ((w >> 6 & 15) + 15 & 15) / 8 : 2);
				if (op == 0x0D) {
					forget(key);
				}
				if (op == 0x0A || op == 0x0E || op == 0x0F) {
					forget(w >> 6 & 15);
				}
				if (op == 0x0E || op == 0x0F) {
					forget((w >> 6 & 15) + 1);
				}
				next = new int[] { pc };
			}
			else if (w >= 0x1000) {
				int to = pc + 2 * (byte) w & 0xFFFF;
				int op = w >> 8 & 15;
				Integer last = values.get(FLAGS);
				if (last != null && (op == 3 || op == 5 || op == 6)) { // JEQ, JGT, JNE after a count
					boolean jumps = op == 3 ? last == 0 : op == 6 ? last != 0 : (short) (int) last > 0;
					next = new int[] { jumps ? to : pc };
					return;
				}
				next = op == 0 ? new int[] { to } : op > 12 ? new int[] { pc } : new int[] { pc, to };
			}
			else if (w >= 0x0800) {
				if (w < 0x0C00) { // shifts
					forget(w & 15);
					next = new int[] { pc };
				}
			}
			else if (w >= 0x0400) {
				oneOperand(w);
			}
			else if (w >= 0x0200) {
				immediate(w);
			}
		}

		private void twoOperands(int w) {
			int size = (w & 0x1000) != 0 ? 1 : 2;
			operand(w, size);
			int source = key >= 0 ? key : pointer >= 0 ? place : -1;
			Integer value = source < 0 ? null : held.get(source);
			int number = !oneCall || through < 0 ? UNKNOWN
					: size == 2 && (through & 1) == 0 ? memory.applyAsInt(arguments + through) : UNKNOWN;
			if (key >= 0 && size == 2) {
				number = values.getOrDefault(key, UNKNOWN);
			}
			operand(w >> 6, size);
			int op = w >> 13;
			if (op != 4 && key >= 0) { // C and CB store nothing
				forget(key);
				if (op == 6 && size == 2 && value != null) {
					held.put(key, value);
				}
				if (op == 6 && number >= 0 && key < CELL) {
					values.put(key, number);
					values.put(FLAGS, number);
				}
			}
			else if (op != 4 && pointer >= 0) {
				held.remove(place);
			}
			if (op == 6 && size == 2 && value != null && value != UNKNOWN && pointer >= 0 && through == UNKNOWN &&
				source < CELL + 0x10000) {
				int r = pointer;
				held.put(place, value); // a push
				stacks.computeIfAbsent(r, k -> (w >> 10 & 3) == 3 ? 2 : 0);
			}
			next = new int[] { pc };
		}

		private void immediate(int w) {
			int r = w & 15;
			switch (w & 0xFFE0) {
				case 0x0200 -> { // LI
					fetch();
					forget(r);
				}
				case 0x0220 -> { // AI
					move(r, (short) fetch());
				}
				case 0x0240, 0x0260 -> { // ANDI, ORI
					int by = fetch();
					Integer number = values.get(r);
					forget(r);
					if (number != null) {
						int result = (w & 0xFFE0) == 0x0240 ? number & by : number | by;
						values.put(r, result);
						values.put(FLAGS, result);
					}
				}
				case 0x0280 -> { // CI
					int by = fetch();
					Integer number = values.get(r);
					if (number != null) {
						values.put(FLAGS, Integer.signum(Short.compare((short) (int) number, (short) by)) & 0xFFFF);
					}
				}
				case 0x0300 -> fetch(); // LIMI
				case 0x02A0, 0x02C0 -> forget(r); // STWP, STST
				case 0x02E0 -> { // LWPI: other registers
					fetch();
					Integer back = blwp ? held.getOrDefault(RETURN, held.get(AWAY)) : null;
					held.keySet().removeIf(k -> k < CELL || k >= SLOT);
					stacks.clear();
					values.clear();
					if (back != null) {
						held.put(AWAY, back);
					}
				}
				case 0x0380 -> { // RTWP
					Integer h = held.getOrDefault(RETURN, held.get(AWAY));
					if (h != null) {
						leave(h);
					}
					return;
				}
				default -> {
					if (w < 0x0340) {
						return;
					}
				}
			}
			next = new int[] { pc };
		}

		private void oneOperand(int w) {
			int fixed = operand(w, 2);
			switch (w >> 6) {
				case 0x10 -> { // BLWP
					int n = fixed < 0 ? UNKNOWN : blwp(fixed);
					next = new int[] { pc + Math.max(n, 0) };
				}
				case 0x11 -> { // B
					if (through != UNKNOWN) {
						leave(through);
					}
					else if (fixed >= 0) {
						tail(fixed);
					}
				}
				case 0x12 -> { // X runs an instruction that is not here
					return;
				}
				case 0x1A -> { // BL
					if (through != UNKNOWN) {
						return; // runs the code after the call, which are then not arguments
					}
					int n = fixed < 0 ? UNKNOWN : count(fixed & 0xFFFE, LINK, depth + 1);
					forget(LINK);
					Integer back = blwp && fixed >= 0 ? held.get(RETURN) : null;
					if (back != null) {
						int by = movesReturn(fixed & 0xFFFE, depth + 1);
						if (by == UNKNOWN) {
							held.remove(RETURN);
						}
						else {
							held.put(RETURN, back + by);
						}
					}
					next = new int[] { pc + Math.max(n, 0) };
				}
				default -> {
					if (key >= 0) {
						switch (w >> 6) {
							case 0x16 -> step(1);
							case 0x17 -> step(2);
							case 0x18 -> step(-1);
							case 0x19 -> step(-2);
							case 0x1B -> { // SWPB
								Integer number = values.get(key);
								forget(key);
								if (number != null) {
									values.put(key, (number >> 8 | number << 8) & 0xFFFF);
								}
							}
							case 0x1D -> { // ABS leaves an address below >8000 alone
							}
							default -> forget(key);
						}
					}
					next = new int[] { pc };
				}
			}
		}

		private void step(int by) {
			Integer number = values.get(key);
			move(key, by);
			if (number != null) {
				values.put(key, number + by & 0xFFFF);
				values.put(FLAGS, number + by & 0xFFFF);
			}
		}

		private int blwp(int vector) {
			int entry = memory.applyAsInt((vector + 2) & 0xFFFE);
			return entry < 0 || (entry & 1) != 0 ? UNKNOWN : count(entry, 14, depth + 1);
		}

		/** {@code B @x}: more of this routine, or a jump to one that is not readable. */
		private void tail(int to) {
			if (memory.applyAsInt(to & 0xFFFE) >= 0) {
				next = new int[] { to };
				return;
			}
			Integer back = held.getOrDefault(RETURN, held.get(AWAY));
			if (to == INTERPRETER && blwp && back != null && back > 0) {
				leave(back);
				return;
			}
			Integer h = held.get(LINK);
			int n = h == null ? UNKNOWN : known.applyAsInt(to & 0xFFFE);
			if (n != UNKNOWN) {
				leave(h + n);
			}
		}
	}
}
