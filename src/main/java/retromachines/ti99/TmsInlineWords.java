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
 * Paths that leave the readable memory, or return through something not followed, say nothing.
 * A routine called on the way is assumed to keep the caller's registers other than R11.
 */
final class TmsInlineWords {

	/** The count is not known. */
	static final int UNKNOWN = -1;
	static final int MAX_BYTES = 32;
	private static final int MAX_STEPS = 3000;
	private static final int MAX_DEPTH = 6;
	private static final int LINK = 11;
	/** Keys of the state: 0-15 for registers, and this plus the address for memory cells. */
	private static final int CELL = 0x10000;

	private final IntUnaryOperator memory;
	private final IntUnaryOperator known;
	private final Map<Integer, Integer> done = new HashMap<>();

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

	/** Bytes after a {@code BLWP} through the vector at {@code vector}, or {@link #UNKNOWN}. */
	int afterBlwp(int vector) {
		int entry = memory.applyAsInt((vector + 2) & 0xFFFE);
		return entry < 0 || (entry & 1) != 0 ? UNKNOWN : count(entry, 14, 0);
	}

	private record State(int pc, TreeMap<Integer, Integer> held) {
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
		todo.push(new State(entry, start));
		int answer = UNKNOWN;
		int farthest = 0;
		int steps = 0;
		while (!todo.isEmpty()) {
			State s = todo.pop();
			if (s.held.isEmpty() || !seen.add(s)) {
				continue;
			}
			if (++steps > MAX_STEPS) {
				return UNKNOWN;
			}
			Step step = new Step(s, depth);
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
					todo.push(new State(to & 0xFFFE, step.held));
				}
			}
		}
		// A path that read more and was then lost: a list with an end marker.
		return farthest > answer ? UNKNOWN : answer;
	}

	private static final int TOO_FAR = -2;

	/** One instruction. */
	private final class Step {
		private final TreeMap<Integer, Integer> held;
		private final int depth;
		private int pc;
		private int returned = UNKNOWN;
		private int[] next = {};
		/** Set by {@link #operand}: the state key of the operand, or -1. */
		private int key;
		/** Set by {@link #operand}: the distance of the address, for an operand reached through one. */
		private int through;

		Step(State s, int depth) {
			held = new TreeMap<>(s.held);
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
					if (h != null) {
						through = h;
						if (mode == 3) {
							move(r, size);
						}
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
		}

		private void leave(int distance) {
			returned = distance < 0 || distance > MAX_BYTES || (distance & 1) != 0 ? TOO_FAR : distance;
		}

		void run() {
			int w = fetch();
			if (w < 0) {
				return;
			}
			if (w >= 0x4000) {
				twoOperands(w);
			}
			else if (w >= 0x2000) {
				// COC, CZC, XOR, XOP, LDCR, STCR, MPY, DIV: the register operand is in bits 6-9.
				int op = w >> 10;
				operand(w, op == 0x0C || op == 0x0D ? 1 + ((w >> 6 & 15) + 15 & 15) / 8 : 2);
				if (op == 0x0D) {
					held.remove(key);
				}
				if (op == 0x0A || op == 0x0E || op == 0x0F) {
					held.remove(w >> 6 & 15);
				}
				if (op == 0x0E || op == 0x0F) {
					held.remove((w >> 6 & 15) + 1);
				}
				next = new int[] { pc };
			}
			else if (w >= 0x1000) {
				int to = pc + 2 * (byte) w & 0xFFFF;
				int op = w >> 8 & 15;
				next = op == 0 ? new int[] { to } : op > 12 ? new int[] { pc } : new int[] { pc, to };
			}
			else if (w >= 0x0800) {
				if (w < 0x0C00) { // shifts
					held.remove(w & 15);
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
			int source = key;
			Integer value = source < 0 ? null : held.get(source);
			operand(w >> 6, size);
			int op = w >> 13;
			if (op != 4 && key >= 0) { // C and CB store nothing
				if (op == 6 && size == 2 && value != null) {
					held.put(key, value);
				}
				else {
					held.remove(key);
				}
			}
			next = new int[] { pc };
		}

		private void immediate(int w) {
			int r = w & 15;
			switch (w & 0xFFE0) {
				case 0x0200 -> { // LI
					fetch();
					held.remove(r);
				}
				case 0x0220 -> { // AI
					move(r, (short) fetch());
				}
				case 0x0240, 0x0260 -> { // ANDI, ORI
					fetch();
					held.remove(r);
				}
				case 0x0280, 0x0300 -> fetch(); // CI, LIMI
				case 0x02A0, 0x02C0 -> held.remove(r); // STWP, STST
				case 0x02E0 -> { // LWPI: other registers
					fetch();
					held.keySet().removeIf(k -> k < CELL);
				}
				case 0x0380 -> { // RTWP
					Integer h = held.get(14);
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
					held.remove(LINK);
					next = new int[] { pc + Math.max(n, 0) };
				}
				default -> {
					if (key >= 0) {
						switch (w >> 6) {
							case 0x16 -> move(key, 1);
							case 0x17 -> move(key, 2);
							case 0x18 -> move(key, -1);
							case 0x19 -> move(key, -2);
							case 0x1D -> { // ABS leaves an address below >8000 alone
							}
							default -> held.remove(key);
						}
					}
					next = new int[] { pc };
				}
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
			Integer h = held.get(LINK);
			int n = h == null ? UNKNOWN : known.applyAsInt(to & 0xFFFE);
			if (n != UNKNOWN) {
				leave(h + n);
			}
		}
	}
}
