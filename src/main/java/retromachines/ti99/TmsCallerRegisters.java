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
import java.util.HashSet;
import java.util.Set;
import java.util.TreeMap;
import java.util.function.IntUnaryOperator;

/**
 * Which registers of its caller a {@code BLWP} routine reads and writes (bead grm-1.12.11). Pure logic.
 * <p>
 * The routine has registers of its own. It finds its caller's in RAM: R13 holds their address
 * ({@code *R13}, {@code *R13+}, {@code @4(R13)}), and a routine written for one caller may use the
 * address itself ({@code @>8308}). The routine's code is followed along every path, with the
 * routines that it calls by {@code BL}, and for each register that holds the caller's workspace the
 * distance from its start is kept.
 * <p>
 * Accesses through a pointer that was worked out in another way are missed.
 */
final class TmsCallerRegisters {

	private static final int MAX_STEPS = 3000;
	private static final int MAX_DEPTH = 6;
	private static final int BYTES = 32;

	/** The registers, one bit each, bit 0 for R0. */
	record Use(int reads, int writes) {
	}

	private final IntUnaryOperator memory;
	/** Bytes of the caller's workspace, as distances from its start. */
	private final Set<Integer> readAt = new HashSet<>();
	private final Set<Integer> writtenAt = new HashSet<>();
	/** Bytes with a fixed address. */
	private final Set<Integer> readFixed = new HashSet<>();
	private final Set<Integer> writtenFixed = new HashSet<>();
	private int steps;

	/**
	 * @param memory gives the word at an even address, or a negative number where there is none
	 * @param entry the address of the routine
	 */
	TmsCallerRegisters(IntUnaryOperator memory, int entry) {
		this.memory = memory;
		TreeMap<Integer, Integer> held = new TreeMap<>();
		held.put(13, 0);
		walk(new State(entry, held), 0, new HashSet<>());
	}

	/** The registers used, for a caller whose workspace is at {@code wp}. */
	Use of(int wp) {
		return new Use(registers(readAt, readFixed, wp) | halves(wp), registers(writtenAt, writtenFixed, wp));
	}

	/** Registers of which only one byte is written: the other half has to be in RAM as well. */
	private int halves(int wp) {
		int bits = 0;
		for (int r = 0; r < 16; r++) {
			boolean high = writtenAt.contains(2 * r) || writtenFixed.contains(wp + 2 * r);
			boolean low = writtenAt.contains(2 * r + 1) || writtenFixed.contains(wp + 2 * r + 1);
			bits |= high != low ? 1 << r : 0;
		}
		return bits;
	}

	private static int registers(Set<Integer> distances, Set<Integer> fixed, int wp) {
		int bits = 0;
		for (int b = 0; b < BYTES; b++) {
			if (distances.contains(b) || fixed.contains(wp + b)) {
				bits |= 1 << (b >> 1);
			}
		}
		return bits;
	}

	/** An address, and for each register that points into the caller's workspace, the distance. */
	private record State(int pc, TreeMap<Integer, Integer> held) {
	}

	/** Follows the code from {@code s} and returns what the registers hold on return, or null. */
	private TreeMap<Integer, Integer> walk(State s, int depth, Set<State> seen) {
		Deque<State> todo = new ArrayDeque<>();
		todo.push(s);
		TreeMap<Integer, Integer> back = null;
		while (!todo.isEmpty()) {
			State at = todo.pop();
			if (!seen.add(at) || ++steps > MAX_STEPS) {
				continue;
			}
			TmsCode c = TmsCode.at(memory, at.pc);
			if (c == null || c.isRtwp()) {
				continue;
			}
			TreeMap<Integer, Integer> held = new TreeMap<>(at.held);
			int next = at.pc + c.length() & 0xFFFF;
			if (c.isJump()) {
				todo.push(new State(next + 2 * (byte) c.op() & 0xFFFE, held));
				if (c.op() >> 8 != 0x10) {
					todo.push(new State(next, held));
				}
				continue;
			}
			if (c.isB()) {
				if (c.target() >= 0) {
					todo.push(new State(c.target(), held));
				}
				else { // B *R11, or a return through a copy of it
					back = back == null ? held : common(back, held);
				}
				continue;
			}
			if (c.isBl() && c.target() >= 0 && depth < MAX_DEPTH) {
				TreeMap<Integer, Integer> after =
					walk(new State(c.target(), new TreeMap<>(held)), depth + 1, new HashSet<>());
				held = after == null ? held : after;
			}
			else {
				run(c, held);
			}
			todo.push(new State(next, held));
		}
		return back;
	}

	private static TreeMap<Integer, Integer> common(TreeMap<Integer, Integer> a,
			TreeMap<Integer, Integer> b) {
		TreeMap<Integer, Integer> both = new TreeMap<>(a);
		both.entrySet().retainAll(b.entrySet());
		return both;
	}

	private void run(TmsCode c, TreeMap<Integer, Integer> held) {
		if (c.isLwpi()) {
			held.clear(); // other registers
			return;
		}
		TmsCode.Operand from = c.source();
		TmsCode.Operand to = c.dest();
		Integer copied = from != null && from.mode() == 0 ? held.get(from.register()) : null;
		access(from, held);
		access(to, held);
		write(from, c, null, held);
		write(to, c, copied, held);
	}

	/** Notes what the operand reaches, and does its auto-increment. */
	private void access(TmsCode.Operand o, TreeMap<Integer, Integer> held) {
		if (o == null || o.mode() == 0) {
			return;
		}
		if (o.isFixed()) {
			note(o, o.size() == 2 ? o.address() & 0xFFFE : o.address(), readFixed, writtenFixed);
			return;
		}
		Integer distance = o.mode() == 2 && o.register() == 0 ? null : held.get(o.register());
		if (distance == null) {
			return;
		}
		int at = o.mode() == 2 ? distance + (short) o.address() : distance;
		note(o, o.size() == 2 ? at & ~1 : at, readAt, writtenAt);
		if (o.mode() == 3) {
			set(held, o.register(), distance + o.size());
		}
	}

	private static void note(TmsCode.Operand o, int at, Set<Integer> reads, Set<Integer> writes) {
		for (int i = 0; i < o.size(); i++) {
			if (o.read()) {
				reads.add(at + i);
			}
			if (o.write()) {
				writes.add(at + i);
			}
		}
	}

	/** What a write to a register does to the distance it holds. */
	private static void write(TmsCode.Operand o, TmsCode c, Integer copied,
			TreeMap<Integer, Integer> held) {
		if (o == null || o.mode() != 0 || !o.write()) {
			return;
		}
		Integer was = held.get(o.register());
		int kind = c.op() >> 6;
		if ((c.op() & 0xF000) == 0xC000) { // MOV
			set(held, o.register(), copied);
		}
		else if ((c.op() & 0xFFE0) == 0x0220) { // AI
			set(held, o.register(), was == null ? null : was + (short) c.immediate());
		}
		else if (kind >= 0x16 && kind <= 0x19) { // INC, INCT, DEC, DECT
			int by = (kind & 1) + 1;
			set(held, o.register(), was == null ? null : was + (kind < 0x18 ? by : -by));
		}
		else {
			held.remove(o.register());
		}
	}

	private static void set(TreeMap<Integer, Integer> held, int register, Integer distance) {
		if (distance == null || distance < -BYTES || distance > 2 * BYTES) {
			held.remove(register);
		}
		else {
			held.put(register, distance);
		}
	}
}
