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

import java.util.ArrayList;
import java.util.Comparator;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.SortedMap;
import java.util.TreeMap;
import java.util.TreeSet;

import retromachines.dispatch.Formula.Op;
import retromachines.dispatch.OpcodeMeaning.Kind;
import retromachines.dispatch.OpcodeMeaning.Statement;

/**
 * The registers of a virtual machine (bead grm-m36q.25), told by what its opcodes do with cells:
 *
 * <ul>
 * <li>the accumulator gets the result of many different operations, each on itself and the same
 * second cell;
 * <li>that second cell is the other operand;
 * <li>the frame pointer is the cell from which opcodes load on both sides: local variables below
 * it, and above it the parameters that the caller has pushed.
 * </ul>
 *
 * <p>A music driver has none of them. It changes cells too, but by an operand or a constant, and
 * its voice pointer only leads to what comes after it. Where there is no accumulator, no other role
 * is given.
 *
 * @param accumulator the accumulator's cell
 * @param operand the cell of the other operand
 * @param frame the frame pointer's cell, or -1
 * @param parameters how far the first parameter is from the frame pointer, or -1
 * @param stack the stack pointer's cell, or -1
 */
record MachineRegisters(int accumulator, int operand, int frame, int parameters, int stack) {

	/** So many different operations have to work on a pair of cells; measured: 20 and none. */
	private static final int MIN_OPERATIONS = 5;
	/** So many places have to be used on each side of a frame pointer. */
	private static final int MIN_PLACES = 2;
	/** The numbers from here on are negative. */
	private static final int NEGATIVE = 0x8000;
	private static final int WORD = 0x10000;

	/** The accumulator and the other operand. */
	private record Pair(int accumulator, int operand) {}

	/**
	 * Finds the registers.
	 *
	 * @param meanings what the opcodes do
	 * @return the registers, or null when it is no such machine
	 */
	static MachineRegisters of(OpcodeMeanings.Result meanings) {
		Map<Pair, Set<Op>> operations = new HashMap<>();
		for (Statement s : statements(meanings)) {
			Formula to = s.place();
			Formula v = s.value();
			if (s.kind() != Kind.SET || to.op() != Op.CELL16 || v.y() == null || v.z() != null ||
				v.x().op() != Op.CELL16 || v.y().op() != Op.CELL16 || v.x().n() == v.y().n()) {
				continue;
			}
			if (v.x().n() == to.n() || v.y().n() == to.n()) {
				int other = v.x().n() == to.n() ? v.y().n() : v.x().n();
				operations.computeIfAbsent(new Pair(to.n(), other), p -> EnumSet.noneOf(Op.class))
						.add(v.op());
			}
		}
		Pair best = operations.keySet()
				.stream()
				.max(Comparator.comparingInt((Pair p) -> operations.get(p).size())
						.thenComparingInt(p -> -p.accumulator))
				.orElse(null);
		if (best == null || operations.get(best).size() < MIN_OPERATIONS) {
			return null;
		}
		int stack = meanings.stack() == null ? -1 : meanings.stack().n();
		return frame(meanings, best, stack);
	}

	private static MachineRegisters frame(OpcodeMeanings.Result meanings, Pair pair, int stack) {
		SortedMap<Integer, Set<Integer>> places = new TreeMap<>();
		for (Statement s : statements(meanings)) {
			List<Formula> parts = new ArrayList<>();
			for (Formula f : new Formula[] { s.place(), s.value(), s.when() }) {
				if (f != null) {
					parts.add(f);
				}
			}
			if (s.kind() == Kind.STORE) {
				parts.add(Formula.of(Op.LOAD16, s.place()));
			}
			parts.forEach(p -> p.visit(f -> {
				if (f.op() == Op.LOAD8 || f.op() == Op.LOAD16) {
					Formula at = f.x();
					if (at.op() == Op.ADD && at.x().op() == Op.CELL16 &&
						at.y().op() == Op.NUMBER) {
						places.computeIfAbsent(at.x().n(), n -> new TreeSet<>()).add(at.y().n());
					}
				}
			}));
		}
		int frame = -1;
		int first = -1;
		for (Map.Entry<Integer, Set<Integer>> e : places.entrySet()) {
			int cell = e.getKey();
			List<Integer> above = meanings.opcodes()
					.values()
					.stream()
					.flatMap(m -> parameterOf(m, cell).stream())
					.sorted()
					.toList();
			long below = e.getValue().stream().filter(n -> n >= NEGATIVE).count();
			if (cell != pair.accumulator && cell != pair.operand && cell != stack &&
				below >= MIN_PLACES && above.size() >= MIN_PLACES) {
				frame = cell;
				first = above.get(0);
			}
		}
		return new MachineRegisters(pair.accumulator, pair.operand, frame, first, stack);
	}

	/**
	 * The place above the frame pointer that an opcode loads, when that is all it does. A return
	 * takes the caller's registers from the frame as well, which are not parameters.
	 */
	private static List<Integer> parameterOf(OpcodeMeaning m, int frame) {
		if (m.statements().size() != 1 || m.statements().get(0).value() == null) {
			return List.of();
		}
		Formula v = m.statements().get(0).value();
		boolean above = v.op() == Op.LOAD16 && v.x().op() == Op.ADD &&
			v.x().x().equals(Formula.of(Op.CELL16, frame)) && v.x().y().op() == Op.NUMBER &&
			v.x().y().n() < NEGATIVE;
		return above ? List.of(v.x().y().n()) : List.of();
	}

	private static List<Statement> statements(OpcodeMeanings.Result meanings) {
		return meanings.opcodes().values().stream().flatMap(m -> m.statements().stream()).toList();
	}

	/** {@return short names for the cells, by address} */
	Map<Integer, String> names() {
		Map<Integer, String> names = new LinkedHashMap<>();
		names.put(accumulator, "acc");
		names.put(operand, "rhs");
		if (frame >= 0) {
			names.put(frame, "frame");
		}
		if (stack >= 0) {
			names.put(stack, "stack");
		}
		return names;
	}

	/**
	 * Names a place in the frame.
	 *
	 * @param offset how far it is from the frame pointer, in 16 bits
	 * @return {@code local_2} or {@code param1}, or null for the saved registers in between
	 */
	String variable(int offset) {
		if (offset >= NEGATIVE) {
			return "local_" + Integer.toHexString(WORD - offset);
		}
		int n = offset - parameters;
		return parameters < 0 || n < 0 || n % 2 != 0 ? null : "param" + (n / 2 + 1);
	}
}
