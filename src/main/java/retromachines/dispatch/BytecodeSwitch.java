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
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.SortedMap;
import java.util.TreeMap;

import ghidra.program.model.address.Address;
import ghidra.program.model.mem.MemoryAccessException;

import retromachines.dispatch.BytecodeOpcode.Operand;
import retromachines.dispatch.InterpreterDetector.Interpreter;
import retromachines.dispatch.StreamWalker.Word;

/**
 * A command that goes on at an address from a table inside itself, chosen by a value in memory
 * (bead grm-m36q.9). Romance of the Three Kingdoms II {@code D5}: a number to add to the value,
 * the number of cases, the address for any other value, and one address per case.
 *
 * <p>The handler is not modelled but run, with one value after the other, to see which word of the
 * command each takes. The values worth trying are those that an operand turns into 0, and the ones
 * after them, until one takes a word that was taken before: the handler itself says where the table
 * ends. The words must lie side by side, and values far from the cases must add none.
 *
 * @param length the length of the command
 * @param words the addresses, in the order of the table
 * @param operands the use of the operand bytes, by offset
 * @param cell where the value is, or its low byte
 */
record BytecodeSwitch(int length, List<Word> words, SortedMap<Integer, Operand> operands,
		int cell) {

	private static final int MAX_CASES = 256;
	/** Values that belong to no case, unless the handler has no limit. */
	private static final int[] FAR = { 0, 1, 0x7f, 0x80, 0xff, 0x100, 0x1000, 0x7fff, 0x8000,
		0xfffe, 0xffff };

	/**
	 * Looks for a switch.
	 *
	 * @param cpu the program
	 * @param interpreter the interpreter
	 * @param at the command
	 * @param first the walk of the command with the value not known
	 * @return the switch, or null if the command is none
	 */
	static BytecodeSwitch find(StreamWalker.Cpu cpu, Interpreter interpreter, Address at,
			StreamWalker first) {
		List<Long> cells = List.copyOf(first.real().inputs);
		if (cells.isEmpty() || cells.size() > 2 ||
			(cells.size() == 2 && cells.get(1) != cells.get(0) + 1)) {
			return null;
		}
		Trial trial = new Trial(cpu, interpreter, at, cells);
		return trial.run(first) ? trial.result() : null;
	}

	/** The runs of one command. */
	private static final class Trial {
		private final StreamWalker.Cpu cpu;
		private final Interpreter interpreter;
		private final Address at;
		private final List<Long> cells;
		private final int mask;
		private final SortedMap<Integer, Word> taken = new TreeMap<>();
		private final SortedMap<Integer, Operand> operands = new TreeMap<>();
		private int reach;

		Trial(StreamWalker.Cpu cpu, Interpreter interpreter, Address at, List<Long> cells) {
			this.cpu = cpu;
			this.interpreter = interpreter;
			this.at = at;
			this.cells = cells;
			mask = cells.size() == 1 ? 0xff : 0xffff;
		}

		/** Whether every value tried takes a word of one table. */
		boolean run(StreamWalker first) {
			Set<Integer> starts = new LinkedHashSet<>();
			starts.add(0);
			for (int offset : first.operands.keySet()) {
				int operand = operandAt(offset);
				starts.add(-operand & mask);
				starts.add(operand & mask);
			}
			for (int start : starts) {
				int n = 0;
				Boolean fresh = take(start);
				while (fresh != null && fresh && ++n < MAX_CASES) {
					fresh = take(start + n & mask);
				}
				if (fresh == null || fresh) {
					return false; // not a jump by a word of the command, or no end to the table
				}
			}
			for (int value : FAR) {
				Boolean fresh = take(value & mask);
				if (fresh == null || fresh) {
					return false;
				}
			}
			return taken.size() > 1 &&
				taken.lastKey() - taken.firstKey() == 2 * (taken.size() - 1);
		}

		private int operandAt(int offset) {
			try {
				return (cpu.program.getMemory().getByte(at.add(offset)) & 0xff) |
					(cpu.program.getMemory().getByte(at.add(offset + 1L)) & 0xff) << 8;
			}
			catch (MemoryAccessException e) {
				return 0;
			}
		}

		/** Runs the handler with {@code value}: whether it takes a new word; null if none. */
		private Boolean take(int value) {
			Map<Long, Integer> given = new HashMap<>();
			for (int i = 0; i < cells.size(); i++) {
				given.put(cells.get(i), value >> (8 * i) & 0xff);
			}
			StreamWalker w = StreamWalker.run(cpu, interpreter, at, given, reach);
			List<Word> to =
				w.real().words.stream().filter(x -> x.use() == Operand.STREAM).toList();
			if (!w.isComplete() || w.real().next.size() != 1 || to.size() != 1 ||
				to.get(0).value() != w.real().next.first() ||
				to.get(0).hi() != to.get(0).lo() + 1) {
				return null;
			}
			w.operands.forEach((offset, use) -> operands.merge(offset, use,
				(x, y) -> x.compareTo(y) >= 0 ? x : y));
			reach = Math.max(reach, operands.lastKey());
			return taken.putIfAbsent(to.get(0).lo(), to.get(0)) == null;
		}

		/** {@return the switch the runs have shown} */
		BytecodeSwitch result() {
			return new BytecodeSwitch(operands.lastKey() + 1, new ArrayList<>(taken.values()),
				operands, cells.get(0).intValue());
		}
	}
}
