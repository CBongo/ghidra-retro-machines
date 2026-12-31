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
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.symbol.Reference;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

import retromachines.dispatch.BytecodeOpcode.EndKind;
import retromachines.dispatch.BytecodeOpcode.LengthKind;
import retromachines.dispatch.InterpreterDetector.Interpreter;
import retromachines.dispatch.StreamWalker.State;
import retromachines.dispatch.StreamWalker.Stream;

/**
 * Finds the loop with which a music driver looks ahead in a stream (bead grm-m36q.17).
 *
 * <p>Before a note ends, the driver has to know what comes next. So it copies the position of the
 * stream, and reads on from there up to the next note. It compares each opcode with the few that
 * matter, and skips the others with its table of lengths. Final Fantasy III {@code 05D4}: slur off
 * and roll off do their work here only, and their handlers in the table are a bare {@code RET}.
 * Nintendo's driver (F-Zero {@code 100A}, bead grm-m36q.20) leaves the copy alone and moves on with
 * the index register, which is 0 on the first pass.
 *
 * <p>The result is an {@link Interpreter} of its own, with the same opcodes. Each has the
 * instruction after the fetch as its handler: which way the comparisons go is settled by the
 * opcode. It is no second interpreter of the program, only another view of the first.
 */
final class LookAhead {

	/** The fewest opcodes a look-ahead compares with. */
	private static final int MIN_COMPARED = 2;
	/** How far from the fetch the comparisons may be. */
	private static final int REACH = 0x90;
	/** How far before the loop, or before its call, the position may be copied. */
	private static final int PROLOGUE = 24;
	private static final int MAX_CALLERS = 20;
	private static final int CMP_6502 = 0xc9;
	private static final int CMP_SPC700 = 0x68;

	private LookAhead() {
	}

	/**
	 * Finds the look-ahead of an interpreter.
	 *
	 * @param cpu the program
	 * @param i the interpreter
	 * @param monitor checked for each instruction
	 * @return the look-ahead, or null
	 * @throws CancelledException if the monitor is cancelled
	 */
	static Interpreter find(StreamWalker.Cpu cpu, Interpreter i, TaskMonitor monitor)
			throws CancelledException {
		if (i.slots()) {
			return null;
		}
		Set<Integer> opcodes = new HashSet<>();
		i.opcodes().forEach(o -> opcodes.add(o.opcode()));
		for (Instruction fetch : cpu.listing.getInstructions(true)) {
			monitor.checkCancelled();
			if (i.sites().contains(fetch.getMinAddress()) || fetch.getFallThrough() == null ||
				!fetch.getFlowType().isFallthrough() || !StreamWalker.loadsByte(cpu, fetch) ||
				compared(cpu, fetch, opcodes).size() < MIN_COMPARED) {
				continue;
			}
			Stream stream = copyRead(cpu, i.stream(), fetch);
			Interpreter found = stream == null ? null
					: follow(cpu, i, stream, compared(cpu, fetch, opcodes));
			if (found != null) {
				return found;
			}
		}
		return null;
	}

	/** The opcodes that the code behind {@code fetch} compares with. */
	private static Set<Integer> compared(StreamWalker.Cpu cpu, Instruction fetch,
			Set<Integer> opcodes) {
		int cmp = StreamWalker.isSpc700(cpu.program) ? CMP_SPC700 : CMP_6502;
		Set<Integer> found = new HashSet<>();
		for (Instruction n : cpu.listing.getInstructions(fetch.getMinAddress(), true)) {
			if (n.getMinAddress().getOffset() - fetch.getMinAddress().getOffset() > REACH) {
				break;
			}
			try {
				if ((n.getByte(0) & 0xff) == cmp && opcodes.contains(n.getByte(1) & 0xff)) {
					found.add(n.getByte(1) & 0xff);
				}
			}
			catch (MemoryAccessException e) {
				break;
			}
		}
		return found;
	}

	/** The stream {@code fetch} reads, when it does so through a copy of {@code of}'s position. */
	private static Stream copyRead(StreamWalker.Cpu cpu, Stream of, Instruction fetch) {
		long cell = StreamWalker.pointerCell(cpu, fetch);
		if (cell < 0 || cell == of.homeLo()) {
			return null;
		}
		Stream s =
			StreamWalker.trace(cpu, fetch, cell, StreamWalker.usesIndex(cpu, fetch), PROLOGUE,
				true);
		if (s.index() >= 0) {
			return null; // where in the copy it reads is not known
		}
		if (isCopy(of, s)) {
			return s;
		}
		Function routine =
			cpu.program.getFunctionManager().getFunctionContaining(fetch.getMinAddress());
		if (routine == null) {
			return null;
		}
		int callers = 0;
		for (Reference r : cpu.program.getReferenceManager()
				.getReferencesTo(routine.getEntryPoint())) {
			Instruction call = cpu.listing.getInstructionAt(r.getFromAddress());
			if (call != null && r.getReferenceType().isCall() && callers++ < MAX_CALLERS &&
				isCopy(of, StreamWalker.trace(cpu, call, cell, false, PROLOGUE, true))) {
				return new Stream(s.fetch(), cell, of.homeLo(), of.homeHi(), -1, s.start(),
					s.usesY(), Map.of());
			}
		}
		return null;
	}

	private static boolean isCopy(Stream of, Stream s) {
		return s.homeLo() == of.homeLo() && s.homeHi() == of.homeHi();
	}

	/**
	 * Follows the loop for each opcode; null when it does not come back for most of them. It says
	 * how long an opcode is unless it compares with that one: Final Fantasy III reads the operand
	 * of {@code dc} as the next command.
	 */
	private static Interpreter follow(StreamWalker.Cpu cpu, Interpreter i, Stream stream,
			Set<Integer> compared) {
		Address after = cpu.listing.getInstructionAt(stream.fetch()).getFallThrough();
		Set<Address> sites = Set.of(stream.fetch());
		List<BytecodeOpcode> out = new ArrayList<>();
		int skipped = 0;
		for (BytecodeOpcode o : i.opcodes()) {
			State state = StreamWalker.entering(cpu, stream, null, o.opcode(), after);
			if (state == null) {
				return null;
			}
			StreamWalker w = new StreamWalker(cpu, stream, true, null, sites);
			w.go(state, after);
			BytecodeOpcode ahead = new BytecodeOpcode(o.opcode(), after, w.operands, w.effects,
				w.ends, w.isComplete(), w.code, null, 0);
			// a routine that only returns the next byte is no loop
			boolean comesBack = ahead.lengthKind() == LengthKind.PROVEN &&
				ahead.ends().stream().anyMatch(e -> e.kind() == EndKind.NEXT);
			skipped += comesBack ? 1 : 0;
			out.add(comesBack && !compared.contains(o.opcode()) ? ahead.skippedBy(ahead.length())
					: ahead);
		}
		return skipped * 2 < out.size() ? null
				: new Interpreter(stream, i.jump(), i.table(), i.highTable(), out, false, true,
					null, sites, null, null, Set.of());
	}
}
