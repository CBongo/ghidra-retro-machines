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

import java.util.LinkedHashSet;
import java.util.Set;
import java.util.TreeMap;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressOutOfBoundsException;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

import retromachines.dispatch.BytecodeStreams.Command;
import retromachines.dispatch.InterpreterDetector.Interpreter;
import retromachines.dispatch.StreamWalker.Word;
import retromachines.support.FunctionCreator;

/**
 * Creates functions at the native routines that bytecode calls (bead grm-m36q.6). No instruction
 * refers to such a routine: its address is only an operand in a stream. Romance of the Three
 * Kingdoms II {@code E103}: {@code E9 E6 EE 06} calls {@code EEE6}.
 *
 * <p>Two things must hold. {@link BytecodeStreams#nativeTarget} must know the bank, and the bytes
 * must be free and decode as code. A stream is followed only over commands of certain length, so an
 * operand is not a byte of something else. The same goes for the routines in other banks that
 * {@link BytecodeFarCalls} finds.
 */
final class BytecodeNativeCalls {

	private static final int JSR = 0x20;
	private static final int JMP = 0x4c;

	private final Program program;
	private final Interpreter interpreter;
	private final BytecodeStreams streams;
	/** What became of each routine, for the trace. */
	private final Set<String> notes = new LinkedHashSet<>();

	/**
	 * Creates the pass.
	 *
	 * @param program the program
	 * @param interpreter the interpreter
	 * @param streams its streams, already written to the listing
	 */
	BytecodeNativeCalls(Program program, Interpreter interpreter, BytecodeStreams streams) {
		this.program = program;
		this.interpreter = interpreter;
		this.streams = streams;
	}

	/**
	 * Creates the functions that are missing.
	 *
	 * @param monitor checked for each routine
	 * @return how many were created
	 * @throws CancelledException if the monitor is cancelled
	 */
	int apply(TaskMonitor monitor) throws CancelledException {
		TreeMap<Address, Address> routines = new TreeMap<>();
		for (Command c : streams.commands.values()) {
			for (Word w : c.words()) {
				if (w.use() != BytecodeOpcode.Operand.NATIVE) {
					continue;
				}
				Address to = streams.nativeTarget(c, w);
				if (to != null) {
					routines.putIfAbsent(to, c.at());
				}
				else {
					notes.add(String.format("%04x from %s: bank not known", w.value(), c.at()));
				}
			}
		}
		streams.farCalls.forEach(
			(at, targets) -> targets.forEach(to -> routines.putIfAbsent(to, at)));
		Listing listing = program.getListing();
		int made = 0;
		for (Address to : routines.keySet()) {
			monitor.checkCancelled();
			if (program.getFunctionManager().getFunctionAt(to) != null) {
				continue;
			}
			String what = "not code";
			if (mayBeCode(to)) {
				if (listing.getInstructionAt(to) == null) {
					listing.clearCodeUnits(to, to, false); // at most a placeholder
					new DisassembleCommand(new AddressSet(to), stubAt(to), true).applyTo(program,
						monitor);
				}
				boolean done = listing.getInstructionAt(to) != null &&
					FunctionCreator.create(program, to, monitor);
				made += done ? 1 : 0;
				what = done ? "created" : "could not be created";
			}
			notes.add(to + " from " + routines.get(to) + ": " + what);
		}
		return made;
	}

	/** Prints each routine that was no function yet, and why one is left out. */
	void trace() {
		notes.forEach(n -> System.out.println("INTERP-NATIVE " + interpreter.jump() + " " +
			interpreter.table() + " " + n));
	}

	/**
	 * The instructions of a routine that only calls the interpreter, perhaps after a jump, or null
	 * for any other. A stream follows the call. Decoded as code, it would lead into other streams.
	 */
	private AddressSet stubAt(Address to) {
		if (!interpreter.opcodes(BytecodeOpcode.Effect.RESUME).isEmpty()) {
			return null;
		}
		AddressSet stub = new AddressSet();
		Address at = to;
		for (int n = 0; n < 2 && at != null; n++) {
			try {
				int opcode = program.getMemory().getByte(at) & 0xff;
				int target = program.getMemory().getShort(at.add(1)) & 0xffff;
				stub.add(at, at.add(2));
				if (opcode == JSR) {
					return streams.inlineEntries.stream().anyMatch(e -> e.getOffset() == target)
							? stub
							: null;
				}
				at = opcode == JMP ? streams.resolve(at.getAddressSpace(), target) : null;
			}
			catch (MemoryAccessException | AddressOutOfBoundsException e) {
				return null; // at the end of the loaded bytes
			}
		}
		return null;
	}

	/** Whether {@code to} is code, or a free byte where code decodes at least up to a call. */
	private boolean mayBeCode(Address to) {
		Listing listing = program.getListing();
		return listing.getInstructionAt(to) != null ||
			(BytecodeStreams.isFree(listing, to) &&
				InlineJumpTableDispatch.decodesAsCode(program, to, true));
	}
}
