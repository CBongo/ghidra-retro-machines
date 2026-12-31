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
import java.util.Collection;
import java.util.Deque;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.symbol.Reference;

import retromachines.dispatch.StreamWalker.Stream;

/**
 * Finds the other places where a driver fetches its next opcode (bead grm-m36q.8).
 *
 * <p>Konami's music driver (Contra {@code 825C}) tests the voice and the kind of sound first, and
 * each case has a fetch of its own; only one of them leads to the table. A handler that goes on
 * comes to any of them. They are told from the fetch of an operand by where the choice is made: at
 * a place that several handlers jump to, from which the known fetch is reached with the position
 * left alone.
 */
final class OtherFetches {

	/** How many instructions before a fetch, or after a choice, are looked at. */
	private static final int REACH = 40;
	/** The fewest ways in to a place where opcodes begin, and the fewest handlers that use it. */
	private static final int MIN_WAYS_IN = 3;
	private static final int MIN_HANDLERS = 2;

	private final StreamWalker.Cpu cpu;
	private final Stream stream;

	private OtherFetches(StreamWalker.Cpu cpu, Stream stream) {
		this.cpu = cpu;
		this.stream = stream;
	}

	/**
	 * The other fetches of the next opcode.
	 *
	 * @param cpu the program
	 * @param stream the stream
	 * @param sites the fetches known so far, all of them loads
	 * @param handlers the code that each handler comes to
	 * @return the fetches that are not in {@code sites}, perhaps none
	 */
	static Set<Address> find(StreamWalker.Cpu cpu, Stream stream, Set<Address> sites,
			Collection<Set<Address>> handlers) {
		OtherFetches f = new OtherFetches(cpu, stream);
		Set<Address> known = new HashSet<>(sites);
		Deque<Address> work = new ArrayDeque<>(sites);
		while (!work.isEmpty()) {
			for (Address begin : f.before(work.remove())) {
				if (f.waysIn(begin).size() >= MIN_WAYS_IN && handlers.stream()
						.filter(code -> code.contains(begin))
						.count() >= MIN_HANDLERS) {
					for (Address fetch : f.after(begin)) {
						if (known.add(fetch)) {
							work.add(fetch);
						}
					}
				}
			}
		}
		known.removeAll(sites);
		return known;
	}

	/**
	 * The places between a handler and the next fetch where the interpreter has work of its own.
	 *
	 * @param cpu the program
	 * @param stream the stream
	 * @param begin where the interpreter goes on: a fetch, or the call of the routine that does it
	 * @param handlers the code that each handler comes to
	 * @return places that several handlers go to
	 */
	static Set<Address> heads(StreamWalker.Cpu cpu, Stream stream, Address begin,
			Collection<Set<Address>> handlers) {
		OtherFetches f = new OtherFetches(cpu, stream);
		Set<Address> found = f.before(begin);
		found.removeIf(at -> f.waysIn(at).size() < MIN_WAYS_IN ||
			handlers.stream().filter(code -> code.contains(at)).count() < MIN_HANDLERS);
		return found;
	}

	/** The places from which {@code fetch} is reached with the position left alone. */
	private Set<Address> before(Address fetch) {
		Set<Address> found = new HashSet<>();
		Deque<Address> work = new ArrayDeque<>(List.of(fetch));
		while (!work.isEmpty() && found.size() < REACH) {
			for (Address from : waysIn(work.remove())) {
				Instruction instr = cpu.listing.getInstructionAt(from);
				if (instr != null && leavesPosition(instr) && found.add(from)) {
					work.add(from);
				}
			}
		}
		return found;
	}

	/** The first fetches after {@code begin}, whichever way the branches go. */
	private Set<Address> after(Address begin) {
		Set<Address> found = new HashSet<>();
		Set<Address> seen = new HashSet<>(Set.of(begin));
		Deque<Address> work = new ArrayDeque<>(seen);
		while (!work.isEmpty() && seen.size() < REACH) {
			Instruction instr = cpu.listing.getInstructionAt(work.remove());
			if (instr == null) {
				continue;
			}
			if (isFetch(instr)) {
				found.add(instr.getMinAddress());
			}
			else if (leavesPosition(instr)) {
				List<Address> next = new ArrayList<>(List.of(instr.getFlows()));
				if (instr.getFallThrough() != null) {
					next.add(instr.getFallThrough());
				}
				next.stream().filter(seen::add).forEach(work::add);
			}
		}
		return found;
	}

	/** The instructions that go on at {@code at}, without the calls. */
	private Set<Address> waysIn(Address at) {
		Set<Address> found = new HashSet<>();
		Instruction above = cpu.listing.getInstructionBefore(at);
		if (above != null && at.equals(above.getFallThrough())) {
			found.add(above.getMinAddress());
		}
		for (Reference r : cpu.program.getReferenceManager().getReferencesTo(at)) {
			Instruction from = cpu.listing.getInstructionAt(r.getFromAddress());
			if (r.getReferenceType().isFlow() && from != null && isPlain(from)) {
				found.add(r.getFromAddress());
			}
		}
		return found;
	}

	private boolean isFetch(Instruction instr) {
		return StreamWalker.loadsByte(cpu, instr) &&
			StreamWalker.usesIndex(cpu, instr) == stream.usesY() &&
			StreamWalker.pointerCell(cpu, instr) == stream.cell();
	}

	/** Whether {@code instr} neither reads the stream, moves the position, nor calls. */
	private boolean leavesPosition(Instruction instr) {
		if (!isPlain(instr) || isFetch(instr)) {
			return false;
		}
		for (PcodeOp op : cpu.pcode(instr)) {
			Varnode out = op.getOutput();
			if (op.getOpcode() == PcodeOp.STORE ||
				(out != null && (isIndex(out) || isPosition(out)))) {
				return false;
			}
		}
		return true;
	}

	/**
	 * Whether {@code instr} neither calls, returns, nor jumps to a computed address. A jump to a
	 * function has a flow override that makes it a call, so its p-code is asked.
	 */
	private boolean isPlain(Instruction instr) {
		for (PcodeOp op : cpu.pcode(instr)) {
			switch (op.getOpcode()) {
				case PcodeOp.CALL, PcodeOp.CALLIND, PcodeOp.BRANCHIND, PcodeOp.RETURN -> {
					return false;
				}
				default -> {
					// goes on, or branches
				}
			}
		}
		return true;
	}

	private boolean isIndex(Varnode out) {
		Register y = cpu.index;
		return stream.usesY() && out.isRegister() && out.getOffset() == y.getOffset();
	}

	private boolean isPosition(Varnode out) {
		if (out.isRegister() || out.isUnique()) {
			return false;
		}
		for (int i = 0; i < out.getSize(); i++) {
			long at = out.getOffset() + i;
			if (at == stream.cell() || at == stream.cell() + 1 || at == stream.homeLo() ||
				at == stream.homeHi() || at == stream.index()) {
				return true;
			}
		}
		return false;
	}
}
