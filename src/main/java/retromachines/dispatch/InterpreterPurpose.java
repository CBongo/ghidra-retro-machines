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
import java.util.Arrays;
import java.util.Deque;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.SortedMap;
import java.util.SortedSet;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.stream.Collectors;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.util.exception.CancelledException;
import ghidra.util.exception.InvalidInputException;
import ghidra.util.task.TaskMonitor;

import retromachines.dispatch.BytecodeOpcode.Effect;
import retromachines.dispatch.InterpreterDetector.Interpreter;
import retromachines.nes.NesRomLoader;
import retromachines.support.AnnotationGuard;

/**
 * What an interpreter is for (bead grm-m36q.24), told by the hardware that its opcodes write to.
 * The opcodes themselves do not tell: a sound driver and a script both jump, repeat and set cells.
 *
 * <p>Only the handlers, the code after the fetch, and what they call two calls deep count. The
 * callers of the dispatcher soon lead to the main loop, which writes to everything (measured on 25
 * interpreters of NES games).
 */
final class InterpreterPurpose {

	private static final int CALL_DEPTH = 2;
	/** The NES register that switches the sound channels on and off. */
	private static final int CHANNEL_SWITCH = 0x4015;
	/** So many registers are named; the others are counted. */
	private static final int MAX_NAMED = 3;
	/** Far more than any set of handlers; a guard against following a whole game. */
	private static final int MAX_INSTRUCTIONS = 20000;

	private final Program program;
	private final TaskMonitor monitor;
	/** The registers, with the handlers that lead to a write of each. */
	private final SortedMap<Address, SortedSet<Address>> sound = new TreeMap<>();
	private final SortedMap<Address, SortedSet<Address>> picture = new TreeMap<>();
	private final Set<Address> seen = new HashSet<>();

	private InterpreterPurpose(Program program, TaskMonitor monitor) {
		this.program = program;
		this.monitor = monitor;
	}

	/** What the name of a stream or a type begins with when nobody has named the interpreter. */
	private static final List<String> PREFIXES =
		List.of("bytecode_", "sound_", "picture_", "script_");

	/**
	 * {@return the prefix for names, such as {@code sound_}}
	 *
	 * @param purpose what {@link #of} said, or null
	 */
	static String prefix(String purpose) {
		return purpose == null || purpose.startsWith("sound and picture") ? "bytecode_"
				: purpose.startsWith("general script") ? "script_"
						: purpose.substring(0, purpose.indexOf(':')) + "_";
	}

	/** {@return the names that {@code name} could have had before its purpose was known} */
	static List<String> formerNames(String name) {
		return PREFIXES.stream()
				.filter(name::startsWith)
				.findFirst()
				.map(own -> PREFIXES.stream()
						.filter(p -> !p.equals(own))
						.map(p -> p + name.substring(own.length()))
						.toList())
				.orElse(List.of());
	}

	/**
	 * Labels a place. More code can be known than in an earlier run, and with it the purpose: then
	 * the label of that run gets the new name.
	 *
	 * @param program the program
	 * @param at the place
	 * @param name the name
	 * @throws InvalidInputException if the name cannot be used
	 */
	static void label(Program program, Address at, String name) throws InvalidInputException {
		List<String> former = formerNames(name);
		for (Symbol s : program.getSymbolTable().getSymbols(at)) {
			if (s.getSource() == SourceType.ANALYSIS && former.contains(s.getName())) {
				s.delete();
			}
		}
		AnnotationGuard.applyLabel(program, at, name, SourceType.ANALYSIS);
	}

	/**
	 * Says what an interpreter is for.
	 *
	 * @param program the program
	 * @param i the interpreter
	 * @param stack whether it has a stack of its own
	 * @param trace whether to print which handler leads to which register
	 * @param monitor for cancelling
	 * @return the purpose and how it is known, or null when nothing tells it
	 * @throws CancelledException if cancelled
	 */
	static String of(Program program, Interpreter i, boolean stack, boolean trace,
			TaskMonitor monitor)
			throws CancelledException {
		if ("SPC700".equals(program.getLanguage().getProcessor().toString())) {
			return "sound: runs on the sound processor";
		}
		if (NesRomLoader.NAME.equals(program.getExecutableFormat())) {
			InterpreterPurpose p = new InterpreterPurpose(program, monitor);
			for (BytecodeOpcode o : i.opcodes()) {
				p.walk(o.handler(), i);
			}
			for (Address site : i.sites()) { // the notes of a driver do not go through the table
				p.walk(site, i);
			}
			if (trace) {
				p.sound.forEach((at, by) -> System.out.println(
					"INTERP-FOR " + i.jump() + " " + i.table() + " sound " + at + " by " + by));
				p.picture.forEach((at, by) -> System.out.println(
					"INTERP-FOR " + i.jump() + " " + i.table() + " picture " + at + " by " + by));
			}
			// a script can switch the sound off, which does not make it a sound driver
			if (p.sound.keySet().stream().allMatch(a -> a.getOffset() == CHANNEL_SWITCH)) {
				p.sound.clear();
			}
			if (!p.sound.isEmpty() || !p.picture.isEmpty()) {
				SortedSet<Address> both = new TreeSet<>(p.sound.keySet());
				both.addAll(p.picture.keySet());
				return (p.picture.isEmpty() ? "sound" : p.sound.isEmpty() ? "picture"
						: "sound and picture") +
					": writes " + p.named(both);
			}
		}
		boolean calls = !i.opcodes(Effect.NATIVE).isEmpty() ||
			!i.opcodes(Effect.NATIVE_COMPUTED).isEmpty();
		return stack && calls ? "general script: has a stack and calls native code" : null;
	}

	private void walk(Address handler, Interpreter i) throws CancelledException {
		Set<Address> from = new LinkedHashSet<>(Set.of(handler));
		seen.clear();
		for (int depth = 0; depth <= CALL_DEPTH && !from.isEmpty(); depth++) {
			Set<Address> called = new LinkedHashSet<>();
			walk(from, called, handler, i);
			from.clear();
			from.addAll(called);
		}
	}

	private void walk(Set<Address> from, Set<Address> called, Address handler, Interpreter i)
			throws CancelledException {
		Deque<Address> todo = new ArrayDeque<>(from);
		while (!todo.isEmpty() && seen.size() < MAX_INSTRUCTIONS) {
			monitor.checkCancelled();
			Address at = todo.pop();
			Instruction instr = program.getListing().getInstructionAt(at);
			// a handler that jumps back to the fetch is at its end
			if (instr == null || (i.sites().contains(at) && !at.equals(handler)) ||
				!seen.add(at)) {
				continue;
			}
			note(instr, handler);
			if (instr.getFlowType().isCall()) {
				for (Address to : instr.getFlows()) {
					Function f = program.getFunctionManager().getFunctionAt(to);
					Function real = f == null || !f.isThunk() ? null : f.getThunkedFunction(true);
					called.add(real == null ? to : real.getEntryPoint());
				}
			}
			else {
				todo.addAll(Arrays.asList(instr.getFlows()));
			}
			if (instr.getFallThrough() != null) {
				todo.add(instr.getFallThrough());
			}
		}
	}

	/** Notes the registers that an instruction writes; an indexed store has a DATA reference. */
	private void note(Instruction instr, Address handler) {
		for (Reference r : instr.getReferencesFrom()) {
			if (r.isMemoryReference() && !r.getReferenceType().isFlow() &&
				(r.getReferenceType().isWrite() || stores(instr))) {
				Address to = r.getToAddress();
				if (isSound(to.getOffset())) {
					sound.computeIfAbsent(to, a -> new TreeSet<>()).add(handler);
				}
				else if (isPicture(to.getOffset())) {
					picture.computeIfAbsent(to, a -> new TreeSet<>()).add(handler);
				}
			}
		}
	}

	private static boolean stores(Instruction instr) {
		return Arrays.stream(instr.getPcode())
				.anyMatch(op -> op.getOpcode() == PcodeOp.STORE);
	}

	/** The channels, and the register that switches them on. */
	private static boolean isSound(long at) {
		return (at >= 0x4000 && at <= 0x4013) || at == CHANNEL_SWITCH;
	}

	/**
	 * Where sprites, the scroll position and what is drawn go. A sound driver can turn the picture
	 * off and on ($2000, $2001) so as not to be interrupted, so those say nothing.
	 */
	private static boolean isPicture(long at) {
		return (at >= 0x2003 && at <= 0x2007) || at == 0x4014;
	}

	private String named(SortedSet<Address> registers) {
		List<String> names = registers.stream().limit(MAX_NAMED).map(a -> {
			Symbol s = program.getSymbolTable().getPrimarySymbol(a);
			return s == null || s.isDynamic() ? "$" + a.toString(false) : s.getName();
		}).toList();
		int more = registers.size() - names.size();
		return names.stream().collect(Collectors.joining(", ")) +
			(more > 0 ? " and " + more + " more" : "");
	}
}
