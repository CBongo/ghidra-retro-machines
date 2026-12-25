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

import java.math.BigInteger;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.SortedMap;
import java.util.TreeMap;

import ghidra.program.disassemble.Disassembler;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressOutOfBoundsException;
import ghidra.program.model.address.AddressOverflowException;
import ghidra.program.model.lang.InstructionBlock;
import ghidra.program.model.lang.Register;
import ghidra.program.model.lang.RegisterValue;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.ByteMemBufferImpl;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.scalar.Scalar;
import ghidra.util.task.TaskMonitor;

/**
 * Finds how many bytes after a GPL {@code CALL} belong to the called routine (bead grm-1.12.27).
 * {@code FETCH} takes the byte at the return address and moves that address on, so the count is the
 * number of {@code FETCH}es on the way to a return. Three kinds of routine are understood: one with the
 * same number on every path, a loop that ends when a fetched byte equals a constant, and one that tests
 * the bytes it fetches; that is followed with the bytes of the call at hand.
 */
final class GplInlineBytes {

	/** The routine's count depends on something else, or its code cannot be followed. */
	static final int UNKNOWN = -1;
	/** No way to a return has been found: the routine has none, or only by way of itself. */
	private static final int NEVER = -2;
	private static final int MOST_ROUNDS = 12;
	private static final int MOST_STATES = 1500;
	private static final int LONGEST_LIST = 256;
	private static final int LONGEST_INSTRUCTION = 16;
	/** The number of instructions in which an RTN is looked for. */
	private static final int SOON = 8;
	/** The byte of the scratchpad that points to the last return address of GPL. */
	private static final int RETURN_STACK = 0x8373;

	/**
	 * What a routine takes.
	 *
	 * @param count the number of bytes, or {@link #UNKNOWN}
	 * @param marker when positive or zero, the bytes go up to and with the first one of this value
	 * @param returns whether it comes back to its caller; an error exit does not
	 */
	private record Taken(int count, int marker, boolean returns) {
		Taken(int count) {
			this(count, UNKNOWN, true);
		}
	}

	private static final Taken NOT_KNOWN = new Taken(UNKNOWN);

	private final Program program;
	private final Disassembler decoder;
	private final Register fmtField;
	private final Register contextField;
	private final Register condition;
	private final boolean extendedBasic;
	private final Map<Address, Instruction> decoded = new HashMap<>();
	private final Map<Question, Taken> answers = new HashMap<>();
	private final Map<Question, Taken> assumed = new HashMap<>();
	private final Map<Question, Taken> round = new HashMap<>();
	private final SortedMap<Address, Instruction> reached = new TreeMap<>();
	private int depth;
	private final Set<Address> always = new HashSet<>();
	private final Set<Address> maybe = new HashSet<>();

	GplInlineBytes(Program program) {
		this.program = program;
		decoder = Disassembler.getDisassembler(program, false, false, false, TaskMonitor.DUMMY, null);
		fmtField = program.getRegister("fmt");
		condition = program.getRegister("COND");
		contextField = program.getLanguage().getContextBaseRegister();
		extendedBasic = ExtendedBasicXml.applies(program);
	}

	/** Whether {@code instr} runs one of the cartridge's own {@code XML} routines that {@link ExtendedBasicXml} knows. */
	private boolean isKnownXml(Instruction instr) {
		return extendedBasic && instr.getMnemonicString().equals("XML");
	}

	/** Whether {@code instr}, a {@code CALL} or an {@code XML}, does not go on to what follows it. */
	boolean neverReturns(Instruction instr) {
		return instr.getFlowType().isCall() ? !of(instr).returns()
				: isKnownXml(instr) && ExtendedBasicXml.neverReturns(program, instr);
	}

	/** Whether {@code instr} is an {@code XML} that acts as a {@code CASE}. */
	boolean isCase(Instruction instr) {
		return isKnownXml(instr) && ExtendedBasicXml.isCase(program, instr);
	}

	/**
	 * The number of bytes after {@code call}, a {@code CALL} or an {@code XML}, that are not code, or a
	 * negative number.
	 */
	int after(Instruction call) {
		if (!call.getFlowType().isCall()) {
			return isKnownXml(call) ? ExtendedBasicXml.bytes(program, call) : 0;
		}
		Taken taken = of(call);
		if (taken.marker() < 0) {
			return taken.count();
		}
		try {
			for (int n = 0; n < LONGEST_LIST; n++) {
				Address at = call.getMinAddress().addNoWrap(call.getLength() + n);
				if ((program.getMemory().getByte(at) & 0xFF) == taken.marker()) {
					return n + 1;
				}
			}
		}
		catch (MemoryAccessException | AddressOverflowException e) {
			// The list leaves the image.
		}
		return UNKNOWN;
	}

	/** What the routine that {@code call} calls takes there. */
	private Taken of(Instruction call) {
		Address[] to = call.getFlows();
		if (to.length != 1) {
			return NOT_KNOWN;
		}
		if (inConsole(to[0])) {
			return new Taken(consoleTakes(to[0]));
		}
		Taken taken = solve(new Question(to[0], null));
		return taken.marker() >= 0 || taken.count() != UNKNOWN ? taken
				: solve(new Question(to[0], call.getMinAddress().add(call.getLength())));
	}

	/**
	 * Whether {@code at} is in a console GROM that is not loaded.
	 */
	private boolean inConsole(Address at) {
		return at.getOffset() < TiGrom.BASE &&
			!program.getMemory().getAllInitializedAddressSet().contains(at);
	}

	/**
	 * What the console's routines take, read from the console GROMs (994a_grom0, 1 and 2 of MAME's
	 * ti99_4a). >0010, the link to a device's or a subprogram's machine code, takes a byte that says
	 * which. >001C and >001E fetch too, but how much is not known. The others that the table at >0010
	 * leads to take nothing.
	 */
	private static int consoleTakes(Address at) {
		return switch ((int) at.getOffset()) {
			case 0x0010 -> 1;
			case 0x001a -> 2;
			case 0x001c, 0x001e -> UNKNOWN;
			default -> 0;
		};
	}

	/** What the routine at {@code entry} takes: from the bytes at {@code arguments}, or from any if null. */
	private record Question(Address entry, Address arguments) {
	}

	/**
	 * Routines can call each other in a circle, so this is a fixed point: a routine is first taken never
	 * to return, which makes a way through itself count for nothing, and all is worked out again until
	 * the answers are the assumptions.
	 */
	private Taken solve(Question question) {
		Taken known = answers.get(question);
		if (known == null) {
			known = round.get(question);
		}
		if (known != null) {
			return known;
		}
		if (depth > 0) {
			return answer(question);
		}
		for (int i = 0; i < MOST_ROUNDS; i++) {
			round.clear();
			Taken taken = answer(question);
			boolean stable = round.equals(assumed);
			assumed.clear();
			assumed.putAll(round);
			if (stable) {
				answers.putAll(round);
				return taken;
			}
		}
		answers.put(question, NOT_KNOWN);
		return NOT_KNOWN;
	}

	private Taken answer(Question question) {
		round.put(question, assumed.getOrDefault(question, new Taken(NEVER)));
		depth++;
		Taken taken = follow(question.entry(), question.arguments(), false);
		if (taken.count() == UNKNOWN && question.arguments() == null) {
			taken = marker(question.entry());
			if (taken.marker() < 0) {
				taken = follow(question.entry(), null, true);
			}
		}
		depth--;
		round.put(question, taken);
		return taken;
	}

	/**
	 * A place in the routine.
	 *
	 * @param fetched the number of bytes fetched so far
	 * @param clear whether the condition is known to be clear, so that a BR jumps
	 */
	private record State(Address at, int fetched, boolean clear) {
	}

	/**
	 * How many bytes are fetched on the way from {@code entry} to a return, {@link #UNKNOWN} when that is
	 * not one number, or {@link #NEVER}.
	 *
	 * @param arguments the bytes after one call, which decide the tests made on them, or null to find a
	 *            number that holds for every call
	 * @param exits whether a way ends where it gives up the callers. When all that end do so, the result is
	 *            the number on the way there, and the routine does not return
	 */
	private Taken follow(Address entry, Address arguments, boolean exits) {
		Set<State> seen = new HashSet<>();
		Map<Address, Integer> fetched = new HashMap<>();
		ArrayDeque<State> todo = new ArrayDeque<>();
		todo.add(new State(entry, 0, true)); // CALL leaves the condition clear
		int result = NEVER;
		int givenUp = NEVER;
		while (!todo.isEmpty()) {
			State state = todo.remove();
			if (!seen.add(state)) {
				continue;
			}
			int n = state.fetched();
			Integer before = fetched.putIfAbsent(state.at(), n);
			if (seen.size() > MOST_STATES || n > LONGEST_LIST ||
				(arguments == null && before != null && before != n)) {
				return NOT_KNOWN;
			}
			boolean console = inConsole(state.at()); // which returns to our caller
			Instruction instr = console ? null : decode(state.at());
			if (console) {
				if (consoleTakes(state.at()) == UNKNOWN) {
					return NOT_KNOWN;
				}
				n += consoleTakes(state.at());
			}
			if (console || (instr != null && instr.getMnemonicString().startsWith("RTN") &&
				instr.getFlowType().isTerminal())) {
				if (result != NEVER && result != n) {
					return NOT_KNOWN;
				}
				result = n;
				continue;
			}
			if (instr == null) {
				return NOT_KNOWN;
			}
			if ((exits && givesUpCallers(instr)) || (instr.getFlowType().isCall() && neverReturns(instr))) {
				givenUp = givenUp == NEVER || givenUp == n ? n : UNKNOWN;
				continue;
			}
			List<Address> next = next(instr, state.clear());
			if (next.isEmpty() && instr.getFlowType().isCall() && after(instr) == UNKNOWN) {
				return NOT_KNOWN; // a call whose own arguments cannot be counted
			}
			if (instr.getMnemonicString().endsWith("FETCH")) {
				Test test = arguments == null ? null : test(instr);
				if (test != null) {
					todo.add(new State(test.after(byteAt(arguments, n)), n + 1, true));
					continue;
				}
				n++;
			}
			for (Address a : next) {
				todo.add(new State(a, n, clearAfter(instr, state.clear())));
			}
		}
		return result == NEVER && givenUp != NEVER ? new Taken(givenUp, UNKNOWN, false) : new Taken(result);
	}

	/**
	 * Whether {@code instr} stores a constant in the pointer to the stack of return addresses, as code does
	 * that goes back to the main loop from anywhere. With an {@code RTN} soon after, it goes back to the
	 * outermost caller instead, and that can be the one at hand (Diagnostic Tests).
	 */
	private boolean givesUpCallers(Instruction instr) {
		if (!setsStack(instr)) {
			return false;
		}
		Instruction next = instr;
		for (int i = 0; i < SOON; i++) {
			next = decode(end(next));
			if (next == null || next.getMnemonicString().startsWith("RTN")) {
				return false;
			}
			if (!next.getFlowType().isFallthrough()) {
				return true;
			}
		}
		return true;
	}

	private static boolean setsStack(Instruction instr) {
		for (PcodeOp op : instr.getPcode()) {
			if (op.getOpcode() == PcodeOp.COPY && op.getInput(0).isConstant() &&
				op.getOutput().getOffset() == RETURN_STACK &&
				op.getOutput().getAddress().getAddressSpace().getName().equals(TiGromLoader.CPU_SPACE)) {
				return true;
			}
		}
		return false;
	}

	/** What follows a FETCH that is tested at once: where to go when the byte equals the value, and else. */
	private record Test(int value, Address equal, Address other) {
		Address after(int b) {
			return b == value ? equal : other;
		}
	}

	/** The test in {@code FETCH x / CEQ x,>nn} or {@code CZ x / BS} or {@code BR}, or null. */
	private Test test(Instruction fetch) {
		if (!fetch.getMnemonicString().equals("FETCH")) {
			return null;
		}
		Instruction compare = decode(end(fetch));
		if (compare == null || !(compare.getMnemonicString().equals("CEQ") ||
			compare.getMnemonicString().equals("CZ")) ||
			!fetch.getDefaultOperandRepresentation(0).equals(compare.getDefaultOperandRepresentation(0))) {
			return null;
		}
		int value = 0;
		if (compare.getMnemonicString().equals("CEQ")) {
			if (!(compare.getOpObjects(1)[0] instanceof Scalar constant)) {
				return null;
			}
			value = (int) constant.getUnsignedValue();
		}
		Instruction branch = decode(end(compare));
		if (branch == null || branch.getFlows().length != 1) {
			return null;
		}
		return switch (branch.getMnemonicString()) {
			case "BS" -> new Test(value, branch.getFlows()[0], end(branch));
			case "BR" -> new Test(value, end(branch), branch.getFlows()[0]);
			default -> null;
		};
	}

	private int byteAt(Address base, int n) {
		try {
			return program.getMemory().getByte(base.add(n)) & 0xFF;
		}
		catch (MemoryAccessException | AddressOutOfBoundsException e) {
			return -1;
		}
	}

	/** Where control goes from {@code instr} inside this routine. */
	private List<Address> next(Instruction instr, boolean clear) {
		Address through = end(instr);
		if (instr.getFlowType().isCall()) {
			int skip = after(instr);
			return skip < 0 || neverReturns(instr) || through == null ? List.of() : List.of(through.add(skip));
		}
		if (instr.getFlowType().isJump() && instr.getFlowType().isComputed()) { // CASE
			return GplCaseAnalyzer.row(program, through);
		}
		if (neverReturns(instr) || through == null) {
			return List.of();
		}
		if (isCase(instr)) {
			return GplCaseAnalyzer.row(program, through.add(after(instr)));
		}
		if (isKnownXml(instr)) {
			return List.of(through.add(after(instr)));
		}
		List<Address> all = new ArrayList<>(List.of(instr.getFlows()));
		if (instr.getFlowType().hasFallthrough() &&
			!(clear && instr.getMnemonicString().equals("BR"))) {
			all.add(through);
		}
		return all;
	}

	/**
	 * Whether the condition is known to be clear after {@code instr}: the branches clear it, and most
	 * others leave it as it was. A called routine can return with it set.
	 */
	private boolean clearAfter(Instruction instr, boolean before) {
		if (instr.getFlowType().isJump() || isCase(instr)) {
			return true;
		}
		if (!before || instr.getFlowType().isCall()) {
			return false;
		}
		for (PcodeOp op : instr.getPcode()) {
			if (op.getOutput() != null && op.getOutput().getAddress().equals(condition.getAddress())) {
				return false;
			}
		}
		return true;
	}

	/**
	 * The constant that ends a list: a tested FETCH near the start, after which the routine returns
	 * without another one when the byte is that constant.
	 */
	private Taken marker(Address entry) {
		Address at = entry;
		for (int i = 0; i < 4 && at != null; i++) {
			Instruction instr = decode(at);
			if (instr == null || instr.getFlowType().isTerminal() || instr.getFlowType().isCall()) {
				break;
			}
			Test test = test(instr);
			if (test != null) {
				Taken end = follow(test.equal(), null, false);
				return end.count() == 0 && end.returns() && test.value() != 0
						? new Taken(UNKNOWN, test.value(), true) : NOT_KNOWN;
			}
			if (instr.getMnemonicString().endsWith("FETCH")) {
				break;
			}
			at = end(instr);
		}
		return NOT_KNOWN;
	}

	/** The address after {@code instr}; for FMT, after the last item of the sub-language. */
	private Address end(Instruction instr) {
		if (!instr.getMnemonicString().equals("FMT")) {
			return instr.getMinAddress().add(instr.getLength());
		}
		Address at = instr.getMinAddress().add(1);
		int fmt = 1;
		for (int i = 0; i < LONGEST_LIST; i++) {
			Instruction item = decode(at, fmt);
			if (item == null) {
				return null;
			}
			switch (item.getMnemonicString()) {
				case "FOR" -> fmt++;
				case "FEND" -> fmt--;
				default -> {
					// The others change nothing that matters here.
				}
			}
			at = item.getMnemonicString().endsWith("TEXT") ? item.getFlows()[0]
					: at.add(item.getLength());
			if (fmt == 0) {
				return at;
			}
		}
		return null;
	}

	private Instruction decode(Address at) {
		return at == null ? null : decoded.computeIfAbsent(at, a -> decode(a, 0));
	}

	/** Decodes the bytes, whatever the listing has there: that can be what this is to repair. */
	private Instruction decode(Address at, int fmt) {
		byte[] bytes = new byte[LONGEST_INSTRUCTION];
		try {
			int n = program.getMemory().getBytes(at, bytes);
			RegisterValue context = new RegisterValue(contextField, BigInteger.ZERO)
				.assign(fmtField, new RegisterValue(fmtField, BigInteger.valueOf(fmt)));
			InstructionBlock block = decoder.pseudoDisassembleBlock(
				new ByteMemBufferImpl(at, Arrays.copyOf(bytes, n), true), context, 1);
			return block == null ? null : block.getInstructionAt(at);
		}
		catch (MemoryAccessException | AddressOutOfBoundsException e) {
			return null;
		}
	}

	/** After {@link #sites}: the instructions that can be reached. */
	SortedMap<Address, Instruction> reached() {
		return Collections.unmodifiableSortedMap(reached);
	}

	/**
	 * After {@link #sites}: the {@code BR}s that are only reached with the condition clear, and so always
	 * jump.
	 */
	Set<Address> unconditional() {
		Set<Address> all = new HashSet<>(always);
		all.removeAll(maybe);
		return all;
	}

	/**
	 * Every {@code CALL} and {@code XML} with arguments that can be reached from {@code entries}, and how many bytes it
	 * has. It does not need the code to be disassembled.
	 */
	Map<Address, Integer> sites(Collection<Address> entries) {
		Map<Address, Integer> found = new TreeMap<>();
		Set<State> seen = new HashSet<>();
		reached.clear();
		ArrayDeque<State> todo = new ArrayDeque<>();
		entries.forEach(a -> todo.add(new State(a, 0, false)));
		while (!todo.isEmpty()) {
			State state = todo.remove();
			if (!seen.add(state) || inConsole(state.at())) {
				continue;
			}
			Instruction instr = decode(state.at());
			if (instr == null) {
				continue;
			}
			reached.put(state.at(), instr);
			if (instr.getMnemonicString().equals("BR")) {
				(state.clear() ? always : maybe).add(state.at());
			}
			if (instr.getFlowType().isCall()) {
				for (Address to : instr.getFlows()) {
					todo.add(new State(to, 0, true));
				}
				int count = after(instr);
				if (count > 0) {
					found.put(end(instr), count);
				}
				else if (count < 0) {
					todo.add(new State(end(instr), 0, false)); // the disassembler goes on there too
				}
			}
			else if (after(instr) > 0) {
				found.put(end(instr), after(instr));
			}
			for (Address a : next(instr, state.clear())) {
				todo.add(new State(a, 0, clearAfter(instr, state.clear())));
			}
		}
		return found;
	}
}
