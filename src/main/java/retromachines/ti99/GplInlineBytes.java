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
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.scalar.Scalar;
import ghidra.util.task.TaskMonitor;

/**
 * Finds how many bytes after a GPL {@code CALL} belong to the called routine (bead grm-1.12.27).
 * {@code FETCH} takes the byte at the return address and moves that address on, so the count is the
 * number of {@code FETCH}es on the way to a return. Three kinds of routine are understood: one with the
 * same number on every path, a loop that ends when a fetched byte equals a constant, and one that tests
 * the bytes it fetches; that is followed with the bytes of the call at hand. Such a routine can be a loop
 * with a small language of its own, up to an end byte, so a fetched byte is known until something
 * is stored over it (bead grm-1.12.43).
 */
final class GplInlineBytes {

	/** The routine's count depends on something else, or its code cannot be followed. */
	static final int UNKNOWN = -1;
	/** No way to a return has been found: the routine has none, or only by way of itself. */
	private static final int NEVER = -2;
	private static final int MOST_ROUNDS = 12;
	private static final int MOST_STATES = 1500;
	/** The same for one call: each round of a loop over the bytes counts. */
	private static final int MOST_STATES_OF_A_CALL = 20000;
	private static final int LONGEST_LIST = 256;
	private static final int LONGEST_INSTRUCTION = 16;
	/** The number of instructions in which an RTN is looked for. */
	private static final int SOON = 8;
	/** The console's routine that shows an error of BASIC. It gives up the callers of a running program. */
	private static final int ERROR = 0x001C;
	/** The console's routine that runs a BASIC program in GROM. */
	private static final int RUN_BASIC = 0x001E;
	private static final Set<String> COMPARISONS = Set.of("CEQ", "CZ", "CH", "CHE", "CGT", "CGE", "CLOG");
	/** SCAN stores the key after the number of the keyboard, and FMT keeps the row and the column. */
	private static final int KEY_UNIT = 0x8374;
	private static final int ROW = 0x837E;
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
	/** What a routine stores in, for {@link #written}; for one round. */
	private final Map<Address, Set<Integer>> stores = new HashMap<>();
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
			int count = consoleTakes(to[0]);
			Address after = call.getMinAddress().add(call.getLength());
			boolean stops = to[0].getOffset() == ERROR ||
				(to[0].getOffset() == RUN_BASIC && basicAt(after).equals(after.add(count)));
			return new Taken(count, UNKNOWN, !stops);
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
	 * which. >001A and >001C, a warning and an error of BASIC, take the address of the message. >001E runs
	 * a BASIC program in GROM and takes the start and the end of its table of lines. The others that the
	 * table at >0010 leads to take nothing.
	 */
	private static int consoleTakes(Address at) {
		return switch ((int) at.getOffset()) {
			case 0x0010 -> 1;
			case 0x001a, ERROR -> 2;
			case RUN_BASIC -> 4;
			default -> 0;
		};
	}

	/**
	 * The lowest address of a line in the BASIC program whose table of lines (each a number and an
	 * address) is given by the two words at {@code words}, or {@code words}. When the program is right after
	 * these words, nothing goes on there: 11 of 12 titles do that. Elsewhere a {@code B} follows.
	 */
	private Address basicAt(Address words) {
		int start = byteAt(words, 0) << 8 | byteAt(words, 1);
		int end = byteAt(words, 2) << 8 | byteAt(words, 3);
		int lowest = 0x10000;
		for (int line = start; line >= 0 && line < end && line < 0x10000 - 3; line += 4) {
			Address at = words.getNewAddress(line);
			lowest = Math.min(lowest, byteAt(at, 2) << 8 | byteAt(at, 3));
		}
		return lowest < 0 || lowest > 0xFFFF ? words : words.getNewAddress(lowest);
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
			stores.clear();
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
	 * @param bytes the bytes in the scratchpad that were fetched from after the call at hand
	 * @param truth the condition when these decide it, or null
	 */
	private record State(Address at, int fetched, boolean clear, Map<Integer, Integer> bytes, Boolean truth) {
		State(Address at, int fetched, boolean clear) {
			this(at, fetched, clear, Map.of(), null);
		}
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
			if (seen.size() > (arguments == null ? MOST_STATES : MOST_STATES_OF_A_CALL) || n > LONGEST_LIST ||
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
				n++;
			}
			if (arguments == null) {
				for (Address a : next) {
					todo.add(new State(a, n, clearAfter(instr, state.clear())));
				}
				continue;
			}
			if (state.truth() != null && isBranch(instr)) {
				boolean jumps = state.truth() == instr.getMnemonicString().equals("BS");
				next = List.of(jumps ? instr.getFlows()[0] : end(instr));
			}
			Map<Integer, Integer> bytes = bytesAfter(instr, state.bytes(), byteAt(arguments, n - 1));
			Boolean truth = compare(instr, state.bytes());
			boolean clear = clearAfter(instr, state.clear());
			if (truth == null && !instr.getFlowType().isCall() && clearAfter(instr, true)) {
				truth = isBranch(instr) ? null : state.truth();
			}
			for (Address a : next) {
				todo.add(new State(a, n, clear, bytes, truth));
			}
		}
		if (result == NEVER && givenUp != NEVER) {
			// A FETCH after the callers are given up does not take a byte of this call.
			return exits ? new Taken(givenUp, UNKNOWN, false) : follow(entry, arguments, true);
		}
		return new Taken(result);
	}

	private static boolean isBranch(Instruction instr) {
		return (instr.getMnemonicString().equals("BS") || instr.getMnemonicString().equals("BR")) &&
			instr.getFlows().length == 1;
	}

	private static boolean isCpu(Varnode v) {
		return v != null && v.getAddress().getAddressSpace().getName().equals(TiGromLoader.CPU_SPACE);
	}

	/** The known bytes after {@code instr}, where {@code fetched} is the byte that a FETCH takes. */
	private Map<Integer, Integer> bytesAfter(Instruction instr, Map<Integer, Integer> before, int fetched) {
		PcodeOp[] ops = instr.getPcode();
		Varnode last = ops.length == 0 ? null : ops[ops.length - 1].getOutput();
		boolean fetch = instr.getMnemonicString().equals("FETCH") && fetched >= 0 && isCpu(last);
		if (before.isEmpty() && !fetch) {
			return before;
		}
		Set<Integer> stored = instr.getFlowType().isCall() ? instr.getFlows().length == 1 ? written(instr.getFlows()[0])
				: null : stores(instr);
		Map<Integer, Integer> after = new HashMap<>(stored == null ? Map.of() : before);
		if (stored != null) {
			after.keySet().removeAll(stored);
		}
		if (fetch) {
			after.put((int) last.getOffset(), fetched);
		}
		return after;
	}

	/**
	 * The addresses that {@code instr} stores in, or null when they are not known. A store through a
	 * pointer is taken not to change a byte that was fetched.
	 */
	private static Set<Integer> stores(Instruction instr) {
		String name = instr.getMnemonicString();
		Set<Integer> all = new HashSet<>();
		switch (name) {
			case "XML" -> {
				return null;
			}
			case "SCAN" -> all.addAll(List.of(KEY_UNIT, KEY_UNIT + 1));
			case "FMT" -> all.addAll(List.of(ROW, ROW + 1));
			case "MOVE" -> {
				String to = instr.getDefaultOperandRepresentation(2);
				if (to.startsWith("*@")) {
					return null;
				}
				if (to.startsWith("@")) {
					try {
						int start = Integer.decode(to.substring(1));
						int length = Integer.decode(instr.getDefaultOperandRepresentation(0));
						for (int i = 0; i < Math.min(length, LONGEST_LIST); i++) {
							all.add(start + i);
						}
					}
					catch (NumberFormatException e) {
						return null; // an index, or a length that is not a constant
					}
				}
			}
			default -> {
				// The p-code tells.
			}
		}
		for (PcodeOp op : instr.getPcode()) {
			if (isCpu(op.getOutput())) {
				for (int i = 0; i < op.getOutput().getSize(); i++) {
					all.add((int) op.getOutput().getOffset() + i);
				}
			}
		}
		return all;
	}

	/** The addresses that the routine at {@code entry} stores in, or null when they are not known. */
	private Set<Integer> written(Address entry) {
		if (stores.containsKey(entry)) {
			return stores.get(entry);
		}
		stores.put(entry, Set.of()); // a routine that calls itself
		Set<Integer> all = new HashSet<>();
		Set<Address> seen = new HashSet<>();
		ArrayDeque<Address> todo = new ArrayDeque<>(List.of(entry));
		while (!todo.isEmpty() && all != null) {
			Address at = todo.remove();
			if (!seen.add(at)) {
				continue;
			}
			Instruction instr = inConsole(at) ? null : decode(at);
			Set<Integer> some = instr == null || seen.size() > MOST_STATES ? null
					: instr.getFlowType().isCall() ? instr.getFlows().length == 1 ? written(instr.getFlows()[0]) : null
							: stores(instr);
			if (some == null) {
				all = null;
			}
			else {
				all.addAll(some);
				todo.addAll(next(instr, false));
			}
		}
		stores.put(entry, all);
		return all;
	}

	/** What a comparison of a known byte with a constant gives, or null. */
	private static Boolean compare(Instruction instr, Map<Integer, Integer> bytes) {
		String name = instr.getMnemonicString();
		if (bytes.isEmpty() || !COMPARISONS.contains(name)) {
			return null;
		}
		Varnode cell = null;
		for (PcodeOp op : instr.getPcode()) {
			for (Varnode v : op.getInputs()) {
				cell = cell == null && isCpu(v) ? v : cell;
			}
		}
		Integer known = cell == null || cell.getSize() != 1 || !instr.getDefaultOperandRepresentation(0).startsWith("@")
				? null : bytes.get((int) cell.getOffset());
		if (known == null) {
			return null;
		}
		if (name.equals("CZ")) {
			return known == 0;
		}
		if (instr.getOpObjects(1).length != 1 || !(instr.getOpObjects(1)[0] instanceof Scalar constant)) {
			return null;
		}
		int a = known;
		int b = (int) constant.getUnsignedValue() & 0xFF;
		return switch (name) {
			case "CEQ" -> a == b;
			case "CH" -> a > b;
			case "CHE" -> a >= b;
			case "CGT" -> (byte) a > (byte) b;
			case "CGE" -> (byte) a >= (byte) b;
			default -> (a & b) == 0; // CLOG
		};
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

	/** What follows a FETCH that is tested at once: where to go when the byte equals the value. */
	private record Test(int value, Address equal) {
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
			case "BS" -> new Test(value, branch.getFlows()[0]);
			case "BR" -> new Test(value, end(branch));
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
