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
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.SortedMap;
import java.util.TreeMap;

import ghidra.program.disassemble.Disassembler;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressOutOfBoundsException;
import ghidra.program.model.address.AddressOverflowException;
import ghidra.program.model.address.AddressSpace;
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
 * is stored over it (bead grm-1.12.43). A routine can also add a constant to its return address on the
 * stack, or copy that address and read a list from there (bead grm-1.12.48).
 */
final class GplInlineBytes {

	/** The routine's count depends on something else, or its code cannot be followed. */
	static final int UNKNOWN = -1;
	/** No way to a return has been found: the routine has none, or only by way of itself. */
	private static final int NEVER = -2;
	/** A chain of calls takes a round for each. */
	private static final int MOST_ROUNDS = 32;
	private static final int MOST_STATES = 1500;
	/** The same for one call: each round of a loop over the bytes counts. */
	private static final int MOST_STATES_OF_A_CALL = 20000;
	private static final int LONGEST_LIST = 256;
	private static final int LONGEST_INSTRUCTION = 16;
	/** Only the bytes after the call. */
	private static final int FETCHED = 0;
	/** And constants that are stored. */
	private static final int STORED = 1;
	/** And those that {@code INC} and {@code DEC} make from them. */
	private static final int STEPPED = 2;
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
	/** The return address itself, as an operand. */
	private static final String RETURN_ADDRESS = "*@0x8373";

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

	/** An answer, or the addresses that a routine stores in, and the questions of the round before that it is from. */
	private record Found<T>(T value, Set<Question> from) {
	}

	private static class Round {
		private final Map<Question, Found<Taken>> answers = new HashMap<>();
		private final Map<Address, Found<Set<Integer>>> stores = new HashMap<>();
		private Found<Set<Address>> topLevel;
	}

	private static final Taken NOT_KNOWN = new Taken(UNKNOWN);

	private final Program program;
	private final Register fmtField;
	private final Register contextField;
	private final Register condition;
	private final boolean extendedBasic;
	private final Map<Address, Instruction> decoded = new HashMap<>();
	private final Map<Question, Taken> answers = new HashMap<>();
	/** The round from which on an answer stays the same. */
	private final Map<Question, Integer> settled = new HashMap<>();
	/** What each round of {@link #solve} has worked out so far. */
	private final List<Round> rounds = new ArrayList<>();
	/** The questions whose answers have been used for what is worked out now. */
	private Set<Question> used = new HashSet<>();
	private final SortedMap<Address, Instruction> reached = new TreeMap<>();
	/** The round that is worked out, or 0 outside {@link #solve}. */
	private int now;
	/** Whether {@link #follow} counts the constants that are added to the return address. */
	private boolean countMoves = true;
	/** Whether it has met one. */
	private boolean metMove;
	/**
	 * Which bytes {@link #follow} knows: {@link #FETCHED}, also {@link #STORED}, or also {@link #STEPPED}. Each
	 * one can double the states at a branch, so it goes down when there are too many.
	 */
	private int knows = STEPPED;
	/** Whether a way ends for {@link #follow} where it goes to the {@link #topLevel}. */
	private boolean restarts;
	/** Where the programs in the headers start. */
	private final List<Address> starts;
	private final Set<Address> always = new HashSet<>();
	private final Set<Address> maybe = new HashSet<>();

	GplInlineBytes(Program program) {
		this.program = program;
		fmtField = program.getRegister("fmt");
		condition = program.getRegister("COND");
		contextField = program.getLanguage().getContextBaseRegister();
		extendedBasic = ExtendedBasicXml.applies(program);
		starts = starts(program);
	}

	private static List<Address> starts(Program program) {
		AddressSpace space = program.getAddressFactory().getDefaultAddressSpace();
		byte[] grom = new byte[TiGrom.MAX_LENGTH];
		int length;
		try {
			length = program.getMemory().getBytes(space.getAddress(TiGrom.BASE), grom);
		}
		catch (MemoryAccessException e) {
			return List.of(); // nothing is loaded there
		}
		return TiGrom.entries(Arrays.copyOf(grom, length)).stream().filter(e -> e.kind().equals("program"))
				.map(e -> space.getAddress(e.start())).toList();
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
	 * Routines can call each other in a circle, so this is a fixed point: in round 0 no routine returns, which
	 * makes a way through a call count for nothing, and each round works out an answer from those of the one
	 * before, until they stay the same. There can be more than one fixed point, so nothing here may depend on
	 * what was asked before (grm-1.12.50): a round uses no other answer of the same round, and one that is
	 * settled only counts from the round in which it was.
	 */
	private Taken solve(Question question) {
		if (now > 0) {
			used.add(question);
			return inRound(question, now - 1);
		}
		Taken known = answers.get(question);
		if (known != null) {
			return known;
		}
		for (int i = 1; i <= MOST_ROUNDS; i++) {
			if (settles(question, i)) {
				return answers.get(question);
			}
		}
		// Something in the program goes round and round. That need not matter for this answer.
		known = inRound(question, MOST_ROUNDS);
		for (int i = MOST_ROUNDS / 2; i < MOST_ROUNDS; i++) {
			if (!inRound(question, i).equals(known)) {
				known = NOT_KNOWN;
				break;
			}
		}
		answers.put(question, known);
		return known;
	}

	/** Whether the answer to {@code question}, and all that it is from, are in round {@code i} as in the one before. */
	private boolean settles(Question question, int i) {
		Set<Question> all = new LinkedHashSet<>();
		ArrayDeque<Question> todo = new ArrayDeque<>(List.of(question));
		while (!todo.isEmpty()) {
			Question q = todo.remove();
			if (settled.getOrDefault(q, i) < i || !all.add(q)) {
				continue;
			}
			if (!inRound(q, i).equals(inRound(q, i - 1))) {
				return false;
			}
			todo.addAll(rounds.get(i).answers.get(q).from());
		}
		for (Question q : all) {
			answers.put(q, inRound(q, i));
			settled.put(q, i);
		}
		return true;
	}

	/** The answer to {@code question} in round {@code i}. */
	private Taken inRound(Question question, int i) {
		if (i == 0) {
			return new Taken(NEVER);
		}
		if (settled.getOrDefault(question, i) < i) {
			return answers.get(question);
		}
		while (rounds.size() <= i) {
			rounds.add(new Round());
		}
		Found<Taken> found = rounds.get(i).answers.get(question);
		if (found == null) {
			int caller = now;
			Set<Question> callerUsed = used;
			now = i;
			used = new HashSet<>();
			found = new Found<>(answer(question), used);
			now = caller;
			used = callerUsed;
			rounds.get(i).answers.put(question, found);
		}
		return found.value();
	}

	private Taken answer(Question question) {
		int listEnd = listEnd(question.entry());
		if (listEnd >= 0) {
			return new Taken(UNKNOWN, listEnd, true);
		}
		// The caller can be on its second try, without these. What is found here is kept for others.
		boolean callerCountsMoves = countMoves;
		int callerKnows = knows;
		boolean callerMetMove = metMove;
		boolean callerRestarts = restarts;
		countMoves = true;
		knows = STEPPED;
		metMove = false;
		restarts = false;
		Taken taken = follow(question.entry(), question.arguments(), false);
		if (taken.count() == UNKNOWN && metMove && countMoves) {
			// Only some ways move the return address: a skip over the BR after the CALL, which is code.
			countMoves = false;
			taken = follow(question.entry(), question.arguments(), false);
			countMoves = true;
		}
		if (taken.count() == UNKNOWN && question.arguments() == null) {
			taken = marker(question.entry());
			if (taken.marker() < 0) {
				taken = follow(question.entry(), null, true);
			}
		}
		if (taken.count() == UNKNOWN && taken.marker() < 0 && !topLevel().contains(question.entry())) {
			restarts = true;
			taken = follow(question.entry(), question.arguments(), false);
		}
		countMoves = callerCountsMoves;
		knows = callerKnows;
		metMove = callerMetMove;
		restarts = callerRestarts;
		return taken;
	}

	/**
	 * The code that the programs of the headers run outside of any {@code CALL}. It has no caller to return
	 * to, so a routine that jumps there, to a menu for one, starts again and does not come back (Diagnostic
	 * Tests). Only for a routine that has no count otherwise: a program and a routine can share their end.
	 */
	private Set<Address> topLevel() {
		Found<Set<Address>> found = rounds.get(now).topLevel;
		if (found != null) {
			used.addAll(found.from());
			return found.value();
		}
		Set<Question> callerUsed = used;
		used = new HashSet<>();
		Set<Address> all = new HashSet<>();
		Set<State> seen = new HashSet<>();
		ArrayDeque<State> todo = new ArrayDeque<>();
		starts.forEach(a -> todo.add(new State(a, 0, false)));
		while (!todo.isEmpty()) {
			State state = todo.remove();
			Instruction instr = !seen.add(state) || inConsole(state.at()) ? null : decode(state.at());
			if (instr != null) {
				all.add(state.at());
				for (Address a : next(instr, state.clear())) {
					todo.add(new State(a, 0, clearAfter(instr, state.clear())));
				}
			}
		}
		rounds.get(now).topLevel = new Found<>(all, used);
		callerUsed.addAll(used);
		used = callerUsed;
		return all;
	}

	/**
	 * A place in the routine.
	 *
	 * @param fetched the number of bytes fetched so far
	 * @param clear whether the condition is known to be clear, so that a BR jumps
	 * @param bytes the bytes in the scratchpad that are known: fetched from after the call at hand, or stored
	 *            as constants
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
		Set<Address> top = restarts ? topLevel() : Set.of();
		int result = NEVER;
		int givenUp = NEVER;
		while (!todo.isEmpty()) {
			State state = todo.remove();
			if (!seen.add(state)) {
				continue;
			}
			int n = state.fetched();
			if (restarts && top.contains(state.at())) {
				givenUp = givenUp == NEVER || givenUp == n ? n : UNKNOWN;
				continue;
			}
			Integer before = fetched.putIfAbsent(state.at(), n);
			if (seen.size() > (arguments == null ? MOST_STATES : MOST_STATES_OF_A_CALL) || n > LONGEST_LIST ||
				(arguments == null && before != null && before != n)) {
				if (arguments != null && knows > FETCHED) {
					// A loop that waits, perhaps: without the count, its rounds are all the same. Or many
					// branches past stores that do not matter (Video Chess).
					knows--;
					Taken taken = follow(entry, arguments, exits);
					knows++;
					return taken;
				}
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
			n += skipped(instr);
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
			if (instr.getMnemonicString().equals("CASE") && next.size() > 1) {
				Integer index = known(instr, 0, state.bytes());
				if (index != null && index < next.size()) {
					next = List.of(next.get(index));
				}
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

	/**
	 * How far {@code instr} moves the return address: one for a {@code FETCH}, and a constant that
	 * {@code DADD}, {@code DINC} or {@code DINCT} adds to it.
	 */
	private int skipped(Instruction instr) {
		String name = instr.getMnemonicString();
		if (name.endsWith("FETCH")) {
			return 1;
		}
		if (instr.getNumOperands() == 0 ||
			!instr.getDefaultOperandRepresentation(0).equals(RETURN_ADDRESS)) {
			return 0;
		}
		int moved = switch (name) {
			case "DINC" -> 1;
			case "DINCT" -> 2;
			case "DADD" -> Math.max(constant(instr, 1), 0);
			default -> 0;
		};
		metMove |= moved != 0;
		return countMoves ? moved : 0;
	}

	/** The constant that is operand {@code n} of {@code instr}, or -1. */
	private static int constant(Instruction instr, int n) {
		return instr.getNumOperands() > n && instr.getOpObjects(n).length == 1 &&
			instr.getOpObjects(n)[0] instanceof Scalar value ? (int) value.getUnsignedValue() : -1;
	}

	/**
	 * The byte that ends the list after a call of the text routine of Computer Math Games III and IV, or
	 * -1. It copies its return address to a cell ({@code DST @x,*@>8373}) and calls a reader, which takes a
	 * constant from the byte it finds there ({@code SUB @y,>F1}). A test ({@code CEQ @y,>E}) leads to where
	 * the cell is put back, so the last byte is the sum of the two constants.
	 */
	private int listEnd(Address entry) {
		Address at = entry;
		Instruction instr = decode(at);
		if (instr != null && instr.getMnemonicString().equals("BR")) { // CALL leaves the condition clear
			at = instr.getFlows()[0];
			instr = decode(at);
		}
		if (instr != null && instr.getMnemonicString().equals("MOVE")) {
			instr = decode(end(instr));
		}
		if (instr == null || !instr.getMnemonicString().equals("DST") ||
			!instr.getDefaultOperandRepresentation(1).equals(RETURN_ADDRESS)) {
			return -1;
		}
		String cell = instr.getDefaultOperandRepresentation(0);
		Instruction call = decode(end(instr));
		if (call == null || !call.getFlowType().isCall() || call.getFlows().length != 1) {
			return -1;
		}
		instr = call;
		for (int i = 0; i < SOON; i++) {
			instr = decode(end(instr));
			if (instr == null) {
				return -1;
			}
			Instruction branch = instr.getMnemonicString().equals("CEQ") ? decode(end(instr)) : null;
			if (branch != null && branch.getMnemonicString().equals("BS")) {
				Instruction back = decode(branch.getFlows()[0]);
				int base = subtracted(call.getFlows()[0], instr.getDefaultOperandRepresentation(0));
				if (base >= 0 && constant(instr, 1) >= 0 && back != null &&
					back.getMnemonicString().equals("DST") &&
					back.getDefaultOperandRepresentation(0).equals(RETURN_ADDRESS) &&
					back.getDefaultOperandRepresentation(1).equals(cell)) {
					return base + constant(instr, 1) & 0xFF;
				}
			}
		}
		return -1;
	}

	/** The constant that the routine at {@code entry} takes from {@code cell} on its way straight down, or -1. */
	private int subtracted(Address entry, String cell) {
		Address at = entry;
		for (int i = 0; i < 2 * SOON; i++) {
			Instruction instr = decode(at);
			if (instr == null || instr.getFlowType().isTerminal()) {
				return -1;
			}
			if (instr.getMnemonicString().equals("SUB") &&
				instr.getDefaultOperandRepresentation(0).equals(cell)) {
				return constant(instr, 1);
			}
			at = end(instr);
		}
		return -1;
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
		int cell = cell(instr, 0);
		int value = cell < 0 ? -1 : switch (instr.getMnemonicString()) {
			case "FETCH" -> fetched;
			case "CLR" -> knows >= STORED ? 0 : -1;
			case "ST" -> knows >= STORED ? constant(instr, 1) : -1;
			case "INC" -> step(instr, before, 1);
			case "DEC" -> step(instr, before, -1);
			default -> -1;
		};
		if (before.isEmpty() && value < 0) {
			return before;
		}
		Set<Integer> stored = instr.getFlowType().isCall() ? instr.getFlows().length == 1 ? written(instr.getFlows()[0])
				: null : stores(instr);
		Map<Integer, Integer> after = new HashMap<>(stored == null ? Map.of() : before);
		if (stored != null) {
			after.keySet().removeAll(stored);
		}
		if (value >= 0) {
			after.put(cell, value & 0xFF);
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

	/**
	 * The addresses that the routine at {@code entry} and all that it calls store in, or null when they are
	 * not known. One walk goes through all of them, since they can call each other in a circle.
	 */
	private Set<Integer> written(Address entry) {
		Found<Set<Integer>> found = rounds.get(now).stores.get(entry);
		if (found != null) {
			used.addAll(found.from());
			return found.value();
		}
		Set<Question> callerUsed = used;
		used = new HashSet<>();
		Set<Integer> all = new HashSet<>();
		Set<Address> seen = new HashSet<>();
		ArrayDeque<Address> todo = new ArrayDeque<>(List.of(entry));
		while (!todo.isEmpty() && all != null) {
			Address at = todo.remove();
			if (!seen.add(at)) {
				continue;
			}
			Instruction instr = inConsole(at) ? null : decode(at);
			boolean call = instr != null && instr.getFlowType().isCall();
			Set<Integer> some = instr == null || seen.size() > MOST_STATES_OF_A_CALL ? null
					: !call ? stores(instr) : instr.getFlows().length == 1 ? Set.of() : null;
			if (some == null) {
				all = null;
			}
			else {
				all.addAll(some);
				todo.addAll(next(instr, false));
				if (call) {
					todo.add(instr.getFlows()[0]);
				}
			}
		}
		rounds.get(now).stores.put(entry, new Found<>(all, used));
		callerUsed.addAll(used);
		used = callerUsed;
		return all;
	}

	/** The known byte that {@code instr} leaves when it adds {@code by} to its cell, or -1. */
	private int step(Instruction instr, Map<Integer, Integer> bytes, int by) {
		Integer before = knows >= STEPPED ? known(instr, 0, bytes) : null;
		return before == null ? -1 : before + by & 0xFF;
	}

	/** The known byte in the cell that is operand {@code n} of {@code instr}, an instruction on bytes, or null. */
	private static Integer known(Instruction instr, int n, Map<Integer, Integer> bytes) {
		int cell = cell(instr, n);
		return cell < 0 ? null : bytes.get(cell);
	}

	/** The address of the scratchpad or CPU RAM that is operand {@code n} of {@code instr}, or -1. */
	private static int cell(Instruction instr, int n) {
		String text = instr.getNumOperands() > n ? instr.getDefaultOperandRepresentation(n) : "";
		return text.matches("@0x[0-9a-f]+") ? Integer.decode(text.substring(1)) : -1;
	}

	/** What a comparison of a known byte with a constant or another one gives, or null. */
	private static Boolean compare(Instruction instr, Map<Integer, Integer> bytes) {
		String name = instr.getMnemonicString();
		if (bytes.isEmpty() || !COMPARISONS.contains(name)) {
			return null;
		}
		Integer known = known(instr, 0, bytes);
		if (known == null) {
			return null;
		}
		if (name.equals("CZ")) {
			return known == 0;
		}
		Integer other = constant(instr, 1) >= 0 ? Integer.valueOf(constant(instr, 1)) : known(instr, 1, bytes);
		if (other == null) {
			return null;
		}
		int a = known;
		int b = other & 0xFF;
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
			// A new one each time: it keeps the context that an item of FMT sets for the address after it, and
			// would decode code there as another item (grm-1.12.50).
			Disassembler decoder =
				Disassembler.getDisassembler(program, false, false, false, TaskMonitor.DUMMY, null);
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
