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
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.SortedSet;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.Reference;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

import retromachines.dispatch.BytecodeStreams.Command;
import retromachines.dispatch.BytecodeStreams.Song;
import retromachines.dispatch.BytecodeStreams.Start;
import retromachines.dispatch.InterpreterDetector.Interpreter;
import retromachines.dispatch.InterpreterState.Field;
import retromachines.dispatch.InterpreterState.Known;

/**
 * Documentation in Markdown for the bytecode interpreters of a program (bead grm-m36q.2): how one
 * reads its streams, what each opcode does and where it is used, and what the interpreter keeps in
 * memory. What is not known is said to be, and leaves a line to fill in.
 *
 * <p>Everything comes from the analysis, which runs again for this. The program is not changed.
 */
public final class InterpreterDocument {

	private static final int MAX_PLACES = 4;
	/** What an opcode does is in the table when it is no longer than this. */
	private static final int MAX_IN_TABLE = 100;
	private static final int DECOMPILE_SECONDS = 30;
	private static final String BLANK = "_(not known: fill in)_";

	private final Program program;
	private final TaskMonitor monitor;
	private final List<Known> all;
	private final StringBuilder out = new StringBuilder();

	private InterpreterDocument(Program program, List<Known> all, TaskMonitor monitor) {
		this.program = program;
		this.all = all;
		this.monitor = monitor;
	}

	/**
	 * Writes the documentation.
	 *
	 * @param program an analyzed program
	 * @param at an address in the routine that dispatches, or in its table, to document only that
	 *            interpreter, even one that the analysis is not sure of; or null for all
	 * @param decompile whether to add each handler as decompiled
	 * @param monitor checked while it works
	 * @return the document, or null when there is no interpreter (at that address)
	 * @throws CancelledException if the monitor is cancelled
	 */
	public static String of(Program program, Address at, boolean decompile, TaskMonitor monitor)
			throws CancelledException {
		List<Known> all = new ArrayList<>();
		List<Known> wanted = new ArrayList<>();
		for (Interpreter i : InterpreterDetector.find(program, monitor)) {
			boolean here = at != null && isAt(program, i, at);
			if (i.isInterpreter() || here) {
				Known k = new Known(i, OpcodeMeanings.of(program, i, monitor));
				all.add(k);
				if (at == null || here) {
					wanted.add(k);
				}
			}
		}
		if (wanted.isEmpty()) {
			return null;
		}
		InterpreterDocument d = new InterpreterDocument(program, all, monitor);
		d.line("# Embedded interpreters of " + program.getName());
		d.line("Generated from the analysis. \"Not worked out\" and \"" + BLANK +
			"\" mark what it does not know. Numbers after `$` and `0x` are hexadecimal; `$10` is " +
			"what the cell at 10 holds.");
		List<InterpreterState> states = InterpreterState.of(program, all, monitor);
		DecompInterface decompiler = decompile ? new DecompInterface() : null;
		try {
			if (decompiler != null) {
				decompiler.openProgram(program);
			}
			for (InterpreterState s : states) {
				Known k = all.get(states.indexOf(s));
				if (wanted.contains(k)) {
					d.new Section(k, s, voicesOf(s, states), decompiler).write();
				}
			}
		}
		finally {
			if (decompiler != null) {
				decompiler.dispose();
			}
		}
		return d.out.toString();
	}

	/** The state that has the voices {@code s} works on: with one block, two can share them. */
	private static InterpreterState voicesOf(InterpreterState s, List<InterpreterState> states) {
		return s.hasVoices() ? s
				: states.stream()
						.filter(o -> o.hasVoices() && o.isBlock() &&
							s.cells().containsKey(o.pointer()))
						.findFirst()
						.orElse(s);
	}

	private static boolean isAt(Program program, Interpreter i, Address at) {
		if (at.equals(i.jump()) || at.equals(i.table()) || at.equals(i.stream().fetch())) {
			return true;
		}
		Function f = program.getFunctionManager().getFunctionContaining(at);
		return f != null && f.getBody().contains(i.jump());
	}

	/** A paragraph. */
	private void line(String text) {
		out.append(text).append("\n\n");
	}

	private void row(String... cells) {
		out.append("| ")
				.append(List.of(cells)
						.stream()
						.map(c -> c.replace("|", "\\|").replace("\n", " "))
						.collect(Collectors.joining(" | ")))
				.append(" |\n");
	}

	private void header(String... cells) {
		row(cells);
		out.append("|---".repeat(cells.length)).append("|\n");
	}

	private static String code(String text) {
		return text.isEmpty() ? "" : "`" + text + "`";
	}

	private static String times(int n) {
		return n == 1 ? "once" : n + " times";
	}

	/** One interpreter. */
	private final class Section {
		private final Interpreter i;
		private final OpcodeMeanings.Result meanings;
		private final InterpreterState state;
		/** Where the voices are: {@link #state}, or that of the interpreter that shares them. */
		private final InterpreterState voices;
		/** A field of the voice, as formulas have it. */
		private final Pattern field;
		private final DecompInterface decompiler;
		private final CellNames names;
		private final BytecodeStreams streams;
		/** What it is for, or null. */
		private final String purpose;
		private final BytecodeStreamWriter writer;
		/** The commands of the streams, by opcode. */
		private final Map<Integer, List<Command>> uses = new TreeMap<>();
		private final List<Command> others = new ArrayList<>();

		Section(Known known, InterpreterState state, InterpreterState voices,
				DecompInterface decompiler) throws CancelledException {
			i = known.interpreter();
			meanings = known.meanings();
			this.state = state;
			this.voices = voices;
			this.decompiler = decompiler;
			names = new CellNames(program, meanings.words());
			field = Pattern.compile("(byte|word)\\[" +
				Pattern.quote(voices.isBlock() ? names.cell(voices.pointer(), 2) : "X") +
				"(?: \\+ (0x[0-9a-f]+|[0-9]+))?\\]");
			streams = new BytecodeStreams(program, i, monitor);
			purpose = InterpreterPurpose.of(program, i, meanings.stack() != null, false, monitor);
			writer = new BytecodeStreamWriter(program, i, streams, meanings, names,
				InterpreterPurpose.prefix(purpose));
		}

		void write() throws CancelledException {
			do {
				streams.follow();
			}
			while (streams.findMore());
			for (Command c : streams.commands.values()) {
				if (c.opcode() == null) {
					others.add(c);
				}
				else {
					uses.computeIfAbsent(c.opcode().opcode(), o -> new ArrayList<>()).add(c);
				}
			}
			line("## " + (i.name() != null ? i.name() : "Interpreter with table " + i.table()));
			if (!i.isInterpreter()) {
				line("**The analysis does not take this for an interpreter**: it did not see the " +
					"position move on, or no handler that treats it as a program counter. It is " +
					"documented because its address was given.");
			}
			howItWorks();
			summary();
			voices();
			cells();
			where();
			natives();
			boolean any = false;
			for (BytecodeOpcode o : i.opcodes()) {
				monitor.checkCancelled();
				if (twinOf(o) == null && hasDetail(o)) {
					if (!any) {
						line("### Opcodes in detail");
						line("Only those that the table does not say everything about.");
						any = true;
					}
					detail(o);
				}
			}
		}

		private void howItWorks() {
			line("### How it works");
			out.append("- **What it is for**: ")
					.append(purpose == null ? BLANK : purpose)
					.append(".\n");
			out.append("- **Position in the stream**: ")
					.append(code(i.stream().describe()))
					.append(".\n");
			out.append("- **Fetch**: the opcode is read at ")
					.append(code(i.stream().fetch().toString()))
					.append(i.callSite() == null ? "" : ", in a routine called at " +
						code(i.callSite().toString()))
					.append(".\n");
			out.append("- **Dispatch**: the jump at ")
					.append(code(i.jump().toString()))
					.append(" goes through the table at ")
					.append(code(i.table().toString()));
			if (i.highTable().subtract(i.table()) != 1) {
				out.append(" (high bytes at ").append(code(i.highTable().toString())).append(')');
			}
			out.append(", ")
					.append(i.opcodes().size())
					.append(i.slots() ? " slots: only some bits of the byte choose one"
							: " opcodes")
					.append(".\n");
			String other = i.stated() == null ? null : i.stated().other();
			if (other != null) {
				out.append("- **Other bytes** do not go through the table: ")
						.append(other)
						.append(".\n");
			}
			if (i.ahead() != null) {
				out.append("- **Look-ahead**: the code at ")
						.append(code(i.ahead().stream().fetch().toString()))
						.append(" reads the same stream in advance. It deals with some opcodes " +
							"itself and skips the others.\n");
			}
			if (meanings.stack() != null) {
				int n = meanings.stack().n();
				out.append("- **Stack**: the interpreter has its own, with the pointer in ")
						.append(code(names.cell(n, meanings.words().contains(n) ? 2 : 1)))
						.append(".\n");
			}
			out.append("- **Streams**: ")
					.append(streams.commands.isEmpty()
							? "none found, so there are no numbers of uses below"
							: streams.commands.size() + " commands followed from " +
								streams.starts.size() + " starts")
					.append(".\n\n");
		}

		// ------------------------------------------------------------ opcodes

		private String nameOf(BytecodeOpcode o) {
			if (o.stated() != null && o.stated().name() != null) {
				return o.stated().name();
			}
			OpcodeMeaning m = meanings.opcodes().get(o.opcode());
			return m == null || m.verb() == null ? "" : "(" + m.verb() + ")";
		}

		private String lengthOf(BytecodeOpcode o) {
			return switch (o.lengthKind()) {
				case STATED, PROVEN, SKIPPED -> "" + o.length();
				case LIKELY -> o.length() + "?";
				case READ -> o.length() + ", goes elsewhere";
				case STAYS -> "1, ends";
				case VARIABLE -> "varies: " + o.distances()
						.stream()
						.map(String::valueOf)
						.collect(Collectors.joining(", "));
				case UNKNOWN -> "?";
			};
		}

		private String doesOf(BytecodeOpcode o) {
			OpcodeMeaning m = meanings.opcodes().get(o.opcode());
			return m == null ? "" : withFields(m.fullText(names.of(o)));
		}

		/** Puts {@code voice.tempo} for {@code byte[$ec + 4]} where the field has a name. */
		private String withFields(String text) {
			return field.matcher(text).replaceAll(m -> {
				int at = m.group(2) == null ? 0 : Integer.decode(m.group(2));
				Field f = voices.fields().get(at);
				boolean known = f != null && f.name() != null &&
					f.size() == ("word".equals(m.group(1)) ? 2 : 1);
				return Matcher.quoteReplacement(known ? "voice." + f.name() : m.group());
			});
		}

		private List<String> linesOf(BytecodeOpcode o) {
			OpcodeMeaning m = meanings.opcodes().get(o.opcode());
			return m == null ? List.of()
					: m.lines(names.of(o)).stream().map(this::withFields).toList();
		}

		/** The first opcode with the same handler, if it does the same; else null. */
		private BytecodeOpcode twinOf(BytecodeOpcode o) {
			BytecodeOpcode first = i.opcodes()
					.stream()
					.filter(p -> p.handler().equals(o.handler()))
					.findFirst()
					.orElse(o);
			OpcodeMeaning m = meanings.opcodes().get(o.opcode());
			OpcodeMeaning n = meanings.opcodes().get(first.opcode());
			return first.opcode() == o.opcode() || !nameOf(first).equals(nameOf(o)) || m == null ||
				n == null || !m.text(names.of(o)).equals(n.text(names.of(first))) ||
				!m.gapText().equals(n.gapText()) ? null : first;
		}

		/** What the look-ahead does with an opcode, when it is not the same for its twin. */
		private String aheadOf(BytecodeOpcode o, BytecodeOpcode twin) {
			OpcodeMeaning m = meanings.opcodes().get(o.opcode());
			OpcodeMeaning n = meanings.opcodes().get(twin.opcode());
			String mine = m.ahead() == null ? "" : m.aheadText(names.of(o));
			String other = n.ahead() == null ? "" : n.aheadText(names.of(twin));
			return mine.equals(other) ? "" : ", but " + (mine.isEmpty()
					? "not in the look-ahead, which only skips it" : code(withFields(mine)));
		}

		/** Whether there is more to say than fits in the table. */
		private boolean hasDetail(BytecodeOpcode o) {
			return decompiler != null || !isWhole(o) || doesOf(o).length() > MAX_IN_TABLE;
		}

		private boolean isWhole(BytecodeOpcode o) {
			OpcodeMeaning m = meanings.opcodes().get(o.opcode());
			return m != null && m.isWhole();
		}

		private void summary() {
			line("### " + (i.slots() ? "Slots" : "Opcodes"));
			line("A name in parentheses is only a word for what the opcode does. The length has " +
				"the opcode byte in it. What does not fit here, or is not all known, is under " +
				"\"Opcodes in detail\".");
			header("Opcode", "Name", "Length", "Uses", "Handler", "What it does");
			for (BytecodeOpcode o : i.opcodes()) {
				BytecodeOpcode twin = twinOf(o);
				String does = twin != null
						? "same as " + code(hex(twin.opcode())) + aheadOf(o, twin)
						: !isWhole(o) ? "**not all worked out**: see below"
								: hasDetail(o) && decompiler == null ? "see below"
										: code(doesOf(o));
				row(code(hex(o.opcode())), nameOf(o), lengthOf(o),
					streams.commands.isEmpty() ? "" : "" + usesOf(o).size(),
					code(o.handler().toString()), does);
			}
			out.append('\n');
			if (!others.isEmpty()) {
				line("Bytes that do not go through the table are used " + times(others.size()) +
					".");
			}
		}

		private List<Command> usesOf(BytecodeOpcode o) {
			return uses.getOrDefault(o.opcode(), List.of());
		}

		private void detail(BytecodeOpcode o) {
			String name = nameOf(o);
			line("#### " + code(hex(o.opcode())) + (name.isEmpty() ? "" : " " + name));
			String same = i.opcodes()
					.stream()
					.filter(p -> o.equals(twinOf(p)))
					.map(p -> code(hex(p.opcode())))
					.collect(Collectors.joining(", "));
			if (!same.isEmpty()) {
				out.append("- Also: ").append(same).append('\n');
			}
			out.append("- Bytes: ").append(o.describe()).append('\n');
			List<String> does = linesOf(o);
			if (!does.isEmpty()) {
				out.append("- Does:\n");
				does.forEach(s -> out.append("  - ").append(code(s)).append('\n'));
			}
			if (!isWhole(o)) {
				OpcodeMeaning m = meanings.opcodes().get(o.opcode());
				out.append("- Not worked out: ")
						.append(m == null ? "anything" : withFields(m.gapText()))
						.append('\n');
				memory("Reads", o, false);
				memory("Writes", o, true);
			}
			List<String> calls = callsOf(o);
			if (!calls.isEmpty()) {
				out.append("- Calls: ").append(String.join(", ", calls)).append('\n');
			}
			List<Command> used = usesOf(o);
			if (!streams.commands.isEmpty()) {
				out.append("- Used: ").append(used.isEmpty() ? "not in the streams found"
						: "at " + places(used)).append('\n');
			}
			if (o.stated() == null || o.stated().name() == null) {
				out.append("- Meaning: ").append(BLANK).append('\n');
			}
			out.append('\n');
			decompiled(o);
		}

		private String places(List<Command> used) {
			return used.stream()
					.limit(MAX_PLACES)
					.map(c -> code(c.at().toString()))
					.collect(Collectors.joining(", ")) +
				(used.size() > MAX_PLACES ? " and others" : "");
		}

		private void memory(String verb, BytecodeOpcode o, boolean writes) {
			List<String> at = new ArrayList<>();
			for (Field f : voices.fields().values()) {
				Set<Address> who = writes ? f.writes() : f.reads();
				if (!"stream".equals(f.name()) && who.stream().anyMatch(o.code()::contains)) {
					at.add(code(InterpreterState.nameOf(f)) + " of the voice");
				}
			}
			for (Field f : state.cells().values()) {
				if ((writes ? f.writes() : f.reads()).contains(o.handler())) {
					at.add(code(names.cell(f.at(), f.size())));
				}
			}
			if (!at.isEmpty()) {
				out.append("- ").append(verb).append(": ").append(String.join(", ", at))
						.append('\n');
			}
		}

		/** The routines that the handler itself calls, not those that they call. */
		private List<String> callsOf(BytecodeOpcode o) {
			SortedSet<Address> called = new TreeSet<>();
			Deque<Address> work = new ArrayDeque<>(List.of(o.handler()));
			Set<Address> done = new HashSet<>();
			while (!work.isEmpty()) {
				Address at = work.remove();
				Instruction instr = !o.code().contains(at) || !done.add(at) ? null
						: program.getListing().getInstructionAt(at);
				if (instr == null) {
					continue;
				}
				if (instr.getFallThrough() != null) {
					work.add(instr.getFallThrough());
				}
				for (Address to : instr.getFlows()) {
					if (instr.getFlowType().isCall()) {
						called.add(to);
					}
					else {
						work.add(to);
					}
				}
			}
			return called.stream().map(this::routine).toList();
		}

		private String routine(Address at) {
			Function f = program.getFunctionManager().getFunctionAt(at);
			return f == null || f.getName().endsWith("_" + at.toString().replace("::", "__"))
					? code(f == null ? at.toString() : f.getName())
					: code(f.getName()) + " at " + code(at.toString());
		}

		private void decompiled(BytecodeOpcode o) {
			if (decompiler == null) {
				return;
			}
			Function f = program.getFunctionManager().getFunctionContaining(o.handler());
			DecompileResults r = f == null ? null
					: decompiler.decompileFunction(f, DECOMPILE_SECONDS, monitor);
			if (r == null || r.getDecompiledFunction() == null) {
				line("The handler does not decompile" +
					(f == null ? ": it is in no function." : "."));
				return;
			}
			line("```c\n" + r.getDecompiledFunction().getC().strip() + "\n```");
		}

		// ------------------------------------------------------------ state

		private void voices() {
			if (!voices.hasVoices()) {
				return;
			}
			line("### State of a voice");
			if (!voices.equals(state)) {
				line("This one works on the voices of " + (voices.owner().name() != null
						? voices.owner().name()
						: "the interpreter with table " + code(voices.owner().table().toString())) +
					", whose fields are listed there.");
				return;
			}
			String many = state.count() > 0 ? "There are " + state.count() + " voices. " : "";
			if (state.isBlock()) {
				line(many + "Each has a block" +
					(state.stride() > 0 ? String.format(" of `0x%x` bytes", state.stride()) : "") +
					", and the cell " + code(names.cell(state.pointer(), 2)) +
					" points at the current one." + (state.base() >= 0
							? String.format(" The first block is at `%04x`.", state.base()) : ""));
			}
			else {
				line(many + "Each field is an array, and the index register goes up by " +
					state.stride() + " from one voice to the next. The addresses are those of the " +
					"first voice.");
			}
			line("What an opcode does has `voice.` before the name of a field here.");
			fields(state.isBlock() ? "Offset" : "Address", state.fields().values());
		}

		private void cells() {
			if (state.cells().isEmpty()) {
				return;
			}
			line("### Other cells that opcodes use");
			fields("Address", state.cells().values());
		}

		private void fields(String place, Collection<Field> fields) {
			header(place, "Bytes", "Name", "Written by", "Read by", "Meaning");
			for (Field f : fields) {
				boolean stream = "stream".equals(f.name());
				row(code(String.format(Locale.ROOT, "%02x", f.at())), "" + f.size(),
					f.name() == null ? "" : code(f.name()),
					stream ? "every opcode" : state.users(program, f.writes(), all),
					stream ? "every opcode" : state.users(program, f.reads(), all),
					stream ? "position in the stream" : "");
			}
			out.append('\n');
		}

		// ------------------------------------------------------------ streams

		private void where() {
			if (streams.starts.isEmpty()) {
				return;
			}
			line("### Streams");
			Set<Address> inSongs = songs();
			List<Start> rest =
				streams.starts.values().stream().filter(s -> !inSongs.contains(s.at())).toList();
			if (!rest.isEmpty()) {
				header("Start", "Name", "First command");
			}
			for (Start s : rest) {
				Command first = streams.commands.get(s.at());
				row(code(s.at().toString()), s.name() == null ? "" : s.name(),
					first == null ? "not followed" : code(writer.text(first)));
			}
			out.append('\n');
			if (!streams.stops.isEmpty()) {
				line("Not followed further from these places:");
				streams.stops.forEach((at, why) -> out.append("- ")
						.append(code(at.toString()))
						.append(": ")
						.append(why)
						.append('\n'));
				out.append('\n');
			}
		}

		/** Lists the songs of each table, a stream for each part; {@return the streams in them} */
		private Set<Address> songs() {
			Set<Address> found = new HashSet<>();
			for (String table : streams.songs.stream().map(Song::table).distinct().toList()) {
				List<Song> songs =
					streams.songs.stream().filter(s -> s.table().equals(table)).toList();
				List<String> parts =
					songs.stream().flatMap(s -> s.parts().keySet().stream()).distinct().toList();
				List<String> cells = new ArrayList<>(List.of("Name", "Record"));
				cells.addAll(parts);
				header(cells.toArray(String[]::new));
				for (Song s : songs) {
					cells = new ArrayList<>(List.of(s.name(), code(s.at().toString())));
					for (String part : parts) {
						Address at = s.parts().get(part);
						cells.add(at == null ? "" : code(at.toString()));
					}
					row(cells.toArray(String[]::new));
					found.addAll(s.parts().values());
				}
				out.append('\n');
			}
			return found;
		}

		/** The routines that streams lead to. */
		private void natives() {
			Map<Address, Integer> count = new TreeMap<>();
			for (Command c : streams.commands.values()) {
				Set<Address> here = new HashSet<>();
				for (Address from : new AddressSet(c.at(), c.at().add(c.length() - 1))
						.getAddresses(true)) {
					for (Reference r : program.getReferenceManager().getReferencesFrom(from)) {
						here.add(r.getToAddress());
					}
				}
				here.removeIf(a -> program.getFunctionManager().getFunctionAt(a) == null);
				here.forEach(a -> count.merge(a, 1, Integer::sum));
			}
			if (count.isEmpty()) {
				return;
			}
			line("### Native routines that streams call");
			header("Routine", "Uses", "Meaning");
			count.entrySet()
					.stream()
					.sorted(Map.Entry.<Address, Integer> comparingByValue().reversed())
					.forEach(e -> row(routine(e.getKey()), "" + e.getValue(), ""));
			out.append('\n');
		}

		private String hex(int opcode) {
			return String.format(Locale.ROOT, "%02x", opcode);
		}
	}
}
