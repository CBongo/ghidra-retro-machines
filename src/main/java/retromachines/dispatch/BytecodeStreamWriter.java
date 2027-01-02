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

import java.util.Arrays;
import java.util.Collection;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.SortedMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

import ghidra.app.services.Analyzer;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.ByteDataType;
import ghidra.program.model.data.CategoryPath;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeConflictHandler;
import ghidra.program.model.data.StructureDataType;
import ghidra.program.model.data.WordDataType;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.util.CodeUnitInsertionException;
import ghidra.util.InvalidNameException;
import ghidra.util.exception.InvalidInputException;

import retromachines.descriptor.DescriptorHints.StatedInterpreter;
import retromachines.descriptor.DescriptorHints.StatedOpcode;
import retromachines.dispatch.BytecodeOpcode.Effect;
import retromachines.dispatch.BytecodeOpcode.Operand;
import retromachines.dispatch.BytecodeStreams.Command;
import retromachines.dispatch.BytecodeStreams.Start;
import retromachines.dispatch.InterpreterDetector.Interpreter;
import retromachines.dispatch.StreamWalker.Word;
import retromachines.support.AnalyzerCommentRecord;
import retromachines.support.AnalyzerLog;
import retromachines.support.AnnotationGuard;

/**
 * Puts the streams of an interpreter in the listing (bead grm-m36q.3): each command is one
 * structure, named after its opcode, so the listing's mnemonic column reads as the script; an
 * end-of-line comment gives the operands, and addresses among them get references. Only bytes that
 * nothing else has defined are used, which {@link BytecodeStreams} has checked.
 */
final class BytecodeStreamWriter {

	private static final String ROOT = "/Bytecode";
	/** A name made from the opcode's number, perhaps with a number for its layout. */
	private static final Pattern GENERATED = Pattern.compile("([a-z_]+_[0-9a-f]{2})(_\\d+)?");
	private static final String STOP = "bytecode not followed";

	private final Program program;
	private final Listing listing;
	private final BytecodeStreams streams;
	private final Interpreter interpreter;
	private final OpcodeMeanings.Result meanings;
	private final CellNames names;
	private final String unnamed;
	private final CategoryPath category;
	/** The layout each type name stands for. */
	private final Map<String, String> layouts = new HashMap<>();
	private final Map<String, DataType> types = new HashMap<>();

	/**
	 * Creates a writer.
	 *
	 * @param program the program
	 * @param interpreter the interpreter
	 * @param streams its streams
	 * @param meanings what its opcodes do
	 * @param names how cells are written
	 * @param unnamed what the name of a stream begins with when nobody has named it
	 */
	BytecodeStreamWriter(Program program, Interpreter interpreter, BytecodeStreams streams,
			OpcodeMeanings.Result meanings, CellNames names, String unnamed) {
		this.unnamed = unnamed;
		this.meanings = meanings;
		this.names = names;
		this.program = program;
		this.interpreter = interpreter;
		this.streams = streams;
		listing = program.getListing();
		String name = interpreter.name() != null ? interpreter.name()
				: "table_" + interpreter.table().toString();
		category = new CategoryPath(ROOT + "/" + identifier(name));
	}

	/** {@return whether {@code d} is a command this class laid} */
	static boolean isOurs(Data d) {
		return d.getDataType().getCategoryPath().getPath().startsWith(ROOT + "/");
	}

	/**
	 * Writes {@code commands}, and everything about the streams that is not a command.
	 *
	 * @param commands the commands that this writer has not written yet
	 * @param source the analyzer that writes, for the log
	 * @param log the message log
	 */
	void write(Collection<Command> commands, Analyzer source, MessageLog log) {
		try {
			for (Command c : commands) {
				typeOf(c); // all of them first: a new layout can replace one of an earlier run
			}
			for (Command c : commands) {
				withdrawOther(c);
				lay(c);
				AnalyzerCommentRecord.withdrawOwn(program, c.at(), CommentType.PRE, STOP);
				comment(c);
				references(c);
			}
			for (Map.Entry<Address, Address> r : streams.records.entrySet()) {
				pointer(r.getKey(), r.getValue());
			}
			for (SortedMap<Address, Address> called : streams.routines.values()) {
				for (Map.Entry<Address, Address> r : called.entrySet()) {
					pointer(r.getKey(), r.getValue());
				}
			}
			for (Start s : streams.starts.values()) {
				if (streams.commands.containsKey(s.at())) {
					InterpreterPurpose.label(program, s.at(),
						s.name() != null ? identifier(prefix() + s.name())
								: unnamed + String.format("%04x", s.at().getOffset()));
				}
				if (s.from() != null) {
					pointer(s.from(), s.at());
				}
			}
			streams.stops.forEach((at, why) -> refresh(program, at, CommentType.PRE,
				STOP + " from here: " + why + " (grm-m36q.3)", STOP));
		}
		catch (CodeUnitInsertionException | InvalidInputException e) {
			AnalyzerLog.warn(source, log, "bytecode streams of table " + interpreter.table() +
				": " + e.getMessage());
		}
	}

	/**
	 * Writes {@code text}, in place of what an earlier run wrote there when that begins with
	 * {@code own}. The interpreter is described again whenever more code has been found.
	 */
	static void refresh(Program program, Address at, CommentType type, String text, String own) {
		if (!AnalyzerCommentRecord.replaceOwn(program, at, type, text, own)) {
			AnalyzerCommentRecord.append(program, at, type, text, own);
		}
	}

	/**
	 * {@return what {@code o} does, or null when that is not known}
	 *
	 * @param o the opcode
	 */
	OpcodeMeaning meaningOf(BytecodeOpcode o) {
		Integer cell = streams.switches.get(o.opcode());
		if (cell != null) {
			Formula on = Formula.of(
				meanings.words().contains(cell) ? Formula.Op.CELL16 : Formula.Op.CELL8, cell);
			return new OpcodeMeaning("switch", List.of(new OpcodeMeaning.Statement(
				OpcodeMeaning.Kind.SWITCH, null, null, on, null, null)), List.of(), Map.of());
		}
		return meanings.opcodes().get(o.opcode());
	}

	/** Removes the comment of an earlier run that had another word for the opcode. */
	private void withdrawOther(Command c) {
		Data d = listing.getDefinedDataAt(c.at());
		if (d == null || !isOurs(d)) {
			return;
		}
		Matcher m = GENERATED.matcher(d.getDataType().getName());
		if (m.matches() && !m.group(1).equals(nameOf(c))) {
			AnalyzerCommentRecord.withdrawOwn(program, c.at(), CommentType.EOL, m.group(1));
		}
	}

	/** Lays the structure of {@code c}, unless an earlier run laid the same one. */
	private void lay(Command c) throws CodeUnitInsertionException {
		DataType type = typeOf(c);
		Data d = listing.getDefinedDataAt(c.at());
		if (d != null && d.getLength() == c.length() &&
			d.getDataType().getPathName().equals(type.getPathName())) {
			return;
		}
		// BytecodeStreams has checked that nothing but earlier commands is defined there
		listing.clearCodeUnits(c.at(), c.at().add(c.length() - 1L), false);
		listing.createData(c.at(), type);
	}

	private String prefix() {
		return interpreter.name() == null ? "" : interpreter.name() + "_";
	}

	/** Types the word at {@code from} when nothing else has, and refers from it to {@code to}. */
	private void pointer(Address from, Address to) throws CodeUnitInsertionException {
		if (listing.isUndefined(from, from.next())) {
			listing.createData(from, WordDataType.dataType);
		}
		refer(from, to);
	}

	// ---------------------------------------------------------------- types

	private DataType typeOf(Command c) {
		SortedMap<Integer, Operand> operands = c.operands();
		StructureDataType type = new StructureDataType(category, "x", 0,
			program.getDataTypeManager());
		type.add(ByteDataType.dataType, 1, "opcode", null);
		for (int i = 1; i < c.length(); i++) {
			Word w = wordAt(c, i);
			String name = nameOf(c, i);
			if (name == null) {
				Operand use = operands.get(i);
				name = use == null || use == Operand.BYTE ? "arg" + i
						: identifier(use.label) + i;
			}
			if (w != null && w.hi() == i + 1) {
				type.add(WordDataType.dataType, 2, identifier(name), null);
				i++;
			}
			else {
				type.add(ByteDataType.dataType, 1, identifier(name), null);
			}
		}
		String layout = List.of(type.getDefinedComponents())
				.stream()
				.map(x -> x.getFieldName() + x.getLength())
				.collect(Collectors.joining(","));
		String base = identifier(nameOf(c));
		String name = base;
		for (int n = c.length(); !layout.equals(layouts.computeIfAbsent(name, k -> layout)); n++) {
			name = base + "_" + n;
		}
		return types.computeIfAbsent(name, k -> {
			try {
				type.setName(k);
			}
			catch (InvalidNameException e) {
				throw new IllegalStateException(e); // identifier() leaves only valid characters
			}
			return program.getDataTypeManager()
					.addDataType(type, DataTypeConflictHandler.REPLACE_HANDLER);
		});
	}

	private static Word wordAt(Command c, int offset) {
		for (Word w : c.words()) {
			if (Math.min(w.lo(), w.hi()) == offset && Math.abs(w.lo() - w.hi()) == 1) {
				return w;
			}
		}
		return null;
	}

	private String nameOf(Command c, int offset) {
		return c.opcode() == null || c.opcode().stated() == null ? null
				: c.opcode().stated().operands().get(offset);
	}

	private String nameOf(Command c) {
		if (c.opcode() == null) {
			StatedInterpreter stated = interpreter.stated();
			StatedOpcode o = stated == null ? null : stated.opcodes().get(byteAt(c.at()));
			if (o != null && o.name() != null) {
				return o.name();
			}
			NoteBytes.Note note = noteOf(c);
			return stated != null && stated.other() != null ? stated.other()
					: note == null ? "direct" : note.kind().label;
		}
		if (c.opcode().stated() != null && c.opcode().stated().name() != null) {
			return c.opcode().stated().name();
		}
		OpcodeMeaning m = meaningOf(c.opcode());
		return String.format("%s_%02x", m == null || m.verb() == null ? "op" : m.verb(),
			c.opcode().opcode());
	}

	/** What a byte says that does not go through the table, or null when it is no note. */
	private NoteBytes.Note noteOf(Command c) {
		return c.opcode() != null || meanings.notes() == null ? null
				: meanings.notes().notes().get(byteAt(c.at()));
	}

	/** Letters, digits and underscores only. */
	private static String identifier(String s) {
		return s.replaceAll("[^A-Za-z0-9_]+", "_");
	}

	// ---------------------------------------------------------------- comments and references

	/** {@return the command in words} */
	String text(Command c) {
		StringBuilder sb = new StringBuilder(nameOf(c));
		if (c.opcode() == null) {
			sb.append(' ').append(hex(c.at(), 0));
		}
		int i = 1;
		while (i < c.length()) {
			Word w = wordAt(c, i);
			String name = nameOf(c, i);
			sb.append(' ').append(name == null ? "" : name + "=");
			if (w == null) {
				sb.append(hex(c.at(), i));
				i++;
				continue;
			}
			Address to = w.use() == Operand.NATIVE ? streams.nativeTarget(c, w)
					: streams.streamTarget(c, w);
			sb.append(to == null ? String.format("%04x", w.value()) : to.toString());
			i += 2;
		}
		if (c.opcode() != null && c.opcode().effects().contains(Effect.NATIVE)) {
			sb.append("; native call");
			for (Word w : c.words()) {
				BytecodeBanks.Settled s = streams.settled(c, w);
				if (s != null) {
					sb.append(switch (s.by()) {
						case ALL_CALLERS -> ", in the bank its callers have there";
						case KNOWN_CALLERS -> ", in the bank its known callers have there";
						case OTHER_CALLS -> ", in the bank other calls from here show";
					});
				}
			}
		}
		if (streams.farCalls.containsKey(c.at())) {
			sb.append("; switches a bank and calls ").append(streams.farCalls.get(c.at())
					.keySet()
					.stream()
					.map(Address::toString)
					.collect(Collectors.joining(" or ")));
		}
		if (streams.routines.containsKey(c.at())) {
			SortedMap<Address, Address> called = streams.routines.get(c.at());
			sb.append("; calls ").append(called.values()
					.stream()
					.distinct()
					.map(Address::toString)
					.collect(Collectors.joining(" or ")))
					.append(called.size() == 1 ? ", from " : ", from the table at ")
					.append(called.firstKey());
		}
		List<Address> plain = c.jumps()
				.stream()
				.filter(j -> c.words().stream().noneMatch(w -> w.value() == j.getOffset()))
				.toList();
		if (streams.crossings.containsKey(c.at())) {
			String ahead = streams.ahead(c) == null ? "bank not known"
					: streams.ahead(c)
							.stream()
							.filter(a -> c.words()
									.stream()
									.noneMatch(w -> w.value() == a.getOffset()))
							.map(a -> "at " + a)
							.collect(Collectors.joining(" and "));
			sb.append(ahead.isEmpty() ? "" : "; goes on in another window, " + ahead);
		}
		if (!plain.isEmpty()) {
			sb.append(" -> ").append(plain.stream().map(Address::toString)
					.collect(Collectors.joining(", ")));
		}
		if (c.last() && c.jumps().isEmpty() && !streams.crossings.containsKey(c.at())) {
			sb.append("; end");
		}
		NoteBytes.Note note = noteOf(c);
		if (note != null) {
			sb.append("; ").append(note.text());
		}
		OpcodeMeaning m = c.opcode() == null ? null : meaningOf(c.opcode());
		if (m != null) {
			int[] bytes = new int[c.length()];
			for (int k = 0; k < bytes.length; k++) {
				bytes[k] = byteAt(c.at().add(k));
			}
			String does = Arrays.stream(bytes).anyMatch(b -> b < 0) ? ""
					: m.text(names.of(c.opcode()), bytes);
			sb.append(does.isEmpty() ? "" : "; " + does);
		}
		return sb.toString();
	}

	private String hex(Address at, int offset) {
		int b = byteAt(at.add(offset));
		return b < 0 ? "??" : String.format("%02x", b);
	}

	/** A byte of a command, or -1: its end can be in the next window, in a bank not known. */
	private int byteAt(Address at) {
		try {
			return program.getMemory().getByte(at) & 0xff;
		}
		catch (MemoryAccessException e) {
			return -1;
		}
	}

	private void comment(Command c) {
		refresh(program, c.at(), CommentType.EOL, text(c), nameOf(c));
	}

	private void references(Command c) {
		for (Word w : c.words()) {
			Address to = w.use() == Operand.NATIVE ? streams.nativeTarget(c, w)
					: streams.streamTarget(c, w);
			withdraw(BytecodeStreams.wordAt(c, w), to);
			if (to != null) {
				refer(BytecodeStreams.wordAt(c, w), to);
			}
		}
		if (streams.farCalls.containsKey(c.at())) {
			streams.farCalls.get(c.at()).keySet().forEach(to -> refer(c.at(), to));
		}
		streams.routinesOf(c).forEach(to -> refer(c.at(), to));
		for (Address to : c.jumps()) {
			if (c.words().stream().noneMatch(w -> w.value() == to.getOffset())) {
				refer(c.at(), to);
			}
		}
	}

	/** Removes what an earlier pass, which knew other callers, took for the target. */
	private void withdraw(Address from, Address to) {
		for (Reference r : program.getReferenceManager().getReferencesFrom(from)) {
			if (r.getSource() == SourceType.ANALYSIS && r.getReferenceType().isData() &&
				!r.getToAddress().equals(to)) {
				program.getReferenceManager().delete(r);
			}
		}
	}

	private void refer(Address from, Address to) {
		for (Reference r : program.getReferenceManager().getReferencesFrom(from)) {
			if (r.getToAddress().equals(to) || !AnnotationGuard.mayDisplace(r)) {
				return;
			}
		}
		program.getReferenceManager()
				.addMemoryReference(from, to, RefType.DATA, SourceType.ANALYSIS, 0);
	}
}
