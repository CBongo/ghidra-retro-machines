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

import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.SortedMap;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import ghidra.app.services.Analyzer;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.data.Array;
import ghidra.program.model.data.ArrayDataType;
import ghidra.program.model.data.ByteDataType;
import ghidra.program.model.data.CategoryPath;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeComponent;
import ghidra.program.model.data.DataTypeConflictHandler;
import ghidra.program.model.data.Pointer;
import ghidra.program.model.data.PointerDataType;
import ghidra.program.model.data.Structure;
import ghidra.program.model.data.StructureDataType;
import ghidra.program.model.data.Undefined;
import ghidra.program.model.data.WordDataType;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.util.CodeUnitInsertionException;
import ghidra.util.InvalidNameException;
import ghidra.util.exception.AssertException;
import ghidra.util.exception.DuplicateNameException;
import ghidra.util.exception.InvalidInputException;

import retromachines.dispatch.InterpreterState.Field;
import retromachines.dispatch.InterpreterState.Known;
import retromachines.support.AnalyzerLog;
import retromachines.support.AnnotationGuard;

/**
 * Puts the state of an interpreter in the listing (bead grm-m36q.5): a structure for the fields of
 * a voice, an array of it over the memory, and its type on the pointer that leads to a voice; or,
 * when each field is an array, those arrays. Cells whose use is known get labels.
 *
 * <p>Only bytes that nothing else has defined are typed. A structure that somebody has edited since
 * it was made here stays as it is: its description ends with a mark of what this class wrote.
 */
final class InterpreterStateWriter {

	private static final String ROOT = "/Bytecode state";
	private static final String MARK = " (grm-m36q.5) #";
	private static final int PAIR = 2;

	private final Program program;
	private final Listing listing;
	private final InterpreterState state;
	private final List<Known> all;
	private final String prefix;
	private final CategoryPath category;

	/**
	 * Creates a writer.
	 *
	 * @param program the program
	 * @param state the state of one interpreter
	 * @param all all interpreters of the program
	 * @param unnamed what a name begins with when nobody has named the interpreter
	 */
	InterpreterStateWriter(Program program, InterpreterState state, List<Known> all,
			String unnamed) {
		this.program = program;
		this.state = state;
		this.all = all;
		listing = program.getListing();
		String name = state.owner().name();
		prefix = name != null ? name.replaceAll("[^A-Za-z0-9_]+", "_")
				: unnamed + String.format(Locale.ROOT, "%04x", state.owner().table().getOffset());
		category = new CategoryPath(ROOT);
	}

	/**
	 * Writes the state, or nothing where it is written already.
	 *
	 * @param source the analyzer that writes, for the log
	 * @param log the message log
	 */
	void write(Analyzer source, MessageLog log) {
		try {
			for (Field f : state.cells().values()) {
				if (f.name() != null) {
					label(f.at(), prefix + "_" + f.name());
				}
			}
			if (!state.hasVoices()) {
				return;
			}
			if (state.isBlock()) {
				blocks();
			}
			else if (state.count() > 0) {
				arrays();
			}
		}
		catch (CodeUnitInsertionException | InvalidInputException e) {
			AnalyzerLog.warn(source, log, "state of the interpreter with table " +
				state.owner().table() + ": " + e.getMessage());
		}
	}

	/** {@return the voices in words} */
	String describe() {
		String who = state.owner().name() != null ? state.owner().name()
				: "the interpreter with table " + state.owner().table();
		String voices = state.count() > 0 ? state.count() + " voices" : "its voices";
		return "voice state of " + who + ": " + voices + (state.isBlock()
				? (state.stride() > 0 ? String.format(" of 0x%x bytes", state.stride()) : "") +
					String.format(", the current one at $%02x", state.pointer())
				: ", one array for each field, the index goes up by " + state.stride());
	}

	private void blocks() throws CodeUnitInsertionException, InvalidInputException {
		int last = state.fields().lastKey();
		int size = state.stride() > 0 ? state.stride()
				: last + state.fields().get(last).size();
		DataType voice = structure(prefix + "_voice", describe(), 0, size, state.fields());
		lay(state.pointer(),
			new PointerDataType(voice, PAIR, program.getDataTypeManager()));
		label(state.pointer(), prefix + "_voice_ptr");
		if (state.base() >= 0 && state.stride() > 0 && state.count() > 0) {
			lay(state.base(), new ArrayDataType(voice, state.count(), size));
			label(state.base(), prefix + "_voices");
			comment(state.base());
		}
	}

	private void arrays() throws CodeUnitInsertionException, InvalidInputException {
		int free = Integer.MIN_VALUE;
		boolean first = true;
		for (int at : state.fields().keySet()) {
			if (at < free) {
				continue;
			}
			SortedMap<Integer, Field> here = state.fields().subMap(at, at + state.stride());
			String name = here.values()
					.stream()
					.map(Field::name)
					.filter(Objects::nonNull)
					.collect(Collectors.joining("_"));
			String full = prefix + "_voice_" +
				(name.isEmpty() ? String.format(Locale.ROOT, "%02x", at) : name);
			DataType one = structure(full, describe(), at, state.stride(), here);
			lay(at, new ArrayDataType(one, state.count(), state.stride()));
			label(at, full);
			if (first) {
				comment(at);
				first = false;
			}
			free = at + state.stride();
		}
	}

	// ---------------------------------------------------------------- types

	/** A structure of {@code fields}, whose places count from {@code from}. */
	private DataType structure(String name, String says, int from, int size,
			SortedMap<Integer, Field> fields) {
		StructureDataType type =
			new StructureDataType(category, name, size, program.getDataTypeManager());
		for (Field f : fields.values()) {
			int offset = f.at() - from;
			if (offset + f.size() <= size) {
				type.replaceAtOffset(offset,
					f.size() == 2 ? WordDataType.dataType : ByteDataType.dataType, f.size(),
					InterpreterState.nameOf(f), usersOf(f));
			}
		}
		type.setDescription(says + MARK + Integer.toHexString(layoutOf(type).hashCode()));
		DataType old = program.getDataTypeManager().getDataType(category, name);
		for (String former : old != null ? List.<String> of()
				: InterpreterPurpose.formerNames(name)) {
			DataType other = program.getDataTypeManager().getDataType(category, former);
			if (other != null) {
				rename(other, name);
				old = other;
				break;
			}
		}
		if (old instanceof Structure s) {
			String text = s.getDescription();
			int mark = text == null ? -1 : text.lastIndexOf('#');
			boolean edited = mark < 0 || !text.substring(mark + 1)
					.equals(Integer.toHexString(layoutOf(s).hashCode()));
			if (edited || text.equals(type.getDescription())) {
				return s;
			}
		}
		return program.getDataTypeManager()
				.addDataType(type, DataTypeConflictHandler.REPLACE_HANDLER);
	}

	private static void rename(DataType type, String name) {
		try {
			type.setName(name);
		}
		catch (InvalidNameException | DuplicateNameException e) {
			throw new AssertException(e); // no type has the name, and it is an identifier
		}
	}

	/** What an edit of a structure changes. */
	private static String layoutOf(Structure s) {
		return s.getLength() + Stream.of(s.getDefinedComponents())
				.map(InterpreterStateWriter::textOf)
				.collect(Collectors.joining());
	}

	private static String textOf(DataTypeComponent c) {
		return "|" + c.getOffset() + " " + c.getDataType().getName() + " " + c.getFieldName() +
			" " + c.getComment();
	}

	private String usersOf(Field f) {
		if ("stream".equals(f.name())) {
			return "where the stream is, which all opcodes move on";
		}
		String writes = state.users(program, f.writes(), all);
		String reads = state.users(program, f.reads(), all);
		return Stream.of(writes.isEmpty() ? "" : "written by " + writes,
			reads.isEmpty() ? "" : "read by " + reads)
				.filter(s -> !s.isEmpty())
				.collect(Collectors.joining("; "));
	}

	// ---------------------------------------------------------------- listing

	private Address address(int offset) {
		return program.getAddressFactory().getDefaultAddressSpace().getAddress(offset);
	}

	/** Lays {@code type} where only undefined bytes, or an earlier type of ours, are. */
	private void lay(int offset, DataType type) throws CodeUnitInsertionException {
		Address at = address(offset);
		Address end = address(offset + type.getLength() - 1);
		MemoryBlock block = program.getMemory().getBlock(at);
		if (block == null || !block.contains(end) || !block.isWrite() || block.isVolatile() ||
			listing.getInstructions(new AddressSet(at, end), true).hasNext()) {
			return;
		}
		Data there = listing.getDefinedDataAt(at);
		if (there != null && there.getDataType().isEquivalent(type) && isOurs(there)) {
			return;
		}
		Data d = listing.getDefinedDataContaining(at);
		d = d != null ? d : listing.getDefinedDataAfter(at);
		while (d != null && d.getMinAddress().compareTo(end) <= 0) {
			if (!isOurs(d) && !Undefined.isUndefined(d.getDataType())) {
				return;
			}
			d = listing.getDefinedDataAfter(d.getMaxAddress());
		}
		listing.clearCodeUnits(at, end, false);
		listing.createData(at, type);
	}

	/** Whether an earlier run laid {@code d}: its type is, or leads to, one in our category. */
	private static boolean isOurs(Data d) {
		DataType t = d.getDataType();
		while (t instanceof Array || t instanceof Pointer) {
			t = t instanceof Array a ? a.getDataType() : ((Pointer) t).getDataType();
		}
		return t != null && t.getCategoryPath().getPath().equals(ROOT);
	}

	private void label(int at, String name) throws InvalidInputException {
		if (program.getMemory().contains(address(at)) && !isNamed(address(at))) {
			InterpreterPurpose.label(program, address(at), name);
		}
	}

	/** Whether the descriptor has named the place: that name is better. */
	private boolean isNamed(Address at) {
		Symbol s = program.getSymbolTable().getPrimarySymbol(at);
		return s != null && s.getSource() == SourceType.IMPORTED;
	}

	private void comment(int at) {
		String own = "voice state of ";
		BytecodeStreamWriter.refresh(program, address(at), CommentType.PRE,
			describe() + " (grm-m36q.5)", own);
	}
}
