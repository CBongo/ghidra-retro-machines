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
package retromachines.w65816;

import java.io.IOException;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressOutOfBoundsException;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.data.AbstractStringDataType;
import ghidra.program.model.data.Array;
import ghidra.program.model.data.ArrayDataType;
import ghidra.program.model.data.CharDataType;
import ghidra.program.model.data.DWordDataType;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeComponent;
import ghidra.program.model.data.DataUtilities;
import ghidra.program.model.data.DataUtilities.ClearDataMode;
import ghidra.program.model.data.Pointer;
import ghidra.program.model.data.Structure;
import ghidra.program.model.data.StructureDataType;
import ghidra.program.model.data.TypeDef;
import ghidra.program.model.data.Undefined;
import ghidra.program.model.data.Undefined1DataType;
import ghidra.program.model.data.VoidDataType;
import ghidra.program.model.data.WordDataType;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.util.CodeUnitInsertionException;
import ghidra.util.exception.CancelledException;
import ghidra.util.exception.DuplicateNameException;
import ghidra.util.exception.InvalidInputException;
import ghidra.util.task.TaskMonitor;

import retromachines.descriptor.DescriptorTypes;
import retromachines.support.AnalyzerLog;
import retromachines.support.AnnotationGuard;
import retromachines.w65816.W65816CallValues.Claim;

/**
 * Gives the data that a program passes to its system calls the types and names of the arguments
 * (bead grm-1.10.53): an {@code EventRecord} where {@code GetNextEvent}'s event pointer goes, a
 * string where a title is, a function at a procedure pointer. {@link W65816CallVariablesAnalyzer}
 * does the variables, such as the one where {@code NewHandle}'s result is stored.
 * {@link W65816CallValues} reads the calls, and the types are those {@link W65816SystemCallAnalyzer}
 * declared.
 * <ul>
 * <li>Only undefined bytes are typed, and only addresses without a name are named.</li>
 * <li>Calls that disagree about an address give it no type. A plain word, dword or untyped pointer
 * agrees with any type of its size, and a variable passed by value gives way to a record that an
 * argument points to.</li>
 * <li>A name is the argument's and the address, if every call uses the same. Strings and parameter
 * blocks keep Ghidra's own label, which says more.</li>
 * <li>What an argument other than a routine points to is marked as data even with no type.</li>
 * <li>A record whose first word counts what follows is laid only as far as it says
 * ({@link #sized}).</li>
 * </ul>
 */
public class W65816CallDataAnalyzer extends AbstractAnalyzer {

	private static final String NAME = "Retro 65816 System Call Data";
	private static final String DESCRIPTION =
		"Types and names the data that a program passes to the system calls its machine " +
			"descriptor declares, and makes functions at procedure pointers (grm-1.10.53).";

	/** The typedef that stands for a routine ({@code apple2gs-toolbox-types.yaml}). */
	private static final String ROUTINE = "ToolProc";
	/** First field of a parameter block, and how many of the others there are. */
	private static final String FIELD_COUNT = "pCount";
	/** The array field of a string with a length word. */
	private static final String TEXT = "text";
	/** The most elements a counted list may say it has. */
	private static final int MAX_COUNT = 255;
	/** The most text a result buffer may have room for. */
	private static final int MAX_BUFFER = 0x1000;

	/** What the calls agree on about one address. */
	private static final class Found {
		private DataType type;
		private boolean pointed;
		private boolean disputed;
		/** An argument points here, whatever it says about the type. */
		private boolean address;
		private final Set<String> names = new HashSet<>();

		/** Adds a claim, whose type is {@code claimed} once cut to size. */
		private void add(DataType claimed, boolean isPointed, String name) {
			address |= isPointed;
			if (pointed && !isPointed) {
				return;
			}
			if (isPointed && !pointed && claimed != null) {
				type = null;
				names.clear();
				disputed = false;
				pointed = true;
			}
			if (name != null) {
				names.add(name);
			}
			if (claimed == null) {
				return;
			}
			if (type == null || (isPlain(type) && type.getLength() == claimed.getLength())) {
				type = claimed;
			}
			else if (!type.isEquivalent(claimed) &&
				!(isPlain(claimed) && type.getLength() == claimed.getLength())) {
				disputed = true;
			}
		}
	}

	private final boolean variables;

	/** Creates the analyzer of what constant addresses point to. */
	public W65816CallDataAnalyzer() {
		// Before Ghidra's "Reference" analyzer, which takes a string passed to a call for a routine
		// when it happens to decode.
		this(NAME, DESCRIPTION, AnalysisPriority.REFERENCE_ANALYSIS.before(), false);
	}

	/** With {@code variables}, also types what is passed by value and what gets a result. */
	W65816CallDataAnalyzer(String name, String description, AnalysisPriority priority,
			boolean variables) {
		super(name, description, AnalyzerType.INSTRUCTION_ANALYZER);
		this.variables = variables;
		setPriority(priority);
		setDefaultEnablement(true);
		setSupportsOneTimeAnalysis();
	}

	@Override
	public boolean canAnalyze(Program program) {
		return new W65816SystemCallAnalyzer().canAnalyze(program);
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
			throws CancelledException {
		if (!hasCall(program, set, monitor)) {
			return true;
		}
		// The whole program, because a call elsewhere may disagree.
		int[] done = analyze(program, variables, monitor);
		if (done[0] + done[1] + done[2] > 0) {
			AnalyzerLog.info(this, "typed " + done[0] + " and named " + done[1] +
				" data item(s) and made " + done[2] + " function(s) from system call arguments");
		}
		return true;
	}

	private static boolean hasCall(Program program, AddressSetView set, TaskMonitor monitor)
			throws CancelledException {
		for (Instruction i : program.getListing().getInstructions(set, true)) {
			monitor.checkCancelled();
			if (W65816CallValues.callee(program, i) != null) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Applies the claims, those about variables only on request; returns how many items were typed,
	 * named, and made functions.
	 */
	static int[] analyze(Program program, boolean variables, TaskMonitor monitor)
			throws CancelledException {
		int[] done = new int[3];
		List<Claim> claims = W65816CallValues.read(program, monitor);
		claims.addAll(inlineBlocks(program));
		TreeMap<Address, Found> found = new TreeMap<>();
		Map<Address, Set<String>> routines = new TreeMap<>();
		for (int i = 0; i < claims.size(); i++) {
			monitor.checkCancelled();
			Claim c = claims.get(i);
			if (!c.pointed() && !variables) {
				continue;
			}
			if (c.pointed() && isRoutine(c.type())) {
				routines.computeIfAbsent(c.at(), at -> new HashSet<>()).add(c.name());
				continue;
			}
			if (!isFree(program, c.at(), 1)) {
				continue;
			}
			DataType type = sized(program, c.at(), c.type());
			Found f = found.computeIfAbsent(c.at(), at -> new Found());
			boolean first = f.type == null;
			f.add(type, c.pointed(), hasOwnLabel(c.type()) ? null : c.name());
			if (first && c.pointed() && type instanceof Structure block) {
				claims.addAll(pointers(program, c.at(), block));
			}
		}
		done[2] = routines(program, routines, monitor);
		dropOverlaps(found);
		for (Map.Entry<Address, Found> e : found.entrySet()) {
			monitor.checkCancelled();
			Found f = e.getValue();
			if (f.address && (f.disputed || f.type == null)) {
				markAsData(program, e.getKey());
			}
			if (f.disputed) {
				continue;
			}
			if (f.type != null && !lay(program, e.getKey(), f.type)) {
				continue;
			}
			done[0] += f.type == null ? 0 : 1;
			done[1] += f.names.size() == 1 && name(program, e.getKey(), f.names.iterator().next())
					? 1 : 0;
		}
		return done;
	}

	/** Strings and counted records: their label shows the text, or the type and its size. */
	private static boolean hasOwnLabel(DataType type) {
		return type instanceof AbstractStringDataType || isBlock(type) ||
			(type instanceof Structure s && s.getNumDefinedComponents() == 2 &&
				(s.getDefinedComponents()[1].getDataType() instanceof Array || isBuffer(s)));
	}

	/**
	 * Of two items that overlap, a variable gives way to what an argument points to; else neither is
	 * certain.
	 */
	private static void dropOverlaps(TreeMap<Address, Found> found) {
		Found before = null;
		Address end = null;
		for (Map.Entry<Address, Found> e : found.entrySet()) {
			Found f = e.getValue();
			if (f.type == null || f.disputed) {
				continue;
			}
			Address last = e.getKey().add(Math.max(1, f.type.getLength()) - 1L);
			if (before != null && e.getKey().compareTo(end) <= 0) {
				f.disputed = before.pointed || !f.pointed;
				before.disputed |= f.pointed || !before.pointed;
				if (last.compareTo(end) <= 0) {
					continue;
				}
			}
			before = f;
			end = last;
		}
	}

	/** The blocks that inline calls pass: the call's number says what each one is. */
	private static List<Claim> inlineBlocks(Program program) {
		List<Claim> out = new ArrayList<>();
		Map<Address, Map<Integer, String>> entries;
		try {
			entries = W65816SystemCallAnalyzer.inlineBlocks(program);
		}
		catch (IOException | RuntimeException e) {
			return out; // the declaring analyzer has reported it
		}
		DescriptorTypes types = new DescriptorTypes(program);
		for (Map.Entry<Address, Map<Integer, String>> entry : entries.entrySet()) {
			for (Reference r : program.getReferenceManager().getReferencesTo(entry.getKey())) {
				Instruction i = program.getListing().getInstructionAt(r.getFromAddress());
				if (i != null && i.getFlowType().isCall()) {
					inlineBlock(program, i.getMaxAddress().next(), entry.getValue(), types, out);
				}
			}
		}
		return out;
	}

	/** Reads {@code .word number / .long block} at {@code at}. */
	private static void inlineBlock(Program program, Address at, Map<Integer, String> blocks,
			DescriptorTypes types, List<Claim> out) {
		try {
			Memory memory = program.getMemory();
			String name = blocks.get(memory.getShort(at) & 0xFFFF);
			DataType type = name == null ? null : types.get(name);
			long block = memory.getInt(at.add(2)) & 0xFFFFFFFFL;
			if (type != null && isAddress(program, block)) {
				out.add(new Claim(at.getNewAddress(block), type, null, true));
			}
		}
		catch (MemoryAccessException e) {
			// no bytes after the call
		}
	}

	private static boolean isAddress(Program program, long value) {
		return value > 0 && value <= program.getAddressFactory()
				.getDefaultAddressSpace()
				.getMaxAddress()
				.getOffset();
	}

	private static boolean isRoutine(DataType type) {
		return type instanceof TypeDef && type.getName().equals(ROUTINE);
	}

	/** Whether {@code type} says no more than a size. */
	private static boolean isPlain(DataType type) {
		return type instanceof WordDataType || type instanceof DWordDataType ||
			(type instanceof Pointer p &&
				(p.getDataType() == null || Undefined.isUndefined(p.getDataType())));
	}

	private static boolean isBlock(DataType type) {
		return type instanceof Structure s && s.getNumDefinedComponents() > 0 &&
			FIELD_COUNT.equals(s.getDefinedComponents()[0].getFieldName());
	}

	/** Names the function at each routine, making it first where there is none; returns how many. */
	private static int routines(Program program, Map<Address, Set<String>> routines,
			TaskMonitor monitor) throws CancelledException {
		int made = 0;
		for (Map.Entry<Address, Set<String>> e : routines.entrySet()) {
			monitor.checkCancelled();
			Address at = e.getKey();
			if (W65816InstalledHookAnalyzer.makeFunction(program, at, monitor)) {
				made++;
			}
			Function f = program.getFunctionManager().getFunctionAt(at);
			if (f == null || f.getSymbol().getSource() != SourceType.DEFAULT ||
				e.getValue().size() != 1) {
				continue;
			}
			try {
				f.setName(e.getValue().iterator().next() + "_" + at, SourceType.ANALYSIS);
			}
			catch (DuplicateNameException | InvalidInputException x) {
				// keep the default name
			}
		}
		return made;
	}

	/**
	 * What to lay at {@code at} for {@code type}: a string or a counted record at the size its own
	 * bytes give, and null for a type that says nothing or whose bytes cannot be one.
	 * <ul>
	 * <li>{@code pCount} and fields: that many of the fields.</li>
	 * <li>A size and a string ({@code ResultBuf255}): the size is the whole buffer's.</li>
	 * <li>A number and an array ({@code GSString255}, {@code SFTypeList}): that many elements.</li>
	 * </ul>
	 */
	static DataType sized(Program program, Address at, DataType type) {
		if (type == null || type instanceof VoidDataType || Undefined.isUndefined(type) ||
			type.getLength() == 1) {
			return null;
		}
		try {
			if (type instanceof AbstractStringDataType) {
				// All strings the calls take have their length in the first byte.
				int length = program.getMemory().getByte(at) & 0xFF;
				return length > 0 && isText(program, at.add(1), length) ? type : null;
			}
			if (type instanceof Structure s && s.getNumDefinedComponents() > 1) {
				DataTypeComponent[] fields = s.getDefinedComponents();
				if (isBlock(s)) {
					int count = program.getMemory().getShort(at) & 0xFFFF;
					return count == 0 || count >= fields.length ? null : first(s, count);
				}
				if (isBuffer(s)) {
					return buffer(s, program.getMemory().getShort(at) & 0xFFFF);
				}
				if (fields.length == 2 && fields[1].getDataType() instanceof Array array &&
					fields[0].getLength() <= 2) {
					int count = program.getMemory().getByte(at) & 0xFF;
					if (fields[0].getLength() == 2) {
						count = program.getMemory().getShort(at) & 0xFFFF;
					}
					return counted(program, at, s, array, count);
				}
			}
		}
		catch (MemoryAccessException | AddressOutOfBoundsException e) {
			return null; // no bytes to say how long it is
		}
		return type.getLength() > 0 ? type : null;
	}

	/** {@code block} up to its field {@code count}. */
	private static DataType first(Structure block, int count) {
		DataTypeComponent[] fields = block.getDefinedComponents();
		if (count == fields.length - 1) {
			return block;
		}
		StructureDataType out = new StructureDataType(block.getCategoryPath(),
			block.getName() + "_" + count, 0, block.getDataTypeManager());
		for (int i = 0; i <= count; i++) {
			out.add(fields[i].getDataType(), fields[i].getLength(), fields[i].getFieldName(),
				fields[i].getComment());
		}
		return out;
	}

	/** A size word and a record that ends in an array. */
	private static boolean isBuffer(Structure s) {
		DataTypeComponent[] fields = s.getDefinedComponents();
		return fields.length == 2 && fields[0].getLength() == 2 &&
			fields[1].getDataType() instanceof Structure text &&
			text.getNumDefinedComponents() == 2 &&
			text.getDefinedComponents()[1].getDataType() instanceof Array;
	}

	/** {@code buffer} with {@code size} bytes in all: two words and room for text. */
	private static DataType buffer(Structure buffer, int size) {
		int room = size - 4;
		if (room <= 0 || room > MAX_BUFFER) {
			return null;
		}
		DataTypeComponent[] fields = buffer.getDefinedComponents();
		StructureDataType out = new StructureDataType(buffer.getCategoryPath(),
			buffer.getName() + "_" + size, 0, buffer.getDataTypeManager());
		out.add(fields[0].getDataType(), fields[0].getFieldName(), null);
		out.add(WordDataType.dataType, "length", null);
		out.add(new ArrayDataType(CharDataType.dataType, room, 1), TEXT, null);
		return out;
	}

	private static DataType counted(Program program, Address at, Structure list, Array array,
			int count) throws MemoryAccessException {
		DataTypeComponent[] fields = list.getDefinedComponents();
		DataType element = array.getDataType();
		if (count == 0 || count > MAX_COUNT) {
			return null;
		}
		if (TEXT.equals(fields[1].getFieldName())) {
			if (!isText(program, at.add(fields[1].getOffset()), count)) {
				return null;
			}
			element = CharDataType.dataType;
		}
		StructureDataType out = new StructureDataType(list.getCategoryPath(),
			list.getName() + "_" + count, 0, list.getDataTypeManager());
		out.add(fields[0].getDataType(), fields[0].getFieldName(), null);
		out.add(new ArrayDataType(element, count, element.getLength()), fields[1].getFieldName(),
			null);
		return out;
	}

	/** Whether the bytes are text: ASCII, line ends and tabs, or the Mac characters above it. */
	private static boolean isText(Program program, Address at, int length)
			throws MemoryAccessException {
		byte[] bytes = new byte[length];
		if (program.getMemory().getBytes(at, bytes) != length) {
			return false;
		}
		int ascii = 0;
		for (byte b : bytes) {
			boolean control = b >= 0 && b < ' ' && b != '\r' && b != '\n' && b != '\t';
			if (control || b == 0x7F) {
				return false;
			}
			ascii += b >= ' ' ? 1 : 0;
		}
		return ascii * 2 > length;
	}

	/** What the pointers in {@code record}, laid at {@code at}, say about the data they point to. */
	private static List<Claim> pointers(Program program, Address at, Structure record) {
		List<Claim> out = new ArrayList<>();
		for (DataTypeComponent field : record.getDefinedComponents()) {
			if (!(field.getDataType() instanceof Pointer p) || p.getLength() != 4) {
				continue;
			}
			try {
				long value =
					program.getMemory().getInt(at.add(field.getOffset())) & 0xFFFFFFFFL;
				if (isAddress(program, value)) {
					out.add(new Claim(at.getNewAddress(value), p.getDataType(),
						field.getFieldName(), true));
				}
			}
			catch (MemoryAccessException | AddressOutOfBoundsException e) {
				// no bytes: the program fills it in
			}
		}
		return out;
	}

	/** Whether {@code length} bytes at {@code at} are in one real block and all undefined. */
	private static boolean isFree(Program program, Address at, int length) {
		MemoryBlock block = program.getMemory().getBlock(at);
		if (block == null || block.isArtificial() || block.isVolatile() ||
			length > block.getEnd().subtract(at) + 1) {
			return false;
		}
		Listing listing = program.getListing();
		for (int i = 0; i < length; i++) {
			Address a = at.add(i);
			Data data = listing.getDefinedDataContaining(a);
			if (listing.getInstructionContaining(a) != null ||
				(data != null && !Undefined.isUndefined(data.getDataType())) ||
				(i > 0 && isNamed(program, a))) {
				return false;
			}
		}
		return true;
	}

	private static boolean isNamed(Program program, Address at) {
		Symbol symbol = program.getSymbolTable().getPrimarySymbol(at);
		return symbol != null && symbol.getSource() != SourceType.DEFAULT;
	}

	private static boolean lay(Program program, Address at, DataType type) {
		int length = type instanceof AbstractStringDataType ? 2 : type.getLength();
		if (!isFree(program, at, length)) {
			return false;
		}
		try {
			DataUtilities.createData(program, at, type, -1,
				ClearDataMode.CLEAR_ALL_UNDEFINED_CONFLICT_DATA);
			return true;
		}
		catch (CodeUnitInsertionException e) {
			return false; // something defined is in the way
		}
	}

	/**
	 * Marks a byte that is known to be data but not of what type, as Ghidra does for a byte that code
	 * reads. Its "Data Reference" analyzer otherwise takes what a pointer in a record leads to for a
	 * routine when the bytes happen to decode.
	 */
	private static void markAsData(Program program, Address at) {
		if (isFree(program, at, 1) && program.getListing().getDefinedDataAt(at) == null) {
			lay(program, at, Undefined1DataType.dataType);
		}
	}

	private static boolean name(Program program, Address at, String name) {
		try {
			return !isNamed(program, at) && AnnotationGuard.applyLabel(program, at,
				name + "_" + at, SourceType.ANALYSIS);
		}
		catch (InvalidInputException e) {
			return false;
		}
	}
}
