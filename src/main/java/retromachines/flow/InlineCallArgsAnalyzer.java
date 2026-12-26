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
package retromachines.flow;

import java.io.IOException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;

import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.data.ByteDataType;
import ghidra.program.model.data.CategoryPath;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeConflictHandler;
import ghidra.program.model.data.DataUtilities;
import ghidra.program.model.data.DataUtilities.ClearDataMode;
import ghidra.program.model.data.FileDataTypeManager;
import ghidra.program.model.data.Pointer16DataType;
import ghidra.program.model.data.Pointer32DataType;
import ghidra.program.model.data.Undefined2DataType;
import ghidra.program.model.data.WordDataType;
import ghidra.program.model.listing.BookmarkType;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.util.CodeUnitInsertionException;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

import retromachines.support.AnalyzerGates;
import retromachines.support.AnalyzerLog;
import retromachines.support.AnnotationGuard;
import retromachines.descriptor.DescriptorHints;
import retromachines.descriptor.DescriptorResources;
import retromachines.w65816.W65816WidthEffects;
/**
 * Handles calls whose callee is followed by inline argument bytes the machine descriptor declares
 * ({@code inline_calls:}, bead {@code grm-1.10.9}): the ProDOS MLI is {@code JSR $BF00 / .byte
 * command / .word parameter-list}, and the MLI returns to {@code JSR+6}. A plain disassembly decodes
 * the three inline bytes as code and derails. {@link PopReturnHelperAnalyzer} fixes the same shape
 * when the callee is in the program and can be read ({@link PopReturnHelper}); here the callee
 * ({@code $BF00}) is not loaded, so the byte count comes from the descriptor.
 *
 * <p>The fix-up is {@link PopReturnHelperAnalyzer.Resume}, shared: override the fall-through to
 * {@code JSR+3+n}, clear the false decode, lay the bytes as data (here field by field, from the
 * descriptor's argument list), disassemble the resume address. On top of it, per call site:
 * <ul>
 * <li>an EOL comment on the {@code JSR}: the call's name plus the enum member naming the first
 * enum-typed argument ({@code MLI OPEN}), or {@code MLI $xx} for a value the enum lacks;</li>
 * <li>a {@code pointer} argument gets a data reference to its target, and an undefined target in
 * initialized memory has its first byte typed as a byte (ProDOS's {@code param_count}) with an
 * EOL comment ({@code MLI OPEN parameter block}). When the pointer argument's
 * {@code target_types} names a struct for the command ({@code grm-1.10.31}) and the whole block is
 * free, that struct is laid there instead.</li>
 * </ul>
 *
 * <p>On the Apple IIgs (grm-1.10.48) GS/OS is called as {@code JSL $E100A8 / .word command / .long
 * parameter-list}; the same rules apply.
 *
 * <p>Same priority as {@link PopReturnHelperAnalyzer}: {@link AnalysisPriority#DISASSEMBLY}
 * {@code .after()}, so it fixes the fall-through before stock no-return analysis can read the
 * derailed decode as evidence. Idempotent: a second pass finds the fall-through already moved,
 * comments keyed on their text, references and data already present. With no descriptor, or one
 * without {@code inline_calls}, it does nothing.
 *
 * @see <a href="urn:bead:grm-1.10.9">grm-1.10.9</a>
 */
public class InlineCallArgsAnalyzer extends AbstractAnalyzer {

	private static final String NAME = "Retro Inline-Argument Calls";
	private static final String DESCRIPTION =
		"Types the inline argument bytes after a call the machine descriptor declares " +
			"(ProDOS MLI: JSR $BF00 / command byte / parameter pointer), resumes disassembly " +
			"past them, and names the command in a comment (grm-1.10.9).";

	/** One argument of an inline-argument call. */
	record Arg(String name, String type, int size, Map<Integer, String> names,
			Map<Integer, String> targetTypes) {
	}

	/** One {@code inline_calls:} entry. */
	record InlineCall(int addr, String name, int size, List<Arg> args) {
	}

	private List<InlineCall> calls;

	public InlineCallArgsAnalyzer() {
		super(NAME, DESCRIPTION, AnalyzerType.INSTRUCTION_ANALYZER);
		setPriority(AnalysisPriority.DISASSEMBLY.after());
		setDefaultEnablement(true);
		setSupportsOneTimeAnalysis();
	}

	@Override
	public boolean canAnalyze(Program program) {
		if (!AnalyzerGates.is6502OrSpc700(program) && !W65816WidthEffects.applies(program)) {
			return false;
		}
		try {
			return !load(program).isEmpty();
		}
		catch (IOException | RuntimeException e) {
			return false;
		}
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
			throws CancelledException {
		try {
			if (calls == null) {
				calls = load(program);
			}
		}
		catch (IOException | RuntimeException e) {
			AnalyzerLog.warn(this, log, "could not read the descriptor: " + e.getMessage());
			return false;
		}
		int sites;
		try (Structs structs = new Structs(program)) {
			sites = analyze(program, calls, set, monitor, structs::get);
		}
		if (sites > 0) {
			AnalyzerLog.info(this, "resumed " + sites + " call site(s) past inline arguments");
		}
		return true;
	}

	/**
	 * The descriptor's structs, from its type archive. The archive is unpacked when it is opened,
	 * which is slow, so that waits until a call names a struct: most rounds of analysis have none.
	 */
	private static final class Structs implements AutoCloseable {
		private final Program program;
		private FileDataTypeManager archive;
		private boolean opened;

		Structs(Program program) {
			this.program = program;
		}

		DataType get(String name) {
			if (!opened) {
				opened = true;
				archive = openStructs(program);
			}
			return archive == null ? null : archive.getDataType(CategoryPath.ROOT, name);
		}

		@Override
		public void close() {
			if (archive != null) {
				archive.close();
			}
		}
	}

	/** The descriptor's type archive (its struct types), or null when it has none. */
	private static FileDataTypeManager openStructs(Program program) {
		try {
			String path = DescriptorHints.programInfoString(program, DescriptorHints.MAP_PATH_PROPERTY);
			if (path == null || path.isBlank()) {
				return null;
			}
			return DescriptorResources.openGdt(path.endsWith(".map")
					? path.substring(0, path.length() - 4) + ".gdt" : path + ".gdt");
		}
		catch (IOException | RuntimeException e) {
			return null; // no archive: blocks keep the first-byte typing
		}
	}

	private static List<InlineCall> load(Program program) throws IOException {
		String path = DescriptorHints.programInfoString(program, DescriptorHints.MAP_PATH_PROPERTY);
		if (path == null || path.isBlank()) {
			return List.of();
		}
		return parse(DescriptorResources.loadMap(path));
	}

	/** The {@code inline_calls} of a compiled map document; empty when it has none. */
	static List<InlineCall> parse(JsonObject map) {
		List<InlineCall> out = new ArrayList<>();
		if (map == null || !map.has("inline_calls")) {
			return out;
		}
		for (JsonElement ce : map.getAsJsonArray("inline_calls")) {
			JsonObject c = ce.getAsJsonObject();
			List<Arg> args = new ArrayList<>();
			for (JsonElement ae : c.getAsJsonArray("args")) {
				JsonObject a = ae.getAsJsonObject();
				Map<Integer, String> names = new LinkedHashMap<>();
				if (a.has("names")) {
					for (Map.Entry<String, JsonElement> n : a.getAsJsonObject("names").entrySet()) {
						names.put(Integer.parseInt(n.getKey()), n.getValue().getAsString());
					}
				}
					Map<Integer, String> targets = new LinkedHashMap<>();
					if (a.has("target_types")) {
						for (Map.Entry<String, JsonElement> n : a.getAsJsonObject("target_types")
								.entrySet()) {
							targets.put(Integer.parseInt(n.getKey()), n.getValue().getAsString());
						}
					}
					args.add(new Arg(a.get("name").getAsString(), a.get("type").getAsString(),
						a.get("size").getAsInt(), names, targets));
			}
			out.add(new InlineCall(c.get("addr").getAsInt(), c.get("name").getAsString(),
				c.get("size").getAsInt(), args));
		}
		return out;
	}

	/** The data type of an argument type name, or null for one this analyzer does not know. */
	private static DataType dataTypeOf(String type) {
		return switch (type) {
			case "byte" -> ByteDataType.dataType;
			case "word" -> WordDataType.dataType;
			case "pointer" -> Pointer16DataType.dataType;
			case "pointer32" -> Pointer32DataType.dataType;
			default -> null;
		};
	}

	/** The testable seam: fix every call to a declared address among {@code set}'s instructions. */
	int analyze(Program program, List<InlineCall> declared, AddressSetView set,
			TaskMonitor monitor) throws CancelledException {
		return analyze(program, declared, set, monitor, name -> null);
	}

	/** As above; {@code structs} finds a parameter-block struct by its {@code types:} name. */
	int analyze(Program program, List<InlineCall> declared, AddressSetView set,
			TaskMonitor monitor, java.util.function.Function<String, DataType> structs) throws CancelledException {
		Map<Address, InlineCall> byTarget = new LinkedHashMap<>();
		for (InlineCall c : declared) {
			byTarget.put(program.getAddressFactory().getDefaultAddressSpace().getAddress(c.addr()),
				c);
		}
		if (byTarget.isEmpty()) {
			return 0;
		}
		PopReturnHelperAnalyzer.Resume resume = new PopReturnHelperAnalyzer.Resume();
		Map<Instruction, InlineCall> sites = new LinkedHashMap<>();
		Set<Function> callers = new LinkedHashSet<>();
		for (Instruction instr : program.getListing().getInstructions(set, true)) {
			monitor.checkCancelled();
			if (!MosOperands.isJsr(instr)) {
				continue;
			}
			Address[] flows = instr.getFlows();
			InlineCall c = flows.length == 1 ? byTarget.get(flows[0]) : null;
			if (c == null) {
				continue;
			}
			List<DataType> layout = new ArrayList<>();
			for (Arg a : c.args()) {
				layout.add(dataTypeOf(a.type()));
			}
			if (layout.contains(null)) {
				continue; // a type this build does not know: leave the call alone
			}
			resume.plan(program, instr, c.size(), layout);
			sites.put(instr, c);
			Function caller = program.getFunctionManager().getFunctionContaining(instr.getAddress());
			if (caller != null) {
				callers.add(caller);
			}
		}
		int resumed = resume.apply(program, monitor);
		for (Map.Entry<Instruction, InlineCall> e : sites.entrySet()) {
			monitor.checkCancelled();
			annotate(program, e.getKey().getAddress(), e.getValue(), structs);
			dropStaleErrors(program, e.getKey(), e.getValue().size(), monitor);
		}
		PopReturnHelperAnalyzer.fixBodies(program, callers, monitor);
		return resumed;
	}

	/** The arguments are data now, so an earlier "could not disassemble" mark on them is stale. */
	private static void dropStaleErrors(Program program, Instruction call, int size,
			TaskMonitor monitor) throws CancelledException {
		Address first = call.getMaxAddress().next();
		if (first != null && program.getListing().getDefinedDataAt(first) != null) {
			program.getBookmarkManager().removeBookmarks(
				new AddressSet(first, first.add(size - 1L)), BookmarkType.ERROR, monitor);
		}
	}

	/** Comment the call, reference each pointer argument, and mark a parameter block's first byte. */
	private static void annotate(Program program, Address callAddr, InlineCall c,
			java.util.function.Function<String, DataType> structs) {
		Listing listing = program.getListing();
		Instruction call = listing.getInstructionAt(callAddr);
		if (call == null) {
			return;
		}
		Address at = call.getMaxAddress().next();
		String label = c.name();
		Map<Address, DataType> blocks = new LinkedHashMap<>();
		Integer command = null;
		boolean named = false;
		boolean wide = false;
		for (Arg a : c.args()) {
			if (at == null) {
				return;
			}
			int value;
			try {
				value = read(program, at, a.size());
			}
			catch (MemoryAccessException e) {
				return;
			}
			if (command == null && !a.names().isEmpty()) {
				command = value;
			}
			if (!named && !a.names().isEmpty()) {
				label = c.name() + " " + (a.names().containsKey(value) ? a.names().get(value)
						: String.format("$%0" + (2 * a.size()) + "X", value));
				named = true;
			}
			if ("pointer32".equals(a.type())) {
				value &= 0xFFFFFF; // the top byte is not part of the address
				wide = true;
			}
			if (a.type().startsWith("pointer")) {
				String struct = command == null ? null : a.targetTypes().get(command);
				blocks.put(at.getAddressSpace().getAddress(value),
					struct == null ? null : structs.apply(struct));
				addDataRef(program, at, at.getAddressSpace().getAddress(value));
			}
			at = at.add(a.size());
		}
		AnnotationGuard.addComment(listing, callAddr, CommentType.EOL, label, label);
		for (Map.Entry<Address, DataType> block : blocks.entrySet()) {
			markParameterBlock(program, block.getKey(), block.getValue(),
				label + " parameter block", wide);
		}
	}

	private static int read(Program program, Address at, int size) throws MemoryAccessException {
		int v = 0;
		for (int i = 0; i < size; i++) {
			v |= (program.getMemory().getByte(at.add(i)) & 0xFF) << (8 * i);
		}
		return v;
	}

	private static void addDataRef(Program program, Address from, Address to) {
		for (Reference r : program.getReferenceManager().getReferencesFrom(from)) {
			if (r.getToAddress().equals(to)) {
				return;
			}
		}
		program.getReferenceManager().addMemoryReference(from, to, RefType.DATA,
			SourceType.ANALYSIS, 0);
	}

	/**
	 * Type an undefined parameter block in initialized memory: the command's struct when the
	 * descriptor names one and all of it is free, else just the first byte (ProDOS's param_count),
	 * or for a {@code wide} (65816) call the first word.
	 */
	private static void markParameterBlock(Program program, Address block, DataType struct,
			String text, boolean wide) {
		MemoryBlock mb = program.getMemory().getBlock(block);
		if (mb == null || !mb.isInitialized()) {
			return;
		}
		Listing listing = program.getListing();
		if (listing.getInstructionAt(block) != null) {
			return;
		}
		if (listing.getUndefinedDataAt(block) != null) {
			boolean typed = false;
			if (struct != null && struct.getLength() > 0 &&
				mb.contains(block.add(struct.getLength() - 1))) {
				try {
					DataUtilities.createData(program, block,
						program.getDataTypeManager().resolve(struct,
							DataTypeConflictHandler.DEFAULT_HANDLER),
						-1, ClearDataMode.CLEAR_ALL_UNDEFINED_CONFLICT_DATA);
					typed = true;
				}
				catch (CodeUnitInsertionException | RuntimeException e) {
					typed = false; // something defined overlaps: fall back to the first byte
				}
			}
			if (!typed) {
				try {
					DataUtilities.createData(program, block,
						wide ? Undefined2DataType.dataType : ByteDataType.dataType, wide ? 2 : 1,
						ClearDataMode.CLEAR_ALL_UNDEFINED_CONFLICT_DATA);
				}
				catch (CodeUnitInsertionException e) {
					return;
				}
			}
		}
		AnnotationGuard.addComment(listing, block, CommentType.EOL, text, text);
	}
}
