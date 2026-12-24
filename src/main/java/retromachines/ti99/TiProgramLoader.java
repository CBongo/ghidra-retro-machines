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

import java.io.File;
import java.io.IOException;
import java.util.ArrayList;
import java.util.BitSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;
import java.util.stream.Collectors;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;

import ghidra.app.util.Option;
import ghidra.app.util.OptionUtils;
import ghidra.app.util.bin.ByteArrayProvider;
import ghidra.app.util.bin.ByteProvider;
import ghidra.app.util.importer.MessageLog;
import ghidra.app.util.opinion.LoadSpec;
import ghidra.app.util.opinion.Loader;
import ghidra.formats.gfilesystem.FSRL;
import ghidra.formats.gfilesystem.FileSystemService;
import ghidra.framework.model.DomainObject;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.data.FileDataTypeManager;
import ghidra.program.model.listing.BookmarkType;
import ghidra.program.model.listing.Program;
import ghidra.program.model.reloc.Relocation;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

import retromachines.descriptor.AbstractDescriptorProgramLoader;
import retromachines.descriptor.DescriptorHints;
import retromachines.descriptor.DescriptorResources;
import retromachines.support.OptionTooltip;

/**
 * Loads a TI-99/4A machine-code program from its file (bead grm-1.12.8): a memory image, which
 * Editor/Assembler option 5 runs ({@link TiMemoryImage}), or tagged object code, for option 3
 * ({@link TiObjectCode}). Also a BASIC program ({@link TiBasicProgram}, bead grm-1.12.17). The file can be in a container that keeps its type ({@link TiFile}) or raw.
 * <p>
 * The other files of a split program are looked for beside the first and loaded with it. A name that
 * object code takes from the Editor/Assembler, such as VSBW, gets its address there. One that nothing
 * defines stays 0, with a bookmark and an entry in the relocation table that has the name.
 */
public class TiProgramLoader extends AbstractDescriptorProgramLoader {

	static final String LOADER_NAME = "TI-99/4A Program";
	static final String BASE_OPTION_NAME = "Address of relocatable code";
	static final String BASE_CMD_ARG = Loader.COMMAND_LINE_ARG_PREFIX + "-relocatable";
	static final String PROGRAM_PROPERTY = "Retro Machines.TI Program";
	/** The first and last address of a BASIC program's line table, for {@link TiBasicAnalyzer}. */
	static final String BASIC_PROPERTY = "Retro Machines.TI BASIC Line Table";
	static final String BOOKMARK_CATEGORY = "TI program";
	private static final String MAP_PATH = "machines/ti994a-ea.map";
	private static final String FALLBACK_LANGUAGE_ID = "TMS9900:BE:16:retro";
	private static final String COMPILER_SPEC_ID = "default";
	/** Where the Editor/Assembler puts it: the first free address of the high expansion RAM. */
	private static final int DEFAULT_BASE = 0xA000;
	private static final int MAX_LENGTH = 1 << 20;
	private static final int MAX_PARTS = 26;
	/** The Editor/Assembler's routines, >2100 to >2127, are there unless the program is. */
	private static final int UTILITIES = 0x2100;
	private static final int UTILITIES_END = 0x2128;

	/**
	 * A file, read, with the files that belong to it.
	 *
	 * @param image the memory that the program sets, one run after the other
	 * @param spans where the runs go
	 * @param ownBytes whether {@code spans} are offsets in the file itself, not in {@code image}
	 * @param entry the start address, or -1
	 * @param object for object code
	 * @param text what was loaded
	 * @param problem why the file cannot be loaded, or null
	 * @param notes for the log
	 * @param basic the value of {@link #BASIC_PROPERTY}, or null
	 */
	@SuppressWarnings("ArrayRecordComponent") // never compared
	private record Parsed(byte[] image, List<SourceSpan> spans, boolean ownBytes, int entry,
			TiObjectCode object, String text, String problem, List<String> notes, String basic) {

		Parsed(byte[] image, List<SourceSpan> spans, boolean ownBytes, int entry, TiObjectCode object,
				String text, String problem, List<String> notes) {
			this(image, spans, ownBytes, entry, object, text, problem, notes, null);
		}

		static Parsed refused(String problem) {
			return new Parsed(null, List.of(), false, -1, null, null, problem, List.of());
		}
	}

	@Override
	public String getName() {
		return LOADER_NAME;
	}

	@Override
	protected String getMapPath() {
		return MAP_PATH;
	}

	@Override
	protected String getMachineId() {
		return "ti994a";
	}

	/** Whether {@code program} is in BASIC, and has Extended BASIC's routines in low RAM. */
	static boolean isBasic(Program program) {
		return DescriptorHints.programInfoString(program, BASIC_PROPERTY) != null;
	}

	/** Whether {@code program} runs with the Editor/Assembler's routines in low RAM. */
	static boolean hasUtilities(Program program) {
		return MAP_PATH.equals(
			DescriptorHints.programInfoString(program, DescriptorHints.MAP_PATH_PROPERTY)) &&
			!isBasic(program);
	}

	/** Some cartridges have RAM there. */
	@Override
	protected boolean isAdditionalPrgTarget(JsonObject region) {
		return region.get("name").getAsString().equals("CART_ROM");
	}

	private static byte[] read(ByteProvider provider) throws IOException {
		return provider.length() == 0 || provider.length() > MAX_LENGTH ? null
				: provider.readBytes(0, provider.length());
	}

	/**
	 * Preferred when the type in the container and the contents agree, or, without a container, when a
	 * memory image has exactly the length it says or object code is complete.
	 */
	@Override
	public java.util.Collection<LoadSpec> findSupportedLoadSpecs(ByteProvider provider) throws IOException {
		List<LoadSpec> specs = new ArrayList<>();
		byte[] bytes = read(provider);
		if (bytes == null) {
			return specs;
		}
		TiFile file = TiFile.parse(bytes);
		boolean preferred;
		if (TiBasicProgram.parse(file) != null) {
			preferred = file.problem() == null;
		}
		else if (file.isFixed80() || (file.flags() < 0 && TiObjectCode.startsLike(file.data()))) {
			if (file.data().length == 0 || !TiObjectCode.startsLike(file.data())) {
				return specs;
			}
			preferred = TiObjectCode.parse(file.data(), DEFAULT_BASE, n -> -1).problem() == null;
			if (!preferred && file.flags() < 0) {
				return specs;
			}
		}
		else if (file.isProgram() || file.flags() < 0) {
			TiMemoryImage image = TiMemoryImage.parse(file.data());
			if (image == null || !isRam(image.load()) || !isRam(image.load() + image.data().length - 1)) {
				return specs;
			}
			int said = TiFile.word(file.data(), 2);
			boolean exact = said == file.data().length || said == file.data().length - TiMemoryImage.HEADER;
			if (!exact && file.flags() < 0) {
				return specs;
			}
			preferred = file.problem() == null;
		}
		else {
			return specs;
		}
		DescriptorResources.addLoadSpecs(this, MAP_PATH, FALLBACK_LANGUAGE_ID, COMPILER_SPEC_ID, false,
			specs);
		if (!preferred) {
			specs.replaceAll(s -> new LoadSpec(this, 0, s.getLanguageCompilerSpec(), false));
		}
		return specs;
	}

	private static boolean isRam(int address) {
		return (address >= 0x2000 && address < 0x4000) || (address >= 0x6000 && address < 0x8000) ||
			(address >= 0xA000 && address <= 0xFFFF);
	}

	@Override
	public List<Option> getDefaultOptions(ByteProvider provider, LoadSpec loadSpec,
			DomainObject domainObject, boolean loadIntoProgram, boolean mirrorFsLayout) {
		List<Option> options = super.getDefaultOptions(provider, loadSpec, domainObject,
			loadIntoProgram, mirrorFsLayout);
		options.add(Option.newString(BASE_OPTION_NAME)
				.value("")
				.commandLineArgument(BASE_CMD_ARG)
				.description(OptionTooltip.of("Hexadecimal address for the relocatable part of object code. " +
					"When this is empty it is >A000, where the Editor/Assembler puts the first program. " +
					"Memory images have their own address and ignore this.", BASE_CMD_ARG + " A000"))
				.build());
		return options;
	}

	/** The base, or -1 for text that is not an even address. */
	private static int base(List<Option> options) {
		String text = OptionUtils.getOption(BASE_OPTION_NAME, options, "");
		if (text == null || text.isBlank()) {
			return DEFAULT_BASE;
		}
		String digits = text.trim().replaceFirst("^(>|\\$|0[xX])", "");
		if (!digits.matches("[0-9a-fA-F]{1,4}")) {
			return -1;
		}
		int base = Integer.parseInt(digits, 16);
		return (base & 1) == 0 ? base : -1;
	}

	@Override
	public String validateOptions(ByteProvider provider, LoadSpec loadSpec, List<Option> options,
			Program program) {
		try {
			String problem = parse(provider, options).problem();
			if (problem != null) {
				return problem;
			}
		}
		catch (IOException e) {
			return "Failed to read " + provider.getName() + ": " + e.getMessage();
		}
		return super.validateOptions(provider, loadSpec, options, program);
	}

	/** Reads the file and what goes with it: the one check for {@link #validateOptions} and {@link #load}. */
	private Parsed parse(ByteProvider provider, List<Option> options) throws IOException {
		byte[] bytes = read(provider);
		if (bytes == null) {
			return Parsed.refused("Not a TI-99/4A program: the file is " + provider.length() + " bytes long");
		}
		TiFile file = TiFile.parse(bytes);
		if (file.problem() != null) {
			return Parsed.refused("Truncated TI-99/4A file: " + file.problem());
		}
		TiBasicProgram basic = TiBasicProgram.parse(file);
		if (basic != null) {
			return basic(provider, basic);
		}
		if (file.isFixed80() || (file.flags() < 0 && TiObjectCode.startsLike(file.data()))) {
			return object(file, base(options));
		}
		TiMemoryImage image =
			file.isProgram() || file.flags() < 0 ? TiMemoryImage.parse(file.data()) : null;
		if (image == null) {
			return Parsed.refused("Not a TI-99/4A memory image or object code (" + file.type() + ")" +
				(file.isProgram() ? ", nor a BASIC program" : ""));
		}
		return images(provider, file, image);
	}

	/** The program where Extended BASIC runs it, and what it puts in low RAM. */
	private static Parsed basic(ByteProvider provider, TiBasicProgram alone) {
		List<String> notes = new ArrayList<>();
		Map<Integer, Integer> ram = objects(provider, alone, notes);
		TiBasicProgram basic = ram.isEmpty() ? alone
				: TiBasicProgram.read(alone.image(), alone.start(), alone.tableEnd(), ram);
		byte[] memory = new byte[0x10000];
		BitSet used = new BitSet();
		System.arraycopy(basic.image(), 0, memory, basic.start(), basic.image().length);
		used.set(basic.start(), basic.last() + 1);
		basic.lowRam().forEach((at, value) -> {
			memory[at] = value.byteValue();
			used.set(at);
		});
		if (!basic.lowRam().isEmpty()) {
			notes.add(basic.lowRam().size() + " bytes in low RAM are what the program puts there");
		}
		if (!basic.problems().isEmpty()) {
			notes.add(basic.problems().size() + " lines cannot be read: " + basic.problems().get(0));
		}
		String text = String.format(Locale.ROOT, "BASIC, %d lines, >%04X->%04X", basic.lines().size(), basic.start(),
			basic.last());
		Parsed p = placed(memory, used, -1, null, text, notes);
		return new Parsed(p.image(), p.spans(), p.ownBytes(), p.entry(), null, p.text(), null, notes,
			String.format(Locale.ROOT, "%04X-%04X", basic.start(), basic.tableEnd()));
	}

	/**
	 * What CALL LOAD("DSK1.X") puts in low RAM (bead grm-1.12.41): the object code at the first free address, and the
	 * names that it defines below those that are there.
	 */
	private static Map<Integer, Integer> objects(ByteProvider provider, TiBasicProgram basic, List<String> notes) {
		Map<Integer, Integer> ram = new TreeMap<>();
		int free = basic.poked(TiBasicProgram.FREE) > 0 ? basic.poked(TiBasicProgram.FREE)
				: TiBasicProgram.FIRST_FREE;
		int names = basic.poked(TiBasicProgram.NAMES) > 0 ? basic.poked(TiBasicProgram.NAMES) : 0x4000;
		for (String path : basic.files()) {
			String name = path.substring(path.lastIndexOf('.') + 1);
			TiFile file = beside(provider, name);
			String own = provider.getName();
			if (file == null && own != null && own.lastIndexOf('.') > 0) {
				file = beside(provider, name + own.substring(own.lastIndexOf('.'))); // as this one was copied
			}
			if (file == null || !(file.isFixed80() || file.flags() < 0) || !TiObjectCode.startsLike(file.data())) {
				notes.add("the program loads " + path + ", which is not beside it as object code");
				continue;
			}
			TiObjectCode code = TiObjectCode.parse(file.data(), free, n -> -1);
			int end = free + code.relocatable() + 1 & 0xFFFE;
			int start = names - 8 * code.definitions().size();
			if (code.problem() != null || end > start || code.used().length() > 0x4000 ||
				(!code.used().isEmpty() && code.used().nextSetBit(0) < 0x2000)) {
				notes.add("the program loads " + path + ", which " + (code.problem() != null
						? "is bad object code: " + code.problem() : "does not fit in low RAM"));
				continue;
			}
			code.used().stream().forEach(at -> ram.put(at, code.memory()[at] & 0xFF));
			for (Map.Entry<String, Integer> d : code.definitions().entrySet()) {
				names -= 8;
				String padded = String.format(Locale.ROOT, "%-6s", d.getKey());
				for (int i = 0; i < 6; i++) {
					ram.put(names + i, (int) padded.charAt(i));
				}
				putWord(ram, names + 6, d.getValue());
			}
			notes.add(String.format(Locale.ROOT, "loaded %s, %d relocatable bytes at >%04X", path, code.relocatable(),
				free));
			free = end;
			putWord(ram, TiBasicProgram.FREE, free);
			putWord(ram, TiBasicProgram.NAMES, names);
		}
		return ram;
	}

	private static void putWord(Map<Integer, Integer> ram, int at, int word) {
		ram.put(at, word >> 8 & 0xFF);
		ram.put(at + 1, word & 0xFF);
	}

	private Parsed object(TiFile file, int base) throws IOException {
		if (base < 0) {
			return Parsed.refused(BASE_OPTION_NAME + " must be an even hexadecimal address");
		}
		if (file.data().length == 0) {
			return Parsed.refused("Bad TI-99/4A object code: the file is empty");
		}
		JsonObject map = loadMap();
		TiObjectCode code = TiObjectCode.parse(file.data(), base, name -> address(map, name));
		if (code.problem() != null) {
			return Parsed.refused("Bad TI-99/4A object code: " + code.problem());
		}
		if (code.used().isEmpty()) {
			return Parsed.refused("Bad TI-99/4A object code: there is no code in it");
		}
		List<String> notes = new ArrayList<>();
		String missing = code.references()
				.stream()
				.filter(r -> r.address() < 0 && !r.sites().isEmpty())
				.map(TiObjectCode.Reference::name)
				.collect(Collectors.joining(", "));
		if (!missing.isEmpty()) {
			notes.add("these names are defined in other files, and are 0 here: " + missing);
		}
		if (code.entry() < 0 && code.definitions().isEmpty()) {
			notes.add("the file gives no start address and defines no names, so nothing is marked as code");
		}
		String text = "object code" + (code.id().isEmpty() ? "" : " \"" + code.id() + '"') + ", " +
			(code.relocatable() == 0 ? "absolute"
					: String.format(Locale.ROOT, "%d relocatable bytes at >%04X", code.relocatable(), base));
		return placed(code.memory(), code.used(), code.entry(), code, text, notes);
	}

	/** The address of a name in the descriptor's symbol sets, which have the Editor/Assembler's. */
	private static int address(JsonObject map, String name) {
		for (JsonElement set : map.getAsJsonArray("symbols")) {
			for (JsonElement e : set.getAsJsonObject().getAsJsonArray("entries")) {
				if (e.getAsJsonObject().get("name").getAsString().equals(name)) {
					return e.getAsJsonObject().get("addr").getAsInt();
				}
			}
		}
		return -1;
	}

	private static Parsed images(ByteProvider provider, TiFile file, TiMemoryImage first)
			throws IOException {
		List<String> notes = new ArrayList<>();
		String before = previous(provider);
		int entry = before == null ? first.load() : -1;
		if (before != null) {
			notes.add("this is a later file of a split program; to load all of it, import " + before);
		}
		StringBuilder text = new StringBuilder("memory image");
		byte[] memory = new byte[0x10000];
		BitSet used = new BitSet();
		int parts = 0;
		String name = provider.getName();
		for (TiMemoryImage part = first; part != null; parts++) {
			System.arraycopy(part.data(), 0, memory, part.load(), part.data().length);
			used.set(part.load(), part.load() + part.data().length);
			text.append(String.format(Locale.ROOT, "%s %s >%04X->%04X", parts == 0 ? "" : ",", name, part.load(),
				part.load() + part.data().length - 1));
			if (!part.more() || parts + 1 >= MAX_PARTS) {
				part = null;
				continue;
			}
			List<String> names = shifted(name, 1);
			part = null;
			for (String next : names) {
				part = image(provider, next);
				if (part != null) {
					name = next;
					break;
				}
			}
			if (part == null) {
				notes.add("the program goes on in another file, " + String.join(" or ", names) +
					", which is not beside this one");
			}
		}
		if (parts == 1) {
			SourceSpan span =
				new SourceSpan(first.load(), first.data().length, file.offset() + TiMemoryImage.HEADER);
			return new Parsed(null, List.of(span), true, entry, null, text.toString(), null, notes);
		}
		return placed(memory, used, entry, null, text.toString(), notes);
	}

	private static Parsed placed(byte[] memory, BitSet used, int entry, TiObjectCode object, String text,
			List<String> notes) {
		byte[] image = new byte[used.cardinality()];
		List<SourceSpan> spans = new ArrayList<>();
		int to = 0;
		for (int at = used.nextSetBit(0); at >= 0;) {
			int length = used.nextClearBit(at) - at;
			System.arraycopy(memory, at, image, to, length);
			spans.add(new SourceSpan(at, length, to));
			to += length;
			at = used.nextSetBit(at + length);
		}
		return new Parsed(image, spans, false, entry, object, text, null, notes);
	}

	/** The first file of the split program that this file continues, or null. */
	private static String previous(ByteProvider provider) {
		String found = null;
		String name = provider.getName();
		for (int i = 0; name != null && i < MAX_PARTS; i++) {
			String before = null;
			for (String n : shifted(name, -1)) {
				TiMemoryImage image = image(provider, n);
				if (image != null && image.more()) {
					before = n;
					break;
				}
			}
			if (before == null) {
				break;
			}
			found = before;
			name = before;
		}
		return found;
	}

	/** The name with its last letter moved by {@code step}, and also the letter before its extension. */
	static List<String> shifted(String name, int step) {
		List<String> names = new ArrayList<>();
		if (name == null || name.isEmpty()) {
			return names;
		}
		for (int end : new int[] { name.length(), name.lastIndexOf('.') }) {
			if (end > 0 && Character.isLetterOrDigit(name.charAt(end - 1))) {
				names.add(name.substring(0, end - 1) + (char) (name.charAt(end - 1) + step) + name.substring(end));
			}
		}
		return names;
	}

	/** The memory image in the file {@code name} beside {@code provider}, or null. */
	private static TiMemoryImage image(ByteProvider provider, String name) {
		TiFile file = beside(provider, name);
		return file == null || !(file.isProgram() || file.flags() < 0) ? null : TiMemoryImage.parse(file.data());
	}

	/** The file {@code name} beside {@code provider}, or null when it is not there or is cut. */
	private static TiFile beside(ByteProvider provider, String name) {
		FSRL own = provider.getFSRL();
		if (own == null || own.getPath() == null) {
			return null;
		}
		FileSystemService service = FileSystemService.getInstance();
		FSRL fsrl = own.getFS().withPath(own.getPath().substring(0, own.getPath().lastIndexOf('/') + 1) + name);
		try {
			if (service.isLocal(fsrl)) {
				File file = service.getLocalFS().getLocalFile(fsrl);
				if (!file.isFile()) {
					return null;
				}
			}
			try (ByteProvider other = service.getByteProvider(fsrl, false, TaskMonitor.DUMMY)) {
				byte[] bytes = read(other);
				TiFile file = bytes == null ? null : TiFile.parse(bytes);
				return file == null || file.problem() != null ? null : file;
			}
		}
		catch (IOException | CancelledException e) {
			return null; // it is not there
		}
	}

	@Override
	protected void load(Program program, ImporterSettings settings)
			throws CancelledException, IOException {
		MessageLog log = settings.log();
		Parsed parsed = parse(settings.provider(), settings.options());
		if (parsed.problem() != null) {
			log.appendMsg(parsed.problem());
			throw new IOException(parsed.problem());
		}
		TiAnalysisDefaults.apply(program, log, LOADER_NAME);
		var romPaths = readRomPaths(settings);
		JsonObject map = loadMap();
		List<PrgSlice> slices = planSlices(map, parsed.spans(), "TI-99/4A program");
		FileDataTypeManager gdtMgr = null;
		try {
			gdtMgr = openGdt();
		}
		catch (IOException e) {
			log.appendMsg("Failed to open " + getGdtPath() + ": " + e.getMessage());
		}
		try (ByteProvider image = parsed.ownBytes() ? null
				: new ByteArrayProvider(settings.provider().getName(), parsed.image())) {
			AddressSpace base = program.getAddressFactory().getDefaultAddressSpace();
			buildImage(program, image == null ? settings.provider() : image, map, gdtMgr, romPaths, slices, true,
				log);
			boolean covered = parsed.spans()
					.stream()
					.anyMatch(s -> s.start() < UTILITIES_END && s.start() + s.length() > UTILITIES);
			applySymbolSets(program, base, map, settings, log,
				set -> switch (set.get("set").getAsString()) {
					case "ti-ea-utilities" -> parsed.basic() != null ? "BASIC does not have them"
							: covered ? "the program has its own code there" : null;
					case "ti-xb-utilities" -> parsed.basic() == null ? "only Extended BASIC has them" : null;
					default -> null;
				});
			if (parsed.entry() >= 0) {
				mark(program, base.getAddress(parsed.entry()), "start", true, log);
			}
			if (parsed.object() != null) {
				markObject(program, base, parsed.object(), log);
			}
			program.getOptions(Program.PROGRAM_INFO).setString(PROGRAM_PROPERTY, parsed.text());
			if (parsed.basic() != null) {
				program.getOptions(Program.PROGRAM_INFO).setString(BASIC_PROPERTY, parsed.basic());
			}
			log.appendMsg("Program: " + parsed.text());
			parsed.notes().forEach(n -> log.appendMsg("Program: " + n));
			saveRomPreferences(settings);
		}
		finally {
			if (gdtMgr != null) {
				gdtMgr.close();
			}
		}
	}

	private static void mark(Program program, Address at, String name, boolean code, MessageLog log) {
		try {
			program.getSymbolTable().createLabel(at, name, SourceType.IMPORTED);
			if (code) {
				program.getSymbolTable().addExternalEntryPoint(at);
				markAsFunction(program, name, at);
			}
		}
		catch (Exception e) {
			log.appendMsg("Failed to mark " + name + " at " + at + ": " + e.getMessage());
		}
	}

	/**
	 * Whether a routine begins with {@code w}. More than a program's start: a routine also saves or
	 * reads R11, clears a register, or, in what the c99 compiler makes, uses its stack in R14.
	 */
	static boolean startsRoutine(int w) {
		int moved = w & 0xF03F;
		return TiCartridge.startsLikeCode(w) || moved == 0xC00B || moved == 0xC03B || moved == 0xC02E ||
			w == 0x022E || w == 0x064E || (w & 0xFFF0) == 0x04C0;
	}

	/**
	 * The user types one of the defined names to start a program without a start address, but
	 * definitions can be data too: only those that begin like code become functions.
	 */
	private static void markObject(Program program, AddressSpace base, TiObjectCode code, MessageLog log) {
		code.definitions().forEach((name, at) -> {
			boolean starts = (at & 1) == 0 && code.used().get(at) &&
				startsRoutine(TiFile.word(code.memory(), at));
			mark(program, base.getAddress(at), name, starts, log);
		});
		for (TiObjectCode.Reference r : code.references()) {
			for (int site : r.sites()) {
				Address at = base.getAddress(site);
				program.getRelocationTable()
						.add(at, r.address() < 0 ? Relocation.Status.SKIPPED : Relocation.Status.APPLIED, 0,
							new long[] { Math.max(r.address(), 0) }, 2, r.name());
				if (r.address() < 0) {
					program.getBookmarkManager()
							.setBookmark(at, BookmarkType.WARNING, BOOKMARK_CATEGORY,
								"this word is the address of " + r.name() + ", which another file defines");
				}
			}
		}
	}
}
