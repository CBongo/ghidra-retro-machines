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
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.stream.Collectors;

import com.google.gson.JsonObject;

import ghidra.app.util.Option;
import ghidra.app.util.OptionUtils;
import ghidra.app.util.bin.ByteArrayProvider;
import ghidra.app.util.bin.ByteProvider;
import ghidra.app.util.importer.MessageLog;
import ghidra.app.util.opinion.LoadSpec;
import ghidra.app.util.opinion.Loaded;
import ghidra.framework.model.DomainObject;
import ghidra.program.database.mem.FileBytes;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.data.FileDataTypeManager;
import ghidra.program.model.listing.BookmarkType;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.lang.Language;
import ghidra.program.model.lang.LanguageID;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.CancelledException;

import retromachines.descriptor.AbstractDescriptorProgramLoader;
import retromachines.descriptor.DescriptorHints;
import retromachines.descriptor.DescriptorResources;
import retromachines.support.OptionTooltip;
import retromachines.support.RomFileOption;

/**
 * Loads the ROM of a TI-99/4A cartridge at &gt;6000 (bead grm-1.12.5), from a raw dump or a
 * {@code .rpk} package, into the memory map of {@code machines/ti994a.yaml}.
 * <p>
 * The first 8K page is in {@code CART_ROM}. Every further page is an overlay at the same addresses,
 * {@code CART_PAGE_B1} and up, as {@code machines/ti994a-paged16k.yaml} says. When every page begins with
 * the same 4K, as in Extended BASIC, only the 4K at &gt;7000 is switched ({@code ti994a-paged12k.yaml}).
 * {@link TiPageSwitchAnalyzer} and {@link TiBankingAnalyzer} follow the page changes. Each start address that the
 * header or the entry table gives becomes a function: see {@link TiCartridge}.
 * <p>
 * A cartridge's GROM is found and reported, with the programs its header lists, but not loaded: GROM
 * is not CPU memory, so {@link TiGromLoader} makes a second Program of it.
 * <p>
 * {@link retromachines.support.RetroAnalysisDefaults} is not applied: it replaces a stock analysis
 * with this extension's own, which does not support the TMS9900.
 */
public class TiCartridgeLoader extends AbstractDescriptorProgramLoader {

	static final String LOADER_NAME = "TI-99/4A Cartridge";
	static final String PAGE_OPTION_NAME = "Second ROM page (D file)";
	static final String PAGE_CMD_ARG = "-loader-secondPage";
	static final String CARTRIDGE_PROPERTY = "Retro Machines.TI Cartridge";
	static final String GROM_PROPERTY = "Retro Machines.TI Cartridge GROM";
	static final String BOOKMARK_CATEGORY = "TI cartridge";
	private static final String NONE = "none";
	private static final String MAP_PATH = "machines/ti994a.map";
	private static final String FALLBACK_LANGUAGE_ID = "TMS9900:BE:16:retro";
	private static final String COMPILER_SPEC_ID = "default";
	private static final String HOME_BLOCK = "CART_ROM";
	private static final long MAX_LENGTH = 4L << 20;

	/**
	 * A file, read and joined with the dumps that belong to it.
	 *
	 * @param rom the pages
	 * @param rebuilt whether {@code rom} holds other bytes than the file
	 * @param from what the pages were read from
	 * @param grom the GROM, or null
	 * @param gromFrom where the GROM was, or null
	 * @param problem why the file cannot be loaded, or null
	 * @param notes for the log
	 */
	@SuppressWarnings("ArrayRecordComponent") // never compared; the file's own bytes
	private record Parsed(TiCartridge rom, boolean rebuilt, String from, byte[] grom, String gromFrom,
			String problem, List<String> notes) {

		static Parsed refused(String problem) {
			return new Parsed(null, false, null, null, null, problem, List.of());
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

	/**
	 * Ahead of the loaders that know a raw cartridge only by a few bytes: the Atari one accepts the end
	 * of Alpiner's ROM. What this one prefers has a header with programs, or a GROM with it.
	 */
	@Override
	public int getTierPriority() {
		return 40;
	}

	static String lowerName(ByteProvider provider) {
		return provider.getName() == null ? "" : provider.getName().toLowerCase(Locale.ROOT);
	}

	static boolean isPackage(ByteProvider provider) throws IOException {
		return lowerName(provider).endsWith(".rpk") && provider.length() >= 4 &&
			TiRpk.isZip(provider.readBytes(0, 4));
	}

	/** Whether the file is a dump of GROM. A name like DIG.BIN also ends in G, so code outranks it. */
	static boolean isGrom(String name, TiCartridge rom) {
		return name.endsWith(".g") || (TiCartridgeFiles.letter(name) == 'g' && !rom.certain());
	}

	/**
	 * Reads the file and everything that goes with it: the one check for {@link #validateOptions} and
	 * {@link #load}.
	 *
	 * @param page the {@value #PAGE_OPTION_NAME} option: a path, "none", or "" to look for the file
	 */
	private static Parsed parse(ByteProvider provider, String page) throws IOException {
		if (provider.length() == 0 || provider.length() > MAX_LENGTH) {
			return Parsed.refused("Not a TI-99/4A cartridge: the file is " + provider.length() + " bytes long");
		}
		byte[] bytes = provider.readBytes(0, provider.length());
		List<String> notes = new ArrayList<>();
		if (isPackage(provider)) {
			TiRpk rpk = TiRpk.parse(bytes);
			if (rpk == null) {
				return Parsed.refused("Not a TI-99/4A cartridge package: no layout.xml in it");
			}
			if (rpk.problem() != null) {
				return Parsed.refused("Unsupported TI-99/4A cartridge package: " + rpk.problem());
			}
			TiCartridge rom = TiCartridge.parse(rpk.rom());
			if (rom.problem() != null) {
				return Parsed.refused("Bad TI-99/4A cartridge ROM: " + rom.problem());
			}
			if (rpk.note() != null) {
				notes.add(rpk.note());
			}
			return new Parsed(rom, true, "package, board type " + rpk.board(), rpk.grom(), "the package",
				null, notes);
		}

		String name = lowerName(provider);
		TiCartridge rom = TiCartridge.parse(bytes);
		if (isGrom(name, rom)) {
			TiCartridgeFiles.Found c = TiCartridgeFiles.find(provider, 'c');
			return Parsed.refused("This is a GROM; its loader is \"" + TiGromLoader.LOADER_NAME + '"' + (c == null
					? "" : ". To load the whole cartridge, import its ROM: " + c.where()));
		}
		if (rom.problem() != null) {
			return Parsed.refused("Bad TI-99/4A cartridge ROM: " + rom.problem());
		}
		char letter = TiCartridgeFiles.letter(name);
		String from = "raw dump";
		boolean rebuilt = false;
		byte[] second = null;
		if (!page.isBlank() && !page.equalsIgnoreCase(NONE)) {
			File file = new File(page);
			if (!file.isFile()) {
				return Parsed.refused(PAGE_OPTION_NAME + ": there is no file " + page);
			}
			if (bytes.length > TiCartridge.PAGE || file.length() > TiCartridge.PAGE ||
				!TiCartridge.plausibleSize(file.length())) {
				return Parsed.refused(PAGE_OPTION_NAME + ": both files must be 4K or 8K, and they are " +
					bytes.length + " and " + file.length() + " bytes");
			}
			second = Files.readAllBytes(file.toPath());
			from = "raw dump, and page 1 from " + file.getName();
		}
		else if (page.isBlank() && letter == 'c' && bytes.length <= TiCartridge.PAGE) {
			TiCartridgeFiles.Found d = TiCartridgeFiles.find(provider, 'd');
			if (d != null && d.bytes().length <= TiCartridge.PAGE &&
				TiCartridge.plausibleSize(d.bytes().length)) {
				second = d.bytes();
				from = "raw dump, and page 1 from " + d.where();
			}
			else if (d != null) {
				notes.add(d.where() + " has the name of the second ROM page, but not its size: ignored");
			}
		}
		if (second != null) {
			rom = TiCartridge.parse(TiRpk.joined(bytes, second));
			rebuilt = true;
		}
		if (letter == 'd') {
			TiCartridgeFiles.Found c = TiCartridgeFiles.find(provider, 'c');
			if (c != null) {
				notes.add("this is the second page of a cartridge; to load both, import " + c.where());
			}
		}
		TiCartridgeFiles.Found g = letter == 0 ? null : TiCartridgeFiles.find(provider, 'g');
		return new Parsed(rom, rebuilt, from, g == null ? null : g.bytes(), g == null ? null : g.where(),
			null, notes);
	}

	/**
	 * Preferred for a package, for a ROM whose header lists programs that start like code, and for a
	 * {@code .c} file without such a header that has its GROM with it. A file that is only the right
	 * size, or only has the header byte, is offered but not preferred.
	 */
	@Override
	public Collection<LoadSpec> findSupportedLoadSpecs(ByteProvider provider) throws IOException {
		List<LoadSpec> specs = new ArrayList<>();
		long length = provider.length();
		if (length < 4 || length > MAX_LENGTH) {
			return specs;
		}
		boolean preferred = isPackage(provider);
		if (preferred && TiGromLoader.gromOf(provider) != null) {
			return specs; // TiGromLoader's
		}
		if (!preferred) {
			char letter = TiCartridgeFiles.letter(lowerName(provider));
			if (TiGromLoader.gromOf(provider) != null) {
				return specs; // TiGromLoader's
			}
			boolean header = (provider.readByte(0) & 0xFF) == 0xAA;
			boolean size = TiCartridge.plausibleSize(length);
			if (!(header && (size || letter != 0)) && !(size && (letter == 'c' || letter == 'd' || lowerName(provider).endsWith(".bin")))) {
				return specs;
			}
			if (size) {
				TiCartridge rom = TiCartridge.parse(provider.readBytes(0, length));
				preferred = rom.certain() ||
					(rom.problem() == null && letter == 'c' && hasGrom(provider, !rom.table().isEmpty()));
			}
		}
		DescriptorResources.addLoadSpecs(this, MAP_PATH, FALLBACK_LANGUAGE_ID, COMPILER_SPEC_ID, false,
			specs);
		if (!preferred) {
			specs.replaceAll(s -> new LoadSpec(this, 0, s.getLanguageCompilerSpec(), false));
		}
		return specs;
	}

	/** GROM without a header counts when the ROM has entry points for it to start. */
	private static boolean hasGrom(ByteProvider provider, boolean entries) throws IOException {
		TiCartridgeFiles.Found g = TiCartridgeFiles.find(provider, 'g');
		return g != null && g.bytes().length > 0 && (entries || (g.bytes()[0] & 0xFF) == 0xAA);
	}

	@Override
	public List<Option> getDefaultOptions(ByteProvider provider, LoadSpec loadSpec,
			DomainObject domainObject, boolean loadIntoProgram, boolean mirrorFsLayout) {
		List<Option> options = super.getDefaultOptions(provider, loadSpec, domainObject,
			loadIntoProgram, mirrorFsLayout);
		options.add(new RomFileOption(PAGE_OPTION_NAME, "", PAGE_CMD_ARG,
			OptionTooltip.of("The second 8K page of a cartridge that was dumped as two files, C and D. " +
				"When this is empty, a D file with the same title is looked for beside the C file, in its " +
				"zip and in the zips beside that. Enter none to load the C file alone.",
				PAGE_CMD_ARG + " /path/to/GAMED.BIN")));
		return options;
	}

	private static String pageOption(List<Option> options) {
		String value = OptionUtils.getOption(PAGE_OPTION_NAME, options, "");
		return value == null ? "" : value.trim();
	}

	@Override
	public String validateOptions(ByteProvider provider, LoadSpec loadSpec, List<Option> options,
			Program program) {
		try {
			String problem = parse(provider, pageOption(options)).problem();
			if (problem != null) {
				return problem;
			}
		}
		catch (IOException e) {
			return "Failed to read " + provider.getName() + ": " + e.getMessage();
		}
		return super.validateOptions(provider, loadSpec, options, program);
	}

	/** Loads the ROM's Program, then the GROM's when the cartridge has one (grm-1.12.7). */
	@Override
	protected List<Loaded<Program>> loadProgram(ImporterSettings settings)
			throws IOException, CancelledException {
		List<Loaded<Program>> result = new ArrayList<>(super.loadProgram(settings));
		Parsed parsed = parse(settings.provider(), pageOption(settings.options()));
		if (parsed.grom() == null || parsed.grom().length == 0) {
			return result;
		}
		if (parsed.grom().length > TiGrom.MAX_LENGTH) {
			settings.log().appendMsg("The GROM is not loaded: " + parsed.grom().length + " bytes do not fit");
			return result;
		}
		String name = settings.importNameOnly() + " (GROM)";
		try {
			Program grom = new TiGromLoader().build(settings, name, parsed.grom(), parsed.rom().rom());
			result.add(new Loaded<>(grom, name, settings.provider().getFSRL(), settings.project(),
				settings.projectRootPath(), settings.mirrorFsLayout(), settings.consumer()));
			Program rom = result.get(0).getDomainObject(this);
			try {
				addGromCode(rom, grom, parsed.grom(), settings.log());
			}
			finally {
				rom.release(this);
			}
		}
		catch (IOException | RuntimeException e) {
			settings.log().appendMsg("The GROM is not loaded: " + e.getMessage());
		}
		return result;
	}

	/** Adds the machine code that the GROM copies to RAM (grm-1.12.29). Returns whether there is any. */
	private static boolean addGromCode(Program program, Program grom, byte[] bytes, MessageLog log) {
		List<GplMachineCode.Piece> pieces = GplMachineCode.find(grom, bytes);
		if (pieces.isEmpty()) {
			return false;
		}
		int tx = program.startTransaction("Machine code from GROM");
		boolean ok = false;
		try {
			GplMachineCode.place(program, bytes, pieces, log);
			ok = true;
		}
		catch (Exception e) {
			log.appendMsg("The machine code in the GROM is not loaded: " + e.getMessage());
		}
		finally {
			program.endTransaction(tx, ok);
		}
		return ok;
	}

	/**
	 * Makes a TMS9900 Program of the machine code that a GROM without ROM copies to RAM, or returns null
	 * when it has none.
	 */
	Program buildFromGrom(ImporterSettings settings, String name, Program grom, byte[] bytes)
			throws IOException, CancelledException {
		Language language = getLanguageService().getLanguage(
			new LanguageID(DescriptorResources.resolveLanguageId(loadMap(), FALLBACK_LANGUAGE_ID)));
		ProgramDB program =
			new ProgramDB(name, language, language.getDefaultCompilerSpec(), settings.consumer());
		program.setEventsEnabled(false);
		int tx = program.startTransaction("Loading machine code");
		boolean ok = false;
		try (ByteProvider file = new ByteArrayProvider(name, bytes); FileDataTypeManager gdtMgr = openGdt()) {
			setProgramProperties(program, file, LOADER_NAME, settings.monitor());
			buildImage(program, file, loadMap(), gdtMgr, Map.of(), List.of(), false, settings.log());
			applySymbolSets(program, program.getAddressFactory().getDefaultAddressSpace(), loadMap(), settings,
				settings.log());
			ok = addGromCode(program, grom, bytes, settings.log());
			return ok ? program : null;
		}
		finally {
			program.endTransaction(tx, ok);
			program.setEventsEnabled(true);
			if (!ok) {
				program.release(settings.consumer());
			}
		}
	}

	@Override
	protected void load(Program program, ImporterSettings settings)
			throws CancelledException, IOException {
		MessageLog log = settings.log();
		Parsed parsed = parse(settings.provider(), pageOption(settings.options()));
		if (parsed.problem() != null) {
			log.appendMsg(parsed.problem());
			throw new IOException(parsed.problem());
		}
		TiCartridge rom = parsed.rom();
		var romPaths = readRomPaths(settings);
		JsonObject map = loadMap();
		FileDataTypeManager gdtMgr = null;
		try {
			gdtMgr = openGdt();
		}
		catch (IOException e) {
			log.appendMsg("Failed to open " + getGdtPath() + ": " + e.getMessage());
		}
		try (ByteProvider pages = new ByteArrayProvider(settings.provider().getName(), rom.rom())) {
			AddressSpace base = program.getAddressFactory().getDefaultAddressSpace();
			PrgSlice home = new PrgSlice(
				new RamTarget(HOME_BLOCK, TiCartridge.BASE, TiCartridge.BASE + TiCartridge.PAGE - 1, "rom"),
				TiCartridge.BASE, Math.min(TiCartridge.PAGE, rom.rom().length), 0);
			buildImage(program, parsed.rebuilt() ? pages : settings.provider(), map, gdtMgr, romPaths,
				List.of(home), true, log);
			MemoryBlock first = program.getMemory().getBlock(base.getAddress(TiCartridge.BASE));
			first.setName(HOME_BLOCK);
			first.setComment(rom.pages() > 1 ? "cartridge ROM, page 0 of " + rom.pages() : "cartridge ROM");
			if (rom.pages() > 1) {
				addPages(program, base, rom);
			}
			applySymbolSets(program, base, map, settings, log);
			markEntries(program, rom, log);
			describe(program, parsed, log);
			saveRomPreferences(settings);
		}
		catch (CancelledException | IOException e) {
			throw e;
		}
		catch (Exception e) {
			throw new IOException("Failed to load the cartridge: " + e.getMessage(), e);
		}
		finally {
			if (gdtMgr != null) {
				gdtMgr.close();
			}
		}
	}

	private void addPages(Program program, AddressSpace base, TiCartridge rom) throws Exception {
		boolean half = rom.sameLowerHalf();
		if (half) {
			Address middle = base.getAddress(TiCartridge.BASE + TiCartridge.PAGE / 2);
			MemoryBlock first = program.getMemory().getBlock(HOME_BLOCK);
			String comment = first.getComment();
			program.getMemory().split(first, middle);
			first.setComment("cartridge ROM, the same in every page");
			MemoryBlock upper = program.getMemory().getBlock(middle);
			upper.setName(TiPages.WINDOW);
			upper.setComment(comment);
		}
		for (int page = 1; page < rom.pages(); page++) {
			addPage(program, base, page, rom.pages(), half ? TiCartridge.PAGE / 2 : 0);
		}
		// The regions and symbols are those of MAP_PATH; only the cartridge differs.
		program.getOptions(Program.PROGRAM_INFO)
				.setString(DescriptorHints.MAP_PATH_PROPERTY, half ? TiPages.MAP_12K : TiPages.MAP_16K);
	}

	private void addPage(Program program, AddressSpace base, int page, int pages, int skip)
			throws Exception {
		// buildImage stores the program file before any ROM image.
		FileBytes bytes = program.getMemory().getAllFileBytes().get(0);
		String name = TiPages.overlay(page);
		AddressSpace space = program.createOverlaySpace(name, base);
		MemoryBlock block = program.getMemory()
				.createInitializedBlock(name, space.getAddressInThisSpaceOnly(TiCartridge.BASE + skip),
					bytes, (long) page * TiCartridge.PAGE + skip, TiCartridge.PAGE - skip, false);
		block.setPermissions(true, false, true);
		block.setComment("cartridge ROM, page " + page + " of " + pages);
		block.setSourceName(LOADER_NAME);
	}

	private static List<TiCartridge.Entry> entries(TiCartridge rom) {
		List<TiCartridge.Entry> all = new ArrayList<>(rom.programs());
		all.addAll(rom.routines());
		all.addAll(rom.table());
		return all;
	}

	private static void markEntries(Program program, TiCartridge rom, MessageLog log) {
		for (TiCartridge.Entry e : entries(rom)) {
			// An address below the switched 4K is one in the default space, for an overlay too.
			Address at = TiPages.space(program, e.page()).getAddress(e.start());
			if (e.page() > 0 && !at.getAddressSpace().isOverlaySpace()) {
				continue; // page 0 has the same list
			}
			var bookmarks = program.getBookmarkManager();
			var earlier = bookmarks.getBookmark(at, BookmarkType.INFO, BOOKMARK_CATEGORY);
			String text = String.format(Locale.ROOT, "%s, from >%04X", e.describe(), e.at());
			bookmarks.setBookmark(at, BookmarkType.INFO, BOOKMARK_CATEGORY,
				earlier == null ? text : earlier.getComment() + "; " + text);
			try {
				program.getSymbolTable().createLabel(at, e.label(), SourceType.IMPORTED);
				program.getSymbolTable().addExternalEntryPoint(at);
				markAsFunction(program, e.label(), at);
			}
			catch (Exception ex) {
				log.appendMsg("Failed to mark " + e.describe() + ": " + ex.getMessage());
			}
		}
	}

	private static void describe(Program program, Parsed parsed, MessageLog log) {
		TiCartridge rom = parsed.rom();
		var info = program.getOptions(Program.PROGRAM_INFO);
		String entries = entries(rom).stream()
				.map(e -> (rom.pages() > 1 ? "page " + e.page() + " " : "") + e.describe())
				.collect(Collectors.joining("; "));
		String text = parsed.from() + "; " + rom.pages() + (rom.pages() == 1 ? " page" : " pages") + "; " +
			(entries.isEmpty() ? "no entry points found" : entries);
		info.setString(CARTRIDGE_PROPERTY, text);
		log.appendMsg("Cartridge: " + text);
		if (entries.isEmpty()) {
			log.appendMsg("The ROM has no program list and no entry table at >6010 or >6002, so nothing is marked as " +
				"code. A GROM program or another page may start it.");
		}
		if (rom.pages() > 1) {
			log.appendMsg("Pages 1 to " + (rom.pages() - 1) + " are overlays (" + TiPages.overlay(1) +
				" and up)" + (rom.sameLowerHalf() ? ", and all pages have the same 4K at >6000" : "") + ".");
		}
		if (parsed.grom() != null) {
			String programs = TiCartridge.gromPrograms(parsed.grom())
					.stream()
					.map(n -> '"' + n + '"')
					.collect(Collectors.joining(", "));
			String grom = parsed.gromFrom() + ", " + parsed.grom().length + " bytes" +
				(programs.isEmpty() ? "" : ", programs " + programs);
			info.setString(GROM_PROPERTY, grom);
			log.appendMsg("The cartridge's GROM is a Program of its own: " + grom);
		}
		parsed.notes().forEach(n -> log.appendMsg("Cartridge: " + n));
	}
}
