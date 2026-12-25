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

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;

import ghidra.app.util.MemoryBlockUtils;
import ghidra.app.util.bin.ByteArrayProvider;
import ghidra.app.util.bin.ByteProvider;
import ghidra.app.util.importer.MessageLog;
import ghidra.app.util.opinion.LoadSpec;
import ghidra.app.util.opinion.Loaded;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.data.CategoryPath;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.FileDataTypeManager;
import ghidra.program.model.lang.Language;
import ghidra.program.model.lang.LanguageID;
import ghidra.program.model.listing.BookmarkType;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

import retromachines.descriptor.AbstractDescriptorProgramLoader;
import retromachines.descriptor.DescriptorApply;
import retromachines.descriptor.DescriptorMemory;
import retromachines.descriptor.DescriptorResources;

/**
 * Loads the GROM of a TI-99/4A cartridge as a Program in GPL (bead grm-1.12.7): a {@code .g} dump by
 * itself, a package without ROM, or, called by {@link TiCartridgeLoader}, the GROM beside a cartridge's ROM.
 * <p>
 * GROM is the default address space. The CPU's memory and video RAM, which GPL operands name, are the
 * language's other two; the CPU's comes from the TI-99/4A descriptor, with its scratchpad names, and
 * has page 0 of the cartridge's ROM in it, so that {@link GplXmlAnalyzer} can read its tables.
 */
public class TiGromLoader extends AbstractDescriptorProgramLoader {

	static final String LOADER_NAME = "TI-99/4A GROM";
	static final String GROM_PROPERTY = "Retro Machines.TI GROM";
	static final String CPU_SPACE = "cpu";
	static final String VIDEO_SPACE = "vram";
	private static final String MAP_PATH = "machines/ti994a-grom.map";
	private static final String CPU_MAP_PATH = "machines/ti994a.map";
	private static final String FALLBACK_LANGUAGE_ID = "GPL:BE:16:retro";
	private static final String GROM_BLOCK = "CART_GROM";
	private static final String ROM_BLOCK = "CART_ROM";
	private static final String HEADER_TYPE = "TI_GROM_HEADER";
	private static final long MAX_FILE = 4L << 20;
	private static final int VIDEO_SIZE = 0x4000;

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
		return "ti994a-grom";
	}

	/** As {@link TiCartridgeLoader}: ahead of loaders that know a raw image only by a few bytes. */
	@Override
	public int getTierPriority() {
		return 40;
	}

	/** Preferred when the name says GROM and a header agrees; a GROM can also have no header. */
	@Override
	public Collection<LoadSpec> findSupportedLoadSpecs(ByteProvider provider) throws IOException {
		List<LoadSpec> specs = new ArrayList<>();
		byte[] bytes = gromOf(provider);
		if (bytes == null) {
			return specs;
		}
		DescriptorResources.addLoadSpecs(this, MAP_PATH, FALLBACK_LANGUAGE_ID, "default", false, specs);
		if (!TiGrom.hasHeader(bytes)) {
			specs.replaceAll(s -> new LoadSpec(this, 0, s.getLanguageCompilerSpec(), false));
		}
		return specs;
	}

	/**
	 * The GROM that the file holds and nothing but it: a dump whose name ends in G, or a package without
	 * ROM. Null for any other file.
	 */
	static byte[] gromOf(ByteProvider provider) throws IOException {
		if (provider.length() < 0x100 || provider.length() > MAX_FILE) {
			return null;
		}
		String name = TiCartridgeLoader.lowerName(provider);
		boolean pack = TiCartridgeLoader.isPackage(provider);
		if (!pack && TiCartridgeFiles.letter(name) != 'g') {
			return null;
		}
		byte[] bytes = provider.readBytes(0, provider.length());
		if (pack) {
			TiRpk rpk = TiRpk.parse(bytes);
			bytes = rpk == null || rpk.grom() == null || rpk.rom() == null || rpk.rom().length > 0 ? null
					: rpk.grom();
		}
		else if (!TiCartridgeLoader.isGrom(name, TiCartridge.parse(bytes))) {
			return null;
		}
		return bytes == null || bytes.length == 0 || bytes.length > TiGrom.MAX_LENGTH ? null : bytes;
	}

	@Override
	protected void load(Program program, ImporterSettings settings) throws CancelledException, IOException {
		ByteProvider provider = settings.provider();
		byte[] grom = gromOf(provider);
		if (grom == null) {
			String problem = "Not a TI-99/4A GROM: a dump named .g, or a package without ROM, up to " +
				TiGrom.MAX_LENGTH + " bytes";
			settings.log().appendMsg(problem);
			throw new IOException(problem);
		}
		TiCartridgeFiles.Found c =
			TiCartridgeLoader.isPackage(provider) ? null : TiCartridgeFiles.find(provider, 'c');
		try (ByteProvider bytes = new ByteArrayProvider(provider.getName(), grom)) {
			fill(program, bytes, c == null ? null : c.bytes(), readRomPaths(settings), settings);
		}
		if (c != null) {
			settings.log().appendMsg("The ROM of the same cartridge is in " + c.where() +
				"; importing that gives both Programs.");
		}
		saveRomPreferences(settings);
	}

	/** For {@link GplMachineCode}. */
	static void markCode(Program program, String name, Address at) {
		markAsFunction(program, name, at);
	}

	/** Loads the GROM, then the machine code that it copies to RAM, when no ROM goes with it (grm-1.12.29). */
	@Override
	protected List<Loaded<Program>> loadProgram(ImporterSettings settings)
			throws IOException, CancelledException {
		List<Loaded<Program>> result = new ArrayList<>(super.loadProgram(settings));
		if (!TiCartridgeLoader.isPackage(settings.provider()) &&
			TiCartridgeFiles.find(settings.provider(), 'c') != null) {
			return result; // importing the ROM gives the code
		}
		String name = settings.importNameOnly() + " (machine code)";
		Program grom = result.get(0).getDomainObject(this);
		try {
			Program code =
				new TiCartridgeLoader().buildFromGrom(settings, name, grom, gromOf(settings.provider()));
			if (code != null) {
				result.add(new Loaded<>(code, name, settings.provider().getFSRL(), settings.project(),
					settings.projectRootPath(), settings.mirrorFsLayout(), settings.consumer()));
			}
		}
		catch (IOException | RuntimeException e) {
			settings.log().appendMsg("The machine code in the GROM is not loaded: " + e.getMessage());
		}
		finally {
			grom.release(this);
		}
		return result;
	}

	/**
	 * Makes the Program of the GROM that belongs to a cartridge.
	 *
	 * @param rom the cartridge's ROM
	 */
	Program build(ImporterSettings settings, String name, byte[] grom, byte[] rom)
			throws IOException, CancelledException {
		Language language = getLanguageService().getLanguage(
			new LanguageID(DescriptorResources.resolveLanguageId(loadMap(), FALLBACK_LANGUAGE_ID)));
		ProgramDB program =
			new ProgramDB(name, language, language.getDefaultCompilerSpec(), settings.consumer());
		program.setEventsEnabled(false);
		int tx = program.startTransaction("Loading GROM");
		boolean ok = false;
		try (ByteProvider bytes = new ByteArrayProvider(name, grom)) {
			setProgramProperties(program, bytes, LOADER_NAME, settings.monitor());
			fill(program, bytes, rom, Map.of(), settings);
			ok = true;
			return program;
		}
		finally {
			program.endTransaction(tx, ok);
			program.setEventsEnabled(true);
			if (!ok) {
				program.release(settings.consumer());
			}
		}
	}

	private void fill(Program program, ByteProvider grom, byte[] rom, Map<String, RomSource> romPaths,
			ImporterSettings settings) throws IOException, CancelledException {
		MessageLog log = settings.log();
		byte[] bytes = grom.readBytes(0, grom.length());
		PrgSlice cart = new PrgSlice(new RamTarget(GROM_BLOCK, TiGrom.BASE, 0xFFFF, "rom"), TiGrom.BASE,
			bytes.length, 0);
		buildImage(program, grom, loadMap(), null, romPaths, List.of(cart), true, log);
		AddressSpace space = program.getAddressFactory().getDefaultAddressSpace();
		MemoryBlock block = program.getMemory().getBlock(space.getAddress(TiGrom.BASE));
		try {
			block.setName(GROM_BLOCK);
			block.setComment("cartridge GROM");
			addCpuMemory(program, rom, log);
			AddressSpace video = program.getAddressFactory().getAddressSpace(VIDEO_SPACE);
			MemoryBlockUtils.createUninitializedBlock(program, false, "VIDEO_RAM", video.getAddress(0),
				VIDEO_SIZE, "the video chip's own 16K", LOADER_NAME, true, true, false, log);
			applySymbolSets(program, space, loadMap(), settings, log);
			markHeaders(program, space, bytes);
			markEntries(program, space, TiGrom.entries(bytes), log);
		}
		catch (Exception e) {
			throw new IOException("Failed to load the GROM: " + e.getMessage(), e);
		}
	}

	/** The CPU's memory as ti994a.yaml gives it, for data only: this Program has no TMS9900 code. */
	private static void addCpuMemory(Program program, byte[] rom, MessageLog log) throws Exception {
		AddressSpace cpu = program.getAddressFactory().getAddressSpace(CPU_SPACE);
		JsonObject map = DescriptorResources.loadMap(CPU_MAP_PATH);
		try (FileDataTypeManager gdt = DescriptorResources.openGdt(CPU_MAP_PATH.replace(".map", ".gdt"))) {
			for (JsonElement e : map.getAsJsonArray("regions")) {
				JsonObject region = e.getAsJsonObject();
				if (rom != null && region.get("name").getAsString().equals(ROM_BLOCK)) {
					int length = Math.min(rom.length, TiCartridge.PAGE);
					MemoryBlockUtils.createInitializedBlock(program, false, ROM_BLOCK,
						cpu.getAddress(TiCartridge.BASE), new ByteArrayInputStream(rom, 0, length), length,
						"cartridge ROM, page 0; its code is in the cartridge's own Program", LOADER_NAME, true,
						false, false, log, TaskMonitor.DUMMY);
				}
				else {
					DescriptorMemory.createRegionBlock(program, cpu, region, CPU_MAP_PATH, gdt, log);
				}
			}
		}
		for (JsonElement e : map.getAsJsonArray("symbols")) {
			JsonObject set = e.getAsJsonObject();
			if (set.has("default") && set.get("default").getAsBoolean()) {
				DescriptorApply.applySymbolSet(program, cpu, set, (name, at) -> {
					// Machine code, which this Program cannot decode.
				}, log);
			}
		}
	}

	private void markHeaders(Program program, AddressSpace space, byte[] grom) throws Exception {
		try (FileDataTypeManager gdt = openGdt()) {
			DataType header = gdt.getDataType(CategoryPath.ROOT, HEADER_TYPE);
			for (int chip = 0; chip + header.getLength() <= grom.length; chip += TiCartridge.PAGE) {
				if (TiGrom.isHeader(grom, chip)) {
					program.getListing().createData(space.getAddress(TiGrom.BASE + chip), header);
				}
			}
		}
	}

	private static void markEntries(Program program, AddressSpace space, List<TiCartridge.Entry> entries,
			MessageLog log) throws Exception {
		for (TiCartridge.Entry e : entries) {
			Address at = space.getAddress(e.start());
			var bookmarks = program.getBookmarkManager();
			var earlier = bookmarks.getBookmark(at, BookmarkType.INFO, TiCartridgeLoader.BOOKMARK_CATEGORY);
			String text = String.format(Locale.ROOT, "%s, from >%04X", e.describe(), e.at());
			bookmarks.setBookmark(at, BookmarkType.INFO, TiCartridgeLoader.BOOKMARK_CATEGORY,
				earlier == null ? text : earlier.getComment() + "; " + text);
			program.getSymbolTable().createLabel(at, e.label(), SourceType.IMPORTED);
			program.getSymbolTable().addExternalEntryPoint(at);
			markAsFunction(program, e.label(), at);
		}
		String text = TiGrom.describe(entries);
		program.getOptions(Program.PROGRAM_INFO).setString(GROM_PROPERTY, text);
		log.appendMsg("GROM: " + text);
	}
}
