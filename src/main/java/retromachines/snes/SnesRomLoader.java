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
package retromachines.snes;

import java.io.IOException;
import java.io.InputStream;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;

import ghidra.app.util.MemoryBlockUtils;
import ghidra.app.util.Option;
import ghidra.app.util.OptionUtils;
import ghidra.app.util.bin.ByteProvider;
import ghidra.app.util.importer.MessageLog;
import ghidra.app.util.opinion.AbstractProgramWrapperLoader;
import ghidra.app.util.opinion.Loader;
import ghidra.app.util.opinion.LoadSpec;
import ghidra.app.util.opinion.LoaderTier;
import ghidra.framework.model.DomainObject;
import ghidra.framework.options.Options;
import ghidra.program.database.mem.FileBytes;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressOverflowException;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.data.DataUtilities;
import ghidra.program.model.data.DataUtilities.ClearDataMode;
import ghidra.program.model.data.FileDataTypeManager;
import ghidra.program.model.data.Pointer16DataType;
import ghidra.program.model.listing.ContextChangeException;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.ProgramContext;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

import retromachines.snes.SnesAddressMap.Kind;
import retromachines.snes.SnesImageLayout.Mode;
import retromachines.snes.SnesRomHeader.MapType;

import retromachines.descriptor.DescriptorAnnotationAnalyzer;
import retromachines.descriptor.DescriptorApply;
import retromachines.descriptor.DescriptorHints;
import retromachines.descriptor.DescriptorMemory;
import retromachines.descriptor.DescriptorResources;
import retromachines.descriptor.GameDescriptorRegistry;
import retromachines.descriptor.GameIdentities;
import retromachines.nes.NesRomLoader;
import retromachines.support.ChoiceOption;
import retromachines.support.OptionTooltip;
import retromachines.support.ProgramInfoDisplay;
import retromachines.flow.ProvablyReturningFlagAnalyzer;
import retromachines.support.RetroAnalysisDefaults;
import retromachines.text.TblTableSupport;
import retromachines.w65816.W65816ReturnProof;
/**
 * Loader for SNES cartridge images ({@code .smc}, {@code .sfc}, {@code .fig}), bead grm-9nxj.9.
 *
 * <p><b>No overlays, no banked windows.</b> Unlike every other loader here, this one lays out a
 * STATIC map: the 65816 addresses 16 MB, cartridges reach 8 MB, and where ROM lands is a
 * cartridge-header lookup rather than a runtime switch. See {@code machines/snes.yaml}'s
 * deliberately empty {@code windows: []}, {@code docs/snes-memory-map-decision.md} for the
 * evidence behind that ruling, and {@code docs/SCHEMA.md}'s "When windows do not apply".
 *
 * <p><b>Mirrors are byte-mapped, not copied.</b> One physical byte of ROM is visible at several
 * addresses (banks {@code $80-$FF} mirror {@code $00-$7F}; a HiROM cartridge is also visible
 * through the system banks' upper halves), and 40% of real call targets measured across 13
 * titles are in the high mirror -- so the mirrors must exist, and duplicating the bytes would
 * double the program for no gain. Each mirror is a {@code createByteMappedBlock} view of the
 * canonical block, which {@code ByteMappedMirrorTest} pins as disassemblable.
 *
 * <p><b>Validation lives in {@link #load}, not in {@code validateOptions}.</b> Per CLAUDE.md,
 * {@code validateOptions()} runs only from the interactive import dialogs -- never headlessly --
 * so a header this loader refuses must be refused HERE, where the banktest harness and
 * {@code analyzeHeadless} actually go through.
 */
public class SnesRomLoader extends AbstractProgramWrapperLoader {
	/** Creates a loader for supported SNES cartridge images. */
	public SnesRomLoader() {
	}

	/** The executable-format name stamped on imports. */
	public static final String NAME = "SNES ROM (LoROM/HiROM)";

	private static final String LANGUAGE_ID = "65816:LE:24:retro";
	private static final String COMPILER_SPEC_ID = "default";
	private static final String MAP_PATH = "machines/snes.map";
	/** The type archive built from the same YAML as {@link #MAP_PATH}. */
	private static final String GDT_PATH = "machines/snes.gdt";
	/** The same pair for an SA-1 cartridge: the SNES plus the SA-1's registers (grm-9nxj.67). */
	private static final String SA1_MAP_PATH = "machines/snes-sa1.map";
	private static final String SA1_GDT_PATH = "machines/snes-sa1.gdt";

	/** SA-1 I-RAM: 2 KiB at {@code $3000} of every system bank. */
	private static final long IRAM_START = 0x3000L;
	private static final long IRAM_SIZE = 0x800L;
	/** SA-1 BW-RAM: linear at {@code $40:0000}, its first 8 KiB also at {@code $6000}. */
	private static final long BWRAM_START = 0x400000L;
	private static final long BWRAM_MAX = 0x40000L;
	private static final long BWRAM_WINDOW = 0x6000L;
	private static final long BWRAM_WINDOW_SIZE = 0x2000L;

	/** Work RAM: the flat 128 KiB at $7E-$7F, and the 8 KiB window mirrored into system banks. */
	private static final long WRAM_START = 0x7E0000L;
	private static final long WRAM_SIZE = 0x20000L;
	private static final long LOW_RAM_SIZE = 0x2000L;

	/**
	 * The system banks that get low-RAM and IO mirrors. Hardware mirrors these into all of
	 * {@code $00-$3F} and {@code $80-$BF}; materializing 128 banks' worth would add several
	 * hundred blocks for windows that are the same registers every time, so this loader creates
	 * them in the two banks real code overwhelmingly uses -- {@code $00} and its FastROM
	 * counterpart {@code $80} -- and says so in the log rather than pretending to be complete.
	 */
	private static final int[] SYSTEM_MIRROR_BANKS = { 0x00, 0x80 };

	/** Returns the executable-format name stamped on imported programs. */
	@Override
	public String getName() {
		return NAME;
	}

	/** Returns this loader's specialized-target priority tier. */
	@Override
	public LoaderTier getTier() {
		return LoaderTier.SPECIALIZED_TARGET_LOADER;
	}

	/** Returns the ordering priority within the specialized-target tier. */
	@Override
	public int getTierPriority() {
		return 50;
	}

	/** Finds a load specification when a plausible SNES map mode is present.
	 *
	 * @param provider candidate cartridge image
	 * @return supported load specifications, or an empty collection
	 * @throws IOException if the provider cannot be read
	 */
	@Override
	public Collection<LoadSpec> findSupportedLoadSpecs(ByteProvider provider) throws IOException {
		List<LoadSpec> loadSpecs = new ArrayList<>();
		SnesRomHeader header = SnesRomHeader.parse(provider, Mode.AUTO);
		if (header == null || header.mapType() == MapType.UNKNOWN) {
			return loadSpecs;
		}
		DescriptorResources.addLoadSpecs(this, MAP_PATH, LANGUAGE_ID, COMPILER_SPEC_ID, false,
			loadSpecs);
		return loadSpecs;
	}

	/** Returns default import options, including mirror materialization policy. */
	@Override
	public List<Option> getDefaultOptions(ByteProvider provider, LoadSpec loadSpec,
			DomainObject domainObject, boolean loadIntoProgram, boolean mirrorFsLayout) {
		List<Option> options = super.getDefaultOptions(provider, loadSpec, domainObject,
			loadIntoProgram, mirrorFsLayout);
		// Typed builders: see NesRomLoader.getDefaultOptions (12.2, GP-6483).
		options.add(Option.newBoolean(OPTION_MIRRORS)
				.value(Boolean.TRUE)
				.description(OptionTooltip.of("Create the hardware mirrors (ROM in the " +
					"$80-$FF/HiROM banks, low RAM and IO in the system banks) as byte-mapped " +
					"views of the canonical blocks. Unchecked, mirrored addresses are left " +
					"unmapped."))
				.build());
		options.add(new ChoiceOption(OPTION_LAYOUT, Mode.AUTO.label(), LAYOUT_CMD_ARG,
			OptionTooltip.of("How the image is arranged in the file: Auto (detect interleaving), " +
				"Off (canonical layout only) or Force (always de-interleave).",
				LAYOUT_CMD_ARG + " Off"),
			Arrays.stream(Mode.values())
					.map(m -> new ChoiceOption.Choice(m.label(), m.label()))
					.toList()));
		options.add(Option.newBoolean(OPTION_CANONICAL_REFS)
				.value(Boolean.TRUE)
				.commandLineArgument(CANONICAL_CMD_ARG)
				.description(OptionTooltip.of("Place data references on the canonical address of " +
					"the memory they touch: low RAM on $7E, SA-1 I-RAM/BW-RAM and cartridge SRAM " +
					"mirrors on their canonical block, ROM on one SlowROM and one FastROM " +
					"address per byte. I/O registers are never moved. Unchecked, references are " +
					"placed as written.", CANONICAL_CMD_ARG + " false"))
				.build());
		options.add(TblTableSupport.newOption(TBL_PREF_KEY));
		return options;
	}

	/** Preferences key remembering the last text-table path chosen in the GUI (grm-s3wo). */
	private static final String TBL_PREF_KEY = "retromachines.snes.tblFile";

	/**
	 * GUI-only early rejection of an unusable {@code .tbl}; headless imports never reach this.
	 * The table is an optional annotation, so {@link #load} only logs a bad one and proceeds.
	 */
	@Override
	public String validateOptions(ByteProvider provider, LoadSpec loadSpec, List<Option> options,
			Program program) {
		return TblTableSupport.validate(options);
	}

	/** Whether to materialize the address-space mirrors as byte-mapped views. */
	public static final String OPTION_MIRRORS = "Create mirror blocks";

	/**
	 * How the image is arranged in the file (grm-9nxj.19): {@code Auto} (default), {@code Off}
	 * (canonical layout only) or {@code Force} (de-interleave unconditionally). See
	 * {@link SnesRomHeader#parse(byte[], Mode)} for exactly what Auto decides.
	 */
	public static final String OPTION_LAYOUT = "ROM layout";

	/**
	 * Headless spelling of {@link #OPTION_LAYOUT}: {@code -loader-romLayout Off}. ProgramLoader
	 * compares the WHOLE flag against the option's arg, so the prefix is part of it; the bare
	 * {@code "romLayout"} this used to be never matched anything (grm-vrkk.1).
	 */
	private static final String LAYOUT_CMD_ARG = Loader.COMMAND_LINE_ARG_PREFIX + "-romLayout";

	/**
	 * Whether the reference analyzers canonicalize their references (grm-9nxj.64); default on.
	 * The rules are in {@link SnesCanonical}. grm-8v6y.1's analysis posture may flip the default
	 * later; an explicit setting of this option always wins.
	 */
	public static final String OPTION_CANONICAL_REFS = "Canonicalize references";

	/** Headless spelling: {@code -loader-canonicalRefs false}. */
	private static final String CANONICAL_CMD_ARG =
		Loader.COMMAND_LINE_ARG_PREFIX + "-canonicalRefs";

	/** Loads and validates the SNES cartridge memory map. */
	@Override
	protected void load(Program program, Loader.ImporterSettings settings)
			throws CancelledException, IOException {
		try {
			loadCartridge(program, settings);
		}
		catch (AddressOverflowException e) {
			// A block that would run past the end of the 24-bit space. That means the image and
			// the declared mapping disagree about how big the cartridge is, which is a refusal
			// rather than something to patch around silently.
			settings.log().appendMsg(NAME + ": memory layout overflows the address space (" +
				e.getMessage() + "); the image and its declared map mode disagree");
		}
	}

	/**
	 * This image's per-game identity (bead grm-hb6.31, docs/per-game-descriptors-design.md
	 * section 2): SHA-256 over the cartridge image with any 512-byte copier header excluded (the
	 * SNES counterpart of the NES "PRG slice"; file order, before any de-interleave, so it is a
	 * fact about the dump and not about loader policy), plus SHA-256 over the whole file. Null
	 * for an empty image. Package-private for pure-JUnit tests.
	 */
	static GameIdentities.GameIdentity gameIdentity(ByteProvider provider, long dataOffset)
			throws IOException {
		long length = provider.length() - dataOffset;
		if (dataOffset < 0 || length <= 0) {
			return null;
		}
		String romSha;
		try (InputStream in = provider.getInputStream(dataOffset)) {
			romSha = GameIdentities.sha256Hex(in, length);
		}
		String fileSha;
		try (InputStream in = provider.getInputStream(0)) {
			fileSha = GameIdentities.sha256Hex(in, -1);
		}
		return new GameIdentities.GameIdentity(romSha, fileSha);
	}

	/** The board id a SNES game descriptor's {@code game.board} is cross-checked against. */
	static String boardId(SnesRomHeader header) {
		return "snes_" + header.mapType().name().toLowerCase(Locale.ROOT);
	}

	/**
	 * Records the identity, resolves the curated/overlay game descriptor against it
	 * (design sections 2.4, 3.2, 5) and publishes the 65816 hints it carries. A fact about the
	 * file, so recorded before any layout work and never fatal.
	 */
	private static void recordGameIdentity(Program program, ByteProvider provider,
			long dataOffset, SnesRomHeader header, MessageLog log) throws IOException {
		GameIdentities.GameIdentity identity = gameIdentity(provider, dataOffset);
		if (identity == null) {
			log.appendMsg(NAME + ": empty cartridge image; skipping game identity");
			return;
		}
		var info = program.getOptions(Program.PROGRAM_INFO);
		info.setString(DescriptorHints.GAME_IDENTITY_PROPERTY, identity.toPropertyValue());
		log.appendMsg("game identity " + identity.toPropertyValue());
		GameDescriptorRegistry.GameDescriptor gd = GameDescriptorRegistry.resolve(
			GameDescriptorRegistry.scan(log), identity, boardId(header), log);
		if (gd == null) {
			return;
		}
		info.setString(DescriptorHints.GAME_DESCRIPTOR_PROPERTY, gd.gmapPath());
		log.appendMsg("game descriptor resolved: " + gd.gmapPath() + " ('" + gd.id() + "')");
		publishW65816Hints(info, gd, log);
		DescriptorHints.publishCellValues(info, gd, log); // grm-9nxj.41.6
		DescriptorHints.publishPointerTables(info, gd, log); // grm-hb6.29
	}

	/** Publishes {@code w65816.dp_page_aligned} (a claim, so only a literal true counts). */
	static void publishW65816Hints(Options info, GameDescriptorRegistry.GameDescriptor gd,
			MessageLog log) {
		JsonObject w = gd.doc().has("w65816") && gd.doc().get("w65816").isJsonObject()
				? gd.doc().getAsJsonObject("w65816")
				: null;
		if (w != null && w.has("dp_page_aligned") && w.get("dp_page_aligned").isJsonPrimitive() &&
			w.get("dp_page_aligned").getAsBoolean()) {
			info.setString(DescriptorHints.W65816_DP_PAGE_ALIGNED_PROPERTY, "true");
			log.appendMsg("game descriptor " + gd.gmapPath() +
				" asserts the 65816 D register is page-aligned (low byte $00) program-wide");
		}
	}

	private void loadCartridge(Program program, Loader.ImporterSettings settings)
			throws CancelledException, IOException,
			AddressOverflowException {

		ByteProvider provider = settings.provider();
		MessageLog log = settings.log();
		TaskMonitor monitor = settings.monitor();

		// AUTHORITATIVE VALIDATION. findSupportedLoadSpecs already parsed the header, but a
		// headless caller can reach load() without it, and validateOptions() never runs
		// headlessly at all -- so the refusal has to be here (CLAUDE.md's loader rule).
		Mode layoutMode = Mode.AUTO;
		if (settings.options() != null) {
			layoutMode = Mode.parse(OptionUtils.getOption(OPTION_LAYOUT, settings.options(),
				Mode.AUTO.label()));
		}
		SnesRomHeader header = SnesRomHeader.parse(provider, layoutMode);
		if (header == null) {
			log.appendMsg(NAME + ": no plausible SNES cartridge header " +
				"(searched $7FC0/$FFC0/$40FFC0); refusing to guess a memory map");
			return;
		}
		SnesImageLayout layout = header.layout();
		log.appendMsg(NAME + ": ROM layout " + layoutMode.label() + " -> " + layout.describe() +
			switch (layoutMode) {
				case OFF -> " (transforms disabled by option)";
				case FORCE -> " (forced by option)";
				case AUTO -> layout.isCanonical() ? " (no verified interleave or chunk-order signal)"
						: " (verified: a checksum-valid header with a matching map type at " +
							"logical $" + Integer.toHexString(header.headerOffset()) + ")";
			});
		if (header.mapType() == MapType.UNKNOWN) {
			log.appendMsg(NAME + ": unmodelled map mode $" +
				Integer.toHexString(header.mapMode()) + "; refusing to guess a memory map");
			return;
		}
		if (!header.mapTypeMatchesLocation()) {
			// Reported, not refused: the header validated its own checksum, so this is a real
			// cartridge saying something surprising rather than a mis-detection. The map mode
			// is what the hardware wires, so it wins -- but a reader should know.
			log.appendMsg(NAME + ": header declares " + header.mapType() +
				" but was found at offset $" + Integer.toHexString(header.headerOffset()) +
				"; using the declared mapping");
		}
		var info = program.getOptions(Program.PROGRAM_INFO);
		info.setString(DescriptorHints.SNES_MAPPING_PROPERTY, ProgramInfoDisplay.snesMappingText(
			header.mapType(), header.fastRom(), header.mapTypeMatchesLocation(),
			header.headerOffset()));
		info.setString(DescriptorHints.SNES_CHIPSET_PROPERTY,
			SnesRomHeader.chipsetText(header.chipset()));
		info.setString(DescriptorHints.SNES_ROM_LAYOUT_PROPERTY,
			layout.describe() + " (" + layoutMode.label() + ")");
		log.appendMsg(NAME + ": " + header.title() + " -- " + header.mapType() +
			(header.fastRom() ? " (FastROM)" : "") + ", " + (header.romSizeBytes() / 1024) +
			" KiB declared" + (header.copierHeader() ? ", copier header present" : ""));

		long dataOffset = layout.dataOffset();
		long cartBytes = provider.length() - dataOffset;
		recordGameIdentity(program, provider, dataOffset, header, log);
		SnesAddressMap map = SnesAddressMap.of(header, cartBytes);

		AddressSpace space = program.getAddressFactory().getDefaultAddressSpace();
		boolean mirrors = settings.options() == null ||
			OptionUtils.getBooleanOptionValue(OPTION_MIRRORS, settings.options(), true);

		boolean canonicalRefs = settings.options() == null ||
			OptionUtils.getBooleanOptionValue(OPTION_CANONICAL_REFS, settings.options(), true);
		info.setString(DescriptorHints.SNES_CANONICAL_REFS_PROPERTY, canonicalRefs ? "Yes" : "No");

		List<RomUnit> canonicalStarts =
			createRomBlocks(program, space, provider, map, layout, log, monitor);
		createWorkRam(program, space, log);
		if (header.mapType() == MapType.SA1) {
			createSa1Ram(program, space, header.ramSizeBytes(), mirrors, log);
		}
		else {
			createCartSram(program, space, header.mapType(), header.chipset(),
				header.ramSizeBytes(), header.expansionRamBytes(), log);
		}
		if (mirrors) {
			createRomMirrors(program, space, map, canonicalStarts, log);
			createSystemMirrors(program, space, log);
		}
		else {
			log.appendMsg(NAME + ": mirror blocks suppressed by option; addresses in " +
				"banks $80-$FF will not resolve");
		}
		boolean sa1 = header.mapType() == MapType.SA1;
		applyDescriptor(program, space, sa1 ? SA1_MAP_PATH : MAP_PATH,
			sa1 ? SA1_GDT_PATH : GDT_PATH, log);
		createVectors(program, space, header, map, log);
		disablePointerCodeCreation(program, log);
		disablePointerDataCreation(program, log);
		disableStockNoReturnDiscovery(program, log);
		RetroAnalysisDefaults.apply(program, log, NAME);

		// Optional per-game .tbl text table (bead grm-s3wo, shared with NES via
		// TblTableSupport): store the raw text for TblStringAnalyzer. A bad table is logged only.
		if (settings.options() != null) {
			TblTableSupport.apply(program, settings.options(), TBL_PREF_KEY, log);
		}
	}

	/** The stock analysis options that create code at any address a pointer-shaped value names. */
	static final List<String> POINTER_CODE_OPTIONS = List.of(
		"Reference.Subroutine References", "Data Reference.Subroutine References");

	/**
	 * Turns off "Subroutine References" in Ghidra's two operand-reference analyzers, for this
	 * program only (bead grm-9nxj.5.9). They disassemble at any address a 16-bit pointer-shaped
	 * value in code or data names, and a SNES cartridge is dense with 16-bit tables that are
	 * graphics, text and level data. Nothing has stamped an M/X/E context at such an address, so it
	 * decodes at the pspec default -- EMULATION mode, a width no routine past boot runs at. Measured
	 * on the snes-analysis rows: every instruction these options added was E=1 (CT 637, FF3 133,
	 * FF2 12), and they were the whole source of the decoded-BRK desyncs (CT 22 -> 0, FF3 5 -> 0).
	 * Code that really is reached through a table is recovered by the 65816 Jump Tables analyzer,
	 * at the dispatching code's width. Set as a program option so a user can turn it back on.
	 */
	private static void disablePointerCodeCreation(Program program, MessageLog log) {
		Options options = program.getOptions(Program.ANALYSIS_PROPERTIES);
		for (String name : POINTER_CODE_OPTIONS) {
			options.setBoolean(name, false);
		}
		log.appendMsg(NAME + ": " + String.join(" and ", POINTER_CODE_OPTIONS) + " off for this " +
			"program (pointer-named code decodes in emulation mode; see grm-9nxj.5.9)");
	}

	/** The stock analysis options that type the bytes at a referenced address as a pointer. */
	static final List<String> POINTER_DATA_OPTIONS = List.of(
		"Reference.References to Pointers", "Data Reference.References to Pointers");

	/**
	 * Turns off "References to Pointers" in Ghidra's two operand-reference analyzers, for this
	 * program only (bead grm-9nxj.63). At every referenced address they read the default pointer
	 * size, 3 bytes on the 65816, and create a pointer when the value lands in memory; nothing
	 * asks whether the code reads the target as a pointer. SNES tables are mostly 16-bit, so this
	 * splices neighbouring words into 24-bit addresses (w_ct ccf7c0 {@code 00 00 c0} becomes a
	 * pointer to c00000), and each new pointer's target is checked again, so the noise chains.
	 * The Data Reference copy does most of it: headless re-analysis hands it the whole program,
	 * and it runs after the 65816 Data Bank analyzer has added its operand references. Measured
	 * on the snes-analysis rows: with both off, only the loader's 10 vector pointers remain (w_ct
	 * 196 -> 10, w_ff3 157 -> 10, w_ff2 54 -> 10, w_fzero 25 -> 10, w_smw 15 -> 10), and the 146
	 * Data Reference made on w_ct were all noise (92 aimed at undefined bytes, 67 chained). Set as
	 * a program option so a user can turn it back on.
	 */
	private static void disablePointerDataCreation(Program program, MessageLog log) {
		Options options = program.getOptions(Program.ANALYSIS_PROPERTIES);
		for (String name : POINTER_DATA_OPTIONS) {
			options.setBoolean(name, false);
		}
		log.appendMsg(NAME + ": " + String.join(" and ", POINTER_DATA_OPTIONS) + " off for this " +
			"program (3-byte reads splice 16-bit tables into bogus pointers; see grm-9nxj.63)");
	}

	/** Ghidra's heuristic no-return analyzer, by its enable-option name. */
	static final String STOCK_NO_RETURN_DISCOVERY = "Non-Returning Functions - Discovered";

	/**
	 * Turns off Ghidra's "Non-Returning Functions - Discovered" for this program only (bead
	 * grm-9nxj.39, owner ruling 2026-11-18). It flags a callee no-return once three of its call
	 * sites run into a function entry right after the call, and 65816 game code is full of
	 * routines that call a helper and then fall into a second, separately-called entry. On the
	 * snes-analysis rows all three of its flags were wrong (w_ff2 01818a, w_ff3 c3072d and
	 * c381c7: each provably returns, by {@link W65816ReturnProof}), and each cut the code after
	 * every call and made a one-JSR thunk of each call site. They cannot be cleared after the
	 * fact: the indicator is real on the undamaged listing (6/15, 20/28, 6/6 sites), so stock
	 * flags again whenever it re-runs. The bodies' own RTS/RTL still ends flow; a routine that
	 * truly never returns is grm-hf5h.27's to flag. Set as a program option so a user can turn
	 * it back on, in which case {@link ProvablyReturningFlagAnalyzer} still unflags what it can.
	 */
	private static void disableStockNoReturnDiscovery(Program program, MessageLog log) {
		program.getOptions(Program.ANALYSIS_PROPERTIES).setBoolean(STOCK_NO_RETURN_DISCOVERY,
			false);
		log.appendMsg(NAME + ": " + STOCK_NO_RETURN_DISCOVERY + " off for this program (its " +
			"call-then-fall-into-an-entry evidence misfires on 65816 game code; see grm-9nxj.39)");
	}

	/**
	 * One mapping unit of canonical ROM: its home address and size. The mirror pass works in
	 * units, not blocks, because a de-interleaved HiROM unit is two 32 KiB blocks.
	 */
	private record RomUnit(long address, long size) {}

	/**
	 * The canonical ROM blocks -- one per mapping unit (32 KiB per bank for LoROM, 64 KiB for
	 * HiROM-family mappings), initialized from the file. Returns each unit so the mirror pass
	 * can map onto it.
	 *
	 * <p>The blocks are cut from the program's {@link FileBytes} rather than from a per-block
	 * {@link java.io.InputStream} (grm-9nxj.10), so each one records WHERE in the image its
	 * bytes came from. Ghidra uses that provenance for re-import, for "restore original bytes"
	 * after a patch, and for telling a user which part of the file a block is; a stream-built
	 * block reports {@code fileOffset=-1} and can offer none of it. The offset stored is into
	 * the FILE, so on a copier-headered image it includes the copier header -- the cartridge
	 * offset is in the block comment.
	 *
	 * <p><b>Transformed layouts (grm-9nxj.19).</b> Every file offset comes from
	 * {@link SnesImageLayout#fileOffsetOf}, the same mapping the header search used. A unit is
	 * cut into pieces at each physical discontinuity ({@link SnesImageLayout#contiguousRun}):
	 * a de-interleaved 64 KiB unit is two 32 KiB blocks, each with its own true file offset,
	 * and the bytes are never copied. A canonical image has no discontinuities and produces the
	 * same one-block-per-unit result as before.
	 */
	private List<RomUnit> createRomBlocks(Program program, AddressSpace space,
			ByteProvider provider, SnesAddressMap map, SnesImageLayout layout, MessageLog log,
			TaskMonitor monitor) throws IOException, CancelledException,
			AddressOverflowException {

		FileBytes fileBytes = MemoryBlockUtils.createFileBytes(program, provider, monitor);
		long cartBytes = layout.cartBytes();
		if (map.mapType() == MapType.SA1 && cartBytes > SnesAddressMap.SA1_VISIBLE) {
			log.appendMsg(NAME + ": SA-1 image is over 4 MiB; only the first 4 MiB is mapped, as " +
				"the Super MMC's power-on defaults show it");
			cartBytes = SnesAddressMap.SA1_VISIBLE;
		}
		long unit = map.mapType() == MapType.LOROM || map.mapType() == MapType.SA1 ? 0x8000L
				: 0x10000L;
		List<RomUnit> starts = new ArrayList<>();
		int blocks = 0;
		for (long logical = 0; logical < cartBytes; logical += unit) {
			monitor.checkCancelled();
			long size = Math.min(unit, cartBytes - logical);
			long unitAddress = map.homeAddressOf(logical);
			boolean any = false;
			for (long done = 0; done < size;) {
				long run = Math.min(size - done, layout.contiguousRun(logical + done));
				long address = unitAddress + done;
				String name =
					String.format("ROM_%02X_%04X", (address >> 16) & 0xFF, address & 0xFFFF);
				MemoryBlock block = MemoryBlockUtils.createInitializedBlock(program, false, name,
					space.getAddress(address), fileBytes, layout.fileOffsetOf(logical + done),
					run, "Cartridge ROM, file offset $" +
						Long.toHexString(layout.physicalOf(logical + done)),
					NAME, true, false, true, log);
				if (block != null) {
					any = true;
					blocks++;
				}
				done += run;
			}
			if (any) {
				starts.add(new RomUnit(unitAddress, size));
			}
		}
		log.appendMsg(NAME + ": " + blocks + " canonical ROM block(s), " +
			(cartBytes / 1024) + " KiB");
		return starts;
	}

	/** Work RAM: one home block for the full 128 KiB. */
	private void createWorkRam(Program program, AddressSpace space, MessageLog log) {
		MemoryBlockUtils.createUninitializedBlock(program, false, "WRAM",
			space.getAddress(WRAM_START), WRAM_SIZE,
			"128 KiB work RAM", NAME, true, true, false, log);
	}

	/** Byte-mapped views of the canonical ROM blocks at every other address they appear. */
	private void createRomMirrors(Program program, AddressSpace space, SnesAddressMap map,
			List<RomUnit> canonicalStarts, MessageLog log) {

		int created = 0;
		for (RomUnit unit : canonicalStarts) {
			long canonical = unit.address();
			MemoryBlock home = program.getMemory().getBlock(space.getAddress(canonical));
			if (home == null) {
				continue;
			}
			for (Mirror mirror : mirrorsOf(map, canonical, unit.size())) {
				String name = String.format("ROM_%02X_%04X_mirror",
					(mirror.at >> 16) & 0xFF, mirror.at & 0xFFFF);
				try {
					MemoryBlock block = program.getMemory().createByteMappedBlock(name,
						space.getAddress(mirror.at), space.getAddress(mirror.from), mirror.size,
						false);
					block.setRead(true);
					block.setExecute(true);
					block.setComment("Mirror of $" + Long.toHexString(mirror.from));
					created++;
				}
				catch (Exception e) {
					log.appendMsg(NAME + ": could not mirror $" + Long.toHexString(mirror.from) +
						" at $" + Long.toHexString(mirror.at) + ": " + e.getMessage());
				}
			}
		}
		log.appendMsg(NAME + ": " + created + " byte-mapped ROM mirror block(s)");
	}

	/**
	 * One byte-mapped view: {@code size} bytes appearing at {@code at}, sourced from {@code from}
	 * inside a canonical block. All three fields are needed because a mirror is not always the
	 * WHOLE home block -- a HiROM system-bank window shows only its upper half (grm-9nxj.18).
	 */
	private record Mirror(long at, long from, long size) {}

	/**
	 * Every OTHER place the bytes of the canonical block at {@code canonical} appear. LoROM's
	 * home is the low banks, so its one mirror is the whole block at {@code +$800000}; HiROM's
	 * home is the linear {@code $C0-$FF} view, whose UPPER HALF also appears at
	 * {@code $8000-$FFFF} of the corresponding system bank (and, for the first 4 MiB, in
	 * {@code $40-$7D} -- not materialized here, see the log line in load()).
	 *
	 * <p>The half-bank arithmetic is the point (grm-9nxj.18): sizing a system-bank mirror with
	 * the home block's full 64 KiB spills 32 KiB into the NEXT bank's low half, which is RAM/IO
	 * territory where no cartridge ROM is mapped at all, and sourcing it from the bank's low
	 * half shows the wrong bytes. A trailing home block shorter than 32 KiB has nothing in its
	 * upper half and so has no system-bank mirror.
	 *
	 * <p><b>ExHiROM splits the two system-bank ranges</b> (grm-9nxj.17). Under HiROM both
	 * {@code $00-$3F} and {@code $80-$BF} show the same bytes, so a canonical block gets two
	 * mirrors. Under ExHiROM they show different chunks: {@code $80-$BF} mirrors the first
	 * chunk (home {@code $C0-$FF}) and {@code $00-$3F} mirrors the second (home
	 * {@code $40-$7D}), so each canonical block gets exactly ONE system-bank mirror. Emitting
	 * the HiROM pair for an ExHiROM cartridge would claim that the low system banks show the
	 * first chunk, which is the specific thing ExHiROM does not do.
	 */
	private List<Mirror> mirrorsOf(SnesAddressMap map, long canonical, long homeSize) {
		List<Mirror> out = new ArrayList<>();
		if (map.mapType() == MapType.LOROM) {
			if (canonical < 0x800000L) {   // $FE-$FF are homes of their own (grm-9nxj.79)
				out.add(new Mirror(canonical + 0x800000L, canonical, homeSize));
			}
			return out;
		}
		if (map.mapType() == MapType.SA1) {
			// The linear $C0-$FF view of the same bytes; $80-$BF are homes, not mirrors.
			out.add(new Mirror(0xC00000L + map.fileOffsetOf(canonical), canonical, homeSize));
			return out;
		}
		long bank = (canonical >> 16) & 0xFF;
		if (homeSize <= 0x8000L) {
			return out;
		}
		long from = canonical + 0x8000L;
		long size = homeSize - 0x8000L;
		if (bank >= 0xC0) {
			// The first-chunk linear view. Under HiROM its upper halves show in BOTH system
			// bank ranges; under ExHiROM only in $80-$BF, because $00-$3F is showing the
			// second chunk instead (grm-9nxj.17).
			long systemBank = bank - 0xC0;
			if (map.mapType() != MapType.EXHIROM) {
				out.add(new Mirror((systemBank << 16) | 0x8000L, from, size));
			}
			out.add(new Mirror(((systemBank + 0x80) << 16) | 0x8000L, from, size));
		}
		else if (map.mapType() == MapType.EXHIROM && bank >= 0x40 && bank <= 0x7D) {
			// The second chunk's linear view, whose upper halves show at $00-$3F only.
			out.add(new Mirror(((bank - 0x40) << 16) | 0x8000L, from, size));
		}
		return out;
	}

	/**
	 * An SA-1 cartridge's two RAMs (grm-9nxj.67): 2 KiB of I-RAM at {@code $3000}, and BW-RAM of
	 * the header's declared size at {@code $40:0000} with its first 8 KiB also at {@code $6000}
	 * (the BMAPS register's power-on block). Both appear in every system bank; like low RAM they
	 * are materialized in {@link #SYSTEM_MIRROR_BANKS} only.
	 */
	private void createSa1Ram(Program program, AddressSpace space, long bwRamBytes,
			boolean mirrors, MessageLog log) {
		MemoryBlockUtils.createUninitializedBlock(program, false, "SA1_IRAM",
			space.getAddress(IRAM_START), IRAM_SIZE, "SA-1 internal RAM, shared by both CPUs",
			NAME, true, true, false, log);
		long bwSize = Math.min(bwRamBytes, BWRAM_MAX);
		if (bwSize > 0) {
			MemoryBlockUtils.createUninitializedBlock(program, false, "SA1_BWRAM",
				space.getAddress(BWRAM_START), bwSize,
				"SA-1 BW-RAM, shared by both CPUs (battery-backed on many cartridges)", NAME, true,
				true, false, log);
		}
		if (!mirrors) {
			return;
		}
		for (int bank : SYSTEM_MIRROR_BANKS) {
			long base = ((long) bank) << 16;
			if (bank != 0) {
				mirrorRam(program, space, String.format("SA1_IRAM_%02X", bank), base + IRAM_START,
					IRAM_START, IRAM_SIZE, log);
			}
			if (bwSize > 0) {
				mirrorRam(program, space, String.format("SA1_BWRAM_%02X", bank),
					base + BWRAM_WINDOW, BWRAM_START, Math.min(bwSize, BWRAM_WINDOW_SIZE), log);
			}
		}
	}

	/**
	 * Where a cartridge's SRAM (or, for Super FX, Game Pak RAM) sits, per board family. One record
	 * serves both {@link #createCartSram} (the canonical blocks) and {@link #foldSramMirror} (the
	 * hardware mirrors that get folded onto them). Evidence for every row is fullsnes
	 * (problemkaputt.de/fullsnes.txt, read 2026-12-13); lines quoted there:
	 * <ul>
	 * <li>LOROM: "SHVC-1A3M-10,20,21,30 00-7D,80-FF:8000-FFFF 70-7D,F0-FF:0000-7FFF", 32K chunks in
	 * banks 70h, 71h, etc.</li>
	 * <li>HIROM: "SHVC-1J3M-01,11,20 ... SRAM Area 20-3f,a0-bf" at 6000-7FFF.</li>
	 * <li>EXHIROM: "SHVC-LJ3M-01 40-7d,c0-ff 00-3f,80-bf 80-bf" (SRAM Area, at 6000-7FFF). Only that
	 * board is listed; the S-RTC board of the other ExHiROM game (SHVC-LJ3R-01) has no SRAM entry,
	 * so ExHiROM with a coprocessor stays unmodelled.</li>
	 * <li>OBC1: "7FF0h-7FF7h OBC1 OBJ Controller I/O Ports (with 8K SRAM at 6000h..7FFFh)" in the
	 * System Area (banks 00h-3Fh and 80h-BFh); "Other bytes at 6000h..7FFFh contain 8Kbyte
	 * battery-backed SRAM". The ports live inside the SRAM window, so one 8 KiB block covers
	 * both.</li>
	 * <li>SUPERFX: GSU1 "70-71/F0-F1:0000-FFFF Game Pak RAM with mirrors (64Kbyte max?, usually
	 * 32K)", GSU2 "70-71:0000-FFFF Game Pak RAM (128Kbyte max)", and both "00-3F/80-BF:6000-7FFF
	 * Mirror of 70:0000-1FFF (ie. FIRST 8K of Game Pak RAM)". It is placed here as cartridge RAM
	 * under the name {@code GSU_RAM} (it is work RAM the GSU uses, battery-backed only on some
	 * boards). The MC1 chipset (0x13) maps its RAM at 60-7D instead and is not modelled.</li>
	 * </ul>
	 * Declined for lack of an unambiguous placement: S-DD1 ("???-??? SRAM (if any)"), SPC7110
	 * ("6000h..7FFFh Battery-backed SRAM" with the banks only "probably" 00-3F/80-BF), S-RTC (only
	 * the ports at 2800h-2801h are documented), Cx4 (its "SRAM 70-77:0000-7FFF" is "not installed",
	 * and the "3K SRAM at 6000h..6BFFh" is chip-internal data RAM, not cartridge SRAM).
	 */
	enum SramPlacement {
		/** Canonical $70:0000, 32 KiB window per bank, banks $70-$7D. */
		LOROM("SRAM", 0x700000L, 0x8000L, 14),
		/** Canonical $30:6000, 8 KiB window per bank, banks $30-$3F. */
		HIROM("SRAM", 0x306000L, 0x2000L, 16),
		/** Canonical $80:6000, 8 KiB window per bank, banks $80-$BF. */
		EXHIROM("SRAM", 0x806000L, 0x2000L, 64),
		/** Canonical $00:6000, one 8 KiB window (ports $7FF0-$7FF7 overlay it). */
		OBC1("SRAM", 0x006000L, 0x2000L, 1),
		/** Canonical $70:0000, 64 KiB per bank, banks $70-$71. */
		SUPERFX("GSU_RAM", 0x700000L, 0x10000L, 2);

		/** First block's name; later banks are {@code name_BB}. */
		final String name;
		/** Canonical start of the first block. */
		final long base;
		/** Bytes per bank. */
		final long window;
		/** Banks the canonical blocks may span. */
		final int banks;

		SramPlacement(String name, long base, long window, int banks) {
			this.name = name;
			this.base = base;
			this.window = window;
			this.banks = banks;
		}

		/** The placement for a cartridge, or null when its SRAM is not modelled. */
		static SramPlacement of(MapType mapType, String chip, int chipset) {
			if (chip == null || "DSP".equals(chip)) {
				// DSP-n (grm-9nxj.84): fullsnes puts the DSP at 6000h-7FFFh on HiROM boards (banks
				// $00-$1F), $30-$3F:8000h-FFFFh on LoROM boards, so the ordinary SRAM windows are free.
				return switch (mapType) {
					case LOROM -> LOROM;
					case HIROM -> HIROM;
					case EXHIROM -> chip == null ? EXHIROM : null;
					default -> null;
				};
			}
			if (mapType != MapType.LOROM) {
				return null;
			}
			return switch (chip) {
				case "OBC1" -> OBC1;
				case "Super FX" -> chipset == 0x13 ? null : SUPERFX;
				default -> null;
			};
		}

		/**
		 * The linear SRAM offset that the CPU address {@code bank:off} reads, or -1 when it is not in
		 * one of this placement's windows (canonical or mirror).
		 */
		long linear(long bank, long off) {
			long b7 = bank & 0x7f;
			switch (this) {
				case LOROM:
					return off >= LOROM.window || b7 < 0x70 || b7 > 0x7d ? -1
							: (b7 - 0x70) * LOROM.window + off;
				case HIROM:
					return off < 0x6000 || off >= 0x8000 || b7 < 0x20 || b7 > 0x3f ? -1
							: (bank & 0x0f) * HIROM.window + (off - 0x6000);
				case EXHIROM:
					return off < 0x6000 || off >= 0x8000 || bank < 0x80 || bank > 0xbf ? -1
							: (bank & 0x3f) * EXHIROM.window + (off - 0x6000);
				case OBC1:
					return off < 0x6000 || off >= 0x8000 || b7 > 0x3f ? -1 : off - 0x6000;
				default: // SUPERFX
					if (b7 == 0x70 || b7 == 0x71) {
						return (b7 - 0x70) * SUPERFX.window + off;
					}
					return b7 <= 0x3f && off >= 0x6000 && off < 0x8000 ? off - 0x6000 : -1;
			}
		}

		String blockName(int i) {
			return i == 0 ? name : String.format("%s_%02X", name, (int) ((base >> 16) + i));
		}
	}

	/**
	 * Battery-backed cartridge SRAM, canonical blocks only (grm-9nxj.83, .84, .85); the families
	 * and their evidence are documented on {@link SramPlacement}. Hardware mirrors are NOT
	 * materialized; {@link #foldSramMirror} folds references onto these blocks. Any other
	 * cartridge (an unmodelled enhancement chip, S-RTC, SPC7110, S-DD1, Cx4, ExHiROM with a chip) is
	 * left alone: a guessed placement would reference the wrong address.
	 *
	 * <p>Super FX Game Pak RAM is sized from the extended header's expansion-RAM byte when the
	 * {@code $FFD8} RAM-size byte is 0 (grm-9nxj.86): every Super FX title in the owner's corpus
	 * leaves {@code $FFD8} at 0 and states 32 or 64 KiB in {@code $FFBD}. Other boards ignore
	 * {@code expansionSize}, since on them that byte can describe chip RAM rather than SRAM.
	 *
	 * @param size the {@code $FFD8} RAM size in bytes
	 * @param expansionSize the extended header's expansion-RAM size in bytes, or 0
	 */
	static void createCartSram(Program program, AddressSpace space, MapType mapType,
			int chipset, long size, long expansionSize, MessageLog log) {
		String chip = SnesRomHeader.coprocessorOf(chipset);
		SramPlacement p = SramPlacement.of(mapType, chip, chipset);
		if (p == SramPlacement.SUPERFX && size <= 0) {
			size = expansionSize;
			if (size <= 0) {
				log.appendMsg(NAME + ": Super FX Game Pak RAM not created: neither $FFD8 nor " +
					"the extended header's $FFBD declares a size");
				return;
			}
		}
		if (size <= 0) {
			return;
		}
		if (p == null) {
			log.appendMsg(NAME + ": cartridge SRAM block not created for " + mapType +
				(chip == null ? "" : " with " + chip) + " (placement not modelled)");
			return;
		}
		long total = Math.min(size, p.window * p.banks);
		String kind = p == SramPlacement.SUPERFX ? "Super FX Game Pak RAM" :
			"cartridge SRAM (battery-backed)";
		String comment = kind + ", " + (total / 1024) + " KiB per header";
		for (int i = 0; i * p.window < total; i++) {
			long len = Math.min(p.window, total - i * p.window);
			MemoryBlockUtils.createUninitializedBlock(program, false, p.blockName(i),
				space.getAddress(p.base + ((long) i << 16)), len, comment, NAME, true, true, false,
				log);
		}
		log.appendMsg(NAME + ": cartridge SRAM " + (total / 1024) + " KiB at $" +
			Long.toHexString(p.base) + "; its hardware mirrors are not materialized and get folded " +
			"onto it by the reference analyzers");
	}

	/**
	 * Folds an address in a cartridge-SRAM mirror window onto the canonical SRAM block
	 * (grm-9nxj.83). The placement is recovered from the blocks themselves (first block's name and
	 * start, see {@link SramPlacement}); mirrors repeat every total size. Only an address not in
	 * memory is folded.
	 */
	static Address foldSramMirror(Program program, Address to) {
		if (to == null || !NAME.equals(program.getExecutableFormat()) ||
			program.getMemory().contains(to)) {
			return to;
		}
		Memory mem = program.getMemory();
		AddressSpace space = to.getAddressSpace();
		long a = to.getOffset();
		for (SramPlacement p : SramPlacement.values()) {
			MemoryBlock first = mem.getBlock(p.name);
			if (first == null || first.getStart().getOffset() != p.base) {
				continue;
			}
			long total = first.getSize();
			for (MemoryBlock b : mem.getBlocks()) {
				if (b.getName().startsWith(p.name + "_")) {
					total += b.getSize();
				}
			}
			long lin = p.linear((a >> 16) & 0xff, a & 0xffff);
			if (lin < 0) {
				continue;
			}
			lin %= total;
			long canon = (p.base & ~0xffffL) + ((lin / p.window) << 16) + (p.base & 0xffff) +
				lin % p.window;
			Address folded = space.getAddress(canon);
			return mem.contains(folded) ? folded : to;
		}
		return to;
	}

	private static void mirrorRam(Program program, AddressSpace space, String name, long at,
			long from, long size, MessageLog log) {
		try {
			MemoryBlock block = program.getMemory().createByteMappedBlock(name,
				space.getAddress(at), space.getAddress(from), size, false);
			block.setRead(true);
			block.setWrite(true);
			block.setComment("Mirror of $" + Long.toHexString(from));
		}
		catch (Exception e) {
			log.appendMsg(NAME + ": could not mirror $" + Long.toHexString(from) + " at $" +
				Long.toHexString(at) + ": " + e.getMessage());
		}
	}

	/** Low-RAM mirrors in the banks real code uses. */
	private void createSystemMirrors(Program program, AddressSpace space, MessageLog log) {
		for (int bank : SYSTEM_MIRROR_BANKS) {
			long at = ((long) bank) << 16;
			if (program.getMemory().getBlock(space.getAddress(at)) != null) {
				continue;
			}
			try {
				MemoryBlock block = program.getMemory().createByteMappedBlock(
					String.format("LOWRAM_%02X", bank), space.getAddress(at),
					space.getAddress(WRAM_START), LOW_RAM_SIZE, false);
				block.setRead(true);
				block.setWrite(true);
				block.setComment("First 8 KiB of work RAM, mirrored into bank $" +
					Integer.toHexString(bank));
			}
			catch (Exception e) {
				log.appendMsg(NAME + ": could not mirror low RAM into bank $" +
					Integer.toHexString(bank) + ": " + e.getMessage());
			}
		}
		log.appendMsg(NAME + ": low-RAM mirrors created in banks $00 and $80 only; other " +
			"system banks mirror the same registers and are left unmapped");
	}

	/** IO regions, their typed subregions, and the register names, from {@code mapPath}. */
	private void applyDescriptor(Program program, AddressSpace space, String mapPath,
			String gdtPath, MessageLog log) {
		JsonObject map;
		try {
			map = DescriptorResources.loadMap(mapPath);
		}
		catch (IOException e) {
			log.appendMsg(NAME + ": descriptor " + mapPath + " unreadable (" + e.getMessage() +
				"); IO regions and register names will be missing");
			return;
		}
		// Record WHICH descriptor this program was loaded against. Analyzers read it back
		// (see CopyLoopAnalyzer, DescriptorCopyHintAnalyzer) rather than re-deriving the
		// machine from the executable format, so a program without it is a program later
		// passes cannot interpret.
		program.getOptions(Program.PROGRAM_INFO)
				.setString(DescriptorHints.MAP_PATH_PROPERTY, mapPath);

		// The struct types (SNES_DMA_CHANNEL) live in the companion archive built from the same
		// YAML. Without it the IO blocks still exist; only the in-place typing is skipped.
		FileDataTypeManager gdtMgr = null;
		try {
			gdtMgr = DescriptorResources.openGdt(gdtPath);
		}
		catch (IOException e) {
			log.appendMsg(NAME + ": no data-type archive " + gdtPath + " (" + e.getMessage() +
				"); IO subregions will be untyped");
		}
		try {
			for (JsonElement e : map.getAsJsonArray("regions")) {
				JsonObject region = e.getAsJsonObject();
				if (!"io".equals(region.get("kind").getAsString())) {
					continue;   // WRAM is created above, with its mirrors
				}
				if (!DescriptorMemory.isMaterialized(region)) {
					continue;   // mirror/gap I/O facts for analyzers (grm-9nxj.87)
				}
				DescriptorMemory.createRegionBlock(program, space, region, NAME, gdtMgr, log);
				// The region's block already covers its subregions, so they are typed inside it
				// rather than given blocks of their own, which would overlap (grm-9nxj.70).
				DescriptorMemory.typeSubregionsInPlace(program, space, region, NAME, gdtMgr, log);
			}
		}
		finally {
			if (gdtMgr != null) {
				gdtMgr.close();
			}
		}

		// The register names and the vector labels. Without this the IO blocks exist but every
		// store reads as a bare address, which is most of what a descriptor is FOR.
		for (JsonElement e : map.getAsJsonArray("symbols")) {
			JsonObject set = e.getAsJsonObject();
			boolean enabled = set.has("default") && set.get("default").getAsBoolean();
			DescriptorAnnotationAnalyzer.recordSymbolSetChoice(program,
				set.get("set").getAsString(), enabled);
			if (enabled) {
				DescriptorApply.applySymbolSet(program, space, set, null, log);
			}
		}
	}

	/**
	 * One CPU vector: its slot name (as {@link SnesRomHeader#vectors()} keys it), the label its
	 * handler gets, whether the CPU takes it in native mode, and whether it fires from
	 * arbitrary mainline context (NMI/IRQ; see {@link DescriptorHints#ASYNC_ENTRY_POINTS_PROPERTY}).
	 */
	private record Vector(String slot, String handler, boolean nativeMode,
			boolean async) {}

	// Emulation first, native last: when one stub serves both modes, the native stamp wins,
	// because after boot a SNES game runs native and that is the mode the stub really sees.
	// ABORT is absent: the SNES does not wire the ABORT pin, so neither ABORT vector can fire
	// and whatever its slot holds is not code anyone runs. Its slot is still typed.
	private static final List<Vector> VECTORS = List.of(
		new Vector("VEC_RESET_EMULATION", "RESET", false, false),
		new Vector("VEC_NMI_EMULATION", "NMI_EMU", false, true),
		new Vector("VEC_IRQ_EMULATION", "IRQ_EMU", false, true),
		new Vector("VEC_COP_EMULATION", "COP_EMU", false, false),
		new Vector("VEC_NMI_NATIVE", "NMI", true, true),
		new Vector("VEC_IRQ_NATIVE", "IRQ", true, true),
		new Vector("VEC_COP_NATIVE", "COP", true, false),
		new Vector("VEC_BRK_NATIVE", "BRK", true, false));

	/** Every vector slot, ABORT included, for typing the table as data. */
	private static final int[] VECTOR_SLOTS =
		{ 0xFFE4, 0xFFE6, 0xFFE8, 0xFFEA, 0xFFEE, 0xFFF4, 0xFFF8, 0xFFFA, 0xFFFC, 0xFFFE };

	/**
	 * The CPU vector table, and every vector handler as an entry point (bead grm-9nxj.5.2).
	 *
	 * <p>Three things, each fixing a measured failure on real cartridges:
	 * <ol>
	 * <li><b>Each slot is typed as a 16-bit pointer.</b> The descriptor labels the slots, and a
	 * label in executable ROM is a code label to {@code EntryPointAnalyzer}: FF2's vector table
	 * was disassembled as {@code SBC long,X ... BRK}. Defined data keeps it a table.</li>
	 * <li><b>Each handler is a FUNCTION, not just an entry point.</b> {@code EntryPointAnalyzer}
	 * queues an external entry point directly only while its primary symbol is DEFAULT; the
	 * {@code RESET} label makes it IMPORTED, so the entry fell to the code-label path, which
	 * validates it with the {@code PseudoDisassembler} at the language's DEFAULT context
	 * (emulation, 8-bit). Real reset code switches to native and widens the index registers
	 * within a few bytes, so that check can reject it: FF2's reset was dropped and the whole
	 * program held 7 instructions. A function entry is disassembled unconditionally
	 * ({@code findDummyFunctions}) -- the same route {@link NesRomLoader} uses.</li>
	 * <li><b>The native vectors are seeded at all, in native context.</b> Before this only RESET
	 * was, and no real row ever decoded its native NMI or IRQ handler -- where a SNES game does
	 * most of its work. A native-mode handler starts with E=0. Its M/X are whatever the
	 * interrupted code had (an interrupt does not change them), which no static fact gives us;
	 * they are stamped 8-bit, matching the reset state, as an ASSUMPTION -- handlers set their
	 * own width before their first width-sensitive instruction in every case seen so far.</li>
	 * </ol>
	 *
	 * <p>A vector whose target is not ROM is skipped with a message: FF2's native NMI/IRQ point
	 * at $0200/$0204, trampolines the game writes into RAM at boot, which hold no bytes at
	 * import. So is a target inside the vector area itself ($FFE0-$FFFF): $FFFF is the usual
	 * "unused" filler, and nothing at those addresses is a handler.
	 */
	private void createVectors(Program program, AddressSpace space, SnesRomHeader header,
			SnesAddressMap map, MessageLog log) {

		for (int slot : VECTOR_SLOTS) {
			try {
				DataUtilities.createData(program, space.getAddress(slot),
					Pointer16DataType.dataType, -1,
					ClearDataMode.CLEAR_ALL_UNDEFINED_CONFLICT_DATA);
			}
			catch (Exception e) {
				log.appendMsg(NAME + ": could not type vector slot $" +
					Integer.toHexString(slot) + ": " + e.getMessage());
			}
		}

		Map<Long, Boolean> nativeAt = new LinkedHashMap<>();
		Set<Address> asyncEntries = new LinkedHashSet<>();
		for (Vector v : VECTORS) {
			Integer value = header.vectors().get(v.slot());
			long target = value == null ? 0 : value;      // vectors run in bank $00
			if (value == null || map.kindOf(target) != Kind.ROM) {
				log.appendMsg(NAME + ": " + v.handler() + " vector $" + Long.toHexString(target) +
					" does not point into ROM; no entry point created");
				continue;
			}
			if (target >= 0xFFE0) {
				log.appendMsg(NAME + ": " + v.handler() + " vector $" + Long.toHexString(target) +
					" points into the vector area (unused); no entry point created");
				continue;
			}
			try {
				Address entry = space.getAddress(target);
				program.getSymbolTable().createLabel(entry, v.handler(), SourceType.IMPORTED);
				program.getSymbolTable().addExternalEntryPoint(entry);
				markAsFunction(program, v.handler(), entry);
				nativeAt.merge(target, v.nativeMode(), Boolean::logicalOr);
				if (v.async()) {
					asyncEntries.add(entry);
				}
				log.appendMsg(NAME + ": " + v.handler() + " entry point at $" +
					Long.toHexString(target) +
					(v.nativeMode() ? " (native mode)" : " (emulation mode)"));
			}
			catch (Exception e) {
				log.appendMsg(NAME + ": could not create the " + v.handler() + " entry point: " +
					e.getMessage());
			}
		}

		for (Map.Entry<Long, Boolean> e : nativeAt.entrySet()) {
			stampModeContext(program, space.getAddress(e.getKey()), e.getValue(), log);
		}
		if (!asyncEntries.isEmpty()) {
			program.getOptions(Program.PROGRAM_INFO).setString(
				DescriptorHints.ASYNC_ENTRY_POINTS_PROPERTY,
				DescriptorHints.formatAsyncEntryPoints(asyncEntries));
		}
	}

	/**
	 * Stamps the decode context a vector handler starts in: E from the vector's mode, M and X
	 * 8-bit (see {@link #createVectors} on why that is an assumption for a native handler).
	 * Emulation-mode values equal the pspec default, but are written anyway so the handler's
	 * context does not depend on what the default happens to be.
	 */
	static void stampModeContext(Program program, Address entry, boolean nativeMode,
			MessageLog log) {
		ProgramContext context = program.getProgramContext();
		try {
			context.setValue(program.getRegister("ctx_EF"), entry, entry,
				nativeMode ? BigInteger.ZERO : BigInteger.ONE);
			context.setValue(program.getRegister("ctx_MF"), entry, entry, BigInteger.ONE);
			context.setValue(program.getRegister("ctx_XF"), entry, entry, BigInteger.ONE);
			// Interrupt entry clears D (grm-hf5h.31); written explicitly like the others.
			context.setValue(program.getRegister("ctx_DF"), entry, entry, BigInteger.ZERO);
		}
		catch (ContextChangeException e) {
			log.appendMsg(NAME + ": could not stamp the mode context at " + entry + ": " +
				e.getMessage());
		}
	}

	/**
	 * Folds a data address in a mirrored system bank onto the bank this loader materializes
	 * (grm-9nxj.41.9): hardware shows the system area {@code $0000-$7FFF} of every bank in
	 * {@code $00-$3F} and {@code $80-$BF}, but {@link #SYSTEM_MIRROR_BANKS} only creates it in
	 * {@code $00} and {@code $80}. So a reference an analyzer would place at {@code $01-$3F:off}
	 * (resp. {@code $81-$BF}) with {@code off < $8000} that is not in memory goes to
	 * {@code $00:off} (resp. {@code $80:off}) when that is. Anything else, including any
	 * non-SNES program, comes back unchanged.
	 *
	 * @param program the program the address belongs to
	 * @param to the address an analyzer wants to reference
	 * @return {@code to}, or its folded mirror in bank $00/$80
	 */
	static Address foldSystemMirror(Program program, Address to) {
		if (to == null || !NAME.equals(program.getExecutableFormat()) ||
			program.getMemory().contains(to)) {
			return to;
		}
		Address sram = foldSramMirror(program, to);
		if (!sram.equals(to)) {
			return sram;
		}
		long a = to.getOffset();
		long bank = (a >> 16) & 0xff;
		if ((a & 0xffff) >= 0x8000 || bank == 0 || bank == 0x80 || (bank & 0x7f) > 0x3f) {
			return to;
		}
		Address folded = to.getAddressSpace().getAddress(a & 0x80ffffL);
		return program.getMemory().contains(folded) ? folded : to;
	}
}
