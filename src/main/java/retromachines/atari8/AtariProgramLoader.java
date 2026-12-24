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
package retromachines.atari8;

import java.io.File;
import java.io.IOException;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;

import ghidra.app.util.Option;
import ghidra.app.util.OptionUtils;
import ghidra.app.util.bin.ByteProvider;
import ghidra.app.util.importer.MessageLog;
import ghidra.app.util.opinion.LoadSpec;
import ghidra.app.util.opinion.Loader;
import ghidra.framework.model.DomainObject;
import ghidra.framework.store.LockException;
import ghidra.program.database.mem.FileBytes;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.data.FileDataTypeManager;
import ghidra.program.model.listing.BookmarkType;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.mem.MemoryBlockException;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.CancelledException;
import ghidra.util.exception.NotFoundException;

import retromachines.atari8.AtariBinaryFile.Segment;
import retromachines.atari8.AtariLoadPlan.Init;
import retromachines.atari8.AtariLoadPlan.Run;
import retromachines.atari8.AtariLoadPlan.Superseded;
import retromachines.descriptor.AbstractDescriptorProgramLoader;
import retromachines.descriptor.CurrentMachine;
import retromachines.descriptor.DescriptorHints;
import retromachines.descriptor.DescriptorResources;
import retromachines.support.ChoiceOption;
import retromachines.support.OptionTooltip;
import retromachines.support.RetroAnalysisDefaults;

/**
 * Loads an Atari DOS binary load file ({@code .xex}, {@code .com}, {@code .exe}) into the memory map
 * of the chosen Atari 8-bit machine (bead grm-1.11.3). {@link AtariBinaryFile} reads the segments,
 * {@link AtariLoadPlan} works out what they do to memory, and
 * {@link AbstractDescriptorProgramLoader} builds everything the descriptor describes.
 * <p>
 * It also loads the boot sectors of a disk, a {@value AtariBootSectors#EXTENSION} member of
 * {@link AtariDiskFileSystem} (bead grm-1.11.5), whose own header gives the addresses: see
 * {@link AtariBootSectors}. The boot continuation is {@code entry}, the initialization routine
 * {@code boot_init}, and an address the boot code stores in DOSVEC is {@code start}. So is one that
 * the code at a run address stores there (bead grm-1.11.33).
 * <p>
 * And it loads cartridges (beads grm-1.11.11 and grm-1.11.22, {@link AtariCartridge}): standard 8K
 * and 16K ones, raw or {@code .car}, and the 128K bank-switched {@code .car} type 14, which has a
 * machine description of its own. The ROM fills {@code CART_A000} (and {@code CART_8000}), and the bank
 * state the analyzer starts from says that a cartridge is there.
 * <p>
 * A program that Atari BASIC SAVEd (bead grm-1.11.9, {@link AtariBasicProgram}) is placed where BASIC
 * loads it under DOS 2, and the bank state starts with the BASIC ROM on.
 * <p>
 * <b>Machine.</b> The 800XL unless the program shows a 130XE extended bank
 * ({@link AtariMachineEvidence}); the {@code Machine} option overrides that. The rule that decided is
 * in the {@value #MACHINE_EVIDENCE_PROPERTY} Program Info property. All three machines share one
 * language, so any choice fits any load spec.
 * <p>
 * <b>Where bytes land.</b> The base space (and the RAM under the ROMs) holds memory as it is when
 * the file has loaded. A segment that a later one overwrote is also kept in its own overlay,
 * {@code SEG<n>}, see {@link AtariLoadPlan}. A segment under the OS ROM goes to the RAM there: on
 * hardware it only arrives if an earlier INIT routine turned the ROM off, and no program would load
 * it otherwise. A segment over the hardware pages writes registers and is reported, not placed.
 * <p>
 * <b>Entry points.</b> Each INIT routine is {@code init_<n>} and the run address is {@code entry}.
 * An INIT routine that was later overwritten is marked in its segment's overlay.
 * <p>
 * <b>Limits.</b> Code that stays in the base space but called into a segment overwritten later refers
 * to the bytes that replaced it. An INIT routine can also switch a 130XE extended bank in before a
 * later segment loads at $4000-$7FFF; that segment is placed in main RAM with a Warning bookmark.
 */
public class AtariProgramLoader extends AbstractDescriptorProgramLoader {

	/** The loader name shown by Ghidra for Atari binary load files. */
	public static final String NAME = "Atari 8-bit Program";

	static final String MACHINE_OPTION_NAME = "Machine";
	/** The option that the descriptors' {@code os} image gives. */
	static final String OS_ROM_OPTION = "OS ROM path";
	static final String MACHINE_CMD_ARG = Loader.COMMAND_LINE_ARG_PREFIX + "-machine";

	/** Which evidence rule (or the Machine option) picked the machine. */
	static final String MACHINE_EVIDENCE_PROPERTY = "Retro Machines.Atari Machine Evidence";
	/** The segments and INIT calls in load order, for a reader of Program Info. */
	static final String SEGMENTS_PROPERTY = "Retro Machines.Atari Segments";
	/** For a BASIC program, the LOMEM it was placed for. */
	static final String LOMEM_PROPERTY = "Retro Machines.Atari BASIC LOMEM";
	/** Bookmark category of everything this loader notes. */
	static final String BOOKMARK_CATEGORY = "Atari load";

	/** OS vector: where to go when the boot is done. */
	private static final int DOSVEC = 0x0A;
	/** OS vector: the routine called on every reset, first set from the boot header. */
	private static final int DOSINI = 0x0C;

	/** Where free memory starts with DOS 2.0S or 2.5 loaded, and with no DOS. */
	private static final int MEMLO_DOS = 0x1CFC;
	private static final int MEMLO_NO_DOS = 0x0700;

	private static final String COMPILER_SPEC_ID = "default";
	private static final String FALLBACK_LANGUAGE_ID = "6502:LE:16:nmos";
	/** Far above any real file; keeps a large unrelated file from being read whole. */
	private static final long MAX_LENGTH = 4L << 20;

	/** The machines the descriptors define. */
	enum Machine {
		/** 400/800, 48K. Only ever the user's choice, by the option or by giving its OS ROM. */
		A800("atari800", "800", "Atari 400/800"),
		/** 64K XL/XE: the default (owner ruling 2026-12-22). */
		XL("atarixl", "800xl", "Atari 800XL"),
		/** 130XE, 128K. */
		XE("atari130xe", "130xe", "Atari 130XE");

		final String id;
		final String optionValue;
		final String display;

		Machine(String id, String optionValue, String display) {
			this.id = id;
			this.optionValue = optionValue;
			this.display = display;
		}

		String mapPath() {
			return "machines/" + id + ".map";
		}
	}

	/** What this call builds: the machine, and which cartridge windows are filled. */
	private record Build(String id, boolean cart8000, boolean cartA000, boolean banked,
			boolean basic, AtariBootRun.Stage copied) {
		Build(Machine machine, Parsed parsed) {
			this(machine, parsed, null);
		}

		/** {@code copied} is the program a cartridge copied to RAM, or null. */
		Build(Machine machine, Parsed parsed, AtariBootRun.Stage copied) {
			this(parsed == null ? null : parsed.cart(), machine, parsed != null && parsed.lomem() >= 0,
				copied);
		}

		private Build(AtariCartridge cart, Machine machine, boolean basic, AtariBootRun.Stage copied) {
			this(cart != null && cart.banks() > 0 ? BANKED_ID : machine.id,
				cart != null && cart.has8000(), cart != null, cart != null && cart.banks() > 0,
				basic, copied);
		}

		/** The bank at $8000 in the base memory image. */
		int homeBank() {
			return copied == null ? 0 : copied.bank();
		}

		String mapPath() {
			return "machines/" + id + ".map";
		}
	}

	/** The 800XL with a type 14 cartridge. */
	private static final String BANKED_ID = "atarixl-cart128";
	private static final Build DEFAULT = new Build(Machine.XL, null);
	private static final CurrentMachine<Build> CURRENT = new CurrentMachine<>();

	/** Creates the loader. */
	public AtariProgramLoader() {
	}

	@Override
	public String getName() {
		return NAME;
	}

	/**
	 * Whether this loader or {@link AtariDiskBootLoader}, which hands it what it booted, imported
	 * {@code program} (bead grm-1.11.32). The Atari analyzers run on these programs.
	 */
	static boolean imported(Program program) {
		String format = program.getExecutableFormat();
		return NAME.equals(format) || AtariDiskBootLoader.NAME.equals(format);
	}

	@Override
	protected String getMapPath() {
		return CURRENT.orElse(DEFAULT).mapPath();
	}

	@Override
	protected String getMachineId() {
		return CURRENT.orElse(DEFAULT).id();
	}

	/**
	 * The descriptor, with its initial bank state changed to show the cartridge or the BASIC ROM, which
	 * is itself a cartridge on the 400/800. When a cartridge copies its program to RAM, the state is
	 * the one that program was started in: the base memory image shows this state, so the program's
	 * own calls lead to the right memory (bead grm-1.11.25).
	 */
	@Override
	protected JsonObject loadMap() throws IOException {
		JsonObject map = super.loadMap();
		Build build = CURRENT.orElse(DEFAULT);
		if (build.cartA000() || build.basic()) {
			JsonObject banking = map.getAsJsonObject("banking");
			int state = banking.get("initial_state").getAsInt();
			int bit = 0;
			for (JsonElement e : banking.getAsJsonArray("state")) {
				JsonObject field = e.getAsJsonObject();
				String name = field.get("name").getAsString();
				if (name.equals("CARTA") || (name.equals("CART8") && build.cart8000())) {
					state |= build.cartA000() || build.id().equals(Machine.A800.id) ? 1 << bit : 0;
				}
				if (name.equals("BASICOFF") && build.basic()) {
					state &= ~(1 << bit);
				}
				bit += field.get("bits").getAsInt();
			}
			if (build.copied() != null) {
				state = withField(map, state, "OSROM", build.copied().osRom() ? 1 : 0);
				state = withField(map, state, "CARTBANK", build.copied().bank());
			}
			banking.addProperty("initial_state", state);
		}
		return map;
	}

	/**
	 * A file read and worked out: its bytes, segments, load plan and default machine. {@code boot} is
	 * the header of boot sectors and {@code cart} a cartridge; both are null for a binary load file.
	 * {@code lomem} is where a BASIC program is placed, else -1.
	 */
	@SuppressWarnings("ArrayRecordComponent") // never compared; the file's own bytes
	private record Parsed(byte[] bytes, AtariBinaryFile file, AtariLoadPlan plan,
			AtariMachineEvidence.Result evidence, AtariBootSectors boot, AtariCartridge cart,
			int lomem) {

		Parsed(byte[] bytes, AtariBinaryFile file, AtariLoadPlan plan,
				AtariMachineEvidence.Result evidence, AtariBootSectors boot, AtariCartridge cart) {
			this(bytes, file, plan, evidence, boot, cart, -1);
		}

		/** Why the file is malformed or unsupported, or null. */
		String problem() {
			return cart != null && cart.problem() != null ? "Unsupported Atari cartridge: " + cart.problem()
					: file.problem() != null ? "Malformed Atari binary load file: " + file.problem() : null;
		}
	}

	/** Null when the provider is none of the four kinds of file, or is far too long. */
	private static Parsed parse(ByteProvider provider) throws IOException {
		long length = provider.length();
		if (lowerName(provider).endsWith(AtariBootSectors.EXTENSION) && length <= 0x10000) {
			byte[] bytes = provider.readBytes(0, length);
			AtariBootSectors boot = AtariBootSectors.parse(bytes);
			if (boot != null) {
				AtariLoadPlan plan = AtariLoadPlan.of(boot, bytes);
				Segment all = new Segment(1, boot.load(), boot.load() + boot.length() - 1, 0);
				return new Parsed(bytes, new AtariBinaryFile(List.of(all), null, null), plan,
					AtariMachineEvidence.classify(plan, bytes), boot, null);
			}
		}
		if (length > 0 && length <= MAX_LENGTH && AtariCartridge.mayBe(length, provider.readBytes(0,
			Math.min(length, 4)))) {
			byte[] bytes = provider.readBytes(0, length);
			AtariCartridge cart = AtariCartridge.parse(bytes);
			if (cart != null) {
				AtariLoadPlan plan = cart.problem() == null ? AtariLoadPlan.of(cart, bytes)
						: AtariLoadPlan.of(List.of(), bytes);
				return new Parsed(bytes, new AtariBinaryFile(List.of(), null, null), plan,
					AtariMachineEvidence.classify(plan, bytes), null, cart);
			}
		}
		if (length > AtariBasicProgram.HEADER && length <= 0x10000) {
			Parsed basic = parseBasic(provider.readBytes(0, length));
			if (basic != null) {
				return basic;
			}
		}
		if (length < 2 || length > MAX_LENGTH ||
			!AtariBinaryFile.hasMarker(provider.readBytes(0, 2))) {
			return null;
		}
		byte[] bytes = provider.readBytes(0, length);
		AtariBinaryFile file = AtariBinaryFile.parse(bytes);
		AtariLoadPlan plan = AtariLoadPlan.of(file.segments(), bytes);
		return new Parsed(bytes, file, plan, AtariMachineEvidence.classify(plan, bytes), null, null);
	}

	private static Parsed parseBasic(byte[] bytes) {
		AtariBasicProgram basic = AtariBasicProgram.parse(bytes);
		if (basic == null) {
			return null;
		}
		int lomem = basic.address(basic.end(), MEMLO_DOS) <= 0xA000 ? MEMLO_DOS : MEMLO_NO_DOS;
		int start = basic.address(AtariBasicProgram.HEADER, lomem);
		int end = basic.address(basic.end(), lomem) - 1;
		if (end >= 0xA000) {
			return null;
		}
		AtariLoadPlan plan =
			new AtariLoadPlan(List.of(new Run(1, start, end, AtariBasicProgram.HEADER)), List.of(),
				List.of(), -1, false, List.of());
		return new Parsed(bytes, new AtariBinaryFile(List.of(), null, null), plan,
			AtariMachineEvidence.classify(plan, bytes), null, null, lomem);
	}

	private static String lowerName(ByteProvider provider) {
		return provider.getName() == null ? "" : provider.getName().toLowerCase(Locale.ROOT);
	}

	/** Why the file or the options cannot be imported, or null when they can. */
	private static String problem(Parsed parsed, List<Option> options) {
		if (parsed == null) {
			return "Not an Atari program: no $FFFF marker at the start, no cartridge header, not a SAVEd BASIC " +
				"program, and not a " + AtariBootSectors.EXTENSION + " file with a disk boot header";
		}
		if (parsed.problem() != null) {
			return parsed.problem();
		}
		AtariMachineEvidence.Result choice = choose(parsed, options);
		if (choice == null) {
			return MACHINE_OPTION_NAME + ": expected 800, 800xl or 130xe";
		}
		if (parsed.cart() != null && parsed.cart().banks() > 0 && choice.machine() != Machine.XL) {
			return MACHINE_OPTION_NAME + ": a bank-switched cartridge is mapped on the 800xl only";
		}
		return null;
	}

	/** The OS ROM image the user gave, or null. It need not exist. */
	static File osRomFile(List<Option> options) {
		String path = OptionUtils.getOption(OS_ROM_OPTION, options, "");
		return path == null || path.isBlank() ? null : new File(path.trim());
	}

	/** The machine and why, or null when the option names none. */
	private static AtariMachineEvidence.Result choose(Parsed parsed, List<Option> options) {
		String text = OptionUtils.getOption(MACHINE_OPTION_NAME, options, "");
		String wanted = text == null ? "" : text.trim().toLowerCase(Locale.ROOT);
		if (wanted.isEmpty() || wanted.equals("auto")) {
			if (parsed.cart() != null && parsed.cart().banks() > 0) {
				return new AtariMachineEvidence.Result(Machine.XL, "the machine this cartridge type is mapped on");
			}
			File os = osRomFile(options);
			if (os != null && os.length() == AtariOsRom.OLD_SIZE) {
				return new AtariMachineEvidence.Result(Machine.A800, "the OS ROM given is the 10K one of a 400/800");
			}
			return parsed.evidence();
		}
		for (Machine m : Machine.values()) {
			if (wanted.equals(m.optionValue) || wanted.equals(m.id)) {
				return new AtariMachineEvidence.Result(m, "Machine option: " + m.optionValue);
			}
		}
		return null;
	}

	/**
	 * Claims a sound file, whatever its name. A broken one is offered too, so that the import can
	 * say what is wrong, but preferred only under a name that says it is an Atari program: two
	 * $FF bytes are common at the start of other files.
	 */
	@Override
	public Collection<LoadSpec> findSupportedLoadSpecs(ByteProvider provider) throws IOException {
		List<LoadSpec> specs = new ArrayList<>();
		Parsed parsed = parse(provider);
		if (parsed == null) {
			return specs;
		}
		boolean sound = parsed.problem() == null || parsed.cart() != null;
		String name = lowerName(provider);
		boolean named = name.endsWith(".xex") || name.endsWith(".com") || name.endsWith(".exe");
		if (!sound && !named && parsed.file().segments().isEmpty()) {
			return specs;
		}
		DescriptorResources.addLoadSpecs(this, getMapPath(), FALLBACK_LANGUAGE_ID, COMPILER_SPEC_ID,
			true, specs);
		if (!sound && !named) {
			specs.replaceAll(s -> new LoadSpec(this, 0, s.getLanguageCompilerSpec(), false));
		}
		return specs;
	}

	@Override
	public List<Option> getDefaultOptions(ByteProvider provider, LoadSpec loadSpec,
			DomainObject domainObject, boolean loadIntoProgram, boolean mirrorFsLayout) {
		AtariMachineEvidence.Result auto = null;
		try {
			Parsed parsed = parse(provider);
			auto = parsed == null ? null : parsed.evidence();
		}
		catch (IOException e) {
			// load() reports an unreadable file; the options only lose the hint below.
		}
		List<Option> options = CURRENT.call(new Build(auto == null ? Machine.XL : auto.machine(), null),
			() -> super.getDefaultOptions(provider, loadSpec, domainObject, loadIntoProgram,
				mirrorFsLayout));
		List<ChoiceOption.Choice> machines = new ArrayList<>();
		machines.add(new ChoiceOption.Choice("", "Auto-detect"));
		for (Machine m : Machine.values()) {
			machines.add(new ChoiceOption.Choice(m.optionValue, m.display));
		}
		options.add(new ChoiceOption(MACHINE_OPTION_NAME, "", MACHINE_CMD_ARG,
			OptionTooltip.of("Machine to build. Auto-detect picks from evidence" +
				(auto == null ? "" : ", and picked " + auto.machine().display + ": " + auto.rule()) +
				". The 400/800 is picked only when you give its OS ROM, which is 10K, not 16K. " +
				"Headless values: auto, 800, 800xl, 130xe.", MACHINE_CMD_ARG + " 130xe"),
			machines));
		return options;
	}

	@Override
	public String validateOptions(ByteProvider provider, LoadSpec loadSpec, List<Option> options,
			Program program) {
		Parsed parsed;
		try {
			parsed = parse(provider);
		}
		catch (IOException e) {
			return "Failed to read " + provider.getName() + ": " + e.getMessage();
		}
		String problem = problem(parsed, options);
		if (problem != null) {
			return problem;
		}
		return CURRENT.call(new Build(choose(parsed, options).machine(), parsed),
			() -> super.validateOptions(provider, loadSpec, options, program));
	}

	/** A cartridge fills its own ROM. Where the OS ROM hides RAM, a segment is meant for that RAM. */
	@Override
	protected String placementWhereWritesAreLost(JsonObject window) {
		Build build = CURRENT.orElse(DEFAULT);
		if (build.cartA000()) {
			String name = window.get("name").getAsString();
			return name.equals("WA000") ? "CART_A000"
					: name.equals("W8000") && build.cart8000()
							? build.banked() ? "CART_BANK_" + build.homeBank() : "CART_8000" : null;
		}
		String ram = null;
		for (JsonElement e : window.getAsJsonArray("occupants")) {
			JsonObject occupant = e.getAsJsonObject();
			if (occupant.get("kind").getAsString().equals("ram")) {
				if (ram != null) {
					return null;
				}
				ram = occupant.get("name").getAsString();
			}
		}
		return ram;
	}

	@Override
	protected void load(Program program, ImporterSettings settings)
			throws CancelledException, IOException {
		Parsed parsed = parse(settings.provider());
		String problem = problem(parsed, settings.options());
		if (problem != null) {
			settings.log().appendMsg(problem);
			throw new IOException(problem);
		}
		AtariMachineEvidence.Result choice = choose(parsed, settings.options());
		AtariBootRun.Stage copied = null;
		if (parsed.cart() != null && parsed.cart().banks() > 0 && parsed.cart().run() >= 0) {
			AtariBootRun run = AtariBootRun.run(parsed.cart(), parsed.bytes());
			copied = run.stage();
			if (copied == null) {
				settings.log().appendMsg("The cartridge starts no code that it copied to RAM (" + run.stop() + ")");
			}
		}
		CURRENT.load(new Build(choice.machine(), parsed, copied),
			() -> loadFor(program, settings, parsed, choice));
	}

	private void loadFor(Program program, ImporterSettings settings, Parsed parsed,
			AtariMachineEvidence.Result choice) throws CancelledException, IOException {
		MessageLog log = settings.log();
		AtariLoadPlan plan = parsed.plan();
		Build build = CURRENT.orElse(DEFAULT);
		Map<String, RomSource> romPaths = readRomPaths(settings);
		JsonObject map = loadMap();
		RetroAnalysisDefaults.apply(program, log, getName());

		FileDataTypeManager gdtMgr = null;
		try {
			gdtMgr = openGdt();
		}
		catch (IOException e) {
			log.appendMsg("Failed to open " + getGdtPath() + ": " + e.getMessage());
		}
		try {
			AddressSpace baseSpace = program.getAddressFactory().getDefaultAddressSpace();
			List<SourceSpan> spans = plan.resident()
					.stream()
					.map(r -> new SourceSpan(r.start(), r.length(),
						r.offset() + (build.banked() && r.start() == 0x8000 ? build.homeBank() * AtariCartridge.HALF : 0)))
					.toList();
			List<PrgSlice> slices = new ArrayList<>(planSlices(map, spans, "Atari program"));
			if (parsed.cart() != null) {
				addOtherBanks(slices, parsed.cart(), build.homeBank());
			}
			List<LoadedSlice> loaded = buildImage(program, settings.provider(), map, gdtMgr, romPaths,
				slices, !spans.isEmpty(), log);
			for (Superseded s : plan.superseded()) {
				keepSuperseded(program, baseSpace, s, log);
			}
			// With RAM in place of the OS ROM, the ROM's entry points are not there to be named.
			boolean osRom = build.copied() == null || build.copied().osRom();
			applySymbolSets(program, baseSpace, map, settings, log,
				set -> !osRom && set.get("set").getAsString().endsWith("-entries")
						? "the program replaces the OS ROM with RAM"
						: null);

			var info = program.getOptions(Program.PROGRAM_INFO);
			info.setString(MACHINE_EVIDENCE_PROPERTY,
				choice.machine().display + ": " + choice.rule());
			info.setString(SEGMENTS_PROPERTY, describe(parsed));
			info.setString(DescriptorHints.FIXED_AFTER_INIT_MASK_PROPERTY,
				Integer.toString(cartridgeFields(map)));
			if (parsed.cart() != null || parsed.lomem() >= 0) {
				info.setString(DescriptorHints.INITIAL_STATE_PROPERTY,
					map.getAsJsonObject("banking").get("initial_state").getAsString());
			}
			if (parsed.cart() != null && parsed.cart().note() != null) {
				log.appendMsg("Cartridge: " + parsed.cart().note());
			}
			if (parsed.lomem() >= 0) {
				info.setInt(LOMEM_PROPERTY, parsed.lomem());
			}
			if (parsed.file().ignored() != null) {
				log.appendMsg("Ignored " + parsed.file().ignored());
			}
			noteRegisterWrites(parsed, log);
			if (parsed.boot() != null) {
				markBootEntries(program, parsed, loaded, log);
			}
			else if (parsed.cart() != null) {
				markCartridgeEntries(program, parsed.cart(), loaded, log);
				if (build.copied() != null) {
					placeCopies(program, build.copied(), log);
				}
			}
			else if (parsed.lomem() < 0) {
				markEntries(program, parsed, loaded, log);
			}
			if (choice.machine() == Machine.XE) {
				warnBankedSegments(program, parsed, loaded, log);
			}
			saveRomPreferences(settings);
		}
		finally {
			if (gdtMgr != null) {
				gdtMgr.close();
			}
		}
	}

	/**
	 * The state bits that say which cartridge is present. No code writes them, so they hold their
	 * initial value everywhere, and without this no address at $8000-$BFFF resolves to an occupant
	 * from a local walk ({@link retromachines.banking.BankContext}, bead grm-1.11.18).
	 */
	private static int cartridgeFields(JsonObject map) {
		int mask = 0;
		int bit = 0;
		for (JsonElement e : map.getAsJsonObject("banking").getAsJsonArray("state")) {
			JsonObject field = e.getAsJsonObject();
			String name = field.get("name").getAsString();
			if (name.equals("CARTA") || name.equals("CART8")) {
				mask |= 1 << bit;
			}
			bit += field.get("bits").getAsInt();
		}
		return mask;
	}

	/** The banks other than {@code home}, which {@link #planSlices} places. */
	private static void addOtherBanks(List<PrgSlice> slices, AtariCartridge cart, int home) {
		for (int bank = 0; bank < cart.banks(); bank++) {
			if (bank == home) {
				continue;
			}
			slices.add(new PrgSlice(new RamTarget("CART_BANK_" + bank, 0x8000, 0x9FFF, "rom"), 0x8000,
				AtariCartridge.HALF, cart.offset() + (long) bank * AtariCartridge.HALF));
		}
	}

	private static String overlayName(int segment) {
		return "SEG" + segment;
	}

	/** One line per segment, with the INIT call that follows it. */
	private static String describe(Parsed parsed) {
		if (parsed.boot() != null) {
			return String.format(Locale.ROOT, "Boot sectors $%04X-$%04X, continued at $%04X, INIT $%04X",
				parsed.boot().load(), parsed.boot().load() + parsed.boot().length() - 1,
				parsed.boot().entry(), parsed.boot().init());
		}
		if (parsed.cart() != null) {
			StringBuilder text = new StringBuilder(String.format(Locale.ROOT, "Cartridge $%04X-$BFFF",
				parsed.cart().base()));
			if (parsed.cart().banks() > 0) {
				text.append(String.format(Locale.ROOT, "; %d banks at $8000-$9FFF, the last also at $A000-$BFFF",
					parsed.cart().banks()));
			}
			for (AtariCartridge.Header h : parsed.cart().headers()) {
				text.append(String.format(Locale.ROOT, "; header $%04X: start $%04X, flags $%02X, INIT $%04X",
					h.at(), h.start(), h.flags(), h.init()));
			}
			return text.toString();
		}
		if (parsed.lomem() >= 0) {
			Run r = parsed.plan().resident().get(0);
			return String.format(Locale.ROOT, "BASIC program $%04X-$%04X, placed for LOMEM $%04X", r.start(),
				r.end(), parsed.lomem());
		}
		StringBuilder text = new StringBuilder();
		for (AtariBinaryFile.Segment s : parsed.file().segments()) {
			text.append(text.length() == 0 ? "" : "; ")
					.append(String.format(Locale.ROOT, "%d $%04X-$%04X", s.number(), s.start(), s.end()));
			for (Init init : parsed.plan().inits()) {
				if (init.after() == s.number()) {
					text.append(String.format(Locale.ROOT, " then INIT $%04X", init.address()));
				}
			}
		}
		if (parsed.plan().run() >= 0) {
			text.append(String.format(Locale.ROOT, "; RUN $%04X%s", parsed.plan().run(),
				parsed.plan().runGuessed() ? " (no RUNAD: the first segment's start)" : ""));
		}
		return text.toString();
	}

	private void keepSuperseded(Program program, AddressSpace baseSpace, Superseded s,
			MessageLog log) throws IOException {
		String name = overlayName(s.segment());
		String text = String.format(Locale.ROOT, "Segment %d %s before segment %d loaded over it", s.segment(),
			s.whole() ? "as an INIT routine could use it," : "(the replaced bytes only)", s.by());
		try {
			// buildImage stores the program file before any ROM image.
			FileBytes bytes = program.getMemory().getAllFileBytes().get(0);
			AddressSpace space = program.createOverlaySpace(name, baseSpace);
			for (Run r : s.runs()) {
				Address start = space.getAddressInThisSpaceOnly(r.start());
				MemoryBlock block = program.getMemory()
						.createInitializedBlock(
							r.equals(s.runs().get(0)) ? name
									: name + String.format(Locale.ROOT, "_%04X", r.start()),
							start, bytes, r.offset(), r.length(), false);
				block.setPermissions(true, true, true);
				block.setComment(text);
				block.setSourceName(getName());
				program.getBookmarkManager()
						.setBookmark(start, BookmarkType.INFO, BOOKMARK_CATEGORY, text);
			}
		}
		catch (Exception e) {
			throw new IOException("Failed to keep segment " + s.segment() + " in overlay " + name +
				": " + e.getMessage(), e);
		}
		log.appendMsg(text + ": kept in overlay " + name);
	}

	private static void noteRegisterWrites(Parsed parsed, MessageLog log) {
		for (Run r : parsed.plan().registerWrites()) {
			StringBuilder values = new StringBuilder();
			for (int i = 0; i < Math.min(r.length(), 16); i++) {
				values.append(String.format(Locale.ROOT, " %02X", parsed.bytes()[r.offset() + i]));
			}
			log.appendMsg(String.format(Locale.ROOT,
				"Segment %d writes hardware registers $%04X-$%04X as it loads (%s%s); not placed in memory",
				r.segment(), r.start(), r.end(), values.toString().trim(),
				r.length() > 16 ? " ..." : ""));
		}
	}

	private void markCartridgeEntries(Program program, AtariCartridge cart, List<LoadedSlice> loaded,
			MessageLog log) {
		for (AtariCartridge.Header h : cart.headers()) {
			if (cart.diagnostic() && h.at() == 0xBFFA) {
				continue;
			}
			markEntry(program, initAddress(program, h, loaded),
				h.at() == 0xBFFA ? "cart_init" : "cart_init_8000",
				String.format(Locale.ROOT, "Cartridge initialization $%04X (header $%04X), called by the " +
					"OS at power-up and on every SYSTEM RESET", h.init(), h.at()),
				log);
		}
		if (cart.run() < 0) {
			log.appendMsg("The cartridge header does not ask to be started, so no start address is marked");
			return;
		}
		markEntry(program, resolvePrgAddress(program, cart.run(), loaded), "entry",
			String.format(Locale.ROOT, cart.diagnostic()
					? "Diagnostic cartridge: the OS jumps to $%04X before it initializes anything"
					: "Cartridge start $%04X", cart.run()),
			log);
	}

	/** An initialization routine at $8000-$9FFF is in the bank that is there at power-up. */
	private Address initAddress(Program program, AtariCartridge.Header h, List<LoadedSlice> loaded) {
		AddressSpace first = program.getAddressFactory().getAddressSpace("CART_BANK_0");
		return first != null && h.init() >= 0x8000 && h.init() < 0xA000 ? first.getAddress(h.init())
				: resolvePrgAddress(program, h.init(), loaded);
	}

	/**
	 * Fills RAM with what a bank-switched cartridge copies there, found by running it (bead
	 * grm-1.11.25). The cartridge's own jumps lead to that RAM, so it belongs in the same program.
	 */
	private void placeCopies(Program program, AtariBootRun.Stage stage, MessageLog log) {
		List<String> placed = new ArrayList<>();
		Map<String, String> pieceOf = new HashMap<>();
		for (AtariBootRun.Copied copy : AtariBootRun.copied(stage)) {
			try {
				fillRam(program, copy, pieceOf);
				placed.add(String.format(Locale.ROOT, "$%04X-$%04X", copy.start(),
					copy.start() + copy.data().length - 1));
			}
			catch (LockException | MemoryAccessException | NotFoundException e) {
				log.appendMsg(String.format(Locale.ROOT, "Could not place the copy at $%04X: %s",
					copy.start(), e.getMessage()));
			}
		}
		int entry = stage.entry();
		String text = String.format(Locale.ROOT,
			"Start $%04X of the program the cartridge copied to RAM, found by running it", entry);
		markEntry(program, ramAddress(program, entry), "ram_entry", text, log);
		log.appendMsg(text + ": " + String.join(", ", placed));
	}

	/** {@code state} with the bank-state field {@code name} set to {@code value}. */
	private static int withField(JsonObject map, int state, String name, int value) {
		int bit = 0;
		for (JsonElement e : map.getAsJsonObject("banking").getAsJsonArray("state")) {
			JsonObject field = e.getAsJsonObject();
			int bits = field.get("bits").getAsInt();
			if (name.equals(field.get("name").getAsString())) {
				int mask = ((1 << bits) - 1) << bit;
				return (state & ~mask) | ((value << bit) & mask);
			}
			bit += bits;
		}
		return state;
	}

	/** Where the RAM at {@code offset} is: in its own overlay when a ROM is in front at power-up. */
	private static Address ramAddress(Program program, int offset) {
		for (MemoryBlock block : program.getMemory().getBlocks()) {
			if (block.isOverlay() && block.getName().startsWith("RAM_") &&
				offset >= block.getStart().getOffset() && offset <= block.getEnd().getOffset()) {
				return block.getStart().getAddressSpace().getAddress(offset);
			}
		}
		return program.getAddressFactory().getDefaultAddressSpace().getAddress(offset);
	}

	/** {@code pieceOf} gives the original name of each block that was split off here. */
	private static void fillRam(Program program, AtariBootRun.Copied copy, Map<String, String> pieceOf)
			throws LockException, MemoryAccessException, NotFoundException {
		Memory memory = program.getMemory();
		int done = 0;
		while (done < copy.data().length) {
			Address at = ramAddress(program, copy.start() + done);
			MemoryBlock block = memory.getBlock(at);
			if (block == null || block.isInitialized()) {
				throw new MemoryBlockException("no free RAM at " + at);
			}
			String name = pieceOf.getOrDefault(block.getName(), block.getName());
			if (!at.equals(block.getStart())) {
				block = splitAt(memory, block, at, name, pieceOf);
			}
			int length = (int) Math.min(copy.data().length - done, block.getSize());
			if (length < block.getSize()) {
				splitAt(memory, block, at.add(length), name, pieceOf);
			}
			memory.convertToInitialized(block, (byte) 0).setComment(
				"Copied from the cartridge when it starts; found by running it (grm-1.11.25)");
			memory.setBytes(at, copy.data(), done, length);
			done += length;
		}
	}

	/** Splits {@code block}, and names and returns the part from {@code at} on. */
	private static MemoryBlock splitAt(Memory memory, MemoryBlock block, Address at, String original,
			Map<String, String> pieceOf)
			throws LockException, MemoryAccessException, NotFoundException {
		memory.split(block, at);
		MemoryBlock rest = memory.getBlock(at);
		String name = String.format(Locale.ROOT, "%s_%04X", original, at.getOffset());
		rest.setName(name);
		pieceOf.put(name, original);
		return rest;
	}

	private void markBootEntries(Program program, Parsed parsed, List<LoadedSlice> loaded,
			MessageLog log) {
		AtariBootSectors boot = parsed.boot();
		short[] memory = parsed.plan().inits().get(0).memory();
		int start = AtariMachineEvidence.vectorSetTo(memory, boot.entry(), DOSVEC);
		if (start >= 0) {
			markEntry(program, resolvePrgAddress(program, start, loaded), "start",
				String.format(Locale.ROOT,
					"Start $%04X, which the boot code puts in DOSVEC ($0A): the OS jumps there when the " +
						"boot is done and after every SYSTEM RESET",
					start),
				log);
		}
		int reset = AtariMachineEvidence.vectorSetTo(memory, boot.entry(), DOSINI);
		if (reset >= 0 && reset != boot.init()) {
			markEntry(program, resolvePrgAddress(program, reset, loaded), "reset_init",
				String.format(Locale.ROOT,
					"Initialization $%04X, which the boot code puts in DOSINI ($0C) in place of $%04X",
					reset, boot.init()),
				log);
		}
		markEntry(program, resolvePrgAddress(program, boot.init(), loaded), "boot_init",
			String.format(Locale.ROOT,
				"Initialization $%04X, called by the OS after the boot and on every SYSTEM RESET",
				boot.init()),
			log);
		markEntry(program, resolvePrgAddress(program, boot.entry(), loaded), "entry",
			String.format(Locale.ROOT,
				"Boot continuation $%04X, called by the OS when the boot sectors are loaded",
				boot.entry()),
			log);
	}

	private void markEntries(Program program, Parsed parsed, List<LoadedSlice> loaded,
			MessageLog log) {
		AtariLoadPlan plan = parsed.plan();
		int number = 0;
		for (Init init : plan.inits()) {
			number++;
			Address addr = init.inSuperseded() == 0
					? resolvePrgAddress(program, init.address(), loaded)
					: program.getAddressFactory()
							.getAddressSpace(overlayName(init.inSuperseded()))
							.getAddress(init.address());
			markEntry(program, addr, "init_" + number, String.format(Locale.ROOT,
				"INIT $%04X, called by DOS after segment %d", init.address(), init.after()), log);
		}
		if (plan.run() < 0) {
			log.appendMsg("The file never writes RUNAD ($02E0), so no run address is marked: " +
				(plan.inits().isEmpty() ? "its first segment does not start with code"
						: "it runs from its INIT routines"));
			return;
		}
		markEntry(program, resolvePrgAddress(program, plan.run(), loaded), "entry",
			String.format(Locale.ROOT, "Run address $%04X%s", plan.run(), plan.runGuessed()
					? ", the start of the first segment: the file never writes RUNAD ($02E0)" : ""),
			log);
		// The run address can be an initialization routine only, as the last boot stage of both Archons
		// is: it sets DOSVEC and returns (bead grm-1.11.33).
		short[] memory = AtariMachineEvidence.finalMemory(plan, parsed.bytes());
		int start = AtariMachineEvidence.vectorSetTo(memory, plan.run(), DOSVEC);
		if (start >= 0 && start != plan.run() && AtariMachineEvidence.startsWithCode(memory, start)) {
			markEntry(program, resolvePrgAddress(program, start, loaded), "start",
				String.format(Locale.ROOT,
					"Start $%04X, which the code at the run address puts in DOSVEC ($0A): the OS jumps " +
						"there after a boot and after every SYSTEM RESET",
					start),
				log);
		}
	}

	/** Labels, bookmarks and makes a function at {@code addr}, once however many calls name it. */
	private static void markEntry(Program program, Address addr, String name, String text,
			MessageLog log) {
		if (addr == null) {
			log.appendMsg(text + ": the file loads nothing there, so " + name + " is not marked");
			return;
		}
		var bookmarks = program.getBookmarkManager();
		var earlier = bookmarks.getBookmark(addr, BookmarkType.INFO, BOOKMARK_CATEGORY);
		bookmarks.setBookmark(addr, BookmarkType.INFO, BOOKMARK_CATEGORY,
			earlier == null ? text : earlier.getComment() + "; " + text);
		if (program.getFunctionManager().getFunctionAt(addr) != null && !name.equals("entry")) {
			return;
		}
		try {
			program.getSymbolTable().createLabel(addr, name, SourceType.IMPORTED);
			program.getSymbolTable().addExternalEntryPoint(addr);
			markAsFunction(program, name, addr);
		}
		catch (Exception e) {
			log.appendMsg("Failed to mark " + name + " at " + addr + ": " + e.getMessage());
		}
	}

	/**
	 * Flags a segment in $4000-$7FFF that loads after something put a constant with bit 4 clear in
	 * PORTB: it probably belongs to an extended bank, not to the main RAM it was placed in.
	 */
	private static void warnBankedSegments(Program program, Parsed parsed, List<LoadedSlice> loaded,
			MessageLog log) {
		AtariLoadPlan plan = parsed.plan();
		String cause = null;
		for (AtariBinaryFile.Segment s : parsed.file().segments()) {
			if (cause != null && s.start() <= 0x7FFF && s.end() >= 0x4000) {
				String text = String.format(Locale.ROOT, "Segment %d ($%04X-$%04X) loads after %s, so it may " +
					"belong in a 130XE extended bank; it is placed in main RAM", s.number(), s.start(),
					s.end(), cause);
				log.appendMsg(text);
				Address addr =
					resolvePrgAddress(program, Math.max(s.start(), 0x4000), loaded);
				if (addr != null) {
					program.getBookmarkManager()
							.setBookmark(addr, BookmarkType.WARNING, BOOKMARK_CATEGORY, text);
				}
			}
			for (Run r : plan.registerWrites()) {
				int value = r.segment() == s.number()
						? AtariMachineEvidence.portByte(r, parsed.bytes()) : -1;
				if (value >= 0) {
					cause = (value & 0x10) != 0 ? null : String.format(Locale.ROOT,
						"segment %d put $%02X in $D301", s.number(), value);
				}
			}
			for (Init init : plan.inits()) {
				if (init.after() != s.number()) {
					continue;
				}
				var stores = AtariMachineEvidence.portStores(init.memory(), init.address());
				if (!stores.isEmpty()) {
					// Path order is not run order, so any store that leaves a bank on counts.
					cause = stores.stream()
							.filter(p -> (p.value() & 0x10) == 0)
							.findFirst()
							.map(p -> String.format(Locale.ROOT, "the INIT routine at $%04X stored $%02X in $D301",
								init.address(), p.value()))
							.orElse(null);
				}
			}
		}
	}
}
