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
package retromachines.apple2;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.function.Supplier;

import com.google.gson.JsonObject;

import ghidra.app.util.Option;
import ghidra.app.util.OptionUtils;
import ghidra.app.util.bin.ByteProvider;
import ghidra.app.util.importer.MessageLog;
import ghidra.app.util.opinion.LoadSpec;
import ghidra.app.util.opinion.Loader;
import ghidra.app.util.opinion.LoaderTier;
import ghidra.framework.model.DomainObject;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.data.FileDataTypeManager;
import ghidra.program.model.lang.LanguageCompilerSpecPair;
import ghidra.program.model.data.ByteDataType;
import ghidra.program.model.listing.BookmarkType;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.CancelledException;

import retromachines.descriptor.AbstractDescriptorProgramLoader;
import retromachines.descriptor.DescriptorResources;
import retromachines.support.OptionTooltip;
import retromachines.support.RetroAnalysisDefaults;
/**
 * Apple II program loader (bead grm-1.10.4): a ProDOS BIN, SYS or BAS file, or a DOS 3.3 B file
 * that {@link Dos33FileSystem} exposes as the same thing, placed at its load address in the
 * selected machine's descriptor-built memory map. Everything descriptor-driven (blocks, windows,
 * ROM slots, symbols) is {@link AbstractDescriptorProgramLoader}'s; this class knows the file
 * forms ({@link AppleProgramFile}) and the entry points.
 * <p>
 * <b>Machines (grm-1.10.24).</b> The default is the unenhanced IIe (NMOS 6502, {@code apple2e}),
 * moved up only on evidence ({@link AppleMachineEvidence}): 65C02-only instructions reached from
 * the entry point give the enhanced IIe ({@code apple2e-enhanced}), a file inside an 800K image
 * gives the IIc ({@code apple2c}), and 65816 evidence (an S16 or EXE file type, or REP/SEP/XCE at
 * the entry) gives the IIgs ({@code apple2gs}, 65816 language, grm-1.10.13). The preferred load
 * spec is the default machine's language. The enhanced IIe and the IIc share the 65C02 language,
 * and a load spec is keyed on language alone, so the {@code Machine} option picks among them; empty means
 * auto (the evidence default, unless the chosen language is the other CPU). An explicit machine
 * whose CPU differs from the language is rejected by {@code validateOptions} and {@code load}.
 * Which rule decided is recorded in the {@value #MACHINE_EVIDENCE_PROPERTY} Program Info property.
 * <p>
 * <b>Where bytes land.</b> A window with several RAM occupants takes the program in the one the
 * window's select row writes at reset (main RAM), see
 * {@link AbstractDescriptorProgramLoader#planSlices}.
 * <p>
 * <b>Entry points.</b> A BIN's entry is its load address: DOS 3.3 and ProDOS {@code BRUN} both
 * start a binary there, so it is the best single guess. A SYS file starts at $2000. A BAS file
 * has no machine-code entry (its interpreter loop is not this program's), and a raw image has
 * nothing to go on, so those two only get a {@code load_start} label.
 * <p>
 * <b>Raw binaries.</b> A file with neither an {@code #TTAAAA} name nor AppleSingle framing is
 * never claimed ({@code .bin} is everyone's). The loader is still offered for it, as a
 * non-preferred spec ranked below the stock binary loader, so a user can pick it from the list;
 * it then needs the {@code Load address} option and refuses the import without one. That is the
 * one way Ghidra's loader API offers a loader for any file without making it the default.
 * <p>
 * <b>Load address override.</b> On a BIN file the same option replaces the file's own address,
 * as DOS 3.3 and ProDOS {@code BLOAD}/{@code BRUN name,A$addr} do. A game that names every
 * address in its load commands can leave stale ones in its headers: Ultima IV's {@code BOOT}
 * runs {@code BRUN ULT4,A$4000} on a file whose header says {@code $2800} (grm-1.10.35). Any
 * other kind (SYS, BAS) refuses the option rather than ignoring it. When a BIN's own call
 * targets fit another base far better than where it is placed, the import says so in a Warning
 * bookmark at the entry and in the log, naming this option; it never moves the image itself
 * (grm-1.10.37, {@link AppleLoadAddressFit}).
 */
public class AppleProgramLoader extends AbstractDescriptorProgramLoader {

	/** The loader name shown by Ghidra for Apple II programs. */
	public static final String NAME = "Apple II Program";

	static final String MACHINE_OPTION_NAME = "Machine";
	static final String MACHINE_CMD_ARG = Loader.COMMAND_LINE_ARG_PREFIX + "-machine";
	static final String LOAD_ADDRESS_OPTION_NAME = "Load address";
	static final String LOAD_ADDRESS_CMD_ARG = Loader.COMMAND_LINE_ARG_PREFIX + "-loadAddress";

	/** Program Info properties recording what the file said about itself. */
	public static final String FILE_TYPE_PROPERTY = "Retro Machines.Apple File Type";
	static final String AUX_TYPE_PROPERTY = "Retro Machines.Apple Aux Type";
	/** Which evidence rule (or the Machine option) picked the machine, see AppleMachineEvidence. */
	static final String MACHINE_EVIDENCE_PROPERTY = "Retro Machines.Apple Machine Evidence";

	private static final String COMPILER_SPEC_ID = "default";
	private static final String FALLBACK_LANGUAGE_ID = "6502:LE:16:nmos";
	private static final long RAW_MAX_LENGTH = 0x10000;

	/** The CPU family a machine's (and a LoadSpec's) language belongs to. */
	enum Cpu {
		NMOS("NMOS 6502"), CMOS("65C02"), W65816("65816");

		final String display;

		Cpu(String display) {
			this.display = display;
		}
	}

	/** The four machines the descriptors define. */
	enum Machine {
		/** The unenhanced IIe: the default. */
		IIE("apple2e", "iie", "Apple IIe", Cpu.NMOS),
		/** The enhanced IIe (65C02). */
		IIE_ENHANCED("apple2e-enhanced", "iie-enhanced", "Apple IIe (enhanced)", Cpu.CMOS),
		/** The IIc (65C02). */
		IIC("apple2c", "iic", "Apple IIc", Cpu.CMOS),
		/** The IIgs (65816, flat regions). */
		IIGS("apple2gs", "iigs", "Apple IIgs", Cpu.W65816);

		final String id;
		final String optionValue;
		final String display;
		/** The CPU family, which decides the LoadSpec language the machine can be built under. */
		final Cpu cpu;

		Machine(String id, String optionValue, String display, Cpu cpu) {
			this.id = id;
			this.optionValue = optionValue;
			this.display = display;
			this.cpu = cpu;
		}

		String mapPath() {
			return "machines/" + id + ".map";
		}
	}

	// The machine whose descriptor the inherited code reads, for the duration of one call. The
	// base reaches the descriptor through getMapPath(), which takes no arguments.
	private static final ThreadLocal<Machine> CURRENT = new ThreadLocal<>();

	/** Creates the loader. */
	public AppleProgramLoader() {
	}

	@Override
	public String getName() {
		return NAME;
	}

	@Override
	protected String getMapPath() {
		Machine m = CURRENT.get();
		return (m == null ? Machine.IIE : m).mapPath();
	}

	@Override
	protected String getMachineId() {
		Machine m = CURRENT.get();
		return (m == null ? Machine.IIE : m).id.replace('-', '_');
	}

	/** Below {@code BinaryLoader} (priority 100): a raw spec must never outrank it. */
	@Override
	public LoaderTier getTier() {
		return LoaderTier.UNTARGETED_LOADER;
	}

	@Override
	public int getTierPriority() {
		return 200;
	}

	private static <T> T withMachine(Machine machine, Supplier<T> body) {
		Machine saved = CURRENT.get();
		CURRENT.set(machine);
		try {
			return body.get();
		}
		finally {
			if (saved == null) {
				CURRENT.remove();
			}
			else {
				CURRENT.set(saved);
			}
		}
	}

	/** The CPU family of a spec's language; NMOS when there is no spec. */
	private static Cpu specCpu(LoadSpec spec) {
		if (spec == null || spec.getLanguageCompilerSpec() == null) {
			return Cpu.NMOS;
		}
		String id = spec.getLanguageCompilerSpec().languageID.getIdAsString();
		if (id.startsWith("65816:")) {
			return Cpu.W65816;
		}
		return id.contains(":65c02") ? Cpu.CMOS : Cpu.NMOS;
	}

	/** The machine a spec's language implies: 65816 is the IIgs, 65C02 the enhanced IIe, else the IIe. */
	private static Machine machineOfSpec(LoadSpec spec) {
		return switch (specCpu(spec)) {
			case W65816 -> Machine.IIGS;
			case CMOS -> Machine.IIE_ENHANCED;
			case NMOS -> Machine.IIE;
		};
	}

	/** A machine and the reason it was chosen, for Program Info. */
	private record Choice(Machine machine, String rule) {
	}

	/**
	 * The evidence default for a file (grm-1.10.24): see {@link AppleMachineEvidence}. BIN and SYS
	 * files are scanned from their entry point; BAS and raw files have no entry and only the
	 * container rule can move them.
	 */
	static AppleMachineEvidence.Result evidenceFor(ByteProvider provider) throws IOException {
		long container = AppleMachineEvidence.containerLength(provider);
		int type = AppleProgramFile.declaredType(provider);
		AppleProgramFile file = AppleProgramFile.parse(provider);
		if (file == null || file.kind() == AppleProgramFile.Kind.BAS || file.dataLength() <= 0) {
			return AppleMachineEvidence.classify(null, 0, -1, container, type);
		}
		int length = (int) Math.min(file.dataLength(), RAW_MAX_LENGTH);
		byte[] data = provider.readBytes(file.dataOffset(), length);
		int entry = file.kind() == AppleProgramFile.Kind.SYS ? (int) AppleProgramFile.SYS_ADDRESS
				: bootEntry(AppleProgramFile.nameOf(provider), file.loadAddress(),
					file.dataLength());
		return AppleMachineEvidence.classify(data, (int) file.loadAddress(), entry, container,
			type);
	}

	/**
	 * The machine the import uses. An explicit {@code Machine} option wins. Empty or {@code auto}
	 * is the evidence default, unless the chosen language is the other CPU (the user picked the
	 * language in the dialog), in which case the language's machine is used so that auto never
	 * conflicts with the language.
	 *
	 * @return the choice, or null when the option names no machine
	 */
	private static Choice choose(ByteProvider provider, List<Option> options, LoadSpec spec)
			throws IOException {
		String text = OptionUtils.getOption(MACHINE_OPTION_NAME, options, "");
		String norm = text == null ? "" : text.trim().toLowerCase(Locale.ROOT).replace(' ', '-');
		if (norm.isEmpty() || norm.equals("auto")) {
			AppleMachineEvidence.Result evidence = evidenceFor(provider);
			if (spec == null || evidence.machine().cpu == specCpu(spec)) {
				return new Choice(evidence.machine(), evidence.rule());
			}
			Machine m = machineOfSpec(spec);
			return new Choice(m, "language " +
				spec.getLanguageCompilerSpec().languageID.getIdAsString() +
				" selected over the evidence default " + evidence.machine().display + " (" +
				evidence.rule() + ")");
		}
		for (Machine m : Machine.values()) {
			if (norm.equals(m.optionValue) || norm.equals(m.id)) {
				return new Choice(m, "Machine option: " + m.optionValue);
			}
		}
		return null;
	}

	@Override
	public Collection<LoadSpec> findSupportedLoadSpecs(ByteProvider provider) throws IOException {
		List<LoadSpec> specs = new ArrayList<>();
		long length = provider.length();
		boolean claimed = AppleProgramFile.parse(provider) != null;
		if (!claimed && (length == 0 || length > RAW_MAX_LENGTH)) {
			return specs;
		}
		// IIe, enhanced IIe and IIgs have distinct languages; the IIc shares the enhanced IIe's. The
		// spec preferred is the language of the evidence default machine. An S16 file is not
		// claimed (grm-1.10.14 will), but its IIgs spec is still offered and preferred.
		boolean evidenceKnown = claimed ||
			AppleMachineEvidence.isOmfLoadType(AppleProgramFile.declaredType(provider));
		Cpu defaultCpu = evidenceKnown ? evidenceFor(provider).machine().cpu : Cpu.NMOS;
		for (Machine m : List.of(Machine.IIE, Machine.IIE_ENHANCED, Machine.IIGS)) {
			String language = FALLBACK_LANGUAGE_ID;
			try {
				language = DescriptorResources.resolveLanguageId(
					DescriptorResources.loadMap(m.mapPath()), FALLBACK_LANGUAGE_ID);
			}
			catch (IOException e) {
				// unreadable here: keep the fallback; load() reports the real error
			}
			specs.add(new LoadSpec(this, 0,
				new LanguageCompilerSpecPair(language, COMPILER_SPEC_ID),
				evidenceKnown && m.cpu == defaultCpu));
		}
		return specs;
	}

	@Override
	public List<Option> getDefaultOptions(ByteProvider provider, LoadSpec loadSpec,
			DomainObject domainObject, boolean loadIntoProgram, boolean mirrorFsLayout) {
		Choice auto;
		try {
			auto = choose(provider, List.of(), loadSpec);
		}
		catch (IOException e) {
			auto = new Choice(machineOfSpec(loadSpec), "evidence unreadable: " + e.getMessage());
		}
		List<Option> options = withMachine(machineOfSpec(loadSpec),
			() -> super.getDefaultOptions(provider, loadSpec, domainObject, loadIntoProgram,
				mirrorFsLayout));
		options.add(Option.newString(MACHINE_OPTION_NAME)
				.value("")
				.commandLineArgument(MACHINE_CMD_ARG)
				.description(OptionTooltip.of("Machine descriptor to build: iie, iie-enhanced, " +
					"iic or iigs. Empty (auto) picks from evidence, and picked " + auto.machine().display +
					": " + auto.rule() + ". A language that is the other CPU overrides auto; " +
					"an explicit machine must match the language's CPU.",
					MACHINE_CMD_ARG + " iic"))
				.build());
		options.add(Option.newString(LOAD_ADDRESS_OPTION_NAME)
				.value("")
				.commandLineArgument(LOAD_ADDRESS_CMD_ARG)
				.description(OptionTooltip.of("Hexadecimal load address ($4000, 0x4000 or 4000). " +
					"Required for a raw file (no #TTAAAA name suffix, not AppleSingle). On a BIN " +
					"file it overrides the file's own address, like BRUN name,A$4000; other file " +
					"kinds refuse it.", LOAD_ADDRESS_CMD_ARG + " 4000"))
				.build());
		return options;
	}

	/** One check shared by the GUI's validateOptions and load(): null when the import can go. */
	private static String placementError(ByteProvider provider, List<Option> options,
			LoadSpec spec) throws IOException {
		Choice choice = choose(provider, options, spec);
		if (choice == null) {
			return MACHINE_OPTION_NAME + ": expected iie, iie-enhanced, iic or iigs";
		}
		if (spec != null && spec.getLanguageCompilerSpec() != null &&
			choice.machine().cpu != specCpu(spec)) {
			return MACHINE_OPTION_NAME + ": " + choice.machine().display + " is a " +
				choice.machine().cpu.display + " machine but the language is " +
				spec.getLanguageCompilerSpec().languageID.getIdAsString();
		}
		String text = OptionUtils.getOption(LOAD_ADDRESS_OPTION_NAME, options, "");
		AppleProgramFile file = AppleProgramFile.parse(provider);
		if (file != null) {
			if (text == null || text.isBlank()) {
				return null;
			}
			if (file.kind() != AppleProgramFile.Kind.BIN) {
				return LOAD_ADDRESS_OPTION_NAME + " overrides a BIN file's address only; this is a " +
					file.kind() + " file";
			}
			long override = AppleProgramFile.parseAddress(text);
			if (override < 0) {
				return LOAD_ADDRESS_OPTION_NAME + ": '" + text + "' is not a hex address";
			}
			if (override + file.dataLength() > 0x10000) {
				return "A " + file.dataLength() + "-byte image at $" +
					String.format("%04X", override) + " runs past $FFFF";
			}
			return null;
		}
		long address = AppleProgramFile.parseAddress(text);
		if (address < 0) {
			return "This file has no #TTAAAA name suffix and is not AppleSingle, so it needs " +
				LOAD_ADDRESS_OPTION_NAME + " (hex, " + LOAD_ADDRESS_CMD_ARG + " <addr>)" +
				(text == null || text.isBlank() ? "" : "; '" + text + "' is not a hex address");
		}
		if (address + provider.length() > 0x10000) {
			return "A " + provider.length() + "-byte image at $" +
				String.format("%04X", address) + " runs past $FFFF";
		}
		return null;
	}

	@Override
	public String validateOptions(ByteProvider provider, LoadSpec loadSpec, List<Option> options,
			Program program) {
		try {
			String error = placementError(provider, options, loadSpec);
			if (error != null) {
				return error;
			}
		}
		catch (IOException e) {
			return "Failed to read " + provider.getName() + ": " + e.getMessage();
		}
		Machine machine;
		try {
			machine = choose(provider, options, loadSpec).machine();
		}
		catch (IOException e) {
			return "Failed to read " + provider.getName() + ": " + e.getMessage();
		}
		return withMachine(machine,
			() -> super.validateOptions(provider, loadSpec, options, program));
	}

	@Override
	protected void load(Program program, ImporterSettings settings)
			throws CancelledException, IOException {
		String error = placementError(settings.provider(), settings.options(), settings.loadSpec());
		if (error != null) {
			throw new IOException(error);
		}
		Choice choice = choose(settings.provider(), settings.options(), settings.loadSpec());
		Machine selected = choice.machine();
		String rule = choice.rule();
		IOException[] failure = new IOException[1];
		CancelledException[] cancelled = new CancelledException[1];
		withMachine(selected, () -> {
			try {
				loadWithMachine(program, settings, selected, rule);
			}
			catch (IOException e) {
				failure[0] = e;
			}
			catch (CancelledException e) {
				cancelled[0] = e;
			}
			return null;
		});
		if (failure[0] != null) {
			throw failure[0];
		}
		if (cancelled[0] != null) {
			throw cancelled[0];
		}
	}

	private void loadWithMachine(Program program, ImporterSettings settings, Machine machine,
			String rule) throws CancelledException, IOException {
		ByteProvider provider = settings.provider();
		MessageLog log = settings.log();
		Map<String, RomSource> romPaths = readRomPaths(settings);

		JsonObject map;
		try {
			map = loadMap();
		}
		catch (IOException e) {
			log.appendMsg("Failed to load " + getMapPath() + ": " + e.getMessage());
			return;
		}
		RetroAnalysisDefaults.apply(program, log, getName());

		String descriptorLanguage = DescriptorResources.resolveLanguageId(map, null);
		if (descriptorLanguage != null &&
			!descriptorLanguage.equals(program.getLanguageID().getIdAsString())) {
			log.appendMsg(machine.display + " descriptor expects " + descriptorLanguage +
				" but the program uses " + program.getLanguageID().getIdAsString() +
				"; the memory map is built anyway");
		}

		FileDataTypeManager gdtMgr = null;
		try {
			gdtMgr = openGdt();
		}
		catch (IOException e) {
			log.appendMsg("Failed to open " + getGdtPath() + ": " + e.getMessage());
		}

		try {
			AddressSpace baseSpace = program.getAddressFactory().getDefaultAddressSpace();
			AppleProgramFile file = AppleProgramFile.parse(provider);
			long loadAddr;
			long dataOffset;
			long dataLength;
			if (file != null) {
				loadAddr = file.loadAddress();
				dataOffset = file.dataOffset();
				dataLength = file.dataLength();
				String override =
					OptionUtils.getOption(LOAD_ADDRESS_OPTION_NAME, settings.options(), "");
				if (override != null && !override.isBlank()) {
					// placementError has already refused a non-BIN kind or a bad address.
					loadAddr = AppleProgramFile.parseAddress(override);
					log.appendMsg(String.format(
						"%s $%04X overrides the file's own $%04X (like BRUN name,A$%04X)",
						LOAD_ADDRESS_OPTION_NAME, loadAddr, file.loadAddress(), loadAddr));
				}
			}
			else {
				loadAddr = AppleProgramFile.parseAddress(
					OptionUtils.getOption(LOAD_ADDRESS_OPTION_NAME, settings.options(), ""));
				dataOffset = 0;
				dataLength = provider.length();
			}
			if (loadAddr + dataLength > 0x10000) {
				throw new IOException("A " + dataLength + "-byte image at $" +
					String.format("%04X", loadAddr) + " runs past $FFFF");
			}
			List<SourceSpan> spans = dataLength == 0 ? List.of()
					: List.of(new SourceSpan(loadAddr, dataLength, dataOffset));
			List<PrgSlice> slices = planSlices(map, spans, "Apple II program");
			List<LoadedSlice> loaded = buildImage(program, provider, map, gdtMgr, romPaths,
				slices, dataLength != 0, log);
			boolean bin = file != null && file.kind() == AppleProgramFile.Kind.BIN;
			String name = AppleProgramFile.nameOf(provider);
			boolean boot = bin && AppleBootStages.isStageMember(name);
			long placedAt = loadAddr;
			long placedLength = dataLength;
			applySymbolSets(program, baseSpace, map, settings, log,
				set -> residentVeto(set, boot, placedAt, placedLength));

			program.getOptions(Program.PROGRAM_INFO).setString(MACHINE_EVIDENCE_PROPERTY,
				machine.display + ": " + rule);
			if (file != null) {
				var info = program.getOptions(Program.PROGRAM_INFO);
				info.setString(FILE_TYPE_PROPERTY,
					String.format("$%02X %s", file.proDosType(), file.kind()));
				info.setString(AUX_TYPE_PROPERTY, String.format("$%04X", file.auxType()));
			}
			if (dataLength == 0) {
				log.appendMsg("zero-length Apple program: built the memory map; no bytes to place");
			}
			else {
				if (boot && loadAddr == AppleBootImage.LOAD_ADDRESS &&
					AppleBootImage.isBootMember(name)) {
					markBootCount(program, loaded, log);
				}
				labelEntry(program, file,
					boot ? bootEntry(name, loadAddr, dataLength) : loadAddr, loaded, log);
				if (!boot && bin) {
					noteBetterLoadAddress(program, provider.readBytes(dataOffset, dataLength),
						loadAddr, loaded, log);
				}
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
	 * Why an operating system's symbol set (one with a {@code resident:} range, DOS 3.3 or the
	 * ProDOS global page) does not describe this program, or null when it may (grm-1.10.41): a
	 * boot stage runs before any operating system is loaded, and a program whose bytes cover the
	 * system's memory has replaced it there.
	 */
	static String residentVeto(JsonObject set, boolean bootStage, long loadAddress, long length) {
		int[] r = residentRange(set);
		if (r == null) {
			return null;
		}
		if (bootStage) {
			return "a boot stage runs before any operating system is loaded";
		}
		long last = loadAddress + length - 1;
		if (length > 0 && loadAddress <= r[1] && last >= r[0]) {
			return String.format(Locale.ROOT,
				"the program's bytes $%04X-$%04X cover the system's memory $%04X-$%04X",
				loadAddress, last, r[0], r[1]);
		}
		return null;
	}

	/**
	 * Where a boot member starts (grm-1.10.7, grm-1.10.41): the entry its name gives when that
	 * lies inside the data, else the load address.
	 */
	static int bootEntry(String name, long loadAddress, long length) {
		int entry = AppleBootStages.entryOf(name);
		return entry >= loadAddress && entry < loadAddress + length ? entry : (int) loadAddress;
	}

	/**
	 * The boot member (grm-1.10.7): {@code $0800} is the boot ROM's sector count, not code; the
	 * ROM jumps to {@code $0801}. Label and type the count byte.
	 */
	private static void markBootCount(Program program, List<LoadedSlice> loaded, MessageLog log) {
		Address addr = resolvePrgAddress(program, AppleBootImage.LOAD_ADDRESS, loaded);
		if (addr == null) {
			return;
		}
		try {
			program.getSymbolTable().createLabel(addr, "boot_sector_count", SourceType.IMPORTED);
			program.getListing().createData(addr, ByteDataType.dataType);
			program.getListing()
					.setComment(addr, CommentType.EOL,
						"Disk II boot ROM loads physical sectors 0..N-1 of track 0 here " +
							"(0 or 1 = one), then JMP $0801");
		}
		catch (Exception e) {
			log.appendMsg("Failed to mark the boot sector count: " + e.getMessage());
		}
	}

	/** Bookmark category of the load-address note. */
	static final String LOAD_ADDRESS_FIT_CATEGORY = "Apple Load Address";

	/**
	 * A BIN whose own call targets fit another base far better than where it was placed gets a
	 * note (grm-1.10.37), as a Warning bookmark at the entry and in the log. The image is never
	 * moved: the {@code Load address} option does that, like {@code BRUN name,A$addr}.
	 */
	private static void noteBetterLoadAddress(Program program, byte[] data, long loadAddr,
			List<LoadedSlice> loaded, MessageLog log) {
		AppleLoadAddressFit.Better fit = AppleLoadAddressFit.better(data, (int) loadAddr);
		if (fit == null) {
			return;
		}
		String text = String.format("This file's call targets fit load address $%04X (%d of %d " +
			"follow an RTS) far better than $%04X (%d of %d); a loader may run it there. To " +
			"place it so, reimport with %s %04X (%s %04X).", fit.best().base(), fit.best().hits(),
			fit.best().inRange(), loadAddr, fit.placed().hits(), fit.placed().inRange(),
			LOAD_ADDRESS_OPTION_NAME, fit.best().base(), LOAD_ADDRESS_CMD_ARG, fit.best().base());
		log.appendMsg(text);
		Address addr = resolvePrgAddress(program, loadAddr, loaded);
		if (addr != null) {
			program.getBookmarkManager()
					.setBookmark(addr, BookmarkType.WARNING, LOAD_ADDRESS_FIT_CATEGORY, text);
		}
	}

	/** BIN and SYS get an {@code entry} function; BAS and raw images only a label. */
	private void labelEntry(Program program, AppleProgramFile file,
			long loadAddr, List<LoadedSlice> loaded, MessageLog log) {
		boolean runs = file != null && file.kind() != AppleProgramFile.Kind.BAS;
		try {
			Address addr = resolvePrgAddress(program, loadAddr, loaded);
			if (addr == null) {
				throw new IOException("No placed slice contains load address $" +
					Long.toHexString(loadAddr));
			}
			program.getSymbolTable().createLabel(addr, runs ? "entry" : "load_start",
				SourceType.IMPORTED);
			if (!runs) {
				log.appendMsg("load start $" + String.format("%04X", loadAddr) +
					(file == null ? " (raw image: no entry point is known)"
							: " (Applesoft BASIC: no machine-code entry point)"));
				return;
			}
			program.getSymbolTable().addExternalEntryPoint(addr);
			MemoryBlock block = program.getMemory().getBlock(addr);
			if (block != null && block.isExecute()) {
				markAsFunction(program, "entry", addr);
			}
			else {
				log.appendMsg("entry $" + String.format("%04X", loadAddr) + " is in non-executable " +
					"block " + (block == null ? "<none>" : block.getName()) +
					"; recorded an external entry point but did not mark a function there");
			}
		}
		catch (Exception e) {
			log.appendMsg("Failed to set entry point: " + e.getMessage());
		}
	}
}
