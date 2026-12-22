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
package retromachines.cbm;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.List;

import ghidra.app.util.Option;
import ghidra.app.util.OptionUtils;
import ghidra.app.util.bin.ByteProvider;
import ghidra.app.util.importer.MessageLog;
import ghidra.app.util.opinion.LoadSpec;
import ghidra.app.util.opinion.Loaded;
import ghidra.app.util.opinion.Loader;
import ghidra.framework.model.DomainObject;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.BookmarkType;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.CancelledException;

import retromachines.descriptor.DescriptorResources;
import retromachines.support.OptionTooltip;

/**
 * Loader for a C64 disk image that boots the disk and imports the machine it ends with (bead
 * grm-5c93.5): decrypted and relocated code is in memory as the program would run it, and code the
 * program gave the disk drive becomes a drive Program. {@link C64BootRun} does the run and defines
 * a stage; the Programs and the {@code EMUSTATE.*} keys are those of {@link AbstractC64StateLoader}.
 *
 * <p>It is one choice among others: opening the image as a file system ({@link D64FileSystem}) to
 * import single files works as before, and Ghidra's batch and recursive imports do that first.
 *
 * <p><b>Options.</b> {@value #STAGES_OPTION}: stop after this many stages, 0 to go as far as the run
 * can. The KERNAL and BASIC ROM paths are required here, because the disk is booted with them; they
 * also fill the ROM blocks. The project ships no ROMs.
 *
 * <p><b>Annotations.</b> Every stage is a bookmark (category {@value #STAGE_CATEGORY}) where the C64
 * went on. When the code there is still what ran, it also gets a comment, and an entry into code the
 * program wrote gets a label and a function. The place after a LOAD does not: it is
 * usually the middle of the routine that called LOAD.
 *
 * <p>Keys only a boot has: {@code EMUSTATE.Boot.Stages} (how many), {@code EMUSTATE.Boot.Stage<nn>},
 * {@code EMUSTATE.Boot.Stop} (why the run ended) and {@code EMUSTATE.Boot.Instructions}.
 * {@code EMUSTATE.Source} is {@code disk-boot}. There is no {@code CLK}, and the timer values are the
 * latches, because timing is not modelled.
 */
public class C64DiskBootLoader extends AbstractC64StateLoader {
	/** Creates a loader for bootable C64 disks. */
	public C64DiskBootLoader() {
	}

	/** The loader name shown by Ghidra. */
	public static final String NAME = "Commodore 64 Disk Boot (.d64/.g64)";

	/** Name of the option that limits the run. */
	public static final String STAGES_OPTION = "Boot stages (0 = all)";

	/** Bookmark category of the stages. */
	public static final String STAGE_CATEGORY = "Boot stage";

	private static final String STAGES_ARG = Loader.COMMAND_LINE_ARG_PREFIX + "-bootStages";
	private static final String KERNAL_OPTION = "KERNAL ROM path";
	private static final String BASIC_OPTION = "BASIC ROM path";
	private static final String FALLBACK_LANGUAGE_ID = "6502:LE:16:nmos";
	private static final String COMPILER_SPEC_ID = "default";
	/** Larger than any .d64 or .g64 of a 1541 disk. */
	private static final long MAX_IMAGE = 0x100000;

	/** The last import's run, so that its C64 and drive Programs come from one run. */
	private ImporterSettings bootedFor;
	private C64BootState booted;

	/** Returns the display name registered for this loader. */
	@Override
	public String getName() {
		return NAME;
	}

	/** Accepts 1541 disk images with a valid directory. */
	@Override
	public Collection<LoadSpec> findSupportedLoadSpecs(ByteProvider provider) throws IOException {
		List<LoadSpec> specs = new ArrayList<>();
		if (provider.length() < D64Image.SIZE_35 || provider.length() > MAX_IMAGE) {
			return specs;
		}
		byte[] d64 = D64Image.asD64Bytes(provider.readBytes(0, provider.length()));
		if (d64 != null && D64Image.looksLikeD64(d64)) {
			DescriptorResources.addLoadSpecs(this, getMapPath(), FALLBACK_LANGUAGE_ID,
				COMPILER_SPEC_ID, false, specs);
		}
		return specs;
	}

	/** The shared options, preceded by the number of stages. */
	@Override
	public List<Option> getDefaultOptions(ByteProvider provider, LoadSpec loadSpec,
			DomainObject domainObject, boolean loadIntoProgram, boolean mirrorFsLayout) {
		List<Option> options = new ArrayList<>();
		options.add(Option.newInteger(STAGES_OPTION)
				.value(0)
				.commandLineArgument(STAGES_ARG)
				.description(OptionTooltip.of("Boot the disk and stop after this many stages (a " +
					"finished LOAD, a jump into code the program wrote, or code given to the disk " +
					"drive); 0 goes on until something cannot be modelled. Needs the KERNAL and " +
					"BASIC ROM paths.",
					STAGES_ARG + " <n>"))
				.build());
		options.addAll(super.getDefaultOptions(provider, loadSpec, domainObject, loadIntoProgram,
			mirrorFsLayout));
		return options;
	}

	/** Also asks for the two ROMs and a sensible number of stages. */
	@Override
	public String validateOptions(ByteProvider provider, LoadSpec loadSpec, List<Option> options,
			Program program) {
		String shared = super.validateOptions(provider, loadSpec, options, program);
		return shared != null ? shared : optionProblem(options);
	}

	/** Why the disk cannot be booted with these options, or null; {@link #readState} checks too. */
	private static String optionProblem(List<Option> options) {
		if (stages(options) < 0) {
			return STAGES_OPTION + ": must not be negative";
		}
		try {
			return C64BootRun.romProblem(rom(options, KERNAL_OPTION), rom(options, BASIC_OPTION));
		}
		catch (IOException e) {
			return e.getMessage();
		}
	}

	private static int stages(List<Option> options) {
		return OptionUtils.getOption(STAGES_OPTION, options, 0);
	}

	private static byte[] rom(List<Option> options, String name) throws IOException {
		String path = OptionUtils.getOption(name, options, "");
		if (path == null || path.isBlank()) {
			throw new IOException("the disk is booted with your own ROM images; set the " +
				KERNAL_OPTION + " and " + BASIC_OPTION + " options (8192 bytes each)");
		}
		File file = new File(path.strip());
		if (!file.isFile()) {
			throw new IOException(name + ": file not found: " + path);
		}
		return Files.readAllBytes(file.toPath());
	}

	@SuppressWarnings("ReferenceEquality") // the same import, not an equal one
	@Override
	protected C64MachineState readState(ImporterSettings settings)
			throws IOException, CancelledException {
		if (bootedFor == settings) {
			return booted;
		}
		String problem = optionProblem(settings.options());
		if (problem != null) {
			throw new IOException(problem);
		}
		ByteProvider provider = settings.provider();
		byte[] d64 = D64Image.asD64Bytes(provider.readBytes(0, provider.length()));
		D64Image disk = d64 == null ? null : D64Image.parse(d64);
		if (disk == null) {
			throw new IOException("not a 1541 disk image");
		}
		C64BootRun run = new C64BootRun(disk, rom(settings.options(), KERNAL_OPTION),
			rom(settings.options(), BASIC_OPTION));
		int stages = stages(settings.options());
		settings.monitor().setMessage("Booting the disk...");
		C64BootRun.Result result = run.run(stages == 0 ? Integer.MAX_VALUE : stages,
			C64BootRun.DEFAULT_STEPS, settings.monitor()::isCancelled);
		settings.monitor().checkCancelled();
		booted = new C64BootState(run, result);
		bootedFor = settings;
		saveRomPreferences(settings);
		return booted;
	}

	/** Loads the C64 Program, then one for the drive if it was given code. */
	@Override
	protected List<Loaded<Program>> loadProgram(ImporterSettings settings)
			throws IOException, CancelledException {
		try {
			return super.loadProgram(settings);
		}
		finally {
			bootedFor = null;
			booted = null;
		}
	}

	// ------------------------------------------------------------------
	// Stages in the listing
	// ------------------------------------------------------------------

	@Override
	protected void annotateMain(Program program, C64MachineState state, List<LoadedSlice> loaded,
			MessageLog log) {
		C64BootState boot = (C64BootState) state;
		for (int i = 0; i < boot.stages().size(); i++) {
			C64BootRun.Stage s = boot.stages().get(i);
			log.appendMsg(NAME + ": " + boot.stageText(i));
			if (s.entry() < 0) {
				continue;
			}
			Address at = resolvePrgAddress(program, s.entry(), loaded);
			if (at == null) {
				continue;
			}
			try {
				boolean code = s.kind() == C64BootRun.StageKind.WRITTEN_CODE;
				mark(program, at, boot.stageText(i), s.code(),
					code ? String.format("boot_stage_%d", i + 1) : null);
			}
			catch (Exception e) {
				log.appendMsg(NAME + ": stage " + (i + 1) + " not annotated: " + e.getMessage());
			}
		}
		log.appendMsg(NAME + ": stopped: " + boot.sourceInfo().get("Boot.Stop"));
	}

	@Override
	protected void annotateDrive(Program program, C64MachineState state, int index)
			throws Exception {
		AddressSpace space = program.getAddressFactory().getDefaultAddressSpace();
		int n = 0;
		for (Cbm1541Dos.Delivery d : ((C64BootState) state).deliveries()) {
			n++;
			if (d.code().length > 0) {
				mark(program, space.getAddress(d.entry()),
					"delivery " + n + ": the C64 had the drive run this (" + d.kind().label + ": " +
						d.command() + "); the import did not run it",
					d.code(), "delivered_" + n);
			}
		}
	}

	/**
	 * Bookmarks a place that ran. If its code is still there, adds the text as a comment and, when
	 * {@code label} is given, the label and a function.
	 */
	private void mark(Program program, Address at, String text, byte[] code, String label)
			throws Exception {
		boolean intact = isIntact(program, at, code);
		program.getBookmarkManager().setBookmark(at, BookmarkType.NOTE, STAGE_CATEGORY,
			intact ? text : text + " (since overwritten)");
		if (!intact) {
			return;
		}
		Listing listing = program.getListing();
		String old = listing.getComment(CommentType.PLATE, at);
		if (old == null || !old.contains(text)) {
			listing.setComment(at, CommentType.PLATE, old == null ? text : old + "\n" + text);
		}
		if (label != null && !program.getSymbolTable().hasSymbol(at)) {
			program.getSymbolTable().createLabel(at, label, SourceType.IMPORTED);
			markAsFunction(program, label, at);
		}
	}

	private static boolean isIntact(Program program, Address at, byte[] code)
			throws MemoryAccessException {
		byte[] now = new byte[code.length];
		return program.getMemory().getBytes(at, now) == now.length && Arrays.equals(now, code);
	}
}
