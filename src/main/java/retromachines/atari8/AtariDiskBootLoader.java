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
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Locale;

import ghidra.app.util.Option;
import ghidra.app.util.OptionUtils;
import ghidra.app.util.bin.ByteArrayProvider;
import ghidra.app.util.bin.ByteProvider;
import ghidra.app.util.opinion.LoadSpec;
import ghidra.app.util.opinion.Loader;
import ghidra.framework.model.DomainObject;
import ghidra.framework.options.Options;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Program;
import ghidra.util.exception.CancelledException;

import retromachines.cbm.EmuState;
import retromachines.descriptor.DescriptorResources;
import retromachines.support.OptionTooltip;

/**
 * Loader for an Atari disk image that boots the disk and imports memory as it is where a chosen stage
 * begins (bead grm-1.11.15), as {@link retromachines.cbm.C64DiskBootLoader} does for the C64. {@link
 * AtariBootRun} does the run and defines a stage. The memory goes to {@link
 * AtariProgramLoader} as the binary load file {@link AtariBootRun#toLoadFile} makes, so the machine
 * options and the rest are the same there.
 *
 * <p>A cassette image ({@code .cas}, bead grm-1.11.16) boots the same way.
 *
 * <p>It is one choice among others: opening the image as a file system ({@link AtariDiskFileSystem})
 * works as before. Its member {@value AtariBootRun#MEMBER_NAME} is what this loader gives with all
 * stages.
 *
 * <p><b>Options.</b> {@value #STAGES_OPTION}: stop where this stage begins, 0 to go as far as the run
 * can. When there are fewer stages than asked for, the last one is imported and the stop reason says
 * why no more came. {@value AtariProgramLoader#OS_ROM_OPTION}: not needed, but the disk is booted with
 * the ROM when it is given (bead grm-1.11.31), as well as the ROM's block filled. Some programs, both
 * Archon disks among them, look at the OS and go no further without it.
 *
 * <p><b>Annotations.</b> Every stage is a bookmark (category {@value #STAGE_CATEGORY}) where it began.
 * When the code there is still what ran, it also gets a comment, a label and a function. Program Info
 * has {@code EMUSTATE.Source} ({@code disk-boot}), {@code EMUSTATE.Boot.Stages} (how many), {@code
 * EMUSTATE.Boot.Stage<nn>} and {@code EMUSTATE.Boot.Stop} (why the run ended), and {@code
 * EMUSTATE.Boot.OsRom} when there was one.
 */
public class AtariDiskBootLoader extends AtariProgramLoader {

	/** The loader name shown by Ghidra. */
	@SuppressWarnings("HidingField") // each loader has its own name
	public static final String NAME = "Atari 8-bit Boot (.atr/.xfd/.atx/.cas)";

	/** Name of the option that limits the run. */
	public static final String STAGES_OPTION = "Boot stages (0 = all)";

	private static final String STAGES_ARG = Loader.COMMAND_LINE_ARG_PREFIX + "-bootStages";
	private static final String FALLBACK_LANGUAGE_ID = "6502:LE:16:nmos";
	private static final String COMPILER_SPEC_ID = "default";

	/** Creates a loader for bootable Atari disks. */
	public AtariDiskBootLoader() {
	}

	@Override
	public String getName() {
		return NAME;
	}

	/** Null when the image is not a bootable disk. */
	private static AtariDiskContents read(ByteProvider provider) throws IOException {
		long length = provider.length();
		if (length < AtariDiskFileSystemFactory.MIN_SIZE ||
			length > AtariDiskFileSystemFactory.MAX_SIZE) {
			return null;
		}
		AtariDiskContents disk =
			AtariDiskContents.read(provider.readBytes(0, length), provider.getName());
		return disk == null || disk.bootSectors() == null ? null : disk;
	}

	/** Accepts disk images that can boot. Only an import runs them. */
	@Override
	public Collection<LoadSpec> findSupportedLoadSpecs(ByteProvider provider) throws IOException {
		List<LoadSpec> specs = new ArrayList<>();
		if (read(provider) != null) {
			DescriptorResources.addLoadSpecs(this, getMapPath(), FALLBACK_LANGUAGE_ID,
				COMPILER_SPEC_ID, false, specs);
		}
		return specs;
	}

	/** The program loader's options, preceded by the number of stages. */
	@Override
	public List<Option> getDefaultOptions(ByteProvider provider, LoadSpec loadSpec,
			DomainObject domainObject, boolean loadIntoProgram, boolean mirrorFsLayout) {
		List<Option> options = new ArrayList<>();
		options.add(Option.newInteger(STAGES_OPTION)
				.value(0)
				.commandLineArgument(STAGES_ARG)
				.description(OptionTooltip.of("Boot the disk or tape and stop where this stage begins (a jump " +
					"into code read from it, or into a block the program wrote); 0 goes on to " +
					"the last one that can be reached. With an OS ROM path, the program finds that ROM " +
					"when it looks for the OS.", STAGES_ARG + " <n>"))
				.build());
		options.addAll(super.getDefaultOptions(provider, loadSpec, domainObject, loadIntoProgram,
			mirrorFsLayout));
		return options;
	}

	/** Boots the disk to check the rest: only then is it known what there is to import. */
	@Override
	public String validateOptions(ByteProvider provider, LoadSpec loadSpec, List<Option> options,
			Program program) {
		try {
			return super.validateOptions(asLoadFile(boot(provider, options)), loadSpec, options,
				program);
		}
		catch (IOException e) {
			return e.getMessage();
		}
	}

	/** The run up to the stage asked for; it has at least one stage. */
	private static AtariBootRun boot(ByteProvider provider, List<Option> options)
			throws IOException {
		int stages = OptionUtils.getOption(STAGES_OPTION, options, 0);
		if (stages < 0) {
			throw new IOException(STAGES_OPTION + ": must not be negative");
		}
		AtariDiskContents disk = read(provider);
		if (disk == null) {
			throw new IOException("Not a bootable Atari disk or tape image");
		}
		File os = osRomFile(options);
		if (os != null && !os.isFile()) {
			throw new IOException(OS_ROM_OPTION + ": file not found: " + os);
		}
		AtariBootRun run = disk.boot(stages == 0 ? Integer.MAX_VALUE : stages,
			os == null ? null : new AtariOsRom(Files.readAllBytes(os.toPath())));
		if (run.stage() == null) {
			throw new IOException("The boot sectors start nothing that they read (" + run.stop() +
				"). To see the boot sectors, open the image as a file system and import " +
				AtariBootSectors.MEMBER_NAME);
		}
		return run;
	}

	private static ByteProvider asLoadFile(AtariBootRun run) {
		return new ByteArrayProvider(AtariBootRun.MEMBER_NAME, AtariBootRun.toLoadFile(run.stage()));
	}

	@Override
	protected void load(Program program, ImporterSettings settings)
			throws CancelledException, IOException {
		settings.monitor().setMessage("Booting...");
		AtariBootRun run;
		try {
			run = boot(settings.provider(), settings.options());
		}
		catch (IOException e) {
			settings.log().appendMsg(e.getMessage());
			throw e;
		}
		settings.monitor().checkCancelled();
		super.load(program,
			new ImporterSettings(asLoadFile(run), settings.importName(), settings.project(),
				settings.projectRootPath(), settings.mirrorFsLayout(), settings.loadSpec(),
				settings.options(), settings.consumer(), settings.log(), settings.monitor()));

		Options info = program.getOptions(Program.PROGRAM_INFO);
		info.setString(EmuState.SOURCE, "disk-boot");
		info.setString(EmuState.PREFIX + "Boot.Stages", Integer.toString(run.begun().size()));
		info.setString(EmuState.PREFIX + "Boot.Stop", run.stop());
		File os = osRomFile(settings.options());
		if (os != null) {
			info.setString(EmuState.PREFIX + "Boot.OsRom", os.getName());
		}
		int n = 0;
		for (AtariBootRun.Begun stage : run.begun()) {
			n++;
			info.setString(String.format(Locale.ROOT, "%sBoot.Stage%02d", EmuState.PREFIX, n),
				stage.text());
			settings.log().appendMsg(NAME + ": " + stage.text());
			Address at =
				program.getAddressFactory().getDefaultAddressSpace().getAddress(stage.at());
			try {
				markStage(program, at, stage.text(), stage.code(), "boot_stage_" + n);
			}
			catch (Exception e) {
				settings.log().appendMsg(NAME + ": stage " + n + " not annotated: " + e.getMessage());
			}
		}
		settings.log().appendMsg(NAME + ": stopped: " + run.stop());
	}
}
