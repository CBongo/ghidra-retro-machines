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

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import org.junit.Test;

import ghidra.app.services.Analyzer;
import ghidra.app.util.Option;
import ghidra.app.util.bin.ByteArrayProvider;
import ghidra.app.util.importer.MessageLog;
import ghidra.app.util.opinion.LoadSpec;
import ghidra.app.util.opinion.Loader.ImporterSettings;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Bookmark;
import ghidra.program.model.listing.Program;
import ghidra.util.task.TaskMonitor;

import retromachines.cbm.EmuState;
import retromachines.support.AbstractBundledLanguageTest;

/** {@link AtariDiskBootLoader} (bead grm-1.11.15) on the disks of {@link AtariBootRunTest}. */
public class AtariDiskBootLoaderTest extends AbstractBundledLanguageTest {

	/** The boot sector reads sector 5 to $2000, which reads sector 6 to $3000. */
	private static final byte[] TWO_STAGES = AtariBootRunTest.disk(
		AtariBootRunTest.READ_5_TO_2000 + "4c0020", "a9068d0a03a9308d05032053e44c0030", "4c0030");

	private final AtariDiskBootLoader loader = new AtariDiskBootLoader();
	private String osRom = "";

	private static ByteArrayProvider provider(byte[] disk) {
		return new ByteArrayProvider("x.atr", disk);
	}

	private List<Option> options(byte[] disk, LoadSpec spec, int stages) {
		List<Option> options = loader.getDefaultOptions(provider(disk), spec, null, false, false);
		for (Option o : options) {
			if (o.getName().equals(AtariDiskBootLoader.STAGES_OPTION)) {
				o.setValue(stages);
			}
			if (o.getName().equals(AtariProgramLoader.OS_ROM_OPTION)) {
				o.setValue(osRom);
			}
		}
		return options;
	}

	private ProgramDB boot(byte[] disk, int stages, MessageLog log) throws Exception {
		LoadSpec spec = loader.findSupportedLoadSpecs(provider(disk)).iterator().next();
		ProgramDB program = newBuilder("x", "6502:LE:16:nmos").getProgram();
		int tx = program.startTransaction("load");
		try {
			loader.load(program, new ImporterSettings(provider(disk), "x.atr", null, null, false, spec,
				options(disk, spec, stages), this, log, TaskMonitor.DUMMY));
		}
		finally {
			program.endTransaction(tx, true);
		}
		return program;
	}

	private static Address at(Program p, int addr) {
		return p.getAddressFactory().getDefaultAddressSpace().getAddress(addr);
	}

	private static String stageNote(Program p, int addr) {
		Bookmark b = p.getBookmarkManager()
				.getBookmark(at(p, addr), "Note", AtariDiskBootLoader.STAGE_CATEGORY);
		return b == null ? null : b.getComment();
	}

	@Test
	public void acceptsBootableDisksOnly() throws Exception {
		assertEquals(false, loader.findSupportedLoadSpecs(provider(TWO_STAGES)).isEmpty());
		assertTrue(loader.findSupportedLoadSpecs(provider(new byte[720 * 128])).isEmpty());
		assertTrue(loader.findSupportedLoadSpecs(provider(new byte[] { -1, -1, 0 })).isEmpty());
	}

	/** grm-1.11.32: each once asked for the program loader's own name. */
	@Test
	public void theAtariAnalyzersAcceptTheProgram() throws Exception {
		ProgramDB p = boot(TWO_STAGES, 1, new MessageLog());
		int tx = p.startTransaction("format"); // the import sets it, and this test does not run one
		p.setExecutableFormat(loader.getName());
		p.endTransaction(tx, true);
		for (Analyzer a : List.of(new AtariBankingAnalyzer(), new AtariDisplayListAnalyzer(),
			new AtariInterruptAnalyzer(), new AtariIoCallAnalyzer(), new AtariStringAnalyzer())) {
			assertTrue(a.getName(), a.canAnalyze(p));
		}
	}

	@Test
	public void stopsWhereTheFirstStageBegins() throws Exception {
		ProgramDB p = boot(TWO_STAGES, 1, new MessageLog());
		assertEquals("1", EmuState.get(p, "EMUSTATE.Boot.Stages"));
		assertEquals("stopped where stage 1 begins, as asked", EmuState.get(p, "EMUSTATE.Boot.Stop"));
		assertEquals("disk-boot", EmuState.get(p, EmuState.SOURCE));
		assertEquals("entry", p.getSymbolTable().getPrimarySymbol(at(p, 0x2000)).getName());
		assertNotNull(stageNote(p, 0x2000));
		assertEquals((byte) 0xA9, p.getMemory().getByte(at(p, 0x2000)));
		assertEquals("sector 6 is not read yet", false,
			p.getMemory().getBlock(at(p, 0x3000)).isInitialized());
	}

	@Test
	public void theSecondStageKeepsTheFirst() throws Exception {
		ProgramDB p = boot(TWO_STAGES, 2, new MessageLog());
		assertEquals("2", EmuState.get(p, "EMUSTATE.Boot.Stages"));
		assertEquals("stage 2: code read from the disk, at $3000 (2 sectors read so far)",
			EmuState.get(p, "EMUSTATE.Boot.Stage02"));
		assertEquals("entry", p.getSymbolTable().getPrimarySymbol(at(p, 0x3000)).getName());
		assertEquals("boot_stage_1",
			p.getSymbolTable().getPrimarySymbol(at(p, 0x2000)).getName());
		assertNotNull(p.getFunctionManager().getFunctionAt(at(p, 0x2000)));
		assertEquals((byte) 0x4C, p.getMemory().getByte(at(p, 0x3000)));
	}

	/** grm-1.11.31: the disk is booted with the ROM, which also says which machine it is. */
	@Test
	public void bootsWithTheOsRomGiven() throws Exception {
		// LDA $E45F / CMP #$4C / BNE *: go on only when the OS is there.
		byte[] disk = AtariBootRunTest.disk(
			"ad5fe4c94cd0fe" + AtariBootRunTest.READ_5_TO_2000 + "4c0020", "4c0020", "");
		Path rom = Files.createTempFile("os", ".rom");
		try {
			Files.write(rom, AtariOsRomTest.rom(AtariOsRom.OLD_SIZE));
			osRom = rom.toString();
			ProgramDB p = boot(disk, 1, new MessageLog());
			assertEquals("entry", p.getSymbolTable().getPrimarySymbol(at(p, 0x2000)).getName());
			assertEquals(rom.getFileName().toString(), EmuState.get(p, "EMUSTATE.Boot.OsRom"));
			assertEquals((byte) 0x4C, p.getMemory().getByte(at(p, 0xE45F)));
			assertTrue(p.getOptions(Program.PROGRAM_INFO)
					.getString(AtariProgramLoader.MACHINE_EVIDENCE_PROPERTY, "")
					.startsWith("Atari 400/800: "));
			Files.write(rom, new byte[100]);
			LoadSpec spec = loader.findSupportedLoadSpecs(provider(disk)).iterator().next();
			assertTrue(loader.validateOptions(provider(disk), spec, options(disk, spec, 1), null)
					.contains("must be 10240 bytes"));
		}
		finally {
			osRom = "";
			Files.delete(rom);
		}
	}

	/** More stages than there are: the last one, and the run's own reason. */
	@Test
	public void zeroOrTooManyGivesTheLastStage() throws Exception {
		for (int stages : new int[] { 0, 9 }) {
			ProgramDB p = boot(TWO_STAGES, stages, new MessageLog());
			assertEquals("2", EmuState.get(p, "EMUSTATE.Boot.Stages"));
			String stop = EmuState.get(p, "EMUSTATE.Boot.Stop");
			assertTrue(stop, stop.startsWith("still running after"));
		}
	}

	/** The second stage replaced the first at $2000. */
	@Test
	public void anOverwrittenStageIsOnlyABookmark() throws Exception {
		// $2000: JMP $2010; there: copy a loader to $4000 that reads sector 6 over $2000.
		String loader = "a9068d0a03a9208d05032053e44c0020";
		String copy = "a200" + "bd3020" + "9d0040" + "e8" + "10f7" + "4c0040";
		ProgramDB p = boot(AtariBootRunTest.disk(AtariBootRunTest.READ_5_TO_2000 + "4c0020",
			copy + "ea".repeat(0x30 - copy.length() / 2) + loader, "a9114c0020"), 0, new MessageLog());
		assertEquals("3", EmuState.get(p, "EMUSTATE.Boot.Stages"));
		assertEquals("entry", p.getSymbolTable().getPrimarySymbol(at(p, 0x2000)).getName());
		assertTrue(EmuState.get(p, "EMUSTATE.Boot.Stage02").contains("written by the program, at $4000"));
		assertNotNull(stageNote(p, 0x4000));
		assertEquals((byte) 0x11, p.getMemory().getByte(at(p, 0x2001)));
	}

	/** Headless imports never call validateOptions, so both say it. */
	@Test
	public void saysWhyThereIsNothingToImport() throws Exception {
		byte[] disk = AtariBootRunTest.disk("4c0607", "", "");
		LoadSpec spec = loader.findSupportedLoadSpecs(provider(disk)).iterator().next();
		String asked = loader.validateOptions(provider(disk), spec, options(disk, spec, 0), null);
		assertTrue(asked, asked.contains("start nothing that they read"));
		assertNull(loader.validateOptions(provider(TWO_STAGES), spec, options(TWO_STAGES, spec, 1),
			null));
		assertTrue(loader.validateOptions(provider(TWO_STAGES), spec, options(TWO_STAGES, spec, -1),
			null).contains("must not be negative"));
		try {
			boot(disk, 0, new MessageLog());
			fail("expected the import to be refused");
		}
		catch (IOException e) {
			assertEquals(asked, e.getMessage());
		}
	}
}
