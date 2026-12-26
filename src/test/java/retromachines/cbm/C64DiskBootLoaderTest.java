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

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.util.List;

import org.junit.Assume;
import org.junit.Test;

import ghidra.app.util.Option;
import ghidra.app.util.bin.ByteArrayProvider;
import ghidra.app.util.importer.MessageLog;
import ghidra.app.util.opinion.LoadSpec;
import ghidra.app.util.opinion.Loaded;
import ghidra.app.util.opinion.Loader.ImporterSettings;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Program;
import ghidra.util.task.TaskMonitor;

import retromachines.support.AbstractBundledLanguageTest;

/**
 * {@link C64DiskBootLoader} (bead grm-5c93.5). The imports need the user's ROMs and disks, as in
 * {@link C64BootRunTest}, and skip without them.
 */
public class C64DiskBootLoaderTest extends AbstractBundledLanguageTest {

	private final C64DiskBootLoader loader = new C64DiskBootLoader();

	/** A formatted disk with an empty directory. */
	private static byte[] emptyDisk() {
		byte[] d = new byte[D64Image.SIZE_35];
		int bam = 17 * 21 * 256;
		d[bam] = 18;
		d[bam + 1] = 1;
		d[bam + 2] = 0x41;
		d[bam + 256 + 1] = (byte) 0xFF;
		return d;
	}

	private static byte[] realDisk(String name) throws IOException {
		String dirs = System.getenv("GRM_C64_ROM_DIR");
		Assume.assumeTrue("GRM_C64_ROM_DIR unset", dirs != null && !dirs.isBlank());
		for (String d : dirs.split(";")) {
			File f = new File(d.strip(), name);
			if (f.isFile()) {
				return Files.readAllBytes(f.toPath());
			}
		}
		Assume.assumeTrue(name + " not found", false);
		return null;
	}

	private static String rom(String variable) {
		String path = System.getenv(variable);
		Assume.assumeTrue(variable + " unset", path != null && !path.isBlank());
		return path;
	}

	private List<Option> options(byte[] disk, LoadSpec spec) {
		return loader.getDefaultOptions(new ByteArrayProvider("x.d64", disk), spec, null, false,
			false);
	}

	private LoadSpec spec(byte[] disk) throws IOException {
		return loader.findSupportedLoadSpecs(new ByteArrayProvider("x.d64", disk)).iterator().next();
	}

	private List<Loaded<Program>> load(byte[] disk, LoadSpec spec, List<Option> options,
			MessageLog log) throws Exception {
		return loader.loadProgram(new ImporterSettings(new ByteArrayProvider("x.d64", disk),
			"x.d64", null, null, false, spec, options, this, log, TaskMonitor.DUMMY));
	}

	private List<Loaded<Program>> boot(byte[] disk, int stages, MessageLog log) throws Exception {
		LoadSpec spec = spec(disk);
		List<Option> options = options(disk, spec);
		for (Option o : options) {
			switch (o.getName()) {
				case C64DiskBootLoader.STAGES_OPTION -> o.setValue(stages);
				case "KERNAL ROM path" -> o.setValue(rom("GRM_C64_KERNAL"));
				case "BASIC ROM path" -> o.setValue(rom("GRM_C64_BASIC"));
				default -> {
					// keep the default
				}
			}
		}
		assertNull(loader.validateOptions(new ByteArrayProvider("x.d64", disk), spec, options, null));
		return load(disk, spec, options, log);
	}

	private void release(List<Loaded<Program>> loaded) {
		loaded.forEach(Loaded::close);
	}

	private static Address at(Program p, int addr) {
		return p.getAddressFactory().getDefaultAddressSpace().getAddress(addr);
	}

	private static boolean isStage(Program p, int addr) {
		return p.getBookmarkManager()
				.getBookmark(at(p, addr), "Note", C64DiskBootLoader.STAGE_CATEGORY) != null;
	}

	@Test
	public void acceptsDiskImagesOnly() throws Exception {
		assertNotNull(spec(emptyDisk()));
		assertTrue(loader.findSupportedLoadSpecs(
			new ByteArrayProvider("a.bin", new byte[D64Image.SIZE_35])).isEmpty());
		assertTrue(loader.findSupportedLoadSpecs(
			new ByteArrayProvider("a.prg", new byte[] { 1, 8, 0 })).isEmpty());
	}

	/** Headless imports never call validateOptions, so the import itself has to say it too. */
	@Test
	public void withoutRomsItSaysWhichOptionsToSet() throws Exception {
		byte[] disk = emptyDisk();
		LoadSpec spec = spec(disk);
		List<Option> options = options(disk, spec);
		String asked = loader.validateOptions(new ByteArrayProvider("x.d64", disk), spec, options,
			null);
		assertTrue(asked, asked.contains("KERNAL ROM path"));
		try {
			release(load(disk, spec, options, new MessageLog()));
			fail("expected the import to be refused");
		}
		catch (IOException e) {
			assertTrue(e.getMessage(), e.getMessage().contains("KERNAL ROM path"));
		}
	}

	/** A run that ends by itself names the other way to boot the disk. */
	@Test
	public void aRunThatStopsItselfPointsToVice() throws Exception {
		MessageLog log = new MessageLog();
		release(boot(emptyDisk(), 0, log));
		assertTrue(log.toString(), log.toString().contains("boot the disk in the VICE emulator"));
	}

	/** Mail Order Monsters: the boot image is entered at $3FE3, and the drive got its own Program. */
	@Test
	public void bootsToTheStageAskedForAndAddsTheDrive() throws Exception {
		MessageLog log = new MessageLog();
		List<Loaded<Program>> loaded = boot(realDisk("mailmons.d64"), 8, log);
		try {
			assertEquals(log.toString(), 2, loaded.size());
			assertFalse("it stopped where it was told to", log.toString().contains("VICE"));
			Program c64 = loaded.get(0).getDomainObject(this);
			Program drive = loaded.get(1).getDomainObject(this);
			try {
				assertEquals("disk-boot", EmuState.get(c64, EmuState.SOURCE));
				assertEquals("8", EmuState.get(c64, "EMUSTATE.Boot.Stages"));
				assertEquals("$3FE3", EmuState.get(c64, EmuState.CPU_PC));
				assertNull("no cycle count", EmuState.get(c64, EmuState.CPU_CLK));
				assertEquals(List.of(8), EmuState.driveUnits(c64));
				assertTrue(isStage(c64, 0x3FE3));
				assertTrue(isStage(c64, 0xC000));
				assertNotNull(c64.getFunctionManager().getFunctionAt(at(c64, 0x3FE3)));
				assertTrue(c64.getListing().getComment(CommentType.PLATE, at(c64, 0x3FE3))
						.contains("stage 8"));

				assertEquals("8", EmuState.get(drive, "EMUSTATE.Unit"));
				assertEquals("$0735", EmuState.get(drive, EmuState.driveKey(8, "PC")));
				assertNull("the drive did not run", EmuState.get(drive, EmuState.driveKey(8, "A")));
				assertEquals("entry", drive.getSymbolTable().getPrimarySymbol(at(drive, 0x735))
						.getName());
				assertTrue(isStage(drive, 0x735));
			}
			finally {
				c64.release(this);
				drive.release(this);
			}
		}
		finally {
			release(loaded);
		}
	}

	/** A LOAD returns into the middle of its caller: bookmarked, but no function is made there. */
	@Test
	public void thePlaceAfterALoadIsNotAFunction() throws Exception {
		MessageLog log = new MessageLog();
		List<Loaded<Program>> loaded = boot(realDisk("acs-1.d64"), 7, log);
		try {
			Program c64 = loaded.get(0).getDomainObject(this);
			try {
				assertTrue(isStage(c64, 0x11CA));
				assertTrue(isStage(c64, 0x880));
				assertNotNull(c64.getFunctionManager().getFunctionAt(at(c64, 0x880)));
				assertFalse(c64.getSymbolTable().getSymbols(at(c64, 0x11CA))[0].getName()
						.startsWith("boot_stage"));
			}
			finally {
				c64.release(this);
			}
		}
		finally {
			release(loaded);
		}
	}
}
