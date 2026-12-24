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

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;

import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import ghidra.app.util.Option;
import ghidra.app.util.bin.ByteArrayProvider;
import ghidra.app.util.bin.ByteProvider;
import ghidra.app.util.bin.FileByteProvider;
import ghidra.app.util.importer.MessageLog;
import ghidra.app.util.opinion.LoadSpec;
import ghidra.app.util.opinion.Loader.ImporterSettings;
import ghidra.formats.gfilesystem.FileSystemService;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Program;
import ghidra.util.task.TaskMonitor;

import retromachines.support.AbstractBundledLanguageTest;

/** The TI-99/4A program loader (bead grm-1.12.8), on made-up files. */
public class TiProgramLoaderTest extends AbstractBundledLanguageTest {

	private static final int DIS_FIX = 0;

	@Rule
	public TemporaryFolder tmp = new TemporaryFolder();

	private static byte[] hex(String s) {
		return HexFormat.of().parseHex(s.replace(" ", ""));
	}

	/** Three words, then the code. {@code counted}: the length has the three words in it. */
	private static byte[] image(boolean more, int load, String code, boolean counted) {
		byte[] data = hex(code);
		return hex(String.format("%s %04x %04x %s", more ? "ffff" : "0000", data.length + (counted ? 6 : 0), load,
			code));
	}

	private static byte[] padded(byte[] data) {
		return Arrays.copyOf(data, (data.length + 255) / 256 * 256);
	}

	private static byte[] tifiles(int flags, int recordLength, byte[] data) {
		byte[] sectors = padded(data);
		byte[] file = new byte[128 + sectors.length];
		file[0] = 7;
		System.arraycopy("TIFILES".getBytes(StandardCharsets.US_ASCII), 0, file, 1, 7);
		file[9] = (byte) (sectors.length / 256);
		file[10] = (byte) flags;
		file[12] = (byte) ((flags & TiFile.PROGRAM) != 0 ? data.length : 0);
		file[13] = (byte) recordLength;
		System.arraycopy(sectors, 0, file, 128, sectors.length);
		return file;
	}

	private static byte[] v9t9(String name, int flags, int recordLength, byte[] data) {
		byte[] file = tifiles(flags, recordLength, data);
		byte[] header = Arrays.copyOf(String.format("%-10s", name).getBytes(StandardCharsets.US_ASCII), 128);
		header[12] = file[10];
		header[15] = file[9];
		header[16] = file[12];
		header[17] = file[13];
		System.arraycopy(header, 0, file, 0, 128);
		return file;
	}

	/** Object records as on a disk: three of 80 bytes in a sector. */
	private static byte[] records(String... text) {
		byte[] b = new byte[(text.length + 2) / 3 * 256];
		for (int i = 0; i < text.length; i++) {
			byte[] r = String.format("%-80s", text[i]).getBytes(StandardCharsets.ISO_8859_1);
			System.arraycopy(r, 0, b, i / 3 * 256 + i % 3 * 80, 80);
		}
		return b;
	}

	/** At its own 0: BLWP @VMBW, BLWP @VMBW, BL @OTHER, B @DONE; DONE is a RT; START is defined. */
	private static final String[] OBJECT = {
		"00012DEMO    A0000B0420B0000B0420C0002B06A0B0000B0460C0010B045B7F000F",
		"30006VMBW  3000AOTHER 40000UNUSED50000START 7F000F", ":       99/4 AS" };

	private ByteProvider file(String name, byte[] bytes) throws IOException {
		File f = new File(tmp.getRoot(), name);
		Files.write(f.toPath(), bytes);
		return new FileByteProvider(f, FileSystemService.getInstance().getLocalFSRL(f),
			java.nio.file.AccessMode.READ);
	}

	private ProgramDB load(ByteProvider p, MessageLog log, String base) throws Exception {
		ProgramDB program = newBuilder("Test", Tms9900LanguageTest.LANGUAGE_ID).getProgram();
		List<Option> options = new ArrayList<>();
		if (base != null) {
			options.add(Option.newString(TiProgramLoader.BASE_OPTION_NAME).value(base).build());
		}
		ImporterSettings settings = new ImporterSettings(p, "t", null, null, false, null, options,
			new Object(), log, TaskMonitor.DUMMY);
		inTxCommitOnSuccess(program, "load", () -> new TiProgramLoader().load(program, settings));
		return program;
	}

	private String refused(ByteProvider p, String base) {
		return assertThrows(IOException.class, () -> load(p, new MessageLog(), base)).getMessage();
	}

	/** null when not offered, else whether it is preferred. */
	private static Boolean offered(byte[] bytes) throws IOException {
		return new TiProgramLoader().findSupportedLoadSpecs(new ByteArrayProvider("x", bytes))
				.stream()
				.map(LoadSpec::isPreferred)
				.findFirst()
				.orElse(null);
	}

	private static Address at(Program p, long offset) {
		return p.getAddressFactory().getDefaultAddressSpace().getAddress(offset);
	}

	private static int word(Program p, long offset) throws Exception {
		return p.getMemory().getShort(at(p, offset)) & 0xFFFF;
	}

	private static String function(Program p, long offset) {
		var f = p.getFunctionManager().getFunctionAt(at(p, offset));
		return f == null ? null : f.getName();
	}

	@Test
	public void containersGiveTheType() {
		byte[] data = image(false, 0xA000, "045b", true);
		TiFile t = TiFile.parse(tifiles(TiFile.PROGRAM, 0, data));
		assertEquals("TIFILES", t.container());
		assertTrue(t.isProgram());
		assertArrayEquals(data, t.data()); // without the unused end of the sector
		TiFile v = TiFile.parse(v9t9("GAME", DIS_FIX, 80, records(OBJECT)));
		assertEquals("GAME", v.name());
		assertTrue(v.isFixed80());
		assertEquals("DIS/FIX 80", v.type());
		assertEquals("raw", TiFile.parse(data).container());
		assertTrue(TiFile.parse(Arrays.copyOf(tifiles(TiFile.PROGRAM, 0, data), 130)).problem()
				.contains("the TIFILES header says 8 bytes, and there are 2"));
	}

	@Test
	public void theLengthCountsTheHeaderOrNot() {
		for (boolean counted : new boolean[] { true, false }) {
			TiMemoryImage i = TiMemoryImage.parse(image(true, 0xA000, "02e0 8300 045b", counted));
			assertTrue(i.more());
			assertEquals(0xA000, i.load());
			assertEquals(6, i.data().length);
		}
		assertNull(TiMemoryImage.parse(hex("0001 0008 a000 045b"))); // a flag that is neither
		assertNull(TiMemoryImage.parse(image(false, 0xFFFF, "045b", true))); // past the end of memory
	}

	@Test
	public void whatIsOffered() throws Exception {
		byte[] image = image(false, 0xA000, "0460 a000", true);
		assertEquals(true, offered(image));
		assertEquals(true, offered(tifiles(TiFile.PROGRAM, 0, image)));
		assertEquals(true, offered(records(OBJECT)));
		assertEquals(true, offered(v9t9("OBJ", DIS_FIX, 80, records(OBJECT))));
		assertNull("length", offered(hex("0000 0100 a000 0460 a000")));
		assertNull("no RAM there", offered(image(false, 0x0800, "0460 a000", true)));
		assertNull("BASIC", offered(tifiles(TiFile.PROGRAM, 0, hex("0012 3456 3700 37d7 0000 0000"))));
		assertNull("text", offered(tifiles(TiFile.VARIABLE, 80, "HELLO".getBytes(StandardCharsets.US_ASCII))));
		assertNull("text", offered("0123 is a number, and this is a text".getBytes(StandardCharsets.US_ASCII)));
	}

	@Test
	public void aSplitProgramIsLoadedWhole() throws Exception {
		file("GAMF", image(true, 0xA006, "04c1 0460 a00c", true));
		file("GAMG", image(false, 0x2700, "045b", false));
		MessageLog log = new MessageLog();
		ProgramDB p = load(file("GAME", tifiles(TiFile.PROGRAM, 0, image(true, 0xA000, "0460 a006 0000", true))),
			log, null);
		assertEquals(0x0460, word(p, 0xA000));
		assertEquals(0x04C1, word(p, 0xA006));
		assertEquals(0x045B, word(p, 0x2700));
		assertEquals("start", function(p, 0xA000));
		assertEquals("VSBW", p.getSymbolTable().getPrimarySymbol(at(p, 0x210C)).getName());

		MessageLog later = new MessageLog();
		ProgramDB q = load(file("GAMF", image(true, 0xA006, "04c1 0460 a00c", true)), later, null);
		assertTrue(later.toString(), later.toString().contains("to load all of it, import GAME"));
		assertNull(function(q, 0xA006));
	}

	@Test
	public void aMissingPartIsReported() throws Exception {
		MessageLog log = new MessageLog();
		load(file("GAME1.tfi", image(true, 0xA000, "0460 a006", true)), log, null);
		assertTrue(log.toString(), log.toString().contains("GAME2.tfi, which is not beside this one"));
	}

	private void checkObject(ProgramDB p, int base) throws Exception {
		assertEquals(0x2110, word(p, base + 2)); // both words of the chain
		assertEquals(0x2110, word(p, base + 6));
		assertEquals(0, word(p, base + 10));
		assertEquals(base + 16, word(p, base + 14)); // relocated
		assertEquals("START", function(p, base));
		var missing = p.getRelocationTable().getRelocations(at(p, base + 10));
		assertEquals("OTHER", missing.get(0).getSymbolName());
		assertEquals(1, p.getBookmarkManager().getBookmarkCount("Warning"));
	}

	@Test
	public void objectCodeIsRelocatedAndItsNamesResolved() throws Exception {
		MessageLog log = new MessageLog();
		checkObject(load(new ByteArrayProvider("x", records(OBJECT)), log, null), 0xA000);
		assertTrue(log.toString(), log.toString().contains("defined in other files, and are 0 here: OTHER"));
		assertFalse(log.toString(), log.toString().contains("UNUSED"));
		checkObject(load(new ByteArrayProvider("x", records(OBJECT)), new MessageLog(), ">2800"), 0x2800);
	}

	@Test
	public void objectCodeAsLines() throws Exception {
		byte[] lines = String.join("\r\n", OBJECT).getBytes(StandardCharsets.US_ASCII);
		checkObject(load(new ByteArrayProvider("x", lines), new MessageLog(), null), 0xA000);
	}

	@Test
	public void compressedAbsoluteCodeWithAnEntry() throws Exception {
		String c = "\u0001\0\0DEMO    9\u00a1\0B\u0004[B\u0004[1\u00a1\u00027\0\0F";
		ProgramDB p = load(new ByteArrayProvider("x", records(c, ":")), new MessageLog(), null);
		assertEquals(0x045B, word(p, 0xA100));
		assertEquals("start", function(p, 0xA102));
	}

	@Test
	public void badFilesAreRefused() throws Exception {
		String cut = refused(new ByteArrayProvider("x", records(OBJECT[0])), null);
		assertTrue(cut, cut.contains("no end record"));
		String tag = refused(new ByteArrayProvider("x", records("00012DEMO    A0000B04ZZ", ":")), null);
		assertTrue(tag, tag.contains("no number after tag B in record 1"));
		String odd = refused(new ByteArrayProvider("x", records(OBJECT)), "A001");
		assertTrue(odd, odd.contains("even hexadecimal address"));
		String basic = refused(new ByteArrayProvider("x", tifiles(TiFile.PROGRAM, 0, hex("0012 3456 3700 37d7"))),
			null);
		assertTrue(basic, basic.contains("it may be a BASIC program"));
	}
}
