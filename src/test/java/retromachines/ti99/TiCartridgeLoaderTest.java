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
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import ghidra.app.util.Option;
import ghidra.app.util.bin.ByteArrayProvider;
import ghidra.app.util.bin.ByteProvider;
import ghidra.app.util.bin.FileByteProvider;
import ghidra.app.util.importer.MessageLog;
import ghidra.app.util.opinion.LoadSpec;
import ghidra.app.util.opinion.Loaded;
import ghidra.app.util.opinion.Loader.ImporterSettings;
import ghidra.formats.gfilesystem.FileSystemService;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.listing.Program;
import ghidra.util.task.TaskMonitor;

import retromachines.atari8.AtariProgramLoader;
import retromachines.support.AbstractBundledLanguageTest;

/** The TI-99/4A cartridge loader (bead grm-1.12.5), on made-up ROMs. */
public class TiCartridgeLoaderTest extends AbstractBundledLanguageTest {

	@Rule
	public TemporaryFolder tmp = new TemporaryFolder();

	private static byte[] rom(int size, Object... parts) {
		byte[] b = new byte[size];
		for (int i = 0; i < parts.length; i += 2) {
			byte[] data = HexFormat.of().parseHex(((String) parts[i + 1]).replace(" ", ""));
			System.arraycopy(data, 0, b, (Integer) parts[i] - 0x6000, data.length);
		}
		return b;
	}

	private static String hex(String s) {
		return HexFormat.of().formatHex(s.getBytes(StandardCharsets.US_ASCII));
	}

	/** One program named {@code name} (six letters) at >6100. */
	private static byte[] headered(int size, String name) {
		return rom(size, 0x6000, "aa010100 0000 6010 0000 0000 0000", 0x6010, "0000 6100 06" + hex(name),
			0x6100, "02e0 8300 10ff");
	}

	private static byte[] table() {
		return rom(0x2000, 0x6010, "6100 6120 0000", 0x6100, "04c1 045b", 0x6120, "0581 045b");
	}

	private static byte[] grom() {
		return rom(0x1800, 0x6000, "aa010100 0000 6010 0000 0000 0000", 0x6010, "0000 6030 04" + hex("GROM"),
			0x6030, "0600 200f");
	}

	private static byte[] zip(Map<String, byte[]> members) throws IOException {
		ByteArrayOutputStream out = new ByteArrayOutputStream();
		try (ZipOutputStream z = new ZipOutputStream(out)) {
			for (var e : members.entrySet()) {
				z.putNextEntry(new ZipEntry(e.getKey()));
				z.write(e.getValue());
			}
		}
		return out.toByteArray();
	}

	private static byte[] rpk(String board, String extra, Map<String, byte[]> roms) throws IOException {
		StringBuilder resources = new StringBuilder();
		StringBuilder sockets = new StringBuilder();
		Map<String, byte[]> members = new TreeMap<>();
		roms.forEach((socket, bytes) -> {
			resources.append("<rom id=\"").append(socket).append("\" file=\"").append(socket).append(".bin\"")
					.append(extra).append("/>");
			sockets.append("<socket id=\"").append(socket).append("\" uses=\"").append(socket).append("\"/>");
			members.put(socket + ".bin", bytes);
		});
		members.put("layout.xml", ("<romset><resources>" + resources + "</resources><configuration><pcb type=\"" +
			board + "\">" + sockets + "</pcb></configuration></romset>").getBytes(StandardCharsets.UTF_8));
		return zip(members);
	}

	private File write(String name, byte[] bytes) throws IOException {
		File f = new File(tmp.getRoot(), name);
		Files.write(f.toPath(), bytes);
		return f;
	}

	private static ByteProvider provider(File f) {
		return assertDoesNotThrow(() -> new FileByteProvider(f,
			FileSystemService.getInstance().getLocalFSRL(f), java.nio.file.AccessMode.READ));
	}

	private interface Body<T> {
		T run() throws IOException;
	}

	private static <T> T assertDoesNotThrow(Body<T> body) {
		try {
			return body.run();
		}
		catch (IOException e) {
			throw new AssertionError(e);
		}
	}

	private ProgramDB load(ByteProvider p, MessageLog log, String page) throws Exception {
		ProgramDB program = newBuilder("Test", Tms9900LanguageTest.LANGUAGE_ID).getProgram();
		List<Option> options = new ArrayList<>();
		if (page != null) {
			options.add(Option.newString(TiCartridgeLoader.PAGE_OPTION_NAME).value(page).build());
		}
		ImporterSettings settings = new ImporterSettings(p, "t", null, null, false, null, options,
			new Object(), log, TaskMonitor.DUMMY);
		inTxCommitOnSuccess(program, "load", () -> new TiCartridgeLoader().load(program, settings));
		return program;
	}

	private String refused(ByteProvider p, String page) {
		return assertThrows(IOException.class, () -> load(p, new MessageLog(), page)).getMessage();
	}

	/** null when not offered, else whether it is preferred. */
	private static Boolean offered(ByteProvider p) throws IOException {
		var specs = new TiCartridgeLoader().findSupportedLoadSpecs(p);
		assertTrue(specs.size() <= 1);
		return specs.stream().map(LoadSpec::isPreferred).findFirst().orElse(null);
	}

	private static String info(Program p, String key) {
		return p.getOptions(Program.PROGRAM_INFO).getString(key, "");
	}

	private static String function(Program p, String space, long at) {
		var f = p.getAddressFactory();
		var s = space == null ? f.getDefaultAddressSpace() : f.getAddressSpace(space);
		var function = p.getFunctionManager().getFunctionAt(s.getAddress(at));
		return function == null ? null : function.getName();
	}

	@Test
	public void listsAreReadAndBadOnesIgnored() {
		TiCartridge c = TiCartridge.parse(rom(0x2000,
			0x6000, "aa010200 6020 6010 1234 0000 6020",
			0x6010, "6030 6101 05" + hex("A & B"),
			0x6020, "0000 6200",
			0x6030, "0000 6180 03" + hex("TWO"),
			0x6100, "02e0 8300", 0x6180, "0460 6100"));
		assertNull(c.problem());
		assertEquals(List.of("program \"A & B\" >6100", "program \"TWO\" >6180"),
			c.programs().stream().map(TiCartridge.Entry::describe).toList());
		assertEquals(List.of("A_B", "TWO"), c.programs().stream().map(TiCartridge.Entry::label).toList());
		assertEquals(List.of("power-up >6200", "interrupt >6200"),
			c.routines().stream().map(TiCartridge.Entry::describe).toList());
		assertTrue(c.table().isEmpty());
		assertTrue(c.certain());
	}

	@Test
	public void aListThatLoopsIsBad() {
		TiCartridge c = TiCartridge.parse(rom(0x2000, 0x6000, "aa010100 0000 6010",
			0x6010, "6010 6100 01 41", 0x6100, "02e0 8300"));
		assertTrue(c.problem(), c.problem().contains("its program list"));
	}

	@Test
	public void aGromIsNotTakenForRom() {
		byte[] g = Arrays.copyOf(grom(), 0x2000);
		TiCartridge c = TiCartridge.parse(g);
		assertNull(c.problem());
		assertEquals(1, c.programs().size());
		assertFalse(c.certain());
		assertEquals(List.of("GROM"), TiCartridge.gromPrograms(g));
		byte[] two = Arrays.copyOf(g, 0x3800);
		byte[] second = rom(0x1800, 0x6000, "aa010100 0000 8010", 0x6010, "0000 8030 03" + hex("TWO"));
		System.arraycopy(second, 0, two, 0x2000, 0x1800);
		assertEquals(List.of("GROM", "TWO"), TiCartridge.gromPrograms(two));
	}

	@Test
	public void theTableEndsWhereTheCodeBegins() {
		// The third word is the first instruction, and would be an address in the ROM.
		TiCartridge c = TiCartridge.parse(rom(0x2000, 0x6010, "6014 6100 6120", 0x6100, "04c1", 0x6120, "04c1"));
		assertEquals(List.of("XML >70 >6014", "XML >71 >6100"),
			c.table().stream().map(TiCartridge.Entry::describe).toList());
		assertTrue(TiCartridge.parse(new byte[0x2000]).table().isEmpty());
	}

	/** The odd address runs the end of the name first: >5200 is an instruction without effect here. */
	@Test
	public void anOddStartInsideTheName() {
		TiCartridge c = TiCartridge.parse(rom(0x2000, 0x6000, "aa010000 0000 6010",
			0x6010, "0000 6017 02 4152 00 0460 6ba2"));
		assertEquals(0x6016, c.programs().get(0).start());
		assertTrue(c.certain());
	}

	@Test
	public void workspaceVector() {
		TiCartridge c = TiCartridge.parse(rom(0x2000, 0x6000, "5502 8308 6006 c800 8328 1000 1000 0460 6068"));
		assertEquals(List.of("start >6006"), c.table().stream().map(TiCartridge.Entry::describe).toList());
		assertTrue(TiCartridge.parse(rom(0x2000, 0x6000, "5502 9000 6006 c800")).table().isEmpty());
	}

	/** Words that are and are not instructions, by the opcode table of the TMS9900 data manual. */
	@Test
	public void instructionWords() {
		for (int w : new int[] { 0x0200, 0x028F, 0x02A3, 0x02E0, 0x0300, 0x0340, 0x03E0, 0x0400, 0x077F,
			0x0800, 0x0BFF, 0x1000, 0xFFFF }) {
			assertTrue(Integer.toHexString(w), TiCartridge.isInstruction(w));
		}
		for (int w : new int[] { 0, 0x01FF, 0x0210, 0x02E1, 0x0301, 0x0780, 0x07FF, 0x0C00, 0x0FFF }) {
			assertFalse(Integer.toHexString(w), TiCartridge.isInstruction(w));
		}
	}

	@Test
	public void sizes() {
		for (long n : new long[] { 0x1000, 0x2000, 0x6000, 0x80000 }) {
			assertTrue(TiCartridge.plausibleSize(n));
		}
		for (long n : new long[] { 0, 0x1FFF, 0x3000, 0x82000 }) {
			assertFalse(TiCartridge.plausibleSize(n));
		}
	}

	@Test
	public void namesOfDumps() {
		assertEquals('c', TiCartridgeFiles.letter("PARSECC.BIN"));
		assertEquals('g', TiCartridgeFiles.letter("Parsec (1982).g"));
		assertEquals(0, TiCartridgeFiles.letter("parsec.bin.zip"));
		assertEquals(0, TiCartridgeFiles.letter("c"));
		assertEquals("parsec", TiCartridgeFiles.title("PARSECC.BIN"));
		assertEquals("parsec (1982)", TiCartridgeFiles.title("Parsec (1982)(Part 1 of 2).c"));
		assertEquals(TiCartridgeFiles.title("X (File 2 of 3)(TI).d"), TiCartridgeFiles.title("X(TI).c"));
	}

	@Test
	public void partnersInNeighbouringZips() throws Exception {
		byte[] g = grom();
		File c = write("Game(Part 1 of 2).zip", zip(Map.of("Game(Part 1 of 2).c", table())));
		write("Game(Part 2 of 2).zip", zip(Map.of("sub/Game(Part 2 of 2).g", g)));
		write("Game Two.zip", zip(Map.of("Game Two.d", table())));
		write("Broken.zip", new byte[10]);
		var found = TiCartridgeFiles.find(c, "Game(Part 1 of 2).c", 'g');
		assertNotNull(found);
		assertArrayEquals(g, found.bytes());
		assertEquals("Game(Part 2 of 2).zip/Game(Part 2 of 2).g", found.where());
		assertNull(TiCartridgeFiles.find(c, "Game(Part 1 of 2).c", 'd'));
	}

	@Test
	public void whatIsOffered() throws Exception {
		assertEquals(true, offered(new ByteArrayProvider("x.bin", headered(0x2000, "PARSEC"))));
		assertEquals(true, offered(new ByteArrayProvider("dig.bin", headered(0x2000, "PARSEC"))));
		assertNull("TiGromLoader's", offered(new ByteArrayProvider("x.g", Arrays.copyOf(grom(), 0x2000))));
		assertEquals(false, offered(new ByteArrayProvider("x.bin", Arrays.copyOf(grom(), 0x2000))));
		assertEquals(false, offered(new ByteArrayProvider("x.c", table())));
		assertEquals(false, offered(new ByteArrayProvider("x.bin", table())));
		assertNull(offered(new ByteArrayProvider("x.dat", table())));
		assertNull(offered(new ByteArrayProvider("x.c", "int main(void);".getBytes(StandardCharsets.US_ASCII))));
		assertNull(offered(new ByteArrayProvider("x.zip", zip(Map.of("a", new byte[1])))));
		File c = write("gamec.bin", table());
		assertEquals(false, offered(provider(c)));
		write("gameg.bin", grom());
		assertEquals(true, offered(provider(c)));
	}

	/** Alpiner's last bytes look like the header of an Atari cartridge. */
	@Test
	public void comesBeforeTheAtariLoader() throws Exception {
		byte[] rom = table();
		rom[0x1FFE] = 0x05;
		rom[0x1FFF] = (byte) 0xB7;
		File c = write("game.c", rom);
		write("game.g", grom());
		assertEquals(true, offered(provider(c)));
		var atari = new AtariProgramLoader();
		assertTrue(atari.findSupportedLoadSpecs(provider(c)).stream().anyMatch(LoadSpec::isPreferred));
		assertTrue(new TiCartridgeLoader().compareTo(atari) < 0);
	}

	@Test
	public void secondPageAndGromAreFound() throws Exception {
		File c = write("game.c", table());
		File d = write("game.d", headered(0x2000, "PAGE_1"));
		write("game.g", grom());
		MessageLog log = new MessageLog();
		ProgramDB p = load(provider(c), log, "");
		assertEquals("XML_70", function(p, null, 0x6100));
		assertEquals("XML_71", function(p, null, 0x6120));
		assertEquals("PAGE_1", function(p, "CART_PAGE_B1", 0x6100));
		assertEquals("game.g, 6144 bytes, programs \"GROM\"", info(p, TiCartridgeLoader.GROM_PROPERTY));
		assertTrue(log.toString(), log.toString().contains("a Program of its own: game.g"));

		ProgramDB alone = load(provider(c), new MessageLog(), "none");
		assertNull(alone.getAddressFactory().getAddressSpace("CART_PAGE_B1"));

		MessageLog second = new MessageLog();
		load(provider(d), second, null);
		assertTrue(second.toString(), second.toString().contains("import game.c"));
	}

	/** The ROM's Program and the GROM's; the second has the ROM as data, so XML finds its table. */
	@Test
	public void aCartridgeWithGromGivesTwoPrograms() throws Exception {
		File c = write("game.c", table());
		write("game.g", grom());
		TiCartridgeLoader loader = new TiCartridgeLoader();
		ByteProvider p = provider(c);
		Object consumer = new Object();
		List<Loaded<Program>> both = loader.loadProgram(new ImporterSettings(p, "game.c", null, null, false,
			loader.findSupportedLoadSpecs(p).iterator().next(), List.of(), consumer, new MessageLog(),
			TaskMonitor.DUMMY));
		assertEquals(2, both.size());
		assertEquals("game.c (GROM)", both.get(1).getName());
		Program grom = both.get(1).getDomainObject(this);
		try {
			assertEquals("GPL:BE:16:retro", grom.getLanguageID().toString());
			assertEquals("GROM", function(grom, null, 0x6030));
			assertEquals("ACCEPT_TONE", function(grom, null, 0x0034));
			assertNull("the CPU's code is not decoded here", function(grom, "cpu", 0x0D80));
			var cpu = grom.getAddressFactory().getAddressSpace("cpu");
			assertEquals(0x6100, grom.getMemory().getShort(cpu.getAddress(0x6010)));
			assertEquals("FADD", grom.getSymbolTable().getPrimarySymbol(cpu.getAddress(0x0D80)).getName());
			assertEquals("VIDEO_RAM", grom.getMemory()
					.getBlock(grom.getAddressFactory().getAddressSpace("vram").getAddress(0)).getName());
		}
		finally {
			grom.release(this);
			both.forEach(Loaded::close);
		}
	}

	@Test
	public void aGromAloneIsForItsOwnLoader() throws Exception {
		TiGromLoader loader = new TiGromLoader();
		ByteProvider pack = new ByteArrayProvider("a.rpk", rpk("standard", "", Map.of("grom_socket", grom())));
		assertEquals(1, loader.findSupportedLoadSpecs(pack).size());
		assertNull(offered(pack));
		assertEquals(1, loader.findSupportedLoadSpecs(new ByteArrayProvider("x.g", grom())).size());
		assertTrue(loader.findSupportedLoadSpecs(new ByteArrayProvider("dig.bin", headered(0x2000, "PARSEC")))
				.isEmpty());
		assertTrue(loader.findSupportedLoadSpecs(new ByteArrayProvider("x.c", table())).isEmpty());
	}

	/**
	 * A GROM that starts two routines through >8300: one that it copies there with its address before it,
	 * and one at >A000, whose address it stores. A third copy, of text, is not started (grm-1.12.29).
	 */
	private static byte[] gromWithCode() {
		return rom(0x1800, 0x6000, "aa010100 0000 6010 0000 0000 0000", 0x6010, "0000 6030 04" + hex("CODE"),
			0x6030, "31 000a 00 6080 0ff0 bf00a000 31 0010 8f1d00 6090 0ff0 31 0006 8f1e00 60a0 0b",
			0x6080, "8302 04c0 045b", 0x6090, "04c1 045b");
	}

	private static void assertCode(Program p) throws Exception {
		assertEquals("xml_8302", function(p, "GROM_CODE_6080", 0x8302));
		assertEquals("xml_A000", function(p, null, 0xA000));
		var base = p.getAddressFactory().getDefaultAddressSpace();
		assertEquals(0x04C1, p.getMemory().getShort(base.getAddress(0xA000)));
		assertEquals("GROM_CODE_6090", p.getMemory().getBlock(base.getAddress(0xA00F)).getName());
		assertFalse(p.getMemory().getBlock(base.getAddress(0xA010)).isInitialized());
		assertFalse(p.getMemory().getBlock(base.getAddress(0xA100)).isInitialized());
		assertFalse(p.getMemory().getBlock(base.getAddress(0x8302)).isInitialized());
	}

	@Test
	public void machineCodeInAGrom() throws Exception {
		ByteProvider alone = provider(write("alone.g", gromWithCode()));
		ByteProvider pair = provider(write("pair.c", table()));
		write("pair.g", gromWithCode());
		TiGromLoader gromLoader = new TiGromLoader();
		TiCartridgeLoader romLoader = new TiCartridgeLoader();
		List<Loaded<Program>> a = gromLoader.loadProgram(new ImporterSettings(alone, "alone.g", null, null,
			false, gromLoader.findSupportedLoadSpecs(alone).iterator().next(), List.of(), new Object(),
			new MessageLog(), TaskMonitor.DUMMY));
		List<Loaded<Program>> b = romLoader.loadProgram(new ImporterSettings(pair, "pair.c", null, null, false,
			romLoader.findSupportedLoadSpecs(pair).iterator().next(), List.of(), new Object(),
			new MessageLog(), TaskMonitor.DUMMY));
		Program code = a.get(1).getDomainObject(this);
		Program cartridge = b.get(0).getDomainObject(this);
		try {
			assertEquals("alone.g (machine code)", a.get(1).getName());
			assertCode(code);
			assertEquals(2, b.size());
			assertCode(cartridge);
		}
		finally {
			code.release(this);
			cartridge.release(this);
			a.forEach(Loaded::close);
			b.forEach(Loaded::close);
		}
	}

	/** A name that nobody can type begins with >80; such a program name is no name. */
	@Test
	public void hiddenSubprogramNames() {
		String entry = "0000 6030 04 80" + hex("V2V");
		assertEquals(0x6030, TiGrom.entries(rom(0x1800, 0x6000, "aa010100 0000 0000 0000 6010", 0x6010, entry))
				.get(0)
				.start());
		assertTrue(TiGrom.entries(rom(0x1800, 0x6000, "aa010100 0000 6010 0000 0000", 0x6010, entry)).isEmpty());
	}

	@Test
	public void xmlNumbersPickATableAndAnEntry() {
		assertEquals(0x6010, TiGrom.xmlCell(0x70));
		assertEquals(0x603E, TiGrom.xmlCell(0x87));
		assertEquals(0x8300, TiGrom.xmlCell(0xF0));
	}

	@Test
	public void theChosenSecondPageWins() throws Exception {
		File c = write("game.c", table());
		write("game.d", headered(0x2000, "WRONG1"));
		File other = write("other.bin", headered(0x2000, "RIGHT1"));
		assertEquals("RIGHT1",
			function(load(provider(c), new MessageLog(), other.getPath()), "CART_PAGE_B1", 0x6100));
		String gone = refused(provider(c), new File(tmp.getRoot(), "gone").getPath());
		assertTrue(gone, gone.contains("there is no file"));
		String odd = refused(provider(c), write("odd.bin", new byte[100]).getPath());
		assertTrue(odd, odd.contains("both files must be 4K or 8K"));
	}

	@Test
	public void allPagesOfALargeRom() throws Exception {
		byte[] rom = Arrays.copyOf(headered(0x2000, "PAGE_0"), 0x6000);
		System.arraycopy(headered(0x2000, "PAGE_2"), 0, rom, 0x4000, 0x2000);
		ProgramDB p = load(new ByteArrayProvider("big.bin", rom), new MessageLog(), null);
		assertEquals("PAGE_0", function(p, null, 0x6100));
		assertNull(function(p, "CART_PAGE_B1", 0x6100));
		assertEquals("PAGE_2", function(p, "CART_PAGE_B2", 0x6100));
		assertFalse(p.getMemory().getBlock("CART_PAGE_B2").isWrite());
	}

	@Test
	public void aFourKRomLeavesTheRestEmpty() throws Exception {
		ProgramDB p = load(new ByteArrayProvider("x.bin", headered(0x1000, "SMALL1")), new MessageLog(), null);
		assertEquals("SMALL1", function(p, null, 0x6100));
		var rest = p.getMemory().getBlock(p.getAddressFactory().getDefaultAddressSpace().getAddress(0x7000));
		assertFalse(rest.isInitialized());
	}

	@Test
	public void badFilesAreRefused() {
		String size = refused(new ByteArrayProvider("x.c", new byte[0x1FFF]), null);
		assertTrue(size, size.contains("8191 bytes is not the size of a cartridge ROM"));
		String grom = refused(new ByteArrayProvider("x.g", grom()), null);
		assertTrue(grom, grom.contains("This is a GROM"));
	}

	@Test
	public void packages() throws Exception {
		MessageLog log = new MessageLog();
		ProgramDB p = load(new ByteArrayProvider("a.rpk", rpk("paged", " sha1=\"00\"",
			Map.of("rom_socket", table(), "rom2_socket", headered(0x2000, "PAGE_1"), "grom_socket", grom()))),
			log, null);
		assertEquals("XML_70", function(p, null, 0x6100));
		assertEquals("PAGE_1", function(p, "CART_PAGE_B1", 0x6100));
		assertTrue(info(p, TiCartridgeLoader.GROM_PROPERTY).contains("\"GROM\""));
		assertTrue(log.toString(), log.toString().contains("does not have the SHA-1"));

		String only = refused(new ByteArrayProvider("a.rpk", rpk("standard", "", Map.of("grom_socket", grom()))),
			null);
		assertTrue(only, only.contains("only GROM"));
		String board = refused(new ByteArrayProvider("a.rpk", rpk("mbx", "", Map.of("rom_socket", table()))),
			null);
		assertTrue(board, board.contains("\"mbx\""));
		String other = refused(new ByteArrayProvider("a.rpk", zip(Map.of("x", new byte[1]))), null);
		assertTrue(other, other.contains("no layout.xml"));
	}

	/** 4K stays at >6000 and two 4K halves change places at >7000. */
	@Test
	public void twelveKBoard() throws Exception {
		byte[] rom = new byte[0x3000];
		for (int i = 0; i < 3; i++) {
			Arrays.fill(rom, i * 0x1000, (i + 1) * 0x1000, (byte) (i + 1));
		}
		TiRpk p = TiRpk.parse(rpk("paged12k", "", Map.of("rom_socket", rom)));
		assertNull(p.problem());
		assertEquals(0x4000, p.rom().length);
		assertEquals(List.of(1, 2, 1, 3), List.of((int) p.rom()[0], (int) p.rom()[0x1000],
			(int) p.rom()[0x2000], (int) p.rom()[0x3000]));
	}

	/** An external entity in layout.xml is an error, not a file that is read. */
	@Test
	public void layoutReadsNoOtherFiles() throws Exception {
		File secret = write("secret.txt", "paged".getBytes(StandardCharsets.US_ASCII));
		String xml = "<!DOCTYPE r [<!ENTITY e SYSTEM \"" + secret.toURI() + "\">]><romset>&e;</romset>";
		TiRpk p = TiRpk.parse(zip(Map.of("layout.xml", xml.getBytes(StandardCharsets.UTF_8))));
		assertNotNull(p.problem());
		assertFalse(p.problem(), p.problem().contains("paged"));
	}

	/** Extended BASIC: both 8K halves start with the same 4K, so only the other 4K is an overlay. */
	@Test
	public void theHalfThatBothPagesHaveIsNotSwitched() throws Exception {
		byte[] image = Arrays.copyOf(headered(0x2000, "HALVES"), 0x4000);
		System.arraycopy(image, 0, image, 0x2000, 0x1000);
		image[0x1100] = 0x04;
		image[0x3100] = 0x05;
		Program p = load(new ByteArrayProvider("x.bin", image), new MessageLog(), null);
		var page = p.getMemory().getBlock("CART_PAGE_B1");
		assertEquals(0x7000, page.getStart().getOffset());
		assertEquals(0x1000, page.getSize());
		assertEquals(0x05, page.getByte(page.getStart().add(0x100)));
		assertEquals(0x04, p.getMemory().getByte(p.getMemory().getBlock("CART_PAGE").getStart().add(0x100)));
		assertEquals(TiPages.MAP_12K, TiPages.of(p).mapPath());
		assertEquals("HALVES", function(p, null, 0x6100));
	}
}
