package retromachines.atari8;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.List;

import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import ghidra.app.util.Option;
import ghidra.app.util.bin.ByteArrayProvider;
import ghidra.app.util.importer.MessageLog;
import ghidra.app.util.opinion.Loader.ImporterSettings;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeComponent;
import ghidra.program.model.data.Enum;
import ghidra.program.model.data.Structure;
import ghidra.program.model.data.Union;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.util.task.TaskMonitor;

import retromachines.cbm.C64PrgLoader;
import retromachines.dispatch.SelectRows;
import retromachines.support.AbstractBundledLanguageTest;
import retromachines.support.RomFileOption;

/**
 * Loads the compiled Atari 8-bit maps (bead grm-1.11.2) through the {@code loadMap()} seam, before
 * an Atari loader exists (grm-1.11.3): blocks, typed I/O, vector labels, and ROM slots filled from
 * synthetic files. No Atari ROM is read.
 */
public class Atari8DescriptorLoadTest extends AbstractBundledLanguageTest {

	private static final List<String> MACHINES = List.of("atari800", "atarixl", "atari130xe", "atarixl-cart128");

	@Rule
	public TemporaryFolder tmp = new TemporaryFolder();

	private static final class AtariLoader extends C64PrgLoader {
		private final JsonObject map;
		private final String id;

		AtariLoader(String id) throws IOException {
			this.id = id;
			File f =
				new File(System.getProperty(MODULE_DIR_PROPERTY), "data/machines/" + id + ".map");
			this.map = JsonParser.parseString(
				Files.readString(f.toPath(), StandardCharsets.UTF_8)).getAsJsonObject();
		}

		@Override
		protected JsonObject loadMap() {
			return map;
		}

		@Override
		protected String getMapPath() {
			return "machines/" + id + ".map";
		}
	}

	/** The occupant {@code window} reads in {@code state}; "!" marks one whose writes are lost. */
	private static String reads(JsonObject map, String window, int state) {
		for (var w : map.getAsJsonArray("windows")) {
			if (w.getAsJsonObject().get("name").getAsString().equals(window)) {
				SelectRows.Row row = SelectRows.resolve(SelectRows.parse(w.getAsJsonObject()), state);
				return row.read() + ("none".equals(row.write()) ? "!" : "");
			}
		}
		throw new AssertionError("no window " + window);
	}

	private static Option osRom(File f) {
		return new RomFileOption("OS ROM path", f.getPath(), "-loader-osRom", "tip");
	}

	private static Option basicRom(File f) {
		return new RomFileOption("BASIC ROM path", f.getPath(), "-loader-basicRom", "tip");
	}

	private ProgramDB load(String id, MessageLog log, byte[] prg, Option... roms)
			throws Exception {
		ProgramDB program = newBuilder("Test", "6502:LE:16:nmos").getProgram();
		ImporterSettings settings = new ImporterSettings(new ByteArrayProvider("t.prg", prg),
			"t.prg", null, null, false, null, new ArrayList<>(List.of(roms)), new Object(), log,
			TaskMonitor.DUMMY);
		inTxCommitOnSuccess(program, "load", () -> new AtariLoader(id).load(program, settings));
		return program;
	}

	/** A program with no bytes, loaded at $2000. */
	private ProgramDB loadEmpty(String id, MessageLog log, Option... roms) throws Exception {
		return load(id, log, new byte[] { 0x00, 0x20 }, roms);
	}

	private File romFile(int size) throws IOException {
		File f = tmp.newFile();
		Files.write(f.toPath(), pattern(size));
		return f;
	}

	/** Bytes that differ between any two offsets a slice could confuse. */
	private static byte[] pattern(int size) {
		byte[] b = new byte[size];
		for (int i = 0; i < size; i++) {
			b[i] = (byte) (i * 7 + (i >> 8) * 13 + 1);
		}
		return b;
	}

	private static List<String> blocks(Program p) {
		List<String> out = new ArrayList<>();
		for (MemoryBlock b : p.getMemory().getBlocks()) {
			out.add(b.getName() + (b.getStart().getAddressSpace().isOverlaySpace() ? "*" : "") +
				String.format(" %04X-%04X", b.getStart().getOffset(), b.getEnd().getOffset()));
		}
		return out;
	}

	private static void assertHas(List<String> blocks, String... expected) {
		for (String e : expected) {
			assertTrue(e + " in " + blocks, blocks.contains(e));
		}
	}

	private static Address at(Program p, long addr) {
		return p.getAddressFactory().getDefaultAddressSpace().getAddress(addr);
	}

	private static void assertSlice(Program program, String block, int fileSize, int offset,
			MessageLog log) throws Exception {
		MemoryBlock b = program.getMemory().getBlock(block);
		assertNotNull(block, b);
		assertTrue(block + " initialized; log: " + log, b.isInitialized());
		byte[] file = pattern(fileSize);
		byte[] got = new byte[(int) b.getSize()];
		b.getBytes(b.getStart(), got);
		for (int i = 0; i < got.length; i++) {
			assertEquals(block + " byte " + i, file[offset + i], got[i]);
		}
	}

	private static void assertEmpty(Program program, String... blocks) {
		for (String name : blocks) {
			MemoryBlock b = program.getMemory().getBlock(name);
			assertNotNull(name, b);
			assertFalse(name + " has no bytes", b.isInitialized());
		}
	}

	private static DataType typeAt(Program p, long addr) {
		Data d = p.getListing().getDefinedDataAt(at(p, addr));
		assertNotNull(String.format("data at %04X", addr), d);
		return d.getDataType();
	}

	private static String fieldAt(DataType struct, int offset) {
		DataTypeComponent c = ((Structure) struct).getComponentAt(offset);
		assertNotNull(struct.getName() + " field at " + offset, c);
		return c.getFieldName();
	}

	private static DataType member(DataType union, String name) {
		for (DataTypeComponent c : ((Union) union).getDefinedComponents()) {
			if (name.equals(c.getFieldName())) {
				return c.getDataType();
			}
		}
		throw new AssertionError(union.getName() + " has no member " + name);
	}

	@Test
	public void atari800HasFixedOsAndACartridgeOverlay() throws Exception {
		MessageLog log = new MessageLog();
		ProgramDB program = loadEmpty("atari800", log);
		List<String> blocks = blocks(program);
		assertHas(blocks, "RAM_MAIN 0700-7FFF", "RAM_8000 8000-9FFF", "CART_8000* 8000-9FFF",
			"RAM_A000 A000-BFFF", "CART_A000* A000-BFFF", "EXP_C000 C000-CFFF",
			"GTIA D000-D0FF", "POKEY D200-D2FF", "PIA D300-D3FF", "ANTIC D400-D4FF",
			"CCTL D500-D5FF", "OS D800-FFFF");
		// Nothing on this machine switches the OS or exposes a self-test.
		assertTrue(blocks.toString(), blocks.stream().noneMatch(
			b -> b.startsWith("RAM_C000") || b.startsWith("RAM_D800") || b.startsWith("SELF")));
		assertEmpty(program, "OS", "CART_A000", "CART_8000");
	}

	private static String labelAt(Program p, long addr) {
		var symbol = p.getSymbolTable().getPrimarySymbol(at(p, addr));
		return symbol == null ? null : symbol.getName();
	}

	/** grm-1.11.7: the shared sets on every machine, and only its own OS's labels beside them. */
	@Test
	public void eachMachineGetsTheLabelsOfItsOwnOs() throws Exception {
		for (String id : List.of("atari800", "atarixl", "atari130xe", "atarixl-cart128")) {
			boolean old = id.equals("atari800");
			ProgramDB program = loadEmpty(id, new MessageLog());
			assertEquals(id, "SIOV", labelAt(program, 0xE459));
			assertNotNull(id + ": a function with no ROM given",
				program.getFunctionManager().getFunctionAt(at(program, 0xE459)));
			assertEquals(id, "FADD", labelAt(program, 0xDA66));
			assertEquals(id, "SDLSTL", labelAt(program, 0x0230));
			assertEquals(id, "PTRIG6", labelAt(program, 0x0282));
			assertEquals(id, "VDSLST", labelAt(program, 0x0200));
			assertEquals(id, old ? "VCTABL" : "PUPDIV", labelAt(program, 0xE480));
			assertEquals(id, old ? "LINBUF" : "PDVMSK", labelAt(program, 0x0247));
			assertEquals(id, old ? null : "HELPFG", labelAt(program, 0x02DC));
			assertEquals(id + ": zero page is off", null, labelAt(program, 0x0012));
			assertEquals(id + ": the control block's type names its fields", null,
				labelAt(program, 0x0302));
		}
	}

	@Test
	public void atariXlHomesTheResetStateAndOverlaysTheRest() throws Exception {
		MessageLog log = new MessageLog();
		ProgramDB program = loadEmpty("atarixl", log);
		List<String> blocks = blocks(program);
		assertHas(blocks, "RAM_MAIN 0700-4FFF", "RAM_5000 5000-57FF", "SELFTEST* 5000-57FF",
			"RAM_5800 5800-7FFF", "RAM_A000 A000-BFFF", "BASIC* A000-BFFF",
			"CART_A000* A000-BFFF", "OS_C000 C000-CFFF", "RAM_C000* C000-CFFF",
			"OS_D800 D800-FFFF", "RAM_D800* D800-FFFF");
		assertEmpty(program, "OS_C000", "OS_D800", "SELFTEST", "BASIC");
	}

	@Test
	public void atari130xeHasFourWholeExtendedBanks() throws Exception {
		MessageLog log = new MessageLog();
		ProgramDB program = loadEmpty("atari130xe", log);
		List<String> blocks = blocks(program);
		assertHas(blocks, "RAM_MAIN 0700-3FFF", "RAM_4000 4000-7FFF", "XRAM_0* 4000-7FFF",
			"XRAM_1* 4000-7FFF", "XRAM_2* 4000-7FFF", "XRAM_3* 4000-7FFF", "BASIC* A000-BFFF",
			"OS_C000 C000-CFFF", "RAM_D800* D800-FFFF");
		assertTrue(blocks.toString(), blocks.stream().noneMatch(b -> b.startsWith("SELF")));
	}

	/** Every machine types the chips; a write name and a read name share most addresses. */
	@Test
	public void hardwarePagesAreTyped() throws Exception {
		for (String id : MACHINES) {
			ProgramDB program = loadEmpty(id, new MessageLog());

			DataType gtia = typeAt(program, 0xD000);
			assertEquals(id, "ATARI_GTIA", gtia.getName());
			assertEquals(id, 0x20, gtia.getLength());
			// grm-1.11.35: the decompiler shows the first member for a read.
			assertEquals(id, "r", ((Union) gtia).getComponent(0).getFieldName());
			assertEquals(id, "HPOSP0", fieldAt(member(gtia, "w"), 0x00));
			assertEquals(id, "M0PF", fieldAt(member(gtia, "r"), 0x00));
			assertEquals(id, "COLBK", fieldAt(member(gtia, "w"), 0x1A));
			assertEquals(id, "TRIG3", fieldAt(member(gtia, "r"), 0x13));

			DataType pokey = typeAt(program, 0xD200);
			assertEquals(id, "ATARI_POKEY", pokey.getName());
			assertEquals(id, 0x10, pokey.getLength());
			assertEquals(id, "IRQEN", fieldAt(member(pokey, "w"), 0x0E));
			assertEquals(id, "RANDOM", fieldAt(member(pokey, "r"), 0x0A));

			DataType antic = typeAt(program, 0xD400);
			assertEquals(id, "ATARI_ANTIC", antic.getName());
			assertEquals(id, 0x10, antic.getLength());
			assertEquals(id, "WSYNC", fieldAt(member(antic, "w"), 0x0A));
			assertEquals(id, "VCOUNT", fieldAt(member(antic, "r"), 0x0B));

			// Port A, port B, then the two control registers: not the order of a PET's PIA.
			DataType pia = typeAt(program, 0xD300);
			assertEquals(id, 4, pia.getLength());
			assertEquals(id, "PORTA", fieldAt(pia, 0));
			assertEquals(id, "PORTB", fieldAt(pia, 1));
			assertEquals(id, "PACTL", fieldAt(pia, 2));
			assertEquals(id, "PBCTL", fieldAt(pia, 3));
			// Port B is a bank register on the XL and XE only.
			boolean flags = ((Structure) pia).getComponentAt(1).getDataType() instanceof Enum;
			assertEquals(id, !id.equals("atari800"), flags);
		}
	}

	@Test
	public void osControlBlocksAndVectorsAreNamed() throws Exception {
		for (String id : MACHINES) {
			ProgramDB program = loadEmpty(id, new MessageLog());
			assertEquals(id, "ATARI_DCB", typeAt(program, 0x0300).getName());
			assertEquals(id, "DBUF", fieldAt(typeAt(program, 0x0300), 4));
			DataType iocbs = typeAt(program, 0x0340);
			assertEquals(id, 0x80, iocbs.getLength());
			assertEquals(id, "IOCB7", fieldAt(iocbs, 0x70));
			DataType iocb = ((Structure) iocbs).getComponentAt(0x70).getDataType();
			assertEquals(id, "ICAX1", fieldAt(iocb, 0x0A));

			String[][] labels = { { "200", "VDSLST" }, { "216", "VIMIRQ" }, { "222", "VVBLKI" },
				{ "2E0", "RUNAD" }, { "2E2", "INITAD" }, { "FFFA", "NMI_VEC" },
				{ "FFFC", "RESET_VEC" }, { "FFFE", "IRQ_VEC" } };
			for (String[] l : labels) {
				var sym = program.getSymbolTable()
						.getPrimarySymbol(at(program, Long.parseLong(l[0], 16)));
				assertNotNull(id + " " + l[1], sym);
				assertEquals(id, l[1], sym.getName());
			}
		}
	}

	/** The low byte of the bank state is the PORTB byte; bits 8 and 9 say a cartridge is present. */
	@Test
	public void portBValuesSelectTheRightBanks() throws Exception {
		String[] windows = { "W5000", "WA000", "WC000", "WD800" };
		Object[][] xl = {
			{ 0xFF, "RAM_5000", "RAM_A000", "OS_C000!", "OS_D800!" },
			{ 0xFD, "RAM_5000", "BASIC!", "OS_C000!", "OS_D800!" },
			{ 0xFE, "RAM_5000", "RAM_A000", "RAM_C000", "RAM_D800" },
			{ 0x7F, "SELFTEST!", "RAM_A000", "OS_C000!", "OS_D800!" },
			// The self-test is part of the OS ROM, so turning that off hides both.
			{ 0x7E, "RAM_5000", "RAM_A000", "RAM_C000", "RAM_D800" },
			{ 0x01, "SELFTEST!", "BASIC!", "OS_C000!", "OS_D800!" },
			// A cartridge at $A000 beats BASIC, on or off.
			{ 0x2FD, "RAM_5000", "CART_A000!", "OS_C000!", "OS_D800!" },
			{ 0x2FF, "RAM_5000", "CART_A000!", "OS_C000!", "OS_D800!" } };
		JsonObject map = new AtariLoader("atarixl").loadMap();
		for (Object[] row : xl) {
			int state = (Integer) row[0];
			for (int i = 0; i < windows.length; i++) {
				assertEquals(String.format("%s at %03X", windows[i], state), row[i + 1],
					reads(map, windows[i], state));
			}
		}
		assertEquals("RAM_8000", reads(map, "W8000", 0x0FF));
		assertEquals("CART_8000!", reads(map, "W8000", 0x1FF));

		// CARTBANK is above the two presence bits and does nothing until a cartridge is there.
		JsonObject cart = new AtariLoader("atarixl-cart128").loadMap();
		assertEquals("RAM_8000", reads(cart, "W8000", 0x4FF));
		for (int bank = 0; bank < 16; bank++) {
			assertEquals("CART_BANK_" + bank + "!", reads(cart, "W8000", 0x3FF | bank << 10));
		}

		JsonObject xe = new AtariLoader("atari130xe").loadMap();
		Object[][] banks = { { 0xFF, "RAM_4000" }, { 0xE3, "XRAM_0" }, { 0xE7, "XRAM_1" },
			{ 0xEB, "XRAM_2" }, { 0xEF, "XRAM_3" },
			// Bit 5 moves ANTIC's view, not the CPU's.
			{ 0xDF, "RAM_4000" }, { 0xF3, "RAM_4000" } };
		for (Object[] row : banks) {
			int state = (Integer) row[0];
			assertEquals(String.format("W4000 at %02X", state), row[1],
				reads(xe, "W4000", state));
		}
		assertEquals(0xFF, xe.getAsJsonObject("banking").get("initial_state").getAsInt());
	}

	@Test
	public void xlOsImageFillsBothHalvesAndTheSelfTest() throws Exception {
		MessageLog log = new MessageLog();
		ProgramDB program =
			loadEmpty("atarixl", log, osRom(romFile(0x4000)), basicRom(romFile(0x2000)));
		assertSlice(program, "OS_C000", 0x4000, 0x0000, log);
		assertSlice(program, "SELFTEST", 0x4000, 0x1000, log);
		assertSlice(program, "OS_D800", 0x4000, 0x1800, log);
		assertSlice(program, "BASIC", 0x2000, 0, log);
		assertEmpty(program, "CART_A000");
	}

	@Test
	public void xeTakesTheSameOsImageWithoutTheSelfTest() throws Exception {
		MessageLog log = new MessageLog();
		ProgramDB program =
			loadEmpty("atari130xe", log, osRom(romFile(0x4000)), basicRom(romFile(0x2000)));
		assertSlice(program, "OS_C000", 0x4000, 0x0000, log);
		assertSlice(program, "OS_D800", 0x4000, 0x1800, log);
		assertSlice(program, "BASIC", 0x2000, 0, log);
	}

	@Test
	public void atari800TakesTheTenKOsAndBasicAsACartridge() throws Exception {
		MessageLog log = new MessageLog();
		ProgramDB program =
			loadEmpty("atari800", log, osRom(romFile(0x2800)), basicRom(romFile(0x2000)));
		assertSlice(program, "OS", 0x2800, 0, log);
		assertSlice(program, "CART_A000", 0x2000, 0, log);
	}

	/** The two OS sizes belong to different machines; neither may be padded or cut to fit. */
	@Test
	public void anOsImageOfTheOtherMachineIsRefused() throws Exception {
		MessageLog xlLog = new MessageLog();
		ProgramDB xl = loadEmpty("atarixl", xlLog, osRom(romFile(0x2800)));
		assertEmpty(xl, "OS_C000", "OS_D800", "SELFTEST");
		assertTrue(xlLog.toString(), xlLog.toString().contains("expected 16384"));

		MessageLog oldLog = new MessageLog();
		ProgramDB old = loadEmpty("atari800", oldLog, osRom(romFile(0x4000)));
		assertEmpty(old, "OS");
		assertTrue(oldLog.toString(), oldLog.toString().contains("expected 10240"));
	}

	@Test
	public void programBytesLandInHomeRam() throws Exception {
		for (String id : MACHINES) {
			// $9FFE-$A001 crosses from one cartridge window into the next.
			ProgramDB program = load(id, new MessageLog(),
				new byte[] { (byte) 0xFE, (byte) 0x9F, 0x11, 0x22, 0x33, 0x44 });
			for (int i = 0; i < 4; i++) {
				assertEquals(id, (byte) (0x11 * (i + 1)),
					program.getMemory().getByte(at(program, 0x9FFE + i)));
			}
			assertEmpty(program, id.equals("atarixl-cart128") ? "CART_BANK_0" : "CART_8000",
				"CART_A000");
		}
	}

	/**
	 * At reset the OS ROM covers $C000 and a write there is lost, so the shared planner has no
	 * target and says so. The Atari loader (grm-1.11.3) has to pick RAM_C000 itself.
	 */
	@Test
	public void bytesUnderTheOsRomHaveNoTargetAtReset() {
		IOException e = assertThrows(IOException.class, () -> load("atarixl", new MessageLog(),
			new byte[] { 0x00, (byte) 0xC0, 0x60 }));
		assertTrue(e.getMessage(), e.getMessage().contains("$C000 has 0"));
	}
}
