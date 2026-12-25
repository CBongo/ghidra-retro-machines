package retromachines.ti99;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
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
import ghidra.program.model.data.Enum;
import ghidra.program.model.data.FileDataTypeManager;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.util.task.TaskMonitor;

import retromachines.cbm.C64PrgLoader;
import retromachines.support.AbstractBundledLanguageTest;
import retromachines.support.RomFileOption;

/**
 * Loads the compiled TI-99/4A map (bead grm-1.12.4) through the {@code loadMap()} seam, before a TI
 * loader exists (grm-1.12.5): blocks, ports, labels, CRU bit names, and ROM slots filled from
 * synthetic files. No TI ROM is read.
 */
public class Ti994aDescriptorLoadTest extends AbstractBundledLanguageTest {

	@Rule
	public TemporaryFolder tmp = new TemporaryFolder();

	private static File data(String name) {
		return new File(System.getProperty(MODULE_DIR_PROPERTY), "data/machines/" + name);
	}

	/** Borrows the C64 loader's file format: two address bytes, low byte first, then the program. */
	private static final class TiLoader extends C64PrgLoader {
		private final JsonObject map;

		TiLoader() throws IOException {
			map = JsonParser.parseString(Files.readString(data("ti994a.map").toPath(),
				StandardCharsets.UTF_8)).getAsJsonObject();
		}

		@Override
		protected JsonObject loadMap() {
			return map;
		}

		@Override
		protected String getMapPath() {
			return "machines/ti994a.map";
		}
	}

	private ProgramDB load(MessageLog log, byte[] prg, Option... roms) throws Exception {
		ProgramDB program = newBuilder("Test", Tms9900LanguageTest.LANGUAGE_ID).getProgram();
		ImporterSettings settings = new ImporterSettings(new ByteArrayProvider("t.prg", prg),
			"t.prg", null, null, false, null, new ArrayList<>(List.of(roms)), new Object(), log,
			TaskMonitor.DUMMY);
		inTxCommitOnSuccess(program, "load", () -> new TiLoader().load(program, settings));
		return program;
	}

	/** A program with no bytes, at >A000. */
	private ProgramDB loadEmpty(MessageLog log, Option... roms) throws Exception {
		return load(log, new byte[] { 0x00, (byte) 0xA0 }, roms);
	}

	private Option rom(String slot, int size) throws IOException {
		File f = tmp.newFile();
		Files.write(f.toPath(), pattern(size));
		return new RomFileOption(slot.toUpperCase(java.util.Locale.ROOT) + " ROM path", f.getPath(),
			"-loader-" + slot + "Rom", "tip");
	}

	/** Bytes that differ between any two offsets a slice could confuse. */
	private static byte[] pattern(int size) {
		byte[] b = new byte[size];
		for (int i = 0; i < size; i++) {
			b[i] = (byte) (i * 7 + (i >> 8) * 13 + 1);
		}
		return b;
	}

	private static Address at(Program p, long addr) {
		return p.getAddressFactory().getDefaultAddressSpace().getAddress(addr);
	}

	private static String labelAt(Program p, long addr) {
		var symbol = p.getSymbolTable().getPrimarySymbol(at(p, addr));
		return symbol == null ? null : symbol.getName();
	}

	@Test
	public void theMapCoversTheWholeAddressSpaceOnce() throws Exception {
		ProgramDB program = loadEmpty(new MessageLog());
		List<String> blocks = new ArrayList<>();
		long next = 0;
		for (MemoryBlock b : program.getMemory().getBlocks()) {
			assertFalse(b.getName(), b.getStart().getAddressSpace().isOverlaySpace());
			assertEquals(b.getName(), next, b.getStart().getOffset());
			next = b.getEnd().getOffset() + 1;
			blocks.add(String.format("%s %04X %s%s%s%s", b.getName(), b.getStart().getOffset(),
				b.isRead() ? "r" : "", b.isWrite() ? "w" : "", b.isExecute() ? "x" : "",
				b.isVolatile() ? "v" : ""));
			assertFalse(b.getName() + " has no bytes", b.isInitialized());
		}
		assertEquals(0x10000, next);
		assertEquals(List.of("CONSOLE_ROM 0000 rx", "LOW_RAM 2000 rwx", "CARD_ROM 4000 rx",
			"CART_ROM 6000 rx", "SCRATCHPAD_MIRROR 8000 rwx", "SCRATCHPAD 8300 rwx",
			"SOUND_PORT 8400 rwv", "VDP_READ_PORT 8800 rwv", "VDP_WRITE_PORT 8C00 rwv",
			"SPEECH_READ_PORT 9000 rwv", "SPEECH_WRITE_PORT 9400 rwv", "GROM_READ_PORT 9800 rwv",
			"GROM_WRITE_PORT 9C00 rwv", "HIGH_RAM A000 rwx"), blocks);
	}

	@Test
	public void portsVectorsAndConsoleCellsAreNamed() throws Exception {
		ProgramDB program = loadEmpty(new MessageLog());
		Object[][] labels = { { 0x0000, "RESET_WP" }, { 0x0002, "RESET_PC" }, { 0x0006, "INT1_PC" },
			{ 0x0040, "XOP0_WP" }, { 0x0046, "XOP1_PC" }, { 0x0048, "XOP2_WP" },
			{ 0xFFFC, "LOAD_WP" }, { 0xFFFE, "LOAD_PC" }, { 0x8400, "SOUND" }, { 0x8800, "VDPRD" },
			{ 0x8802, "VDPSTA" }, { 0x8C00, "VDPWD" }, { 0x8C02, "VDPWA" }, { 0x9000, "SPCHRD" },
			{ 0x9400, "SPCHWT" }, { 0x9800, "GRMRD" }, { 0x9802, "GRMRA" }, { 0x9C00, "GRMWD" },
			{ 0x9C02, "GRMWA" }, { 0x8374, "KEY_UNIT" }, { 0x8375, "KEY_CODE" },
			{ 0x837C, "GPL_STATUS" }, { 0x83C4, "USER_INT_HOOK" }, { 0x83D4, "VDP_R1_COPY" },
			{ 0x83E0, "GPLWS" }, { 0x000E, "SCAN" }, { 0x0070, "NEXT" }, { 0x0D80, "FADD" }, { 0x12B8, "CFI" },
			{ 0x834A, null } }; // the floating point cells are off
		for (Object[] l : labels) {
			assertEquals(l[1], labelAt(program, (Integer) l[0]));
		}
		// The borrowed loader makes one at the program's own address; a vector is data. The rest is the console's.
		List<Address> functions = new ArrayList<>();
		java.util.stream.StreamSupport.stream(program.getFunctionManager().getFunctions(true).spliterator(), false)
				.filter(f -> f.getEntryPoint().getOffset() >= 0x2000)
				.forEach(f -> functions.add(f.getEntryPoint()));
		assertEquals(List.of(at(program, 0xA000)), functions);
		assertEquals("FADD", program.getFunctionManager().getFunctionAt(at(program, 0x0D80)).getName());
	}

	/** An instruction that names a port shows its label. */
	@Test
	public void codeThatUsesAPortRefersToIt() throws Exception {
		// MOVB R1,@>8C00; RT
		ProgramDB program = load(new MessageLog(), new byte[] { 0x00, (byte) 0xA0, (byte) 0xD8,
			0x01, (byte) 0x8C, 0x00, 0x04, 0x5B });
		inTxCommitOnSuccess(program, "disassemble",
			() -> new ghidra.app.cmd.disassemble.DisassembleCommand(at(program, 0xA000), null, true)
					.applyTo(program));
		var refs = program.getReferenceManager().getReferencesTo(at(program, 0x8C00));
		assertTrue(refs.hasNext());
		var ref = refs.next();
		assertEquals(at(program, 0xA000), ref.getFromAddress());
		assertTrue(ref.getReferenceType().toString(), ref.getReferenceType().isWrite());
	}

	@Test
	public void romSlotsFillTheirRegions() throws Exception {
		MessageLog log = new MessageLog();
		ProgramDB program = loadEmpty(log, rom("console", 0x2000), rom("disk", 0x2000));
		for (String name : List.of("CONSOLE_ROM", "CARD_ROM")) {
			MemoryBlock b = program.getMemory().getBlock(name);
			assertTrue(name + "; log: " + log, b.isInitialized());
			byte[] got = new byte[0x2000];
			b.getBytes(b.getStart(), got);
			org.junit.Assert.assertArrayEquals(name, pattern(0x2000), got);
		}
	}

	/** One half of a console dump, as MAME keeps it, must not be padded to fit. */
	@Test
	public void halfAConsoleRomIsRefused() throws Exception {
		MessageLog log = new MessageLog();
		ProgramDB program = loadEmpty(log, rom("console", 0x1000));
		assertFalse(program.getMemory().getBlock("CONSOLE_ROM").isInitialized());
		assertTrue(log.toString(), log.toString().contains("expected 8192"));
	}

	@Test
	public void cruBitsAreAnEnumByBitNumber() throws Exception {
		FileDataTypeManager gdt = FileDataTypeManager.openFileArchive(data("ti994a.gdt"), false);
		try {
			List<DataType> found = new ArrayList<>();
			gdt.findDataTypes("TI_CRU_BIT", found);
			assertEquals(1, found.size());
			Enum bits = (Enum) found.get(0);
			assertNotNull(bits);
			assertEquals("INT_VDP", bits.getName(2));
			assertEquals("CASSETTE_IN", bits.getName(27));
			// R12 = >1100 turns the disk controller's ROM on.
			assertEquals("DISK_CARD_ROM", bits.getName(0x1100 / 2));
		}
		finally {
			gdt.close();
		}
	}
}
