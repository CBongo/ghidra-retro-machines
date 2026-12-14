package retromachines;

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
import ghidra.program.database.ProgramBuilder;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.util.task.TaskMonitor;

/**
 * Loads the compiled Apple IIe and IIc maps (bead grm-1.10.3) through the test-only
 * {@code loadMap()} seam (written before AppleProgramLoader, grm-1.10.4, whose headless goldens
 * now cover the same ground end to end): the block list, the
 * {@code $C0xx} labels, empty ROM slots, and a synthetic file proving a slot's {@code accepts:}
 * picks the image out of a larger dump. The owner's ROM files are never read.
 */
public class AppleDescriptorLoadTest extends AbstractBundledLanguageTest {

	private static final String OPTION = "ROM ROM path";

	@Rule
	public TemporaryFolder tmp = new TemporaryFolder();

	private static final class AppleLoader extends C64PrgLoader {
		private final JsonObject map;

		AppleLoader(JsonObject map) {
			this.map = map;
		}

		@Override
		JsonObject loadMap() {
			return map;
		}
	}

	private static JsonObject map(String id) throws IOException {
		File f = new File(System.getProperty(MODULE_DIR_PROPERTY), "data/machines/" + id + ".map");
		return JsonParser.parseString(
			Files.readString(f.toPath(), StandardCharsets.UTF_8)).getAsJsonObject();
	}

	private ProgramDB load(String id, String language, File rom, MessageLog log)
			throws Exception {
		return load(id, language, rom, log, new byte[] { 0x01, 0x08 });
	}

	private ProgramDB load(String id, String language, File rom, MessageLog log, byte[] prg)
			throws Exception {
		ProgramBuilder builder = newBuilder("Test", language);
		ProgramDB program = builder.getProgram();
		List<Option> options = new ArrayList<>();
		if (rom != null) {
			options.add(new RomFileOption(OPTION, rom.getPath(), "-loader-romRom", "tip"));
		}
		ImporterSettings settings = new ImporterSettings(
			new ByteArrayProvider("t.prg", prg), "t.prg", null, null, false, null,
			options, new Object(), log, TaskMonitor.DUMMY);
		inTxCommitOnSuccess(program, "load", () -> {
			new AppleLoader(map(id)).load(program, settings);
		});
		return program;
	}

	private static String range(MemoryBlock b) {
		return b.getName() + (b.getStart().getAddressSpace().isOverlaySpace() ? "*" : "") +
			String.format(" %04X-%04X", b.getStart().getOffset(), b.getEnd().getOffset());
	}

	private static List<String> blocks(Program p) {
		List<String> out = new ArrayList<>();
		for (MemoryBlock b : p.getMemory().getBlocks()) {
			out.add(range(b));
		}
		return out;
	}

	private static void assertHas(List<String> blocks, String... expected) {
		for (String e : expected) {
			assertTrue(e + " in " + blocks, blocks.contains(e));
		}
	}

	private static String labelAt(Program p, long addr) {
		Address a = p.getAddressFactory().getDefaultAddressSpace().getAddress(addr);
		var sym = p.getSymbolTable().getPrimarySymbol(a);
		assertNotNull(String.format("label at %04X", addr), sym);
		return sym.getName();
	}

	private static String commentAt(Program p, long addr) {
		Address a = p.getAddressFactory().getDefaultAddressSpace().getAddress(addr);
		return p.getListing().getComment(
			ghidra.program.model.listing.CommentType.PLATE, a) + "|" +
			p.getListing().getComment(ghidra.program.model.listing.CommentType.EOL, a) + "|" +
			p.getListing().getComment(ghidra.program.model.listing.CommentType.REPEATABLE, a);
	}

	/**
	 * grm-1.10.4: a window with {@code select:} rows has several RAM occupants over one range, which
	 * the placement planner used to reject as an overlap. Bytes now land in the occupant the
	 * matching row names for write at {@code initial_state} (main RAM at reset).
	 */
	@Test
	public void programBytesLandInTheWriteOccupantAtInitialState() throws Exception {
		MessageLog log = new MessageLog();
		// A CBM-style PRG: load address $0801, then four bytes.
		ProgramDB program = load("apple2e", "6502:LE:16:nmos", null, log,
			new byte[] { 0x01, 0x08, (byte) 0xA9, 0x00, 0x60, 0x00 });
		Memory mem = program.getMemory();
		Address a = program.getAddressFactory().getDefaultAddressSpace().getAddress(0x0801);
		MemoryBlock b = mem.getBlock(a);
		assertNotNull(b);
		assertTrue(b.getName() + " is initialized", b.isInitialized());
		assertFalse(b.getStart().getAddressSpace().isOverlaySpace());
		assertEquals((byte) 0xA9, mem.getByte(a));
		// The auxiliary occupant of the same window carries no program bytes.
		assertFalse(mem.getBlock("RAM_0800_AUX").isInitialized());
	}

	@Test
	public void appleIIeWithoutRomHasBlocksLabelsAndEmptySlots() throws Exception {
		MessageLog log = new MessageLog();
		ProgramDB program = load("apple2e", "6502:LE:16:nmos", null, log);
		List<String> blocks = blocks(program);
		// Home occupants in the base space; every other occupant is an overlay (*).
		assertHas(blocks, "ZP_MAIN 0000-01FF", "ZP_AUX* 0000-01FF",
			"TEXT1_MAIN 0400-07FF", "TEXT1_AUX* 0400-07FF",
			"HIRES1_MAIN 2000-3FFF", "RAM_4000_MAIN 4000-BFFF", "RAM_4000_AUX* 4000-BFFF",
			"IO_PAGE C000-C0FF",
			"SLOTS_CX_LO C100-C2FF", "INT_CX_LO* C100-C2FF", "INT_C3 C300-C3FF",
			"SLOT_C3* C300-C3FF", "SLOTS_CX_HI C400-C7FF", "INT_CX_HI* C400-C7FF",
			"SLOT_C8 C800-CFFF", "INT_C8* C800-CFFF",
			"ROM_D000 D000-DFFF", "LC1_AUX* D000-DFFF", "LC2_MAIN* D000-DFFF",
			"ROM_E000 E000-FFFF", "LC_E_MAIN* E000-FFFF", "LC_E_AUX* E000-FFFF");
		for (String name : List.of("ROM_D000", "ROM_E000", "INT_CX_LO", "INT_C3", "INT_CX_HI",
			"INT_C8")) {
			assertFalse(name + " uninitialized", program.getMemory().getBlock(name).isInitialized());
		}
		// $C000 reads the keyboard and writes CLR80STORE: one label, both meanings in its comment.
		assertEquals("KBD", labelAt(program, 0xC000));
		String c000 = commentAt(program, 0xC000);
		assertTrue(c000, c000.contains("READ: keyboard") && c000.contains("CLR80STORE"));
		assertEquals("SPKR", labelAt(program, 0xC030));
		assertEquals("HIRES", labelAt(program, 0xC057));
		assertEquals("LC_B2_RAM_RW", labelAt(program, 0xC083));
		assertEquals("SETINTCXROM", labelAt(program, 0xC007));
	}

	/**
	 * grm-1.10.10: the generated 6502bench sets. Monitor entry points are kind: entry, so COUT is
	 * a named function even though the ROM slot is empty; the zero-page and Applesoft sets are off
	 * by default; the hand-written page-3 and MLI names are not duplicated by the generated sets.
	 */
	@Test
	public void generatedAppleSymbolSetsApplyWithAnEmptyRomSlot() throws Exception {
		for (String id : List.of("apple2e", "apple2e-enhanced", "apple2c")) {
			MessageLog log = new MessageLog();
			String lang = id.equals("apple2e") ? "6502:LE:16:nmos" : "6502:LE:16:65c02";
			ProgramDB program = load(id, lang, null, log);
			assertEquals(id, "MON_COUT", labelAt(program, 0xFDED));
			assertEquals(id, "MON_HOME", labelAt(program, 0xFC58));
			Address cout = program.getAddressFactory().getDefaultAddressSpace().getAddress(0xFDED);
			assertNotNull(id + " COUT function",
				program.getFunctionManager().getFunctionAt(cout));
			assertEquals(id, "P8_DEVADR01", labelAt(program, 0xBF10));
			assertEquals(id, "MLI", labelAt(program, 0xBF00));
			assertEquals(id, "DOS_FM", labelAt(program, 0x03D6));
			assertEquals(id, "SPKR", labelAt(program, 0xC030));
			// grm-1.10.33: Disk II slot-6 soft switches (SourceGen base $C080 + $60).
			assertEquals(id, "IWM_PH0_OFF_S6", labelAt(program, 0xC0E0));
			assertEquals(id, "IWM_MOTOR_ON_S6", labelAt(program, 0xC0E9));
			assertEquals(id, "IWM_Q7_ON_S6", labelAt(program, 0xC0EF));
			// Default off: Monitor zero page ($24 MON_CH), Applesoft routines ($DD7B).
			var space = program.getAddressFactory().getDefaultAddressSpace();
			assertEquals(id, null, program.getSymbolTable().getPrimarySymbol(space.getAddress(0x24)));
			assertEquals(id, null,
				program.getSymbolTable().getPrimarySymbol(space.getAddress(0xDD7B)));
		}
	}

	@Test
	public void appleIIeAcceptsPicksTheTailOfALargerDump() throws Exception {
		for (int size : new int[] { 0x4000, 0x5000, 0x8000 }) {
			byte[] file = new byte[size];
			int tail = size - 0x4000;
			for (int i = 0; i < 0x4000; i++) {
				file[tail + i] = (byte) (i * 7 + (i >> 8) * 13 + 1);
			}
			// Junk before the image must not be loaded.
			for (int i = 0; i < tail; i++) {
				file[i] = (byte) 0xA0;
			}
			File rom = tmp.newFile("iie" + size + ".bin");
			Files.write(rom.toPath(), file);
			MessageLog log = new MessageLog();
			ProgramDB program = load("apple2e", "6502:LE:16:nmos", rom, log);
			assertSlice(program, "ROM_E000", file, tail + 0x2000, log);
			assertSlice(program, "ROM_D000", file, tail + 0x1000, log);
			assertSlice(program, "INT_CX_LO", file, tail + 0x0100, log);
			assertSlice(program, "INT_C8", file, tail + 0x0800, log);
			MemoryBlock e = program.getMemory().getBlock("ROM_E000");
			// RESET vector bytes come from the image's own $FFFC.
			byte[] vec = new byte[2];
			e.getBytes(e.getStart().add(0x1FFC), vec);
			assertEquals(file[tail + 0x3FFC], vec[0]);
			assertEquals(file[tail + 0x3FFD], vec[1]);
		}
	}

	@Test
	public void appleIIeRejectsAnUnacceptedSize() throws Exception {
		File rom = tmp.newFile("bad.bin");
		Files.write(rom.toPath(), new byte[0x4800]);
		MessageLog log = new MessageLog();
		ProgramDB program = load("apple2e", "6502:LE:16:nmos", rom, log);
		assertFalse(program.getMemory().getBlock("ROM_E000").isInitialized());
		assertTrue(log.toString(), log.toString().contains("expected 16384 (or 20480 or 32768)"));
	}

	@Test
	public void appleIIEnhancedLoadsTheSameBlocks() throws Exception {
		MessageLog log = new MessageLog();
		ProgramDB program = load("apple2e-enhanced", "6502:LE:16:65c02", null, log);
		assertHas(blocks(program), "ROM_E000 E000-FFFF", "INT_C3 C300-C3FF");
	}

	@Test
	public void appleIIcWithoutRomHasFixedCxRomAndBankOverlay() throws Exception {
		MessageLog log = new MessageLog();
		ProgramDB program = load("apple2c", "6502:LE:16:65c02", null, log);
		List<String> blocks = blocks(program);
		assertHas(blocks, "ROM_CX_B0 C100-CFFF", "ROM_CX_B1* C100-CFFF", "IO_PAGE C000-C0FF",
			"ROM_D000 D000-DFFF", "ROM_E000 E000-FFFF");
		assertTrue(blocks.toString(), blocks.stream().noneMatch(b -> b.startsWith("SLOT")));
		assertFalse(program.getMemory().getBlock("ROM_CX_B1").isInitialized());
		assertEquals("ROMBANK", labelAt(program, 0xC028));
	}

	@Test
	public void appleIIcSlotTakesThe32KTwoBankDump() throws Exception {
		byte[] file = new byte[0x8000];
		for (int i = 0; i < file.length; i++) {
			file[i] = (byte) (i * 5 + (i >> 8) * 11 + 3);
		}
		File rom = tmp.newFile("iic.bin");
		Files.write(rom.toPath(), file);
		MessageLog log = new MessageLog();
		ProgramDB program = load("apple2c", "6502:LE:16:65c02", rom, log);
		assertSlice(program, "ROM_CX_B0", file, 0x0100, log);
		assertSlice(program, "ROM_D000", file, 0x1000, log);
		assertSlice(program, "ROM_E000", file, 0x2000, log);
		assertSlice(program, "ROM_CX_B1", file, 0x4100, log);
	}

	@Test
	public void appleIIcRejectsA16KDump() throws Exception {
		File rom = tmp.newFile("iic16.bin");
		Files.write(rom.toPath(), new byte[0x4000]);
		MessageLog log = new MessageLog();
		ProgramDB program = load("apple2c", "6502:LE:16:65c02", rom, log);
		assertFalse(program.getMemory().getBlock("ROM_E000").isInitialized());
		assertTrue(log.toString(), log.toString().contains("expected 32768"));
	}

	private static void assertSlice(ProgramDB program, String block, byte[] file, int offset,
			MessageLog log) throws Exception {
		MemoryBlock b = program.getMemory().getBlock(block);
		assertNotNull(block, b);
		assertTrue(block + " initialized; log: " + log, b.isInitialized());
		int len = (int) b.getSize();
		byte[] got = new byte[len];
		b.getBytes(b.getStart(), got);
		for (int i = 0; i < len; i++) {
			assertEquals(block + " byte " + i, file[offset + i], got[i]);
		}
	}
}
