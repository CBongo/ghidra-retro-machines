package retromachines.cbm;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.List;

import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import ghidra.app.util.Option;
import ghidra.app.util.bin.ByteArrayProvider;
import ghidra.app.util.importer.MessageLog;
import ghidra.app.util.opinion.Loader.ImporterSettings;
import ghidra.program.database.ProgramBuilder;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.util.task.TaskMonitor;

import retromachines.support.AbstractBundledLanguageTest;
import retromachines.support.RomFileOption;
/**
 * Loader-level test for a {@code rom_images} slot with {@code targets:} (bead grm-1.10.25): one
 * supplied file must initialize every target from its own slice. The map is the compiled
 * C64 map, edited to carry one slot feeding a fixed ROM region and two window occupants, two of
 * which overlap; it reaches the loader through the {@code loadMap()} seam of a test-only
 * subclass (see {@link CbmPrgLoaderDegradeTest}). A headless fixture cannot do this: a loader
 * bound to a targets descriptor would have to ship in the extension.
 */
public class CbmRomTargetsLoadTest extends AbstractBundledLanguageTest {

	private static final int SLOT_SIZE = 0x2800;
	private static final String OPTION = "COMBO ROM path";

	@Rule
	public TemporaryFolder tmp = new TemporaryFolder();

	private static final class CraftedMapLoader extends C64PrgLoader {
		private final JsonObject map;

		CraftedMapLoader(JsonObject map) {
			this.map = map;
		}

		@Override
		protected JsonObject loadMap() {
			return map;
		}
	}

	private static JsonObject target(String name, int offset) {
		JsonObject t = new JsonObject();
		t.addProperty("occupant", name);
		t.addProperty("offset", offset);
		return t;
	}

	/** c64.map with OS_WORKSPACE turned into a fixed ROM and one targets slot over it. */
	private static JsonObject craftedMap() throws IOException {
		File f = new File(System.getProperty(MODULE_DIR_PROPERTY), "data/machines/c64.map");
		JsonObject map = JsonParser.parseString(
			Files.readString(f.toPath(), StandardCharsets.UTF_8)).getAsJsonObject();
		for (var re : map.getAsJsonArray("regions")) {
			JsonObject r = re.getAsJsonObject();
			if (r.get("name").getAsString().equals("OS_WORKSPACE")) {
				r.addProperty("kind", "rom");
			}
		}
		JsonArray targets = new JsonArray();
		targets.add(target("BASIC", 0));            // 0x0000-0x1FFF
		targets.add(target("KERNAL", 0x0800));      // 0x0800-0x27FF, overlaps BASIC's tail
		targets.add(target("OS_WORKSPACE", 0x2600)); // 0x2600-0x27FF, overlaps KERNAL's tail
		JsonObject slot = new JsonObject();
		slot.addProperty("size", SLOT_SIZE);
		slot.add("targets", targets);
		JsonObject images = new JsonObject();
		images.add("combo", slot);
		map.add("rom_images", images);
		return map;
	}

	private static int pattern(int i) {
		return (i * 7 + (i >> 8) * 13 + 1) & 0xFF;
	}

	private ProgramDB load(File rom, MessageLog log) throws Exception {
		byte[] prg = { 0x01, 0x08, (byte) 0xEA, (byte) 0xEA };
		ProgramBuilder builder = newBuilder("Test", "6510:LE:16:default");
		ProgramDB program = builder.getProgram();
		List<Option> options = List.of(new RomFileOption(OPTION, rom.getPath(),
			"-loader-comboRom", "tip"));
		ImporterSettings settings = new ImporterSettings(
			new ByteArrayProvider("t.prg", prg), "t.prg", null, null, false, null,
			options, new Object(), log, TaskMonitor.DUMMY);
		inTxCommitOnSuccess(program, "load", () -> {
			new CraftedMapLoader(craftedMap()).load(program, settings);
		});
		return program;
	}

	private static void assertSlice(ProgramDB program, String block, byte[] file, int offset)
			throws Exception {
		MemoryBlock b = program.getMemory().getBlock(block);
		assertNotNull(block + " block", b);
		assertTrue(block + " initialized", b.isInitialized());
		int len = (int) b.getSize();
		byte[] got = new byte[len];
		b.getBytes(b.getStart(), got);
		assertEquals(block + " first byte", file[offset], got[0]);
		assertEquals(block + " last byte", file[offset + len - 1], got[len - 1]);
		for (int i = 0; i < len; i++) {
			assertEquals(block + " byte " + i, file[offset + i], got[i]);
		}
	}

	@Test
	public void everyTargetIsInitializedFromItsSlice() throws Exception {
		byte[] file = new byte[SLOT_SIZE];
		for (int i = 0; i < file.length; i++) {
			file[i] = (byte) pattern(i);
		}
		File rom = tmp.newFile("combo.bin");
		Files.write(rom.toPath(), file);
		MessageLog log = new MessageLog();
		ProgramDB program = load(rom, log);
		assertSlice(program, "BASIC", file, 0);
		assertSlice(program, "KERNAL", file, 0x0800);
		assertSlice(program, "OS_WORKSPACE", file, 0x2600);
		// The file is stored once, not once per target.
		long romCopies = program.getMemory().getAllFileBytes().stream()
			.filter(fb -> fb.getSize() == SLOT_SIZE).count();
		assertEquals(log.toString(), 1, romCopies);
	}

	@Test
	public void wrongSizedFileLeavesEveryTargetUninitialized() throws Exception {
		File rom = tmp.newFile("short.bin");
		Files.write(rom.toPath(), new byte[SLOT_SIZE - 1]);
		MessageLog log = new MessageLog();
		ProgramDB program = load(rom, log);
		for (String name : List.of("BASIC", "KERNAL", "OS_WORKSPACE")) {
			assertTrue(name, !program.getMemory().getBlock(name).isInitialized());
		}
		assertTrue(log.toString(), log.toString().contains("expected " + SLOT_SIZE));
	}
}
