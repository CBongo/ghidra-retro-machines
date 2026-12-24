package retromachines.atari8;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

import javax.swing.JComboBox;

import org.junit.Test;

import ghidra.app.util.Option;
import ghidra.app.util.bin.ByteArrayProvider;
import ghidra.app.util.importer.MessageLog;
import ghidra.app.util.opinion.LoadSpec;
import ghidra.app.util.opinion.Loader.ImporterSettings;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Bookmark;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.util.task.TaskMonitor;

import retromachines.descriptor.DescriptorHints;
import retromachines.support.AbstractBundledLanguageTest;
import retromachines.support.ChoiceOption;

/** The Atari binary load file loader (bead grm-1.11.3): parsing, load plan, machine and import. */
public class AtariProgramLoaderTest extends AbstractBundledLanguageTest {

	private static final int INITAD = 0x02E2;
	private static final int RUNAD = 0x02E0;

	/** Builds a file: {@code seg(start, bytes...)} pieces after one marker. */
	private static final class Xex {
		private final ByteArrayOutputStream out = new ByteArrayOutputStream();

		Xex() {
			marker();
		}

		Xex marker() {
			return raw(0xFF, 0xFF);
		}

		Xex raw(int... bytes) {
			for (int b : bytes) {
				out.write(b);
			}
			return this;
		}

		Xex seg(int start, int... bytes) {
			int end = start + bytes.length - 1;
			return raw(start & 0xFF, start >> 8, end & 0xFF, end >> 8).raw(bytes);
		}

		Xex vector(int cell, int target) {
			return seg(cell, target & 0xFF, target >> 8);
		}

		byte[] bytes() {
			return out.toByteArray();
		}
	}

	private static AtariLoadPlan plan(byte[] file) {
		AtariBinaryFile f = AtariBinaryFile.parse(file);
		assertNull(f.problem());
		return AtariLoadPlan.of(f.segments(), file);
	}

	private static AtariProgramLoader.Machine machine(Xex x) {
		byte[] file = x.bytes();
		return AtariMachineEvidence.classify(plan(file), file).machine();
	}

	// --- the file ---------------------------------------------------------------------------

	@Test
	public void segmentsAndRepeatedMarkers() {
		byte[] file = new Xex().seg(0x2000, 1, 2, 3).marker().seg(0x3000, 4).bytes();
		AtariBinaryFile f = AtariBinaryFile.parse(file);
		assertNull(f.problem());
		assertNull(f.ignored());
		assertEquals(2, f.segments().size());
		assertEquals(0x2002, f.segments().get(0).end());
		assertEquals(6, f.segments().get(0).offset());
		assertEquals(0x3000, f.segments().get(1).start());
		assertEquals(4, file[f.segments().get(1).offset()]);
	}

	@Test
	public void brokenFilesSayWhere() {
		String truncated = AtariBinaryFile.parse(
			new Xex().seg(0x2000, 1).raw(0x00, 0x30, 0xFF, 0x30, 9, 9).bytes()).problem();
		assertTrue(truncated, truncated.contains("segment 2") && truncated.contains("256 bytes") &&
			truncated.contains("only 2"));
		String reversed = AtariBinaryFile.parse(
			new Xex().raw(0x00, 0x30, 0xFF, 0x2F, 1).bytes()).problem();
		assertTrue(reversed, reversed.contains("$2FFF is below its start $3000"));
		assertTrue(AtariBinaryFile.parse(new Xex().raw(0x00, 0x30).bytes()).problem()
				.contains("ends inside its header"));
		assertNotNull(AtariBinaryFile.parse(new Xex().bytes()).problem());
		// An erased ROM is all $FF.
		assertNotNull(AtariBinaryFile.parse(new Xex().marker().marker().marker().bytes()).problem());
		assertNotNull(AtariBinaryFile.parse(new byte[] { 1, 2, 3 }).problem());
	}

	@Test
	public void trailingPaddingIsIgnoredAndReported() {
		AtariBinaryFile zeros =
			AtariBinaryFile.parse(new Xex().seg(0x2000, 1).raw(new int[100]).bytes());
		assertNull(zeros.problem());
		assertEquals(1, zeros.segments().size());
		assertTrue(zeros.ignored(), zeros.ignored().startsWith("100 byte(s)"));
		AtariBinaryFile stray = AtariBinaryFile.parse(new Xex().seg(0x2000, 1).raw(0x1A).bytes());
		assertNull(stray.problem());
		assertTrue(stray.ignored(), stray.ignored().startsWith("1 byte(s)"));
	}

	// --- the load plan ----------------------------------------------------------------------

	private static short[] memory(int at, int... bytes) {
		short[] m = new short[0x10000];
		java.util.Arrays.fill(m, (short) -1);
		for (int i = 0; i < bytes.length; i++) {
			m[at + i] = (short) bytes[i];
		}
		return m;
	}

	/** Shapes seen on a real DOS disk: a program, and a data file with no run address. */
	@Test
	public void aFileThatStartsWithDataGetsNoGuessedRunAddress() {
		AtariLoadPlan data = plan(new Xex().seg(0xA000, 2, 2, 2, 0, 3, 1, 1, 0).bytes());
		assertEquals(-1, data.run());
		assertFalse(data.runGuessed());
		assertEquals("a RUNAD is believed whatever it points at", 0xA000,
			plan(new Xex().seg(0xA000, 2, 2).vector(RUNAD, 0xA000).bytes()).run());

		// JMP over a data byte; into the OS; a call, whatever follows it.
		assertTrue(AtariMachineEvidence.startsWithCode(
			memory(0x2000, 0x4C, 4, 0x20, 0, 0x60), 0x2000));
		assertTrue(AtariMachineEvidence.startsWithCode(memory(0x2000, 0x4C, 0x59, 0xE4), 0x2000));
		assertTrue(AtariMachineEvidence.startsWithCode(memory(0x2000, 0x20, 0, 0x30, 0), 0x2000));
		// Runs off the end; BRK; ORA (zp,X) then an undocumented opcode.
		assertFalse(AtariMachineEvidence.startsWithCode(memory(0x2000, 0xEA, 0xEA), 0x2000));
		assertFalse(AtariMachineEvidence.startsWithCode(memory(0x2000, 0xEA, 0, 0x60), 0x2000));
		assertFalse(AtariMachineEvidence.startsWithCode(memory(0x2000, 1, 3, 3, 3, 0x60), 0x2000));
	}

	@Test
	public void aVectorIsKnownOnlyWhenOneConstantIsStoredInIt() {
		// LDA #$10 / STA $0A / LDA #$08 / STA $0B / CLC / RTS
		short[] m = memory(0x806, 0xA9, 0x10, 0x85, 0x0A, 0xA9, 0x08, 0x85, 0x0B, 0x18, 0x60);
		assertEquals(0x0810, AtariMachineEvidence.vectorSetTo(m, 0x806, 0x0A));
		assertEquals(-1, AtariMachineEvidence.vectorSetTo(m, 0x806, 0x0C));
		// The high byte comes from memory.
		m[0x80A] = 0xA5;
		assertEquals(-1, AtariMachineEvidence.vectorSetTo(m, 0x806, 0x0A));
		// Two different low bytes.
		short[] two = memory(0x806, 0xA9, 0x10, 0x85, 0x0A, 0x85, 0x0B, 0xA9, 0x11, 0x85, 0x0A, 0x60);
		assertEquals(-1, AtariMachineEvidence.vectorSetTo(two, 0x806, 0x0A));
	}

	@Test
	public void eachInitadWriteIsOneCall() {
		AtariLoadPlan p = plan(new Xex().seg(0x2000, 0x60, 0x60)
				.vector(INITAD, 0x2000)
				.seg(0x3000, 1)
				.vector(INITAD, 0x2001)
				.vector(RUNAD, 0x3000)
				.bytes());
		assertEquals(2, p.inits().size());
		assertEquals(0x2000, p.inits().get(0).address());
		assertEquals(2, p.inits().get(0).after());
		assertEquals(0x2001, p.inits().get(1).address());
		assertEquals(0x3000, p.run());
		assertFalse(p.runGuessed());
		// The rewritten vector is not lost data.
		assertTrue(p.superseded().isEmpty());
	}

	@Test
	public void withoutRunadTheFirstSegmentRunsUnlessThereIsAnInit() {
		AtariLoadPlan plain = plan(new Xex().seg(0x2000, 0x60).seg(0x1000, 1).bytes());
		assertEquals(0x2000, plain.run());
		assertTrue(plain.runGuessed());
		assertEquals(-1,
			plan(new Xex().seg(0x2000, 0x60).vector(INITAD, 0x2000).bytes()).run());
	}

	@Test
	public void oneSegmentCanSetBothVectors() {
		AtariLoadPlan p =
			plan(new Xex().seg(0x2000, 0x60, 0x60).seg(RUNAD, 0x01, 0x20, 0x00, 0x20).bytes());
		assertEquals(0x2001, p.run());
		assertEquals(0x2000, p.inits().get(0).address());
	}

	@Test
	public void aSegmentOverwrittenAfterAnInitIsKeptWhole() {
		AtariLoadPlan p = plan(new Xex().seg(0x2000, 0x60, 2, 3, 4)
				.vector(INITAD, 0x2000)
				.seg(0x2002, 9, 9)
				.vector(RUNAD, 0x2002)
				.bytes());
		assertEquals(1, p.superseded().size());
		AtariLoadPlan.Superseded s = p.superseded().get(0);
		assertTrue(s.whole());
		assertEquals(1, s.segment());
		assertEquals(3, s.by());
		assertEquals(0x2000, s.runs().get(0).start());
		assertEquals(0x2003, s.runs().get(0).end());
		assertEquals(1, p.inits().get(0).inSuperseded());
		// What survives is still resident.
		assertTrue(p.resident().stream().anyMatch(r -> r.start() == 0x2000 && r.end() == 0x2001));
	}

	@Test
	public void aPatchBeforeAnyInitKeepsOnlyTheReplacedBytes() {
		AtariLoadPlan p = plan(new Xex().seg(0x2000, 1, 2, 3, 4, 5).seg(0x2002, 9).bytes());
		AtariLoadPlan.Superseded s = p.superseded().get(0);
		assertFalse(s.whole());
		assertEquals(0x2002, s.runs().get(0).start());
		assertEquals(0x2002, s.runs().get(0).end());
		// Writing the same bytes again replaces nothing.
		assertTrue(plan(new Xex().seg(0x2000, 1, 2, 3).seg(0x2001, 2).bytes()).superseded().isEmpty());
	}

	@Test
	public void hardwarePagesAreRegisterWritesNotMemory() {
		AtariLoadPlan p = plan(new Xex().seg(0xCFFF, new int[0x802]).seg(0xD301, 0xFE).bytes());
		assertEquals(2, p.registerWrites().size());
		assertEquals(0xD000, p.registerWrites().get(0).start());
		assertEquals(0xD7FF, p.registerWrites().get(0).end());
		assertTrue(p.resident().stream().noneMatch(r -> r.end() >= 0xD000 && r.start() <= 0xD7FF));
		assertEquals(2, p.resident().size());
	}

	// --- the machine ------------------------------------------------------------------------

	@Test
	public void onlyAnExtendedBankMovesTheMachineToThe130Xe() {
		assertEquals(AtariProgramLoader.Machine.XL, machine(new Xex().seg(0x2000, 0x60)));
		// LDA #$E3 / STA $D301 at the run address.
		assertEquals(AtariProgramLoader.Machine.XE,
			machine(new Xex().seg(0x2000, 0xA9, 0xE3, 0x8D, 0x01, 0xD3, 0x60)));
		// In an INIT, through X, past a branch and a call.
		assertEquals(AtariProgramLoader.Machine.XE,
			machine(new Xex()
					.seg(0x2000, 0xD0, 0x01, 0x60, 0x20, 0x07, 0x20, 0x60, 0xA2, 0xE7, 0x8E, 0x01, 0xD3,
						0x60)
					.vector(INITAD, 0x2000)));
		// Loaded straight into the port.
		assertEquals(AtariProgramLoader.Machine.XE,
			machine(new Xex().seg(0xD301, 0xEF).seg(0x4000, 0x60)));
		// $FE turns the OS off and $01 turns it on: neither is the 130XE's pattern.
		assertEquals(AtariProgramLoader.Machine.XL,
			machine(new Xex().seg(0x2000, 0xA9, 0xFE, 0x8D, 0x01, 0xD3, 0xA9, 0x01, 0x8D, 0x01, 0xD3,
				0x60)));
	}

	@Test
	public void storesThatAreNotKnownBankSwitchesDoNotCount() {
		// Not reached.
		assertEquals(AtariProgramLoader.Machine.XL,
			machine(new Xex().seg(0x2000, 0x60, 0xA9, 0xE3, 0x8D, 0x01, 0xD3, 0x60)));
		// A loaded from memory after the constant.
		assertEquals(AtariProgramLoader.Machine.XL,
			machine(new Xex().seg(0x2000, 0xA9, 0xE3, 0xA5, 0x80, 0x8D, 0x01, 0xD3, 0x60)));
		// LDA #$38 / STA $D303 selects the direction register first.
		int[] direction = { 0xA9, 0x38, 0x8D, 0x03, 0xD3, 0xA9, 0xE3, 0x8D, 0x01, 0xD3, 0x60 };
		assertEquals(AtariProgramLoader.Machine.XL, machine(new Xex().seg(0x2000, direction)));
		direction[1] = 0x3C;
		assertEquals(AtariProgramLoader.Machine.XE, machine(new Xex().seg(0x2000, direction)));
	}

	// --- claims -----------------------------------------------------------------------------

	private static List<LoadSpec> specs(String name, byte[] file) throws IOException {
		return new ArrayList<>(
			new AtariProgramLoader().findSupportedLoadSpecs(new ByteArrayProvider(name, file)));
	}

	@Test
	public void claims() throws Exception {
		byte[] good = new Xex().seg(0x2000, 0x60).bytes();
		assertTrue(specs("GAME", good).get(0).isPreferred());
		assertEquals("6502:LE:16:nmos",
			specs("GAME", good).get(0).getLanguageCompilerSpec().languageID.getIdAsString());
		byte[] cut = new Xex().seg(0x2000, 0x60).raw(0, 0x30, 0xFF, 0x30, 1).bytes();
		assertTrue("a broken .xex is claimed, to say why it fails",
			specs("game.xex", cut).get(0).isPreferred());
		assertFalse(specs("other.bin", cut).get(0).isPreferred());
		byte[] erased = new Xex().marker().marker().marker().bytes();
		assertTrue(specs("rom.bin", erased).isEmpty());
		assertTrue(specs("x.xex", new byte[] { 0, 1, 2, 3 }).isEmpty());
		assertTrue(specs("empty.xex", new byte[0]).isEmpty());
	}

	// --- the import -------------------------------------------------------------------------

	private ProgramDB load(byte[] file, MessageLog log, String machine) throws Exception {
		ProgramDB program = newBuilder("Test", "6502:LE:16:nmos").getProgram();
		List<Option> options = new ArrayList<>();
		if (machine != null) {
			options.add(Option.newString(AtariProgramLoader.MACHINE_OPTION_NAME).value(machine).build());
		}
		ImporterSettings settings = new ImporterSettings(new ByteArrayProvider("t.xex", file), "t.xex",
			null, null, false, null, options, new Object(), log, TaskMonitor.DUMMY);
		inTxCommitOnSuccess(program, "load", () -> new AtariProgramLoader().load(program, settings));
		return program;
	}

	private static Address at(Program p, String space, int offset) {
		var f = p.getAddressFactory();
		return (space == null ? f.getDefaultAddressSpace() : f.getAddressSpace(space))
				.getAddress(offset);
	}

	private static String info(Program p, String key) {
		return p.getOptions(Program.PROGRAM_INFO).getString(key, "");
	}

	private static List<String> symbolsAt(Program p, Address a) {
		List<String> names = new ArrayList<>();
		for (var s : p.getSymbolTable().getSymbols(a)) {
			names.add(s.getName());
		}
		return names;
	}

	/** Every byte of the file is somewhere in the program, or was reported. */
	@Test
	public void overlapInitAndRunImport() throws Exception {
		MessageLog log = new MessageLog();
		byte[] file = new Xex().seg(0x2000, 0xA9, 0x11, 0x60, 0x77)
				.vector(INITAD, 0x2000)
				.seg(0x2000, 0xA9, 0x22, 0x60)
				.seg(0xD01A, 0x94)
				.vector(RUNAD, 0x2000)
				.bytes();
		ProgramDB p = load(file, log, null);
		assertEquals(0x22, p.getMemory().getByte(at(p, null, 0x2001)));
		assertEquals(0x77, p.getMemory().getByte(at(p, null, 0x2003)));
		assertEquals(0x11, p.getMemory().getByte(at(p, "SEG1", 0x2001)));
		assertEquals(4, p.getMemory().getBlock("SEG1").getSize());

		assertNotNull(p.getFunctionManager().getFunctionAt(at(p, "SEG1", 0x2000)));
		assertNotNull(p.getFunctionManager().getFunctionAt(at(p, null, 0x2000)));
		assertTrue(symbolsAt(p, at(p, "SEG1", 0x2000)).contains("init_1"));
		assertTrue(symbolsAt(p, at(p, null, 0x2000)).contains("entry"));

		assertFalse("registers hold no loaded bytes",
			p.getMemory().getBlock(at(p, null, 0xD01A)).isInitialized());
		assertTrue(log.toString(), log.toString().contains("$D01A-$D01A as it loads (94)"));
		assertTrue(info(p, AtariProgramLoader.MACHINE_EVIDENCE_PROPERTY).startsWith("Atari 800XL"));
		assertEquals("1 $2000-$2003; 2 $02E2-$02E3 then INIT $2000; 3 $2000-$2002; 4 $D01A-$D01A; " +
			"5 $02E0-$02E1; RUN $2000", info(p, AtariProgramLoader.SEGMENTS_PROPERTY));
	}

	/** The last boot stage of both Archons only sets DOSVEC and returns (grm-1.11.33). */
	@Test
	public void theStartThatTheRunAddressPutsInDosvecIsMarked() throws Exception {
		for (int first : new int[] { 0xA9, 0 }) { // LDA #, or data that is not code
			byte[] file = new Xex()
					.seg(0x2000, 0xA9, 0x10, 0x85, 0x0A, 0xA9, 0x30, 0x85, 0x0B, 0x60)
					.seg(0x3010, first, 0x00, 0x60)
					.vector(RUNAD, 0x2000)
					.bytes();
			ProgramDB p = load(file, new MessageLog(), "auto");
			Address start = p.getAddressFactory().getDefaultAddressSpace().getAddress(0x3010);
			assertEquals(first != 0, symbolsAt(p, start).contains("start"));
			assertEquals(first != 0, p.getFunctionManager().getFunctionAt(start) != null);
		}
	}

	@Test
	public void segmentsUnderTheOsGoToTheRamThere() throws Exception {
		// $CFFE-$CFFF, then $D800: both under the 16K OS ROM on an XL.
		byte[] file = new Xex().seg(0xCFFE, 1, 2).seg(0xD800, 0x60).vector(RUNAD, 0xD800).bytes();
		ProgramDB p = load(file, new MessageLog(), null);
		assertEquals(2, p.getMemory().getByte(at(p, "RAM_C000", 0xCFFF)));
		assertNotNull(p.getFunctionManager().getFunctionAt(at(p, "RAM_D800", 0xD800)));
		assertFalse(p.getMemory().getBlock("OS_D800").isInitialized());
	}

	/** grm-1.11.34: every machine is in the list, and the loader takes each value in it. */
	@Test
	public void theMachineIsChosenFromAList() throws Exception {
		byte[] file = new Xex().seg(0x2000, 0x60).vector(RUNAD, 0x2000).bytes();
		Option machine = new AtariProgramLoader()
				.getDefaultOptions(new ByteArrayProvider("t.xex", file), null, null, false, false)
				.stream()
				.filter(o -> o.getName().equals(AtariProgramLoader.MACHINE_OPTION_NAME))
				.findFirst()
				.orElseThrow();
		assertEquals("", machine.getValue());
		JComboBox<?> list = (JComboBox<?>) machine.copy().getCustomEditorComponent(null);
		List<String> maps = new ArrayList<>();
		for (int i = 0; i < list.getItemCount(); i++) {
			String value = ((ChoiceOption.Choice) list.getItemAt(i)).value();
			maps.add(list.getItemAt(i) + "=" + info(load(file, new MessageLog(), value),
				DescriptorHints.MAP_PATH_PROPERTY));
		}
		assertEquals("[Auto-detect=machines/atarixl.map, Atari 400/800=machines/atari800.map, " +
			"Atari 800XL=machines/atarixl.map, Atari 130XE=machines/atari130xe.map]", maps.toString());
	}

	@Test
	public void theMachineOptionWins() throws Exception {
		byte[] file = new Xex().seg(0x2000, 0x60).bytes();
		ProgramDB p = load(file, new MessageLog(), "130XE");
		assertNotNull(p.getMemory().getBlock("XRAM_0"));
		assertEquals("Atari 130XE: Machine option: 130xe",
			info(p, AtariProgramLoader.MACHINE_EVIDENCE_PROPERTY));
		ProgramDB old = load(file, new MessageLog(), "800");
		assertNotNull(old.getMemory().getBlock("EXP_C000"));
		IOException e =
			assertThrows(IOException.class, () -> load(file, new MessageLog(), "5200"));
		assertTrue(e.getMessage(), e.getMessage().contains("expected 800, 800xl or 130xe"));
	}

	@Test
	public void aSegmentAfterABankSwitchIsFlagged() throws Exception {
		byte[] file = new Xex().seg(0x2000, 0xA9, 0xE3, 0x8D, 0x01, 0xD3, 0x60)
				.vector(INITAD, 0x2000)
				.seg(0x4000, 0x60)
				.vector(RUNAD, 0x4000)
				.bytes();
		MessageLog log = new MessageLog();
		ProgramDB p = load(file, log, null);
		assertNotNull(p.getMemory().getBlock("XRAM_0"));
		Bookmark[] marks = p.getBookmarkManager().getBookmarks(at(p, null, 0x4000), "Warning");
		assertEquals(1, marks.length);
		assertTrue(marks[0].getComment(), marks[0].getComment().contains("stored $E3 in $D301"));
	}

	@Test
	public void anInitOutsideTheFileIsReported() throws Exception {
		MessageLog log = new MessageLog();
		ProgramDB p =
			load(new Xex().seg(0x2000, 0x60).vector(INITAD, 0xE474).bytes(), log, null);
		assertTrue(log.toString(), log.toString().contains("init_1 is not marked"));
		assertTrue(log.toString(), log.toString().contains("never writes RUNAD"));
		assertNull(p.getFunctionManager().getFunctionAt(at(p, null, 0x2000)));
	}

	@Test
	public void aMalformedFileIsRefusedWithAReason() {
		MessageLog log = new MessageLog();
		byte[] cut = new Xex().seg(0x2000, 0x60).raw(0, 0x30, 0xFF, 0x30, 1).bytes();
		IOException e = assertThrows(IOException.class, () -> load(cut, log, null));
		assertTrue(e.getMessage(), e.getMessage().contains("Malformed Atari binary load file"));
		assertTrue(log.toString(), log.toString().contains("only 1 are left"));
	}

	/** The last segment's own block of the overwritten range is what the run address sees. */
	@Test
	public void residentBlocksAreInTheBaseSpace() throws Exception {
		ProgramDB p = load(new Xex().seg(0x2000, 1, 2, 3, 4, 5).seg(0x2002, 9).bytes(),
			new MessageLog(), null);
		byte[] got = new byte[5];
		p.getMemory().getBytes(at(p, null, 0x2000), got);
		assertEquals("[1, 2, 9, 4, 5]", java.util.Arrays.toString(got));
		MemoryBlock kept = p.getMemory().getBlock("SEG1");
		assertEquals(1, kept.getSize());
		assertEquals(3, kept.getByte(kept.getStart()));
	}
}
