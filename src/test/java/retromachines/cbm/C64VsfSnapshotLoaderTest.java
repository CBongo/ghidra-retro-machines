package retromachines.cbm;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Collection;
import java.util.List;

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
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Symbol;
import ghidra.util.task.TaskMonitor;

import retromachines.support.AbstractBundledLanguageTest;

/**
 * Loader-level test for {@link C64VsfSnapshotLoader} (bead grm-hqa) on a synthetic VICE 3.10
 * snapshot assembled here from known bytes: header, MAINCPU, C64MEM, DRIVECPU0, CIA1, CIA2 and
 * VIC-II modules in the layout documented in {@code tools/recon/c64/vsf.py}.
 */
public class C64VsfSnapshotLoaderTest extends AbstractBundledLanguageTest {

	private static final int PC = 0x0600;
	private static final int DRIVE_PC = 0x0300;

	private static void le(ByteArrayOutputStream o, long v, int n) {
		for (int i = 0; i < n; i++) {
			o.write((int) (v >> (8 * i)) & 0xFF);
		}
	}

	private static byte[] module(String name, int major, int minor, byte[] body) {
		ByteArrayOutputStream o = new ByteArrayOutputStream();
		byte[] n = new byte[16];
		byte[] nb = name.getBytes(StandardCharsets.ISO_8859_1);
		System.arraycopy(nb, 0, n, 0, nb.length);
		o.writeBytes(n);
		o.write(major);
		o.write(minor);
		le(o, body.length + 22, 4);
		o.writeBytes(body);
		return o.toByteArray();
	}

	private static byte[] cpuBody(int pc, int a, int x, int y, int sp, int p, int total) {
		byte[] b = new byte[total];
		b[0] = 0x39;
		b[1] = 0x30; // CLK = 0x3039 = 12345
		b[8] = (byte) a;
		b[9] = (byte) x;
		b[10] = (byte) y;
		b[11] = (byte) sp;
		b[12] = (byte) pc;
		b[13] = (byte) (pc >> 8);
		b[14] = (byte) p;
		return b;
	}

	private static byte[] ramImage() {
		byte[] ram = new byte[0x10000];
		for (int i = 0; i < ram.length; i++) {
			ram[i] = (byte) (i * 31 + 7);
		}
		ram[PC] = (byte) 0xEA; // NOP
		ram[PC + 1] = (byte) 0xEA;
		ram[PC + 2] = (byte) 0x60; // RTS
		ram[0xE123] = 0x5A; // RAM under the KERNAL
		ram[0xE200] = 0x40; // RTI: the interrupt handler, in that RAM
		ram[0xFFFE] = 0x00;
		ram[0xFFFF] = (byte) 0xE2;
		ram[0xC100] = 0x20; // JSR PC, the call in flight
		ram[0xC101] = (byte) PC;
		ram[0xC102] = PC >> 8;
		ram[0xC103] = 0x4C; // JMP $C103: the caller never returns
		ram[0xC104] = 0x03;
		ram[0xC105] = (byte) 0xC1;
		ram[0x1F1] = 0x02; // what it pushed, above SP=F0
		ram[0x1F2] = (byte) 0xC1;
		return ram;
	}

	/** What a synthetic snapshot contains; defaults are a VICE 3.10 no-cartridge, no-drive file. */
	private static final class Snap {
		int c64memMajor = 0;
		String cpuModule = "MAINCPU";
		int cpuMinor = 4;
		String vicModule = "VIC-II";
		int vicMinor = 3;
		String glueModule = "GLUE";
		int exrom;
		int game;
		byte[] cartBody = { 0 };
		String cartRomModule;
		byte[] cartRom;
		/** Drive type per unit index (0 = no DRIVE module type); -1 = no DRIVE module at all. */
		int[] driveType = { -1, -1, -1, -1 };
		/** Drive RAM bytes per unit index; 0 = no DRIVECPU module. */
		int[] driveRam = { 0, 0, 0, 0 };
		/** PC of unit 8's drive; each later one is 1 higher. */
		int drivePc = DRIVE_PC;
	}

	private static byte[] driveBody(int index, int ramLen, int pc) {
		byte[] d = cpuBody(pc + index, 1 + index, 2, 3, 0xEE, 0x30, 92 + ramLen + 12);
		for (int i = 0; i < ramLen; i++) {
			d[92 + i] = (byte) (i ^ 0x55);
		}
		d[92 + pc + index] = 0x78; // SEI
		return d;
	}

	private static byte[] vsf(Snap s) {
		ByteArrayOutputStream o = new ByteArrayOutputStream();
		o.writeBytes("VICE Snapshot File\u001a".getBytes(StandardCharsets.ISO_8859_1));
		o.write(2);
		o.write(0);
		byte[] machine = new byte[16];
		System.arraycopy("C64SC".getBytes(StandardCharsets.ISO_8859_1), 0, machine, 0, 5);
		o.writeBytes(machine);
		o.writeBytes("VICE Version\u001a".getBytes(StandardCharsets.ISO_8859_1));
		o.write(3);
		o.write(10);
		o.write(0);
		o.write(0);
		le(o, 12345, 4);
		o.writeBytes(module(s.cpuModule, 1, s.cpuMinor,
			cpuBody(PC, 0x11, 0x22, 0x33, 0xF0, 0x24, 40)));
		byte[] mem = new byte[4 + 0x10000 + 15];
		mem[0] = 0x35; // $01 data: %101 -> LORAM=1 HIRAM=0: RAM at $A000 and $E000, I/O at $D000
		mem[1] = 0x2F; // $00 DDR
		mem[2] = (byte) s.exrom; // VICE asserted flags: 0,0 means no cartridge
		mem[3] = (byte) s.game;
		System.arraycopy(ramImage(), 0, mem, 4, 0x10000);
		o.writeBytes(module("C64MEM", s.c64memMajor, 1, mem));
		o.writeBytes(module("C64CART", 0, 1, s.cartBody));
		if (s.cartRomModule != null) {
			o.writeBytes(module(s.cartRomModule, 0, 0, s.cartRom));
		}
		byte[] cia1 = new byte[22 + 8];
		cia1[4] = 0x34;
		cia1[5] = 0x12;
		cia1[14] = 0x01;
		cia1[16] = (byte) 0x95;
		cia1[17] = 0x42;
		o.writeBytes(module("CIA1", 2, 5, cia1));
		byte[] cia2 = new byte[22 + 8];
		cia2[0] = 0x03; // ORA: bank bits 11 -> VIC bank 0
		cia2[2] = 0x03; // DDRA
		o.writeBytes(module("CIA2", 2, 5, cia2));
		for (int i = 0; i < 4; i++) {
			if (s.driveType[i] >= 0) {
				byte[] db = new byte[145];
				db[40] = (byte) s.driveType[i];
				db[41] = (byte) (s.driveType[i] >> 8);
				o.writeBytes(module("DRIVE" + (8 + i), 2, 0, db));
			}
		}
		for (int i = 0; i < 4; i++) {
			if (s.driveRam[i] > 0) {
				o.writeBytes(module("DRIVECPU" + i, 1, 3, driveBody(i, s.driveRam[i], s.drivePc)));
			}
		}
		byte[] vic = new byte[1 + 47 + 20];
		vic[1 + 0x11] = 0x1B;
		vic[1 + 0x16] = (byte) 0xC8;
		vic[1 + 0x18] = 0x15;
		o.writeBytes(module(s.vicModule, 1, s.vicMinor, vic));
		o.writeBytes(module(s.glueModule, 1, 0, new byte[] { 1, 2, 3 }));
		return o.toByteArray();
	}

	private static byte[] vsf(int c64memMajor, boolean drive) {
		Snap s = new Snap();
		s.c64memMajor = c64memMajor;
		if (drive) {
			s.driveRam[0] = 2048;
		}
		return vsf(s);
	}

	private List<Loaded<Program>> load(byte[] file, MessageLog log) throws Exception {
		return load(file, log, List.of());
	}

	private List<Loaded<Program>> load(byte[] file, MessageLog log, List<Option> options)
			throws Exception {
		C64VsfSnapshotLoader loader = new C64VsfSnapshotLoader();
		Collection<LoadSpec> specs =
			loader.findSupportedLoadSpecs(new ByteArrayProvider("snap.vsf", file));
		assertEquals(1, specs.size());
		return loader.loadProgram(new ImporterSettings(new ByteArrayProvider("snap.vsf", file),
			"snap.vsf", null, null, false, specs.iterator().next(), options, new Object(), log,
			TaskMonitor.DUMMY));
	}

	private static int byteAt(Program p, Address a) throws Exception {
		return p.getMemory().getByte(a) & 0xFF;
	}

	@Test
	public void acceptsSnapshotsOnly() throws Exception {
		C64VsfSnapshotLoader loader = new C64VsfSnapshotLoader();
		assertEquals(1, loader.findSupportedLoadSpecs(
			new ByteArrayProvider("a.vsf", vsf(0, true))).size());
		assertTrue(loader.findSupportedLoadSpecs(
			new ByteArrayProvider("a.vsf", new byte[200])).isEmpty());
		byte[] text = "VICE-ish but not a snapshot, padding padding padding"
				.getBytes(StandardCharsets.ISO_8859_1);
		assertTrue(loader.findSupportedLoadSpecs(new ByteArrayProvider("a.vsf", text)).isEmpty());
	}

	@Test
	public void unknownC64MemMajorFailsNamingModuleAndVersion() throws Exception {
		MessageLog log = new MessageLog();
		try {
			load(vsf(7, true), log);
			fail("expected the import to fail");
		}
		catch (IOException e) {
			assertTrue(e.getMessage(),
				e.getMessage().contains("C64MEM") && e.getMessage().contains("7.1"));
		}
	}

	@Test
	public void loadsC64AndDriveAsTwoPrograms() throws Exception {
		MessageLog log = new MessageLog();
		List<Loaded<Program>> loaded = load(vsf(0, true), log);
		try {
			assertEquals(log.toString(), 2, loaded.size());
			Program c64 = loaded.get(0).getDomainObject(this);
			Program drive = loaded.get(1).getDomainObject(this);
			try {
				assertEquals("snap.vsf", c64.getName());
				assertEquals("snap.vsf (1541 drive 8)", drive.getName());
				assertEquals("6502:LE:16:nmos", drive.getLanguageID().getIdAsString());

				// RAM image: ordinary RAM, and the bytes under the KERNAL in the overlay.
				byte[] ram = ramImage();
				var space = c64.getAddressFactory().getDefaultAddressSpace();
				assertEquals(ram[PC] & 0xFF, byteAt(c64, space.getAddress(PC)));
				assertEquals(ram[0x0900] & 0xFF, byteAt(c64, space.getAddress(0x0900)));
				var under = c64.getAddressFactory().getAddressSpace("RAM_E000");
				assertNotNull(under);
				assertEquals(0x5A, byteAt(c64, under.getAddressInThisSpaceOnly(0xE123)));
				// The port registers show the captured $00/$01, not the RAM beneath.
				assertEquals(0x2F, byteAt(c64, space.getAddress(0)));
				assertEquals(0x35, byteAt(c64, space.getAddress(1)));

				// Entry and its plate comment.
				Symbol entry = c64.getSymbolTable().getPrimarySymbol(space.getAddress(PC));
				assertNotNull(entry);
				assertEquals("entry", entry.getName());
				String plate = c64.getListing().getComment(CommentType.PLATE, space.getAddress(PC));
				assertNotNull(plate);
				assertTrue(plate, plate.contains("PC=$0600 A=11 X=22 Y=33 SP=F0 P=24 CLK=12345"));
				assertTrue(plate, plate.contains("$00 (DDR)=2F $01 (data)=35"));
				assertTrue(plate, plate.contains("$A000=RAM $D000=IO $E000=RAM"));
				assertTrue(plate, !plate.contains("cartridge"));
				assertEquals("$0300", EmuState.get(c64, EmuState.driveKey(8, "PC")));
				assertTrue(plate, plate.contains("CIA1: TA=1234 (latch 4295) TB=0000"));
				assertTrue(plate, plate.contains("CRA=01"));
				assertTrue(plate, plate.contains("$D011=1B $D016=C8 $D018=15"));
				assertTrue(plate, plate.contains("VIC bank $0000"));

				// Where else code runs (C64LiveCode): the handler, and the caller of the PC.
				assertTrue(EmuState.get(c64, "EMUSTATE.LiveCode"),
					EmuState.get(c64, "EMUSTATE.LiveCode").contains("irq_fffe=$E200, "));
				Address handler = under.getAddressInThisSpaceOnly(0xE200);
				assertEquals("irq_fffe", c64.getSymbolTable().getPrimarySymbol(handler).getName());
				assertNotNull(c64.getFunctionManager().getFunctionAt(handler));
				Address back = space.getAddress(0xC103);
				assertEquals("stack_ret_1", c64.getSymbolTable().getPrimarySymbol(back).getName());
				assertTrue(c64.getSymbolTable().isExternalEntryPoint(back));
				assertNull("inside a routine", c64.getFunctionManager().getFunctionAt(back));
				// grm-rkwu: analysis disassembles it although it never returns.
				inTx(c64, "entry points",
					() -> new ghidra.app.plugin.core.disassembler.EntryPointAnalyzer().added(c64,
						c64.getMemory(), TaskMonitor.DUMMY, log));
				assertNotNull(c64.getListing().getInstructionAt(back));

				// Drive: RAM bytes, VIAs, entry only because the PC is in RAM.
				var dspace = drive.getAddressFactory().getDefaultAddressSpace();
				assertEquals(0x78, byteAt(drive, dspace.getAddress(DRIVE_PC)));
				assertEquals(0x55 ^ 0x10, byteAt(drive, dspace.getAddress(0x10)));
				assertNotNull(drive.getMemory().getBlock("VIA1"));
				assertNotNull(drive.getMemory().getBlock("VIA2"));
				assertTrue(drive.getMemory().getBlock("VIA1").isVolatile());
				assertTrue(!drive.getMemory().getBlock("ROM").isInitialized());
				Symbol dentry = drive.getSymbolTable().getPrimarySymbol(
					dspace.getAddress(DRIVE_PC));
				assertNotNull(dentry);
				assertEquals("entry", dentry.getName());
				assertTrue(drive.getListing().getComment(CommentType.PLATE,
					dspace.getAddress(DRIVE_PC)).contains("PC=$0300 A=01 X=02 Y=03 SP=EE"));
				assertEquals("VIA2_IER", drive.getSymbolTable()
						.getPrimarySymbol(dspace.getAddress(0x1C0E)).getName());
			}
			finally {
				c64.release(this);
				drive.release(this);
			}
		}
		finally {
			loaded.forEach(Loaded::close);
		}
	}

	/** grm-8ahd: the user's drive ROM fills the ROM block, and its vectors are entry points. */
	@Test
	public void driveRomFillsTheRomBlockOfADriveItFits() throws Exception {
		byte[] rom = new byte[0x4000];
		java.util.Arrays.fill(rom, (byte) 0xEA);
		rom[0x3FFC] = (byte) 0xA0; // reset $EAA0
		rom[0x3FFD] = (byte) 0xEA;
		rom[0x3FFE] = 0x67; // IRQ $FE67
		rom[0x3FFF] = (byte) 0xFE;
		java.io.File file = java.io.File.createTempFile("dos", ".bin");
		try {
			java.nio.file.Files.write(file.toPath(), rom);
			List<Option> options = List.of(new retromachines.support.RomFileOption(
				AbstractC64StateLoader.DRIVE_ROM_OPTION, file.getPath(), "-driveRom", ""));
			Snap s = new Snap();
			s.driveType[0] = 1541;
			s.driveRam[0] = 2048;
			s.driveType[1] = 1581;
			s.driveRam[1] = 8192;
			MessageLog log = new MessageLog();
			List<Loaded<Program>> loaded = load(vsf(s), log, options);
			Program d8 = loaded.get(1).getDomainObject(this);
			Program d9 = loaded.get(2).getDomainObject(this);
			try {
				var space = d8.getAddressFactory().getDefaultAddressSpace();
				MemoryBlock block = d8.getMemory().getBlock("ROM");
				assertTrue(block.isInitialized() && block.isExecute() && !block.isWrite());
				assertEquals(0xEA, byteAt(d8, space.getAddress(0xC000)));
				assertEquals("dos_reset", d8.getFunctionManager()
						.getFunctionAt(space.getAddress(0xEAA0)).getName());
				assertEquals("dos_irq", d8.getFunctionManager()
						.getFunctionAt(space.getAddress(0xFE67)).getName());
				// The descriptor names the DOS's job queue and routines, ROM or not.
				assertEquals("JOBS", d8.getSymbolTable().getPrimarySymbol(space.getAddress(0))
						.getName());
				assertTrue("a variable is data, or Ghidra tries it as code",
					d8.getListing().getDefinedDataAt(space.getAddress(0x22A)) != null);
				assertEquals("CHKBLK", d8.getSymbolTable()
						.getPrimarySymbol(space.getAddress(0xF5E9)).getName());
				// The 1581 has a 32K ROM: this file is not for it.
				assertTrue(!d9.getMemory().getBlock("ROM").isInitialized());
				assertTrue(log.toString(), log.toString().contains(
					"drive 9: a 1581 has 32768 bytes of ROM and the file has 16384"));
			}
			finally {
				d8.release(this);
				d9.release(this);
				closeAll(loaded);
			}
		}
		finally {
			java.nio.file.Files.delete(file.toPath());
		}
	}

	@Test
	public void noDriveModuleGivesOneProgram() throws Exception {
		MessageLog log = new MessageLog();
		List<Loaded<Program>> loaded = load(vsf(0, false), log);
		try {
			assertEquals(log.toString(), 1, loaded.size());
		}
		finally {
			loaded.forEach(Loaded::close);
		}
	}
	private static String info(Program p, String key) {
		return EmuState.get(p, key);
	}

	private void closeAll(List<Loaded<Program>> loaded) {
		loaded.forEach(Loaded::close);
	}

	@Test
	public void twoDrivesOfDifferentModelsGiveThreePrograms() throws Exception {
		Snap s = new Snap();
		s.driveType = new int[] { 1541, 1581, 1571, 0 }; // unit 11: type 0, no DRIVECPU
		s.driveRam = new int[] { 2048, 8192, 2048, 0 };
		MessageLog log = new MessageLog();
		List<Loaded<Program>> loaded = load(vsf(s), log);
		try {
			assertEquals(log.toString(), 4, loaded.size());
			Program d8 = loaded.get(1).getDomainObject(this);
			Program d9 = loaded.get(2).getDomainObject(this);
			Program d10 = loaded.get(3).getDomainObject(this);
			try {
				assertEquals("snap.vsf (1541 drive 8)", d8.getName());
				assertEquals("snap.vsf (1581 drive 9)", d9.getName());
				assertEquals("snap.vsf (1571 drive 10)", d10.getName());
				// 1541: RAM $0000-$07FF, VIAs, ROM $C000-$FFFF uninitialized.
				assertEquals(0x800, d8.getMemory().getBlock("RAM").getSize());
				assertNotNull(d8.getMemory().getBlock("VIA2"));
				assertEquals(0x4000, d8.getMemory().getBlock("ROM").getSize());
				assertNull(d8.getMemory().getBlock("CIA"));
				// 1581: 8K RAM, CIA, WD1772, ROM at $8000, no VIAs.
				assertEquals(0x2000, d9.getMemory().getBlock("RAM").getSize());
				assertEquals(0x4000, d9.getMemory().getBlock("CIA").getStart().getOffset());
				assertEquals(0x6000, d9.getMemory().getBlock("WD1772").getStart().getOffset());
				assertEquals(0x8000, d9.getMemory().getBlock("ROM").getStart().getOffset());
				assertNull(d9.getMemory().getBlock("VIA1"));
				assertEquals("CIA_CRA", d9.getSymbolTable().getPrimarySymbol(
					d9.getAddressFactory().getDefaultAddressSpace().getAddress(0x400E)).getName());
				assertEquals("WD1772_TRACK", d9.getSymbolTable().getPrimarySymbol(
					d9.getAddressFactory().getDefaultAddressSpace().getAddress(0x6001)).getName());
				// 1571: 2K RAM plus CIA and WD1770, ROM 32K.
				assertEquals(0x800, d10.getMemory().getBlock("RAM").getSize());
				assertEquals(0x8000, d10.getMemory().getBlock("ROM").getSize());
				assertEquals(0x2000, d10.getMemory().getBlock("WD1770").getStart().getOffset());
				assertEquals("10", info(d10, "EMUSTATE.Unit"));
				assertEquals("1571", info(d10, "EMUSTATE.Drive10.Model"));
				// Each drive's own DOS names: the 1581's job queue is at $02, not $00.
				assertEquals("JOBS", nameAt(d9, 0x0002));
				assertEquals("DSKINT", nameAt(d9, 0xAF24));
				assertEquals("JOBS", nameAt(d10, 0x0000));
				assertEquals("GCRBIN", nameAt(d10, 0xF8E0));
				assertEquals("cbm1571", info(d10, "EMUSTATE.Drive10.Map"));
				assertEquals("$0302", info(d10, "EMUSTATE.Drive10.PC"));
				// RAM bytes as captured.
				assertEquals(0x55 ^ 0x20, byteAt(d9, d9.getAddressFactory()
						.getDefaultAddressSpace().getAddress(0x20)));
				assertEquals((0x1FF0 ^ 0x55) & 0xFF, byteAt(d9, d9.getAddressFactory()
						.getDefaultAddressSpace().getAddress(0x1FF0)));
			}
			finally {
				d8.release(this);
				d9.release(this);
				d10.release(this);
			}
			Program c64 = loaded.get(0).getDomainObject(this);
			try {
				assertEquals("8,9,10", info(c64, EmuState.DRIVES));
				assertEquals(List.of(8, 9, 10), EmuState.driveUnits(c64));
				assertEquals("1581", info(c64, "EMUSTATE.Drive9.Model"));
				assertEquals("8192", info(c64, "EMUSTATE.Drive9.RamBytes"));
			}
			finally {
				c64.release(this);
			}
		}
		finally {
			closeAll(loaded);
		}
	}

	@Test
	public void absentDriveIsSkippedAndUnitNumberFollowsTheModule() throws Exception {
		Snap s = new Snap();
		s.driveType = new int[] { 0, 1571, 0, 0 };
		s.driveRam = new int[] { 0, 2048, 0, 0 };
		MessageLog log = new MessageLog();
		List<Loaded<Program>> loaded = load(vsf(s), log);
		try {
			assertEquals(log.toString(), 2, loaded.size());
			Program d = loaded.get(1).getDomainObject(this);
			try {
				assertEquals("snap.vsf (1571 drive 9)", d.getName());
				assertEquals("9", info(d, "EMUSTATE.Unit"));
			}
			finally {
				d.release(this);
			}
		}
		finally {
			closeAll(loaded);
		}
	}

	@Test
	public void unknownModelFallsBackTo1541MapWithWarning() throws Exception {
		Snap s = new Snap();
		s.driveType = new int[] { 4040, -1, -1, -1 };
		s.driveRam = new int[] { 2048, 0, 0, 0 };
		MessageLog log = new MessageLog();
		List<Loaded<Program>> loaded = load(vsf(s), log);
		try {
			assertEquals(log.toString(), 2, loaded.size());
			assertTrue(log.toString(), log.toString().contains("no descriptor for drive model 4040"));
			Program d = loaded.get(1).getDomainObject(this);
			try {
				assertNotNull(d.getMemory().getBlock("VIA1"));
				assertEquals("cbm1541", info(d, "EMUSTATE.Drive8.Map"));
				assertEquals("4040", info(d, "EMUSTATE.Drive8.Model"));
			}
			finally {
				d.release(this);
			}
		}
		finally {
			closeAll(loaded);
		}
	}

	@Test
	public void unknownModelWithOddRamLoadsRamOnly() throws Exception {
		Snap s = new Snap();
		s.driveType = new int[] { 4040, -1, -1, -1 };
		s.driveRam = new int[] { 4096, 0, 0, 0 };
		MessageLog log = new MessageLog();
		List<Loaded<Program>> loaded = load(vsf(s), log);
		try {
			assertEquals(log.toString(), 2, loaded.size());
			assertTrue(log.toString(), log.toString().contains("loading RAM only"));
			Program d = loaded.get(1).getDomainObject(this);
			try {
				assertEquals(0x1000, d.getMemory().getBlock("RAM").getSize());
				assertNull(d.getMemory().getBlock("VIA1"));
				assertEquals("ram-only", info(d, "EMUSTATE.Drive8.Map"));
			}
			finally {
				d.release(this);
			}
		}
		finally {
			closeAll(loaded);
		}
	}

	@Test
	public void capturedStateIsRecordedWithExactValues() throws Exception {
		Snap s = new Snap();
		s.cpuModule = "MAINC64CPU";
		s.cpuMinor = 5;
		s.vicModule = "VIC-IISC";
		s.vicMinor = 4;
		s.glueModule = "C64GLUE";
		MessageLog log = new MessageLog();
		List<Loaded<Program>> loaded = load(vsf(s), log);
		try {
			Program p = loaded.get(0).getDomainObject(this);
			try {
				assertEquals("C64SC", info(p, "EMUSTATE.Machine"));
				assertEquals("vice-snapshot", info(p, EmuState.SOURCE));
				assertEquals("3.10.0", info(p, "EMUSTATE.VICE.Version"));
				assertEquals("12345", info(p, "EMUSTATE.CPU.CLK"));
				assertEquals("$0600", info(p, "EMUSTATE.CPU.PC"));
				assertEquals("$11", info(p, "EMUSTATE.CPU.A"));
				assertEquals("$22", info(p, "EMUSTATE.CPU.X"));
				assertEquals("$33", info(p, "EMUSTATE.CPU.Y"));
				assertEquals("$F0", info(p, "EMUSTATE.CPU.SP"));
				assertEquals("$24", info(p, "EMUSTATE.CPU.P"));
				assertEquals("$2F", info(p, "EMUSTATE.Port.DDR"));
				assertEquals("$35", info(p, "EMUSTATE.Port.Data"));
				assertEquals("$05", info(p, "EMUSTATE.Port.Effective"));
				assertEquals("%101/NONE", info(p, "EMUSTATE.Banking"));
				assertEquals("$8000=RAM $A000=RAM $D000=IO $E000=RAM",
					info(p, "EMUSTATE.Banking.Windows"));
				assertEquals("0", info(p, "EMUSTATE.Cart.EXROM"));
				assertEquals("0", info(p, "EMUSTATE.Cart.GAME"));
				assertEquals("NONE", info(p, "EMUSTATE.Cart.Mode"));
				assertEquals("none", info(p, "EMUSTATE.Cart.Type"));
				assertEquals("no", info(p, "EMUSTATE.Cart.Mapped"));
				assertEquals("$0000", info(p, "EMUSTATE.VIC.Bank"));
				assertEquals("$1B", info(p, "EMUSTATE.VIC.D011"));
				assertEquals("$C8", info(p, "EMUSTATE.VIC.D016"));
				assertEquals("$15", info(p, "EMUSTATE.VIC.D018"));
				assertEquals("$1234", info(p, "EMUSTATE.CIA1.TA"));
				assertEquals("$4295", info(p, "EMUSTATE.CIA1.LatchA"));
				assertEquals("$01", info(p, "EMUSTATE.CIA1.CRA"));
				assertEquals("010203", info(p, "EMUSTATE.Glue.Raw"));
				assertEquals("", info(p, "EMUSTATE.Drives"));
				assertTrue(info(p, "EMUSTATE.Modules").startsWith("MAINC64CPU,C64MEM,C64CART,CIA1"));
				assertEquals(0x0600, EmuState.getInt(p, EmuState.CPU_PC).getAsInt());
				assertTrue(EmuState.isRecorded(p));
			}
			finally {
				p.release(this);
			}
		}
		finally {
			closeAll(loaded);
		}
	}

	private static byte[] cartRom(int len) {
		byte[] rom = new byte[len];
		for (int i = 0; i < len; i++) {
			rom[i] = (byte) (i * 7 + 3);
		}
		return rom;
	}

	private static byte[] cartBody(int typeId, int game, int exrom) {
		byte[] b = new byte[66];
		b[0] = 1;
		for (int i = 0; i < 4; i++) {
			b[1 + i] = (byte) (typeId >> (8 * i));
		}
		b[5] = (byte) game;
		b[6] = (byte) exrom;
		return b;
	}

	@Test
	public void generic8kCartridgeIsMappedAtRoml() throws Exception {
		Snap s = new Snap();
		s.exrom = 1; // 8K
		s.cartBody = cartBody(-3, 0, 1);
		s.cartRomModule = "CARTGENERIC";
		s.cartRom = cartRom(0x2000);
		MessageLog log = new MessageLog();
		List<Loaded<Program>> loaded = load(vsf(s), log);
		try {
			Program p = loaded.get(0).getDomainObject(this);
			try {
				var roml = p.getAddressFactory().getAddressSpace("CART_ROML");
				assertNotNull(log.toString(), roml);
				assertEquals(cartRom(0x2000)[0x123] & 0xFF,
					byteAt(p, roml.getAddressInThisSpaceOnly(0x8123)));
				assertNull(p.getAddressFactory().getAddressSpace("CART_ROMH"));
				// RAM view untouched.
				assertEquals(ramImage()[0x8123] & 0xFF, byteAt(p,
					p.getAddressFactory().getDefaultAddressSpace().getAddress(0x8123)));
				assertEquals("8K", info(p, "EMUSTATE.Cart.Mode"));
				assertEquals("-3", info(p, "EMUSTATE.Cart.Type"));
				assertEquals("yes", info(p, "EMUSTATE.Cart.Mapped"));
				assertEquals("1", info(p, "EMUSTATE.Cart.EXROM"));
				assertEquals("0", info(p, "EMUSTATE.Cart.GAME"));
				assertEquals("%101/8K", info(p, "EMUSTATE.Banking"));
			}
			finally {
				p.release(this);
			}
		}
		finally {
			closeAll(loaded);
		}
	}

	@Test
	public void generic16kAndUltimaxCartridgesMapRomlRomhAndE000() throws Exception {
		Snap s = new Snap();
		s.exrom = 1;
		s.game = 1;
		s.cartBody = cartBody(-2, 1, 1);
		s.cartRomModule = "CARTGENERIC";
		s.cartRom = cartRom(0x4000);
		MessageLog log = new MessageLog();
		List<Loaded<Program>> loaded = load(vsf(s), log);
		try {
			Program p = loaded.get(0).getDomainObject(this);
			try {
				byte[] rom = cartRom(0x4000);
				assertEquals(rom[0x2005] & 0xFF, byteAt(p,
					p.getAddressFactory().getAddressSpace("CART_ROMH").getAddressInThisSpaceOnly(0xA005)));
				assertEquals("16K", info(p, "EMUSTATE.Cart.Mode"));
			}
			finally {
				p.release(this);
			}
		}
		finally {
			closeAll(loaded);
		}
		s = new Snap();
		s.game = 1; // exrom 0, game 1: Ultimax
		s.cartBody = cartBody(-6, 1, 0);
		s.cartRomModule = "CARTGENERIC";
		s.cartRom = cartRom(0x4000);
		loaded = load(vsf(s), new MessageLog());
		try {
			Program p = loaded.get(0).getDomainObject(this);
			try {
				byte[] rom = cartRom(0x4000);
				assertEquals(rom[0x2010] & 0xFF, byteAt(p,
					p.getAddressFactory().getAddressSpace("CART_ROMH").getAddressInThisSpaceOnly(0xE010)));
				assertEquals("ULTIMAX", info(p, "EMUSTATE.Cart.Mode"));
				assertEquals("$8000=ROML $A000=OPEN $D000=IO $E000=ROMH",
					info(p, "EMUSTATE.Banking.Windows"));
			}
			finally {
				p.release(this);
			}
		}
		finally {
			closeAll(loaded);
		}
	}

	@Test
	public void bankedCartridgeRecordsRegistersAndSkipsRom() throws Exception {
		Snap s = new Snap();
		s.exrom = 1;
		s.cartBody = cartBody(15, 0, 1);
		s.cartRomModule = "CARTGS";
		s.cartRom = cartRom(2 + 0x1000);
		s.cartRom[0] = 0x12;
		s.cartRom[1] = 0x34;
		MessageLog log = new MessageLog();
		List<Loaded<Program>> loaded = load(vsf(s), log);
		try {
			Program p = loaded.get(0).getDomainObject(this);
			try {
				assertEquals("15", info(p, "EMUSTATE.Cart.Type"));
				assertEquals("CARTGS", info(p, "EMUSTATE.Cart.Module"));
				assertEquals("1234", info(p, "EMUSTATE.Cart.Regs"));
				assertEquals("no", info(p, "EMUSTATE.Cart.Mapped"));
				assertNull(p.getAddressFactory().getAddressSpace("CART_ROML"));
				assertTrue(log.toString(), log.toString().contains("is banked"));
			}
			finally {
				p.release(this);
			}
		}
		finally {
			closeAll(loaded);
		}
	}

	/** The drive was running code in its command buffer: the descriptor's variable gives way. */
	@Test
	public void codeWinsOverANamedVariable() throws Exception {
		Snap s = new Snap();
		s.driveType[0] = 1541;
		s.driveRam[0] = 2048;
		s.drivePc = 0x0200;
		List<Loaded<Program>> loaded = load(vsf(s), new MessageLog(), List.of());
		Program d8 = loaded.get(1).getDomainObject(this);
		try {
			var space = d8.getAddressFactory().getDefaultAddressSpace();
			assertTrue(d8.getListing().isUndefined(space.getAddress(0x200), space.getAddress(0x200)));
			assertEquals("entry", d8.getFunctionManager().getFunctionAt(space.getAddress(0x200))
					.getName());
			assertTrue(d8.getListing().getDefinedDataAt(space.getAddress(0)) != null);
		}
		finally {
			d8.release(this);
			closeAll(loaded);
		}
	}

	/** The primary symbol's name at an address of the default space. */
	private static String nameAt(Program program, long offset) {
		return program.getSymbolTable().getPrimarySymbol(
			program.getAddressFactory().getDefaultAddressSpace().getAddress(offset)).getName();
	}
}
