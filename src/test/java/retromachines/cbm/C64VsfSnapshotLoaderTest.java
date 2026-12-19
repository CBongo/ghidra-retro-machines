package retromachines.cbm;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Collection;
import java.util.List;

import org.junit.Test;

import ghidra.app.util.bin.ByteArrayProvider;
import ghidra.app.util.importer.MessageLog;
import ghidra.app.util.opinion.LoadSpec;
import ghidra.app.util.opinion.Loaded;
import ghidra.app.util.opinion.Loader.ImporterSettings;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Program;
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
		return ram;
	}

	private static byte[] vsf(int c64memMajor, boolean drive) {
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
		o.writeBytes(module("MAINCPU", 1, 4, cpuBody(PC, 0x11, 0x22, 0x33, 0xF0, 0x24, 40)));
		byte[] mem = new byte[4 + 0x10000 + 15];
		mem[0] = 0x35; // $01 data: %101 -> LORAM=1 HIRAM=0: RAM at $A000 and $E000, I/O at $D000
		mem[1] = 0x2F; // $00 DDR
		mem[2] = 0; // VICE: EXROM=0 GAME=0 means no cartridge
		mem[3] = 0;
		System.arraycopy(ramImage(), 0, mem, 4, 0x10000);
		o.writeBytes(module("C64MEM", c64memMajor, 1, mem));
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
		byte[] vic = new byte[1 + 47 + 20];
		vic[1 + 0x11] = 0x1B;
		vic[1 + 0x16] = (byte) 0xC8;
		vic[1 + 0x18] = 0x15;
		o.writeBytes(module("VIC-II", 1, 3, vic));
		if (drive) {
			byte[] d = cpuBody(DRIVE_PC, 1, 2, 3, 0xEE, 0x30, 92 + 2048 + 12);
			for (int i = 0; i < 2048; i++) {
				d[92 + i] = (byte) (i ^ 0x55);
			}
			d[92 + DRIVE_PC] = 0x78; // SEI
			d[92 + DRIVE_PC + 1] = (byte) 0xA9; // LDA #$4C
			d[92 + DRIVE_PC + 2] = 0x4C;
			o.writeBytes(module("DRIVECPU0", 1, 3, d));
		}
		return o.toByteArray();
	}

	private ImporterSettings settings(byte[] file, LoadSpec spec, MessageLog log) {
		return new ImporterSettings(new ByteArrayProvider("snap.vsf", file), "snap.vsf", null,
			null, false, spec, List.of(), new Object(), log, TaskMonitor.DUMMY);
	}

	private List<Loaded<Program>> load(byte[] file, MessageLog log) throws Exception {
		C64VsfSnapshotLoader loader = new C64VsfSnapshotLoader();
		Collection<LoadSpec> specs =
			loader.findSupportedLoadSpecs(new ByteArrayProvider("snap.vsf", file));
		assertEquals(1, specs.size());
		return loader.loadProgram(settings(file, specs.iterator().next(), log));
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
				assertEquals("$0300", c64.getOptions(Program.PROGRAM_INFO)
						.getString(C64VsfSnapshotLoader.INFO_PREFIX + "Drive PC", ""));
				assertTrue(plate, plate.contains("CIA1: TA=1234 (latch 4295) TB=0000"));
				assertTrue(plate, plate.contains("CRA=01"));
				assertTrue(plate, plate.contains("$D011=1B $D016=C8 $D018=15"));
				assertTrue(plate, plate.contains("VIC bank $0000"));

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
}
