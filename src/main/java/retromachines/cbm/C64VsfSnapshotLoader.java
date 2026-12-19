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

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;

import com.google.gson.JsonObject;

import ghidra.app.util.MemoryBlockUtils;
import ghidra.app.util.bin.ByteArrayProvider;
import ghidra.app.util.bin.ByteProvider;
import ghidra.app.util.importer.MessageLog;
import ghidra.app.util.opinion.LoadSpec;
import ghidra.app.util.opinion.Loaded;
import ghidra.framework.options.Options;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.data.FileDataTypeManager;
import ghidra.program.model.lang.CompilerSpec;
import ghidra.program.model.lang.Language;
import ghidra.program.model.lang.LanguageID;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.CancelledException;

import retromachines.descriptor.AbstractDescriptorProgramLoader;
import retromachines.descriptor.DescriptorResources;
import retromachines.support.RetroAnalysisDefaults;

/**
 * Loader for VICE 3.x snapshots ({@code .vsf}) of a Commodore 64 (bead grm-hqa).
 *
 * <p><b>Main Program.</b> The C64 as the {@code c64} descriptor models it: the snapshot's whole
 * 64 KiB RAM is placed exactly like a 64 KiB PRG would be, so the bytes under BASIC, KERNAL and
 * the I/O area land in the descriptor's RAM overlays ({@code RAM_A000}, {@code RAM_D000},
 * {@code RAM_E000}) while the base address space keeps the descriptor's initial banking with its
 * labelled I/O. A monitor-dump snapshot carries no ROM, so ROM blocks stay uninitialized unless
 * the user supplies the ROM images through the usual options. The banking the CPU actually had
 * at capture time, the CPU registers and the chip state are written to a plate comment on the
 * entry point (the PC at capture) and to Program Info.
 *
 * <p><b>Drive Program.</b> If the snapshot has a {@code DRIVECPU0} module the import returns a
 * second Program, {@code <file> (1541 drive 8)}: a NMOS 6502 with the 1541's 2 KiB RAM at
 * {@code $0000-$07FF}, the two VIAs as labelled volatile I/O and the ROM at {@code $C000-$FFFF}
 * left uninitialized (the project ships no DOS ROM). The map is hand-built here until a real 1541
 * descriptor exists. Code a program runs on a cooperating processor is a second Program of the
 * import, as for the SNES SPC700.
 *
 * <p>Validation lives in {@link #load}: a module this loader needs at a version it does not
 * know fails the import with a message naming the module and version.
 */
public class C64VsfSnapshotLoader extends AbstractDescriptorProgramLoader {
	/** Creates a loader for C64 VICE snapshots. */
	public C64VsfSnapshotLoader() {
	}

	/** The loader name shown by Ghidra. */
	public static final String NAME = "VICE C64 Snapshot (.vsf)";

	/** Language of the drive Program (a plain NMOS 6502). */
	public static final String DRIVE_LANGUAGE_ID = "6502:LE:16:nmos";

	/** Suffix of the drive Program's name. */
	public static final String DRIVE_NAME_SUFFIX = " (1541 drive 8)";

	/** Prefix of the Program Info properties this loader writes. */
	public static final String INFO_PREFIX = "VSF.";

	private static final String FALLBACK_LANGUAGE_ID = "6502:LE:16:nmos";
	private static final String COMPILER_SPEC_ID = "default";
	private static final int HEAD = 37;

	private static final String[] VIA_REGS = { "ORB", "ORA", "DDRB", "DDRA", "T1CL", "T1CH",
		"T1LL", "T1LH", "T2CL", "T2CH", "SR", "ACR", "PCR", "IFR", "IER", "ORA_NH" };

	/** Returns the display name registered for this loader. */
	@Override
	public String getName() {
		return NAME;
	}

	/** Returns the compiled C64 memory-map descriptor. */
	@Override
	protected String getMapPath() {
		return "machines/c64.map";
	}

	/** Returns the descriptor machine identifier. */
	@Override
	protected String getMachineId() {
		return "c64";
	}

	/** Accepts files with the VICE snapshot magic naming a C64 machine. */
	@Override
	public Collection<LoadSpec> findSupportedLoadSpecs(ByteProvider provider) throws IOException {
		List<LoadSpec> specs = new ArrayList<>();
		if (provider.length() < HEAD) {
			return specs;
		}
		if (VsfSnapshot.looksLikeC64(provider.readBytes(0, HEAD))) {
			DescriptorResources.addLoadSpecs(this, getMapPath(), FALLBACK_LANGUAGE_ID,
				COMPILER_SPEC_ID, false, specs);
		}
		return specs;
	}

	private static VsfSnapshot readSnapshot(ByteProvider provider) throws IOException {
		return VsfSnapshot.parse(provider.readBytes(0, provider.length()));
	}

	/** Loads the C64 Program, then adds the drive Program when the snapshot has one. */
	@Override
	protected List<Loaded<Program>> loadProgram(ImporterSettings settings)
			throws IOException, CancelledException {
		List<Loaded<Program>> result = new ArrayList<>(super.loadProgram(settings));
		MessageLog log = settings.log();
		Program drive = null;
		try {
			drive = buildDrive(settings, readSnapshot(settings.provider()));
		}
		catch (IOException | RuntimeException e) {
			log.appendMsg(NAME + ": drive Program skipped: " + e.getMessage());
		}
		if (drive != null) {
			result.add(new Loaded<>(drive, settings.importName() + DRIVE_NAME_SUFFIX,
				settings.provider().getFSRL(), settings.project(), settings.projectRootPath(),
				settings.mirrorFsLayout(), settings.consumer()));
		}
		return result;
	}

	/** Builds the C64 Program. */
	@Override
	public void load(Program program, ImporterSettings settings)
			throws CancelledException, IOException {
		MessageLog log = settings.log();
		VsfSnapshot snap;
		VsfSnapshot.Cpu cpu;
		byte[] ram;
		int data;
		int ddr;
		int exrom;
		int game;
		try {
			snap = readSnapshot(settings.provider());
			cpu = snap.mainCpu();
			ram = snap.ram();
			data = snap.portData();
			ddr = snap.portDdr();
			exrom = snap.exrom();
			game = snap.game();
		}
		catch (IOException e) {
			log.appendMsg(NAME + ": " + e.getMessage() + "; refusing");
			throw e;
		}
		// The RAM under $00/$01 is not the port; show the port registers there.
		ram[0] = (byte) ddr;
		ram[1] = (byte) data;

		JsonObject map = loadMap();
		RetroAnalysisDefaults.apply(program, log, getName());
		FileDataTypeManager gdtMgr = null;
		try {
			gdtMgr = openGdt();
		}
		catch (IOException e) {
			log.appendMsg("Failed to open " + getGdtPath() + ": " + e.getMessage());
		}
		try {
			AddressSpace baseSpace = program.getAddressFactory().getDefaultAddressSpace();
			List<PrgSlice> slices = planSlices(map,
				List.of(new SourceSpan(0, VsfSnapshot.RAM_SIZE, 0)), "VSF RAM");
			List<LoadedSlice> loaded = buildImage(program, new ByteArrayProvider("c64-ram", ram),
				map, gdtMgr, readRomPaths(settings), slices, true, log);
			applySymbolSets(program, baseSpace, map, settings, log);

			int port = (data | ~ddr) & 7;
			String banking = bankingText(port, exrom, game);
			String text = commentText(snap, cpu, data, ddr, banking);
			labelEntry(program, baseSpace, loaded, cpu.pc(), port, text, log);
			Options info = program.getOptions(Program.PROGRAM_INFO);
			info.setString(INFO_PREFIX + "Machine", snap.machine());
			info.setString(INFO_PREFIX + "VICE version",
				snap.viceVersion() == null ? "unknown" : snap.viceVersion());
			info.setString(INFO_PREFIX + "CLK", Long.toString(cpu.clk()));
			info.setString(INFO_PREFIX + "PC", String.format("$%04X", cpu.pc()));
			info.setString(INFO_PREFIX + "Banking", banking);
			info.setString(INFO_PREFIX + "Drive module", snap.has("DRIVECPU0") ? "yes" : "no");
			try {
				VsfSnapshot.Cpu drive = snap.driveCpu(0);
				if (drive != null) {
					// The headless importer analyzes and dumps only the first Program, so the
					// drive's state is also reachable from here.
					info.setString(INFO_PREFIX + "Drive PC", String.format("$%04X", drive.pc()));
				}
			}
			catch (IOException e) {
				log.appendMsg(NAME + ": drive state unreadable: " + e.getMessage());
			}
		}
		finally {
			if (gdtMgr != null) {
				gdtMgr.close();
			}
		}
	}

	/** What each of the three switchable windows shows for port value {@code port} (bits 0-2). */
	static String[] visibleWindows(int port) {
		boolean loram = (port & 1) != 0;
		boolean hiram = (port & 2) != 0;
		boolean charen = (port & 4) != 0;
		String lo = loram && hiram ? "BASIC" : "RAM";
		String chario = !loram && !hiram ? "RAM" : charen ? "IO" : "CHARGEN";
		String hi = hiram ? "KERNAL" : "RAM";
		return new String[] { lo, chario, hi };
	}

	private static String bankingText(int port, int exrom, int game) {
		String[] w = visibleWindows(port);
		String text = String.format("port %%%s: $A000=%s $D000=%s $E000=%s",
			Integer.toBinaryString(port | 8).substring(1), w[0], w[1], w[2]);
		// VICE records EXROM=0 GAME=0 for a machine with no cartridge (verified on a real
		// disk-game snapshot); anything else is a cartridge whose mapping is not modelled.
		if (exrom != 0 || game != 0) {
			text += String.format("; cartridge lines EXROM=%d GAME=%d (cartridge mappings " +
				"are not modelled)", exrom, game);
		}
		return text;
	}

	private String commentText(VsfSnapshot snap, VsfSnapshot.Cpu c, int data, int ddr,
			String banking) {
		StringBuilder sb = new StringBuilder();
		sb.append("VICE snapshot of a ").append(snap.machine());
		if (snap.viceVersion() != null) {
			sb.append(" (VICE ").append(snap.viceVersion()).append(')');
		}
		sb.append(String.format("\nPC=$%04X A=%02X X=%02X Y=%02X SP=%02X P=%02X CLK=%d", c.pc(),
			c.a(), c.x(), c.y(), c.sp(), c.p(), c.clk()));
		sb.append(String.format("\n$00 (DDR)=%02X $01 (data)=%02X", ddr, data));
		sb.append("\nBanked in at capture: ").append(banking);
		sb.append("\nThe RAM image below ROM and I/O is what the program wrote there; ROM " +
			"contents are not in a snapshot (supply ROM images to see them).");
		for (String name : new String[] { "CIA1", "CIA2" }) {
			VsfSnapshot.Cia cia = snap.cia(name);
			if (cia != null) {
				sb.append(String.format("\n%s: TA=%04X (latch %04X) TB=%04X (latch %04X) " +
					"CRA=%02X CRB=%02X IER=%02X", name, cia.timerA(), cia.latchA(), cia.timerB(),
					cia.latchB(), cia.cra(), cia.crb(), cia.ier()));
			}
		}
		VsfSnapshot.Cia cia2 = snap.cia("CIA2");
		if (cia2 != null) {
			int sel = (cia2.ora() | ~cia2.ddra()) & 3;
			sb.append(String.format("\n$DD00&3=%d: VIC bank $%04X", sel, (3 - sel) * 0x4000));
		}
		byte[] vic = snap.vicRegisters();
		if (vic != null) {
			sb.append(String.format("\nVIC-II: $D011=%02X $D016=%02X $D018=%02X", vic[0x11] & 0xFF,
				vic[0x16] & 0xFF, vic[0x18] & 0xFF));
		}
		return sb.toString();
	}

	private void labelEntry(Program program, AddressSpace baseSpace, List<LoadedSlice> loaded,
			int pc, int port, String text, MessageLog log) {
		try {
			String[] w = visibleWindows(port);
			String shown = pc >= 0xE000 ? w[2] : pc >= 0xD000 ? w[1]
					: pc >= 0xA000 && pc < 0xC000 ? w[0] : "RAM";
			// Where ROM or I/O is what the CPU sees, the base space is the honest place; where
			// it sees RAM the bytes live in the placement space (an overlay under ROM).
			Address addr = shown.equals("RAM") ? resolvePrgAddress(program, pc, loaded) : null;
			if (addr == null) {
				addr = baseSpace.getAddress(pc);
			}
			program.getSymbolTable().createLabel(addr, "entry", SourceType.IMPORTED);
			program.getSymbolTable().addExternalEntryPoint(addr);
			program.getListing().setComment(addr, CommentType.PLATE, text);
			MemoryBlock block = program.getMemory().getBlock(addr);
			if (block != null && block.isExecute() && block.isInitialized()) {
				markAsFunction(program, "entry", addr);
			}
			else {
				log.appendMsg("capture PC $" + Integer.toHexString(pc) + " is in " + shown +
					(block == null ? "" : " (block " + block.getName() + ")") +
					"; labelled, no function marked");
			}
		}
		catch (Exception e) {
			log.appendMsg("Failed to set entry point: " + e.getMessage());
		}
	}

	/** Builds the 1541 drive Program, or returns null when the snapshot has no DRIVECPU0. */
	private Program buildDrive(ImporterSettings settings, VsfSnapshot snap) throws IOException {
		VsfSnapshot.Cpu cpu = snap.driveCpu(0);
		if (cpu == null) {
			return null;
		}
		byte[] ram = snap.driveRam(0);
		Language language = getLanguageService().getLanguage(new LanguageID(DRIVE_LANGUAGE_ID));
		CompilerSpec cspec = language.getDefaultCompilerSpec();
		String full = settings.importNameOnly() + DRIVE_NAME_SUFFIX;
		ProgramDB program = new ProgramDB(full, language, cspec, settings.consumer());
		program.setEventsEnabled(false);
		int tx = program.startTransaction("Loading drive");
		boolean ok = false;
		try {
			setProgramProperties(program, settings.provider(), NAME, settings.monitor());
			MessageLog log = settings.log();
			AddressSpace space = program.getAddressFactory().getDefaultAddressSpace();
			MemoryBlockUtils.createInitializedBlock(program, false, "RAM", space.getAddress(0),
				new ByteArrayInputStream(ram), ram.length,
				"1541 RAM $0000-$07FF as captured (drive 8)", NAME, true, true, true, log,
				settings.monitor());
			driveIo(program, space, "VIA1", 0x1800, "serial bus VIA", log);
			driveIo(program, space, "VIA2", 0x1C00, "disk controller VIA", log);
			MemoryBlockUtils.createUninitializedBlock(program, false, "ROM", space.getAddress(0xC000),
				0x4000, "1541 DOS ROM $C000-$FFFF; not in a snapshot and not shipped", NAME,
				true, false, true, log);
			RetroAnalysisDefaults.apply(program, log, NAME);
			Options info = program.getOptions(Program.PROGRAM_INFO);
			info.setString(INFO_PREFIX + "Machine", snap.machine() + " drive 8 (DRIVECPU0)");
			info.setString(INFO_PREFIX + "CLK", Long.toString(cpu.clk()));
			info.setString(INFO_PREFIX + "PC", String.format("$%04X", cpu.pc()));
			String text = String.format("1541 drive 8 at capture: PC=$%04X A=%02X X=%02X Y=%02X " +
				"SP=%02X P=%02X CLK=%d", cpu.pc(), cpu.a(), cpu.x(), cpu.y(), cpu.sp(), cpu.p(),
				cpu.clk());
			if (cpu.pc() < ram.length) {
				Address pc = space.getAddress(cpu.pc());
				program.getSymbolTable().createLabel(pc, "entry", SourceType.IMPORTED);
				program.getSymbolTable().addExternalEntryPoint(pc);
				program.getListing().setComment(pc, CommentType.PLATE, text);
				markAsFunction(program, "entry", pc);
			}
			else {
				Address ramStart = space.getAddress(0);
				program.getListing().setComment(ramStart, CommentType.PLATE,
					text + "\nPC is in the (absent) ROM, so there is no entry point in RAM.");
			}
			ok = true;
			return program;
		}
		catch (Exception e) {
			throw new IOException("could not build the drive Program: " + e, e);
		}
		finally {
			program.endTransaction(tx, true);
			if (!ok) {
				program.release(settings.consumer());
			}
		}
	}

	private static void driveIo(Program program, AddressSpace space, String name, int base,
			String what, MessageLog log) throws Exception {
		MemoryBlock b = MemoryBlockUtils.createUninitializedBlock(program, false, name,
			space.getAddress(base), 0x10, "1541 " + what + " $" + Integer.toHexString(base) +
				"-$" + Integer.toHexString(base + 0xF),
			NAME, true, true, false, log);
		b.setVolatile(true);
		for (int i = 0; i < VIA_REGS.length; i++) {
			program.getSymbolTable().createLabel(space.getAddress(base + i),
				name + "_" + VIA_REGS[i], SourceType.IMPORTED);
		}
	}
}
