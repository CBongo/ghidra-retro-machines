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
import java.util.Arrays;
import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

import com.google.gson.JsonElement;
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
import ghidra.program.model.data.CategoryPath;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeComponent;
import ghidra.program.model.data.FileDataTypeManager;
import ghidra.program.model.data.Structure;
import ghidra.program.model.lang.CompilerSpec;
import ghidra.program.model.lang.Language;
import ghidra.program.model.lang.LanguageID;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.CancelledException;

import retromachines.descriptor.AbstractDescriptorProgramLoader;
import retromachines.descriptor.DescriptorMemory;
import retromachines.descriptor.DescriptorResources;
import retromachines.support.RetroAnalysisDefaults;

/**
 * Loader for VICE 3.x snapshots ({@code .vsf}) of a Commodore 64 (beads grm-hqa, grm-pecl).
 *
 * <p><b>Main Program.</b> The C64 as the {@code c64} descriptor models it: the snapshot's whole
 * 64 KiB RAM is placed exactly like a 64 KiB PRG would be, so the bytes under BASIC, KERNAL and
 * the I/O area land in the descriptor's RAM overlays ({@code RAM_A000}, {@code RAM_D000},
 * {@code RAM_E000}) while the base address space keeps the descriptor's initial banking with its
 * labelled I/O. A monitor-dump snapshot carries no ROM, so ROM blocks stay uninitialized unless
 * the user supplies the ROM images through the usual options. The map does not change with the
 * banking at capture; what the CPU actually saw is recorded instead (see "Capture state"). A
 * cartridge's ROM, when the snapshot carries it in a generic cartridge module, is placed in
 * overlay blocks {@code CART_ROML} ($8000) and {@code CART_ROMH} ($A000, or $E000 for Ultimax)
 * that do not touch the RAM view. Banked cartridges (type C64GS, Super Games ...) have their type
 * and register bytes recorded and the ROM is not mapped, because bank semantics are not guessed.
 *
 * <p><b>Drive Programs.</b> Each active drive (a {@code DRIVECPU<n>} module; unit {@code 8 + n})
 * becomes its own Program, {@code <file> (<model> drive <unit>)}, e.g. {@code x.vsf (1571 drive
 * 9)}: code a program runs on a cooperating processor is a second Program of the import, as for
 * the SNES SPC700. The memory map comes from a drive descriptor chosen by the VICE drive type (a
 * decimal model number, the dword at {@code DRIVE<8+n>} body offset 40): {@code
 * machines/cbm-drive-<model>.yaml}, compiled to {@code data/machines/cbm-drive-<model>.map}. A
 * new drive model is a new descriptor, with no code change. The RAM bytes are the module's body
 * from offset 92 (length body less 104, so 2 KiB or 8 KiB); an unknown model falls back to the
 * 1541 map with a log warning, or to RAM alone when the RAM size disagrees with the map. The ROM
 * is left uninitialized (the project ships no DOS ROM).
 *
 * <p><b>Capture state.</b> The snapshot knows what a file import cannot: the banking and
 * cartridge lines the CPU ran under, the registers, the chip state. They are written to the
 * Program Info under these keys, read back with {@link VsfCaptureState}. Byte values are
 * {@code $XX}, words {@code $XXXX}, clocks and counts decimal.
 * <ul>
 * <li>{@code VSF.Machine}, {@code VSF.VICE.Version} ({@code unknown} for an old file),
 * {@code VSF.Modules} (comma-separated, file order), {@code VSF.Drives} (active units, e.g.
 * {@code 8,9}; empty for none).
 * <li>{@code VSF.CPU.PC/A/X/Y/SP/P/CLK}: the main CPU at capture.
 * <li>{@code VSF.Port.DDR} ($00), {@code VSF.Port.Data} ($01), {@code VSF.Port.Effective}
 * ({@code (data | ~ddr) & 7}).
 * <li>{@code VSF.Banking} = {@code %<CHAREN><HIRAM><LORAM>/<mode>} with mode one of
 * {@code NONE, 8K, 16K, ULTIMAX} (the cartridge lines at capture); {@code
 * VSF.Banking.Windows}, e.g. {@code $8000=RAM $A000=BASIC $D000=IO $E000=KERNAL}, values among
 * {@code RAM, BASIC, KERNAL, CHARGEN, IO, ROML, ROMH, OPEN} (cartridge visibility is the usual
 * simplification: ROM shows when LORAM and HIRAM are both set, always for Ultimax).
 * <li>{@code VSF.Cart.EXROM}, {@code VSF.Cart.GAME}: VICE's asserted flags ({@code 1} = line
 * pulled low) at capture, from C64MEM: (0,0) none, (1,0) 8K, (1,1) 16K, (0,1) Ultimax; they follow
 * the live state, so a cartridge that switched itself off reads (0,0). {@code VSF.Cart.Mode}
 * ({@code NONE/8K/16K/ULTIMAX} from them), {@code VSF.Cart.Type} (C64CART type id, signed
 * decimal, or {@code none}), {@code VSF.Cart.Module} (the ROM module name or {@code none}),
 * {@code VSF.Cart.RomBytes}, {@code VSF.Cart.Regs} (hex digits of a banked cartridge's register
 * bytes, else empty), {@code VSF.Cart.Mapped} ({@code yes} when the ROM is in {@code
 * CART_ROML/ROMH}).
 * <li>{@code VSF.VIC.Bank} ($DD00 low bits decoded: $0000, $4000, $8000 or $C000), {@code
 * VSF.VIC.D011/D016/D018}, {@code VSF.VIC.Regs} (the 47 registers, hex digits).
 * <li>{@code VSF.CIA1.<r>} and {@code VSF.CIA2.<r>} for r in {@code ORA ORB DDRA DDRB TA TB LatchA
 * LatchB CRA CRB IER}.
 * <li>{@code VSF.Glue.Raw}: the bytes of the GLUE (C64GLUE) module as hex digits.
 * <li>{@code VSF.Drive<unit>.Model} (decimal model number), {@code .Map} (the descriptor id
 * used, {@code cbm1541}, or {@code ram-only}; drive Programs only), {@code .RamBytes}, {@code .PC
 * .A .X .Y .SP .P .CLK}.
 * </ul>
 * A drive Program carries {@code VSF.Machine}, {@code VSF.Unit} (decimal) and its own {@code
 * VSF.Drive<unit>.*} keys.
 *
 * <p><b>Module names drift between VICE builds</b>: {@code MAINC64CPU} 1.5 is {@code MAINCPU}
 * 1.4, {@code VIC-IISC} 1.4 is {@code VIC-II} 1.3, {@code C64GLUE} is {@code GLUE}; the renamed
 * forms are accepted. Validation lives in {@link #load}: a module this loader needs at a major
 * version it does not know fails the import with a message naming the module and version.
 */
public class C64VsfSnapshotLoader extends AbstractDescriptorProgramLoader {
	/** Creates a loader for C64 VICE snapshots. */
	public C64VsfSnapshotLoader() {
	}

	/** The loader name shown by Ghidra. */
	public static final String NAME = "VICE C64 Snapshot (.vsf)";

	/** Language of a drive Program when its descriptor does not name one (a plain NMOS 6502). */
	public static final String DRIVE_LANGUAGE_ID = "6502:LE:16:nmos";

	/** Prefix of the Program Info properties this loader writes. */
	public static final String INFO_PREFIX = VsfCaptureState.PREFIX;

	/** The drive model whose map is used when a model has no descriptor. */
	static final int FALLBACK_DRIVE_MODEL = 1541;

	private static final String FALLBACK_LANGUAGE_ID = "6502:LE:16:nmos";
	private static final String COMPILER_SPEC_ID = "default";
	private static final int HEAD = 37;
	private static final int UNITS = 4;
	private static final String CART_ROML = "CART_ROML";
	private static final String CART_ROMH = "CART_ROMH";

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

	/** The display name of a drive model: 1542 is VICE's number for the 1541-II. */
	static String modelLabel(int model) {
		return model == 1542 ? "1541-II" : Integer.toString(model);
	}

	/** Loads the C64 Program, then one Program per active drive. */
	@Override
	protected List<Loaded<Program>> loadProgram(ImporterSettings settings)
			throws IOException, CancelledException {
		List<Loaded<Program>> result = new ArrayList<>(super.loadProgram(settings));
		MessageLog log = settings.log();
		VsfSnapshot snap;
		try {
			snap = readSnapshot(settings.provider());
		}
		catch (IOException e) {
			log.appendMsg(NAME + ": drive Programs skipped: " + e.getMessage());
			return result;
		}
		for (int index : activeDrives(snap)) {
			try {
				int model = snap.driveType(index);
				String name = settings.importNameOnly() + " (" +
					modelLabel(model == 0 ? FALLBACK_DRIVE_MODEL : model) + " drive " +
					(8 + index) + ")";
				Program drive = buildDrive(settings, snap, index, name);
				result.add(new Loaded<>(drive, name, settings.provider().getFSRL(),
					settings.project(), settings.projectRootPath(), settings.mirrorFsLayout(),
					settings.consumer()));
			}
			catch (IOException | RuntimeException e) {
				log.appendMsg(NAME + ": drive " + (8 + index) + " Program skipped: " +
					e.getMessage());
			}
		}
		return result;
	}

	/** Indices (0 for unit 8) of the drives with an emulated CPU, ascending. */
	private static List<Integer> activeDrives(VsfSnapshot snap) {
		List<Integer> out = new ArrayList<>();
		for (int i = 0; i < UNITS; i++) {
			if (snap.has("DRIVECPU" + i)) {
				out.add(i);
			}
		}
		return out;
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

			VsfSnapshot.Cart cart = snap.cart();
			boolean mapped = mapCart(program, baseSpace, cart, settings, log);
			int port = (data | ~ddr) & 7;
			String mode = cartMode(exrom, game);
			String[] windows = windows(port, exrom, game);
			String banking = bankingToken(port, mode);
			String text = commentText(snap, cpu, data, ddr, port, mode, windows, cart);
			labelEntry(program, baseSpace, loaded, cpu.pc(), windows, mapped, text, log);
			recordState(program, snap, cpu, data, ddr, port, exrom, game, mode, banking, windows,
				cart, mapped);
		}
		finally {
			if (gdtMgr != null) {
				gdtMgr.close();
			}
		}
	}

	// ------------------------------------------------------------------
	// Banking and cartridge lines
	// ------------------------------------------------------------------

	/** The cartridge mapping VICE's asserted EXROM/GAME flags select. */
	static String cartMode(int exrom, int game) {
		if (exrom != 0) {
			return game != 0 ? "16K" : "8K";
		}
		return game != 0 ? "ULTIMAX" : "NONE";
	}

	/**
	 * What the CPU sees at {@code $8000}, {@code $A000}, {@code $D000} and {@code $E000} for port
	 * value {@code port} (bits 0-2) and the cartridge lines. ROM from a cartridge is shown when
	 * LORAM and HIRAM are both set (always for Ultimax); finer PLA cases are not modelled.
	 */
	static String[] windows(int port, int exrom, int game) {
		boolean loram = (port & 1) != 0;
		boolean hiram = (port & 2) != 0;
		boolean charen = (port & 4) != 0;
		String mode = cartMode(exrom, game);
		if (mode.equals("ULTIMAX")) {
			return new String[] { "ROML", "OPEN", "IO", "ROMH" };
		}
		boolean cartVisible = loram && hiram;
		String w8 = !mode.equals("NONE") && cartVisible ? "ROML" : "RAM";
		String wa = mode.equals("16K") && cartVisible ? "ROMH" : loram && hiram ? "BASIC" : "RAM";
		String wd = !loram && !hiram ? "RAM" : charen ? "IO" : "CHARGEN";
		String we = hiram ? "KERNAL" : "RAM";
		return new String[] { w8, wa, wd, we };
	}

	private static String bankingToken(int port, String mode) {
		return "%" + Integer.toBinaryString(port | 8).substring(1) + "/" + mode;
	}

	// ------------------------------------------------------------------
	// Cartridge ROM
	// ------------------------------------------------------------------

	/**
	 * Places a generic cartridge's ROM in the overlay blocks {@code CART_ROML} and {@code
	 * CART_ROMH}; returns whether anything was mapped. Placement follows the cartridge type, not
	 * the live lines: a game can switch its cartridge off after boot.
	 */
	private boolean mapCart(Program program, AddressSpace baseSpace, VsfSnapshot.Cart cart,
			ImporterSettings settings, MessageLog log) {
		if (!cart.present()) {
			return false;
		}
		if (cart.rom() == null) {
			log.appendMsg(NAME + ": cartridge type " + cart.typeId() +
				" has no ROM module in the snapshot; nothing mapped");
			return false;
		}
		if (!cart.romModule().equals("CARTGENERIC")) {
			log.appendMsg(NAME + ": cartridge type " + cart.typeId() + " (" + cart.romModule() +
				", " + cart.rom().length + " bytes) is banked; its type and register bytes are " +
				"recorded in Program Info and the ROM is not mapped (bank semantics are not guessed)");
			return false;
		}
		byte[] rom = cart.rom();
		int len = rom.length;
		boolean ultimax = cart.typeId() == -6;
		boolean sixteen =
			cart.typeId() == -2 || (cart.typeId() != -3 && !ultimax && len == 0x4000);
		try {
			if (ultimax) {
				// A 16K window with the 8K in its upper half; ROMH is at $E000.
				int off = len >= 0x4000 ? len - 0x2000 : 0;
				addCartBlock(program, baseSpace, CART_ROMH, 0xE000, rom, off, 0x2000,
					"cartridge ROMH (Ultimax) $E000-$FFFF", settings, log);
				return true;
			}
			if (len < 0x2000) {
				log.appendMsg(NAME + ": generic cartridge ROM is only " + len + " bytes; not mapped");
				return false;
			}
			addCartBlock(program, baseSpace, CART_ROML, 0x8000, rom, 0, 0x2000,
				"cartridge ROML $8000-$9FFF", settings, log);
			if (sixteen && len >= 0x4000) {
				addCartBlock(program, baseSpace, CART_ROMH, 0xA000, rom, 0x2000, 0x2000,
					"cartridge ROMH $A000-$BFFF", settings, log);
			}
			return true;
		}
		catch (Exception e) {
			log.appendMsg(NAME + ": cartridge ROM not mapped: " + e.getMessage());
			return false;
		}
	}

	private void addCartBlock(Program program, AddressSpace baseSpace, String name, int start,
			byte[] rom, int off, int length, String comment, ImporterSettings settings,
			MessageLog log) throws Exception {
		MemoryBlockUtils.createInitializedBlock(program, true, name, baseSpace.getAddress(start),
			new ByteArrayInputStream(rom, off, length), length, comment, NAME, true, false, true,
			log, settings.monitor());
	}

	// ------------------------------------------------------------------
	// Capture state
	// ------------------------------------------------------------------

	private static String hex2(int v) {
		return String.format("$%02X", v & 0xFF);
	}

	private static String hex4(int v) {
		return String.format("$%04X", v & 0xFFFF);
	}

	private static String hexDigits(byte[] b) {
		StringBuilder sb = new StringBuilder();
		for (byte x : b) {
			sb.append(String.format("%02X", x & 0xFF));
		}
		return sb.toString();
	}

	private static void putCpu(Options info, String prefix, VsfSnapshot.Cpu c) {
		info.setString(prefix + "PC", hex4(c.pc()));
		info.setString(prefix + "A", hex2(c.a()));
		info.setString(prefix + "X", hex2(c.x()));
		info.setString(prefix + "Y", hex2(c.y()));
		info.setString(prefix + "SP", hex2(c.sp()));
		info.setString(prefix + "P", hex2(c.p()));
		info.setString(prefix + "CLK", Long.toString(c.clk()));
	}

	private void recordState(Program program, VsfSnapshot snap, VsfSnapshot.Cpu cpu, int data,
			int ddr, int port, int exrom, int game, String mode, String banking, String[] w,
			VsfSnapshot.Cart cart, boolean mapped) {
		Options info = program.getOptions(Program.PROGRAM_INFO);
		String p = INFO_PREFIX;
		info.setString(p + "Machine", snap.machine());
		info.setString(p + "VICE.Version",
			snap.viceVersion() == null ? "unknown" : snap.viceVersion());
		info.setString(p + "Modules", String.join(",", snap.moduleNames()));
		putCpu(info, p + "CPU.", cpu);
		info.setString(VsfCaptureState.PORT_DDR, hex2(ddr));
		info.setString(VsfCaptureState.PORT_DATA, hex2(data));
		info.setString(VsfCaptureState.PORT_EFFECTIVE, hex2(port));
		info.setString(VsfCaptureState.BANKING, banking);
		info.setString(VsfCaptureState.BANKING_WINDOWS,
			String.format("$8000=%s $A000=%s $D000=%s $E000=%s", w[0], w[1], w[2], w[3]));
		info.setString(VsfCaptureState.CART_EXROM, Integer.toString(exrom));
		info.setString(VsfCaptureState.CART_GAME, Integer.toString(game));
		info.setString(VsfCaptureState.CART_MODE, mode);
		info.setString(VsfCaptureState.CART_TYPE,
			cart.present() ? Integer.toString(cart.typeId()) : "none");
		info.setString(p + "Cart.Module", cart.romModule() == null ? "none" : cart.romModule());
		info.setString(p + "Cart.RomBytes",
			Integer.toString(cart.rom() == null ? 0 : cart.rom().length));
		info.setString(p + "Cart.Regs", cartRegisters(cart));
		info.setString(p + "Cart.Mapped", mapped ? "yes" : "no");

		for (String name : new String[] { "CIA1", "CIA2" }) {
			VsfSnapshot.Cia c = snap.cia(name);
			if (c != null) {
				String k = p + name + ".";
				info.setString(k + "ORA", hex2(c.ora()));
				info.setString(k + "ORB", hex2(c.orb()));
				info.setString(k + "DDRA", hex2(c.ddra()));
				info.setString(k + "DDRB", hex2(c.ddrb()));
				info.setString(k + "TA", hex4(c.timerA()));
				info.setString(k + "TB", hex4(c.timerB()));
				info.setString(k + "LatchA", hex4(c.latchA()));
				info.setString(k + "LatchB", hex4(c.latchB()));
				info.setString(k + "CRA", hex2(c.cra()));
				info.setString(k + "CRB", hex2(c.crb()));
				info.setString(k + "IER", hex2(c.ier()));
			}
		}
		VsfSnapshot.Cia cia2 = snap.cia("CIA2");
		if (cia2 != null) {
			info.setString(VsfCaptureState.VIC_BANK, hex4(vicBase(cia2)));
		}
		byte[] vic = snap.vicRegisters();
		if (vic != null) {
			info.setString(p + "VIC.D011", hex2(vic[0x11]));
			info.setString(p + "VIC.D016", hex2(vic[0x16]));
			info.setString(p + "VIC.D018", hex2(vic[0x18]));
			info.setString(p + "VIC.Regs", hexDigits(vic));
		}
		byte[] glue = snap.glue();
		if (glue != null) {
			info.setString(p + "Glue.Raw", hexDigits(glue));
		}

		List<String> units = new ArrayList<>();
		for (int index : activeDrives(snap)) {
			units.add(Integer.toString(8 + index));
			try {
				recordDrive(info, snap, index);
			}
			catch (IOException e) {
				info.setString(p + "Drive" + (8 + index) + ".Error", String.valueOf(e.getMessage()));
			}
		}
		info.setString(VsfCaptureState.DRIVES, String.join(",", units));
	}

	private static String cartRegisters(VsfSnapshot.Cart cart) {
		if (cart.rom() == null) {
			return "";
		}
		int n = switch (cart.romModule()) {
			case "CARTGS" -> 2;
			case "CARTSUPERGAMES" -> 4;
			default -> 0;
		};
		return hexDigits(Arrays.copyOf(cart.rom(), Math.min(n, cart.rom().length)));
	}

	private static int vicBase(VsfSnapshot.Cia cia2) {
		int sel = (cia2.ora() | ~cia2.ddra()) & 3;
		return (3 - sel) * 0x4000;
	}

	/** Records {@code VSF.Drive<unit>.*} for drive {@code index}. */
	private static void recordDrive(Options info, VsfSnapshot snap, int index) throws IOException {
		VsfSnapshot.Cpu c = snap.driveCpu(index);
		if (c == null) {
			return;
		}
		String k = INFO_PREFIX + "Drive" + (8 + index) + ".";
		info.setString(k + "Model", Integer.toString(snap.driveType(index)));
		info.setString(k + "RamBytes", Integer.toString(snap.driveRam(index).length));
		putCpu(info, k, c);
	}

	private String commentText(VsfSnapshot snap, VsfSnapshot.Cpu c, int data, int ddr, int port,
			String mode, String[] w, VsfSnapshot.Cart cart) {
		StringBuilder sb = new StringBuilder();
		sb.append("VICE snapshot of a ").append(snap.machine());
		if (snap.viceVersion() != null) {
			sb.append(" (VICE ").append(snap.viceVersion()).append(')');
		}
		sb.append(String.format("\nPC=$%04X A=%02X X=%02X Y=%02X SP=%02X P=%02X CLK=%d", c.pc(),
			c.a(), c.x(), c.y(), c.sp(), c.p(), c.clk()));
		sb.append(String.format("\n$00 (DDR)=%02X $01 (data)=%02X", ddr, data));
		sb.append(String.format("\nBanked in at capture: port %%%s: $A000=%s $D000=%s $E000=%s",
			Integer.toBinaryString(port | 8).substring(1), w[1], w[2], w[3]));
		if (!mode.equals("NONE")) {
			sb.append(String.format("; cartridge %s (type %d, %s): $8000=%s", mode, cart.typeId(),
				cart.romModule() == null ? "no ROM module" : cart.romModule(), w[0]));
		}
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
			sb.append(String.format("\n$DD00&3=%d: VIC bank $%04X", sel, vicBase(cia2)));
		}
		byte[] vic = snap.vicRegisters();
		if (vic != null) {
			sb.append(String.format("\nVIC-II: $D011=%02X $D016=%02X $D018=%02X", vic[0x11] & 0xFF,
				vic[0x16] & 0xFF, vic[0x18] & 0xFF));
		}
		return sb.toString();
	}

	private void labelEntry(Program program, AddressSpace baseSpace, List<LoadedSlice> loaded,
			int pc, String[] w, boolean cartMapped, String text, MessageLog log) {
		try {
			String shown = pc >= 0xE000 ? w[3] : pc >= 0xD000 ? w[2] : pc >= 0xC000 ? "RAM"
					: pc >= 0xA000 ? w[1] : pc >= 0x8000 ? w[0] : "RAM";
			Address addr = null;
			if (cartMapped && (shown.equals("ROML") || shown.equals("ROMH"))) {
				AddressSpace cs = program.getAddressFactory()
						.getAddressSpace(shown.equals("ROML") ? CART_ROML : CART_ROMH);
				if (cs != null && cs.isOverlaySpace()) {
					Address a = cs.getAddressInThisSpaceOnly(pc);
					if (program.getMemory().contains(a)) {
						addr = a;
					}
				}
			}
			// Where ROM or I/O is what the CPU sees, the base space is the honest place; where
			// it sees RAM the bytes live in the placement space (an overlay under ROM).
			if (addr == null && shown.equals("RAM")) {
				addr = resolvePrgAddress(program, pc, loaded);
			}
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

	// ------------------------------------------------------------------
	// Drives
	// ------------------------------------------------------------------

	/** The compiled descriptor for a drive model, by naming convention. */
	static String driveMapPath(int model) {
		return "machines/cbm-drive-" + model + ".map";
	}

	/** Builds the Program of the drive with index {@code index} (unit {@code 8 + index}). */
	private Program buildDrive(ImporterSettings settings, VsfSnapshot snap, int index, String name)
			throws IOException {
		MessageLog log = settings.log();
		int unit = 8 + index;
		VsfSnapshot.Cpu cpu = snap.driveCpu(index);
		byte[] ram = snap.driveRam(index);
		int model = snap.driveType(index);

		// Pick the descriptor: the model's own, else the 1541's with a warning.
		int mapModel = model;
		JsonObject map = null;
		if (model != 0) {
			try {
				map = DescriptorResources.loadMap(driveMapPath(model));
			}
			catch (IOException e) {
				log.appendMsg(NAME + ": drive " + unit + ": no descriptor for drive model " + model +
					" (" + driveMapPath(model) + "); trying the 1541 map");
			}
		}
		else {
			log.appendMsg(NAME + ": drive " + unit + ": the snapshot records no drive model " +
				"(DRIVE" + unit + " missing or type 0); trying the 1541 map");
		}
		if (map == null) {
			mapModel = FALLBACK_DRIVE_MODEL;
			map = DescriptorResources.loadMap(driveMapPath(mapModel));
		}
		JsonObject ramRegion = ramRegion(map);
		boolean ramOnly = ramRegion == null ||
			ramRegion.get("end").getAsLong() - ramRegion.get("start").getAsLong() + 1 != ram.length;
		if (ramOnly) {
			log.appendMsg(NAME + ": drive " + unit + ": RAM is " + ram.length +
				" bytes, which the cbm-drive-" + mapModel + " map does not expect; loading RAM only");
		}
		String mapId = ramOnly ? "ram-only" : map.getAsJsonObject("system").get("id").getAsString();

		Language language = getLanguageService().getLanguage(
			new LanguageID(DescriptorResources.resolveLanguageId(map, DRIVE_LANGUAGE_ID)));
		CompilerSpec cspec = language.getDefaultCompilerSpec();
		ProgramDB program = new ProgramDB(name, language, cspec, settings.consumer());
		program.setEventsEnabled(false);
		int tx = program.startTransaction("Loading drive");
		boolean ok = false;
		FileDataTypeManager gdt = null;
		try {
			setProgramProperties(program, settings.provider(), NAME, settings.monitor());
			AddressSpace space = program.getAddressFactory().getDefaultAddressSpace();
			String label = modelLabel(mapModel);
			String ramComment = "drive RAM as captured (drive " + unit + ")";
			if (ramOnly) {
				MemoryBlockUtils.createInitializedBlock(program, false, "RAM", space.getAddress(0),
					new ByteArrayInputStream(ram), ram.length, ramComment, NAME, true, true, true,
					log, settings.monitor());
			}
			else {
				String mapPath = driveMapPath(mapModel);
				try {
					gdt = DescriptorResources.openGdt(mapPath.replace(".map", ".gdt"));
				}
				catch (IOException e) {
					log.appendMsg(NAME + ": no data types for " + mapPath + ": " + e.getMessage());
				}
				for (JsonElement el : map.getAsJsonArray("regions")) {
					JsonObject region = el.getAsJsonObject();
					if (region.equals(ramRegion)) {
						MemoryBlockUtils.createInitializedBlock(program, false,
							region.get("name").getAsString(), space.getAddress(0),
							new ByteArrayInputStream(ram), ram.length, ramComment, NAME, true, true,
							true, log, settings.monitor());
					}
					else {
						DescriptorMemory.createRegionBlock(program, space, region, mapPath, gdt,
							log);
						labelRegisters(program, space, region, gdt);
					}
				}
			}
			RetroAnalysisDefaults.apply(program, log, NAME);
			Options info = program.getOptions(Program.PROGRAM_INFO);
			info.setString(INFO_PREFIX + "Machine", snap.machine() + " " + label + " drive " + unit +
				" (DRIVECPU" + index + ")");
			info.setString(INFO_PREFIX + "Unit", Integer.toString(unit));
			recordDrive(info, snap, index);
			info.setString(INFO_PREFIX + "Drive" + unit + ".Map", mapId);
			String text = String.format("%s drive %d at capture: PC=$%04X A=%02X X=%02X Y=%02X " +
				"SP=%02X P=%02X CLK=%d", label, unit, cpu.pc(), cpu.a(), cpu.x(), cpu.y(), cpu.sp(),
				cpu.p(), cpu.clk());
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
			if (gdt != null) {
				gdt.close();
			}
			program.endTransaction(tx, true);
			if (!ok) {
				program.release(settings.consumer());
			}
		}
	}

	/** The descriptor's RAM region at address 0 (the drive's RAM), or null. */
	private static JsonObject ramRegion(JsonObject map) {
		for (JsonElement el : map.getAsJsonArray("regions")) {
			JsonObject r = el.getAsJsonObject();
			if (r.get("kind").getAsString().equals("ram") && r.get("start").getAsLong() == 0) {
				return r;
			}
		}
		return null;
	}

	/** Labels every field of a typed I/O region {@code <region>_<field>}. */
	private static void labelRegisters(Program program, AddressSpace space, JsonObject region,
			FileDataTypeManager gdt) throws Exception {
		if (gdt == null || !region.has("type")) {
			return;
		}
		DataType type = gdt.getDataType(CategoryPath.ROOT, region.get("type").getAsString());
		if (!(type instanceof Structure st)) {
			return;
		}
		long start = region.get("start").getAsLong();
		String prefix = region.get("name").getAsString();
		Map<Integer, String> fields = new TreeMap<>();
		for (DataTypeComponent c : st.getDefinedComponents()) {
			if (c.getFieldName() != null) {
				fields.put(c.getOffset(), c.getFieldName());
			}
		}
		for (Map.Entry<Integer, String> f : fields.entrySet()) {
			program.getSymbolTable().createLabel(space.getAddress(start + f.getKey()),
				prefix + "_" + f.getValue(), SourceType.IMPORTED);
		}
	}
}
