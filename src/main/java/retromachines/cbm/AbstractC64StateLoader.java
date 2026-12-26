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
import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.function.IntFunction;
import java.util.function.IntUnaryOperator;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;

import ghidra.app.util.MemoryBlockUtils;
import ghidra.app.util.Option;
import ghidra.app.util.OptionUtils;
import ghidra.app.util.bin.ByteArrayProvider;
import ghidra.app.util.bin.ByteProvider;
import ghidra.app.util.importer.MessageLog;
import ghidra.app.util.opinion.LoadSpec;
import ghidra.app.util.opinion.Loaded;
import ghidra.app.util.opinion.Loader;
import ghidra.framework.model.DomainObject;
import ghidra.framework.options.Options;
import ghidra.framework.preferences.Preferences;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.data.CategoryPath;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeComponent;
import ghidra.program.model.data.FileDataTypeManager;
import ghidra.program.model.data.Structure;
import ghidra.program.model.data.Undefined1DataType;
import ghidra.program.model.lang.CompilerSpec;
import ghidra.program.model.lang.Language;
import ghidra.program.model.lang.LanguageID;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.SystemUtilities;
import ghidra.util.exception.CancelledException;

import retromachines.descriptor.AbstractDescriptorProgramLoader;
import retromachines.descriptor.DescriptorMemory;
import retromachines.descriptor.DescriptorResources;
import retromachines.support.OptionTooltip;
import retromachines.support.RetroAnalysisDefaults;
import retromachines.support.RomFileOption;

/**
 * Builds Programs from a C64 that was stopped mid-run (beads grm-hqa, grm-pecl, grm-5c93.2). A
 * subclass says where the {@link C64MachineState} comes from.
 *
 * <p><b>Main Program.</b> The C64 as the {@code c64} descriptor models it: the whole 64 KiB RAM is
 * placed exactly like a 64 KiB PRG would be, so the bytes under BASIC, KERNAL and the I/O area land
 * in the descriptor's RAM overlays ({@code RAM_A000}, {@code RAM_D000}, {@code RAM_E000}) while the
 * base address space keeps the descriptor's initial banking with its labelled I/O. ROM blocks stay
 * uninitialized unless the user supplies the ROM images through the usual options. The map does not
 * change with the banking at capture; what the CPU actually saw is recorded instead (see "Capture
 * state"). A generic cartridge's ROM is placed in overlay blocks {@code CART_ROML} ($8000) and
 * {@code CART_ROMH} ($A000, or $E000 for Ultimax) that do not touch the RAM view. Banked cartridges
 * (type C64GS, Super Games ...) have their type and register bytes recorded and the ROM is not
 * mapped, because bank semantics are not guessed.
 *
 * <p><b>Drive Programs.</b> Each drive of the state becomes its own Program, {@code <file> (<model>
 * drive <unit>)}, e.g. {@code x.vsf (1571 drive 9)}: code a program runs on a cooperating processor
 * is a second Program of the import, as for the SNES SPC700. The memory map and the names of the DOS's
 * variables and routines come from a drive
 * descriptor chosen by the decimal model number: {@code machines/cbm-drive-<model>.yaml}, compiled
 * to {@code data/machines/cbm-drive-<model>.map}. A new drive model is a new descriptor, with no
 * code change. An unknown model falls back to the 1541 map with a log warning, or to RAM alone when
 * the RAM size disagrees with the map. The project ships no DOS ROM: the ROM is left uninitialized
 * unless {@link #DRIVE_ROM_OPTION} names one of the size this drive's map expects.
 *
 * <p><b>Capture state.</b> A running machine knows what a file import cannot: the banking and
 * cartridge lines the CPU ran under, the registers, the chip state. They are written to the Program
 * Info under these keys, read back with {@link EmuState}. Byte values are {@code $XX}, words
 * {@code $XXXX}, clocks and counts decimal. Every key starts with {@code EMUSTATE.}, left out here.
 * <ul>
 * <li>{@code Source} (what the state came from, {@link C64MachineState#source()}), {@code Machine},
 * {@code Drives} (active units, e.g. {@code 8,9}; empty for none), and whatever only this source
 * has ({@link C64MachineState#sourceInfo()}).
 * <li>{@code CPU.PC/A/X/Y/SP/P/CLK}: the main CPU at capture; a value the source does not know
 * has no key.
 * <li>{@code LiveCode}: the interrupt handlers and calls in flight that {@link C64LiveCode} found,
 * {@code <label>=<address>} separated by commas, or {@code none}; each is an entry point as well.
 * <li>{@code Port.DDR} ($00), {@code Port.Data} ($01), {@code Port.Effective}
 * ({@code (data | ~ddr) & 7}).
 * <li>{@code Banking} = {@code %<CHAREN><HIRAM><LORAM>/<mode>} with mode one of {@code NONE, 8K,
 * 16K, ULTIMAX} (the cartridge lines at capture); {@code Banking.Windows}, e.g. {@code $8000=RAM
 * $A000=BASIC $D000=IO $E000=KERNAL}, values among {@code RAM, BASIC, KERNAL, CHARGEN, IO, ROML,
 * ROMH, OPEN} (cartridge visibility is the usual simplification: ROM shows when LORAM and HIRAM are
 * both set, always for Ultimax).
 * <li>{@code Cart.EXROM}, {@code Cart.GAME}: asserted flags ({@code 1} = line pulled low) at
 * capture: (0,0) none, (1,0) 8K, (1,1) 16K, (0,1) Ultimax; they follow the live state, so a
 * cartridge that switched itself off reads (0,0). {@code Cart.Mode} ({@code NONE/8K/16K/ULTIMAX}
 * from them), {@code Cart.Type} (VICE's type id, signed decimal, or {@code none}),
 * {@code Cart.Module} (the ROM module name or {@code none}), {@code Cart.RomBytes},
 * {@code Cart.Regs} (hex digits of a banked cartridge's register bytes, else empty),
 * {@code Cart.Mapped} ({@code yes} when the ROM is in {@code CART_ROML/ROMH}).
 * <li>{@code VIC.Bank} ($DD00 low bits decoded: $0000, $4000, $8000 or $C000),
 * {@code VIC.D011/D016/D018}, {@code VIC.Regs} (the 47 registers, hex digits).
 * <li>{@code CIA1.<r>} and {@code CIA2.<r>} for r in {@code ORA ORB DDRA DDRB TA TB LatchA LatchB
 * CRA CRB IER}.
 * <li>{@code Drive<unit>.Model} (decimal model number), {@code .Map} (the descriptor id used,
 * {@code cbm1541}, or {@code ram-only}; drive Programs only), {@code .RamBytes}, {@code .PC .A .X .Y
 * .SP .P .CLK}.
 * </ul>
 * A drive Program carries {@code Source}, {@code Machine}, {@code Unit} (decimal) and its own
 * {@code Drive<unit>.*} keys.
 */
abstract class AbstractC64StateLoader extends AbstractDescriptorProgramLoader {

	/** Language of a drive Program when its descriptor does not name one (a plain NMOS 6502). */
	public static final String DRIVE_LANGUAGE_ID = "6502:LE:16:nmos";

	/** The drive model whose map is used when a model has no descriptor. */
	static final int FALLBACK_DRIVE_MODEL = 1541;

	/** The option naming the user's own drive DOS ROM. */
	static final String DRIVE_ROM_OPTION = "Drive DOS ROM path";
	private static final String DRIVE_ROM_ARG = Loader.COMMAND_LINE_ARG_PREFIX + "-driveRom";
	private static final String DRIVE_ROM_PREFERENCE = "retromachines.c64.driveRomPath";
	/** The ROM sizes the drive descriptors have: 1540/1541 and 1570/1571/1581. */
	private static final List<Long> DRIVE_ROM_SIZES = List.of(0x4000L, 0x8000L);

	private static final int RAM_SIZE = 0x10000;
	private static final String CART_ROML = "CART_ROML";
	private static final String CART_ROMH = "CART_ROMH";

	/**
	 * Reads the machine to import.
	 *
	 * @param settings the import
	 * @return the stopped machine
	 * @throws IOException with a message for the log when there is none to import
	 * @throws CancelledException if the user cancels
	 */
	protected abstract C64MachineState readState(ImporterSettings settings)
			throws IOException, CancelledException;

	/**
	 * Adds what only this source knows to the finished C64 Program. Does nothing here.
	 *
	 * @param program the C64 Program
	 * @param state the machine it was built from
	 * @param loaded where the RAM was placed, for {@link #resolvePrgAddress}
	 * @param log the import log
	 */
	protected void annotateMain(Program program, C64MachineState state, List<LoadedSlice> loaded,
			MessageLog log) {
		// nothing more to say
	}

	/**
	 * Adds what only this source knows to a finished drive Program. Does nothing here.
	 *
	 * @param program the drive Program
	 * @param state the machine it was built from
	 * @param index the drive index, 0 for unit 8
	 * @throws Exception if the Program cannot be changed; the drive is then skipped
	 */
	protected void annotateDrive(Program program, C64MachineState state, int index)
			throws Exception {
		// nothing more to say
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

	/** The shared options and the drive's ROM. */
	@Override
	public List<Option> getDefaultOptions(ByteProvider provider, LoadSpec loadSpec,
			DomainObject domainObject, boolean loadIntoProgram, boolean mirrorFsLayout) {
		List<Option> options = super.getDefaultOptions(provider, loadSpec, domainObject,
			loadIntoProgram, mirrorFsLayout);
		// As for the other ROM options, only the GUI remembers a path.
		String saved = SystemUtilities.isInHeadlessMode() ? ""
				: Preferences.getProperty(DRIVE_ROM_PREFERENCE, "", true);
		options.add(new RomFileOption(DRIVE_ROM_OPTION, saved, DRIVE_ROM_ARG,
			OptionTooltip.of("Optional DOS ROM dump of the disk drive (16384 bytes for a 1540 or " +
				"1541, 32768 for a 1570, 1571 or 1581). It fills the ROM block of each drive " +
				"Program that takes that size, so calls into the DOS lead to code. Use the ROM of " +
				"the drive model the program ran on: a 1541 and a 1541-II have different ones.",
				DRIVE_ROM_ARG + " <path>")));
		return options;
	}

	/** Also checks the drive ROM file. */
	@Override
	public String validateOptions(ByteProvider provider, LoadSpec loadSpec, List<Option> options,
			Program program) {
		String shared = super.validateOptions(provider, loadSpec, options, program);
		if (shared != null) {
			return shared;
		}
		try {
			readDriveRom(options);
			return null;
		}
		catch (IOException e) {
			return e.getMessage();
		}
	}

	/** The drive ROM the options name, or null for none; {@link #loadProgram} checks here too. */
	private static byte[] readDriveRom(List<Option> options) throws IOException {
		String path = OptionUtils.getOption(DRIVE_ROM_OPTION, options, "");
		if (path == null || path.isBlank()) {
			return null;
		}
		File file = new File(path.strip());
		if (!file.isFile()) {
			throw new IOException(DRIVE_ROM_OPTION + ": file not found: " + path);
		}
		if (!DRIVE_ROM_SIZES.contains(file.length())) {
			throw new IOException(DRIVE_ROM_OPTION + ": expected 16384 or 32768 bytes but " +
				file.getName() + " is " + file.length() + " bytes");
		}
		return Files.readAllBytes(file.toPath());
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
		C64MachineState state;
		try {
			state = readState(settings);
		}
		catch (IOException e) {
			log.appendMsg(getName() + ": drive Programs skipped: " + e.getMessage());
			return result;
		}
		byte[] rom = null;
		try {
			rom = readDriveRom(settings.options());
			if (rom != null && !SystemUtilities.isInHeadlessMode()) {
				Preferences.setProperty(DRIVE_ROM_PREFERENCE,
					OptionUtils.getOption(DRIVE_ROM_OPTION, settings.options(), "").strip());
				Preferences.store();
			}
		}
		catch (IOException e) {
			log.appendMsg(getName() + ": " + e.getMessage() + "; drive ROM left empty");
		}
		for (int index : state.driveIndices()) {
			try {
				int model = state.driveType(index);
				String name = settings.importNameOnly() + " (" +
					modelLabel(model == 0 ? FALLBACK_DRIVE_MODEL : model) + " drive " +
					(8 + index) + ")";
				Program drive = buildDrive(settings, state, index, name, rom);
				result.add(new Loaded<>(drive, name, settings.provider().getFSRL(),
					settings.project(), settings.projectRootPath(), settings.mirrorFsLayout(),
					settings.consumer()));
			}
			catch (IOException | RuntimeException e) {
				log.appendMsg(getName() + ": drive " + (8 + index) + " Program skipped: " +
					e.getMessage());
			}
		}
		return result;
	}

	/** Builds the C64 Program. */
	@Override
	public void load(Program program, ImporterSettings settings)
			throws CancelledException, IOException {
		MessageLog log = settings.log();
		C64MachineState state;
		C64MachineState.Cpu cpu;
		byte[] ram;
		int data;
		int ddr;
		int exrom;
		int game;
		try {
			state = readState(settings);
			cpu = state.mainCpu();
			ram = state.ram();
			data = state.portData();
			ddr = state.portDdr();
			exrom = state.exrom();
			game = state.game();
		}
		catch (IOException e) {
			log.appendMsg(getName() + ": " + e.getMessage() + "; refusing");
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
				List.of(new SourceSpan(0, RAM_SIZE, 0)), "C64 RAM");
			List<LoadedSlice> loaded = buildImage(program, new ByteArrayProvider("c64-ram", ram),
				map, gdtMgr, readRomPaths(settings), slices, true, log);
			applySymbolSets(program, baseSpace, map, settings, log);

			C64MachineState.Cart cart = state.cart();
			boolean mapped = mapCart(program, baseSpace, cart, settings, log);
			int port = (data | ~ddr) & 7;
			String mode = cartMode(exrom, game);
			String[] windows = windows(port, exrom, game);
			String banking = bankingToken(port, mode);
			String text = commentText(state, cpu, data, ddr, port, mode, windows, cart);
			labelEntry(program, baseSpace, loaded, cpu.pc(), windows, mapped, text, log);
			recordState(program, state, cpu, data, ddr, port, exrom, game, mode, banking, windows,
				cart, mapped);
			annotateMain(program, state, loaded, log);
			IntUnaryOperator seen = at -> seenByte(program, ram, at, windows, mapped);
			List<C64LiveCode.Place> places = new ArrayList<>(C64LiveCode.handlers(seen));
			if (cpu.sp() >= 0) {
				places.addAll(C64LiveCode.calls(seen, cpu.sp()));
			}
			markLiveCode(program, places,
				at -> seenAddress(program, baseSpace, loaded, at, windows, mapped), log);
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
	private boolean mapCart(Program program, AddressSpace baseSpace, C64MachineState.Cart cart,
			ImporterSettings settings, MessageLog log) {
		if (!cart.present()) {
			return false;
		}
		if (cart.rom() == null) {
			log.appendMsg(getName() + ": cartridge type " + cart.typeId() +
				" comes without its ROM; nothing mapped");
			return false;
		}
		if (!cart.romModule().equals("CARTGENERIC")) {
			log.appendMsg(getName() + ": cartridge type " + cart.typeId() + " (" + cart.romModule() +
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
				log.appendMsg(getName() + ": generic cartridge ROM is only " + len + " bytes; not mapped");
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
			log.appendMsg(getName() + ": cartridge ROM not mapped: " + e.getMessage());
			return false;
		}
	}

	private void addCartBlock(Program program, AddressSpace baseSpace, String name, int start,
			byte[] rom, int off, int length, String comment, ImporterSettings settings,
			MessageLog log) throws Exception {
		MemoryBlockUtils.createInitializedBlock(program, true, name, baseSpace.getAddress(start),
			new ByteArrayInputStream(rom, off, length), length, comment, getName(), true, false, true,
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

	static String hexDigits(byte[] b) {
		StringBuilder sb = new StringBuilder();
		for (byte x : b) {
			sb.append(String.format("%02X", x & 0xFF));
		}
		return sb.toString();
	}

	private static void putCpu(Options info, String prefix, C64MachineState.Cpu c) {
		info.setString(prefix + "PC", hex4(c.pc()));
		if (c.a() >= 0) {
			info.setString(prefix + "A", hex2(c.a()));
			info.setString(prefix + "X", hex2(c.x()));
			info.setString(prefix + "Y", hex2(c.y()));
			info.setString(prefix + "SP", hex2(c.sp()));
			info.setString(prefix + "P", hex2(c.p()));
		}
		if (c.clk() >= 0) {
			info.setString(prefix + "CLK", Long.toString(c.clk()));
		}
	}

	private static String cpuText(C64MachineState.Cpu c) {
		return String.format("PC=$%04X", c.pc()) +
			(c.a() < 0 ? "" : String.format(" A=%02X X=%02X Y=%02X SP=%02X P=%02X", c.a(), c.x(),
				c.y(), c.sp(), c.p())) +
			(c.clk() < 0 ? "" : " CLK=" + c.clk());
	}

	private void recordState(Program program, C64MachineState state, C64MachineState.Cpu cpu, int data,
			int ddr, int port, int exrom, int game, String mode, String banking, String[] w,
			C64MachineState.Cart cart, boolean mapped) {
		Options info = program.getOptions(Program.PROGRAM_INFO);
		String p = EmuState.PREFIX;
		info.setString(p + "Machine", state.machine());
		info.setString(EmuState.SOURCE, state.source());
		for (Map.Entry<String, String> e : state.sourceInfo().entrySet()) {
			info.setString(p + e.getKey(), e.getValue());
		}
		putCpu(info, p + "CPU.", cpu);
		info.setString(EmuState.PORT_DDR, hex2(ddr));
		info.setString(EmuState.PORT_DATA, hex2(data));
		info.setString(EmuState.PORT_EFFECTIVE, hex2(port));
		info.setString(EmuState.BANKING, banking);
		info.setString(EmuState.BANKING_WINDOWS,
			String.format("$8000=%s $A000=%s $D000=%s $E000=%s", w[0], w[1], w[2], w[3]));
		info.setString(EmuState.CART_EXROM, Integer.toString(exrom));
		info.setString(EmuState.CART_GAME, Integer.toString(game));
		info.setString(EmuState.CART_MODE, mode);
		info.setString(EmuState.CART_TYPE,
			cart.present() ? Integer.toString(cart.typeId()) : "none");
		info.setString(p + "Cart.Module", cart.romModule() == null ? "none" : cart.romModule());
		info.setString(p + "Cart.RomBytes",
			Integer.toString(cart.rom() == null ? 0 : cart.rom().length));
		info.setString(p + "Cart.Regs", cartRegisters(cart));
		info.setString(p + "Cart.Mapped", mapped ? "yes" : "no");

		for (String name : new String[] { "CIA1", "CIA2" }) {
			C64MachineState.Cia c = state.cia(name);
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
		C64MachineState.Cia cia2 = state.cia("CIA2");
		if (cia2 != null) {
			info.setString(EmuState.VIC_BANK, hex4(vicBase(cia2)));
		}
		byte[] vic = state.vicRegisters();
		if (vic != null) {
			info.setString(p + "VIC.D011", hex2(vic[0x11]));
			info.setString(p + "VIC.D016", hex2(vic[0x16]));
			info.setString(p + "VIC.D018", hex2(vic[0x18]));
			info.setString(p + "VIC.Regs", hexDigits(vic));
		}

		List<String> units = new ArrayList<>();
		for (int index : state.driveIndices()) {
			units.add(Integer.toString(8 + index));
			try {
				recordDrive(info, state, index);
			}
			catch (IOException e) {
				info.setString(p + "Drive" + (8 + index) + ".Error", String.valueOf(e.getMessage()));
			}
		}
		info.setString(EmuState.DRIVES, String.join(",", units));
	}

	private static String cartRegisters(C64MachineState.Cart cart) {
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

	private static int vicBase(C64MachineState.Cia cia2) {
		int sel = (cia2.ora() | ~cia2.ddra()) & 3;
		return (3 - sel) * 0x4000;
	}

	/** Records {@code EMUSTATE.Drive<unit>.*} for drive {@code index}. */
	private static void recordDrive(Options info, C64MachineState state, int index) throws IOException {
		C64MachineState.Cpu c = state.driveCpu(index);
		if (c == null) {
			return;
		}
		String k = EmuState.PREFIX + "Drive" + (8 + index) + ".";
		info.setString(k + "Model", Integer.toString(state.driveType(index)));
		info.setString(k + "RamBytes", Integer.toString(state.driveRam(index).length));
		putCpu(info, k, c);
	}

	private String commentText(C64MachineState state, C64MachineState.Cpu c, int data, int ddr, int port,
			String mode, String[] w, C64MachineState.Cart cart) {
		StringBuilder sb = new StringBuilder();
		sb.append(state.title());
		sb.append('\n').append(cpuText(c));
		sb.append(String.format("\n$00 (DDR)=%02X $01 (data)=%02X", ddr, data));
		sb.append(String.format("\nBanked in at capture: port %%%s: $A000=%s $D000=%s $E000=%s",
			Integer.toBinaryString(port | 8).substring(1), w[1], w[2], w[3]));
		if (!mode.equals("NONE")) {
			sb.append(String.format("; cartridge %s (type %d, %s): $8000=%s", mode, cart.typeId(),
				cart.romModule() == null ? "no ROM module" : cart.romModule(), w[0]));
		}
		sb.append('\n').append(state.memoryNote());
		for (String name : new String[] { "CIA1", "CIA2" }) {
			C64MachineState.Cia cia = state.cia(name);
			if (cia != null) {
				sb.append(String.format("\n%s: TA=%04X (latch %04X) TB=%04X (latch %04X) " +
					"CRA=%02X CRB=%02X IER=%02X", name, cia.timerA(), cia.latchA(), cia.timerB(),
					cia.latchB(), cia.cra(), cia.crb(), cia.ier()));
			}
		}
		C64MachineState.Cia cia2 = state.cia("CIA2");
		if (cia2 != null) {
			int sel = (cia2.ora() | ~cia2.ddra()) & 3;
			sb.append(String.format("\n$DD00&3=%d: VIC bank $%04X", sel, vicBase(cia2)));
		}
		byte[] vic = state.vicRegisters();
		if (vic != null) {
			sb.append(String.format("\nVIC-II: $D011=%02X $D016=%02X $D018=%02X", vic[0x11] & 0xFF,
				vic[0x16] & 0xFF, vic[0x18] & 0xFF));
		}
		return sb.toString();
	}

	/** What the CPU sees at an address: one of the names of {@link #windows}. */
	private static String windowAt(String[] w, int at) {
		return at >= 0xE000 ? w[3] : at >= 0xD000 ? w[2] : at >= 0xC000 ? "RAM"
				: at >= 0xA000 ? w[1] : at >= 0x8000 ? w[0] : "RAM";
	}

	/** The cartridge ROM the CPU sees at an address, or null when it sees something else there. */
	private static Address cartAddress(Program program, int at, String[] w, boolean cartMapped) {
		String shown = windowAt(w, at);
		if (!cartMapped || !(shown.equals("ROML") || shown.equals("ROMH"))) {
			return null;
		}
		AddressSpace cs = program.getAddressFactory()
				.getAddressSpace(shown.equals("ROML") ? CART_ROML : CART_ROMH);
		if (cs == null || !cs.isOverlaySpace()) {
			return null;
		}
		Address a = cs.getAddressInThisSpaceOnly(at);
		return program.getMemory().contains(a) ? a : null;
	}

	/** Where the Program holds what the CPU sees at an address. */
	private Address seenAddress(Program program, AddressSpace baseSpace, List<LoadedSlice> loaded,
			int at, String[] w, boolean cartMapped) {
		Address addr = cartAddress(program, at, w, cartMapped);
		// Where ROM or I/O is what the CPU sees, the base space is the honest place; where
		// it sees RAM the bytes live in the placement space (an overlay under ROM).
		if (addr == null && windowAt(w, at).equals("RAM")) {
			addr = resolvePrgAddress(program, at, loaded);
		}
		return addr != null ? addr : baseSpace.getAddress(at);
	}

	/** The RAM or cartridge byte the CPU sees at an address, or -1 for anything else. */
	private static int seenByte(Program program, byte[] ram, int at, String[] w,
			boolean cartMapped) {
		if (at < 0 || at >= RAM_SIZE) {
			return -1;
		}
		if (windowAt(w, at).equals("RAM")) {
			return ram[at] & 0xFF;
		}
		Address cart = cartAddress(program, at, w, cartMapped);
		try {
			return cart == null ? -1 : program.getMemory().getByte(cart) & 0xFF;
		}
		catch (MemoryAccessException e) {
			return -1;
		}
	}

	/** Makes the places entry points, so that analysis starts there too, and records them. */
	private void markLiveCode(Program program, List<C64LiveCode.Place> places,
			IntFunction<Address> resolve, MessageLog log) {
		StringBuilder sb = new StringBuilder();
		for (C64LiveCode.Place p : places) {
			Address at = resolve.apply(p.address());
			sb.append(sb.length() == 0 ? "" : ", ").append(p.label()).append('=')
					.append(hex4(p.address()));
			try {
				Data variable = program.getListing().getDefinedDataAt(at);
				if (variable != null && variable.getDataType() instanceof Undefined1DataType) {
					// A descriptor names a system variable here, but this machine was running code.
					program.getListing().clearCodeUnits(at, at, false);
				}
				program.getSymbolTable().addExternalEntryPoint(at);
				if (!program.getSymbolTable().hasSymbol(at) ||
					program.getSymbolTable().getPrimarySymbol(at).isDynamic()) {
					program.getSymbolTable().createLabel(at, p.label(), SourceType.IMPORTED);
				}
				if (p.function()) {
					markAsFunction(program, p.label(), at);
				}
				else {
					// Ghidra disassembles a function anyway, but another entry point only when it
					// looks like a subroutine, which a loop that never returns does not (grm-rkwu).
					markProperty(program, at, Program.CODE_MAP_NAME);
				}
				if (program.getListing().getComment(CommentType.PLATE, at) == null) {
					program.getListing().setComment(at, CommentType.PLATE, p.comment());
				}
			}
			catch (Exception e) {
				log.appendMsg(getName() + ": could not mark " + p.label() + " at " + at + ": " +
					e.getMessage());
			}
		}
		program.getOptions(Program.PROGRAM_INFO)
				.setString(EmuState.PREFIX + "LiveCode", sb.length() == 0 ? "none" : sb.toString());
	}

	private void labelEntry(Program program, AddressSpace baseSpace, List<LoadedSlice> loaded,
			int pc, String[] w, boolean cartMapped, String text, MessageLog log) {
		try {
			String shown = windowAt(w, pc);
			Address addr = seenAddress(program, baseSpace, loaded, pc, w, cartMapped);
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

	/**
	 * Builds the Program of the drive with index {@code index} (unit {@code 8 + index}).
	 * {@code dosRom} is the user's drive ROM or null.
	 */
	private Program buildDrive(ImporterSettings settings, C64MachineState state, int index, String name,
			byte[] dosRom) throws IOException {
		MessageLog log = settings.log();
		int unit = 8 + index;
		C64MachineState.Cpu cpu = state.driveCpu(index);
		byte[] ram = state.driveRam(index);
		int model = state.driveType(index);

		// Pick the descriptor: the model's own, else the 1541's with a warning.
		int mapModel = model;
		JsonObject map = null;
		if (model != 0) {
			try {
				map = DescriptorResources.loadMap(driveMapPath(model));
			}
			catch (IOException e) {
				log.appendMsg(getName() + ": drive " + unit + ": no descriptor for drive model " + model +
					" (" + driveMapPath(model) + "); trying the 1541 map");
			}
		}
		else {
			log.appendMsg(getName() + ": drive " + unit + ": no drive model is recorded; " +
				"trying the 1541 map");
		}
		if (map == null) {
			mapModel = FALLBACK_DRIVE_MODEL;
			map = DescriptorResources.loadMap(driveMapPath(mapModel));
		}
		JsonObject ramRegion = ramRegion(map);
		boolean ramOnly = ramRegion == null ||
			length(ramRegion) != ram.length;
		if (ramOnly) {
			log.appendMsg(getName() + ": drive " + unit + ": RAM is " + ram.length +
				" bytes, which the cbm-drive-" + mapModel + " map does not expect; loading RAM only");
		}
		JsonObject romRegion = ramOnly || dosRom == null ? null : romRegion(map);
		if (romRegion != null && length(romRegion) != dosRom.length) {
			log.appendMsg(getName() + ": drive " + unit + ": a " + modelLabel(mapModel) + " has " +
				length(romRegion) + " bytes of ROM and the file has " + dosRom.length +
				"; drive ROM left empty");
			romRegion = null;
		}
		int romStart = romRegion == null ? -1 : romRegion.get("start").getAsInt();
		IntUnaryOperator seen = at -> at >= 0 && at < ram.length ? ram[at] & 0xFF
				: romStart >= 0 && at >= romStart && at - romStart < dosRom.length
						? dosRom[at - romStart] & 0xFF : -1;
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
			setProgramProperties(program, settings.provider(), getName(), settings.monitor());
			AddressSpace space = program.getAddressFactory().getDefaultAddressSpace();
			String label = modelLabel(mapModel);
			String ramComment = "drive RAM as captured (drive " + unit + ")";
			if (ramOnly) {
				MemoryBlockUtils.createInitializedBlock(program, false, "RAM", space.getAddress(0),
					new ByteArrayInputStream(ram), ram.length, ramComment, getName(), true, true, true,
					log, settings.monitor());
			}
			else {
				String mapPath = driveMapPath(mapModel);
				try {
					gdt = DescriptorResources.openGdt(mapPath.replace(".map", ".gdt"));
				}
				catch (IOException e) {
					log.appendMsg(getName() + ": no data types for " + mapPath + ": " + e.getMessage());
				}
				for (JsonElement el : map.getAsJsonArray("regions")) {
					JsonObject region = el.getAsJsonObject();
					if (region.equals(ramRegion)) {
						MemoryBlockUtils.createInitializedBlock(program, false,
							region.get("name").getAsString(), space.getAddress(0),
							new ByteArrayInputStream(ram), ram.length, ramComment, getName(), true, true,
							true, log, settings.monitor());
					}
					else if (region.equals(romRegion)) {
						MemoryBlockUtils.createInitializedBlock(program, false,
							region.get("name").getAsString(), space.getAddress(romStart),
							new ByteArrayInputStream(dosRom), dosRom.length, "DOS ROM from " +
								DRIVE_ROM_OPTION, getName(), true, false, true, log,
							settings.monitor());
					}
					else {
						DescriptorMemory.createRegionBlock(program, space, region, mapPath, gdt,
							log);
						labelRegisters(program, space, region, gdt);
					}
				}
			}
			RetroAnalysisDefaults.apply(program, log, getName());
			Options info = program.getOptions(Program.PROGRAM_INFO);
			info.setString(EmuState.PREFIX + "Machine", state.machine() + " " + label + " drive " + unit);
			info.setString(EmuState.SOURCE, state.source());
			info.setString(EmuState.PREFIX + "Unit", Integer.toString(unit));
			recordDrive(info, state, index);
			info.setString(EmuState.PREFIX + "Drive" + unit + ".Map", mapId);
			String text = label + " drive " + unit + " at capture: " + cpuText(cpu);
			if (seen.applyAsInt(cpu.pc()) >= 0) {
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
			annotateDrive(program, state, index);
			if (!ramOnly && map.has("symbols")) {
				applySymbolSets(program, space, map, settings, log);
			}
			List<C64LiveCode.Place> places = new ArrayList<>();
			if (romRegion != null) {
				places.add(romVector(seen, 0xFFFC, "dos_reset", "Reset"));
				places.add(romVector(seen, 0xFFFE, "dos_irq", "Interrupt"));
			}
			if (cpu.sp() >= 0) {
				places.addAll(C64LiveCode.calls(seen, cpu.sp()));
			}
			markLiveCode(program, places, space::getAddress, log);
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

	private static C64LiveCode.Place romVector(IntUnaryOperator seen, int vector, String label,
			String what) {
		return new C64LiveCode.Place(seen.applyAsInt(vector) | seen.applyAsInt(vector + 1) << 8,
			label, true, String.format("%s routine: the DOS ROM's vector at $%04X names it.", what,
				vector));
	}

	private static long length(JsonObject region) {
		return region.get("end").getAsLong() - region.get("start").getAsLong() + 1;
	}

	/** The descriptor's DOS ROM region, or null. */
	private static JsonObject romRegion(JsonObject map) {
		for (JsonElement el : map.getAsJsonArray("regions")) {
			if ("rom".equals(el.getAsJsonObject().get("kind").getAsString())) {
				return el.getAsJsonObject();
			}
		}
		return null;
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
