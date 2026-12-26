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

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.function.BooleanSupplier;

import retromachines.cpu.Nmos6502;

/**
 * Boots a C64 disk by running it (bead grm-5c93.4): the user's KERNAL and BASIC ROMs on
 * {@link Nmos6502}, with the KERNAL's serial bus routines answered by {@link Cbm1541Dos}. Pure
 * logic, no Ghidra types.
 * <p>
 * The machine starts at the reset vector and {@code LOAD"*",8,1} and {@code RUN} are typed into the
 * keyboard buffer, so autostart vectors, zero page and the stack are what a real boot gives.
 * <p>
 * <b>Stages.</b> A {@link Stage} is an observable step of the boot: a KERNAL {@code LOAD} finished and
 * control left the ROM, control entered code that the program itself wrote (a decrypted or
 * relocated image, or raw sectors it read), or the drive was given code to run. The run stops after
 * the number of stages asked for, or earlier at the first thing it cannot model; {@link
 * Result#stop()} always says which.
 * <p>
 * <b>Interrupts.</b> An NTSC machine's CIA 1 timers and raster line interrupt the program (bead
 * grm-5c93.8). Every instruction counts as {@value #CYCLES_PER_STEP} cycles, so they come at about
 * the right rate and not at an exact place. A handler does not make a stage, however new its code,
 * unless a {@code LOAD} just replaced the KERNAL's IRQ vector: that is how some disks start
 * themselves. One that has not returned after {@value #HANDLER_LIMIT} instructions counts as the
 * program itself.
 * <p>
 * <b>Serial lines.</b> A program may carry its own copy of the KERNAL's serial routines; {@link
 * C64SerialDrive} answers those at the lines (bead grm-5c93.11).
 * <p>
 * <b>Not modelled:</b> exact timing, NMIs, and the drive's own CPU. A program that gave the drive code
 * and then drives the serial lines itself needs that CPU, so the run ends there. Without such code
 * a write to the lines goes on: it is the standard protocol, or it only selects the VIC's bank,
 * which is in the same register.
 */
@SuppressWarnings("OperatorPrecedence") // address and flag arithmetic, as in Nmos6502
final class C64BootRun implements Nmos6502.Bus {

	/** What made a stage. */
	enum StageKind {
		LOAD, WRITTEN_CODE, DRIVE_CODE
	}

	/**
	 * One step of the boot.
	 *
	 * @param kind what happened
	 * @param description one line for a listing comment
	 * @param entry where the C64 went on, or -1 for a stage that did not move it
	 * @param ranges address ranges {start, end inclusive} the stage filled
	 * @param code the first bytes at the entry then, empty when there is no entry
	 */
	@SuppressWarnings("ArrayRecordComponent") // written once, only read
	record Stage(StageKind kind, String description, int entry, List<int[]> ranges, byte[] code) {
	}

	/**
	 * The machine when the run ended.
	 *
	 * @param stages the stages in order
	 * @param stop why the run ended
	 * @param steps instructions executed
	 */
	record Result(List<Stage> stages, String stop, long steps) {
	}

	static final int KERNAL_SIZE = 0x2000;
	static final int BASIC_SIZE = 0x2000;
	static final long DEFAULT_STEPS = 200_000_000L;
	/** How much code is kept at an entry, to tell later whether it is still there. */
	static final int ENTRY_BYTES = 16;
	private static final long CANCEL_CHECK = 0xFFFFF;

	/** Where LISTEN and TALK meet, with the command in A; some programs call it here directly. */
	private static final int COMMAND = 0xED11;
	private static final int SECOND = 0xEDB9, TKSA = 0xEDC7,
			CIOUT = 0xEDDD, UNTLK = 0xEDEF, UNLSN = 0xEDFE, ACPTR = 0xEE13;
	private static final int LOAD_START = 0xF4A5;
	private static final int LOAD_DONE = 0xF5A9;
	private static final int KEY_WAIT = 0xE5CD;
	private static final int GETIN = 0xF13E;
	private static final int GETIN_JUMP = 0xFFE4;
	private static final int GETIN_VECTOR = 0x32A;
	/** The current input device; 0 is the keyboard. */
	private static final int INPUT_DEVICE = 0x99;
	private static final int CHRGET_ROM = 0xE3A2;
	private static final int CHRGET = 0x73;
	private static final int CHRGET_LENGTH = 24;
	/** The ROM bytes at each hooked address; the same in every KERNAL revision checked. */
	private static final int[][] SITES = {
		{ 0xED09, 0x09, 0x40, 0x2C, 0x09, 0x20, 0x20, 0xA4, 0xF0 },
		{ COMMAND, 0x48, 0x24, 0x94, 0x10, 0x0A, 0x38, 0x66, 0xA3 },
		{ SECOND, 0x85, 0x95, 0x20, 0x36, 0xED }, { TKSA, 0x85, 0x95, 0x20, 0x36, 0xED, 0x78 },
		{ CIOUT, 0x24, 0x94, 0x30, 0x05, 0x38, 0x66, 0x94 }, { UNTLK, 0x78, 0x20, 0x8E, 0xEE },
		{ UNLSN, 0xA9, 0x3F, 0x20, 0x11, 0xED }, { ACPTR, 0x78, 0xA9, 0x00, 0x85, 0xA5 },
		{ LOAD_START, 0x85, 0x93, 0xA9, 0x00, 0x85, 0x90 },
		{ LOAD_DONE, 0x18, 0xA6, 0xAE, 0xA4, 0xAF, 0x60 },
		{ KEY_WAIT, 0xA5, 0xC6, 0x85, 0xCC }, { GETIN, 0xA5, 0x99, 0xD0, 0x08, 0xA5, 0xC6 },
		{ CHRGET_ROM, 0xE6, 0x7A, 0xD0, 0x02, 0xE6, 0x7B } };

	private static final int STATUS = 0x90;
	private static final int KEY_COUNT = 0xC6;
	private static final int KEY_BUFFER = 0x277;
	/** The serial lines in {@code $DD00}: outputs, where 1 asserts, and inputs, where 0 is asserted. */
	private static final int SERIAL_PORT = 0xDD00;
	private static final int ATN_OUT = 0x08, CLOCK_OUT = 0x10, DATA_OUT = 0x20;
	private static final int SERIAL_OUT = ATN_OUT | CLOCK_OUT | DATA_OUT;
	private static final int CLOCK_IN = 0x40, DATA_IN = 0x80;
	/** How {@link Result#stop()} begins when the run ended only because it was told to. */
	static final String STOPPED_AS_ASKED = "stopped after stage ";
	private static final String TYPED = "LOAD\"*\",8,1\rRUN\r";
	private static final String CUSTOM_LOADER =
		" after giving the drive code: a custom loader, which needs the drive's CPU";
	private static final int SPIN_LIMIT = 2_000_000;
	private static final int KEY_POLL_LIMIT = 100_000;
	/** Smaller written runs are a program patching itself, not a new piece of code. */
	private static final int MIN_WRITTEN_RUN = 32;
	/** The average 6502 instruction takes a little under four cycles. */
	private static final int CYCLES_PER_STEP = 4;
	private static final int CYCLES_PER_LINE = 65;
	private static final int LINES = 263;
	/** Several frames of instructions: more than a handler that means to return ever takes. */
	private static final int HANDLER_LIMIT = 50_000;
	private static final int IRQ_VECTOR = 0x314;
	private static final int VIC_IRQ_MASK = 0xD01A;
	private static final int C = 0x01, Z = 0x02, I = 0x04, N = 0x80;

	private final byte[] kernal;
	private final byte[] basic;
	private final Cbm1541Dos dos;
	private final C64SerialDrive serialDrive;
	private final Nmos6502 cpu = new Nmos6502(this, true);
	private final byte[] ram = new byte[0x10000];
	private final byte[] io = new byte[0x1000];
	/** Written since the last stage; a KERNAL LOAD's bytes are {@link #loaded} instead. */
	private final boolean[] written = new boolean[0x10000];
	private final boolean[] loaded = new boolean[0x10000];
	private final List<Stage> stages = new ArrayList<>();
	private int ddr;
	private int port;
	private int serialLines;
	/** The step at which the program last read the serial lines. */
	private long serialReadAt = Long.MIN_VALUE / 2;
	private final C64BootCia cia1 = new C64BootCia();
	private final C64BootCia cia2 = new C64BootCia();
	private int lineCycles;
	private int raster;
	private int rasterFlag;
	/** The stack pointer when the running interrupt handler was entered, or -1 outside one. */
	private int handlerStack = -1;
	private int handlerSteps;
	private boolean pushingInterrupt;
	private int typed;
	private int keyPolls;
	private int deliveriesSeen;
	private boolean programStarted;
	private boolean loading;
	private boolean loadPending;
	private String loadName = "";
	private boolean inRom;
	private int timerReadAt = -1;
	private long steps;
	private String stop;

	/**
	 * @param disk the disk in drive 8
	 * @param kernal the 8K KERNAL ROM
	 * @param basic the 8K BASIC ROM
	 * @throws IllegalArgumentException when a ROM is not one the hooks fit
	 */
	C64BootRun(D64Image disk, byte[] kernal, byte[] basic) {
		String problem = romProblem(kernal, basic);
		if (problem != null) {
			throw new IllegalArgumentException(problem);
		}
		this.kernal = kernal;
		this.basic = basic;
		this.dos = new Cbm1541Dos(disk);
		this.serialDrive = new C64SerialDrive(dos);
	}

	/** Why these ROMs cannot be used, or null when they can. */
	static String romProblem(byte[] kernal, byte[] basic) {
		if (kernal == null || kernal.length != KERNAL_SIZE) {
			return "the KERNAL ROM must be 8192 bytes";
		}
		if (basic == null || basic.length != BASIC_SIZE) {
			return "the BASIC ROM must be 8192 bytes";
		}
		for (int[] site : SITES) {
			for (int i = 1; i < site.length; i++) {
				if ((kernal[site[0] - 0xE000 + i - 1] & 0xFF) != site[i]) {
					return String.format(Locale.ROOT,
						"the KERNAL ROM is not a stock one: unexpected bytes at $%04X", site[0]);
				}
			}
		}
		return null;
	}

	/**
	 * Boots the disk. Call once.
	 *
	 * @param maxStages stop after this many stages
	 * @param maxSteps stop after this many instructions
	 * @return the stages reached and why the run ended
	 */
	Result run(int maxStages, long maxSteps) {
		return run(maxStages, maxSteps, () -> false);
	}

	/**
	 * As {@link #run(int, long)}, asking now and then whether to give up.
	 *
	 * @param maxStages stop after this many stages
	 * @param maxSteps stop after this many instructions
	 * @param cancelled whether to stop now
	 * @return the stages reached and why the run ended
	 */
	Result run(int maxStages, long maxSteps, BooleanSupplier cancelled) {
		cpu.setPc(read(0xFFFC) | read(0xFFFD) << 8);
		cpu.setS(0xFF);
		cpu.setP(0x20 | I);
		int back1 = -1;
		int back2 = -1;
		int spin = 0;
		while (stop == null) {
			interrupts();
			int pc = cpu.pc();
			beforeInstruction(pc);
			if (stop != null) {
				break;
			}
			if (stages.size() >= maxStages) {
				stop = STOPPED_AS_ASKED + maxStages + " as asked";
				break;
			}
			if (steps >= maxSteps) {
				stop = String.format(Locale.ROOT, "instruction budget (%d) used up at $%04X",
					maxSteps, pc);
				break;
			}
			if ((steps & CANCEL_CHECK) == 0 && cancelled.getAsBoolean()) {
				stop = "cancelled";
				break;
			}
			if (handlerStack < 0) { // an interrupt does not end the wait it interrupts
				spin = pc == back1 || pc == back2 ? spin + 1 : 0;
				if (spin > SPIN_LIMIT) {
					stop = waiting(pc);
					break;
				}
				back2 = back1;
				back1 = pc;
			}
			steps++;
			tick();
			if (!(kernalVisible() && pc >= 0xE000 && serialHook(pc)) && !cpu.step()) {
				stop = String.format(Locale.ROOT, "opcode $%02X at $%04X is BRK or not modelled",
					read(pc), pc);
			}
			if (dos.unmodelled() != null) {
				stop = "the drive was asked for something not modelled: " + dos.unmodelled();
			}
			driveCode();
		}
		if (timerReadAt >= 0) {
			stop += String.format(Locale.ROOT,
				" (the program read a CIA timer at $%04X; timing is only rough)", timerReadAt);
		}
		if (cia2.mask() != 0) {
			stop += " (the program enabled NMIs from CIA 2, which are not modelled)";
		}
		if (dos.headMoved()) {
			stop += " (the program moved the drive head itself, usually to check for an original " +
				"disk; that check was assumed to pass)";
		}
		return new Result(List.copyOf(stages), stop, steps);
	}

	/** Why the program goes round and round at {@code pc}. */
	private String waiting(int pc) {
		boolean onDrive = !dos.deliveries().isEmpty() && steps - serialReadAt <= 2;
		return String.format(Locale.ROOT,
			onDrive ? "the program waits for the drive on the serial lines at $%04X" + CUSTOM_LOADER
					: "waiting in a loop at $%04X for something not modelled (a key, the drive or an NMI)",
			pc);
	}

	Nmos6502 cpu() {
		return cpu;
	}

	Cbm1541Dos dos() {
		return dos;
	}

	/** The 64K of RAM (shared, not copied). */
	byte[] ram() {
		return ram;
	}

	/** The port direction register, {@code $00}. */
	int portDdr() {
		return ddr;
	}

	/** The port data register, {@code $01}. */
	int portData() {
		return port;
	}

	/** The last value written to an I/O register {@code $D000-$DFFF}. */
	int ioRegister(int addr) {
		return io[addr & 0xFFF] & 0xFF;
	}

	/** The timers and interrupt mask of CIA 1 or 2. */
	C64BootCia cia(int number) {
		return number == 1 ? cia1 : cia2;
	}

	// ------------------------------------------------------------------
	// Time and interrupts
	// ------------------------------------------------------------------

	/** Let one instruction's time pass. */
	private void tick() {
		cia1.tick(CYCLES_PER_STEP);
		cia2.tick(CYCLES_PER_STEP);
		serialDrive.tick(CYCLES_PER_STEP);
		lineCycles += CYCLES_PER_STEP;
		if (lineCycles >= CYCLES_PER_LINE) {
			lineCycles -= CYCLES_PER_LINE;
			raster = (raster + 1) % LINES;
			if (raster == (ioRegister(0xD012) | (ioRegister(0xD011) & 0x80) << 1)) {
				rasterFlag = 1;
			}
		}
	}

	/** Notice the end of a running handler, and enter one when an interrupt is due. */
	private void interrupts() {
		if (handlerStack >= 0 && (cpu.s() >= handlerStack || ++handlerSteps > HANDLER_LIMIT)) {
			handlerStack = -1;
		}
		boolean due = cia1.interrupt() || (rasterFlag & ioRegister(VIC_IRQ_MASK)) != 0;
		if (!due || (cpu.p() & I) != 0) {
			return;
		}
		if (handlerStack < 0) {
			handlerStack = cpu.s();
			handlerSteps = 0;
		}
		pushingInterrupt = true;
		cpu.interrupt(0xFFFE);
		pushingInterrupt = false;
	}

	// ------------------------------------------------------------------
	// Memory
	// ------------------------------------------------------------------

	private int lines() {
		return (port | ~ddr) & 7;
	}

	private boolean kernalVisible() {
		return (lines() & 2) != 0;
	}

	private boolean basicVisible() {
		return (lines() & 3) == 3;
	}

	private boolean ioVisible() {
		int l = lines();
		return (l & 3) != 0 && (l & 4) != 0;
	}

	@Override
	public int read(int addr) {
		if (addr < 2) {
			return addr == 0 ? ddr : (port & ddr | ~ddr & 0x17) & 0xFF;
		}
		if (addr >= 0xE000 && kernalVisible()) {
			return kernal[addr - 0xE000] & 0xFF;
		}
		if (addr >= 0xA000 && addr < 0xC000 && basicVisible()) {
			return basic[addr - 0xA000] & 0xFF;
		}
		if (addr >= 0xD000 && addr < 0xE000 && (lines() & 3) != 0) {
			return ioVisible() ? readIo(addr) : 0; // the character ROM is not supplied
		}
		return ram[addr] & 0xFF;
	}

	@Override
	public void write(int addr, int value) {
		if (addr >= 0xD000 && addr < 0xE000 && ioVisible()) {
			writeIo(addr, value);
			return;
		}
		ram[addr] = (byte) value;
		if (addr == 0) {
			ddr = value;
		}
		else if (addr == 1) {
			port = value;
		}
		if (isLoadStore()) {
			loaded[addr] = true;
			written[addr] = false;
		}
		else {
			written[addr] = true;
		}
	}

	/** The running instruction is the KERNAL LOAD's {@code STA ($AE),Y}; PC is already past it. */
	private boolean isLoadStore() {
		int at = cpu.pc() - 2;
		return loading && !pushingInterrupt && at >= 0xE000 && kernalVisible() && (kernal[at - 0xE000] & 0xFF) == 0x91 &&
			(kernal[at - 0xE000 + 1] & 0xFF) == 0xAE;
	}

	/** The register behind an I/O address: each chip repeats through its part of the I/O area. */
	private static int register(int addr) {
		if (addr < 0xD400) {
			return 0xD000 | addr & 0x3F;
		}
		if (addr < 0xD800) {
			return 0xD400 | addr & 0x1F;
		}
		return addr >= 0xDC00 && addr < 0xDE00 ? addr & 0xFF0F : addr;
	}

	private int readIo(int address) {
		int addr = register(address);
		int last = io[addr & 0xFFF] & 0xFF;
		if (addr < 0xD400) {
			switch (addr & 0x3F) {
				case 0x11 -> {
					return last & 0x7F | raster >> 1 & 0x80;
				}
				case 0x12 -> {
					return raster & 0xFF;
				}
				case 0x19 -> {
					return 0x70 | rasterFlag | (rasterFlag & ioRegister(VIC_IRQ_MASK)) << 7;
				}
				case 0x1E, 0x1F -> {
					return 0;
				}
				default -> {
					return last;
				}
			}
		}
		if (addr < 0xD800) {
			return 0;
		}
		if (addr < 0xDC00) {
			return last | 0xF0;
		}
		if (addr >= 0xDE00) {
			return 0;
		}
		int reg = addr & 0x0F;
		if (reg < 2) {
			int dir = ioRegister(addr + 2);
			int in = addr == SERIAL_PORT ? serialInputs() : 0xFF; // no key pressed reads high
			serialReadAt = addr == SERIAL_PORT ? steps : serialReadAt;
			return last & dir | in & ~dir;
		}
		if (reg >= 4 && reg < 8 && (cpu.pc() < 0xE000 || !kernalVisible())) {
			timerReadAt = timerReadAt < 0 ? cpu.pc() : timerReadAt;
		}
		return isTimerRegister(reg) ? cia(addr < 0xDD00 ? 1 : 2).read(reg) : last;
	}

	/** {@code $DD00}'s input bits: a line reads 0 when the C64 or the drive asserts it. */
	private int serialInputs() {
		int out = ioRegister(SERIAL_PORT) & ioRegister(SERIAL_PORT + 2);
		int in = 0xFF;
		if ((out & CLOCK_OUT) != 0 || serialDrive.clock()) {
			in &= ~CLOCK_IN;
		}
		if ((out & DATA_OUT) != 0 || serialDrive.data()) {
			in &= ~DATA_IN;
		}
		return in;
	}

	private static boolean isTimerRegister(int reg) {
		return reg >= 4 && reg < 8 || reg >= 0x0D;
	}

	private void writeIo(int address, int value) {
		int addr = register(address);
		if (addr >= 0xDC00 && addr < 0xDE00 && isTimerRegister(addr & 0x0F)) {
			cia(addr < 0xDD00 ? 1 : 2).write(addr & 0x0F, value);
		}
		if (addr == 0xD019) {
			rasterFlag &= ~value; // writing a 1 acknowledges
		}
		io[addr & 0xFFF] = (byte) value;
		if (addr == SERIAL_PORT) {
			writeSerial(value);
		}
	}

	private void writeSerial(int value) {
		int now = value & SERIAL_OUT;
		// The KERNAL sets the lines too (IOINIT does at reset); only other code is a custom loader.
		boolean byKernal = cpu.pc() >= 0xE000 && kernalVisible();
		if (!byKernal) {
			// Letting go of a line ends the call that started the drive's code, and CLK alone is how
			// the KERNAL leaves the lines at reset; a transfer needs DATA or ATN too.
			if (!dos.deliveries().isEmpty() && (now & ~serialLines & (ATN_OUT | DATA_OUT)) != 0) {
				stop = String.format(Locale.ROOT, "the program drives the serial lines itself " +
					"($%02X to $DD00 near $%04X)%s", value, cpu.pc(), CUSTOM_LOADER);
			}
			serialDrive.lines((now & ATN_OUT) != 0, (now & CLOCK_OUT) != 0, (now & DATA_OUT) != 0);
		}
		serialLines = now;
	}

	// ------------------------------------------------------------------
	// Before each instruction: keyboard, LOAD, stages
	// ------------------------------------------------------------------

	private void beforeInstruction(int pc) {
		boolean rom = pc >= 0xE000 ? kernalVisible()
				: pc >= 0xA000 && pc < 0xC000 ? basicVisible() : isBasicChrget(pc);
		if (rom) {
			if (pc >= 0xE000) {
				romHook(pc);
			}
			inRom = true;
			return;
		}
		// In a handler, only a file that replaced the IRQ vector is taking over; other handlers return.
		boolean handler = handlerStack >= 0;
		if ((handler ? (loading || loadPending) && loaded[IRQ_VECTOR] : loading) && loaded[pc]) {
			loading = false; // the file overwrote a vector and took over during its own LOAD
			loadPending = true;
			handler = false;
			handlerStack = -1;
		}
		if (handler) {
			return;
		}
		if (loadPending) {
			loadPending = false;
			addStage(StageKind.LOAD, String.format(Locale.ROOT, "LOAD \"%s\"", loadName), pc, loaded);
		}
		else if (programStarted && written[pc]) {
			enteredWritten(pc);
		}
		inRom = false;
	}

	/** BASIC's CHRGET runs in RAM; while it is the ROM's own copy it counts as ROM. */
	private boolean isBasicChrget(int pc) {
		return pc >= CHRGET && pc < CHRGET + CHRGET_LENGTH && basicVisible() &&
			ram[pc] == kernal[CHRGET_ROM - 0xE000 + pc - CHRGET];
	}

	private void romHook(int pc) {
		switch (pc) {
			case KEY_WAIT -> {
				if (ram[KEY_COUNT] != 0) {
					return;
				}
				if (typed == TYPED.length()) {
					stop = "back at the BASIC prompt";
					return;
				}
				ram[KEY_BUFFER] = (byte) TYPED.charAt(typed++);
				ram[KEY_COUNT] = 1;
			}
			case GETIN, GETIN_JUMP -> {
				if (isKeyPoll() && ++keyPolls > KEY_POLL_LIMIT) {
					stop = "the program waits for a key";
				}
			}
			case LOAD_START -> {
				if (!programStarted) {
					programStarted = true;
					Arrays.fill(written, false);
				}
				loading = true;
				Arrays.fill(loaded, false);
				loadName = fileName();
			}
			case LOAD_DONE -> {
				loading = false;
				loadPending = true;
			}
			default -> {
				// not a place the run watches
			}
		}
	}

	/**
	 * The program itself, not BASIC or an interrupt handler, asks the KERNAL for a key and there is
	 * none. GETIN also reads files, so the input device counts.
	 */
	private boolean isKeyPoll() {
		int vector = ram[GETIN_VECTOR] & 0xFF | (ram[GETIN_VECTOR + 1] & 0xFF) << 8;
		return programStarted && !inRom && handlerStack < 0 && ram[KEY_COUNT] == 0 &&
			ram[INPUT_DEVICE] == 0 && vector == GETIN;
	}

	private String fileName() {
		int at = (ram[0xBB] & 0xFF) | (ram[0xBC] & 0xFF) << 8;
		StringBuilder sb = new StringBuilder();
		for (int i = 0; i < (ram[0xB7] & 0xFF); i++) {
			int c = read(at + i & 0xFFFF);
			sb.append(c >= 0x20 && c < 0x7F ? String.valueOf((char) c)
					: String.format(Locale.ROOT, "<%02X>", c));
		}
		return sb.toString();
	}

	/** Control is on a byte the program wrote: a stage if the written run around it is code-sized. */
	private void enteredWritten(int pc) {
		int start = pc;
		int end = pc;
		while (start > 0 && written[start - 1]) {
			start--;
		}
		while (end < 0xFFFF && written[end + 1]) {
			end++;
		}
		if (end - start + 1 < MIN_WRITTEN_RUN) {
			return;
		}
		addStage(StageKind.WRITTEN_CODE,
			String.format(Locale.ROOT, "entered code the program wrote at $%04X-$%04X", start, end),
			pc, written);
	}

	private void driveCode() {
		List<Cbm1541Dos.Delivery> all = dos.deliveries();
		while (deliveriesSeen < all.size()) {
			Cbm1541Dos.Delivery d = all.get(deliveriesSeen++);
			String at = d.entry() < 0 ? "" : String.format(Locale.ROOT, " at drive $%04X", d.entry());
			stages.add(new Stage(StageKind.DRIVE_CODE,
				"drive 8 runs delivered code" + at + " (" + d.kind().label + ": " + d.command() + ")",
				-1, List.of(), new byte[0]));
		}
	}

	private void addStage(StageKind kind, String description, int entry, boolean[] filled) {
		List<int[]> ranges = new ArrayList<>();
		for (int a = 0; a < filled.length; a++) {
			if (filled[a]) {
				int start = a;
				while (a + 1 < filled.length && filled[a + 1]) {
					a++;
				}
				if (a - start + 1 >= MIN_WRITTEN_RUN || kind == StageKind.LOAD) {
					ranges.add(new int[] { start, a });
				}
			}
		}
		stages.add(new Stage(kind, description, entry, List.copyOf(ranges),
			Arrays.copyOfRange(ram, entry, Math.min(entry + ENTRY_BYTES, ram.length))));
		Arrays.fill(written, false);
		Arrays.fill(loaded, false);
		keyPolls = 0;
	}

	// ------------------------------------------------------------------
	// The serial bus
	// ------------------------------------------------------------------

	private int device;

	/** Stands in for the KERNAL routine at {@code pc}; true when it was one of the serial ones. */
	private boolean serialHook(int pc) {
		int a = cpu.a();
		switch (pc) {
			case COMMAND -> {
				serialDrive.reset();
				device = a & 0x1F;
				if (device != 8) {
					ram[STATUS] |= (byte) 0x80; // device not present
				}
			}
			case SECOND -> {
				if (device == 8) {
					dos.listen(a);
				}
			}
			case TKSA -> {
				if (device == 8) {
					dos.talk(a);
				}
			}
			case CIOUT -> {
				if (device == 8) {
					dos.write(a);
				}
			}
			case UNLSN -> {
				if (device == 8) {
					dos.unlisten();
				}
				releaseLines();
			}
			case UNTLK -> {
				if (device == 8) {
					dos.untalk();
				}
				releaseLines();
			}
			case ACPTR -> receive();
			default -> {
				return false;
			}
		}
		cpu.setP(cpu.p() & ~(C | I));
		cpu.rts();
		return true;
	}

	/** The KERNAL's UNLISTEN and UNTALK leave every line free ($EE03). */
	private void releaseLines() {
		io[SERIAL_PORT & 0xFFF] &= (byte) ~SERIAL_OUT;
	}

	private void receive() {
		int v = device == 8 ? dos.read() : -1;
		if (v < 0) {
			ram[STATUS] |= 0x02; // read timeout
			v = 0;
		}
		else if (dos.isLastByte()) {
			ram[STATUS] |= 0x40; // EOI
		}
		cpu.setA(v);
		cpu.setP(cpu.p() & ~(N | Z) | v & N | (v == 0 ? Z : 0));
	}
}
