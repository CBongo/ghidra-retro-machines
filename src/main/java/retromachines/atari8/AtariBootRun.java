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
package retromachines.atari8;

import java.io.ByteArrayOutputStream;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import retromachines.cpu.Nmos6502;

/**
 * Recovers what an Atari boot loader reads after the boot sectors (bead grm-1.11.21), by running it.
 * Pure logic, no Ghidra types.
 * <p>
 * Apple II loaders drive the disk themselves, so {@code AppleBootStages} has to know each one. Atari
 * loaders mostly call the OS through fixed addresses, so this works without knowing the loader: the
 * boot code runs on {@link Nmos6502}, with DSKINV ($E453) and SIOV ($E459) replaced by reads from
 * the image.
 * <p>
 * <b>Which moment counts.</b> A <i>stage</i> starts when the CPU reaches a byte that came from the
 * disk, or was written as part of a block of at least {@value #BLOCK} bytes, since the last stage
 * started. The result is the memory at the start of the last stage, and the address it was entered
 * at. A stage that was <i>called</i> is different: the caller is still running, and has only loaded
 * another part of itself (Jumpman does). It adds its memory, but the entry address stays the
 * caller's unless that code is gone. Data the program reads after the last stage is not included.
 * <p>
 * <b>The user.</b> Loaders wait behind title screens, so a program that keeps looking at the joystick
 * trigger, the START key or the keyboard sees it pressed for a while. Three more players press their
 * triggers in turn, and all push their joysticks now and then (M.U.L.E. signs in four players).
 * <p>
 * <b>The vertical blank.</b> Every {@value #FRAME} instructions, about one frame, the handlers the
 * program put in VVBLKI and VVBLKD run (bead grm-1.11.26): title screens count time in them. A handler
 * does not start a stage.
 * <p>
 * <b>The serial port.</b> A loader can also read the disk through POKEY itself (bead grm-1.11.27):
 * {@link AtariSerialPort} answers it and causes the only other interrupts there are.
 * <p>
 * <b>Tapes.</b> A cassette boots like a disk (bead grm-1.11.16), and its loader reads the rest through
 * the OS's {@code C:} device, so CIOV ($E456) answers that from the {@link AtariTape}.
 * <p>
 * <b>Cartridges.</b> A bank-switched cartridge can hold more than fits at its addresses and copy itself
 * to RAM (bead grm-1.11.25), so it runs the same way: a store to $D500-$D5FF picks the bank at $8000,
 * and port B can turn the OS ROM off, which leaves RAM at $C000-$CFFF and $D800-$FFFF and the vertical
 * blank to the program's own vector at $FFFA. A stage there is a block the program wrote.
 * <p>
 * <b>What stops it.</b> {@code BRK}, an undocumented opcode, an OS routine that is not modelled, or
 * {@value #STEP_BUDGET} instructions; {@value #FIRST_STAGE_BUDGET} when no stage began yet. A stage found before then still counts. There is
 * no exact timing, so a loader that checks for a damaged sector the image cannot show is not
 * followed.
 * <p>
 * <b>The OS ROM</b> is not needed, but the user can give one ({@link AtariOsRom}, bead grm-1.11.31).
 * Then the program can read it, finds its default vectors and device table in RAM, and can use its
 * floating point routines, which run as they are. The other OS calls are replaced all the same.
 */
final class AtariBootRun {

	/** Name of the file-system member; too long to be a name on the disk. */
	static final String MEMBER_NAME = "BOOTSTAGE.xex";

	private static final int STEP_BUDGET = 5_000_000;
	/**
	 * How long a disk may take to its first stage. M.U.L.E. plays a title, signs in four players and
	 * loads the game only then, after 40 million.
	 */
	private static final int FIRST_STAGE_BUDGET = 100_000_000;
	private static final int BLOCK = 128;
	/** Below are the zero page, the stack and the OS variables. */
	private static final int FIRST_COPIED = 0x0400;
	/** This many zeros in a row are cleared memory, not part of a copy. */
	private static final int CLEARED = 256;
	private static final int FRAME = 8000;
	/** How many bytes at an entry address must be unchanged for its code to still be there. */
	private static final int SAME = 16;
	private static final byte JSR = 0x20;

	private static final int FLOATING_POINT = 0xD800;
	private static final int CHARACTERS = 0xE000;
	private static final int CHARACTERS_END = 0xE400;
	private static final int DSKINV = 0xE453;
	private static final int CIOV = 0xE456;
	private static final int SIOV = 0xE459;
	private static final int SETVBV = 0xE45C;
	private static final int SYSVBV = 0xE45F;
	private static final int XITVBV = 0xE462;
	private static final int WARMSV = 0xE474;
	/** Not a real routine: what the boot code returns to. */
	private static final int RETURN = 0xFFF0;

	/**
	 * More instructions for each sector read through the serial port. Reading it takes about 10,000;
	 * the rest is for an introduction that plays on after the last one (Ballblazer).
	 */
	private static final int SECTOR_STEPS = 40_000;
	private static final int VDSLST = 0x0200;
	private static final int VSERIN = 0x020A;
	private static final int VSEROR = 0x020C;
	private static final int VSEROC = 0x020E;
	private static final int VIMIRQ = 0x0216;

	private static final int DOSVEC = 0x0A;
	private static final int DOSINI = 0x0C;
	/** Takes the place of DOSINI when a tape was booted. */
	private static final int CASINI = 0x02;
	private static final int IOCB = 0x0340;
	private static final int ICCOM = IOCB + 2;
	private static final int ICSTA = IOCB + 3;
	private static final int ICBA = IOCB + 4;
	private static final int ICBL = IOCB + 8;
	private static final int RTCLOK = 0x12;
	private static final int CRITIC = 0x42;
	private static final int VVBLKI = 0x0222;
	private static final int VVBLKD = 0x0224;
	private static final int NMIEN = 0xD40E;
	private static final int DSCTLN = 0x02D5;
	private static final int DVSTAT = 0x02EA;
	private static final int DDEVIC = 0x0300;
	private static final int DUNIT = 0x0301;
	private static final int DCOMND = 0x0302;
	private static final int DSTATS = 0x0303;
	private static final int DBUF = 0x0304;
	private static final int DBYT = 0x0308;
	private static final int DAUX = 0x030A;

	private static final int HATABS = 0x031A;

	private static final int STRIG0 = 0x0284;
	private static final int CH = 0x02FC;
	private static final int PATIENCE = 2000;

	private static final int STICK0 = 0x0278;
	private static final int CENTRED = 15;
	private static final int RIGHT = 7;
	private static final int PLAYERS = 4;
	/** How long, in instructions, another player holds a trigger: about a second. */
	private static final int TURN = 60 * FRAME;

	private static final int UNTOUCHED = 0;
	private static final int CPU = 1;
	private static final int DISK = 2;

	/**
	 * The last stage.
	 *
	 * @param entry where it starts
	 * @param memory all of memory at that moment
	 * @param from what put each byte there
	 * @param bank the cartridge bank at $8000, 0 without a cartridge
	 * @param osRom whether the OS ROM is on
	 */
	// Never compared or hashed.
	@SuppressWarnings("ArrayRecordComponent")
	record Stage(int entry, byte[] memory, byte[] from, int bank, boolean osRom) {
	}

	/**
	 * A stage that began, in the order they did.
	 *
	 * @param at where the CPU was
	 * @param program where the program starts; not {@code at} when it called a part of itself
	 * @param text one line for a listing comment
	 * @param code the first bytes at {@code at} then
	 */
	@SuppressWarnings("ArrayRecordComponent") // never compared
	record Begun(int at, int program, String text, byte[] code) {
	}

	/** Null when a cartridge runs or a tape boots. */
	private final AtrImage disk;
	/** Null unless a tape boots. */
	private final AtariTape tape;
	/** The next record on the tape, and how much of it the program has. */
	private int record;
	private int taken;
	/** The banks of a cartridge, 8K each, or null. The last is also at $A000. */
	private final byte[] rom;
	private int bank;
	/** The user's OS ROM, or null. */
	private AtariOsRom os;
	/** The first address read in the OS ROM when there is none, or -1. */
	private int missed = -1;
	private boolean osRom = true;
	private boolean portData = true;
	private final byte[] memory = new byte[0x10000];
	private final byte[] from = new byte[0x10000];
	private final boolean[] fresh = new boolean[0x10000];
	private final Nmos6502 cpu = new Nmos6502(new Hardware());
	private final List<String> trace = new ArrayList<>();
	private final AtariSerialPort port = new AtariSerialPort(this::answer);
	private int budget = STEP_BUDGET;
	private int steps;
	/** The stack pointer to return to when an interrupt request handler ends, or -1 outside one. */
	private int requested = -1;
	private Stage stage;
	private final List<Begun> begun = new ArrayList<>();
	private int maxStages = Integer.MAX_VALUE;
	private int reads;
	/** How often each sector was read: a protected disk may answer differently each time. */
	private final Map<Integer, Integer> turns = new HashMap<>();
	/** The drive's error bits for the last sector, 0 when it was good. */
	private int driveError;
	private int noise = 0x1FF;
	private int polls;
	private int inputs;
	private boolean initCalled;
	/** Whether the program allows the vertical blank interrupt. */
	private boolean vblankOn = true;
	/** The stack pointer to return to when a vertical blank handler ends, or -1 outside one. */
	private int interrupted = -1;
	/** Whether the handler in VVBLKD still has to run in this vertical blank. */
	private boolean deferred;
	/** Whether the last instruction was a JSR. */
	private boolean called;
	private String stop;
	/** The IOCBs that are open for the tape. */
	private final boolean[] tapeOpen = new boolean[8];

	private AtariBootRun(AtrImage disk, AtariTape tape, byte[] rom) {
		this.disk = disk;
		this.tape = tape;
		this.rom = rom;
	}

	/** What happened, one line per event, for tests and diagnosis. */
	List<String> trace() {
		return List.copyOf(trace);
	}

	/** The last stage, or null when the boot code never ran anything it had read. */
	Stage stage() {
		return stage;
	}

	/** Every stage up to {@link #stage}, which holds the memory of the last. */
	List<Begun> begun() {
		return List.copyOf(begun);
	}

	/** Why the run ended. */
	String stop() {
		return stop;
	}

	/** Runs the boot code of {@code disk}, whose boot sectors are {@code sectors}. */
	static AtariBootRun run(AtrImage disk, byte[] sectors) {
		return run(disk, sectors, Integer.MAX_VALUE);
	}

	/** As {@link #run(AtrImage, byte[])}, but ends where stage number {@code maxStages} begins. */
	static AtariBootRun run(AtrImage disk, byte[] sectors, int maxStages) {
		return run(disk, sectors, maxStages, null);
	}

	/** As {@link #run(AtrImage, byte[], int)}, on a machine with the OS ROM {@code os}, or null. */
	static AtariBootRun run(AtrImage disk, byte[] sectors, int maxStages, AtariOsRom os) {
		AtariBootRun run = new AtariBootRun(disk, null, null);
		run.os = os;
		return run(run, sectors, maxStages);
	}

	/**
	 * Boots a tape, whose boot file is {@code records}, up to stage number {@code maxStages}, on a
	 * machine with the OS ROM {@code os}, or null.
	 */
	static AtariBootRun run(AtariTape tape, byte[] records, int maxStages, AtariOsRom os) {
		AtariBootRun run = new AtariBootRun(null, tape, null);
		run.os = os;
		run.record = records.length / AtariTape.RECORD;
		return run(run, records, maxStages);
	}

	private static AtariBootRun run(AtariBootRun run, byte[] sectors, int maxStages) {
		run.maxStages = maxStages;
		AtariBootSectors boot = AtariBootSectors.parse(sectors);
		run.start(boot, sectors);
		return run.run();
	}

	/** Runs a bank-switched cartridge from {@code file} as the OS does: initialization, then start. */
	static AtariBootRun run(AtariCartridge cart, byte[] file) {
		AtariBootRun run =
			new AtariBootRun(null, null, Arrays.copyOfRange(file, cart.offset(), cart.offset() + cart.length()));
		run.setUpOs();
		run.pokeWord(DOSINI, cart.headers().get(0).init());
		run.pokeWord(DOSVEC, cart.run());
		run.cpu.setPc(RETURN);
		return run.run();
	}

	private AtariBootRun run() {
		int limit = rom != null ? budget : FIRST_STAGE_BUDGET;
		for (; steps < limit && stop == null; steps++) {
			if (steps % FRAME == FRAME - 1) {
				verticalBlank();
			}
			port.step();
			interruptRequest();
			boolean first = stage == null;
			step();
			if (stage != null) {
				if (first && steps > budget / 2) {
					budget += steps;
				}
				limit = budget;
			}
		}
		if (stop == null) {
			stop = "still running after " + steps + " instructions";
		}
		if (missed >= 0 && begun.size() < maxStages) {
			stop += String.format(Locale.ROOT, "; it read the OS ROM, first at $%04X, and there was none: " +
				"%s takes one", missed, AtariDiskBootLoader.NAME);
		}
		return this;
	}

	private void start(AtariBootSectors boot, byte[] sectors) {
		System.arraycopy(sectors, 0, memory, boot.load(), sectors.length);
		Arrays.fill(from, boot.load(), boot.load() + sectors.length, (byte) DISK);
		// The OS reads each sector to $0400 first, and leaves its last request in the DCB.
		System.arraycopy(sectors, sectors.length - 128, memory, 0x0400, 128);
		poke(DDEVIC, 0x31);
		poke(DUNIT, 1);
		poke(DCOMND, 0x52);
		poke(DSTATS, 1);
		pokeWord(DBUF, 0x0400);
		pokeWord(DBYT, 128);
		pokeWord(DAUX, sectors.length / 128);
		pokeWord(DSCTLN, 128);
		pokeWord(tape != null ? CASINI : DOSINI, boot.init());
		pokeWord(DOSVEC, RETURN);
		setUpOs();
		call(boot.entry());
	}

	/** What the OS leaves in memory and in the CPU. */
	private void setUpOs() {
		if (os != null) {
			for (int at = os.base(); at < 0x10000; at++) {
				if (at < 0xD000 || at >= 0xD800) {
					poke(at, os.at(at));
				}
			}
			for (int i = 0; i < AtariOsRom.VECTORS_LENGTH; i++) {
				poke(VDSLST + i, os.at(os.vectors() + i));
			}
			for (int i = 0; i < AtariOsRom.HANDLERS_LENGTH; i++) {
				poke(HATABS + i, os.at(os.handlers() + i));
			}
		}
		poke(0x6A, 0xC0); // RAMTOP: 48K, no cartridge
		pokeWord(0x02E5, 0xBC1F); // MEMTOP
		pokeWord(0x02E7, 0x0700); // MEMLO
		poke(0x02E4, 0xC0); // RAMSIZ
		poke(CH, 0xFF); // no key
		Arrays.fill(memory, 0x0270, 0x0278, (byte) 228); // paddles
		Arrays.fill(memory, 0x0278, 0x027C, (byte) CENTRED); // joysticks
		Arrays.fill(memory, 0x027C, 0x0288, (byte) 1); // no trigger pressed
		cpu.setS(0xFF);
		cpu.setP(0x20);
	}

	private void call(int address) {
		push((RETURN - 1) >> 8);
		push((RETURN - 1) & 0xFF);
		cpu.setPc(address);
	}

	private void push(int value) {
		memory[0x100 | cpu.s()] = (byte) value;
		cpu.setS(cpu.s() - 1);
	}

	/** Enters the handlers the program installed, as the OS does. */
	private void verticalBlank() {
		if (!vblankOn || interrupted >= 0 || inOs(cpu.pc())) {
			return;
		}
		if (!osRom) {
			interrupted = cpu.s();
			push(cpu.pc() >> 8);
			push(cpu.pc() & 0xFF);
			push((cpu.p() & 0xEF) | 0x20);
			cpu.setP(cpu.p() | 4);
			cpu.setPc(word(0xFFFA));
			return;
		}
		interrupted = cpu.s();
		deferred = memory[CRITIC] == 0 && (cpu.p() & 4) == 0;
		push(cpu.pc() >> 8);
		push(cpu.pc() & 0xFF);
		push((cpu.p() & 0xEF) | 0x20);
		push(cpu.a());
		push(cpu.x());
		push(cpu.y());
		cpu.setP(cpu.p() | 4);
		cpu.setPc(handler(VVBLKI) == 0 ? SYSVBV : handler(VVBLKI));
	}

	/** Enters the handler of a serial port interrupt, if one waits. */
	private void interruptRequest() {
		int waiting = port.interrupts();
		if (waiting == 0 || (cpu.p() & 4) != 0 || inOs(cpu.pc())) {
			return;
		}
		int handler = osRom ? handler(VIMIRQ) : word(0xFFFE);
		boolean direct = handler != 0;
		if (!direct) {
			// The OS's own handler saves A and goes on through the vector of the cause.
			handler = handler((waiting & AtariSerialPort.INPUT_READY) != 0 ? VSERIN
					: (waiting & AtariSerialPort.OUTPUT_READY) != 0 ? VSEROR : VSEROC);
			if (handler == 0) {
				return;
			}
		}
		if (requested < 0) {
			requested = cpu.s();
		}
		push(cpu.pc() >> 8);
		push(cpu.pc() & 0xFF);
		push((cpu.p() & 0xEF) | 0x20);
		if (!direct) {
			push(cpu.a());
			port.acknowledge(waiting);
		}
		cpu.setP(cpu.p() | 4);
		cpu.setPc(handler);
	}

	/** The OS's own end of the interrupt: {@code PLA / TAY / PLA / TAX / PLA / RTI}. */
	private void endVerticalBlank() {
		cpu.setY(pull());
		cpu.setX(pull());
		cpu.setA(pull());
		cpu.setP(pull());
		int low = pull();
		cpu.setPc(low | pull() << 8);
	}

	private int pull() {
		cpu.setS(cpu.s() + 1);
		return memory[0x100 | cpu.s()] & 0xFF;
	}

	private void step() {
		if (interrupted >= 0 && cpu.s() == interrupted) {
			interrupted = -1;
		}
		if (requested >= 0 && cpu.s() == requested) {
			requested = -1;
		}
		int pc = cpu.pc();
		if (inOs(pc) && !(os != null && pc >= FLOATING_POINT && pc < CHARACTERS)) {
			callOs(os == null ? pc : os.entry(pc));
			return;
		}
		if (interrupted < 0 && requested < 0 && fresh[pc] && (from[pc] == DISK || block(pc))) {
			trace.add(String.format(Locale.ROOT, "stage $%04X (%s) after %d reads", pc,
				from[pc] == DISK ? "read" : "written", reads));
			Arrays.fill(fresh, false);
			if (reads > 0 || rom != null) {
				boolean part = called && stage != null && Arrays.equals(memory, stage.entry,
					stage.entry + SAME, stage.memory, stage.entry, stage.entry + SAME);
				stage = new Stage(part ? stage.entry : pc, memory.clone(), from.clone(), bank, osRom);
				begin(pc, part);
				if (begun.size() >= maxStages) {
					stop = "stopped where stage " + maxStages + " begins, as asked";
					return;
				}
			}
		}
		called = byteAt(pc) == (JSR & 0xFF);
		if (!cpu.step()) {
			stop = String.format(Locale.ROOT, "opcode $%02X at $%04X", byteAt(pc), pc);
		}
	}

	private void begin(int pc, boolean part) {
		String how = from[pc] == DISK ? "read from the " + (tape != null ? "tape" : "disk") : "written by the program";
		String what = part ? String.format(Locale.ROOT, "part of the program at $%04X, %s and called",
			stage.entry, how) : "code " + how;
		begun.add(new Begun(pc, stage.entry, String.format(Locale.ROOT,
			"stage %d: %s, at $%04X (%d %s read so far)", begun.size() + 1, what, pc, reads,
			tape != null ? "records" : "sectors"),
			Arrays.copyOfRange(memory, pc, Math.min(pc + SAME, memory.length))));
	}

	/** Whether an address is not RAM or cartridge: the OS ROM, or the hardware pages. */
	private boolean inOs(int address) {
		return address >= 0xC000 && (osRom || (address >= 0xD000 && address < 0xD800));
	}

	/** Memory as the CPU sees it, without the effects of reading hardware. */
	private int byteAt(int address) {
		if (rom != null && address >= 0x8000 && address < 0xC000) {
			int half = address < 0xA000 ? bank * AtariCartridge.HALF : rom.length - AtariCartridge.HALF;
			return rom[half + (address & 0x1FFF)] & 0xFF;
		}
		return memory[address] & 0xFF;
	}

	/** Whether {@code pc} is in a run of at least {@value #BLOCK} newly written bytes. */
	private boolean block(int pc) {
		int first = pc;
		while (first > 0 && fresh[first - 1]) {
			first--;
		}
		int last = pc;
		while (last < 0xFFFF && fresh[last + 1]) {
			last++;
		}
		return last - first + 1 >= BLOCK;
	}

	private void callOs(int pc) {
		called = false;
		switch (pc) {
			case RETURN -> {
				if (initCalled) {
					stop = "the boot code returned and DOSVEC was not set";
				}
				else if ((cpu.p() & 1) != 0) {
					stop = "the boot code reported an error";
				}
				else {
					initCalled = true;
					trace.add(String.format(Locale.ROOT, "boot returned; init $%04X, DOSVEC $%04X",
						word(initVector()), word(DOSVEC)));
					initThenStart();
				}
			}
			case WARMSV -> warmStart();
			case DSKINV -> {
				poke(DDEVIC, 0x31);
				int command = memory[DCOMND] & 0xFF;
				if (command == 0x53) {
					pokeWord(DBUF, DVSTAT);
				}
				pokeWord(DBYT, command == 0x53 ? 4 : word(DSCTLN));
				serial();
			}
			case SIOV -> serial();
			case SETVBV -> {
				int at = 0x0216 + 2 * cpu.a();
				if (cpu.a() >= 1 && cpu.a() <= 7) {
					poke(at, cpu.y());
					poke(at + 1, cpu.x());
				}
				cpu.rts();
			}
			case CIOV -> finish(tape == null ? 1 : tapeRequest(cpu.x() & 0x70));
			case SYSVBV -> {
				boolean own = interrupted >= 0 && deferred && handler(VVBLKD) != 0;
				deferred = false;
				cpu.setPc(own ? word(VVBLKD) : XITVBV);
			}
			case XITVBV -> {
				if (interrupted >= 0 || requested >= 0) {
					endVerticalBlank();
				}
				else {
					cpu.rts();
				}
			}
			case 0xE450, 0xE465, 0xE468, 0xE46B, 0xE46E -> cpu.rts();
			default -> stop = String.format(Locale.ROOT, "OS routine $%04X", pc);
		}
	}

	private int initVector() {
		return tape != null ? CASINI : DOSINI;
	}

	/** Calls the initialization routine, then goes to the one in DOSVEC. */
	private void initThenStart() {
		int vector = word(DOSVEC);
		push((vector - 1 & 0xFFFF) >> 8);
		push(vector - 1 & 0xFF);
		cpu.setPc(word(initVector()));
	}

	/** What the RESET key does: the OS clears its variables and starts the booted program again. */
	private void warmStart() {
		trace.add(String.format(Locale.ROOT, "warm start; init $%04X, DOSVEC $%04X", word(initVector()),
			word(DOSVEC)));
		Arrays.fill(memory, 0x0010, 0x0080, (byte) 0);
		Arrays.fill(memory, 0x0200, 0x0400, (byte) 0);
		pokeWord(DSCTLN, 128);
		setUpOs();
		vblankOn = true;
		interrupted = -1;
		requested = -1;
		initCalled = true;
		initThenStart();
	}

	/** A CIO request while a tape is in; {@code x} selects the IOCB. Returns the status. */
	private int tapeRequest(int x) {
		int buffer = word(ICBA + x);
		int length = word(ICBL + x);
		int status = 1;
		switch (memory[ICCOM + x] & 0xFF) {
			case 3 -> { // OPEN
				tapeOpen[x >> 4] = byteAt(buffer) == 'C';
				if (tapeOpen[x >> 4]) {
					// The motor runs through the leader, and past the end of the file before it.
					taken = 0;
					while (record < tape.records().size() && !tape.records().get(record).leader()) {
						record++;
					}
					trace.add("open C: at record " + (record + 1));
				}
			}
			case 5, 7 -> { // GET RECORD, GET CHARACTERS
				if (tapeOpen[x >> 4]) {
					status = readTape(buffer, length, x);
				}
			}
			case 12 -> tapeOpen[x >> 4] = false; // CLOSE
			default -> {
				// Other requests are for the screen or keyboard, and succeed without an effect.
			}
		}
		poke(ICSTA + x, status);
		return status;
	}

	/** Puts the next {@code length} bytes of the file at {@code buffer}, as many as there are. */
	private int readTape(int buffer, int length, int x) {
		int first = record;
		int done = 0;
		int status = 1;
		while (done < length) {
			AtariTape.Block r = record < tape.records().size() ? tape.records().get(record) : null;
			if (r == null || r.isEnd()) {
				status = r == null ? 138 : 136; // timeout, or end of file
				break;
			}
			if (taken == 0) {
				reads++;
			}
			while (done < length && taken < r.length()) {
				put(buffer + done++ & 0xFFFF, r.data()[taken++], DISK);
			}
			if (taken == r.length()) {
				record++;
				taken = 0;
			}
		}
		pokeWord(ICBL + x, done);
		trace.add(String.format(Locale.ROOT, "R tape from record %d: $%X bytes -> $%04X: %d", first + 1,
			done, buffer, status));
		return status;
	}

	/** One request in the device control block. */
	private void serial() {
		int command = memory[DCOMND] & 0xFF;
		int unit = (memory[DDEVIC] & 0xFF) + (memory[DUNIT] & 0xFF) - 1;
		int buffer = word(DBUF);
		int length = word(DBYT);
		int status = 1;
		if (disk == null || unit != 0x31) {
			status = 138; // no such device: timeout
		}
		else if (command == 0x52) {
			byte[] sector = readSector(word(DAUX));
			if (driveError != 0) {
				// The OS asks once more, and by then another copy of the sector may pass (Archon II).
				sector = readSector(word(DAUX));
			}
			if (driveError != 0) {
				status = 144; // the drive sends the data of a bad sector all the same
			}
			if (sector != null) {
				reads++;
				for (int i = 0; i < Math.min(length, sector.length); i++) {
					put(buffer + i & 0xFFFF, sector[i], DISK);
				}
			}
		}
		else if (command == 0x53) {
			byte[] answer = driveStatus();
			for (int i = 0; i < Math.min(length, answer.length); i++) {
				put(buffer + i & 0xFFFF, answer[i], CPU);
			}
		}
		else {
			status = 139; // the drive refuses: writing and formatting are not modelled
		}
		trace.add(String.format(Locale.ROOT, "%c sector %d -> $%04X: %d", (char) command, word(DAUX),
			buffer, status));
		poke(DSTATS, status);
		finish(status);
	}

	/** Reads a sector and notes the drive's error bits. */
	private byte[] readSector(int number) {
		AtxImage.Copy copy = disk.read(number, turns.merge(number, 1, Integer::sum) - 1);
		driveError = copy.status();
		return copy.data();
	}

	/** The drive's answer to the status command. */
	private byte[] driveStatus() {
		return new byte[] {
			(byte) ((disk.sectorSize() == 256 ? 0x30 : 0x10) | (driveError == 0 ? 0 : 4)),
			(byte) ~driveError, (byte) 0xE0, 0 };
	}

	/** The drive's answer to a command that came through the serial port. */
	private byte[] answer(int command, int sector) {
		if (disk == null || (command != 0x52 && command != 0x53)) {
			return null;
		}
		byte[] data = command == 0x53 ? driveStatus() : readSector(sector);
		boolean bad = command == 0x52 && driveError != 0;
		trace.add(String.format(Locale.ROOT, "%c sector %d by serial port: %s", (char) command, sector,
			data == null ? "no such sector" : bad ? "bad" : "good"));
		if (data == null) {
			return null;
		}
		if (command == 0x52) {
			reads++;
			budget += SECTOR_STEPS;
		}
		byte[] all = new byte[data.length + 1];
		all[0] = (byte) (bad ? 'E' : 'C');
		System.arraycopy(data, 0, all, 1, data.length);
		return all;
	}

	/** Returns from an OS call with the status in Y and the flags. */
	private void finish(int status) {
		cpu.setY(status);
		cpu.setP((cpu.p() & 0x7C) | (status >= 128 ? 0x80 : 0) | 1);
		cpu.rts();
	}

	private void put(int address, byte value, int source) {
		boolean cartridge = rom != null && address >= 0x8000 && address < 0xC000;
		if (!cartridge && !inOs(address)) {
			memory[address] = value;
			from[address] = (byte) source;
			fresh[address] = true;
		}
	}

	private void poke(int address, int value) {
		memory[address] = (byte) value;
	}

	private void pokeWord(int address, int value) {
		poke(address, value);
		poke(address + 1, value >> 8);
	}

	/** The program's own handler in a page 2 vector, 0 when the OS's is there. */
	private int handler(int vector) {
		int address = word(vector);
		return os != null && os.isDefault(vector, address) ? 0 : address;
	}

	private int word(int address) {
		return (memory[address] & 0xFF) | (memory[address + 1] & 0xFF) << 8;
	}

	/** RAM below $C000 and just enough hardware to get a loader past its waiting loops. */
	private final class Hardware implements Nmos6502.Bus {
		@Override
		public int read(int address) {
			if (address == RTCLOK + 2 && (++polls & 0x1F) == 0) {
				memory[address]++; // a loop that waits for the clock sees it move
				if (memory[address] == 0) {
					memory[RTCLOK + 1]++;
				}
			}
			if (address == STRIG0 && from[address] == UNTOUCHED) {
				return pressed() ? 0 : 1;
			}
			if (address > STRIG0 && address < STRIG0 + PLAYERS && from[address] == UNTOUCHED) {
				return steps / TURN % PLAYERS == address - STRIG0 ? 0 : 1;
			}
			if (address >= STICK0 && address < STICK0 + PLAYERS && from[address] == UNTOUCHED) {
				return steps / TURN % PLAYERS < PLAYERS / 2 ? CENTRED : RIGHT;
			}
			if (address == CH && memory[address] == (byte) 0xFF) {
				return pressed() ? 0x21 : 0xFF; // the space bar
			}
			if (address < 0xD000 || address >= 0xD800) {
				if (rom == null && address >= 0xC000) {
					if (os == null && missed < 0 &&
						(address < CHARACTERS || address >= CHARACTERS_END)) {
						missed = address;
					}
					if (os != null && address < os.base()) {
						return random(); // a 400/800 has nothing here, and what is read varies
					}
				}
				return byteAt(address);
			}
			return switch (address) {
				case 0xD010 -> pressed() ? 0 : 1; // joystick trigger 0
				case 0xD011, 0xD012, 0xD013 -> 1;
				case 0xD01F -> pressed() ? 6 : 7; // the START key
				case 0xD20A -> random();
				case 0xD40B -> ++polls / 4 % 131; // VCOUNT
				case AtariSerialPort.SERIN_SEROUT -> port.read();
				case AtariSerialPort.IRQST_IRQEN -> port.status();
				case 0xD014, 0xD20F, 0xD300, 0xD301 -> 0xFF;
				case 0xD40F -> 0x40; // the interrupt is a vertical blank
				default -> 0;
			};
		}

		/** The user, who after {@value #PATIENCE} looks at an input holds it down for as many. */
		private boolean pressed() {
			return (inputs++ / PATIENCE) % 2 == 1;
		}

		private int random() {
			noise = noise >> 1 | ((noise ^ noise >> 5) & 1) << 16;
			return noise & 0xFF;
		}

		@Override
		public void write(int address, int value) {
			if (address == NMIEN) {
				vblankOn = (value & 0x40) != 0;
			}
			port.write(address, value);
			if (rom != null) {
				if (address >= 0xD500 && address < 0xD600) {
					bank = value % (rom.length / AtariCartridge.HALF);
				}
				if (address == 0xD303) {
					portData = (value & 4) != 0;
				}
				if (address == 0xD301 && portData) {
					osRom = (value & 1) != 0;
				}
			}
			put(address, (byte) value, CPU);
		}
	}

	/** Bytes a cartridge put in RAM, {@code data}, from {@code start} on. */
	@SuppressWarnings("ArrayRecordComponent") // never compared
	record Copied(int start, byte[] data) {
	}

	/**
	 * What a cartridge copied to RAM by the last stage: blocks of at least {@value #BLOCK} bytes above
	 * the OS's variables. Memory that was only cleared is left out, and a long stretch of zeros ends a
	 * block.
	 */
	static List<Copied> copied(Stage stage) {
		List<Copied> blocks = new ArrayList<>();
		int first = -1;
		int last = -1; // the last byte that is not zero
		for (int at = FIRST_COPIED; at <= 0x10000; at++) {
			boolean written = at < 0x10000 && stage.from[at] != UNTOUCHED;
			if (first >= 0 && (!written || at - last > CLEARED)) {
				boolean holdsEntry = stage.entry >= first && stage.entry <= last;
				if (last - first + 1 >= BLOCK || holdsEntry) {
					blocks.add(new Copied(first, Arrays.copyOfRange(stage.memory, first, last + 1)));
				}
				first = -1;
			}
			if (written && stage.memory[at] != 0) {
				first = first < 0 ? at : first;
				last = at;
			}
		}
		return blocks;
	}

	/** The stage as an Atari binary load file with a run address, which the loader already reads. */
	static byte[] toLoadFile(Stage stage) {
		ByteArrayOutputStream out = new ByteArrayOutputStream();
		out.write(0xFF);
		out.write(0xFF);
		int at = 0;
		while (at < 0xC000) {
			if (stage.from[at] == UNTOUCHED) {
				at++;
				continue;
			}
			int first = at;
			boolean read = false;
			while (at < 0xC000 && stage.from[at] != UNTOUCHED) {
				read |= stage.from[at] == DISK;
				at++;
			}
			boolean holdsEntry = stage.entry >= first && stage.entry < at;
			if (read || holdsEntry || (first >= 0x0480 && at - first >= BLOCK)) {
				words(out, first, at - 1);
				out.write(stage.memory, first, at - first);
			}
		}
		words(out, 0x02E0, 0x02E1);
		words(out, stage.entry);
		return out.toByteArray();
	}

	private static void words(ByteArrayOutputStream out, int... values) {
		for (int v : values) {
			out.write(v);
			out.write(v >> 8);
		}
	}
}
