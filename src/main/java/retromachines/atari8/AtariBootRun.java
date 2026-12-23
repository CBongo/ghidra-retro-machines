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
 * trigger, the START key or the keyboard sees it pressed for a while.
 * <p>
 * <b>The vertical blank.</b> Every {@value #FRAME} instructions, about one frame, the handlers the
 * program put in VVBLKI and VVBLKD run (bead grm-1.11.26): title screens count time in them. A handler
 * does not start a stage. No other interrupt happens.
 * <p>
 * <b>What stops it.</b> {@code BRK}, an undocumented opcode, an OS routine that is not modelled, or
 * {@value #STEP_BUDGET} instructions. A stage found before then still counts. There is no OS ROM and
 * no exact timing, so a loader that uses the serial hardware directly, or checks for a
 * damaged sector the image cannot show, is not followed.
 */
final class AtariBootRun {

	/** Name of the file-system member; too long to be a name on the disk. */
	static final String MEMBER_NAME = "BOOTSTAGE.xex";

	private static final int STEP_BUDGET = 5_000_000;
	private static final int BLOCK = 128;
	private static final int FRAME = 8000;
	/** How many bytes at an entry address must be unchanged for its code to still be there. */
	private static final int SAME = 16;
	private static final byte JSR = 0x20;

	private static final int DSKINV = 0xE453;
	private static final int CIOV = 0xE456;
	private static final int SIOV = 0xE459;
	private static final int SETVBV = 0xE45C;
	private static final int SYSVBV = 0xE45F;
	private static final int XITVBV = 0xE462;
	/** Not a real routine: what the boot code returns to. */
	private static final int RETURN = 0xFFF0;

	private static final int DOSVEC = 0x0A;
	private static final int DOSINI = 0x0C;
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

	private static final int STRIG0 = 0x0284;
	private static final int CH = 0x02FC;
	private static final int PATIENCE = 2000;

	private static final int UNTOUCHED = 0;
	private static final int CPU = 1;
	private static final int DISK = 2;

	/**
	 * The last stage.
	 *
	 * @param entry where it starts
	 * @param memory all of memory at that moment
	 * @param from what put each byte there
	 */
	// Never compared or hashed.
	@SuppressWarnings("ArrayRecordComponent")
	record Stage(int entry, byte[] memory, byte[] from) {
	}

	private final AtrImage disk;
	private final byte[] memory = new byte[0x10000];
	private final byte[] from = new byte[0x10000];
	private final boolean[] fresh = new boolean[0x10000];
	private final Nmos6502 cpu = new Nmos6502(new Hardware());
	private final List<String> trace = new ArrayList<>();
	private Stage stage;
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

	private AtariBootRun(AtrImage disk) {
		this.disk = disk;
	}

	/** What happened, one line per event, for tests and diagnosis. */
	List<String> trace() {
		return List.copyOf(trace);
	}

	/** The last stage, or null when the boot code never ran anything it had read. */
	Stage stage() {
		return stage;
	}

	/** Why the run ended. */
	String stop() {
		return stop;
	}

	/** Runs the boot code of {@code disk}, whose boot sectors are {@code sectors}. */
	static AtariBootRun run(AtrImage disk, byte[] sectors) {
		AtariBootRun run = new AtariBootRun(disk);
		AtariBootSectors boot = AtariBootSectors.parse(sectors);
		run.start(boot, sectors);
		for (int i = 0; i < STEP_BUDGET && run.stop == null; i++) {
			if (i % FRAME == FRAME - 1) {
				run.verticalBlank();
			}
			run.step();
		}
		if (run.stop == null) {
			run.stop = "still running after " + STEP_BUDGET + " instructions";
		}
		return run;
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
		pokeWord(DOSINI, boot.init());
		pokeWord(DOSVEC, RETURN);
		poke(0x6A, 0xC0); // RAMTOP: 48K, no cartridge
		pokeWord(0x02E5, 0xBC1F); // MEMTOP
		pokeWord(0x02E7, 0x0700); // MEMLO
		poke(0x02E4, 0xC0); // RAMSIZ
		poke(CH, 0xFF); // no key
		Arrays.fill(memory, 0x0270, 0x0278, (byte) 228); // paddles
		Arrays.fill(memory, 0x0278, 0x027C, (byte) 15); // joysticks centred
		Arrays.fill(memory, 0x027C, 0x0288, (byte) 1); // no trigger pressed
		cpu.setS(0xFF);
		cpu.setP(0x20);
		call(boot.entry());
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
		if (!vblankOn || interrupted >= 0 || cpu.pc() >= 0xC000) {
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
		cpu.setPc(word(VVBLKI) == 0 ? SYSVBV : word(VVBLKI));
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
		int pc = cpu.pc();
		if (pc >= 0xC000) {
			callOs(pc);
			return;
		}
		if (interrupted < 0 && fresh[pc] && (from[pc] == DISK || block(pc))) {
			trace.add(String.format(Locale.ROOT, "stage $%04X (%s) after %d reads", pc,
				from[pc] == DISK ? "read" : "written", reads));
			Arrays.fill(fresh, false);
			if (reads > 0) {
				boolean part = called && stage != null && Arrays.equals(memory, stage.entry,
					stage.entry + SAME, stage.memory, stage.entry, stage.entry + SAME);
				stage = new Stage(part ? stage.entry : pc, memory.clone(), from.clone());
			}
		}
		called = memory[pc] == JSR;
		if (!cpu.step()) {
			stop = String.format(Locale.ROOT, "opcode $%02X at $%04X", memory[pc] & 0xFF, pc);
		}
	}

	/** Whether {@code pc} is in a run of at least {@value #BLOCK} newly written bytes. */
	private boolean block(int pc) {
		int first = pc;
		while (first > 0 && fresh[first - 1]) {
			first--;
		}
		int last = pc;
		while (last < 0xBFFF && fresh[last + 1]) {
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
						word(DOSINI), word(DOSVEC)));
					int vector = word(DOSVEC);
					push((vector - 1 & 0xFFFF) >> 8);
					push(vector - 1 & 0xFF);
					cpu.setPc(word(DOSINI));
				}
			}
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
			case CIOV -> finish(1);
			case SYSVBV -> {
				boolean handler = interrupted >= 0 && deferred && word(VVBLKD) != 0;
				deferred = false;
				cpu.setPc(handler ? word(VVBLKD) : XITVBV);
			}
			case XITVBV -> {
				if (interrupted >= 0) {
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

	/** One request in the device control block. */
	private void serial() {
		int command = memory[DCOMND] & 0xFF;
		int unit = (memory[DDEVIC] & 0xFF) + (memory[DUNIT] & 0xFF) - 1;
		int buffer = word(DBUF);
		int length = word(DBYT);
		int status = 1;
		if (unit != 0x31) {
			status = 138; // no such device: timeout
		}
		else if (command == 0x52) {
			AtxImage.Copy copy =
				disk.read(word(DAUX), turns.merge(word(DAUX), 1, Integer::sum) - 1);
			byte[] sector = copy.data();
			driveError = copy.status();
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
			byte[] answer = { (byte) ((disk.sectorSize() == 256 ? 0x30 : 0x10) | (driveError == 0 ? 0 : 4)),
				(byte) ~driveError,
				(byte) 0xE0, 0 };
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

	/** Returns from an OS call with the status in Y and the flags. */
	private void finish(int status) {
		cpu.setY(status);
		cpu.setP((cpu.p() & 0x7C) | (status >= 128 ? 0x80 : 0) | 1);
		cpu.rts();
	}

	private void put(int address, byte value, int source) {
		if (address < 0xC000) {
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
			if (address == CH && memory[address] == (byte) 0xFF) {
				return pressed() ? 0x21 : 0xFF; // the space bar
			}
			if (address < 0xD000 || address >= 0xD800) {
				return memory[address] & 0xFF;
			}
			return switch (address) {
				case 0xD010 -> pressed() ? 0 : 1; // joystick trigger 0
				case 0xD011, 0xD012, 0xD013 -> 1;
				case 0xD01F -> pressed() ? 6 : 7; // the START key
				case 0xD20A -> random();
				case 0xD40B -> ++polls / 4 % 131; // VCOUNT
				case 0xD014, 0xD20E, 0xD20F, 0xD300, 0xD301 -> 0xFF;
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
			put(address, (byte) value, CPU);
		}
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
