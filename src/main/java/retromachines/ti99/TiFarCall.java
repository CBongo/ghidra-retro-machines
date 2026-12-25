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
package retromachines.ti99;

import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;

/**
 * Finds out where a cartridge's far-call routine goes for one call (bead grm-1.12.33). Pure logic.
 * <p>
 * Such a routine is in every ROM page. It switches the page and jumps to an address that the words
 * after the call give: the address itself (Barrage, Micro Tennis), a number in a table (Strike Three), or the
 * address in a {@code B @x} that it writes to RAM (Junkman Junior). So the routine is run, with the
 * registers and memory that are not known left open. It ends at the first jump to a computed address.
 * Anything that depends on what is not known gives no answer.
 * <p>
 * One thing in RAM is known: the address of the current page, when a cartridge keeps it there and
 * switches with a store through it (Pac-Man, Donkey Kong; bead grm-1.12.32), see {@link #pageCells}.
 */
final class TiFarCall {

	private static final int UNKNOWN = -1;
	private static final int MAX_STEPS = 60;
	private static final int MAX_ARGUMENTS = 16;
	private static final int LINK = TmsCode.LINK;

	/** Gives the word at an even ROM address of a page, or a negative number. */
	interface Rom {
		int word(int page, int address);
	}

	/**
	 * Where a call goes.
	 *
	 * @param page the page
	 * @param target the address
	 * @param bytes how many bytes after the call the routine has read
	 */
	record Result(int page, int target, int bytes) {
	}

	private final TiPages pages;
	private final Rom rom;
	private final int after;
	private final int[] registers = new int[16];
	private final Map<Integer, Integer> ram = new HashMap<>();
	private int page;
	private int used;

	private TiFarCall(TiPages pages, Rom rom, int page, int after, Map<Integer, Integer> cells) {
		this.pages = pages;
		this.rom = rom;
		this.page = page;
		this.after = after;
		Arrays.fill(registers, UNKNOWN);
		registers[LINK] = after;
		ram.putAll(cells);
	}

	/**
	 * The RAM cells that hold the address which selects {@code page} while that page is selected, with
	 * that address. The start-up code of each page sets them: {@code LI R0,>6022 / MOV R0,@>8304}.
	 */
	static Map<Integer, Integer> pageCells(TiPages pages, Rom rom, int page) {
		Map<Integer, Integer> cells = new HashMap<>();
		if (page < 0) {
			return cells;
		}
		int end = TiCartridge.BASE + TiCartridge.PAGE - 6;
		for (int a = TiCartridge.BASE; a <= end; a += 2) {
			int load = rom.word(page, a);
			if ((load & 0xFFF0) != 0x0200) {
				continue;
			}
			int address = rom.word(page, a + 2);
			int cell = rom.word(page, a + 6);
			if (rom.word(page, a + 4) == (0xC800 | (load & 15)) && isRom(address) && !isRom(cell) && cell >= 0 &&
				pages.selectedBy(address) == page) {
				cells.put(cell & 0xFFFE, address);
			}
		}
		return cells;
	}

	/**
	 * Follows a {@code BL} to {@code routine}.
	 *
	 * @param page the page that the call and the routine are in, or -1 when they are in the half that all
	 *            pages share, and {@code rom} then has no word for the other half
	 * @param after the address after the {@code BL}
	 * @param cells the RAM words that are known, from {@link #pageCells}
	 * @return null when the routine does not go to another page, or that cannot be found out
	 */
	static Result of(TiPages pages, Rom rom, int page, int after, int routine, Map<Integer, Integer> cells) {
		Result r = new TiFarCall(pages, rom, page, after, cells).run(routine);
		return r == null || r.page() == page || !pages.switched(r.target()) || (r.target() & 1) != 0 ? null : r;
	}

	private int read(int address) {
		int a = address & 0xFFFE;
		if (a >= after && a < after + MAX_ARGUMENTS) {
			used = Math.max(used, a - after + 2);
		}
		return isRom(a) ? rom.word(page, a) : ram.getOrDefault(a, UNKNOWN);
	}

	static boolean isRom(int address) {
		return address >= TiCartridge.BASE && address < TiCartridge.BASE + TiCartridge.PAGE;
	}

	private Result run(int routine) {
		int pc = routine;
		for (int step = 0; step < MAX_STEPS; step++) {
			boolean inRam = !isRom(pc);
			TmsCode c = TmsCode.at(a -> isRom(a) ? rom.word(page, a) : ram.getOrDefault(a, UNKNOWN), pc);
			if (c == null) {
				return null;
			}
			int next = pc + c.length();
			if (c.isB() || c.isBl()) {
				int to = c.target();
				if (to >= 0 && !inRam) {
					if (c.isBl()) {
						return null;
					}
					pc = to;
					continue;
				}
				to = to >= 0 ? to : address(c.source());
				return to < 0 || (to >= after && to <= after + MAX_ARGUMENTS) ? null : new Result(page, to, used);
			}
			if (c.isJump()) {
				if ((c.op() & 0xFF00) != 0x1000) {
					return null;
				}
				pc = next + 2 * (byte) c.op();
				continue;
			}
			if (!execute(c)) {
				return null;
			}
			pc = next;
		}
		return null;
	}

	/** The address of an operand in memory, or {@link #UNKNOWN}. Does the auto-increment. */
	private int address(TmsCode.Operand o) {
		int r = registers[o.register()];
		return switch (o.mode()) {
			case 0 -> UNKNOWN;
			case 2 -> o.register() == 0 ? o.address() : r < 0 ? UNKNOWN : r + o.address() & 0xFFFF;
			default -> {
				if (o.mode() == 3 && r >= 0) {
					registers[o.register()] = r + o.size() & 0xFFFF;
				}
				yield r;
			}
		};
	}

	/** Returns false when what it does cannot be followed. */
	private boolean execute(TmsCode c) {
		int op = c.op();
		if (op >= 0x4000) {
			int value = c.source().mode() == 0 ? registers[c.source().register()] : readAt(address(c.source()));
			boolean move = op >> 13 == 6;
			boolean add = op >> 12 == 0xA;
			boolean subtract = op >> 12 == 6;
			TmsCode.Operand d = c.dest();
			int to = address(d);
			if (!d.write()) {
				return true;
			}
			if (add || subtract) {
				int old = d.mode() == 0 ? registers[d.register()] : readAt(to);
				value = old < 0 || value < 0 ? UNKNOWN : (add ? old + value : old - value) & 0xFFFF;
			}
			return store(d, to, (move || add || subtract) && d.size() == 2 ? value : UNKNOWN);
		}
		if (op >> 10 == 0xA) { // XOR
			int r = op >> 6 & 15;
			int v = c.source().mode() == 0 ? registers[c.source().register()] : readAt(address(c.source()));
			registers[r] = v < 0 || registers[r] < 0 ? UNKNOWN : v ^ registers[r];
			return true;
		}
		if (op >= 0x0800 && op < 0x0C00) { // SRA, SRL, SLA, SRC
			int n = op >> 4 & 15;
			int r = op & 15;
			int v = registers[r];
			int kind = op >> 8;
			registers[r] = v < 0 || n == 0 || kind == 0x08 || kind == 0x0B ? UNKNOWN
					: kind == 0x09 ? v >> n : v << n & 0xFFFF;
			return true;
		}
		if (op >= 0x04C0 && op < 0x0780) {
			TmsCode.Operand o = c.source();
			int to = address(o);
			int v = o.mode() == 0 ? registers[o.register()] : o.read() ? readAt(to) : UNKNOWN;
			int result = switch (op >> 6) {
				case 0x13 -> 0; // CLR
				case 0x14 -> v < 0 ? UNKNOWN : -v & 0xFFFF; // NEG
				case 0x1C -> 0xFFFF; // SETO
				case 0x16 -> plus(v, 1);
				case 0x17 -> plus(v, 2);
				case 0x18 -> plus(v, -1);
				case 0x19 -> plus(v, -2);
				case 0x1B -> v < 0 ? UNKNOWN : (v >> 8 | v << 8) & 0xFFFF; // SWPB
				default -> UNKNOWN;
			};
			return store(o, to, result);
		}
		if (op >= 0x0200 && op < 0x02A0) {
			int r = op & 15;
			int v = registers[r];
			switch (op & 0xFFE0) {
				case 0x0200 -> registers[r] = c.immediate();
				case 0x0220 -> registers[r] = plus(v, c.immediate());
				case 0x0240 -> registers[r] = v < 0 ? UNKNOWN : v & c.immediate();
				case 0x0260 -> registers[r] = v < 0 ? UNKNOWN : v | c.immediate();
				default -> {
					// CI changes nothing.
				}
			}
			return true;
		}
		return op == 0x0300; // LIMI
	}

	private static int plus(int value, int by) {
		return value < 0 ? UNKNOWN : value + by & 0xFFFF;
	}

	private int readAt(int address) {
		return address < 0 ? UNKNOWN : read(address);
	}

	private boolean store(TmsCode.Operand o, int to, int value) {
		if (o.mode() == 0) {
			registers[o.register()] = value;
			return true;
		}
		if (to < 0) {
			// It could be a page switch, unless it is a push on a stack, as in Micro Tennis.
			return o.mode() == 3;
		}
		if (isRom(to)) {
			int selected = pages.selectedBy(to);
			if (selected < 0) {
				return false;
			}
			page = selected;
		}
		else if (value < 0) {
			ram.remove(to & 0xFFFE);
		}
		else {
			ram.put(to & 0xFFFE, value);
		}
		return true;
	}
}
