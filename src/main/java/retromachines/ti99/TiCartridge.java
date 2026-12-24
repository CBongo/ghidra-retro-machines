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

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;

/**
 * The ROM of a TI-99/4A cartridge: one or more 8K pages that appear at &gt;6000-7FFF (bead
 * grm-1.12.5). Pure logic, no Ghidra types.
 * <p>
 * <b>Header</b> (Editor/Assembler manual; the offsets agree with the console ROM's own search at
 * &gt;0900 and &gt;0AC0): {@code >AA}, a version byte, a count and a spare byte, then the addresses of five
 * lists: power-up routines, programs, device service routines, subprograms, interrupt routines. An
 * entry is {next entry, start address}, followed by a length and a name in the lists that have
 * names. The CPU ignores the lowest address bit, so an odd start address means the word it is in.
 * <p>
 * <b>Entry table.</b> A cartridge with a GROM usually has no header in its ROM: the GROM's GPL
 * program starts the routines with {@code XML >70} to {@code >7F}, which jump through the words at
 * &gt;6010, and {@code >80} to {@code >8F} through those at &gt;6030 (the console ROM's table at
 * &gt;0CFA). Nothing gives the table's length. Reading stops at a word that cannot be the address of an
 * instruction in the ROM, or at the lowest address read so far, where the code begins.
 * <p>
 * <b>Workspace vector.</b> Three titles of one publisher (Frogger, Popeye, Q-Bert) begin with
 * {@code >55}, a count, and then a workspace and a start address, the pair that {@code BLWP} takes.
 * <p>
 * <b>GROM or ROM.</b> A GROM starts with the same header, and the first GROM of a cartridge is at
 * &gt;6000 of its own memory, so its lists look right too. {@link #startsLikeCode} tells them apart by the
 * first instruction of each program. In 284 cartridge titles it accepted all 86 ROM pages with a
 * program list, and 2 of 155 GROMs.
 *
 * @param rom the bytes, page after page
 * @param programs the header's program list, of every page that has one
 * @param routines entries of the other lists
 * @param table the entry table or the workspace vector, when the first page has no program list
 * @param problem why the image cannot be loaded, or null
 */
@SuppressWarnings("ArrayRecordComponent") // never compared; the file's own bytes
record TiCartridge(byte[] rom, List<Entry> programs, List<Entry> routines, List<Entry> table,
		String problem) {

	static final int BASE = 0x6000;
	static final int PAGE = 0x2000;
	/** 512K, the most that boards with one 8K window select by address alone. */
	static final int MAX_PAGES = 64;
	private static final int HEADER = 0xAA;
	private static final int VECTOR = 0x55;
	private static final int PROGRAM_LIST = 6;
	private static final int TABLE = 0x10;
	private static final int TABLE_WORDS = 32;
	private static final int FIRST_XML = 0x70;
	private static final int MAX_LIST = 32;
	private static final String[] LISTS = { "power-up", "program", "DSR", "subprogram", "interrupt" };

	/**
	 * One entry point.
	 *
	 * @param page the 8K page it is in
	 * @param at the address of its list entry or table word
	 * @param start the address of the code, even
	 * @param kind "power-up", "program", "DSR", "subprogram", "interrupt", "XML &gt;nn" or "start"
	 * @param name the name in the list, or ""
	 */
	record Entry(int page, int at, int start, String kind, String name) {

		/** A label made from the name, or from the kind when there is none. */
		String label() {
			String base = name.isEmpty() ? kind.replace(">", "") : name;
			String label = base.replaceAll("[^A-Za-z0-9]+", "_").replaceAll("^_+|_+$", "");
			return label.isEmpty() ? "program_" + String.format(Locale.ROOT, "%04X", start) : label;
		}

		String describe() {
			return String.format(Locale.ROOT, "%s%s >%04X", kind, name.isEmpty() ? "" : " \"" + name + "\"",
				start);
		}
	}

	int pages() {
		return (rom.length + PAGE - 1) / PAGE;
	}

	/** Whether there are several pages and all begin with the same 4K, so that only the rest is switched. */
	boolean sameLowerHalf() {
		for (int page = 1; page < pages(); page++) {
			if (!Arrays.equals(rom, 0, PAGE / 2, rom, page * PAGE, page * PAGE + PAGE / 2)) {
				return false;
			}
		}
		return pages() > 1;
	}

	/** Whether the first page has the header byte, with or without a program list. */
	boolean hasHeader() {
		return rom.length > 0 && (rom[0] & 0xFF) == HEADER;
	}

	/** Whether the content alone says that this is a cartridge ROM. */
	boolean certain() {
		return problem == null && !programs.isEmpty() &&
			programs.stream().allMatch(this::startsLikeCode);
	}

	/** An odd start address runs the word it is in, which may be the end of the name, and then the code. */
	private boolean startsLikeCode(Entry e) {
		int at = offset(e.page(), e.start());
		boolean odd = (rom[offset(e.page(), e.at()) + 3] & 1) != 0;
		return startsLikeCode(word(rom, at)) || (odd && startsLikeCode(word(rom, at + 2)));
	}

	/** Whether {@code length} is a size that a dump of cartridge ROM can have. */
	static boolean plausibleSize(long length) {
		return length == PAGE / 2 || (length > 0 && length % PAGE == 0 && length <= (long) MAX_PAGES * PAGE);
	}

	/** Reads a ROM whose pages are already in order. */
	static TiCartridge parse(byte[] rom) {
		if (!plausibleSize(rom.length)) {
			return broken(rom, String.format(Locale.ROOT,
				"%d bytes is not the size of a cartridge ROM: it must be 4K, or 1 to %d pages of 8K",
				rom.length, MAX_PAGES));
		}
		List<Entry> programs = new ArrayList<>();
		List<Entry> routines = new ArrayList<>();
		for (int page = 0; page * PAGE < rom.length; page++) {
			if ((rom[page * PAGE] & 0xFF) != HEADER) {
				continue;
			}
			for (int i = 0; i < LISTS.length; i++) {
				int from = 4 + 2 * i;
				List<Entry> found = list(rom, page, from, LISTS[i]);
				if (found == null) {
					// Only the program list has to be right. Dumps put other data in the rest.
					if (from == PROGRAM_LIST && page == 0) {
						return broken(rom, String.format(Locale.ROOT,
							"the header at >6000 is bad: its program list, from the address >%04X, leaves the ROM",
							word(rom, from)));
					}
					continue;
				}
				(from == PROGRAM_LIST ? programs : routines).addAll(found);
			}
		}
		return new TiCartridge(rom, List.copyOf(programs), List.copyOf(routines),
			programs.stream().anyMatch(e -> e.page() == 0) ? List.of() : table(rom), null);
	}

	private static TiCartridge broken(byte[] rom, String problem) {
		return new TiCartridge(rom, List.of(), List.of(), List.of(), problem);
	}

	/**
	 * The entries of one list, or null when an address on it is outside the page. The names come with
	 * padding, which is dropped.
	 */
	private static List<Entry> list(byte[] rom, int page, int from, String kind) {
		List<Entry> out = new ArrayList<>();
		boolean named = !kind.equals("power-up") && !kind.equals("interrupt");
		int at = word(rom, page * PAGE + from);
		while (at != 0) {
			int o = offset(page, at);
			if (o < 0 || o + 5 > rom.length || (at & 1) != 0 || out.size() == MAX_LIST) {
				return null;
			}
			int start = word(rom, o + 2) & ~1;
			int length = named ? rom[o + 4] & 0xFF : 0;
			if (offset(page, start) < 0 || offset(page, start) + 2 > rom.length ||
				o + 5 + length > rom.length) {
				return null;
			}
			out.add(new Entry(page, at, start, kind, printable(rom, o + 5, length)));
			at = word(rom, o);
		}
		return out;
	}

	/** The names in the program lists of the GROMs, which are at &gt;6000, &gt;8000 and so on of GROM memory. */
	static List<String> gromPrograms(byte[] grom) {
		List<String> names = new ArrayList<>();
		for (int one = 0; one < grom.length; one += PAGE) {
			if ((grom[one] & 0xFF) != HEADER) {
				continue;
			}
			for (int at = word(grom, one + PROGRAM_LIST); at != 0 && names.size() < MAX_LIST;) {
				int o = at - BASE;
				if (o < 0 || o + 5 > grom.length || o + 5 + (grom[o + 4] & 0xFF) > grom.length) {
					break;
				}
				names.add(printable(grom, o + 5, grom[o + 4] & 0xFF));
				at = word(grom, o);
			}
		}
		return names;
	}

	static String printable(byte[] rom, int at, int length) {
		return new String(rom, at, length, StandardCharsets.ISO_8859_1).replaceAll("[^ -~]", " ").trim();
	}

	private static List<Entry> table(byte[] rom) {
		int workspace = word(rom, 2);
		int pc = word(rom, 4);
		if (rom[0] == VECTOR && workspace >= 0x8300 && workspace <= 0x83E0 && (workspace & 1) == 0 &&
			(pc & 1) == 0 && offset(0, pc) >= 6 && isInstruction(word(rom, offset(0, pc)))) {
			return List.of(new Entry(0, BASE + 2, pc, "start", ""));
		}
		List<Entry> out = new ArrayList<>();
		int lowest = Integer.MAX_VALUE;
		for (int i = 0; i < TABLE_WORDS; i++) {
			int at = BASE + TABLE + 2 * i;
			int start = word(rom, TABLE + 2 * i);
			if (at >= lowest || (start & 1) != 0 || start < at + 2 || offset(0, start) < 0 ||
				offset(0, start) + 2 > rom.length || !isInstruction(word(rom, offset(0, start)))) {
				break;
			}
			lowest = Math.min(lowest, start);
			out.add(new Entry(0, at, start, String.format(Locale.ROOT, "XML >%02X", FIRST_XML + i), ""));
		}
		return List.copyOf(out);
	}

	/** Where {@code address} is in the image, or -1 when it is not in the cartridge's 8K. */
	static int offset(int page, int address) {
		return address >= BASE && address < BASE + PAGE ? page * PAGE + address - BASE : -1;
	}

	private static int word(byte[] b, int at) {
		return at < 0 || at + 2 > b.length ? 0 : (b[at] & 0xFF) << 8 | (b[at + 1] & 0xFF);
	}

	/** Whether {@code w} is the first word of a TMS9900 instruction. */
	static boolean isInstruction(int w) {
		if (w >= 0x1000) {
			return true;
		}
		if (w >= 0x0800) {
			return w < 0x0C00;
		}
		if (w >= 0x0400) {
			return w < 0x0780;
		}
		return w >= 0x0200 && (w & 0x0010) == 0 && (w < 0x02E0 || (w & 0x000F) == 0) && w < 0x0400;
	}

	/**
	 * Whether {@code w} is an instruction that programs begin with: {@code LWPI}, {@code LIMI}, a branch
	 * or call to a fixed address, {@code CLR} or {@code SETO} of one, a load of a constant, or a move
	 * to a fixed address.
	 */
	static boolean startsLikeCode(int w) {
		return switch (w) {
			case 0x02E0, 0x0300, 0x0460, 0x0420, 0x06A0, 0x04E0, 0x0720, 0x05A0 -> true;
			default -> (w & 0xFFF0) == 0x0200 || (w >= 0x4000 && (w & 0x0C3F) == 0x0820) ||
				(w & 0xEC30) == 0xC800;
		};
	}
}
