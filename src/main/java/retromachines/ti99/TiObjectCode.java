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

import java.util.ArrayList;
import java.util.Arrays;
import java.util.BitSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.function.ToIntFunction;

/**
 * Loads tagged object code, what the Editor/Assembler's assembler writes and its option 3 runs (bead
 * grm-1.12.8). Pure logic.
 * <p>
 * The file is a row of 80-byte records. Each item is a tag character, a number, and for some tags a name.
 * The number is four hex digits, or two bytes in the compressed form, which starts with a byte 1 for
 * the tag 0. A colon starts the last record.
 * <p>
 * A use of a name from elsewhere (REF) has one number: the address of the last word that needs it. That
 * word holds the address of the one before, and so on down to a 0. All 1785 such chains in the object
 * files of a disk collection end that way.
 *
 * @param memory 64K, with the program in it
 * @param used which bytes of {@code memory} the file set
 * @param definitions the names it defines (DEF), with their addresses
 * @param references the names it uses (REF)
 * @param entry the start address in the file, or -1
 * @param base where its relocatable code went
 * @param relocatable the size of that code
 * @param modules the number of modules
 * @param id the first module's name, or ""
 * @param problem why the file cannot be loaded, or null
 */
@SuppressWarnings("ArrayRecordComponent") // never compared
record TiObjectCode(byte[] memory, BitSet used, Map<String, Integer> definitions,
		List<Reference> references, int entry, int base, int relocatable, int modules, String id,
		String problem) {

	static final int RECORD = 80;
	private static final int RECORDS_PER_SECTOR = 3;
	private static final int COMPRESSED = 1;

	/**
	 * A name that the file uses.
	 *
	 * @param address what it is, or -1 when nothing defines it
	 * @param sites the words that hold it
	 */
	record Reference(String name, int address, List<Integer> sites) {
	}

	/** A run of bytes that the file set. */
	record Run(int start, int length) {
	}

	/** Whether {@code file} starts like object code. */
	static boolean startsLike(byte[] file) {
		if (file.length < 13 || (file[0] != '0' && file[0] != COMPRESSED)) {
			return false;
		}
		boolean packed = file[0] == COMPRESSED;
		int name = packed ? 3 : 5;
		for (int i = 1; i < name && !packed; i++) {
			if (Character.digit(file[i], 16) < 0) {
				return false;
			}
		}
		for (int i = name; i < name + 8; i++) {
			if (file[i] < ' ' || file[i] == 0x7F) {
				return false;
			}
		}
		return file.length == name + 8 || "0123456789ABCDFGHM\u0001".indexOf(file[name + 8]) >= 0;
	}

	/**
	 * @param file the data of the file
	 * @param base the even address for relocatable code
	 * @param known gives the address of a name that the system defines, or -1
	 */
	static TiObjectCode parse(byte[] file, int base, ToIntFunction<String> known) {
		TiObjectCode best = null;
		for (byte[] records : layouts(file)) {
			TiObjectCode code = new Reader(records, base).read(known);
			if (code.problem() == null) {
				return code;
			}
			if (best == null) {
				best = code;
			}
		}
		return best;
	}

	/** On a disk a sector has three records and 16 unused bytes; elsewhere there may be none, or lines. */
	private static List<byte[]> layouts(byte[] file) {
		byte[] sectors = new byte[(file.length + TiFile.SECTOR - 1) / TiFile.SECTOR * RECORDS_PER_SECTOR * RECORD];
		Arrays.fill(sectors, (byte) ' ');
		int used = RECORDS_PER_SECTOR * RECORD;
		for (int from = 0, to = 0; from < file.length; from += TiFile.SECTOR, to += used) {
			System.arraycopy(file, from, sectors, to, Math.min(used, file.length - from));
		}
		List<byte[]> all = new ArrayList<>(List.of(sectors, file));
		if (file[0] == '0') {
			List<String> lines = TiFile.ascii(file, 0, file.length).lines().toList();
			if (lines.size() > 1 && lines.stream().allMatch(l -> l.length() <= RECORD)) {
				StringBuilder b = new StringBuilder();
				lines.forEach(l -> b.append(l).append(" ".repeat(RECORD - l.length())));
				byte[] bytes = new byte[b.length()];
				for (int i = 0; i < bytes.length; i++) {
					bytes[i] = (byte) b.charAt(i);
				}
				all.add(bytes);
			}
		}
		return all;
	}

	/** The runs of set bytes, lowest first. */
	List<Run> runs() {
		List<Run> runs = new ArrayList<>();
		for (int at = used.nextSetBit(0); at >= 0;) {
			int end = used.nextClearBit(at);
			runs.add(new Run(at, end - at));
			at = used.nextSetBit(end);
		}
		return runs;
	}

	private static final class Reader {
		private final byte[] records;
		private final boolean packed;
		private final int firstBase;
		private final byte[] memory = new byte[0x10000];
		private final BitSet used = new BitSet();
		private final Map<String, Integer> definitions = new LinkedHashMap<>();
		private final Map<String, List<Integer>> chains = new LinkedHashMap<>();
		private int base;
		private int size;
		private int at;
		private int entry = -1;
		private int modules;
		private int total;
		private String id = "";
		private String problem;

		Reader(byte[] records, int base) {
			this.records = records;
			this.firstBase = base;
			this.base = base;
			this.packed = records[0] == COMPRESSED;
		}

		TiObjectCode read(ToIntFunction<String> known) {
			boolean ended = false;
			for (int r = 0; r < records.length && !ended && problem == null; r += RECORD) {
				ended = record(r, Math.min(r + RECORD, records.length));
			}
			if (problem == null && !ended) {
				problem = "it has no end record, so part of it is missing";
			}
			List<Reference> references = new ArrayList<>();
			if (problem == null) {
				chains.forEach((name, ends) -> references.add(resolve(name, ends, known)));
			}
			return new TiObjectCode(memory, used, definitions, references, entry, firstBase, total, modules, id,
				problem);
		}

		/** @return whether this was the last record */
		private boolean record(int start, int end) {
			int o = start;
			if (records[start] == ' ' || records[start] == 0) {
				return false; // an unused one
			}
			while (o < end) {
				char tag = records[o] == COMPRESSED ? '0' : (char) (records[o] & 0xFF);
				o++;
				if (tag == ':') {
					return true;
				}
				if (tag == 'F') {
					return false;
				}
				int digits = packed ? 2 : 4;
				int name = switch (tag) {
					case '0' -> 8;
					case '3', '4', '5', '6', 'G', 'H' -> 6;
					case 'M' -> 6 + digits; // a segment's name and number
					case '1', '2', '7', '8', '9', 'A', 'B', 'C', 'D' -> 0;
					default -> -1;
				};
				if (name < 0) {
					return stop(String.format(Locale.ROOT, "tag >%02X is not known", (int) tag), start);
				}
				int value = o + digits + name > end ? -1 : number(o);
				if (value < 0) {
					return stop("there is no number after tag " + tag, start);
				}
				o += digits;
				item(tag, value, TiFile.ascii(records, o, name).trim());
				if (problem != null) {
					return true;
				}
				o += name;
			}
			return false;
		}

		private boolean stop(String text, int start) {
			problem = text + " in record " + (start / RECORD + 1);
			return true;
		}

		private int number(int o) {
			if (packed) {
				return TiFile.word(records, o);
			}
			int v = 0;
			for (int i = o; i < o + 4; i++) {
				int d = Character.digit(records[i], 16);
				if (d < 0) {
					return -1;
				}
				v = v << 4 | d;
			}
			return v;
		}

		private void item(char tag, int value, String name) {
			int moved = base + value & 0xFFFF;
			switch (tag) {
				case '0' -> {
					base = base + size + 1 & 0xFFFE;
					size = value;
					at = base;
					total += value;
					id = modules++ == 0 ? name : id;
					if (base + size > 0x10000) {
						problem = String.format(Locale.ROOT, "%d bytes of relocatable code do not fit at >%04X",
							size, base);
					}
				}
				case '1' -> entry = value;
				case '2' -> entry = moved;
				case '3' -> chains.computeIfAbsent(name, n -> new ArrayList<>()).add(moved);
				case '4' -> {
					List<Integer> ends = chains.computeIfAbsent(name, n -> new ArrayList<>());
					if (value != 0) { // 0: declared, not used
						ends.add(value);
					}
				}
				case '5' -> definitions.put(name, moved);
				case '6' -> definitions.put(name, value);
				case '9' -> at = value;
				case 'A' -> at = moved;
				case 'B' -> put(value);
				case 'C' -> put(moved);
				default -> {
					// checksums, the load bias, a segment, the assembler's own symbols (G and H)
				}
			}
		}

		private void put(int word) {
			memory[at] = (byte) (word >> 8);
			memory[at + 1 & 0xFFFF] = (byte) word;
			used.set(at);
			used.set(at + 1 & 0xFFFF);
			at = at + 2 & 0xFFFF;
		}

		/** Follows the chains of a name, and puts its address in every word on them. */
		private Reference resolve(String name, List<Integer> ends, ToIntFunction<String> known) {
			int address = definitions.getOrDefault(name, known.applyAsInt(name));
			List<Integer> sites = new ArrayList<>();
			for (int end : ends) {
				int site = end;
				while (site != 0 && (site & 1) == 0 && used.get(site) && !sites.contains(site)) {
					sites.add(site);
					site = TiFile.word(memory, site);
				}
			}
			for (int site : sites) {
				at = site;
				put(Math.max(address, 0));
			}
			return new Reference(name, address, List.copyOf(sites));
		}
	}
}
