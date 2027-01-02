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
package retromachines.koei;

import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Deque;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.NavigableMap;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The bytecode in the image of one of Koei's NES games (bead grm-m36q.27): where its routines are,
 * and what they call. Koei compiled C to bytecode for a virtual machine, which
 * {@code data/languages/koeivm.slaspec} describes. All of this comes from the bytes of the image.
 *
 * <p>A routine starts with a JSR to the interpreter and the size of its variables. Each bank is
 * made for one place in memory: the jumps in its routines say which.
 *
 * <p>Win, Lose or Draw, which is not by Koei, has the same virtual machine (bead grm-m36q.31). Its
 * interpreter has other cells in the zero page, and is in a bank with all of the bytecode.
 */
final class KoeiRom {

	/** The space of the code that is always mapped, at C000 and up. */
	static final int FIXED = -1;

	private static final int FIXED_START = 0xc000;
	private static final int FIXED_SIZE = 0x4000;
	private static final int WINDOW = 0x8000;
	private static final int HEADER = 16;
	private static final int TRAINER = 512;
	private static final int UNIT = 0x4000;
	private static final int BANK_MMC1 = 0x4000;
	private static final int BANK_MMC5 = 0x2000;
	private static final int MMC1 = 1;
	private static final int MMC5 = 5;
	/** More variables than this (in bytes) means that the bytes are no start of a routine. */
	private static final int MAX_FRAME = 2048;
	private static final int ENTER_SIZE = 5;
	private static final int MAX_CASES = 512;
	/** So many calls of a bank must be settled before they decide others. */
	private static final int MIN_VOTES = 5;
	/** So many strings decide which bank is there, when no other has more than half of them. */
	private static final int MIN_STRINGS = 10;
	private static final int MAX_STRING = 200;

	static final int JSR = 0x20;
	static final int CALL = 0xac;
	static final int CALL_CLEAN = 0xe9;
	static final int RETURN = 0xcf;
	static final int SWITCH = 0xd5;
	static final int SWITCH_VALUE = 0xd9;
	static final int JUMP = 0xd6;
	static final int LONG = 0xb7;
	private static final int PUSH_SMALL = 0x6;
	private static final int PUSH_BYTE = 0x8d;
	private static final int PUSH_WORD = 0x8e;

	/**
	 * Takes the two return addresses to acc and the first cell, then LDY #7 / SEC / LDA SP /
	 * SBC #9. The cells are at $00 and up in Koei's games, and at $02 and up in Win, Lose or Draw.
	 */
	private static final Pattern ENTRY =
		bytes("68 85 .. 68 85 .. 68 85 .. 68 85 .. a0 07 38 a5 .. e9 09");
	/** Calls a function in another bank: (window, bank, function, arguments...). */
	private static final Pattern FAR_BANK =
		bytes("20 .. .. 20 .. .. a5 08 a0 04 91 02 c8 a5 09 91 02 a0 06 b1 02 85 0c");
	/** The same for one bank that is always the same: (function, arguments...). */
	private static final Pattern FAR_ONE = bytes("68 85 00 68 85 01 a0 07 b9 00 00 99 f0 7f");
	private static final Pattern BANK_NUMBER = bytes("a9 (..) 85 52 20");
	private static final int FAR_ONE_SIZE = 0x70;

	/** The opcodes with 2, 3 and 4 bytes, and those that the interpreter does not have. */
	private static final Set<Integer> TWO = Set.of(0x81, 0x83, 0x85, 0x87, 0x89, 0x8b, 0x8d, 0x8f,
		0xae, 0xe3, 0xe4, 0xe5, 0xe6, 0xe7, 0xe8, 0xea);
	private static final Set<Integer> THREE = Set.of(0x82, 0x84, 0x86, 0x88, 0x8a, 0x8c, 0x8e, 0x90,
		0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xaf,
		0xd6, 0xd7, 0xd8, 0xde, 0xdf);

	/**
	 * A place in the program.
	 *
	 * @param bank the bank, or {@link #FIXED}
	 * @param at the address. It can be past the end of the bank: see {@link #offset}
	 */
	record Place(int bank, int at) implements Comparable<Place> {
		@Override
		public int compareTo(Place o) {
			return bank != o.bank ? Integer.compare(bank, o.bank) : Integer.compare(at, o.at);
		}

		@Override
		public String toString() {
			return bank == FIXED ? String.format("%04x", at)
					: String.format("bank %d::%04x", bank, at);
		}
	}

	/**
	 * A command.
	 *
	 * @param at where it is
	 * @param opcode its first byte
	 * @param length how many bytes it has
	 * @param before the command that runs into this one, or null
	 */
	record Command(Place at, int opcode, int length, Place before) {}

	/**
	 * What a call reaches.
	 *
	 * @param to the routine
	 * @param words how many words the bank switcher takes for itself, 0 for a direct call
	 */
	record Target(Place to, int words) {}

	private final byte[] prg;
	private final int start;
	private final int bankSize;
	private final Place entry;
	private final int[] windows;

	/** The routines in bytecode. */
	final Set<Place> starts = new TreeSet<>();
	final NavigableMap<Place, Command> commands = new TreeMap<>();
	/** The cases of each switch with a table. */
	final Map<Place, List<Place>> cases = new LinkedHashMap<>();
	/** What the calls with a constant operand reach. One that is not here is not known. */
	final Map<Place, Target> targets = new TreeMap<>();
	/**
	 * The bank that is in the other window while a bank runs, where its calls agree on one, or
	 * its pointers lead to the strings of one.
	 */
	final Map<Integer, Integer> partners = new TreeMap<>();
	/** How far routines run past the end of their bank into the next, by bank. */
	final Map<Integer, Integer> ends = new TreeMap<>();
	/** Starts that are no routine, or are one that the walk cannot follow. */
	final List<Place> rejected = new ArrayList<>();

	private KoeiRom(byte[] prg, int start, int bankSize, Place entry) {
		this.start = start;
		this.prg = prg;
		this.bankSize = bankSize;
		this.entry = entry;
		this.windows = new int[(prg.length - FIXED_SIZE) / bankSize];
	}

	/** A pattern for bytes in hexadecimal; {@code ..} is any byte, in parentheses a group. */
	static Pattern bytes(String hex) {
		StringBuilder out = new StringBuilder();
		for (String b : hex.split(" ")) {
			out.append(switch (b) {
				case ".." -> ".";
				case "(..)" -> "(.)";
				default -> "\\x" + b;
			});
		}
		return Pattern.compile(out.toString(), Pattern.DOTALL);
	}

	private static String text(byte[] bytes) {
		return new String(bytes, StandardCharsets.ISO_8859_1);
	}

	/**
	 * Reads an image.
	 *
	 * @param file the .nes file
	 * @return its bytecode, or null when it is no such game
	 */
	static KoeiRom of(byte[] file) {
		if (file.length < HEADER || !text(file).startsWith("NES\u001a")) {
			return null;
		}
		int start = HEADER + ((file[6] & 4) != 0 ? TRAINER : 0);
		int size = (file[4] & 0xff) * UNIT;
		int mapper = (file[6] & 0xff) >> 4 | (file[7] & 0xf0);
		if (size < FIXED_SIZE || start + size > file.length || (mapper != MMC1 && mapper != MMC5)) {
			return null;
		}
		byte[] prg = Arrays.copyOfRange(file, start, start + size);
		Matcher m = ENTRY.matcher(text(prg));
		if (!m.find()) {
			return null;
		}
		int fixed = size - FIXED_SIZE;
		if (m.start() < fixed && mapper == MMC5) {
			return null; // no such game is known, and the bank could be in either window
		}
		Place entry = m.start() >= fixed ? new Place(FIXED, m.start() - fixed + FIXED_START)
				: new Place(m.start() / BANK_MMC1, m.start() % BANK_MMC1 + WINDOW);
		KoeiRom rom = new KoeiRom(prg, start, mapper == MMC5 ? BANK_MMC5 : BANK_MMC1, entry);
		rom.read();
		return rom;
	}

	/** {@return where the interpreter starts} */
	Place entry() {
		return entry;
	}

	/** {@return how many banks there are besides the fixed code} */
	int banks() {
		return windows.length;
	}

	/** {@return how many bytes a bank has} */
	int bankSize() {
		return bankSize;
	}

	/** {@return where a bank is mapped} */
	int windowOf(int bank) {
		return bank == FIXED ? FIXED_START : windows[bank];
	}

	/** {@return the bytes of a bank} */
	byte[] bytesOf(int bank) {
		int from = bank == FIXED ? prg.length - FIXED_SIZE : bank * bankSize;
		return Arrays.copyOfRange(prg, from, from + (bank == FIXED ? FIXED_SIZE : bankSize));
	}

	/**
	 * {@return where the byte at a place is in the PRG ROM, or -1} A bank at 8000 can have code
	 * that runs into the bank at A000: that is the next one in the image.
	 */
	int offset(Place p) {
		int from = p.bank() == FIXED ? prg.length - FIXED_SIZE : p.bank() * bankSize;
		int size = p.bank() == FIXED ? FIXED_SIZE
				: windows[p.bank()] + 2 * bankSize <= FIXED_START && p.bank() + 1 < windows.length
						? 2 * bankSize
						: bankSize;
		int n = p.at() - windowOf(p.bank());
		return n < 0 || n >= size ? -1 : from + n;
	}

	/** {@return the place of a byte of the PRG ROM} */
	Place placeOf(int offset) {
		int fixed = prg.length - FIXED_SIZE;
		if (offset >= fixed) {
			return new Place(FIXED, offset - fixed + FIXED_START);
		}
		int bank = offset / bankSize;
		return new Place(bank, windows[bank] + offset % bankSize);
	}

	/** {@return where the byte at a place is in the file} */
	long inFile(Place p) {
		return (long) start + offset(p);
	}

	/** {@return the place of a byte of the file, or null when it is not in the PRG ROM} */
	Place placeInFile(long offset) {
		long o = offset - start;
		return o < 0 || o >= prg.length ? null : placeOf((int) o);
	}

	private int byteAt(Place p, int n) {
		int o = offset(new Place(p.bank(), p.at() + n));
		return o < 0 ? -1 : prg[o] & 0xff;
	}

	/** {@return the word at {@code n} bytes after a place, or -1} */
	int wordAt(Place p, int n) {
		int lo = byteAt(p, n);
		int hi = byteAt(p, n + 1);
		return lo < 0 || hi < 0 ? -1 : lo | hi << 8;
	}

	/** {@return whether a routine in bytecode can start there} */
	boolean isStart(Place p) {
		int size = wordAt(p, 3);
		// an interpreter in a bank is not there while another bank is
		boolean reached =
			entry.bank() == FIXED || p.bank() == FIXED || p.bank() == entry.bank();
		return reached && byteAt(p, 0) == JSR && wordAt(p, 1) == entry.at() && size >= 0 &&
			(size == 0 || size >= 0x10000 - MAX_FRAME);
	}

	// ---------------------------------------------------------------- reading

	private void read() {
		List<Integer> found = new ArrayList<>();
		for (int o = 0; o + ENTER_SIZE <= prg.length; o++) {
			if ((prg[o] & 0xff) == JSR && (prg[o + 1] & 0xff) == (entry.at() & 0xff) &&
				(prg[o + 2] & 0xff) == entry.at() >> 8) {
				found.add(o);
			}
		}
		findWindows(found);
		for (int o : found) {
			Place p = placeOf(o);
			if (!isStart(p)) {
				continue;
			}
			if (walk(p)) {
				starts.add(p);
			}
			else {
				rejected.add(p);
			}
		}
		// the bytes of a start can also be the operands of a command
		starts.removeIf(p -> {
			Map.Entry<Place, Command> e = commands.lowerEntry(p);
			return e != null && e.getKey().bank() == p.bank() &&
				e.getKey().at() + e.getValue().length() > p.at();
		});
		resolveCalls();
	}

	/** The jumps of a routine stay in its bank, so they say where that is mapped. */
	private void findWindows(List<Integer> found) {
		Arrays.fill(windows, WINDOW);
		if (bankSize == BANK_MMC1) {
			return;
		}
		int[] high = new int[windows.length];
		for (int o : found) {
			int bank = o / bankSize;
			if (bank >= windows.length) {
				continue;
			}
			int at = o + ENTER_SIZE;
			while (at + 3 < prg.length) {
				int length = lengthAt(at);
				int opcode = prg[at] & 0xff;
				if (length == 0 || opcode == RETURN) {
					break;
				}
				if (opcode >= JUMP && opcode < JUMP + 3) {
					int to = prg[at + 2] & 0xff;
					high[bank] += to >= 0xa0 && to < 0xc0 ? 1 : to >= 0x80 && to < 0xa0 ? -1 : 0;
				}
				at += length;
			}
		}
		for (int b = 0; b < windows.length; b++) {
			windows[b] = high[b] > 0 ? WINDOW + bankSize : WINDOW;
		}
	}

	private int lengthAt(int offset) {
		return lengthOf(n -> offset + n < prg.length ? prg[offset + n] & 0xff : -1);
	}

	/** Gives the byte so many bytes on, or -1. */
	interface Bytes {
		/** {@return the byte {@code n} bytes on, or -1} */
		int at(int n);
	}

	/** {@return how many bytes a command has, or 0 when it is none} */
	static int lengthOf(Bytes bytes) {
		int opcode = bytes.at(0);
		if (TWO.contains(opcode)) {
			return 2;
		}
		if (THREE.contains(opcode)) {
			return 3;
		}
		switch (opcode) {
			case CALL_CLEAN:
				return 4;
			case LONG:
				int n = bytes.at(1);
				return n < 1 || n > 0x2f ? 0
						: n >= 0x0c && n <= 0x13 ? 4 : n == 0x18 || n == 0x19 ? 6 : 2;
			case SWITCH:
				int count = bytes.at(3) | bytes.at(4) << 8;
				return count < 0 || count > MAX_CASES ? 0 : 7 + 2 * count;
			case SWITCH_VALUE:
				return bytes.at(1) < 0 || bytes.at(2) != 0 ? 0 : 5 + 4 * bytes.at(1);
			default:
				return opcode < 0 || opcode == 0x80 || (opcode > 0x90 && opcode < 0xa0) ||
					opcode == 0xce || (opcode >= 0xe0 && opcode < 0xe3) || opcode > 0xea ? 0 : 1;
		}
	}

	/** Follows a routine; {@return whether every byte of it makes sense} */
	private boolean walk(Place start) {
		Map<Place, Command> found = new HashMap<>();
		Map<Place, List<Place>> tables = new LinkedHashMap<>();
		Deque<Place[]> work = new ArrayDeque<>();
		work.add(new Place[] { new Place(start.bank(), start.at() + ENTER_SIZE), null });
		while (!work.isEmpty()) {
			Place[] next = work.remove();
			Place p = next[0];
			if (found.containsKey(p) || commands.containsKey(p)) {
				continue;
			}
			int length = lengthOf(n -> byteAt(p, n));
			if (length == 0) {
				return false;
			}
			int opcode = byteAt(p, 0);
			found.put(p, new Command(p, opcode, length, next[1]));
			List<Place> to = new ArrayList<>();
			if (opcode == SWITCH) {
				for (int n = 7; n < length; n += 2) {
					to.add(new Place(p.bank(), wordAt(p, n)));
				}
				tables.put(p, List.copyOf(to));
				to.add(new Place(p.bank(), wordAt(p, 5)));
			}
			else if (opcode == SWITCH_VALUE) {
				for (int n = 5; n < length; n += 4) {
					to.add(new Place(p.bank(), wordAt(p, n)));
				}
				to.add(new Place(p.bank(), wordAt(p, length - 2)));
			}
			else if (opcode >= JUMP && opcode < JUMP + 3) {
				to.add(new Place(p.bank(), wordAt(p, 1)));
			}
			else if (opcode >= 0xe3 && opcode <= 0xe8) {
				to.add(new Place(p.bank(),
					p.at() + byteAt(p, 1) + (opcode < 0xe6 ? -0xfe : 2)));
			}
			to.forEach(t -> work.add(new Place[] { t, null }));
			if (opcode != RETURN && opcode != SWITCH && opcode != SWITCH_VALUE &&
				opcode != JUMP && opcode != 0xe3 && opcode != 0xe6) {
				// first, so that a command knows the one before it
				work.addFirst(new Place[] { new Place(p.bank(), p.at() + length), p });
			}
		}
		commands.putAll(found);
		cases.putAll(tables);
		for (Command c : found.values()) {
			int end = c.at().at() + c.length();
			if (c.at().bank() != FIXED && end > windows[c.at().bank()] + bankSize) {
				ends.merge(c.at().bank(), end, Math::max);
			}
		}
		return true;
	}

	// ---------------------------------------------------------------- calls

	/** {@return whether a command calls the routine in its operand} */
	static boolean isCall(Command c) {
		return c.opcode() == CALL || c.opcode() == CALL_CLEAN;
	}

	private void resolveCalls() {
		Map<Integer, Integer> far = new HashMap<>(); // the bank switchers, by the bank they use
		String fixed = text(bytesOf(FIXED));
		for (Matcher m = FAR_BANK.matcher(fixed); m.find();) {
			far.put(FIXED_START + m.start(), -1);
		}
		for (Matcher m = FAR_ONE.matcher(fixed); m.find();) {
			Matcher bank = BANK_NUMBER.matcher(fixed).region(m.start(),
				Math.min(fixed.length(), m.start() + FAR_ONE_SIZE));
			if (bank.find()) {
				far.put(FIXED_START + m.start(), (int) bank.group(1).charAt(0));
			}
		}
		Map<Integer, Map<Integer, Integer>> votes = new HashMap<>();
		Map<Command, List<Place>> open = new LinkedHashMap<>();
		for (Command c : commands.values()) {
			if (!isCall(c)) {
				continue;
			}
			int to = wordAt(c.at(), 1);
			Target known = far.containsKey(to) ? farTarget(c, far.get(to)) : null;
			if (known == null && (to < WINDOW || to >= FIXED_START)) {
				known = new Target(new Place(FIXED, to), 0);
			}
			if (known == null && c.at().bank() != FIXED &&
				to >= windowOf(c.at().bank()) && to < windowOf(c.at().bank()) + bankSize) {
				known = new Target(new Place(c.at().bank(), to), 0);
			}
			if (known != null) {
				targets.put(c.at(), known);
				continue;
			}
			List<Place> all = new ArrayList<>();
			for (int b = 0; b < windows.length; b++) {
				Place p = new Place(b, to);
				if (to >= windows[b] && to < windows[b] + bankSize && starts.contains(p)) {
					all.add(p);
				}
			}
			open.put(c, all);
			if (all.size() == 1) {
				votes.computeIfAbsent(c.at().bank(), b -> new HashMap<>())
						.merge(all.get(0).bank(), 1, Integer::sum);
			}
		}
		open.forEach((c, all) -> {
			Place p = choose(all, votes.getOrDefault(c.at().bank(), Map.of()));
			if (p != null) {
				targets.put(c.at(), new Target(p, 0));
			}
		});
		votes.forEach(this::findPartner);
		findPartnersByText();
		// where no bank has a routine in bytecode, it is a native one
		open.values().removeIf(all -> !all.isEmpty());
		Map<Integer, Set<Integer>> known = callNatives(open.keySet());
		for (Command c : open.keySet()) {
			Set<Integer> banks = known.getOrDefault(wordAt(c.at(), 1), Set.of());
			if (!targets.containsKey(c.at()) && banks.size() == 1) {
				votes.computeIfAbsent(c.at().bank(), b -> new HashMap<>())
						.merge(banks.iterator().next(), 1, Integer::sum);
			}
		}
		votes.forEach(this::findPartner);
		callNatives(open.keySet());
		for (Command c : open.keySet()) { // too few calls for a partner, but all agree
			int to = wordAt(c.at(), 1);
			Map<Integer, Integer> v = votes.getOrDefault(c.at().bank(), Map.of());
			if (!targets.containsKey(c.at()) && v.size() == 1 &&
				known.getOrDefault(to, Set.of()).equals(v.keySet())) {
				targets.put(c.at(), new Target(new Place(v.keySet().iterator().next(), to), 0));
			}
		}
	}

	private void findPartner(int bank, Map<Integer, Integer> votes) {
		int sum = votes.values().stream().mapToInt(Integer::intValue).sum();
		votes.forEach((other, n) -> {
			if (bank != FIXED && sum >= MIN_VOTES && n * 5 >= sum * 4) {
				partners.put(bank, other);
			}
		});
	}

	/** A bank whose calls do not tell can have pointers to the strings in the other window. */
	private void findPartnersByText() {
		Map<Integer, Set<Integer>> pointers = new TreeMap<>();
		for (Command c : commands.values()) {
			int bank = c.at().bank();
			int to = c.opcode() == PUSH_WORD ? wordAt(c.at(), 1) : 0;
			if (bank != FIXED && !partners.containsKey(bank) && to >= WINDOW && to < FIXED_START &&
				(to < windows[bank] || to >= windows[bank] + bankSize)) {
				pointers.computeIfAbsent(bank, b -> new TreeSet<>()).add(to);
			}
		}
		pointers.forEach((bank, all) -> {
			int best = -1;
			long most = 0;
			long next = 0;
			for (int b = 0; b < windows.length; b++) {
				int other = b;
				int window = windows[bank] ^ bankSize;
				if (windows[b] != window && starts.stream().anyMatch(p -> p.bank() == other)) {
					continue; // its jumps say that it is in the same window
				}
				long n = all.stream().filter(to -> isString(other, to - window)).count();
				next = Math.max(next, Math.min(n, most));
				if (n > most) {
					best = b;
					most = n;
				}
			}
			if (most >= MIN_STRINGS && most >= next * 2 && most * 4 >= all.size()) {
				partners.put(bank, best);
				windows[best] = windows[bank] ^ bankSize;
			}
		});
	}

	/**
	 * {@return whether a string starts so far into a bank: text up to a 0, mostly letters, after
	 * the 0 of the one before}
	 */
	private boolean isString(int bank, int at) {
		return at > 0 && at < bankSize && isString(bank * bankSize + at);
	}

	private boolean isString(int o) {
		if (o < 1 || prg[o - 1] != 0) {
			return false;
		}
		int text = 0;
		int letters = 0;
		int n = 0;
		for (; n < MAX_STRING && o + n < prg.length && prg[o + n] != 0; n++) {
			int c = prg[o + n];
			text += c == '\n' || (c >= ' ' && c <= '~') ? 1 : 0;
			letters += c == ' ' || (c > 0 && Character.isLetter(c)) ? 1 : 0;
		}
		return n > 2 && text * 5 >= n * 4 && letters * 2 >= n;
	}

	/**
	 * Settles the calls of native routines in the partner of the caller's bank.
	 *
	 * @return the banks in which there is such a routine, by address
	 */
	private Map<Integer, Set<Integer>> callNatives(Collection<Command> calls) {
		Map<Integer, Set<Integer>> known = new HashMap<>();
		for (Command c : calls) {
			Integer bank = partners.get(c.at().bank());
			Place p = bank == null ? null : new Place(bank, wordAt(c.at(), 1));
			if (p != null && p.at() >= windows[bank] && p.at() < windows[bank] + bankSize &&
				!isBytecode(p)) {
				targets.put(c.at(), new Target(p, 0));
				known.computeIfAbsent(p.at(), a -> new TreeSet<>()).add(bank);
			}
		}
		return known;
	}

	private boolean isBytecode(Place p) {
		Place before = commands.floorKey(p);
		return before != null && before.bank() == p.bank() &&
			before.at() + commands.get(before).length() > p.at();
	}

	/**
	 * A call into the other window does not say which bank is there. The calls of the same bank for
	 * which only one bank has a routine at the address nearly always agree, and decide the others.
	 */
	private static Place choose(List<Place> all, Map<Integer, Integer> votes) {
		int sum = votes.values().stream().mapToInt(Integer::intValue).sum();
		for (Place p : all) {
			if (votes.getOrDefault(p.bank(), 0) * 5 >= sum * 4 && sum > 0) {
				return p;
			}
		}
		boolean agreed =
			sum >= MIN_VOTES && votes.values().stream().anyMatch(n -> n * 5 >= sum * 4);
		return all.size() == 1 && !agreed ? all.get(0) : null;
	}

	/** The function, and with {@code bank} -1 also its bank and window, are pushed right before. */
	private Target farTarget(Command call, int bank) {
		int words = bank < 0 ? 3 : 1;
		int[] pushed = new int[words];
		Command c = call;
		for (int n = 0; n < words; n++) {
			c = c.before() == null ? null : commands.get(c.before());
			int v = c == null ? -1 : constant(c);
			if (v < 0) {
				return null;
			}
			pushed[n] = v;
		}
		if (call.opcode() != CALL_CLEAN || byteAt(call.at(), 3) < 2 * words) {
			return null;
		}
		int number = bank < 0 ? (pushed[1] & 0xff) % (prg.length / bankSize) : bank;
		int to = pushed[words - 1];
		if (number >= windows.length) {
			return new Target(new Place(FIXED, to), words);
		}
		boolean inside = to >= windows[number] && to < windows[number] + bankSize;
		boolean window = bank >= 0 || pushed[0] == 1 + (windows[number] - WINDOW) / bankSize;
		return inside && window ? new Target(new Place(number, to), words) : null;
	}

	private int constant(Command c) {
		return c.opcode() >> 4 == PUSH_SMALL ? c.opcode() & 0xf
				: c.opcode() == PUSH_BYTE ? (byte) byteAt(c.at(), 1) & 0xffff
						: c.opcode() == PUSH_WORD ? wordAt(c.at(), 1) : -1;
	}

	/**
	 * {@return the strings to which constants lead, as the bank with the constant sees them: one in
	 * the other window has that bank too}
	 */
	Set<Place> strings() {
		Set<Place> all = new TreeSet<>();
		for (Command c : commands.values()) {
			int to = c.opcode() == PUSH_WORD ? wordAt(c.at(), 1) : 0;
			if (to < WINDOW || (to < FIXED_START && c.at().bank() == FIXED)) {
				continue;
			}
			int bank = to >= FIXED_START ? FIXED : c.at().bank();
			Place real = new Place(bank, to);
			if (bank != FIXED && (to < windows[bank] || to >= windows[bank] + bankSize)) {
				Integer partner = partners.get(bank);
				real = partner == null || to < windows[partner] ||
					to >= windows[partner] + bankSize ? null : new Place(partner, to);
			}
			if (real != null && offset(real) >= 0 && !isBytecode(real) &&
				isString(offset(real))) {
				all.add(new Place(bank, to));
			}
		}
		return all;
	}

	/** {@return the native routines that are called, in the banks that are known} */
	Collection<Place> natives() {
		Set<Place> all = new TreeSet<>();
		targets.values().forEach(t -> {
			if (!starts.contains(t.to()) && offset(t.to()) >= 0) {
				all.add(t.to());
			}
		});
		return all;
	}
}
