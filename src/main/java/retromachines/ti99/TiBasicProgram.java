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

import java.io.ByteArrayOutputStream;
import java.util.ArrayList;
import java.util.BitSet;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;

/**
 * A program in TI BASIC or Extended BASIC (bead grm-1.12.17). Pure logic.
 * <p>
 * It is an image of memory: a table with a number and an address for each line, the highest line first,
 * then the lines. An address is that of the first token; the byte before it is the line's length with the 0 at its
 * end. A PROGRAM file has four words before the image: a check, the end and the start of the table, and the last
 * address. Extended BASIC saves a program that is too big for that as INT/VAR 254, with the words in a record of
 * their own. The check is end XOR start, negated when the program is protected.
 * <p>
 * Most files were saved from video RAM. With the memory expansion, Extended BASIC moves the program so that it ends at
 * &gt;FFE7, and machine code that is hidden in it runs there. So this does the same.
 * <p>
 * The tokens agree with the keyword tables in the console's GROM 1 and in Extended BASIC v110; the two have none that
 * differ. The layout was checked on 5577 programs from disks.
 */
@SuppressWarnings("ArrayRecordComponent") // never compared
record TiBasicProgram(byte[] image, int start, int tableEnd, List<TiBasicProgram.Line> lines, List<String> problems,
		Map<Integer, Integer> pokes, List<TiBasicProgram.Link> links, List<String> files) {

	/** Where Extended BASIC ends a program in the memory expansion. */
	static final int TOP = 0xFFE7;
	private static final int LOWEST = 0xA000;
	private static final int PROGRAM_HEADER = 8;
	private static final int BIG_MARK = 0xABCD;
	/** The console calls the routine at the address here 60 times a second. */
	private static final int HOOK = 0x83C4;
	/** The names that CALL LINK knows: 6 characters and an address each, from the top of low RAM down. */
	private static final int LAST_NAME = 0x3FF8;
	private static final int FIRST_NAME = 0x2000;
	private static final int LOW_RAM = 0x2000;
	private static final int LOW_RAM_END = 0x4000;
	/** The words there are the first free address and the start of the names. */
	static final int FREE = 0x2002;
	static final int NAMES = 0x2004;
	/** The first free address after CALL INIT. */
	static final int FIRST_FREE = 0x24F4;
	private static final int LI = 0x0200;
	/** How far after its first copy the routine in {@link #unpack} sets the address for the last one. */
	private static final int COPIES = 48;

	private static final String[] KEYWORDS = new String[0x100];
	private static final int FIRST_FUNCTION = 0xCA;
	private static final int LAST_FUNCTION = 0xE1;
	static {
		keywords(0x81, "ELSE :: ! IF GO GOTO GOSUB RETURN DEF DIM END FOR LET BREAK UNBREAK TRACE UNTRACE INPUT DATA " +
			"RESTORE RANDOMIZE NEXT READ STOP DELETE REM ON PRINT CALL OPTION OPEN CLOSE SUB DISPLAY IMAGE ACCEPT " +
			"ERROR WARNING SUBEXIT SUBEND RUN LINPUT");
		keywords(0xB0, "THEN TO STEP , ; : ) ( & ? OR AND XOR NOT = < > + - * / ^");
		keywords(FIRST_FUNCTION, "EOF ABS ATN COS EXP INT LOG SGN SIN SQR TAN LEN CHR$ RND SEG$ POS VAL STR$ ASC PI " +
			"REC MAX MIN RPT$");
		keywords(0xE8, "NUMERIC DIGIT UALPHA SIZE ALL USING BEEP ERASE AT BASE ? VARIABLE RELATIVE INTERNAL " +
			"SEQUENTIAL OUTPUT UPDATE APPEND FIXED PERMANENT TAB # VALIDATE");
	}

	private static final int REMARK = 0x83;
	private static final int REM = 0x9A;
	private static final int CALL = 0x9D;
	private static final int COMMA = 0xB3;
	private static final int CLOSE = 0xB6;
	private static final int OPEN = 0xB7;
	private static final int MINUS = 0xC2;
	private static final int QUOTED = 0xC7;
	private static final int TEXT = 0xC8;
	private static final int LINE_NUMBER = 0xC9;
	private static final int TAB = 0xFC;

	/** Bytes of memory. */
	record Span(int address, int length) {
	}

	/**
	 * A line.
	 *
	 * @param entry the address of its entry in the table
	 * @param all the line from its length on
	 * @param text the strings, names and numbers in it
	 */
	record Line(int number, int entry, Span all, List<Span> text, String listing) {
	}

	/**
	 * Machine code that the program starts.
	 *
	 * @param name the name after CALL LINK, or null for the interrupt routine
	 * @param line the line of the CALL LINK, or 0 when the name is only defined
	 * @param address where it is, or -1 when the program does not say
	 */
	record Link(String name, int line, int address) {
	}

	private static void keywords(int first, String words) {
		int token = first;
		for (String w : words.split(" ")) {
			KEYWORDS[token++] = w.equals("?") ? null : w;
		}
	}

	/** The program in {@code file}, moved to where it runs, or null when it is not one. */
	static TiBasicProgram parse(TiFile file) {
		byte[] data = file.data();
		int at;
		if (file.isProgram() || file.flags() < 0) {
			if (data.length < PROGRAM_HEADER + 4) {
				return null;
			}
			at = 0;
		}
		else if ((file.flags() & TiFile.INTERNAL) != 0 && (file.flags() & TiFile.VARIABLE) != 0) {
			data = records(data);
			if (data.length < 2 + PROGRAM_HEADER + 4 || TiFile.word(data, 0) != BIG_MARK) {
				return null;
			}
			at = 2;
		}
		else {
			return null;
		}
		boolean big = at > 0;
		int start = TiFile.word(data, big ? at : at + 4);
		int end = TiFile.word(data, at + 2);
		int check = TiFile.word(data, big ? at + 4 : at);
		int top = TiFile.word(data, at + 6);
		int size = top - start + 1;
		int from = at + PROGRAM_HEADER;
		int spare = data.length - from - size;
		if ((check != (end ^ start) && check != (-(end ^ start) & 0xFFFF)) || end <= start || end > top ||
			(end - start + 1) % 4 != 0 || spare < 0 || size > TOP + 1 - LOWEST ||
			(file.flags() < 0 && spare >= TiFile.SECTOR)) {
			return null;
		}
		byte[] image = new byte[size];
		System.arraycopy(data, from, image, 0, size);
		int move = TOP - top;
		for (int i = 2; i < end - start; i += 4) {
			int address = TiFile.word(image, i) + move;
			image[i] = (byte) (address >> 8);
			image[i + 1] = (byte) address;
		}
		TiBasicProgram p = read(image, start + move, end + move, Map.of());
		return p.lines.size() <= p.problems.size() ? null : p;
	}

	/** Each sector holds records, a length before each; &gt;FF ends it. */
	private static byte[] records(byte[] data) {
		ByteArrayOutputStream out = new ByteArrayOutputStream();
		for (int sector = 0; sector < data.length; sector += TiFile.SECTOR) {
			int end = Math.min(sector + TiFile.SECTOR, data.length);
			for (int at = sector; at < end && data[at] != (byte) 0xFF;) {
				int length = Math.min(data[at] & 0xFF, end - at - 1);
				out.write(data, at + 1, length);
				at += 1 + length;
			}
		}
		return out.toByteArray();
	}

	/**
	 * Reads a program that is in memory.
	 *
	 * @param start the address of the table and of {@code image}
	 * @param tableEnd the last address of the table
	 * @param ram what is known to be in low RAM besides
	 */
	static TiBasicProgram read(byte[] image, int start, int tableEnd, Map<Integer, Integer> ram) {
		TiBasicProgram p = new TiBasicProgram(image, start, tableEnd, new ArrayList<>(), new ArrayList<>(),
			new TreeMap<>(), new ArrayList<>(), new ArrayList<>());
		int above = 0x10000;
		for (int entry = tableEnd - 3; entry >= start; entry -= 4) { // in the order that they run
			int number = p.word(entry);
			int next = entry - 4 >= start ? p.word(entry - 4) : above;
			int at = p.word(entry + 2);
			if (number == 0 || number > 0x7FFF || next <= number || at - 1 <= tableEnd || at - 1 > p.last()) {
				p.problems.add(String.format(Locale.ROOT, "the table entry at >%04X is bad", entry));
				continue;
			}
			int length = p.at(at - 1);
			if (length < 2 || at + length - 1 > p.last() || p.at(at + length - 1) != 0) {
				p.problems.add(String.format(Locale.ROOT, "line %d at >%04X has a bad length", number, at));
				continue;
			}
			p.lines.add(p.line(number, entry, at, length));
		}
		ram.forEach(p.pokes::putIfAbsent);
		p.resolve(); // what unpack() copies replaces the entry of the routine that does the copy
		p.unpack();
		p.resolve();
		p.addNames();
		int hook = p.poked(HOOK);
		if (hook > 0) {
			p.links.add(new Link(null, 0, hook));
		}
		return p;
	}

	/**
	 * Copies hidden machine code to low RAM (bead grm-1.12.39), as a routine in the program does that it
	 * starts first, mostly at &gt;FF30. That routine is in 225 of 1235 programs with CALL LINK. It copies four words to
	 * &gt;2000, which have the end of the code and the start of the names, then the names and the code. The
	 * lengths and addresses are after the four words. They must fit each other.
	 */
	private void unpack() {
		for (int at = tableEnd + 2 & 0xFFFE; at + COPIES < last(); at += 2) {
			if (word(at) != LI || word(at + 4) != LI + 1 || word(at + 6) != LOW_RAM || word(at + 8) != LI + 2 ||
				word(at + 10) != 4) {
				continue;
			}
			int block = word(at + 2);
			int codeEnd = word(block + 2);
			int names = word(block + 4);
			int nameLength = 2 * word(block + 8);
			int codeLength = 2 * word(block + 12);
			int to = codeEnd - codeLength;
			boolean fits = false;
			for (int i = at + 12; i < at + COPIES; i += 2) {
				fits |= word(i) == LI + 1 && word(i + 2) == to;
			}
			if (!fits || to < LOW_RAM || codeEnd > names || names + nameLength != LOW_RAM_END ||
				!holds(word(block + 10), nameLength) || !holds(word(block + 14), codeLength)) {
				continue;
			}
			copy(block, LOW_RAM, 8);
			copy(word(block + 10), names, nameLength);
			copy(word(block + 14), to, codeLength);
			return;
		}
	}

	/** Adds the names in the table that the program does not start itself; the user can. */
	private void addNames() {
		int names = poked(NAMES);
		for (int entry = LAST_NAME; names >= LOW_RAM && entry >= names; entry -= 8) {
			StringBuilder b = new StringBuilder();
			for (int i = 0; i < 6; i++) {
				b.append((char) pokes.getOrDefault(entry + i, 0).intValue());
			}
			String name = b.toString().stripTrailing();
			int to = poked(entry + 6);
			if (name.chars().allMatch(c -> c > ' ' && c < 0x7F) && !name.isEmpty() && pokes.containsKey(to) &&
				links.stream().noneMatch(l -> l.name().stripTrailing().equals(name))) {
				links.add(new Link(name, 0, to));
			}
		}
	}

	private boolean holds(int address, int length) {
		return length > 0 && address > tableEnd && address + length - 1 <= last();
	}

	private void copy(int from, int to, int length) {
		for (int i = 0; i < length; i++) {
			pokes.put(to + i, at(from + i));
		}
	}

	/** The last address. */
	int last() {
		return start + image.length - 1;
	}

	private int at(int address) {
		return address >= start && address <= last() ? image[address - start] & 0xFF : 0;
	}

	private int word(int address) {
		return at(address) << 8 | at(address + 1);
	}

	/** The parts, longer than {@code least} bytes, that no line and no table entry uses. */
	List<Span> unused(int least) {
		BitSet used = new BitSet();
		used.set(0, tableEnd + 1 - start);
		for (Line l : lines) {
			used.set(l.all().address() - start, l.all().address() - start + l.all().length());
		}
		List<Span> gaps = new ArrayList<>();
		for (int i = used.nextClearBit(0); i < image.length;) {
			int next = used.nextSetBit(i);
			int end = next < 0 ? image.length : next;
			if (end - i > least) {
				gaps.add(new Span(start + i, end - i));
			}
			i = used.nextClearBit(end);
		}
		return gaps;
	}

	/** One token. {@code value} is the bytes of a string or number, else null. */
	private record Token(int token, Span value, int next) {
	}

	private Token token(int at, int end) {
		int t = at(at);
		if (t == QUOTED || t == TEXT) {
			int length = Math.max(0, Math.min(at(at + 1), end - at - 2));
			return new Token(t, new Span(at + 2, length), at + 2 + length);
		}
		return new Token(t, null, at + (t == LINE_NUMBER ? 3 : 1));
	}

	private Line line(int number, int entry, int at, int length) {
		StringBuilder out = new StringBuilder().append(number).append(' ');
		List<Span> text = new ArrayList<>();
		int end = at + length - 1;
		for (int i = at; i < end;) {
			Token t = token(i, end);
			if (t.value() != null) {
				if (t.value().length() > 0) {
					text.add(t.value());
				}
				String s = text(t.value());
				out.append(t.token() == QUOTED ? '"' + s.replace("\"", "\"\"") + '"' : s);
			}
			else if (t.token() == LINE_NUMBER) {
				out.append(word(i + 1));
			}
			else if (t.token() < 0x80) {
				out.append(text(new Span(i, 1)));
			}
			else {
				word(out, t.token());
			}
			i = t.next();
			if ((t.token() == REM || t.token() == REMARK) && i < end) {
				Span rest = new Span(i, end - i);
				text.add(rest);
				out.append(text(rest));
				break;
			}
			if (t.token() == CALL) {
				call(number, i, end);
			}
		}
		return new Line(number, entry, new Span(at - 1, length + 1), text, out.toString().stripTrailing());
	}

	/** Appends a keyword, with one space around those that are words and not functions. */
	private static void word(StringBuilder out, int token) {
		String s = KEYWORDS[token];
		if (s == null) {
			out.append(String.format(Locale.ROOT, "{%02X}", token));
			return;
		}
		boolean function = (token >= FIRST_FUNCTION && token <= LAST_FUNCTION) || token == TAB;
		if (token == OPEN && (endsWith(out, " AT ") || endsWith(out, " SIZE ") || endsWith(out, " VALIDATE "))) {
			out.setLength(out.length() - 1);
		}
		boolean word = !function && (Character.isLetter(s.charAt(0)) || s.length() > 1);
		if (word && out.charAt(out.length() - 1) != ' ') {
			out.append(' ');
		}
		out.append(s);
		if (word) {
			out.append(' ');
		}
	}

	private static boolean endsWith(StringBuilder out, String s) {
		return out.length() >= s.length() && out.indexOf(s, out.length() - s.length()) >= 0;
	}

	/** The characters from 128 on are the program's own shapes, so they appear as their codes. */
	private String text(Span s) {
		StringBuilder out = new StringBuilder();
		for (int i = 0; i < s.length(); i++) {
			int c = at(s.address() + i);
			out.append(c >= ' ' && c < 0x7F ? String.valueOf((char) c) : String.format(Locale.ROOT, "{%02X}", c));
		}
		return out.toString();
	}

	/** Takes note of CALL LINK and of what CALL LOAD puts in memory. */
	private void call(int line, int at, int end) {
		Token name = token(at, end);
		String routine = name.token() == TEXT ? text(name.value()) : "";
		if (at(name.next()) != OPEN || !(routine.equals("LINK") || routine.equals("LOAD"))) {
			return;
		}
		List<Object> arguments = arguments(name.next() + 1, end);
		if (routine.equals("LINK")) {
			if (arguments.get(0) instanceof String s) {
				links.add(new Link(s, line, -1));
			}
			return;
		}
		int to = -1;
		boolean first = true;
		for (Object a : arguments) {
			if (a instanceof String s) { // a file, or "" before another address
				first = true;
				if (!s.isEmpty() && !files.contains(s)) {
					files.add(s);
				}
			}
			else if (first) {
				to = a instanceof Integer i ? i & 0xFFFF : -1;
				first = false;
			}
			else if (to >= 0) {
				if (a instanceof Integer i) {
					pokes.put(to, i & 0xFF);
				}
				else {
					pokes.remove(to);
				}
				to = to + 1 & 0xFFFF;
			}
		}
	}

	/** Each argument as a String or an Integer, or as {@code false} when it is not constant. */
	private List<Object> arguments(int from, int end) {
		List<Object> all = new ArrayList<>();
		List<Token> one = new ArrayList<>();
		int depth = 0;
		for (int at = from; at < end;) {
			Token t = token(at, end);
			at = t.next();
			if (t.token() == CLOSE && depth-- == 0) {
				break;
			}
			if (t.token() == OPEN) {
				depth++;
			}
			if (t.token() == COMMA && depth == 0) {
				all.add(constant(one));
				one.clear();
			}
			else {
				one.add(t);
			}
		}
		all.add(constant(one));
		return all;
	}

	private Object constant(List<Token> tokens) {
		boolean minus = tokens.size() == 2 && tokens.get(0).token() == MINUS;
		if (tokens.size() != (minus ? 2 : 1) || tokens.get(tokens.size() - 1).value() == null) {
			return false;
		}
		Token t = tokens.get(tokens.size() - 1);
		String s = text(t.value());
		if (t.token() == QUOTED) {
			return minus ? false : s;
		}
		return s.matches("[0-9]{1,5}") ? (Object) (minus ? -Integer.parseInt(s) : Integer.parseInt(s)) : false;
	}

	/** Looks the names up in the table in low RAM, as it is now. */
	private void resolve() {
		links.replaceAll(l -> l.address() >= 0 ? l : new Link(l.name(), l.line(), defined(l.name())));
	}

	/** The word that the program puts at {@code address}, or -1. */
	int poked(int address) {
		Integer high = pokes.get(address);
		Integer low = pokes.get(address + 1);
		return high == null || low == null ? -1 : high << 8 | low;
	}

	private int defined(String name) {
		String padded = String.format(Locale.ROOT, "%-6s", name);
		for (int at = LAST_NAME; at >= FIRST_NAME; at -= 8) {
			int i = 0;
			while (i < 6 && pokes.getOrDefault(at + i, -1) == padded.charAt(i)) {
				i++;
			}
			if (i == 6 && poked(at + 6) >= 0) {
				return poked(at + 6);
			}
		}
		return -1;
	}

	/** What CALL LOAD, or the routine that {@link #unpack} knows, puts in low RAM. */
	Map<Integer, Integer> lowRam() {
		return Collections.unmodifiableMap(((TreeMap<Integer, Integer>) pokes).subMap(0x2000, 0x4000));
	}
}
