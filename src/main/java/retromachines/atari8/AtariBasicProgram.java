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

import java.math.BigDecimal;
import java.nio.ByteBuffer;
import java.nio.charset.Charset;
import java.util.ArrayList;
import java.util.List;

/**
 * A program that stock Atari BASIC wrote with SAVE (bead grm-1.11.9). It has nothing in common with the
 * Microsoft layout: seven pointers, a table of variable names, a table of their values, then lines that
 * give their own length.
 * <p>
 * The pointers count from LOMEM, where BASIC keeps a 256-byte buffer that is not in the file, so the
 * file fits any load address. {@link #address} turns a file offset into an address.
 * <p>
 * Tokens and layout: Atari BASIC Source Book (Wilkinson, O'Brien, Laughton; Optimized Systems Software,
 * 1983), checked against dmsc/tbxl-parser, which writes this format.
 */
final class AtariBasicProgram {

	static final int HEADER = 14;
	/** The first name follows the buffer at LOMEM. */
	private static final int BUFFER = 0x100;
	/** The line that holds a direct command, such as the SAVE itself; it ends the program. */
	static final int DIRECT_LINE = 0x8000;
	private static final int VALUE_SIZE = 8;

	private static final String[] STATEMENTS = { "REM", "DATA", "INPUT", "COLOR", "LIST", "ENTER", "LET",
		"IF", "FOR", "NEXT", "GOTO", "GO TO", "GOSUB", "TRAP", "BYE", "CONT", "COM", "CLOSE", "CLR", "DEG",
		"DIM", "END", "NEW", "OPEN", "LOAD", "SAVE", "STATUS", "NOTE", "POINT", "XIO", "ON", "POKE",
		"PRINT", "RAD", "READ", "RESTORE", "RETURN", "RUN", "STOP", "POP", "?", "GET", "PUT", "GRAPHICS",
		"PLOT", "POSITION", "DOS", "DRAWTO", "SETCOLOR", "LOCATE", "SOUND", "LPRINT", "CSAVE", "CLOAD", "",
		"ERROR -" };

	private static final int FIRST_OPERATOR = 0x12;
	private static final String[] OPERATORS = { ",", "$", ":", ";", "", " GOTO ", " GOSUB ", " TO ",
		" STEP ", " THEN ", "#", "<=", "<>", ">=", "<", ">", "=", "^", "*", "+", "-", "/", "NOT ", " OR ",
		" AND ", "(", ")", "=", "=", "<=", "<>", ">=", "<", ">", "=", "+", "-", "(", "(", "(", "(", "(",
		",", "STR$", "CHR$", "USR", "ASC", "VAL", "LEN", "ADR", "ATN", "COS", "PEEK", "SIN", "RND", "FRE",
		"EXP", "LOG", "CLOG", "SQR", "SGN", "ABS", "INT", "PADDLE", "STICK", "PTRIG", "STRIG" };

	private static final int REM = 0x00;
	private static final int DATA = 0x01;
	private static final int LET = 0x06;
	private static final int IMPLIED_LET = 0x36;
	private static final int ERROR = 0x37;

	private static final int NUMBER = 0x0E;
	private static final int STRING = 0x0F;
	private static final int COMMA = 0x12;
	private static final int END_STATEMENT = 0x14;
	private static final int END_LINE = 0x16;
	private static final int R_PAREN = 0x2C;
	private static final int ASSIGN_STRING = 0x2E;
	private static final int ARRAY_PAREN = 0x38;
	private static final int DIM_PAREN = 0x39;
	private static final int FUNCTION_PAREN = 0x3A;
	private static final int USR = 0x3F;
	private static final int ADR = 0x43;

	/** Bytes {@code offset..offset+length-1} of the file. */
	record Span(int offset, int length) {
	}

	/**
	 * A line.
	 *
	 * @param statements each from its length byte on
	 * @param text the texts of strings, REM and DATA
	 */
	record Line(int number, Span all, List<Span> statements, List<Span> text, String listing) {
	}

	/**
	 * A call of machine code. One of {@code address} (else -1), {@code code} (else null) says where it
	 * is; when neither does, the program works it out.
	 */
	record Usr(Line line, int address, Span code) {
	}

	private final byte[] file;
	private final int[] pointers = new int[7];
	private final List<Span> names = new ArrayList<>();
	private final List<Line> lines = new ArrayList<>();
	private final List<Usr> usrs = new ArrayList<>();
	/** For each entry of {@link #usrs}, the string variable whose contents it runs, or -1. */
	private final List<Integer> usrVariables = new ArrayList<>();
	private String problem;

	private AtariBasicProgram(byte[] file) {
		this.file = file;
	}

	/** The program in {@code file}, or null when it is not one. */
	static AtariBasicProgram parse(byte[] file) {
		if (file.length < HEADER) {
			return null;
		}
		AtariBasicProgram p = new AtariBasicProgram(file);
		for (int i = 0; i < 7; i++) {
			p.pointers[i] = p.word(2 * i);
			if (i > 1 && p.pointers[i] < p.pointers[i - 1]) {
				return null;
			}
		}
		if (p.pointers[0] != 0 || p.pointers[1] != BUFFER || p.end() > file.length ||
			(p.pointers[4] - p.pointers[3]) % VALUE_SIZE != 0) {
			return null;
		}
		p.readNames();
		p.readLines();
		return p.lines.isEmpty() ? null : p;
	}

	int address(int offset, int lomem) {
		return lomem + BUFFER + offset - HEADER;
	}

	/** The offset after the last byte that belongs to the program. */
	int end() {
		return offset(6);
	}

	List<Span> names() {
		return names;
	}

	/** One value of eight bytes for each variable. */
	List<Span> values() {
		List<Span> values = new ArrayList<>();
		for (int at = offset(3); at < offset(4); at += VALUE_SIZE) {
			values.add(new Span(at, VALUE_SIZE));
		}
		return values;
	}

	List<Line> lines() {
		return lines;
	}

	/** The machine code calls, in order. */
	List<Usr> usrs() {
		return usrs;
	}

	/** Where and why reading the lines stopped early, or null. */
	String problem() {
		return problem;
	}

	/** A variable's name as BASIC lists it. A protected program may have no usable names. */
	String name(int variable) {
		if (variable >= names.size()) {
			return "V" + variable;
		}
		Span s = names.get(variable);
		return text(s);
	}

	private int offset(int pointer) {
		return pointers[pointer] - BUFFER + HEADER;
	}

	private int at(int offset) {
		return file[offset] & 0xFF;
	}

	private int word(int offset) {
		return at(offset) | at(offset + 1) << 8;
	}

	/** Bit 7 marks the last character of a name; a zero byte ends the table. */
	private void readNames() {
		int start = offset(1);
		for (int at = start; at < offset(3) && at(at) != 0; at++) {
			if (at(at) >= 0x80) {
				names.add(new Span(start, at + 1 - start));
				start = at + 1;
			}
		}
	}

	private void readLines() {
		int at = offset(4);
		int previous = -1;
		while (at + 3 <= end()) {
			int number = word(at);
			int length = at(at + 2);
			if (number <= previous || length < 5 || at + length > end()) {
				problem = String.format("line %d at file offset $%04X has a bad number or length", number,
					at);
				return;
			}
			List<Span> statements = new ArrayList<>();
			for (int s = 3; s < length;) {
				int next = at(at + s);
				if (next < s + 2 || next > length) {
					problem = String.format("a statement of line %d has a bad length", number);
					return;
				}
				statements.add(new Span(at + s, next - s));
				s = next;
			}
			addLine(number, new Span(at, length), statements);
			previous = number;
			at += length;
			if (number >= DIRECT_LINE) {
				break;
			}
		}
		resolveStringVariables();
	}

	private void addLine(int number, Span all, List<Span> statements) {
		List<Span> text = new ArrayList<>();
		StringBuilder listing = new StringBuilder();
		listing.append(number >= DIRECT_LINE ? "(direct)" : Integer.toString(number)).append(' ');
		List<Usr> calls = new ArrayList<>();
		for (Span s : statements) {
			list(s, listing, text, calls);
		}
		Line line = new Line(number, all, statements, text, listing.toString().stripTrailing());
		lines.add(line);
		for (Usr u : calls) {
			usrs.add(new Usr(line, u.address(), u.code()));
		}
	}

	private void list(Span statement, StringBuilder out, List<Span> text, List<Usr> calls) {
		int token = at(statement.offset() + 1);
		int at = statement.offset() + 2;
		int end = statement.offset() + statement.length();
		String keyword = token < STATEMENTS.length ? STATEMENTS[token] : unknown(token);
		out.append(keyword).append(keyword.isEmpty() ? "" : " ");
		if (token == REM || token == DATA || token == ERROR) {
			if (at < end) {
				Span all = new Span(at, end - at);
				text.add(all);
				out.append(text(all).replace("\n", ""));
			}
			return;
		}
		while (at < end) {
			int t = at(at);
			if (t >= 0x80) {
				String name = name(t - 0x80);
				boolean subscript = at + 1 < end && (at(at + 1) == ARRAY_PAREN || at(at + 1) == DIM_PAREN);
				out.append(subscript && name.endsWith("(") ? name.substring(0, name.length() - 1) : name);
				at++;
			}
			else if (t == NUMBER && at + 7 <= end) {
				out.append(number(at + 1));
				at += 7;
			}
			else if (t == STRING && at + 1 < end && at + 2 + at(at + 1) <= end) {
				Span s = new Span(at + 2, at(at + 1));
				if (s.length() > 0) {
					text.add(s);
				}
				out.append('"').append(text(s)).append('"');
				at += 2 + s.length();
			}
			else {
				if (t == USR) {
					calls.add(call(at + 1, end));
				}
				int i = t - FIRST_OPERATOR;
				out.append(i >= 0 && i < OPERATORS.length ? OPERATORS[i] : unknown(t));
				at++;
			}
		}
	}

	/** What the first argument at {@code at}, the parenthesis after USR, says. */
	private Usr call(int at, int end) {
		int variable = -1;
		int address = -1;
		Span code = null;
		if (at + 9 <= end && at(at) == FUNCTION_PAREN && at(at + 1) == NUMBER && endsArgument(at + 8)) {
			BigDecimal value = value(at + 2);
			if (value.signum() >= 0 && value.compareTo(BigDecimal.valueOf(0xFFFF)) <= 0) {
				address = value.intValue();
			}
		}
		else if (at + 5 < end && at(at) == FUNCTION_PAREN && at(at + 1) == ADR &&
			at(at + 2) == FUNCTION_PAREN) {
			int argument = at(at + 3);
			if (argument == STRING && at + 5 + at(at + 4) < end && at(at + 4) > 0 &&
				at(at + 5 + at(at + 4)) == R_PAREN && endsArgument(at + 6 + at(at + 4))) {
				code = new Span(at + 5, at(at + 4));
			}
			else if (argument >= 0x80 && at(at + 4) == R_PAREN && endsArgument(at + 5)) {
				variable = argument - 0x80;
			}
		}
		usrVariables.add(variable);
		return new Usr(null, address, code);
	}

	private boolean endsArgument(int at) {
		return at < file.length && (at(at) == COMMA || at(at) == 0x3C || at(at) == R_PAREN);
	}

	/** Gives a USR(ADR(X$)) the string X$ holds, when the program sets it once, whole, to a literal. */
	private void resolveStringVariables() {
		for (int i = 0; i < usrs.size(); i++) {
			int variable = usrVariables.get(i);
			if (variable < 0) {
				continue;
			}
			Span only = null;
			int assignments = 0;
			for (Line line : lines) {
				for (Span s : line.statements()) {
					int token = at(s.offset() + 1);
					if ((token != LET && token != IMPLIED_LET) || s.length() < 6 ||
						at(s.offset() + 2) != variable + 0x80) {
						continue;
					}
					assignments++;
					int at = s.offset() + 3;
					int length = at(at + 2);
					int after = at + 3 + length;
					if (at(at) == ASSIGN_STRING && at(at + 1) == STRING && length > 0 &&
						after < s.offset() + s.length() &&
						(at(after) == END_STATEMENT || at(after) == END_LINE)) {
						only = new Span(at + 3, length);
					}
				}
			}
			if (assignments == 1 && only != null) {
				usrs.set(i, new Usr(usrs.get(i).line(), -1, only));
			}
		}
	}

	private static String unknown(int token) {
		return String.format("{%02X}", token);
	}

	private String text(Span s) {
		return Charset.forName("x-atascii").decode(ByteBuffer.wrap(file, s.offset(), s.length()))
				.toString();
	}

	/** Six bytes: sign and excess-64 power of 100, then ten decimal digits, two before the point. */
	private BigDecimal value(int at) {
		if (at(at) == 0) {
			return BigDecimal.ZERO;
		}
		long digits = 0;
		for (int i = 1; i < 6; i++) {
			digits = digits * 100 + (at(at + i) >> 4) * 10L + (at(at + i) & 0x0F);
		}
		BigDecimal v = BigDecimal.valueOf(digits).scaleByPowerOfTen(2 * ((at(at) & 0x7F) - 64) - 8);
		return at(at) >= 0x80 ? v.negate() : v;
	}

	/** Large and small numbers have an exponent, as BASIC prints them. */
	private String number(int at) {
		BigDecimal v = value(at).stripTrailingZeros();
		int exponent = v.precision() - v.scale() - 1;
		if (v.signum() == 0) {
			return "0";
		}
		if (exponent >= -2 && exponent < 10) {
			return v.toPlainString();
		}
		return v.scaleByPowerOfTen(-exponent).toPlainString() + "E" + (exponent < 0 ? "" : "+") +
			exponent;
	}
}
