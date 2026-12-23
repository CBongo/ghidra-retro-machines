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

import java.util.ArrayList;
import java.util.List;
import java.util.function.IntUnaryOperator;
import java.util.regex.Pattern;

/**
 * Decides which bytes of an Atari program are text (bead grm-1.11.10). Graphics are full of bytes that
 * read as letters, so a run of letters is never enough: each form needs something that marks its end
 * or its use.
 */
final class AtariText {

	private static final int EOL = 0x9B;
	private static final int MIN_LENGTH = 4;
	private static final int MAX_LENGTH = 256;
	private static final int MIN_TABLE = 3;

	/** A CIO device name, with a file name for a disk: {@code E:}, {@code D1:GAME.DAT}. */
	private static final Pattern DEVICE = Pattern.compile("[CDEKPRS][1-9]?:[A-Z0-9.*?]*");
	private static final Pattern WORD = Pattern.compile("[A-Za-z]{3}");
	/** Capitals after small letters: packed data, not a word. */
	private static final Pattern MIXED = Pattern.compile("[a-z][A-Z]");
	/** An entry of a word table; the last character is checked with bit 7 already cleared. */
	private static final Pattern ENTRY = Pattern.compile("[A-Z][A-Z0-9 .$(:?!'-]*[A-Z0-9.$(:?!]");

	private AtariText() {
	}

	/**
	 * The length of the text at {@code start} that ends in end-of-line ({@code $9B}), which is counted,
	 * or 0. {@code read} gives the byte at an address, or -1 where there is none.
	 */
	static int lineLength(int start, IntUnaryOperator read) {
		StringBuilder text = new StringBuilder();
		int inverseChanges = 0;
		int previous = 0;
		for (int i = 0; i < MAX_LENGTH; i++) {
			int b = read.applyAsInt(start + i);
			if (b == EOL) {
				String s = text.toString();
				return DEVICE.matcher(s).matches() || (i >= MIN_LENGTH && isWords(s)) ? i + 1 : 0;
			}
			if (b < 0 || !isPrintable(b & 0x7F)) {
				return 0;
			}
			// At most one part of a line is inverse.
			inverseChanges += (b & 0x80) != previous ? 1 : 0;
			previous = b & 0x80;
			if (inverseChanges > 2) {
				return 0;
			}
			text.append((char) (b & 0x7F));
		}
		return 0;
	}

	/**
	 * The lengths of the strings of a word table at {@code start}, in which bit 7 marks the last
	 * character of each. Empty unless there are three or more in a row: one alone is usually graphics.
	 */
	static List<Integer> tableLengths(int start, IntUnaryOperator read) {
		List<Integer> lengths = new ArrayList<>();
		int at = start;
		while (true) {
			int length = entryLength(at, read);
			if (length == 0) {
				return lengths.size() < MIN_TABLE ? List.of() : lengths;
			}
			lengths.add(length);
			at += length;
		}
	}

	private static int entryLength(int start, IntUnaryOperator read) {
		StringBuilder text = new StringBuilder();
		for (int i = 0; i < 40; i++) {
			int b = read.applyAsInt(start + i);
			if (b < 0 || !isPrintable(b & 0x7F)) {
				return 0;
			}
			text.append((char) (b & 0x7F));
			if (b >= 0x80) {
				return ENTRY.matcher(text).matches() && text.chars().distinct().count() > 1 ? i + 1
						: 0;
			}
		}
		return 0;
	}

	/** Whether a line of screen memory, already decoded, reads as words. */
	static boolean isWords(String s) {
		int plain = 0;
		int shown = 0;
		for (int i = 0; i < s.length(); i++) {
			char c = s.charAt(i);
			if (c != ' ') {
				shown++;
				plain += c < 0x7F && Character.isLetterOrDigit(c) ? 1 : 0;
			}
		}
		return plain * 4 >= shown * 3 && s.chars().distinct().count() > 3 && WORD.matcher(s).find() &&
			!MIXED.matcher(s).find();
	}

	private static boolean isPrintable(int c) {
		return c >= 0x20 && c <= 0x7C && c != 0x60 && c != 0x7B;
	}
}
