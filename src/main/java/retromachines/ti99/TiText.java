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

import java.util.function.IntUnaryOperator;
import java.util.regex.Pattern;

/**
 * What counts as text in a TI-99/4A program (bead grm-1.12.16). Graphics are full of bytes that read as letters, so
 * something has to give the length: an instruction, a call, or a byte before the text. Text is ASCII, or ASCII with >60
 * added as BASIC keeps it on the screen; the two have no byte in common.
 */
final class TiText {
	/** The two forms. */
	enum Form {
		ASCII, BASIC_SCREEN
	}

	private static final int OFFSET = 0x60;
	private static final int SHORTEST = 4;
	private static final int SHORTEST_COUNTED = 5;
	private static final int MOST_IN_ORDER = 4;
	/** A screen of 40 columns. */
	static final int LONGEST = 960;
	private static final Pattern WORD = Pattern.compile("[A-Za-z]{3}");
	private static final Pattern VOWEL = Pattern.compile("[AEIOUYaeiouy]");
	/** Capitals after small letters: packed data, not a word. */
	private static final Pattern MIXED = Pattern.compile("[a-z][A-Z]");

	private TiText() {
	}

	/** The form of {@code length} bytes that are all characters, or null. {@code read} gives a byte, or -1. */
	static Form form(int start, int length, IntUnaryOperator read) {
		Form form = null;
		for (int i = 0; i < length; i++) {
			Form f = formOf(read.applyAsInt(start + i));
			if (f == null || (form != null && f != form)) {
				return null;
			}
			form = f;
		}
		return form;
	}

	/** The same for text that nothing but its length is known of: it must read as words. */
	static Form words(int start, int length, IntUnaryOperator read) {
		Form form = length < SHORTEST || length > LONGEST ? null : form(start, length, read);
		if (form == null) {
			return null;
		}
		StringBuilder text = new StringBuilder();
		for (int i = 0; i < length; i++) {
			text.append((char) (read.applyAsInt(start + i) - (form == Form.ASCII ? 0 : OFFSET)));
		}
		String s = text.toString();
		return isWords(s) && (form == Form.ASCII || !isCharacterCodes(s)) ? form : null;
	}

	/** The form of a text at {@code start + 1} whose length is the byte at {@code start}, or null. */
	static Form counted(int start, IntUnaryOperator read) {
		int length = read.applyAsInt(start);
		if (length < SHORTEST_COUNTED) {
			return null;
		}
		Form form = words(start + 1, length, read);
		// Where the characters go on, the length is chance.
		return form == null || form == formOf(read.applyAsInt(start + 1 + length)) ? null : form;
	}

	private static Form formOf(int b) {
		return b >= ' ' && b <= '~' ? Form.ASCII
				: b >= ' ' + OFFSET && b <= '~' + OFFSET ? Form.BASIC_SCREEN : null;
	}

	/**
	 * Games have their own characters at the higher codes, and draw with them: a picture is a few codes in a row. The
	 * messages of BASIC are in capitals.
	 */
	private static boolean isCharacterCodes(String s) {
		int row = 1;
		for (int i = 0; i < s.length(); i++) {
			row = i > 0 && s.charAt(i) == s.charAt(i - 1) + 1 ? row + 1 : 1;
			if (row == MOST_IN_ORDER || Character.isLowerCase(s.charAt(i))) {
				return true;
			}
		}
		return false;
	}

	private static boolean isWords(String s) {
		int plain = 0;
		int shown = 0;
		for (int i = 0; i < s.length(); i++) {
			char c = s.charAt(i);
			if (c != ' ') {
				shown++;
				plain += Character.isLetterOrDigit(c) ? 1 : 0;
			}
		}
		return plain * 4 >= shown * 3 && s.chars().distinct().count() > 3 && WORD.matcher(s).find() &&
			VOWEL.matcher(s).find() && !MIXED.matcher(s).find();
	}
}
