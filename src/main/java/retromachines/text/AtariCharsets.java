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
package retromachines.text;

import java.nio.charset.Charset;
import java.util.HashMap;
import java.util.Map;
import java.util.function.IntUnaryOperator;

/**
 * The Atari 8-bit character codes (bead grm-1.11.10).
 * <ul>
 * <li>{@code x-atascii}: what CIO, the keyboard and the E: device use. ASCII, with graphics in
 * {@code $00-$1F} and end of line at {@code $9B}. Bit 7 is inverse video, shown as the same
 * character.</li>
 * <li>{@code x-atari-screen}: the internal code ANTIC reads from screen memory in modes 2 to 5. The
 * first three groups of 32 are rotated: {@code $00} is a space and {@code $21} is "A".</li>
 * <li>{@code x-atari-screen-color}: screen memory in modes 6 and 7, where the low six bits pick the
 * character and the top two its color.</li>
 * </ul>
 * The graphics follow the ROM character set, with the nearest Unicode character for each.
 */
final class AtariCharsets {

	/** ATASCII $00-$1F. */
	private static final int[] GRAPHICS = { 0x2665, 0x251C, 0x1FB87, 0x2518, 0x2524, 0x2510, 0x2571,
		0x2572, 0x25E2, 0x2597, 0x25E3, 0x259D, 0x2598, 0x1FB82, 0x2582, 0x2596, 0x2663, 0x250C,
		0x2500, 0x253C, 0x25CF, 0x2584, 0x258E, 0x252C, 0x2534, 0x258C, 0x2514, 0x241B, 0x2191,
		0x2193, 0x2190, 0x2192 };

	private static final int EOL = 0x9B;

	private AtariCharsets() {
	}

	static Charset atascii() {
		return charset("x-atascii", "atascii", b -> b == EOL ? '\n' : glyph(b & 0x7F));
	}

	static Charset screen() {
		return charset("x-atari-screen", "atari-screen", b -> glyph(screenToAtascii(b & 0x7F)));
	}

	static Charset colorScreen() {
		return charset("x-atari-screen-color", "atari-screen-color",
			b -> glyph(screenToAtascii(b & 0x3F)));
	}

	/** The ATASCII code of a screen code below $80. */
	private static int screenToAtascii(int code) {
		return code < 0x40 ? code + 0x20 : code < 0x60 ? code - 0x40 : code;
	}

	private static int glyph(int code) {
		return switch (code) {
			case 0x60 -> 0x2666; // diamond
			case 0x7B -> 0x2660; // spade
			case 0x7D -> 0x21B0; // clear screen
			case 0x7E -> 0x25C0; // backspace
			case 0x7F -> 0x25B6; // tab
			default -> code < 0x20 ? GRAPHICS[code] : code;
		};
	}

	/** Encodes each character as its lowest byte, which is never the inverse one. */
	private static Charset charset(String name, String alias, IntUnaryOperator decode) {
		int[] table = new int[256];
		Map<Integer, Integer> encode = new HashMap<>();
		for (int b = 0; b < 256; b++) {
			table[b] = decode.applyAsInt(b);
			encode.putIfAbsent(table[b], b);
		}
		return new TableCharset(name, new String[] { alias }, table, encode);
	}
}
