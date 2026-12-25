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

/**
 * How TI BASIC and Extended BASIC keep characters on the TI-99/4A's screen (bead grm-1.12.16): {@code x-ti-basic-screen}
 * is ASCII with >60 added, so "A" is {@code >A1}. {@code >7E} is the cursor and {@code >7F} the character at the left and
 * right edge of the screen. Other programs mostly use plain ASCII.
 */
final class TiCharsets {
	private static final int OFFSET = 0x60;
	private static final int CURSOR = 0x7E;
	private static final int EDGE = 0x7F;
	private static final int NOTHING = 0xFFFD;

	private TiCharsets() {
	}

	static Charset basicScreen() {
		int[] table = new int[256];
		Map<Integer, Integer> encode = new HashMap<>();
		for (int b = 0; b < 256; b++) {
			int c = b - OFFSET;
			table[b] = b == CURSOR ? 0x2588 : b == EDGE ? 0x2591 : c >= ' ' && c <= '~' ? c : NOTHING;
			if (table[b] != NOTHING) {
				encode.put(table[b], b);
			}
		}
		return new TableCharset("x-ti-basic-screen", new String[] { "ti-basic-screen" }, table, encode);
	}
}
