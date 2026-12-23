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

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.function.IntUnaryOperator;

import org.junit.Test;

/** {@link AtariText} (bead grm-1.11.10). In these strings {@code ~} is end of line, $9B. */
public class AtariTextTest {

	private static IntUnaryOperator read(String s) {
		byte[] b = s.replace('~', '\u009B').getBytes(StandardCharsets.ISO_8859_1);
		return a -> a < b.length ? b[a] & 0xFF : -1;
	}

	private static int line(String s) {
		return AtariText.lineLength(0, read(s));
	}

	@Test
	public void linesEndInEndOfLine() {
		assertEquals(14, line("INSERT DISK 2~more"));
		assertEquals("no end", 0, line("INSERT DISK 2"));
		assertEquals("inverse word", 11, line("PRESS \u00D3\u00D4\u00C1\u00D2~"));
		assertEquals("graphics", 0, line("UUUUUUU~"));
		assertEquals("graphics", 0, line("a#b*!sb~"));
		assertEquals("packed data", 0, line("ZmKmKDzSQmK~"));
		assertEquals("inverse here and there", 0, line("ABC\u00C4EF\u00C7HI~"));
	}

	@Test
	public void deviceNamesMayBeShort() {
		assertEquals(3, line("E:~"));
		assertEquals(4, line("D2:~"));
		assertEquals(11, line("D:GAME.DAT~"));
		assertEquals(0, line("X:~"));
	}

	@Test
	public void aTableNeedsThreeWords() {
		assertEquals(List.of(4, 4, 3), AtariText.tableLengths(0, read("LOA\u00C4SAV\u00C5RU\u00CE\0")));
		assertEquals(List.of(), AtariText.tableLengths(0, read("LOA\u00C4SAV\u00C5\0")));
		assertEquals("graphics", List.of(),
			AtariText.tableLengths(0, read("UU\u00D5UU\u00D5UU\u00D5UU\u00D5")));
	}

	@Test
	public void screenWords() {
		assertTrue(AtariText.isWords("     CONGO BONGO    "));
		assertFalse(AtariText.isWords("                    "));
		assertFalse(AtariText.isWords("\u2665\u2665ABC\u2665\u2665\u2665"));
	}
}
