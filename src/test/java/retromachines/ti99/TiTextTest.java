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

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;

import java.nio.charset.StandardCharsets;
import java.util.function.IntUnaryOperator;

import org.junit.Test;

/** What counts as text in a TI-99/4A program (bead grm-1.12.16). */
public class TiTextTest {

	private static IntUnaryOperator ascii(String s) {
		byte[] b = s.getBytes(StandardCharsets.ISO_8859_1);
		return at -> at < 0 || at >= b.length ? -1 : b[at] & 0xFF;
	}

	/** The characters from {@code from} on as BASIC has them on the screen. */
	private static IntUnaryOperator screen(String s, int from) {
		IntUnaryOperator plain = ascii(s);
		return at -> plain.applyAsInt(at) + (at >= from && at < s.length() ? 0x60 : 0);
	}

	@Test
	public void aLengthBeforeTheText() {
		assertEquals(TiText.Form.ASCII, TiText.counted(0, ascii("\nDSK1.UTIL1\0")));
		assertEquals(TiText.Form.BASIC_SCREEN, TiText.counted(0, screen("\tBAD VALUE", 1)));
		assertEquals("the end of the memory", TiText.Form.ASCII, TiText.counted(0, ascii("\u0005SCORE")));
		assertNull("the text goes on", TiText.counted(0, ascii("\u0005SCOREBOARD")));
		assertNull("shorter than its length", TiText.counted(0, ascii("\u0007SCORE\0")));
	}

	@Test
	public void bytesThatReadAsLettersAreNotEnough() {
		assertNull(TiText.counted(0, ascii("\u0005QcQcQ")));
		assertNull(TiText.counted(0, ascii("\u0006DDDDDD")));
		assertNull(TiText.counted(0, screen("\thjqxxrhjp", 1)));
		assertNull(TiText.words(0, 7, ascii("DHP`PHD")));
		assertNull("codes in a row", TiText.words(0, 9, screen("GHIJKLMNV", 0)));
		assertNull("small letters", TiText.words(0, 9, screen("gafoingaf", 0)));
	}

	@Test
	public void theTwoFormsDoNotMix() {
		assertNull(TiText.form(0, 10, screen("SCOREBOARD", 5)));
		assertEquals(TiText.Form.ASCII, TiText.form(0, 3, ascii("/ /")));
	}
}
