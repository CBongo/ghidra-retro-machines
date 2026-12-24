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

import java.util.HexFormat;

import org.junit.Test;

/** How many argument bytes a TMS9900 routine takes from after its call (bead grm-1.12.23). */
public class TmsInlineWordsTest {

	/** {@code code} at >6000, and {@code more} at >6100. */
	private static TmsInlineWords counter(String code, String more) {
		byte[] a = HexFormat.of().parseHex(code.replace(" ", ""));
		byte[] b = HexFormat.of().parseHex(more.replace(" ", ""));
		return new TmsInlineWords(at -> {
			byte[] part = at >= 0x6100 ? b : a;
			int i = at - (at >= 0x6100 ? 0x6100 : 0x6000);
			return i < 0 || i + 1 >= part.length ? -1 : ((part[i] & 0xFF) << 8) | (part[i + 1] & 0xFF);
		}, entry -> entry == 0x15E0 ? 2 : TmsInlineWords.UNKNOWN);
	}

	private static int bl(String code) {
		return counter(code, "").afterBl(0x6000);
	}

	@Test
	public void wordsReadThroughR11() {
		assertEquals(0, bl("04c1 045b"));
		assertEquals(4, bl("c03b c07b 045b"));                  // MOV *R11+,R0 / MOV *R11+,R1 / B *R11
		assertEquals(4, bl("c0bb d83b 8c02 058b 045b"));        // MOVB *R11+,@>8C02 / INC R11
		assertEquals(TmsInlineWords.UNKNOWN, bl("d83b 8c02 045b")); // an odd distance
	}

	@Test
	public void otherWaysPastTheWords() {
		assertEquals(2, bl("05cb 045b"));                       // INCT R11
		assertEquals(6, bl("022b 0006 045b"));                  // AI R11,6
		assertEquals(4, bl("c06b 0002 046b 0004"));             // MOV @2(R11),R1 / B @4(R11)
		assertEquals(4, bl("8efb 045b"));                       // C *R11+,*R11+
	}

	@Test
	public void theAddressIsFollowedToOtherPlaces() {
		assertEquals(2, bl("c28b c07a 06a0 6100 045a"));        // through R10, across a BL
		assertEquals(2, bl("c80b 8320 0204 1234 c2e0 8320 05cb 045b")); // saved at >8320
		assertEquals(TmsInlineWords.UNKNOWN, bl("c03b 04cb 045b")); // CLR R11
		assertEquals(TmsInlineWords.UNKNOWN, bl("c03b 02e0 8320 045b")); // another workspace's R11
	}

	@Test
	public void everyPathMustAgree() {
		assertEquals(2, bl("c03b 1301 04c0 045b"));             // JEQ over an instruction
		assertEquals(TmsInlineWords.UNKNOWN, bl("c03b 1301 05cb 045b"));
	}

	/** MOV *R11+,R0 / JEQ to the return / JMP back: any number of words up to a zero. */
	@Test
	public void aListWithAnEndMarkerHasNoCount() {
		assertEquals(TmsInlineWords.UNKNOWN, bl("c03b 1301 10fd 045b"));
		// The same, but the way round the loop goes where nothing can be read.
		assertEquals(TmsInlineWords.UNKNOWN, bl("c03b 1303 c07b 0460 a000 045b"));
	}

	@Test
	public void callsOnTheWay() {
		// The inner call has a word of its own, which is not this routine's.
		TmsInlineWords c = counter("c28b 06a0 6100 0000 c07a 045a", "c03b 045b");
		assertEquals(2, c.afterBl(0x6100));
		assertEquals(2, c.afterBl(0x6000));
		assertEquals(2, counter("0460 6100", "c03b 045b").afterBl(0x6000));
		assertEquals(4, bl("05cb 0460 15e0"));                  // ends in a console routine
		assertEquals(2, bl("0460 15e0"));
	}

	@Test
	public void blwpReturnsThroughR14() {
		TmsInlineWords c = counter("8300 6100", "c07e 0380");   // vector; MOV *R14+,R1 / RTWP
		assertEquals(2, c.afterBlwp(0x6000));
		assertEquals(TmsInlineWords.UNKNOWN, c.afterBl(0x6100));
	}

	@Test
	public void recursionEnds() {
		assertEquals(2, bl("c28b 06a0 6000 c07a 045a"));
	}
}
