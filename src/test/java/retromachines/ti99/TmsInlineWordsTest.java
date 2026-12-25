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
		}, entry -> entry == 0x15E0 ? 2 : TmsInlineWords.UNKNOWN,
			(after, routine) -> routine == 0x7000 ? 2 : TmsInlineWords.UNKNOWN);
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

	/** MOV *R11+,R1 / MOV R11,@>600A / CLR R0 / B @>0000, whose address the MOV has replaced. */
	@Test
	public void theAddressIsPutInTheLastBranch() {
		assertEquals(2, bl("c07b c80b 600a 04c0 0460 0000"));
		assertEquals(0, bl("c80b 6008 04c0 0460 0000"));
	}

	/** MOV R12,R12 / JNE over LWPI >83E0, CLR R1, LWPI >8300 / INCT R14 / RTWP. */
	@Test
	public void theRoutineGoesBackToItsOwnWorkspace() {
		assertEquals(2, counter("8300 6004 c30c 1605 02e0 83e0 04c1 02e0 8300 05ce 0380", "").afterBlwp(0x6000));
		assertEquals("not its own", TmsInlineWords.UNKNOWN,
			counter("8320 6004 c30c 1605 02e0 83e0 04c1 02e0 8300 05ce 0380", "").afterBlwp(0x6000));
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

	/** The called routine takes the second word itself, as in EDITINST. */
	@Test
	public void aRoutineInBetweenTakesAWord() {
		TmsInlineWords c = counter("8300 6004 c07e 06a0 6100 0380", "c0fe 1601 c0c4 045b");
		assertEquals(4, c.afterBlwp(0x6000));
		// One that takes a word on one of its paths only.
		c = counter("8300 6004 c07e 06a0 6100 0380", "1601 c0fe 045b");
		assertEquals(TmsInlineWords.UNKNOWN, c.afterBlwp(0x6000));
	}

	/** Copies of GPLLNK and XMLLNK take their word and go on in the console's workspace. */
	@Test
	public void linksToTheConsole() {
		// MOV *R14+,@>83EC / LWPI >83E0 / B @>0060
		assertEquals(2, counter("8300 6004 c83e 83ec 02e0 83e0 0460 0060", "").afterBlwp(0x6000));
		// the same, with BL *R2 / LWPI >8300 / RTWP
		assertEquals(2, counter("8300 6004 c83e 83e2 02e0 83e0 0692 02e0 8300 0380", "").afterBlwp(0x6000));
	}

	/** MOV *R11+,R0 / MOV R11,*R10+ / DECT R10 / MOV *R10,R11 / B *R11, and the mirror image. */
	@Test
	public void theAddressOnAStack() {
		assertEquals(2, bl("c03b ce8b 04c0 064a c2da 045b"));
		assertEquals(2, bl("c03b 064a c68b 04c0 c2fa 045b"));
		// Two pushes; the second one, of R1, is not the address.
		assertEquals(TmsInlineWords.UNKNOWN, bl("c03b ce8b ce81 064a c2da 045b"));
		assertEquals(2, bl("c03b ce8b ce81 064a c07a 064a 064a c2da 045b"));
	}

	/** An address, a length and that much text, as in the disk version of Parsec. */
	@Test
	public void aTextWhoseLengthIsGiven() {
		// MOV *R11+,R0 / MOV *R11+,R2 / MOV R11,R15 / MOVB *R15+,@>8C00 / DEC R2 / JGT / INC R15 / B *R15
		String routine = "c03b c0bb c3cb d83f 8c00 0602 15fc 058f 045f";
		assertEquals(TmsInlineWords.UNKNOWN, bl(routine));
		assertEquals(16, counter(routine, "006a 000b").afterCall(0x6000, 0x6100, false));
		assertEquals(16, counter(routine, "006a 000c").afterCall(0x6000, 0x6100, false));
		assertEquals(TmsInlineWords.UNKNOWN,
			counter(routine, "006a 7000").afterCall(0x6000, 0x6100, false));
	}

	/** Words for the video chip, up to one that sets register 1, as in Donkey Kong and Moon Patrol. */
	@Test
	public void aListUpToAWordWithAGivenLowByte() {
		// MOV *R11+,R0 / MOVB R0,@>8C02 / SWPB R0 / MOVB R0,@>8C02 / ANDI R0,>FF00 / CI R0,>8100 / JNE / B *R11
		String routine = "c03b d800 8c02 06c0 d800 8c02 0240 ff00 0280 8100 16f5 045b";
		assertEquals(TmsInlineWords.UNKNOWN, bl(routine));
		assertEquals(6, counter(routine, "0682 0384 e081 8300").afterCall(0x6000, 0x6100, false));
		assertEquals(2, counter(routine, "e081 8100").afterCall(0x6000, 0x6100, false));
		// The end is not in what can be read.
		assertEquals(TmsInlineWords.UNKNOWN, counter(routine, "0682 0384").afterCall(0x6000, 0x6100, false));
	}

	/** Donkey Kong: pairs of words, up to a >00FF. */
	@Test
	public void aListOfPairsUpToAGivenWord() {
		// MOV *R11+,R0 / CI R0,>00FF / JNE / B *R11 / MOV *R11+,R6 / JMP back
		String routine = "c03b 0280 00ff 1601 045b c1bb 10f9";
		assertEquals(TmsInlineWords.UNKNOWN, bl(routine));
		assertEquals(6, counter(routine, "0000 9936 00ff 0620").afterCall(0x6000, 0x6100, false));
		assertEquals(10, counter(routine, "0000 00ff 0e20 7000 00ff").afterCall(0x6000, 0x6100, false));
	}

	/** Moon Patrol >6A98: up to three pairs of bytes, and a second byte of zero ends them. */
	@Test
	public void pairsOfBytesWithACounter() {
		// LI R0,3 / CLR R2 / MOVB *R11+,R2 / LI R12,>24 / MOVB *R11+,R12 / SRL R12,8 / JEQ / DEC R0 / JNE / B *R11
		String routine = "0200 0003 04c2 d0bb 020c 0024 d33b 098c 1302 0600 16f7 045b";
		assertEquals(TmsInlineWords.UNKNOWN, bl(routine));
		assertEquals(4, counter(routine, "0008 0000 1615").afterCall(0x6000, 0x6100, false));
		assertEquals(6, counter(routine, "0008 0108 0208 0308").afterCall(0x6000, 0x6100, false));
	}

	/** The counter is not known after a call of a routine that changes it. */
	@Test
	public void aCallThatChangesTheCounter() {
		// MOV R11,R9 / LI R0,2 / MOV *R9+,R1 / BL @>7000 or >6100 / DEC R0 / JNE / B *R9
		String routine = "c24b 0200 0002 c079 06a0 %s 0600 16fb 0459";
		assertEquals(4, counter(routine.formatted("6100"), "04c1 045b").afterCall(0x6000, 0x6100, false));
		assertEquals(TmsInlineWords.UNKNOWN,
			counter(routine.formatted("6100"), "c001 045b").afterCall(0x6000, 0x6100, false));
	}

	/** Donkey Kong page 1 >62DE: the word after the far call at >7000 is not an instruction. */
	@Test
	public void aFarCallOnTheWay() {
		// MOV *R11+,R1 / MOV R11,*R14+ / BL @>7000 / S @>06C2(R10),R1 / DECT R14 / MOV *R14,R11 / B *R11
		assertEquals(2, bl("c07b cf8b 06a0 7000 606a 064e c2de 045b"));
	}

	/** Donkey Kong >621E: the routine adds to the first word of a pair in a loop with an end that is not known. */
	@Test
	public void aWordThatIsCountedWith() {
		// MOV *R11+,R1 / CI R1,>00FF / JNE / B *R11 / MOV *R11+,R6 / INC R1 / MOVB *R6+,R3 / JNE to INC / JMP back
		String routine = "c07b 0281 00ff 1601 045b c1bb 0581 d0f6 16fd 10f6";
		assertEquals(10, counter(routine, "0718 7436 0758 7436 00ff").afterCall(0x6000, 0x6100, false));
	}

	/** Moon Patrol >6456: two words, and on the way a call with a list of its own, up to >00FF. */
	@Test
	public void aListOnTheWay() {
		// MOV *R11+,R2 / MOV R11,R9 / BL @>6100 / >0384 >00FF / S @>06C2(R10),R1 / B *R9
		String routine = "c0bb c24b 06a0 6100 0384 00ff 606a 06c2 0459";
		assertEquals(2, counter(routine, "c03b 0280 00ff 16fc 045b").afterBl(0x6000));
	}

	/** Moon Patrol >70C2: MOV *R11,R3 / B *R11 goes back to the word. */
	@Test
	public void theReturnToTheWord() {
		assertEquals(0, bl("c0db 045b"));
		assertEquals(true, counter("c0db 045b", "").returnsToItsWord(0x6000));
		assertEquals(false, counter("c0fb 045b", "").returnsToItsWord(0x6000));
		assertEquals(false, counter("04c3 045b", "").returnsToItsWord(0x6000));
	}

	@Test
	public void recursionEnds() {
		assertEquals(2, bl("c28b 06a0 6000 c07a 045a"));
	}
}
