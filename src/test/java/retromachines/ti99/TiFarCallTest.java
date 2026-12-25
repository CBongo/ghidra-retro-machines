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

import java.util.Arrays;

import org.junit.Test;

/** {@link TiFarCall} (bead grm-1.12.33) on routines of the forms seen in cartridges. Pure logic. */
public class TiFarCallTest {

	private static final TiPages TWO = new TiPages(TiPages.MAP_16K, 0x6000, 2);

	/** Where BL @>6200 at >6100 of page 0 goes, with {@code words} after it and {@code code} in both pages. */
	private static TiFarCall.Result call(int[] words, int[] table1, int... code) {
		int[][] pages = new int[2][0x1000];
		for (int[] p : pages) {
			Arrays.fill(p, 0x1000);
			System.arraycopy(code, 0, p, 0x100, code.length);
		}
		System.arraycopy(words, 0, pages[0], 0x82, words.length);
		System.arraycopy(table1, 0, pages[1], 0x180, table1.length);
		TiFarCall.Rom rom = (page, a) -> pages[page][(a - 0x6000) / 2];
		return TiFarCall.of(TWO, rom, 0, 0x6104, 0x6200, TiFarCall.pageCells(TWO, rom, 0));
	}

	private static final int[] NONE = {};

	/** Barrage: MOV *R11+,R4 / SETO @>6002 / MOV R11,@>8370 / BL *R4. */
	@Test
	public void theWordIsTheAddress() {
		assertEquals(new TiFarCall.Result(1, 0x7000, 2),
			call(new int[] { 0x7000 }, NONE, 0xC13B, 0x0720, 0x6002, 0xC80B, 0x8370, 0x0694));
	}

	/** Micro Tennis: two words, kept in the scratchpad, and the second one is called. */
	@Test
	public void theSecondWord() {
		assertEquals(new TiFarCall.Result(1, 0x6476, 4), call(new int[] { 0x6788, 0x6476 }, NONE, 0xC83B, 0x837E,
			0xC83B, 0x8380, 0xCFCB, 0xC80B, 0x6002, 0xC2E0, 0x8380, 0x069B));
	}

	/** Strike Three: a number in the other page's table at >6300. */
	@Test
	public void aNumberInATable() {
		int[] code = { 0x0300, 0, 0xC03B, 0xC80B, 0x8346, 0xC80B, 0x6002, 0xC040, 0x0A11, 0xC021, 0x6300, 0x0300, 2,
			0x0450 };
		assertEquals(new TiFarCall.Result(1, 0x7100, 2),
			call(new int[] { 1 }, new int[] { 0x7000, 0x7100 }, code));
	}

	/** Junkman Junior: writes B @>7658 to >83E8 and runs it. */
	@Test
	public void aJumpWrittenToRam() {
		assertEquals(new TiFarCall.Result(1, 0x7658, 2), call(new int[] { 0x7658 }, NONE, 0xC83B, 0x83EA, 0x04E0,
			0x6002, 0xC820, 0x6220, 0x83E8, 0x0460, 0x83E8, 0, 0, 0, 0, 0, 0, 0, 0x0460));
	}

	/** Pac-Man: MOV *R11+,R12 / NEG R11 / flips the page address in >83BE, and stores through it. */
	@Test
	public void thePageAddressIsInRam() {
		int[] code = { 0xC33B, 0x050B, 0xC020, 0x83BE, 0x2820, 0x6220, 0xC800, 0x83BE, 0xD420, 0x6220, 0x045C, 0, 0,
			0, 0, 0, 0x0002 };
		assertNull(call(new int[] { 0x7000 }, NONE, code));
		// LI R0,>601C / MOV R0,@>83BE
		assertEquals(new TiFarCall.Result(1, 0x7000, 2),
			call(new int[] { 0x7000, 0x0200, 0x601C, 0xC800, 0x83BE }, NONE, code));
		// >601E is page 1, so the cell is not that of page 0.
		assertNull(call(new int[] { 0x7000, 0x0200, 0x601E, 0xC800, 0x83BE }, NONE, code));
	}

	@Test
	public void noAnswer() {
		// BL *R4 with an R4 that the caller has set.
		assertNull(call(NONE, NONE, 0x0720, 0x6002, 0x0694));
		// No other page.
		assertNull(call(new int[] { 0x7000 }, NONE, 0xC13B, 0x0694));
		// Returns to the caller, in the other page.
		assertNull(call(NONE, NONE, 0x0720, 0x6002, 0x045B));
		// A store through an unknown pointer could switch the page.
		assertNull(call(new int[] { 0x7000 }, NONE, 0xC13B, 0x0720, 0x6002, 0xC401, 0x0694));
		// A condition.
		assertNull(call(new int[] { 0x7000 }, NONE, 0xC13B, 0x0720, 0x6002, 0x1301, 0x0694));
	}
}
