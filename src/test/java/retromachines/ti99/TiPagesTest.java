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
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import java.util.Arrays;
import java.util.function.IntUnaryOperator;

import org.junit.Test;

/** The page arithmetic and the comparison of two pages (bead grm-1.12.10). Pure logic. */
public class TiPagesTest {

	private static final TiPages TWO = new TiPages(TiPages.MAP_16K, 0x6000, 2);

	private static int[] page(int... atAndWords) {
		int[] words = new int[0x1000];
		Arrays.fill(words, 0x1000); // NOP
		int at = 0;
		for (int w : atAndWords) {
			if (w < 0) {
				at = (-w - 0x6000) / 2;
			}
			else {
				words[at++] = w;
			}
		}
		return words;
	}

	private static IntUnaryOperator read(int[] page) {
		return a -> a < 0x6000 || a > 0x7FFE ? -1 : page[(a - 0x6000) / 2];
	}

	private static boolean same(int[] one, int[] other) {
		return TWO.sameCode(read(one), read(other), 0x6100);
	}

	@Test
	public void theAddressPicksThePage() {
		assertEquals(0, TWO.selectedBy(0x6000));
		assertEquals(1, TWO.selectedBy(0x6002));
		assertEquals(1, TWO.selectedBy(0x6003)); // the console writes both bytes of the word
		assertEquals(0, TWO.selectedBy(0x6004)); // repeats
		assertEquals(1, TWO.selectedBy(0x7FFE));
		assertEquals(-1, TWO.selectedBy(0x8302));
		assertEquals(-1, TWO.selectedBy(-1));
		assertEquals(-1, new TiPages(TiPages.MAP_16K, 0x6000, 3).selectedBy(0x6006)); // no page 3
	}

	@Test
	public void onlyTheUpperHalfOfA12kCartridgeIsSwitched() {
		TiPages half = new TiPages(TiPages.MAP_12K, 0x7000, 2);
		assertFalse(half.switched(0x6FFE));
		assertTrue(half.switched(0x7000));
		assertEquals(1, half.selectedBy(0x6002)); // but the write goes to all of it
	}

	@Test
	public void sameCodeFollowsCallsAndStopsAtTheReturn() {
		int[] one = page(-0x6100, 0x06A0, 0x6200, 0x045B, 0x1111, -0x6200, 0x04C1, 0x045B, 0x2222);
		int[] two = page(-0x6100, 0x06A0, 0x6200, 0x045B, 0x3333, -0x6200, 0x04C1, 0x045B, 0x4444);
		assertTrue(same(one, two)); // what differs is after the returns
		two[0x100] = 0x04C2;
		assertFalse(same(one, two)); // the called routine differs
	}

	@Test
	public void sameCodeFollowsBothWaysOfABranch() {
		int[] one = page(-0x6100, 0x1301, 0x045B, 0x04C1, 0x045B); // JEQ over the return
		int[] two = one.clone();
		assertTrue(same(one, two));
		two[0x82] = 0x04C2;
		assertFalse(same(one, two));
	}
}
