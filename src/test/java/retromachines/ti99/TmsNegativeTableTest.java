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

import java.util.HashMap;
import java.util.List;
import java.util.Map;

import org.junit.Test;

/** {@link TmsNegativeTable} (bead grm-1.12.26). Pure logic. */
public class TmsNegativeTableTest {

	private static final int LOAD = 0x6106;

	private final Map<Integer, Integer> words = new HashMap<>();

	private void put(int at, int... values) {
		for (int i = 0; i < values.length; i++) {
			words.put(at + 2 * i, values[i]);
		}
	}

	/** AI R7,lowest / JGT / MOV @>6300(R7),R7, then {@code rest}. */
	private TmsNegativeTable read(int lowest, int... rest) {
		put(LOAD - 6, 0x0227, lowest, 0x1510, 0xC1E7, 0x6300);
		put(LOAD + 4, rest);
		int jump = LOAD + 4 + 2 * (rest.length - 1);
		return TmsNegativeTable.at(a -> words.getOrDefault(a, -1), jump, a -> a < 0x62F8,
			a -> a >= 0x6000 && a < 0x8000);
	}

	@Test
	public void beginsAfterTheCodeBeforeIt() {
		put(0x62F4, 0x0460, 0x6400, 0x6500, 0xA06B, 0x6502, 0x6504, 0x6506, 0x6508); // B @>6400, table, more
		TmsNegativeTable t = read(0xFEAC, 0x118F, 0x0457);
		assertEquals(0x62F8, t.start());
		assertEquals(List.of(0x6500, 0xA06B, 0x6502, 0x6504, 0x6506), t.entries()); // up to >6300
		assertEquals(false, t.isTarget(0xA06B));
		assertEquals(true, t.isTarget(0x6502));
	}

	@Test
	public void aWordThatIsNoTargetEndsIt() {
		put(0x62F8, 0x6500, 0xA06B, 0x6502, 0x6504, 0x6506);
		// Without the JLT, >A06B would be jumped to.
		assertEquals(0x62FC, read(0xFEAC, 0x0457).start());
	}

	@Test
	public void noLongerThanTheIndexReaches() {
		put(0x62F8, 0x6500, 0x6502, 0x6504, 0x6506, 0x6508);
		assertEquals(List.of(0x6504, 0x6506, 0x6508), read(0xFFFC, 0x0457).entries());
	}

	@Test
	public void otherForms() {
		put(0x62F8, 0x6500, 0x6502, 0x6504, 0x6506, 0x6508);
		assertNull(read(0x0010, 0x0457)); // counts upwards
		assertNull(read(0xFEAC, 0x0456)); // another register
		assertNull(read(0xFEAC, 0x1000, 0x0457)); // something between
		read(0xFEAC, 0x0457);
		put(LOAD - 2, 0x1310); // JEQ
		assertNull(TmsNegativeTable.at(a -> words.getOrDefault(a, -1), LOAD + 4, a -> false, a -> true));
	}
}
