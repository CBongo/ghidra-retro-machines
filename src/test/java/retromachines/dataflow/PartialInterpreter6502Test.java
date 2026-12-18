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
package retromachines.dataflow;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.IntUnaryOperator;

import org.junit.Test;

/**
 * Pure tests of {@link PartialInterpreter6502} (bead grm-gipk.42.2): a SYNTHETIC copy of the
 * sound-engine shape (a constant record selector, a callee that copies a record, scans RAM-driven
 * flag bits and loads a handler word), and the soundness edges (unknown stores, caps).
 */
public class PartialInterpreter6502Test {

	private final Map<Integer, Integer> image = new HashMap<>();

	private void put(int at, int... bytes) {
		for (int i = 0; i < bytes.length; i++) {
			image.put(at + i, bytes[i] & 0xff);
		}
	}

	private void word(int at, int w) {
		put(at, w & 0xff, w >> 8);
	}

	private IntUnaryOperator rom() {
		return a -> image.getOrDefault(a & 0xffff, -1);
	}

	/** The setter at $8100, mirroring metroid's $b4bd: selector X, records at $90xx. */
	private void setter() {
		put(0x8100, 0x8d, 0x4d, 0x06, 0x86, 0xe4, 0xa0, 0x90, 0x84, 0xe5, 0xa0, 0x00, 0xb1, 0xe4,
			0x99, 0xe0, 0x00, 0xc8, 0x98, 0xc9, 0x04, 0xd0, 0xf5, 0xa0, 0x00, 0xad, 0x4d, 0x06, 0x48,
			0x0e, 0x4d, 0x06, 0xb0, 0x0c, 0xc8, 0xc8, 0x98, 0xc9, 0x10, 0xd0, 0xf4, 0x68, 0x8d, 0x4d,
			0x06, 0x60, 0xb1, 0xe0, 0x85, 0xe2, 0xc8, 0xb1, 0xe0, 0x85, 0xe3, 0x4c, 0x28, 0x81);
	}

	private void record(int x, int table, int dflt, int[] entries) {
		word(0x9000 + x, table);
		word(0x9000 + x + 2, dflt);
		put(0x9000 + x + 4, 0);
		for (int i = 0; i < entries.length; i++) {
			word(table + 2 * i, entries[i]);
		}
	}

	/** Two entries with different constants share the tail: the targets are each record's default
	 *  plus its 8-entry table, and nothing else. */
	@Test
	public void recordSelectedByConstantYieldsDefaultAndTable() {
		put(0x8000, 0xa2, 0x10, 0xd0, 0x04, 0xa2, 0x20, 0xd0, 0x00, 0x20, 0x00, 0x81, 0x6c, 0xe2,
			0x00);
		setter();
		int[] a = { 0xa010, 0xa020, 0xa030, 0xa040, 0xa050, 0xa060, 0xa070, 0xa080 };
		int[] b = { 0xa110, 0xa120, 0xa130, 0xa140, 0xa150, 0xa160, 0xa170, 0xa180 };
		record(0x10, 0x9100, 0xa000, a);
		record(0x20, 0x9200, 0xa100, b);
		// the start at 8000 reaches 8008 with X=$10 (LDX #$10 / BNE taken), the one at 8004 with $20
		PartialInterpreter6502.Outcome out =
			PartialInterpreter6502.run(rom(), List.of(0x8000, 0x8004), 0x800b, 0xe2);
		assertFalse(out.declined());
		Set<Integer> expected = new java.util.TreeSet<>();
		expected.add(0xa000);
		expected.add(0xa100);
		for (int w : a) {
			expected.add(w);
		}
		for (int w : b) {
			expected.add(w);
		}
		assertEquals(expected, out.words());
		assertEquals(0, out.unknownAtSite());
	}

	/** With the selector unknown the record is unknown, so nothing is invented. */
	@Test
	public void unknownSelectorYieldsNothing() {
		put(0x8000, 0x20, 0x00, 0x81, 0x6c, 0xe2, 0x00);
		setter();
		PartialInterpreter6502.Outcome out =
			PartialInterpreter6502.run(rom(), List.of(0x8000), 0x8003, 0xe2);
		assertFalse(out.declined());
		assertTrue(out.words().isEmpty());
		assertTrue(out.reached() > 0);
	}

	/** A store through an unknown pointer between the setter and the jump may hit the cell. */
	@Test
	public void indirectStoreBetweenSetterAndJumpMakesPointerUnknown() {
		put(0x8000, 0xa2, 0x10, 0x20, 0x00, 0x81, 0x91, 0xf0, 0x6c, 0xe2, 0x00);
		setter();
		record(0x10, 0x9100, 0xa000, new int[] { 0xa010, 0xa020, 0xa030, 0xa040, 0xa050, 0xa060,
			0xa070, 0xa080 });
		PartialInterpreter6502.Outcome out =
			PartialInterpreter6502.run(rom(), List.of(0x8000), 0x8007, 0xe2);
		assertFalse(out.declined());
		assertTrue(out.words().isEmpty());
	}

	/** The same gap with a store that provably misses the pointer keeps the targets. */
	@Test
	public void harmlessStoreBetweenSetterAndJumpKeepsTargets() {
		put(0x8000, 0xa2, 0x10, 0x20, 0x00, 0x81, 0x8d, 0x50, 0x03, 0x6c, 0xe2, 0x00);
		setter();
		record(0x10, 0x9100, 0xa000, new int[] { 0xa010, 0xa020, 0xa030, 0xa040, 0xa050, 0xa060,
			0xa070, 0xa080 });
		PartialInterpreter6502.Outcome out =
			PartialInterpreter6502.run(rom(), List.of(0x8000), 0x8008, 0xe2);
		assertFalse(out.declined());
		assertEquals(9, out.words().size());
	}

	/** A path that loops on a repeated state never reaches the site: it ends, nothing is claimed. */
	@Test
	public void repeatedStateLoopEndsThePath() {
		put(0x8000, 0x4c, 0x00, 0x80);
		PartialInterpreter6502.Outcome out =
			PartialInterpreter6502.run(rom(), List.of(0x8000), 0x9000, 0xe2);
		assertFalse(out.declined());
		assertEquals(0, out.reached());
	}

	/** A 16-bit counter loop visits more states than the cap: the run declines, it does not
	 *  answer from a truncated exploration. */
	@Test
	public void stateExplosionDeclines() {
		// LDA #0 / STA $10 / STA $11 ; loop: INC $10 / BNE loop / INC $11 / JMP loop
		put(0x8000, 0xa9, 0x00, 0x85, 0x10, 0x85, 0x11, 0xe6, 0x10, 0xd0, 0xfc, 0xe6, 0x11, 0x4c, 0x06,
			0x80);
		PartialInterpreter6502.Outcome out =
			PartialInterpreter6502.run(rom(), List.of(0x8000), 0x9000, 0xe2);
		assertTrue(out.declined());
		assertTrue(out.words().isEmpty());
	}

	/** A store into the ROM window is a mapper write the run does not model: the path ends. */
	@Test
	public void storeIntoRomWindowAbandonsThePath() {
		put(0x8000, 0xa9, 0x80, 0x85, 0xe2, 0xa9, 0x00, 0x85, 0xe3, 0x8d, 0x00, 0x80, 0x6c, 0xe2,
			0x00);
		PartialInterpreter6502.Outcome out =
			PartialInterpreter6502.run(rom(), List.of(0x8000), 0x800b, 0xe2);
		assertEquals(0, out.reached());
		assertTrue(out.words().isEmpty());
	}

	/** A branch on an unknown flag forks; both arms reach the jump with their own constant. */
	@Test
	public void unknownBranchForksBothArms() {
		// LDA $0300 / BEQ +4 / LDA #$a0 / BNE +2 / LDA #$b0 / STA $e3 ... via explicit stores
		put(0x8000, 0xad, 0x00, 0x03, 0xf0, 0x06, 0xa9, 0x12, 0x85, 0xe2, 0xd0, 0x04, 0xa9, 0x34,
			0x85, 0xe2, 0xa9, 0xa0, 0x85, 0xe3, 0x6c, 0xe2, 0x00);
		PartialInterpreter6502.Outcome out =
			PartialInterpreter6502.run(rom(), List.of(0x8000), 0x8013, 0xe2);
		assertFalse(out.declined());
		assertEquals(Set.of(0xa012, 0xa034), out.words());
	}

	/** ADC/SBC and the carry are modelled exactly when every input is known. */
	@Test
	public void arithmeticIsExactWhenKnown() {
		// CLC / LDA #$f0 / ADC #$20 / STA $e2 / LDA #$00 / ADC #$00 / STA $e3 (carry in)
		put(0x8000, 0x18, 0xa9, 0xf0, 0x69, 0x20, 0x85, 0xe2, 0xa9, 0x01, 0x69, 0x00, 0x85, 0xe3,
			0x6c, 0xe2, 0x00);
		PartialInterpreter6502.Outcome out =
			PartialInterpreter6502.run(rom(), List.of(0x8000), 0x800d, 0xe2);
		assertEquals(Set.of(0x0210), out.words());
	}
}
