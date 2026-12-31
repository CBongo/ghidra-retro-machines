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
package retromachines.dispatch;

import static org.junit.Assert.*;

import org.junit.Test;

import retromachines.dispatch.Formula.Op;

/** grm-m36q.2: what happens to the bits of a cell is said in words. */
public class ChangeTextTest {

	private static final Formula CELL = Formula.of(Op.CELL8, 0x10);
	private static final Formula OTHER = Formula.of(Op.CELL8, 0x20);
	private static final Formula ARG = Formula.of(Op.BYTE, 1);

	private static Formula n(int n) {
		return Formula.number(n);
	}

	private static Formula and(Formula x, int mask) {
		return Formula.of(Op.AND, x, n(mask));
	}

	private static Formula or(Formula x, Formula y) {
		return Formula.of(Op.OR, x, y);
	}

	private static void assertSays(String text, Formula value) {
		assertEquals(text, ChangeText.of("$10", CELL, value, false, Formula.PLAIN));
	}

	@Test
	public void constantBits() {
		assertSays("set bit 7 of $10", or(CELL, n(0x80)));
		assertSays("clear bits 4-7 of $10", and(CELL, 0x0f));
		assertSays("clear bit 5 of $10", Formula.of(Op.CLEAR, CELL, n(0x20)));
		assertSays("set bit 7 and clear bits 0-3 of $10", or(and(CELL, 0x70), n(0x80)));
		assertSays("bits 0-4 of $10 = 5", or(n(5), and(CELL, 0xe0)));
		assertSays("flip bits 0 and 7 of $10", Formula.of(Op.XOR, CELL, n(0x81)));
	}

	@Test
	public void bitsFromSomewhereElse() {
		assertSays("bits 0-4 of $10 = bits 0-4 of arg1", or(and(ARG, 0x1f), and(CELL, 0xe0)));
		assertSays("bits 5-7 of $10 = bits 0-2 of arg1",
			or(and(CELL, 0x1f), and(Formula.of(Op.SHL, ARG, n(5)), 0xe0)));
		assertSays("bits 0-3 of $10 = bits 4-7 of arg1",
			or(and(CELL, 0xf0), Formula.of(Op.SHR, ARG, n(4))));
		assertSays("bits 0-3 of $10 = bits 0-3 of arg1, and set bit 7", // attack rate of ADSR
			or(or(and(ARG, 0x0f), and(CELL, 0x70)), n(0x80)));
	}

	@Test
	public void whatIsNoFieldStaysAFormula() {
		assertSays("$10 |= $20", or(CELL, OTHER));
		assertSays("$10 &= ~$20", Formula.of(Op.CLEAR, CELL, OTHER));
		assertSays("$10 |= arg1 & 0x1f", or(CELL, and(ARG, 0x1f)));
		assertSays("$10 = arg1 & 0x7f", and(ARG, 0x7f));
		assertSays("$10 += 1", Formula.plus(CELL, 1));
	}

	/** The duty cycle in Mega Man 2: the operand can have the other bits set too. */
	@Test
	public void bitsThatCanBeSetFromBothSides() {
		assertSays("clear bits 6-7 of $10, then $10 |= arg1", or(ARG, and(CELL, 0x3f)));
	}

	/** The noise clock in Final Fantasy VI. */
	@Test
	public void theSameBitsInEveryBranch() {
		Formula test = Formula.of(Op.EQ, OTHER, n(0));
		assertSays("bits 0-4 of $10 = $20 == 0 ? (arg1 & 0x1f) : ($20 & 0x1f)",
			new Formula(Op.IF, test, or(and(ARG, 0x1f), and(CELL, 0xe0)),
				or(and(OTHER, 0x1f), and(CELL, 0xe0)), 0));
	}

	@Test
	public void twoWaysToTheSameValue() {
		Formula one = Formula.of(Op.LE, n(0x10), OTHER);
		Formula two = Formula.of(Op.EQ, OTHER, n(3));
		assertSays("$10 = arg1 if (0x10 <= $20 or $20 == 3)",
			new Formula(Op.IF, one, ARG, new Formula(Op.IF, two, ARG, CELL, 0), 0));
	}

	@Test
	public void theConditionComesLast() {
		Formula test = Formula.of(Op.EQ, and(Formula.of(Op.INDEX, 0), 0xf0), n(0));
		assertSays("$10 |= $20 if (X & 0xf0) == 0",
			new Formula(Op.IF, test, or(CELL, OTHER), CELL, 0));
		assertSays("set bit 0 of $10 if (X & 0xf0) != 0",
			new Formula(Op.IF, test, CELL, or(CELL, n(1)), 0));
		Formula choice = new Formula(Op.IF, test, ARG, OTHER, 0);
		assertSays("$10 = (X & 0xf0) == 0 ? arg1 : $20", choice);
		assertSays("$10 = ((X & 0xf0) == 0 ? arg1 : $20) if arg1 != 0",
			new Formula(Op.IF, Formula.of(Op.EQ, ARG, n(0)), CELL, choice, 0));
	}
}
