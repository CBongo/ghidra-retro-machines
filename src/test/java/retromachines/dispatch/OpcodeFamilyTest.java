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

import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.SortedMap;
import java.util.TreeMap;

import org.junit.Test;

import retromachines.dispatch.Formula.Op;
import retromachines.dispatch.OpcodeMeaning.Kind;
import retromachines.dispatch.OpcodeMeaning.Statement;

/** Families of opcodes, and the registers of a virtual machine (bead grm-m36q.25). */
public class OpcodeFamilyTest {

	private final SortedMap<Integer, OpcodeMeaning> opcodes = new TreeMap<>();

	@Test
	public void numbersInARowAreARange() {
		OpcodeFamily f = OpcodeFamily.of(List.of("acc = 8", "acc = 9", "acc = 0xa", "rhs = 0xb"));
		assertEquals("acc = N", f.text());
		assertEquals("`8` to `0xa`", f.values());
		assertEquals(3, f.size());
	}

	@Test
	public void variablesAreListedAndParametersAreAnotherFamily() {
		OpcodeFamily f = OpcodeFamily
				.of(List.of("push local_6", "push local_4", "push local_2", "push param1"));
		assertEquals("push N", f.text());
		assertEquals("`local_6` to `local_2`, every 2", f.values());
		assertEquals(3, f.size());
	}

	@Test
	public void cellsAndEqualTextsAreNoFamily() {
		assertNull(OpcodeFamily.of(List.of("$10 = 0", "$11 = 0", "$12 = 0")));
		assertNull(OpcodeFamily.of(List.of("$10 = 0", "$10 = 0", "$10 = 0")));
		assertNull(OpcodeFamily.of(List.of("$10 = 1", "$10 = 2")));
	}

	private static Formula cell(int n) {
		return Formula.of(Op.CELL16, n);
	}

	private static Formula at(int cell, int offset) {
		return Formula.of(Op.LOAD16, Formula.plus(cell(cell), offset));
	}

	private void set(Formula place, Formula value) {
		opcodes.put(opcodes.size(), new OpcodeMeaning(null,
			List.of(new Statement(Kind.SET, null, place, value, null, null)), List.of(),
			Map.of()));
	}

	private MachineRegisters registers() {
		return MachineRegisters
				.of(new OpcodeMeanings.Result(opcodes, Set.of(), cell(0x02), Set.of(), List.of(),
					null));
	}

	private void frameLoads() {
		for (int offset : new int[] { 0xfffc, 0xfffe, 0x0b, 0x0d }) {
			set(cell(0x08), at(0x04, offset));
		}
	}

	@Test
	public void aMachineHasItsRegisters() {
		frameLoads();
		for (Op op : List.of(Op.ADD, Op.SUB, Op.MUL, Op.AND, Op.EQ)) {
			set(cell(0x08), Formula.of(op, cell(0x08), cell(0x0c)));
		}
		MachineRegisters r = registers();
		assertEquals(new MachineRegisters(0x08, 0x0c, 0x04, 0x0b, 0x02), r);
		assertEquals("local_2", r.variable(0xfffe));
		assertEquals("param2", r.variable(0x0d));
		assertNull("the caller's registers are between", r.variable(4));
	}

	@Test
	public void aDriverThatChangesACellHasNone() {
		frameLoads();
		for (Op op : List.of(Op.ADD, Op.SUB, Op.AND, Op.OR, Op.XOR)) {
			set(cell(0x08), Formula.of(op, cell(0x08), Formula.of(Op.BYTE, 1)));
		}
		assertNull(registers());
	}
}
