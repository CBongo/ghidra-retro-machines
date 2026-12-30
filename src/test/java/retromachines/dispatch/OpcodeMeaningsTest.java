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

import org.junit.BeforeClass;
import org.junit.Test;

import ghidra.program.database.ProgramBuilder;
import ghidra.program.model.listing.Program;
import ghidra.util.task.TaskMonitor;

import retromachines.dispatch.InterpreterDetector.Interpreter;
import retromachines.support.AbstractBundledLanguageTest;

/** grm-m36q.4: {@link OpcodeMeanings} over a made-up interpreter with one opcode of each shape. */
public class OpcodeMeaningsTest extends AbstractBundledLanguageTest {

	private static final String LOOP = " 4c 00 80";
	/** Steps the stream pointer in $06 over one operand. */
	private static final String STEP = " e6 06 d0 02 e6 07" + LOOP;

	private static final int ADD = 0;
	private static final int GOTO = 1;
	private static final int REPEAT = 2;
	private static final int START = 3;
	private static final int END = 4;
	private static final int CALL = 5;
	private static final int RETURN = 6;
	private static final int LEAVE = 7;
	private static final int MIXED = 8;
	private static final int SPECIAL = 9;

	private static OpcodeMeanings.Result result;
	private static CellNames names;

	private Program machine() throws Exception {
		ProgramBuilder builder = newBuilder("Test", "6502:LE:16:nmos");
		uninitializedRam(builder, ".ram", "0x0", 0x800);
		builder.createMemory(".text", "0x8000", 0x1000);
		builder.setBytes("0x8000",
			"a0 00 b1 06 e6 06 d0 02 e6 07 aa bd 00 82 85 00 bd 00 83 85 01 6c 00 00", true);
		builder.setBytes("0x8200", "00 20 40 80 c0 00 40 60 80 a0", false);
		builder.setBytes("0x8300", "84 84 84 84 84 85 85 85 85 85", false);
		String[] handlers = {
			"8400", "18 b1 06 65 10 85 10" + STEP,
			"8420", "b1 06 aa c8 b1 06 86 06 85 07" + LOOP,
			// a counter in $20 that ends at the count; 0 always goes back
			"8440", "b1 06 f0 06 c5 20 f0 10 e6 20 c8 b1 06 aa c8 b1 06 86 06 85 07" + LOOP +
				" a9 00 85 20 18 a5 06 69 03 85 06 90 02 e6 07" + LOOP,
			// four slots: the count at $40, the position at $48 and $50, the next slot in $30
			"8480", "a6 30 b1 06 95 40 e6 06 d0 02 e6 07 a5 06 95 48 a5 07 95 50 e8 8a 29 03" +
				" 85 30" + LOOP,
			"84c0", "a5 30 38 e9 01 29 03 aa d6 40 f0 0b b5 48 85 06 b5 50 85 07" + LOOP +
				" 86 30" + LOOP,
			"8500", "b1 06 48 c8 b1 06 48 18 a5 06 69 02 85 58 a5 07 69 00 85 59 68 85 07 68" +
				" 85 06" + LOOP,
			"8540", "a5 58 85 06 a5 59 85 07" + LOOP,
			"8560", "60",
			"8580", "a5 11 49 5a 0a 65 11 2a 85 11" + LOOP,
			"85a0", "b1 06 49 37 d0 02 85 12" + STEP };
		for (int k = 0; k < handlers.length; k += 2) {
			builder.setBytes("0x" + handlers[k], handlers[k + 1], true);
		}
		return builder.getProgram();
	}

	private OpcodeMeaning meaning(int opcode) throws Exception {
		if (result == null) {
			Program program = machine();
			List<Interpreter> found = InterpreterDetector.find(program, TaskMonitor.DUMMY);
			assertEquals(1, found.size());
			result = OpcodeMeanings.of(program, found.get(0), TaskMonitor.DUMMY);
			names = new CellNames(program, result.words());
		}
		return result.opcodes().get(opcode);
	}

	private void assertDoes(int opcode, String verb, String text) throws Exception {
		OpcodeMeaning m = meaning(opcode);
		assertEquals(text, m.text(names));
		assertEquals(verb, m.verb());
		assertEquals("", m.gapText());
	}

	@BeforeClass
	public static void forget() {
		result = null;
	}

	@Test
	public void arithmeticOnACell() throws Exception {
		assertDoes(ADD, "add", "$10 += arg1");
	}

	@Test
	public void aGotoNamesItsOperandWord() throws Exception {
		assertDoes(GOTO, "goto", "goto arg1_2");
	}

	@Test
	public void aRepeatSaysCountZeroAndNesting() throws Exception {
		OpcodeMeaning m = meaning(REPEAT);
		assertEquals("repeat", m.verb());
		assertTrue(m.text(names), m.text(names).startsWith("repeat from arg2_3, arg1 + 1 times " +
			"(for ever when arg1 is 0), cannot be nested; "));
	}

	@Test
	public void aCommandHasItsOwnNumbersFilledIn() throws Exception {
		OpcodeMeaning m = meaning(REPEAT);
		assertEquals("repeat, 4 times", m.text(names, new int[] { REPEAT, 3, 0, 0x90 }));
		assertEquals("repeat, for ever", m.text(names, new int[] { REPEAT, 0, 0, 0x90 }));
		assertEquals("$10 += 5", meaning(ADD).text(names, new int[] { ADD, 5 }));
		assertEquals("", meaning(GOTO).text(names, new int[] { GOTO, 0, 0x90 }));
	}

	@Test
	public void aStartAndAnEndMakeARepeatWithSlots() throws Exception {
		OpcodeMeaning m = meaning(START);
		assertEquals("repeat", m.verb());
		assertTrue(m.text(names), m.text(names).startsWith(
			"repeat, arg1 times (256 times when arg1 is 0), can be nested 4 deep"));
		assertEquals("repeat_end", meaning(END).verb());
	}

	@Test
	public void aCallAndItsReturn() throws Exception {
		OpcodeMeaning m = meaning(CALL);
		assertEquals("call", m.verb());
		assertTrue(m.text(names),
			m.text(names).startsWith("call the stream at arg1_2, cannot be nested"));
		assertEquals("return", meaning(RETURN).verb());
	}

	@Test
	public void leavingTheInterpreter() throws Exception {
		assertDoes(LEAVE, "yield", "return to the interpreter's caller");
	}

	/** Only one value of the operand does anything, and no comparison gives it away. */
	@Test
	public void oneSpecialValueIsFound() throws Exception {
		OpcodeMeaning m = meaning(SPECIAL);
		assertEquals(m.gapText(), "$12 = arg1 != 0x37 ? $12 : 0", m.text(names));
	}

	@Test
	public void whatHasNoFormulaIsSaidToBeMissing() throws Exception {
		OpcodeMeaning m = meaning(MIXED);
		assertNull(m.verb());
		assertEquals("changes $11 in a way not worked out", m.gapText());
		assertEquals("", m.text(names));
	}
}
