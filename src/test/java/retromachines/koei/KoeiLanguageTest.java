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
package retromachines.koei;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import java.util.TreeSet;

import org.junit.Before;
import org.junit.Test;

import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.util.task.TaskMonitor;

import retromachines.support.AbstractProgramTest;

/** Decoding and C of the bytecode of Koei's NES games (bead grm-m36q.27). */
public class KoeiLanguageTest extends AbstractProgramTest {

	@Before
	public void setUp() throws Exception {
		builder = newBuilder("Test", "KoeiVM:LE:16:default");
		builder.createMemory("FIXED", "0xc000", 0x4000);
		program = builder.getProgram();
		inTx(program, "ram", () -> program.getMemory()
				.createUninitializedBlock("RAM", addr("0x6000"), 0x2000, false)
				.setWrite(true));
	}

	/** {@return the C of a function, which must be complete} */
	static String decompile(Program program, Function f) {
		DecompInterface ifc = new DecompInterface();
		ifc.setOptions(new DecompileOptions());
		try {
			assertTrue(ifc.getLastMessage(), ifc.openProgram(program));
			DecompileResults r = ifc.decompileFunction(f, 60, TaskMonitor.DUMMY);
			assertTrue(r.getErrorMessage(), r.decompileCompleted());
			String c = r.getDecompiledFunction().getC();
			assertFalse(c, c.contains("halt_baddata"));
			return c;
		}
		finally {
			ifc.dispose();
		}
	}

	private Instruction decode(String bytes) throws Exception {
		builder.clearCodeUnits("0xc000", "0xc0ff", true);
		put(0xc000, bytes);
		builder.disassemble("0xc000", 1, false);
		return program.getListing().getInstructionAt(addr("0xc000"));
	}

	private String decompile(String bytes) throws Exception {
		put(0xc000, bytes);
		builder.disassemble("0xc000", 1, true);
		inTx(program, "fn", () -> new CreateFunctionCmd(addr("0xc000")).applyTo(program));
		Function f = program.getFunctionManager().getFunctionAt(addr("0xc000"));
		return decompile(program, f);
	}

	/** {@link KoeiRom} has the lengths of its own, so the two check each other. */
	@Test
	public void theLanguageAndTheWalkAgreeOnEveryOpcode() throws Exception {
		TreeSet<String> wrong = new TreeSet<>();
		for (int op = 0; op < 0x130; op++) {
			// after FF comes page B7
			int[] bytes = new int[12];
			bytes[0] = op < 0x100 ? op : KoeiRom.LONG;
			bytes[1] = op < 0x100 ? 0 : op - 0x100;
			StringBuilder text = new StringBuilder();
			for (int b : bytes) {
				text.append(String.format("%02x ", b));
			}
			Instruction i = decode(text.toString().trim());
			int walked = KoeiRom.lengthOf(n -> n < bytes.length ? bytes[n] : -1);
			if (op == KoeiRom.SWITCH_VALUE) {
				walked -= 2; // the default is an instruction of its own
			}
			if ((i == null ? 0 : i.getLength()) != walked) {
				wrong.add(String.format("%x: %s, walked %d", op, i, walked));
			}
		}
		assertEquals(new TreeSet<>(), wrong);
	}

	@Test
	public void theStartOfARoutineIsNotAStore() throws Exception {
		assertEquals("ENTER -0x8", decode("20 d1 e4 f8 ff").toString());
		assertEquals("ENTER -0x8", decode("20 85 ef f8 ff").toString());
		assertEquals("ST (FP-0x18),acc", decode("20 d1 e5 f8 ff").toString());
	}

	/** Parameters, a variable, a call that the caller cleans up after, and the result. */
	@Test
	public void aRoutineHasParametersAndAResult() throws Exception {
		put(0xc100, "20 d1 e4 00 00 0c 1d b5 cf"); // return param1 * param2
		builder.disassemble("0xc100", 1, true);
		inTx(program, "fn", () -> new CreateFunctionCmd(addr("0xc100")).applyTo(program));
		decompile("20 d1 e4 fe ff 0c 2b 63 3b e9 00 c1 04 72 a8 00 60 cf");
		String callee = decompile(program,
			program.getFunctionManager().getFunctionAt(addr("0xc100")));
		assertTrue(callee, callee.contains("return param_1 * param_2;"));
		String c = decompile(program,
			program.getFunctionManager().getFunctionAt(addr("0xc000")));
		assertTrue(c, c.contains("FUN_c100(param_1,3);"));
		assertTrue(c, c.contains("Ram6000 = Var1 + 2;"));
	}

	@Test
	public void aSwitchByValueIsAChainOfTests() throws Exception {
		String c = decompile("20 d1 e4 00 00 0c d9 02 00 05 00 14 c0 09 00 17 c0 1a c0 cf " +
			"41 cf 00 42 cf 00 43 cf");
		assertEquals("CASE 0x5,0xc014", instructionAt("0xc009").toString());
		assertEquals("CASE 0x9,0xc017", instructionAt("0xc00d").toString());
		assertEquals("DEFAULT 0xc01a", instructionAt("0xc011").toString());
		assertNull(instructionAt("0xc011").getFallThrough());
		assertTrue(c, c.contains("param_1 == 5") || c.contains("param_1 != 5"));
		assertTrue(c, c.contains("return 3;"));
	}

	@Test
	public void longsAreOneValue() throws Exception {
		String c = decompile("20 d1 e4 00 00 b7 0c 0b 00 b7 19 10 27 00 00 b7 2e cf");
		assertTrue(c, c.contains("return param_1 / 10000;"));
		assertTrue(c, c.contains("uint4 param_1"));
	}
}
