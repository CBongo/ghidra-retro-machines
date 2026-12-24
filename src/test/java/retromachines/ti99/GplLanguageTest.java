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
import static org.junit.Assert.assertTrue;

import java.util.Set;
import java.util.TreeSet;

import org.junit.Before;
import org.junit.Test;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.util.task.TaskMonitor;

import retromachines.support.AbstractProgramTest;

/**
 * Decoding, flow and C of the GPL language (bead grm-1.12.6). The formats are those of the
 * interpreter in the console ROM; tools/recon/ti99/gpl_walk.py is a second decoder of them.
 */
public class GplLanguageTest extends AbstractProgramTest {

	static final String LANGUAGE_ID = "GPL:BE:16:retro";

	@Before
	public void setUp() throws Exception {
		builder = newBuilder("Test", LANGUAGE_ID);
		builder.createMemory("grom", "0x6000", 0x2000);
		program = builder.getProgram();
		inTx(program, "ram", () -> {
			for (String space : new String[] { "cpu", "vram" }) {
				program.getMemory().createUninitializedBlock(space,
					program.getAddressFactory().getAddressSpace(space).getAddress(0), 0xffff, false)
						.setWrite(true);
			}
		});
	}

	private Instruction decode(String bytes) throws Exception {
		builder.clearCodeUnits("0x6000", "0x60ff", true);
		put(0x6000, bytes);
		builder.disassemble("0x6000", 1, false);
		return program.getListing().getInstructionAt(addr("0x6000"));
	}

	private void check(String bytes, String text) throws Exception {
		Instruction ins = decode(bytes);
		assertEquals(text, ins.toString());
		assertEquals(text, bytes.split(" ").length, ins.getLength());
	}

	private String decompile(long start) {
		inTx(program, "fn", () -> {
			new CreateFunctionCmd(addr(hex(start))).applyTo(program);
		});
		Function fn = program.getFunctionManager().getFunctionAt(addr(hex(start)));
		return Tms9900DecompileTest.decompile(program, fn);
	}

	/** The dispatch tables of the console ROM: >14->1F, >98->9F, >F0->F3 and >FC->FF run nothing. */
	@Test
	public void everyOpcodeOfTheInterpreterDecodesAndNoOther() throws Exception {
		Set<String> wrong = new TreeSet<>();
		for (int op = 0; op < 256; op++) {
			boolean valid = !((op >= 0x14 && op < 0x20) || (op >= 0x98 && op < 0xa0) ||
				(op >= 0xf0 && op < 0xf4) || op >= 0xfc);
			if ((decode(String.format("%02x 00 00 00 00 00 00 00 00", op)) != null) != valid) {
				wrong.add(String.format("%02x", op));
			}
		}
		assertEquals(Set.of(), wrong);
	}

	@Test
	public void operands() throws Exception {
		check("bc 21 05", "ST @0x8321,@0x8305");
		check("be 21 05", "ST @0x8321,0x5");
		check("bf 4a 09 00", "DST @0x834a,0x900");
		check("86 a3 80", "CLR V@0x0380");
		check("86 8c d0", "CLR @0x8fd0");
		check("86 8f 1d 00", "CLR @0xa000");
		check("86 af 20 00", "CLR V@0x2000");
		check("86 90 21", "CLR *@0x8321");
		check("86 90 7c", "CLR *@0x837c");
		check("86 b0 21", "CLR V*@0x8321");
		check("86 c0 21 05", "CLR @0x8321(@0x8305)");
		check("86 e3 80 05", "CLR V@0x380(@0x8305)");
		check("86 d0 21 05", "CLR *@0x8321(@0x8305)");
		check("86 f0 21 05", "CLR V*@0x8321(@0x8305)");
	}

	@Test
	public void moves() throws Exception {
		check("31 00 08 a3 80 61 00", "MOVE 0x8,G@0x6100,V@0x380");
		check("35 00 08 a3 80 21", "MOVE 0x8,@0x8321,V@0x380");
		check("34 04 21 a3 80", "MOVE @0x8304,V@0x380,@0x8321");
		check("39 00 07 01 61 00", "MOVE 0x7,G@0x6100,#0x1");
		check("33 00 08 21 61 00 05", "MOVE 0x8,G@0x6100(@0x8305),@0x8321");
		check("2d 00 08 61 00 05 21", "MOVE 0x8,@0x8321,G@0x6100(@0x8305)");
	}

	@Test
	public void flow() throws Exception {
		Instruction br = decode("5f fe");
		assertEquals("BR", br.getMnemonicString());
		assertEquals(addr("0x7ffe"), br.getFlows()[0]);
		assertEquals(addr("0x6002"), br.getFallThrough());
		assertEquals(addr("0x6123"), decode("61 23").getFlows()[0]);
		assertTrue(decode("06 00 16").getFlowType().isCall());
		assertNull(decode("05 60 40").getFallThrough());
		assertTrue(decode("00").getFlowType().isTerminal());
	}

	/** BR and BS clear the condition, so a BR after one always jumps. */
	@Test
	public void aBranchAfterABranchIsUnconditional() throws Exception {
		builder.setBytes("0x6000", "61 00 41 10 ff");
		inTx(program, "flow", () -> {
			new DisassembleCommand(addr("0x6000"), null, true).applyTo(program);
		});
		assertEquals(addr("0x6002"), instructionAt("0x6000").getFallThrough());
		assertNull(instructionAt("0x6002").getFallThrough());
		assertEquals(addr("0x6110"), instructionAt("0x6002").getFlows()[0]);
	}

	/** Text is skipped, a loop's FEND goes back, and the last FEND ends the sub-language. */
	@Test
	public void fmt() throws Exception {
		builder.setBytes("0x6000", "08 fe 03 01 41 42 c1 42 2a 80 fb 60 07 e1 21 fc 60 fd 22 fb 86 21 00");
		inTx(program, "flow", () -> {
			new DisassembleCommand(addr("0x6000"), null, true).applyTo(program);
		});
		assertEquals("ROW 0x3", instructionAt("0x6001").toString());
		Instruction text = instructionAt("0x6003");
		assertEquals("HTEXT 0x2,0x6006", text.toString());
		assertNull(text.getFallThrough());
		assertNull(program.getListing().getInstructionAt(addr("0x6004")));
		assertEquals("FOR 0x2", instructionAt("0x6006").toString());
		assertEquals("HCHAR 0x3,0x2a", instructionAt("0x6007").toString());
		assertEquals("COLADD 0x1", instructionAt("0x6009").toString());
		assertEquals(addr("0x6007"), instructionAt("0x600a").getFlows()[0]);
		assertEquals("HSTR 0x2,@0x8321", instructionAt("0x600d").toString());
		assertEquals("BIAS 0x60", instructionAt("0x600f").toString());
		assertEquals("BIAS @0x8322", instructionAt("0x6011").toString());
		assertEquals("FEND", instructionAt("0x6013").toString());
		assertEquals("CLR @0x8321", instructionAt("0x6014").toString());
	}

	/** CALL, CASE, MOVE, XML and a condition in one routine: the acceptance case of the bead. */
	@Test
	public void decompilesWithItsCallsAndCases() throws Exception {
		put(0x6040, "8e 21 01"); // CZ @>8321, RTNC
		put(0x6000, "06 60 40 60 20 31 00 08 a3 80 61 00 0f f0 " + // CALL, BS, MOVE, XML
			"8a 20 40 16 40 1a 40 1e " + // CASE @>8320, three BRs
			"be 22 01 00 be 22 02 00 90 22 00"); // three ends
		builder.disassemble("0x6040", 1, true);
		builder.disassemble("0x6000", 1, true);
		inTx(program, "fn", () -> {
			new CreateFunctionCmd(addr("0x6040")).applyTo(program);
			new CreateFunctionCmd(addr("0x6000")).applyTo(program);
			new GplCaseAnalyzer().added(program, program.getMemory(), TaskMonitor.DUMMY,
				new MessageLog());
		});
		assertEquals(3, instructionAt("0x600e").getReferencesFrom().length -
			instructionAt("0x600e").getOperandReferences(0).length);
		String c = decompile(0x6000);
		assertTrue(c, c.contains("FUN_grom_6040()") || c.contains("FUN_6040()"));
		assertTrue(c, c.contains("move("));
		assertTrue(c, c.contains("inGrom(0x6100)"));
		assertTrue(c, c.contains("xml(0xf0)"));
		assertTrue(c, c.contains("switch("));
		assertTrue(c, c.contains("case 2:"));
	}

	@Test
	public void arithmeticAndTheStacks() throws Exception {
		put(0x6000, "a4 21 22 d2 21 05 40 0a 8c 21 bc 23 90 7c a8 21 22 ae 24 03 00");
		builder.disassemble("0x6000", 1, true);
		String c = decompile(0x6000);
		assertTrue(c, c.contains("DAT_cpu_8321 = DAT_cpu_8321 - DAT_cpu_8322;"));
		assertTrue("CGE takes the top bit as a sign", c.contains("4 < (unkint1)DAT_cpu_8321"));
		assertTrue("PUSH", c.contains("Cpu8372 = Cpu8372 + 1;"));
		assertTrue("a pop", c.contains("Cpu8372 = Cpu8372 - 1;"));
		assertTrue(c, c.contains("/ 3") && c.contains("% 3"));
	}
}
