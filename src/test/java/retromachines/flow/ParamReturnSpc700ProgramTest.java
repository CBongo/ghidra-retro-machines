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
package retromachines.flow;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import java.util.List;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.task.TaskMonitor;

import retromachines.support.AbstractProgramTest;
/**
 * Bead grm-etbh.4 (stage E4): {@link ParamReturnAnalyzer} on the SPC700, whose flags are separate
 * registers and whose word operations use A and Y together as {@code YA}.
 */
public class ParamReturnSpc700ProgramTest extends AbstractProgramTest {

	@Before
	public void setUp() throws Exception {
		builder = newBuilder("Test", "SPC700:LE:16:retro");
		MemoryBlock ram = builder.createMemory(".ram", "0x0", 0x2000);
		program = builder.getProgram();
		makeWritable(ram);
	}

	@After
	public void dispose() {
		if (builder != null) {
			builder.dispose();
			builder = null;
		}
	}

	private Function fn(String addr, String hex) throws Exception {
		int len = hex.replace(" ", "").length() / 2;
		builder.setBytes(addr, hex, false);
		builder.disassemble(addr, len, false);
		Function[] out = new Function[1];
		inTx(program, "create function", () -> {
			try {
				Address a = builder.addr(addr);
				out[0] = program.getFunctionManager().createFunction(null, a,
					new AddressSet(a, a.add(len - 1)), SourceType.DEFAULT);
			}
			catch (Exception e) {
				throw new AssertionError(e);
			}
		});
		return out[0];
	}

	private int run() {
		int[] n = new int[1];
		inTx(program, "param return", () -> {
			try {
				n[0] = ParamReturnAnalyzer.apply(program, ParamReturnEvidence.analyze(program),
					ParamReturnAnalyzer.DEFAULT_ZP_CALLERS, TaskMonitor.DUMMY);
			}
			catch (Exception e) {
				throw new AssertionError(e);
			}
		});
		return n[0];
	}

	private String plate(Function f) {
		return program.getListing().getComment(CommentType.PLATE, f.getEntryPoint());
	}

	@Test
	public void gateAcceptsTheSpc700() {
		assertTrue(new ParamReturnAnalyzer().canAnalyze(program));
	}

	@Test
	public void aInputIsCommittedUnderTheDefaultConvention() throws Exception {
		Function f = fn("0x800", "c5 00 03 6f"); // MOV !$0300,A / RET
		assertEquals(1, run());
		assertEquals(List.of("A"), ParamReturnAnalyzer.parameterRegisters(f));
		assertEquals(1, f.getParameter(0).getLength());
		assertEquals("__asm", f.getCallingConventionName());
	}

	@Test
	public void wordStoreOfYaTakesAAndY() throws Exception {
		Function f = fn("0x800", "da 10 6f"); // MOVW $10,YA / RET
		assertEquals(1, run());
		assertEquals(List.of("A", "Y"), ParamReturnAnalyzer.parameterRegisters(f));
	}

	@Test
	public void savedAndRestoredRegisterIsNeitherInputNorReturn() throws Exception {
		Function f = fn("0x800", "2d e8 05 c5 00 03 ae 6f"); // PUSH A / MOV A,#5 / MOV !$0300,A / POP A / RET
		fn("0x900", "3f 00 08 c5 01 03 6f"); // CALL / MOV !$0301,A / RET
		run();
		assertEquals(List.of(), ParamReturnAnalyzer.parameterRegisters(f));
		assertNull(f.getReturn().getRegister());
	}

	@Test
	public void carryReturnReadByABranchIsABool() throws Exception {
		Function f = fn("0x800", "60 6f"); // CLRC / RET
		fn("0x900", "3f 00 08 b0 00 6f"); // CALL / BCS +0 / RET
		run();
		assertEquals("CF", f.getReturn().getRegister().getName());
		assertEquals("bool", f.getReturnType().getName());
	}

	@Test
	public void valueWinsOverCarryWhichIsNamedInTheComment() throws Exception {
		Function f = fn("0x800", "e8 05 60 6f"); // MOV A,#5 / CLRC / RET
		fn("0x900", "3f 00 08 c5 00 03 b0 00 6f"); // CALL / MOV !$0300,A / BCS +0 / RET
		run();
		assertEquals("A", f.getReturn().getRegister().getName());
		assertTrue(plate(f), plate(f).contains("Carry status on return: always clear"));
	}

	private void assertReturn(Function f, String register, int size) {
		assertEquals(register, f.getReturn().getRegister().getName());
		assertEquals(size, f.getReturn().getLength());
	}

	@Test
	public void wordWrittenByTheCalleeReturnsYa() throws Exception {
		Function f = fn("0x800", "ba 10 6f"); // MOVW YA,$10 / RET
		fn("0x900", "3f 00 08 c5 00 03 cc 01 03 6f"); // CALL / MOV !$0300,A / MOV !$0301,Y / RET
		run();
		assertReturn(f, "YA", 2);
		assertNull(plate(f)); // no "Also returns Y"
	}

	@Test
	public void wordReadByTheCallerReturnsYa() throws Exception {
		Function f = fn("0x800", "e8 05 8d 06 6f"); // MOV A,#5 / MOV Y,#6 / RET
		fn("0x900", "3f 00 08 da 10 6f"); // CALL / MOVW $10,YA / RET
		run();
		assertReturn(f, "YA", 2);
	}

	@Test
	public void yaIsInheritedThroughATailJump() throws Exception {
		fn("0x800", "ba 10 6f"); // MOVW YA,$10 / RET
		Function f = fn("0x880", "5f 00 08"); // JMP $0800
		fn("0x900", "3f 80 08 c5 00 03 cc 01 03 6f"); // CALL $0880 / MOV !$0300,A / MOV !$0301,Y / RET
		run();
		assertReturn(f, "YA", 2);
	}

	@Test
	public void separateBytesStayAWithYInTheComment() throws Exception {
		Function f = fn("0x800", "e8 05 8d 06 6f"); // MOV A,#5 / MOV Y,#6 / RET
		fn("0x900", "3f 00 08 c5 00 03 cc 01 03 6f"); // CALL / MOV !$0300,A / MOV !$0301,Y / RET
		run();
		assertReturn(f, "A", 1);
		assertTrue(plate(f), plate(f).contains("Also returns Y"));
	}

	@Test
	public void onlyTheHalfCallersReadIsReturned() throws Exception {
		Function f = fn("0x800", "ba 10 6f"); // MOVW YA,$10 / RET
		fn("0x900", "3f 00 08 cc 01 03 6f"); // CALL / MOV !$0301,Y / RET
		run();
		assertReturn(f, "Y", 1);
	}

	@Test
	public void absoluteIoReadIsNotAZeroPageInput() throws Exception {
		Function f = fn("0x800", "e5 f4 00 c5 00 03 c9 01 03 6f"); // MOV A,!$00F4 / MOV !$0300,A / MOV !$0301,X / RET
		fn("0x900", "e8 01 c5 f4 00 3f 00 08 6f"); // MOV A,#1 / MOV !$00F4,A / CALL / RET
		assertNotNull(f);
		run();
		assertEquals(List.of("X"), ParamReturnAnalyzer.parameterRegisters(f));
		assertTrue(f.getTags().stream()
			.noneMatch(t -> t.getName().startsWith(ParamReturnAnalyzer.ZP_TAG_PREFIX)));
	}

	private boolean hasCell(Function f, String cell) {
		return f.getTags().stream()
				.anyMatch(t -> t.getName().equals(ParamReturnAnalyzer.ZP_TAG_PREFIX + cell));
	}

	@Test
	public void directPageInputIsNamedWhilePIsClear() throws Exception {
		Function f = fn("0x800", "e4 10 c5 00 03 6f"); // MOV A,$10 / MOV !$0300,A / RET
		fn("0x900", "c4 10 3f 00 08 6f"); // MOV $10,A / CALL / RET
		run();
		assertTrue(hasCell(f, "$10"));
	}

	@Test
	public void bodyThatSetsPNamesNoCell() throws Exception {
		Function f = fn("0x800", "40 e4 10 20 c5 00 03 6f"); // SETP / MOV A,$10 / CLRP / MOV !$0300,A / RET
		fn("0x900", "c4 10 3f 00 08 6f"); // MOV $10,A / CALL / RET
		run();
		assertTrue(f.getTags().stream()
				.noneMatch(t -> t.getName().startsWith(ParamReturnAnalyzer.ZP_TAG_PREFIX)));
	}
}
