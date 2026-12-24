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
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import java.math.BigInteger;

import org.junit.Before;
import org.junit.Test;

import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.task.TaskMonitor;

import retromachines.support.AbstractProgramTest;

/**
 * What C the TMS9900 language gives (bead grm-1.12.2, docs/ti994a-memory-map.md section 1). The
 * routines are those of the register-model prototype, tools/recon/ti99/regmodel/asm.py.
 */
public class Tms9900DecompileTest extends AbstractProgramTest {

	@Before
	public void setUp() throws Exception {
		builder = newBuilder("Test", Tms9900LanguageTest.LANGUAGE_ID);
		program = builder.getProgram();
		makeWritable(builder.createMemory("low", "0x2000", 0x2000));
		makeWritable(builder.createMemory("pad", "0x8300", 0x100));
		builder.createMemory("rom", "0xa000", 0x1000);
	}

	private void context(String name, long from, long to, int value) throws Exception {
		Register r = program.getLanguage().getRegister(name);
		inTx(program, name, () -> {
			program.getProgramContext().setValue(r, addr(from), addr(to),
				BigInteger.valueOf(value));
		});
	}

	private int contextAt(Instruction ins, String name) {
		BigInteger v = ins.getValue(program.getLanguage().getRegister(name), false);
		return v == null ? 0 : v.intValue();
	}

	private void function(long start, String bytes) throws Exception {
		put(start, bytes);
		builder.disassemble(hex(start), bytes.split(" ").length, true);
		inTx(program, "fn", () -> {
			new CreateFunctionCmd(addr(start)).applyTo(program);
		});
	}

	private String decompile(long start) {
		Function fn = program.getFunctionManager().getFunctionAt(addr(start));
		assertNotNull(fn);
		return decompile(program, fn);
	}

	static String decompile(Program program, Function fn) {
		DecompInterface ifc = new DecompInterface();
		ifc.setOptions(new DecompileOptions()); // reads read-only memory, as in the tool
		try {
			assertTrue(ifc.getLastMessage(), ifc.openProgram(program));
			DecompileResults r = ifc.decompileFunction(fn, 60, TaskMonitor.DUMMY);
			assertTrue(r.getErrorMessage(), r.decompileCompleted());
			String c = r.getDecompiledFunction().getC();
			if (System.getenv("GRM_PRINT_C") != null) {
				System.out.println("==== " + fn.getEntryPoint() + c);
			}
			assertFalse(c, c.contains("halt_baddata") || c.contains("UNRECOVERED"));
			return c;
		}
		finally {
			ifc.dispose();
		}
	}

	/** sum(R0 = bytes, R1 = count), a leaf that ends in B *R11. */
	private static final String SUM = "04 c3 d1 30 09 84 a0 c4 06 01 16 fb c0 03 04 5b";

	@Test
	public void leafRoutineHasParametersAndAResult() throws Exception {
		function(0xa000, SUM);
		String c = decompile(0xa000);
		assertTrue(c, c.contains("param_1") && c.contains("param_2"));
		assertTrue(c, c.contains("while") && c.contains("return "));
		assertFalse(c, c.contains("WP"));
	}

	@Test
	public void theExactModelShowsTheWorkspace() throws Exception {
		context("wsRam", 0xa000, 0xa0ff, 1);
		function(0xa000, SUM);
		String c = decompile(0xa000);
		assertTrue(c, c.contains("WP"));
		assertFalse(c, c.contains("in_R") || c.contains("param_"));
	}

	@Test
	public void returnThroughASavedLinkIsAReturn() throws Exception {
		function(0xa100, SUM);
		// MOV R11,R10 ; BL @>A100 ; SLA R0,1 ; B *R10
		function(0xa000, "c2 8b 06 a0 a1 00 0a 10 04 5a");
		String c = decompile(0xa000);
		assertTrue(c, c.contains("FUN_a100(") && c.contains("return "));
		assertFalse(c, c.contains("(*")); // not a call through R10
	}

	@Test
	public void jumpTableIsASwitch() throws Exception {
		// ANDI R1,3 ; SLA R1,1 ; MOV @>A040(R1),R2 ; B *R2, and four LI R0,n ; B *R11
		put(0xa040, "a0 0c a0 12 a0 18 a0 1e");
		for (int i = 0; i < 4; i++) {
			String at = hex(0xa00c + 6L * i);
			builder.setBytes(at, "02 00 00 0" + (i + 1) + " 04 5b");
			builder.disassemble(at, 6, true);
		}
		function(0xa000, "02 41 00 03 0a 11 c0 a1 a0 40 04 52");
		String c = decompile(0xa000);
		assertTrue(c, c.contains("switch(") && c.contains("case 3:"));
	}

	@Test
	public void signedAndUnsignedJumpsReadAsOneComparison() throws Exception {
		// C R0,R1 ; JLT +2 ; LI R0,1 ; B *R11 ; LI R0,2 ; B *R11, then the same with JLE
		function(0xa000, "80 40 11 03 02 00 00 01 04 5b 02 00 00 02 04 5b");
		String c = decompile(0xa000);
		assertTrue(c, c.contains("param_1 < param_2") || c.contains("param_2 <= param_1"));
		function(0xa100, "80 40 12 03 02 00 00 01 04 5b 02 00 00 02 04 5b");
		c = decompile(0xa100);
		assertTrue(c, c.contains("param_1 <= param_2") || c.contains("param_2 < param_1"));
		assertFalse(c, c.contains("&&") || c.contains("||"));
	}

	/** Context marks on one instruction make a constant address the register it really is. */
	@Test
	public void markedAliasIsTheRegister() throws Exception {
		String code = "d0 20 83 03 09 80 04 5b"; // MOVB @>8303,R0 ; SRL R0,8 ; B *R11
		function(0xa000, code);
		assertTrue(decompile(0xa000).contains("8303"));
		context("sal", 0xa100, 0xa101, 1);
		context("sab", 0xa100, 0xa101, 3); // byte 3 of the workspace: the low byte of R1
		function(0xa100, code);
		String c = decompile(0xa100);
		assertFalse(c, c.contains("8303"));
		Instruction next = instructionAt(addr(0xa104));
		assertEquals("the mark stays on its instruction", 0,
			contextAt(next, "sal"));
	}

	/** INC R0 ; LWPI >83E0 ; [LI R0,7 ; MOV R0,@>2200] ; LWPI >8300 ; A R2,R0 ; B *R11 */
	@Test
	public void secondWorkspaceKeepsTheFirstOnesRegisters() throws Exception {
		String code = "05 80 02 e0 83 e0 02 00 00 07 c8 00 22 00 02 e0 83 00 a0 02 04 5b";
		context("wsAlt", 0xa006, 0xa00d, 1);
		function(0xa000, code);
		assertEquals("LI R0,0x7", instructionAt(addr(0xa006)).toString());
		assertEquals("the second file ends where it was told to", 0,
			contextAt(instructionAt(addr(0xa00e)), "wsAlt"));
		String c = decompile(0xa000);
		assertTrue(c, c.contains("2200 = 7") && c.contains("return param_") && c.contains(" + 1"));
	}

	@Test
	public void cruAndContextSwitchAreCalls() throws Exception {
		builder.setBytes("0xa800", "83 20 a9 00");
		function(0xa900, "c0 5d 07 5d 03 80"); // MOV *R13,R1 ; ABS *R13 ; RTWP
		// LI R12,>1100 ; SBO 1 ; TB 2 ; JEQ +1 ; SBZ 1 ; BLWP @>A800 ; B *R11
		function(0xa000, "02 0c 11 00 1d 01 1f 02 13 01 1e 01 04 20 a8 00 04 5b");
		String c = decompile(0xa000);
		assertTrue(c, c.contains("writeCruBit(0x881,1)") && c.contains("readCruBit(0x882)"));
		assertTrue(c, c.contains("a802") || c.contains("a900"));
		decompile(0xa900);
	}

	/** The {@code page} bit ends the store with a call, and the reference gives its target. */
	@Test
	public void aStoreThatSwitchesThePageContinuesInTheOtherOne() throws Exception {
		builder.createMemory("cart", "0x6000", 0x2000);
		builder.createOverlayMemory("CART_PAGE_B1", "0x6000", 0x2000);
		Address other = program.getAddressFactory().getAddressSpace("CART_PAGE_B1").getAddress(0x6104);
		builder.setBytes(other.toString(), "02 00 12 34 04 5b"); // LI R0,>1234 ; B *R11
		builder.disassemble(other.toString(), 6, true);
		context("page", 0x6100, 0x6101, 1);
		put(0x6100, "04 e0 60 02 02 00 56 78 04 5b"); // CLR @>6002, then what page 0 has there
		builder.disassemble(hex(0x6100), 4, true);
		inTx(program, "flow", () -> {
			var refs = program.getReferenceManager();
			refs.setPrimary(refs.addMemoryReference(addr(0x6100), other,
				RefType.CALL_OVERRIDE_UNCONDITIONAL, SourceType.ANALYSIS, Reference.MNEMONIC), true);
			new CreateFunctionCmd(other).applyTo(program);
			new CreateFunctionCmd(addr(0x6100)).applyTo(program);
		});
		assertNull(program.getListing().getInstructionAt(addr(0x6100)).getFallThrough());
		String c = decompile(0x6100);
		assertTrue(c, c.contains("CART_PAGE_B1__6104()"));
		assertFalse(c, c.contains("0x5678"));
	}
}
