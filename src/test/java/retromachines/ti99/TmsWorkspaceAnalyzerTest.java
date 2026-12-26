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
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.data.Pointer;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.symbol.Namespace;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.task.TaskMonitor;

import retromachines.support.AbstractProgramTest;

/** {@link TmsWorkspaceAnalyzer} (bead grm-1.12.11): WP, the marks it sets, and the C they give. */
public class TmsWorkspaceAnalyzerTest extends AbstractProgramTest {

	@Before
	public void setUp() throws Exception {
		builder = newBuilder("Test", Tms9900LanguageTest.LANGUAGE_ID);
		program = builder.getProgram();
		makeWritable(builder.createUninitializedMemory("low", "0x2000", 0x2000));
		makeWritable(builder.createUninitializedMemory("pad", "0x8300", 0x100));
		setWritable(builder.createMemory("rom", "0x6000", 0x1000), false);
	}

	private void function(long start, String bytes) throws Exception {
		put(start, bytes);
		builder.disassemble(hex(start), bytes.split(" ").length, true);
		inTx(program, "fn", () -> {
			new CreateFunctionCmd(addr(start)).applyTo(program);
		});
	}

	private void entry(long start) throws Exception {
		inTx(program, "entry", () -> {
			program.getSymbolTable().addExternalEntryPoint(addr(start));
		});
	}

	private void analyze() throws Exception {
		TmsWorkspaceAnalyzer a = new TmsWorkspaceAnalyzer();
		inTx(program, "analyze", () -> {
			a.added(program, program.getMemory(), TaskMonitor.DUMMY, new MessageLog());
		});
	}

	private Function fn(long at) {
		Function f = program.getFunctionManager().getFunctionAt(addr(at));
		assertNotNull(hex(at), f);
		return f;
	}

	private String c(long at) {
		return Tms9900DecompileTest.decompile(program, fn(at));
	}

	private int context(long at, String field) {
		BigInteger v = instructionAt(addr(at)).getValue(program.getRegister(field), false);
		return v == null ? 0 : v.intValue();
	}

	private Integer wp(long entry) {
		BigInteger v =
			program.getProgramContext().getValue(program.getRegister("WP"), addr(entry), false);
		return v == null ? null : v.intValue();
	}

	/** LWPI >8300 / BL @>6100 / JMP $ and a routine that reads R1 by its address. */
	@Test
	public void aRegisterReachedByItsAddress() throws Exception {
		function(0x6100, "c0 20 83 02 a0 01 04 5b"); // MOV @>8302,R0 ; A R1,R0 ; B *R11
		function(0x6000, "02 e0 83 00 06 a0 61 00 10 ff");
		entry(0x6000);
		assertTrue(c(0x6100).contains("8302"));
		analyze();
		assertEquals(0x83E0, wp(0x6000).intValue());
		assertEquals(0x8300, wp(0x6100).intValue());
		assertEquals(1, context(0x6100, "sal"));
		assertEquals(2, context(0x6100, "sab"));
		assertEquals("only that instruction", 0, context(0x6104, "sal"));
		String c = c(0x6100);
		assertFalse(c, c.contains("8302"));
		assertTrue(c, c.contains("param_1 * 2") || c.contains("param_1 + param_1"));
		Reference[] refs = instructionAt(addr(0x6100)).getReferencesFrom();
		assertEquals("the address keeps its cross-reference", 1, refs.length);
		assertEquals(addr(0x8302), refs[0].getToAddress());
		assertTrue(refs[0].getReferenceType().isRead());
	}

	/**
	 * Parsec's shape: >6100 may set the workspace that it was entered with, and then calls >6140,
	 * which its caller calls as well. WP is >8300 all the way.
	 */
	@Test
	public void settingTheSameWorkspaceAgain() throws Exception {
		function(0x6140, "c0 20 83 02 04 5b");
		// MOV R11,R10 ; MOV R0,R0 ; JEQ +2 ; LWPI >8300 ; BL @>6140 ; B *R10
		function(0x6100, "c2 8b c0 00 13 02 02 e0 83 00 06 a0 61 40 04 5a");
		function(0x6000, "02 e0 83 00 06 a0 61 00 06 a0 61 40 10 ff");
		entry(0x6000);
		analyze();
		assertEquals(0x8300, wp(0x6100).intValue());
		assertEquals(0x8300, wp(0x6140).intValue());
		assertEquals(0, context(0x610a, "wsAlt"));
	}

	/** >6100 either returns or goes back to the GPL interpreter for good. WP after the call is >8300. */
	@Test
	public void leavingForTheConsoleIsNoReturn() throws Exception {
		function(0x6140, "c0 20 83 02 04 5b");
		// JEQ +1 ; B *R11 ; LWPI >83E0 ; B @>0070
		function(0x6100, "13 01 04 5b 02 e0 83 e0 04 60 00 70");
		function(0x6000, "02 e0 83 00 06 a0 61 00 06 a0 61 40 10 ff");
		entry(0x6000);
		analyze();
		assertEquals(0x8300, wp(0x6140).intValue());
	}

	/** Popeye: the header gives the workspace with the start address. */
	@Test
	public void theHeaderNamesTheWorkspace() throws Exception {
		builder.setBytes("0x6000", "55 02 83 08 60 06");
		function(0x6006, "c8 00 83 28 10 ff");
		entry(0x6006);
		analyze();
		assertEquals(0x8308, wp(0x6006).intValue());
	}

	/** Burger Builder: the start routine jumps into the middle of the main loop's function. */
	@Test
	public void aJumpIntoTheMiddle() throws Exception {
		function(0x6140, "c0 20 83 02 04 5b");
		// >6100 CLR R1 ; >6102 BL @>6140 ; JMP >6100
		function(0x6100, "04 c1 06 a0 61 40 10 fc");
		function(0x6000, "02 e0 83 00 04 60 61 02");
		entry(0x6000);
		analyze();
		assertEquals(0x8300, wp(0x6140).intValue());
		assertEquals(0x8300, wp(0x6100).intValue());
	}

	/** Two callers with different workspaces: nothing is known about WP. */
	@Test
	public void callersThatDisagree() throws Exception {
		function(0x6100, "c0 20 83 02 04 5b");
		function(0x6000, "02 e0 83 00 06 a0 61 00 10 ff");
		function(0x6040, "02 e0 83 02 06 a0 61 00 10 ff");
		entry(0x6000);
		entry(0x6040);
		analyze();
		assertNull(wp(0x6100));
		assertEquals(0, context(0x6100, "sal"));
	}

	/**
	 * LI R0,5 / BLWP @>6080 / MOV R1,@>2000 / B *R11. The routine: MOV *R13,R2 / INC R2 /
	 * MOV R2,@2(R13) / RTWP. The caller has to get the new R1.
	 */
	@Test
	public void blwpRoutineReadsAndWritesItsCallersRegisters() throws Exception {
		builder.setBytes("0x6080", "83 20 60 90");
		put(0x6090, "c0 9d 05 82 cb 42 00 02 03 80");
		function(0x6000, "02 e0 83 00 02 00 00 05 04 20 60 80 c8 01 20 00 04 5b");
		entry(0x6000);
		analyze();
		assertEquals(0x8320, wp(0x6090).intValue());
		assertEquals("__blwp", fn(0x6090).getCallingConventionName());
		assertTrue(program.getListing().getDefinedDataAt(addr(0x6082)).getDataType() instanceof Pointer);
		assertEquals("WS_8320", program.getSymbolTable().getPrimarySymbol(addr(0x8320)).getName());
		assertEquals(1, context(0x6008, "cr0"));
		assertEquals(1, context(0x6008, "cw1"));
		assertEquals(0, context(0x6008, "cr1") + context(0x6008, "cw0"));
		String c = c(0x6000);
		assertTrue(c, c.contains("8300 = 5") && c.contains("FUN_6090()"));
		assertTrue(c, c.matches("(?s).*2000 = \\w*8302.*"));
		c = c(0x6090);
		assertTrue(c, c.contains("_R13[1] = *unaff_R13 + 1"));
	}

	/**
	 * DRAWPIO >E400: the routine is a case of a switch in another function as well, so its label is in
	 * a namespace inside that function. LI R0,5 / BLWP @>6080 / B *R11; CLR R1 / CLR R2 / RTWP.
	 */
	@Test
	public void aBlwpRoutineThatIsASwitchCaseBecomesAFunction() throws Exception {
		put(0x6080, "20 00 60 92");
		function(0x6090, "04 c1 04 c2 03 80");
		function(0x6000, "02 00 00 05 04 20 60 80 04 5b");
		inTx(program, "case", () -> {
			Namespace override = program.getSymbolTable()
					.createNameSpace(fn(0x6090), "override", SourceType.USER_DEFINED);
			Namespace jump = program.getSymbolTable()
					.createNameSpace(override, "jmp_6010", SourceType.USER_DEFINED);
			program.getSymbolTable()
					.createLabel(addr(0x6092), "case_0", jump, SourceType.USER_DEFINED);
		});
		analyze();
		assertEquals("__blwp", fn(0x6092).getCallingConventionName());
		assertTrue(fn(0x6092).getParentNamespace().isGlobal());
		assertEquals(4, fn(0x6092).getBody().getNumAddresses());
		assertEquals("the switch keeps its case", 1, program.getSymbolTable()
				.getSymbols("case_0", program.getSymbolTable().getNamespace("jmp_6010",
					program.getSymbolTable().getNamespace("override", fn(0x6090))))
				.size());
	}

	/** The registers that the routine does not touch keep their values, R0 too. */
	@Test
	public void blwpLeavesTheOtherRegisters() throws Exception {
		builder.setBytes("0x6080", "83 20 60 90");
		put(0x6090, "04 c0 03 80"); // CLR R0 (its own) ; RTWP
		function(0x6000, "02 00 00 05 04 20 60 80 c8 00 20 00 04 5b");
		entry(0x6000);
		analyze();
		String c = c(0x6000);
		assertTrue(c, c.contains("2000 = 5"));
	}

	/** INC R0 / LWPI >83E0 / LI R0,7 / BL @>6100 / LWPI >8300 / B *R10, and >6100: INC R0 / B *R11. */
	@Test
	public void codeBetweenTwoLwpis() throws Exception {
		function(0x6100, "05 80 c8 00 20 00 04 5b");
		function(0x6040, "c2 8b 05 80 02 e0 83 e0 02 00 00 07 06 a0 61 00 02 e0 83 00 04 5a");
		function(0x6000, "02 e0 83 00 06 a0 60 40 c8 00 20 02 10 ff");
		entry(0x6000);
		analyze();
		assertEquals(0, context(0x6042, "wsAlt"));
		assertEquals(1, context(0x6048, "wsAlt"));
		assertEquals(1, context(0x604c, "wsAlt"));
		assertEquals(0, context(0x6054, "wsAlt"));
		assertEquals("called from there only", 1, context(0x6100, "wsAlt"));
		assertEquals("__asm2", fn(0x6100).getCallingConventionName());
		String c = c(0x6040);
		assertTrue(c, c.contains("FUN_6100(7)"));
		assertTrue(c, c.contains("return param_1 + 1"));
		c = c(0x6100);
		assertTrue(c, c.contains("param_1 + 1"));
		// A start routine that sets its workspace and stays there uses the first registers.
		assertEquals(0, context(0x6008, "wsAlt"));
	}

	/** The fall-through that skips a call's argument words survives the marks. */
	@Test
	public void marksKeepAFallThrough() throws Exception {
		builder.setBytes("0x6080", "83 20 60 90");
		put(0x6090, "c0 7e c0 9d 03 80"); // MOV *R14+,R1 ; MOV *R13,R2 ; RTWP
		function(0x6000, "04 20 60 80 00 08 04 5b");
		entry(0x6000);
		inTx(program, "skip", () -> {
			instructionAt(addr(0x6000)).setFallThrough(addr(0x6006));
		});
		analyze();
		Instruction call = instructionAt(addr(0x6000));
		assertEquals(1, context(0x6000, "cr0"));
		assertEquals(addr(0x6006), call.getFallThrough());
	}

	/** A second run finds nothing to do. */
	@Test
	public void twiceIsOnce() throws Exception {
		builder.setBytes("0x6080", "83 20 60 90");
		put(0x6090, "c0 9d 05 82 cb 42 00 02 03 80");
		function(0x6000, "02 e0 83 00 c0 20 83 02 04 20 60 80 10 ff");
		entry(0x6000);
		analyze();
		assertEquals(1, context(0x6004, "sal"));
		long before = program.getModificationNumber();
		analyze();
		assertEquals(before, program.getModificationNumber());
	}

	/** A word that is not a vector: the workspace would be in ROM. */
	@Test
	public void notAVector() throws Exception {
		builder.setBytes("0x6080", "60 00 60 90");
		put(0x6090, "03 80");
		function(0x6000, "04 20 60 80 04 5b");
		analyze();
		assertNull(program.getFunctionManager().getFunctionAt(addr(0x6090)));
		assertNull(program.getListing().getDefinedDataAt(addr(0x6080)));
	}
}
