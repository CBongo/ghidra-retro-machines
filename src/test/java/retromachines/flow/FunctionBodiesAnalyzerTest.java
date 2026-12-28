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
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import org.junit.Before;
import org.junit.Test;

import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceManager;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.task.TaskMonitor;

import retromachines.spc700.SpcProgramMaterializer;
import retromachines.support.AbstractProgramTest;
import retromachines.ti99.Tms9900LanguageTest;

/** Code that is in no function (beads grm-1.12.38, grm-1.12.42, grm-th0u, grm-oz3m and grm-x4bg). */
public class FunctionBodiesAnalyzerTest extends AbstractProgramTest {

	@Before
	public void setUp() throws Exception {
		builder = newBuilder("Test", Tms9900LanguageTest.LANGUAGE_ID);
		program = builder.getProgram();
		setWritable(builder.createMemory("rom", "0x6000", 0x1000), false);
	}

	private void code(int at, String bytes) throws Exception {
		builder.setBytes(hex(at), bytes);
		builder.disassemble(hex(at), bytes.split(" ").length);
	}

	private Function function(int from, int to) throws Exception {
		return inTxGet(program, "function", () -> program.getFunctionManager()
				.createFunction(null, addr(from), new AddressSet(addr(from), addr(to)), SourceType.ANALYSIS));
	}

	private void computed(int from, int to, RefType type) throws Exception {
		inTx(program, "reference", () -> program.getReferenceManager()
				.addMemoryReference(addr(from), addr(to), type, SourceType.ANALYSIS, Reference.MNEMONIC));
	}

	private void analyze() throws Exception {
		inTx(program, "analyze", () -> new FunctionBodiesAnalyzer().added(program, program.getMemory(),
			TaskMonitor.DUMMY, new MessageLog()));
	}

	/** Extended BASIC >6EE2: a conditional jump to a stub before the start of the function. */
	@Test
	public void aStubBeforeTheStart() throws Exception {
		code(0x6100, "04 60 62 00"); // B @>6200
		code(0x6104, "13 fd 04 5b"); // JEQ >6100 ; B *R11
		code(0x6200, "04 5b");
		Function other = function(0x6200, 0x6201);
		Function f = function(0x6104, 0x6107);
		analyze();
		assertTrue(f.getBody().contains(addr(0x6100)));
		assertEquals(new AddressSet(addr(0x6200), addr(0x6201)), other.getBody());
	}

	/**
	 * Super Mario World's sound driver, 0bc0: it jumps back to 0b40, and branches back to code
	 * between the two. When stock makes a function at 0b40, that code goes to neither.
	 */
	@Test
	public void aNewFunctionBeforeThisOneTakesTheCodeBetween() throws Exception {
		builder.dispose();
		builder = newBuilder("Spc", SpcProgramMaterializer.LANGUAGE_ID);
		program = builder.getProgram();
		builder.createMemory("ram", "0x0", 0x1000);
		code(0x100, "00 6f"); // NOP ; RET
		code(0x110, "00 6f"); // NOP ; RET
		code(0x120, "f0 ee 5f 00 01"); // BEQ 0110 ; JMP !0100
		Function f = inTxGet(program, "stock", () -> {
			CreateFunctionCmd old = new CreateFunctionCmd(addr(0x120));
			old.applyTo(program, TaskMonitor.DUMMY);
			assertTrue(old.getFunction().getBody().contains(addr(0x110)));
			new CreateFunctionCmd(addr(0x100)).applyTo(program, TaskMonitor.DUMMY);
			return old.getFunction();
		});
		assertFalse("stock gives it back now: is the analyzer still needed?",
			f.getBody().contains(addr(0x110)));
		analyze();
		assertTrue(f.getBody().contains(addr(0x110)));
		assertEquals(new AddressSet(addr(0x100), addr(0x101)),
			program.getFunctionManager().getFunctionAt(addr(0x100)).getBody());
	}

	/**
	 * Wizards and Warriors, 032d: a bank switch routine in RAM whose body was its first instruction
	 * only, so the STX that sets the bank again at the end was not seen. Another routine follows it.
	 */
	@Test
	public void aFunctionThatWasCutAfterItsFirstInstruction() throws Exception {
		builder.dispose();
		builder = newBuilder("Nes", "6502:LE:16:nmos");
		program = builder.getProgram();
		builder.createMemory("ram", "0x0", 0x1000);
		// STA $8000 ; DEX ; BNE 0330 ; STX $8000 ; RTS
		code(0x32d, "8d 00 80 ca d0 fd 8e 00 80 60");
		code(0x337, "a5 00 60"); // LDA $00 ; RTS
		Function f = function(0x32d, 0x32f);
		Function next = function(0x337, 0x339);
		assertTrue(new FunctionBodiesAnalyzer().canAnalyze(program));
		analyze();
		assertEquals(new AddressSet(addr(0x32d), addr(0x336)), f.getBody());
		assertEquals(new AddressSet(addr(0x337), addr(0x339)), next.getBody());
	}

	/**
	 * River City Ransom, W8000_B10::800c, and Deadly Towers, fc27: a jump into another bank makes
	 * a function there, and so does a switch with a case there. Code that other code runs into
	 * stays alone.
	 */
	@Test
	public void aJumpFromAnotherBank() throws Exception {
		builder.dispose();
		builder = newBuilder("Nes", "6502:LE:16:nmos");
		program = builder.getProgram();
		builder.createMemory("fixed", "0xc000", 0x1000);
		builder.createOverlayMemory("B1", "0x8000", 0x1000);
		builder.setBytes("0xc000", "4c 00 80 6c 00 00");
		builder.disassemble("0xc000", 6);
		for (String at : new String[] { "B1::8000", "B1::8010", "B1::8020" }) {
			builder.setBytes(at, "ea ea 60"); // NOP ; NOP ; RTS
			builder.disassemble(at, 3);
		}
		Address jumped = builder.addr("B1::8000");
		Address inside = builder.addr("B1::8011");
		Address theCase = builder.addr("B1::8020");
		inTx(program, "references", () -> {
			ReferenceManager refs = program.getReferenceManager();
			refs.removeAllReferencesFrom(addr(0xc000));
			refs.addMemoryReference(addr(0xc000), jumped, RefType.UNCONDITIONAL_JUMP,
				SourceType.ANALYSIS, 0);
			refs.addMemoryReference(addr(0xc000), inside, RefType.UNCONDITIONAL_JUMP,
				SourceType.ANALYSIS, 0);
			refs.addMemoryReference(addr(0xc003), theCase, RefType.COMPUTED_JUMP, SourceType.ANALYSIS,
				Reference.MNEMONIC);
		});
		Function f = function(0xc000, 0xc005);
		analyze();
		FunctionManager functions = program.getFunctionManager();
		assertEquals(new AddressSet(jumped, jumped.add(2)),
			functions.getFunctionAt(jumped).getBody());
		assertNull(functions.getFunctionContaining(inside));
		assertEquals(new AddressSet(theCase, theCase.add(2)),
			functions.getFunctionAt(theCase).getBody());
		assertEquals(new AddressSet(addr(0xc000), addr(0xc005)), f.getBody());
	}

	/** Frogger >750A: B *R12 with one known target, and code behind it. */
	@Test
	public void aComputedJump() throws Exception {
		code(0x6100, "04 5c"); // B *R12
		code(0x6140, "10 03"); // JMP >6148
		code(0x6148, "04 5b");
		computed(0x6100, 0x6140, RefType.COMPUTED_JUMP);
		Function f = function(0x6100, 0x6101);
		analyze();
		assertTrue(f.getBody().contains(addr(0x6140)));
		assertTrue(f.getBody().contains(addr(0x6148)));
	}

	/** Othello: the target of BL *R1 becomes a function; code that nothing leads to stays alone. */
	@Test
	public void aComputedCall() throws Exception {
		code(0x6100, "06 91 04 5a"); // BL *R1 ; B *R10
		code(0x6140, "04 5b");
		code(0x6180, "04 5b");
		computed(0x6100, 0x6140, RefType.COMPUTED_CALL);
		Function f = function(0x6100, 0x6103);
		analyze();
		assertNotNull(program.getFunctionManager().getFunctionAt(addr(0x6140)));
		assertEquals(new AddressSet(addr(0x6100), addr(0x6103)), f.getBody());
		assertNull(program.getFunctionManager().getFunctionContaining(addr(0x6180)));
	}
}
