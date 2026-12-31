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

import org.junit.Test;

import ghidra.app.util.importer.MessageLog;
import ghidra.program.database.ProgramBuilder;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.FlowOverride;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.task.TaskMonitor;

import retromachines.support.AbstractBundledLanguageTest;

/**
 * Bead grm-oua7: calls made by hand, after the system calls of Romance of the Three Kingdoms II
 * ({@code $FA6B}: {@code RTS}; {@code $EEF2}: {@code RTI}). No ROM bytes are copied.
 */
public class PushedReturnCallAnalyzerTest extends AbstractBundledLanguageTest {

	/** Behind the jump at $C00F: NOP / PLA / RTS. */
	private static final String REST = " ea 68 60";

	private ProgramBuilder builder;
	private ProgramDB program;

	private Address addr(long offset) {
		return builder.addr(String.format("0x%x", offset));
	}

	private Instruction at(long offset) {
		return program.getListing().getInstructionAt(addr(offset));
	}

	/** Lays {@code code} at $C000 as a function, with a handler at $D000, and runs the analyzer. */
	private void analyze(String lang, String code, String rest) throws Exception {
		builder = newBuilder("Test", lang);
		uninitializedRam(builder, ".zp", "0x0", 0x800);
		builder.createMemory(".text", "0x8000", 0x8000);
		program = builder.getProgram();
		builder.setBytes("0xc000", code + rest, false);
		builder.setBytes("0xd000", "60", true);
		builder.disassemble("0xc000", code.split(" ").length, true);
		builder.createFunction("0xc000");
		PushedReturnCallAnalyzer analyzer = new PushedReturnCallAnalyzer();
		assertTrue(analyzer.canAnalyze(program));
		int tx = program.startTransaction("analyze");
		try {
			analyzer.added(program, program.getMemory(), TaskMonitor.DUMMY, new MessageLog());
		}
		finally {
			program.endTransaction(tx, true);
		}
	}

	/** PHA / LDA #hi / PHA / LDA #lo / PHA / LDA $50 / STA $68 / NOP / JMP ($0068), at $C000. */
	private static String call(int word) {
		return String.format("48 a9 %02x 48 a9 %02x 48 a5 50 85 68 ea 6c 68 00", word >> 8,
			word & 0xff);
	}

	@Test
	public void rtsComesBackBehindThePushedAddress() throws Exception {
		analyze("6502:LE:16:default", call(0xc00f), REST);
		Instruction jump = at(0xc00c);
		assertEquals(FlowOverride.CALL, jump.getFlowOverride());
		assertEquals("the NOP is skipped", addr(0xc010), jump.getFallThrough());
		assertNotNull(at(0xc010));
		assertNull(at(0xc00f));
		Function f = program.getFunctionManager().getFunctionAt(addr(0xc000));
		assertTrue(f.getBody().contains(addr(0xc011)));
	}

	@Test
	public void continuationMayFollowTheJumpDirectly() throws Exception {
		analyze("6502:LE:16:default", call(0xc00e), REST);
		assertEquals(addr(0xc00f), at(0xc00c).getFallThrough());
		assertNotNull(at(0xc00f));
	}

	/** For the code around it, the call leaves the stack as it is: only the first push counts. */
	@Test
	public void theReturnAddressIsNotOnTheStackOfTheCaller() throws Exception {
		analyze("6502:LE:16:default", call(0xc00f), REST);
		assertEquals(MosOperands.StackOp.PUSH_A, MosOperands.stackOp(at(0xc000)));
		assertEquals(MosOperands.StackOp.NONE, MosOperands.stackOp(at(0xc003)));
		assertEquals(MosOperands.StackOp.NONE, MosOperands.stackOp(at(0xc006)));
		assertFalse(MosOperands.touchesStack(at(0xc006)));
		assertEquals(MosOperands.StackOp.PULL_A, MosOperands.stackOp(at(0xc010)));
	}

	/** LDA #hi / PHA / LDA #lo / PHA / PHP / JMP ($0068): RTI adds nothing to the address. */
	@Test
	public void rtiComesBackToThePushedAddress() throws Exception {
		analyze("6502:LE:16:default", "a9 c0 48 a9 0a 48 08 6c 68 00", REST);
		assertEquals(addr(0xc00a), at(0xc007).getFallThrough());
		assertNotNull("the NOP is run", at(0xc00a));
		assertEquals(MosOperands.StackOp.NONE, MosOperands.stackOp(at(0xc006)));
	}

	@Test
	public void switchCasesBecomeFunctions() throws Exception {
		analyze("6502:LE:16:default", call(0xc00f), " 00 00 00");
		assertNotNull("BRK is an instruction", at(0xc010));
		assertNull(program.getFunctionManager().getFunctionAt(addr(0xd000)));

		builder = null;
		analyzeWithCase();
		assertEquals(RefType.COMPUTED_CALL, at(0xc00c).getReferencesFrom()[0].getReferenceType());
		assertNotNull(program.getFunctionManager().getFunctionAt(addr(0xd000)));
	}

	private void analyzeWithCase() throws Exception {
		builder = newBuilder("Test", "6502:LE:16:default");
		builder.createMemory(".text", "0x8000", 0x8000);
		program = builder.getProgram();
		builder.setBytes("0xc000", call(0xc00f).replace("68 00", "00 90") + REST, false);
		builder.setBytes("0xd000", "60", true);
		builder.disassemble("0xc000", 15, true);
		int tx = program.startTransaction("analyze");
		try {
			at(0xc00c).addMnemonicReference(addr(0xd000), RefType.COMPUTED_JUMP,
				SourceType.ANALYSIS);
			new PushedReturnCallAnalyzer().added(program, program.getMemory(), TaskMonitor.DUMMY,
				new MessageLog());
		}
		finally {
			program.endTransaction(tx, true);
		}
	}

	/**
	 * Code that was in no function and that other code calls does not join the caller for good. In
	 * Mega Man 2 the routine around $9296 also jumps to $EFAF, which five routines call.
	 */
	@Test
	public void calledCodeThatTheCallerJumpsToIsAFunction() throws Exception {
		builder = newBuilder("Test", "6502:LE:16:default");
		builder.createMemory(".text", "0x8000", 0x8000);
		program = builder.getProgram();
		String pushAndJump = "a9 c0 48 a9 09 48 6c 00 90 ea"; // comes back to $C00A
		builder.setBytes("0xc000", pushAndJump + " 4c 00 d0", false);
		builder.disassemble("0xc000", 9, true);
		builder.createFunction("0xc000");
		builder.setBytes("0xd000", "60", true);
		builder.setBytes("0xd100", "20 00 d0 60", true);
		int tx = program.startTransaction("analyze");
		try {
			new PushedReturnCallAnalyzer().added(program, program.getMemory(), TaskMonitor.DUMMY,
				new MessageLog());
		}
		finally {
			program.endTransaction(tx, true);
		}
		assertEquals(FlowOverride.CALL, at(0xc006).getFlowOverride());
		assertNotNull(program.getFunctionManager().getFunctionAt(addr(0xd000)));
		assertFalse(program.getFunctionManager()
				.getFunctionAt(addr(0xc000))
				.getBody()
				.contains(addr(0xd000)));
	}

	@Test
	public void otherAddressesAreLeftAlone() throws Exception {
		analyze("6502:LE:16:default", call(0xd000), REST); // comes back somewhere else
		assertEquals(FlowOverride.NONE, at(0xc00c).getFlowOverride());
		assertEquals(MosOperands.StackOp.PUSH_A, MosOperands.stackOp(at(0xc006)));
		// LDA $50 / PHA / LDA #lo / PHA / JMP ($0068): the high byte is not known
		analyze("6502:LE:16:default", "a5 50 48 a9 09 48 6c 68 00", REST);
		assertEquals(FlowOverride.NONE, at(0xc006).getFlowOverride());
		// PLA between the pushes and the jump
		analyze("6502:LE:16:default", "a9 c0 48 a9 0a 48 68 6c 68 00", REST);
		assertEquals(FlowOverride.NONE, at(0xc007).getFlowOverride());
	}
}
