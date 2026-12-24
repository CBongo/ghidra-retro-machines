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
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import org.junit.Before;
import org.junit.Test;

import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.listing.FlowOverride;
import ghidra.program.model.listing.Program;
import ghidra.util.task.TaskMonitor;

import retromachines.descriptor.DescriptorHints;
import retromachines.support.AbstractProgramTest;

/** {@link TmsInlineWordsAnalyzer} in a Program (beads grm-1.12.23, grm-1.12.8). */
public class TmsInlineWordsAnalyzerTest extends AbstractProgramTest {

	@Before
	public void setUp() throws Exception {
		builder = newBuilder("Test", Tms9900LanguageTest.LANGUAGE_ID);
		program = builder.getProgram();
		builder.createUninitializedMemory("low", "0x2000", 0x2000);
		builder.createMemory("high", "0xa000", 0x1000);
	}

	private void code(long start, String bytes, int length) throws Exception {
		put(start, bytes);
		builder.disassemble(hex(start), length, true);
	}

	private void analyze() throws Exception {
		inTx(program, "analyze", () -> new TmsInlineWordsAnalyzer().added(program, program.getMemory(),
			TaskMonitor.DUMMY, new MessageLog()));
	}

	/** A routine that takes a word, called once. */
	private void call() throws Exception {
		code(0xA100, "c0 3b 04 5b", 4); // MOV *R11+,R0 ; B *R11
		code(0xA000, "06 a0 a1 00 12 34 10 ff", 4);
		inTx(program, "function", () -> new CreateFunctionCmd(addr(0xA100)).applyTo(program));
	}

	@Test
	public void theCodeGoesOnAfterTheWord() throws Exception {
		call();
		analyze();
		assertEquals(addr(0xA006), instructionAt(addr(0xA000)).getFallThrough());
		assertNotNull(program.getListing().getDefinedDataAt(addr(0xA004)));
	}

	/** Stock Ghidra cut the code after the call; undoing that made analysis run forever. */
	@Test
	public void aNonReturningRoutineIsLeftAlone() throws Exception {
		call();
		inTx(program, "flag", () -> {
			program.getFunctionManager().getFunctionAt(addr(0xA100)).setNoReturn(true);
			instructionAt(addr(0xA000)).setFlowOverride(FlowOverride.CALL_RETURN);
		});
		analyze();
		assertEquals(FlowOverride.CALL_RETURN, instructionAt(addr(0xA000)).getFlowOverride());
	}

	/** What c99 makes of f(1): BL R15 is a push, and BL *R12 calls the function in the next word. */
	@Test
	public void c99CallsTheAddressInTheWord() throws Exception {
		put(0xA200, "06 9c a1 00 06 8f 06 9c a1 00 06 8f"); // more of both, not disassembled
		put(0xA100, "02 2e ff fa 04 5d");
		code(0xA000, "06 8f 06 9c a1 00 10 ff", 4);
		analyze();
		assertEquals(addr(0xA006), instructionAt(addr(0xA002)).getFallThrough());
		assertNotNull(program.getFunctionManager().getFunctionAt(addr(0xA100)));
		assertTrue(program.getReferenceManager()
				.getReference(addr(0xA002), addr(0xA100), 0)
				.getReferenceType()
				.isCall());
	}

	/** BLWP @DSRLNK, whose code is not in the file. */
	@Test
	public void editorAssemblerRoutinesTakeAWord() throws Exception {
		code(0xA000, "04 20 21 20 00 08 10 ff", 4);
		analyze();
		assertNull(program.getListing().getDefinedDataAt(addr(0xA004)));
		inTx(program, "map", () -> program.getOptions(Program.PROGRAM_INFO)
				.setString(DescriptorHints.MAP_PATH_PROPERTY, "machines/ti994a-ea.map"));
		analyze();
		assertEquals(addr(0xA006), instructionAt(addr(0xA000)).getFallThrough());
	}

	/** BLWP @ERR in the machine code of an Extended BASIC program. */
	@Test
	public void extendedBasicsErrorRoutineDoesNotReturn() throws Exception {
		code(0xA000, "04 20 20 34 04 20 20 18 00 20 10 ff", 10);
		analyze();
		assertEquals(addr(0xA004), instructionAt(addr(0xA000)).getFallThrough());
		inTx(program, "basic", () -> program.getOptions(Program.PROGRAM_INFO)
				.setString(TiProgramLoader.BASIC_PROPERTY, "A100-A103"));
		analyze();
		assertNull(instructionAt(addr(0xA000)).getFallThrough());
		assertEquals(addr(0xA00A), instructionAt(addr(0xA004)).getFallThrough()); // XMLLNK takes a word
	}
}
