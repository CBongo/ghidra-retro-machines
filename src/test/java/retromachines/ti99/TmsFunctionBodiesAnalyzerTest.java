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

import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.task.TaskMonitor;

import retromachines.support.AbstractProgramTest;

/** Code that is in no function (beads grm-1.12.38 and grm-1.12.42). */
public class TmsFunctionBodiesAnalyzerTest extends AbstractProgramTest {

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
		inTx(program, "analyze", () -> new TmsFunctionBodiesAnalyzer().added(program, program.getMemory(),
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
