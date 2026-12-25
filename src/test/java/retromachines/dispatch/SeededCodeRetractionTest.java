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

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;

import java.util.List;

import org.junit.Before;
import org.junit.Test;

import ghidra.program.model.address.Address;
import ghidra.program.model.data.PointerDataType;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.task.TaskMonitor;

import retromachines.support.AbstractProgramTest;

/** grm-c9d.13: {@link SeededCodeRetraction} clears what only wrong pointers led to. */
public class SeededCodeRetractionTest extends AbstractProgramTest {

	@Before
	public void setUp() throws Exception {
		builder = newBuilder("Test", "6502:LE:16:default");
		builder.createMemory(".rom", "0x8000", 0x1000);
		program = builder.getProgram();
	}

	private void code(String at, String bytes) throws Exception {
		builder.setBytes(at, bytes);
		builder.disassemble(at, bytes.split(" ").length);
	}

	private int retract(List<Address> seeds, List<Address> kept) throws Exception {
		return inTxGet(program, "retract",
			() -> SeededCodeRetraction.apply(program, seeds, kept, TaskMonitor.DUMMY));
	}

	private Instruction at(long offset) {
		return program.getListing().getInstructionAt(addr(offset));
	}

	@Test
	public void keepsARoutineThatOtherCodeCalls() throws Exception {
		code("0x8300", "e8 60"); // INX; RTS
		code("0x8400", "20 00 83 60"); // JSR 8300; RTS
		code("0x8200", "20 00 83 a9 01 60"); // the seed: JSR 8300; LDA #1; RTS
		assertEquals(3, retract(List.of(addr(0x8200)), List.of()));
		assertNull(at(0x8200));
		assertNull(at(0x8205));
		assertNotNull(at(0x8300));
		assertNotNull(at(0x8400));
	}

	@Test
	public void decodesAKeptCaseThatWrongCodeRanInto() throws Exception {
		code("0x8500", "ea ad e8 60 60"); // NOP; LDA 60e8; RTS, over the case INX; RTS at 8502
		assertNull(at(0x8502));
		assertEquals(3, retract(List.of(addr(0x8500)), List.of(addr(0x8502))));
		assertEquals("INX", at(0x8502).getMnemonicString());
		assertEquals("RTS", at(0x8503).getMnemonicString());
		assertNull(at(0x8500));
		assertNull(at(0x8501));
	}

	@Test
	public void keepsCodeTheUserNamed() throws Exception {
		code("0x8200", "e8 60");
		inTx(program, "label", () -> program.getSymbolTable()
				.createLabel(addr(0x8200), "mine", SourceType.USER_DEFINED));
		assertEquals(0, retract(List.of(addr(0x8200)), List.of()));
		assertNotNull(at(0x8200));
	}

	/** Two over-read tables: the code of each calls the other's, and both go with the second. */
	@Test
	public void usesTheSeedsOfAllTablesTogether() throws Exception {
		code("0x8600", "20 00 87 60"); // JSR 8700; RTS
		code("0x8700", "20 00 86 60"); // JSR 8600; RTS
		builder.setBytes("0x8800", "00 87");
		inTx(program, "pointer", () -> program.getListing()
				.createData(addr(0x8800), PointerDataType.dataType));
		assertEquals(0, retract(List.of(addr(0x8600)), List.of())); // held by the pointer
		inTx(program, "clear", () -> program.getListing()
				.clearCodeUnits(addr(0x8800), addr(0x8801), false));
		assertEquals(4, retract(List.of(addr(0x8700)), List.of()));
		assertNull(at(0x8600));
		assertNull(at(0x8700));
	}
}
