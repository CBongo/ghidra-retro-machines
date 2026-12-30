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

import static org.junit.Assert.*;

import org.junit.Before;
import org.junit.Test;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.pcode.JumpTable;
import ghidra.util.UndefinedFunction;
import ghidra.util.task.TaskMonitor;

import retromachines.spc700.SpcProgramMaterializer;
import retromachines.support.AbstractProgramTest;

/** {@link CallerGuardedTable} on Super Mario World's command dispatcher (grm-1kqf). */
public class CallerGuardedTableTest extends AbstractProgramTest {

	@Before
	public void setUp() throws Exception {
		builder = newBuilder("guarded", SpcProgramMaterializer.LANGUAGE_ID);
		builder.createMemory("RAM", "0x0", 0x10000);
		program = builder.getProgram();
		// 0d40 ASL A / MOV X,A / MOV A,#0 / JMP [!$0EDC+X]
		builder.setBytes("0xd40", "1c 5d e8 00 1f dc 0e", true);
		builder.setBytes("0xf90", "47 0d 8e 0d", false);
	}

	/** As the analyzer meets it: a stand-in, which has only its first byte for a body. */
	private JumpTable[] tables() throws Exception {
		Function f = UndefinedFunction.findFunctionUsingSimpleBlockModel(program,
			program.getAddressFactory().getAddress("0d44"), TaskMonitor.DUMMY);
		return CallerGuardedTable.tablesOf(program, f, TaskMonitor.DUMMY);
	}

	@Test
	public void aCallersGuardStatesTheTable() throws Exception {
		builder.setBytes("0xc9f", "68 da 90 03 3f 40 0d 6f", true); // CMP A,#$da / BCC / CALL
		JumpTable[] tables = tables();
		assertNotNull(tables);
		assertEquals(1, tables.length);
		Address[] cases = tables[0].getCases();
		assertEquals(128, cases.length);
		assertEquals(0x0d47, cases[90].getOffset());
		assertEquals(0x0d8e, cases[91].getOffset());
		assertEquals(Integer.valueOf(91), tables[0].getLabelValues()[91]);
		assertEquals(0x0d44, tables[0].getSwitchAddress().getOffset());
		JumpTable.LoadTable load = tables[0].getLoadTables()[0];
		assertEquals(0x0edc, load.getAddress().getOffset());
		assertEquals(2, load.getSize());
		assertEquals(128, load.getNum());
	}

	@Test
	public void withoutAGuardItIsTheDecompilersToRead() throws Exception {
		builder.setBytes("0xc9f", "3f 40 0d 6f", true);
		assertNull(tables());
	}

	/** The decompiler sees a guard in the routine itself. */
	@Test
	public void aGuardInTheRoutineIsTheDecompilersToRead() throws Exception {
		builder.setBytes("0xd3c", "68 da 90 07", true); // CMP A,#$da / BCC $0d47, then 0d40
		builder.setBytes("0xc9f", "3f 3c 0d 6f", true);
		assertNull(tables());
	}
}
