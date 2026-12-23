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
package retromachines.atari8;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;

import org.junit.Test;

import ghidra.app.util.importer.MessageLog;
import ghidra.program.database.ProgramBuilder;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.address.AddressSet;
import ghidra.util.task.TaskMonitor;

import retromachines.descriptor.DescriptorHints;
import retromachines.support.AbstractBundledLanguageTest;

/** {@link AtariInterruptAnalyzer} (bead grm-1.11.24) on small hand-written programs. */
public class AtariInterruptAnalyzerTest extends AbstractBundledLanguageTest {

	/** The entries found for {@code code} at $2000, with a handler (PLA / RTI) at $2100. */
	private String handlers(String code) throws Exception {
		ProgramBuilder builder = new ProgramBuilder("irq", "6502:LE:16:nmos", this);
		try {
			ProgramDB program = builder.getProgram();
			builder.createMemory("RAM", "0x2000", 0x200);
			builder.createMemory("OS", "0xe400", 0x100);
			builder.setBytes("0x2100", "68 40");
			builder.setBytes("0x2000", code);
			builder.disassemble("0x2000", code.split(" ").length);
			int tx = program.startTransaction("analyze");
			program.setExecutableFormat(AtariProgramLoader.NAME);
			new AtariInterruptAnalyzer().added(program,
				new AddressSet(builder.addr("0x2000"), builder.addr("0x20ff")), TaskMonitor.DUMMY,
				new MessageLog());
			program.endTransaction(tx, true);
			String found = DescriptorHints.parseAsyncEntryPoints(program)
					.stream()
					.map(a -> Long.toHexString(a.getOffset()))
					.toList()
					.toString();
			if (found.contains("2100")) {
				assertNotNull(program.getFunctionManager().getFunctionAt(builder.addr("0x2100")));
			}
			return found;
		}
		finally {
			builder.dispose();
		}
	}

	@Test
	public void setvbvNamesAHandler() throws Exception {
		assertEquals("[2100]", handlers("a0 00 a2 21 a9 07 20 5c e4 60"));
		assertEquals("a tail call", "[2100]", handlers("a9 06 a2 21 a0 00 4c 5c e4"));
	}

	@Test
	public void setvbvAlsoSetsTimersWhichAreNotCode() throws Exception {
		assertEquals("[]", handlers("a0 00 a2 21 a9 01 20 5c e4 60"));
	}

	@Test
	public void aStoredVectorNamesAHandler() throws Exception {
		assertEquals("low first", "[2100]",
			handlers("a9 00 8d 00 02 a9 21 8d 01 02 60"));
		assertEquals("high first, X and Y", "[2100]",
			handlers("a2 21 a0 00 8e 23 02 8c 22 02 60"));
	}

	@Test
	public void aCpuVectorNamesAHandler() throws Exception {
		assertEquals("[2100]", handlers("a9 00 8d fa ff a9 21 8d fb ff 60"));
		assertEquals("[2100]", handlers("a9 00 8d fe ff a9 21 8d ff ff 60"));
	}

	@Test
	public void anIncompleteOrUnloadedHandlerIsLeftAlone() throws Exception {
		assertEquals("one byte", "[]", handlers("a9 00 8d 00 02 60"));
		assertEquals("a computed byte", "[]", handlers("a5 80 8d 00 02 a9 21 8d 01 02 60"));
		assertEquals("not in the file", "[]", handlers("a9 00 8d 00 02 a9 50 8d 01 02 60"));
		assertEquals("not a vector", "[]", handlers("a9 00 8d 30 02 a9 21 8d 31 02 60"));
	}

	@Test
	public void itRunsOnlyOnAtariPrograms() throws Exception {
		ProgramBuilder builder = new ProgramBuilder("other", "6502:LE:16:nmos", this);
		assertFalse(new AtariInterruptAnalyzer().canAnalyze(builder.getProgram()));
		builder.dispose();
	}
}
