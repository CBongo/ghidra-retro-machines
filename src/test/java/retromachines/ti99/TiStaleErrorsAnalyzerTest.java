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

import java.util.Set;
import java.util.TreeSet;

import org.junit.Before;
import org.junit.Test;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.BookmarkType;
import ghidra.util.task.TaskMonitor;

import retromachines.support.AbstractProgramTest;

/** Error marks of the disassembler that are out of date (bead grm-1.12.43). */
public class TiStaleErrorsAnalyzerTest extends AbstractProgramTest {

	@Before
	public void setUp() throws Exception {
		builder = newBuilder("Test", GplLanguageTest.LANGUAGE_ID);
		builder.createMemory("grom", "0x6000", 0x2000);
		program = builder.getProgram();
		// CZ @>8301 / BS >6100 / B >6200; >14 is no GPL instruction
		builder.setBytes("0x6000", "8e 01 61 00 05 62 00");
		builder.setBytes("0x6100", "14");
		builder.setBytes("0x6200", "14");
		inTx(program, "disassemble", () -> new DisassembleCommand(addr("0x6000"), null, true).applyTo(program));
	}

	private Set<String> marks() {
		Set<String> all = new TreeSet<>();
		program.getBookmarkManager().getBookmarksIterator(BookmarkType.ERROR)
				.forEachRemaining(b -> all.add(b.getAddress().toString(false)));
		return all;
	}

	private void analyze() throws Exception {
		inTx(program, "analyze", () -> new TiStaleErrorsAnalyzer().added(program,
			new AddressSet(program.getMemory()), TaskMonitor.DUMMY, new MessageLog()));
	}

	@Test
	public void trueMarksStay() throws Exception {
		assertEquals(Set.of("6100", "6200"), marks());
		analyze();
		assertEquals(Set.of("6100", "6200"), marks());
	}

	@Test
	public void aMarkWhoseInstructionIsGone() throws Exception {
		inTx(program, "clear", () -> program.getListing().clearCodeUnits(addr("0x6004"), addr("0x6006"), false));
		assertEquals(Set.of("6100", "6200"), marks());
		analyze();
		assertEquals(Set.of("6100"), marks());
	}
}
