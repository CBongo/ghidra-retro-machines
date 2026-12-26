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
package retromachines.recovery;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import java.math.BigInteger;

import org.junit.Before;
import org.junit.Test;

import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Bookmark;
import ghidra.program.model.listing.BookmarkType;
import ghidra.program.model.listing.Program;
import ghidra.util.task.TaskMonitor;

import retromachines.support.AbstractProgramTest;
import retromachines.descriptor.DescriptorHints;
/** grm-9nxj.82: flows into memory the image does not fill, per the machine's runtime_code. */
public class RuntimeCodeFlowAnalyzerTest extends AbstractProgramTest {

	@Before
	public void setUp() throws Exception {
		builder = newBuilder("Test", "65816:LE:24:retro");
		builder.createMemory("ROM_00", "0x008000", 0x8000);
		program = builder.getProgram();
		inTx(program, "blocks", () -> {
			program.getMemory().createUninitializedBlock("WRAM", addr(0x7e0000), 0x2000, false);
			// $00:0000 shows work RAM (no image bytes); $80:8000 shows ROM (image bytes)
			program.getMemory().createByteMappedBlock("LOWRAM_00", addr(0x0000),
				addr(0x7e0000), 0x2000, false);
			program.getMemory().createByteMappedBlock("ROM_80_mirror", addr(0x808000),
				addr(0x008000), 0x100, false);
			for (String reg : new String[] { "ctx_EF", "ctx_MF", "ctx_XF" }) {
				program.getProgramContext().setValue(program.getRegister(reg), addr(0x8000),
					addr(0xffff), BigInteger.valueOf(reg.equals("ctx_EF") ? 0 : 1));
			}
			program.getOptions(Program.PROGRAM_INFO)
					.setString(DescriptorHints.MAP_PATH_PROPERTY, "machines/snes.map");
		});
		// $9000: JML $7E1000 ; $9010: JMP $0500 ; $9020: JML $80:8000
		put("0x9000", "5c 00 10 7e");
		put("0x9010", "4c 00 05");
		put("0x9020", "5c 00 80 80");
		for (long at : new long[] { 0x9000, 0x9010, 0x9020 }) {
			builder.disassemble(String.format("0x%x", at), 4, false);
			inTx(program, "refuse", () -> program.getBookmarkManager().setBookmark(addr(at),
				BookmarkType.ERROR, RuntimeCode.BAD_CATEGORY,
				RuntimeCode.REFUSALS.get(1) + " (flow from " + addr(at) + ")"));
		}
	}

	private void analyze() throws Exception {
		inTx(program, "analyze", () -> new RuntimeCodeFlowAnalyzer().added(program,
			new AddressSet(addr(0x8000), addr(0xffff)), TaskMonitor.DUMMY, new MessageLog()));
	}

	private int errors(long at) {
		return program.getBookmarkManager().getBookmarks(addr(at), BookmarkType.ERROR).length;
	}

	private Bookmark note(long at) {
		return program.getBookmarkManager().getBookmark(addr(at), BookmarkType.ANALYSIS,
			RuntimeCode.CATEGORY);
	}

	@Test
	public void flowsIntoMemoryWithNoImageBecomeNotes() throws Exception {
		assertTrue(new RuntimeCodeFlowAnalyzer().canAnalyze(program));
		analyze();
		assertEquals(0, errors(0x9000));   // uninitialized work RAM
		assertTrue(note(0x9000).getComment().contains("7e1000"));
		assertEquals(0, errors(0x9010));   // byte-mapped view of it
		assertTrue(note(0x9010).getComment().contains("000500"));
	}

	/** grm-f6t7: the disassembler refuses a target at only one caller; all get the note. */
	@Test
	public void everyFlowIsNotedNotOnlyTheRefusedOne() throws Exception {
		put("0x9030", "22 00 10 7e");   // JSL $7E1000, with no Error of its own
		builder.disassemble("0x9030", 4, false);
		inTx(program, "drop", () -> program.getBookmarkManager().removeBookmarks(
			new AddressSet(addr(0x9030), addr(0x9033)), TaskMonitor.DUMMY));
		analyze();
		assertTrue(note(0x9000).getComment().contains("7e1000"));
		assertTrue(note(0x9030).getComment().contains("7e1000"));
	}

	@Test
	public void aFlowToASystemEntryLosesItsErrorAndGetsNoNote() throws Exception {
		inTx(program, "entry",
			() -> program.getSymbolTable().addExternalEntryPoint(addr(0x7e1000)));
		analyze();
		assertEquals(0, errors(0x9000));
		assertEquals(null, note(0x9000));
		assertTrue(note(0x9010).getComment().contains("000500"));
	}

	@Test
	public void flowIntoAMirrorOfRomStaysAnError() throws Exception {
		analyze();
		assertEquals(1, errors(0x9020));
		assertEquals(null, note(0x9020));
	}

	@Test
	public void machineWithoutRuntimeCodeKeepsItsErrors() throws Exception {
		inTx(program, "nes", () -> program.getOptions(Program.PROGRAM_INFO)
				.setString(DescriptorHints.MAP_PATH_PROPERTY, "machines/nes-nrom.map"));
		assertFalse(new RuntimeCodeFlowAnalyzer().canAnalyze(program));
	}
}
