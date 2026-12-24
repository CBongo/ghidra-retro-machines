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
import static org.junit.Assert.assertTrue;

import java.util.List;
import java.util.Map;
import java.util.Set;

import org.junit.Before;
import org.junit.Test;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.symbol.Reference;
import ghidra.util.task.TaskMonitor;

import retromachines.support.AbstractProgramTest;

/** The bytes after a CALL that the called routine reads with FETCH (bead grm-1.12.27). */
public class GplInlineBytesTest extends AbstractProgramTest {

	@Before
	public void setUp() throws Exception {
		builder = newBuilder("Test", GplLanguageTest.LANGUAGE_ID);
		builder.createMemory("grom", "0x6000", 0x2000);
		program = builder.getProgram();
	}

	/** The arguments found from a CALL >6100 at >6000 that is followed by {@code after}. */
	private Map<?, Integer> sites(String after) throws Exception {
		builder.setBytes("0x6000", "06 61 00 " + after);
		return new GplInlineBytes(program).sites(List.of(addr("0x6000")));
	}

	@Test
	public void aFixedNumber() throws Exception {
		builder.setBytes("0x6100", "88 00 88 01 00"); // FETCH, FETCH, RTN
		assertEquals(Map.of(addr("0x6003"), 2), sites("f0 f1 00"));
	}

	@Test
	public void noneIsNotASite() throws Exception {
		builder.setBytes("0x6100", "86 00 00"); // CLR, RTN
		assertEquals(Map.of(), sites("00"));
	}

	/** The wanted number is found through FMT, whose items are no GPL instructions. */
	@Test
	public void afterAFormat() throws Exception {
		builder.setBytes("0x6100", "08 fe 05 01 41 42 fb 88 00 00"); // FMT ROW, HTEXT "AB", FEND
		assertEquals(Map.of(addr("0x6003"), 1), sites("f0 00"));
	}

	@Test
	public void aListUpToAMarker() throws Exception {
		// FETCH @>8300 / CEQ @>8300,>FF / BS >610A / BR >6100 / RTN
		builder.setBytes("0x6100", "88 00 d6 00 ff 61 0a 41 00 00 00");
		assertEquals(Map.of(addr("0x6003"), 4), sites("01 02 03 ff 00"));
	}

	/** FETCH / CZ / BS to the end, else one more: the first byte of each call decides. */
	@Test
	public void aCountThatTheFirstByteDecides() throws Exception {
		builder.setBytes("0x6100", "88 00 8e 00 61 08 88 01 00");
		assertEquals(Map.of(addr("0x6003"), 1), sites("00 00"));
		assertEquals(Map.of(addr("0x6003"), 2), sites("05 00 00"));
	}

	/** >6100 fetches one byte and calls >6200, which can call >6100 again. */
	@Test
	public void routinesThatCallEachOther() throws Exception {
		builder.setBytes("0x6100", "88 00 06 62 00 00");
		builder.setBytes("0x6200", "8e 01 62 08 06 61 00 f0 00"); // CZ / BS >6208 / CALL >6100, >F0 / RTN
		assertEquals(Map.of(addr("0x6003"), 1, addr("0x6207"), 1), sites("f0 00"));
	}

	/** The console's GROM is not loaded: >0010 is known to take a byte, >0018 none. */
	@Test
	public void consoleRoutines() throws Exception {
		builder.setBytes("0x6100", "06 00 18 06 00 10 08 88 00 00"); // CALL, CALL and >08, FETCH, RTN
		assertEquals(Map.of(addr("0x6003"), 1, addr("0x6106"), 1), sites("f0 00"));
	}

	/** >001A takes two, and what >001C takes is not known. */
	@Test
	public void consoleRoutinesThatFetch() throws Exception {
		builder.setBytes("0x6100", "06 00 1a 01 02 88 00 00"); // CALL and two bytes, FETCH, RTN
		assertEquals(Map.of(addr("0x6003"), 1, addr("0x6103"), 2), sites("f0 00"));
		builder.setBytes("0x6100", "06 00 1c 88 00 00 00 00");
		assertEquals(Map.of(), sites("00 00"));
	}

	/** As the console's >0036: DST leaves the condition clear, so the BR jumps over the FETCH. */
	@Test
	public void aBranchThatAlwaysJumps() throws Exception {
		builder.setBytes("0x6100", "bf 58 04 84 41 08 88 00 00"); // DST, BR >6108, FETCH, RTN
		builder.setBytes("0x6000", "06 61 00 00");
		GplInlineBytes counter = new GplInlineBytes(program);
		assertEquals(Map.of(), counter.sites(List.of(addr("0x6000"))));
		assertEquals(Set.of(addr("0x6104")), counter.unconditional());
	}

	@Test
	public void differentNumbersAreUnknown() throws Exception {
		builder.setBytes("0x6100", "8e 01 61 06 88 00 00"); // CZ @>8301 / BS >6106 / FETCH / RTN
		assertEquals(Map.of(), sites("00"));
	}

	/** The bytes are data, the code goes on after them, and a CASE has its row and no more. */
	@Test
	public void theAnalyzersLayTheBytesOut() throws Exception {
		builder.setBytes("0x6100", "88 00 88 01 00");
		builder.setBytes("0x6000", "06 61 00 f0 f1 8a 00 41 00 41 00 00");
		inTx(program, "analyze", () -> {
			program.getSymbolTable().addExternalEntryPoint(addr("0x6000"));
			var log = new MessageLog();
			AddressSet all = new AddressSet(program.getMemory());
			new GplArgumentDataAnalyzer().added(program, all, TaskMonitor.DUMMY, log);
			new DisassembleCommand(addr("0x6000"), null, true).applyTo(program);
			new GplInlineBytesAnalyzer().added(program, all, TaskMonitor.DUMMY, log);
			new GplInlineBytesAnalyzer().added(program, all, TaskMonitor.DUMMY, log);
		});
		var listing = program.getListing();
		assertTrue(listing.getDataAt(addr("0x6003")).isDefined());
		assertTrue(listing.getDataAt(addr("0x6004")).isDefined());
		assertEquals(addr("0x6005"), listing.getInstructionAt(addr("0x6000")).getFallThrough());
		assertEquals("CASE", listing.getInstructionAt(addr("0x6005")).getMnemonicString());
		Reference[] row = program.getReferenceManager().getReferencesFrom(addr("0x6005"));
		assertEquals(2, List.of(row).stream().filter(r -> r.getReferenceType().isJump()).count());
	}
}
