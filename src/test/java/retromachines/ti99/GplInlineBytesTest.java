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

import java.util.List;
import java.util.Map;
import java.util.Set;

import org.junit.Before;
import org.junit.Test;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Program;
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

	/** Touch Typing Tutor and others add to the return address on the stack instead of a FETCH. */
	@Test
	public void aRoutineThatMovesItsReturnAddress() throws Exception {
		builder.setBytes("0x6100", "a3 90 73 00 04 00"); // DADD *@>8373,>4 / RTN
		assertEquals(Map.of(addr("0x6003"), 4), sites("f0 f1 f2 f3 00"));
		builder.setBytes("0x6100", "95 90 73 91 90 73 00"); // DINCT, DINC, RTN
		assertEquals(Map.of(addr("0x6003"), 3), sites("f0 f1 f2 00"));
		builder.setBytes("0x6100", "a3 21 00 04 95 21 00"); // the same to another cell
		assertEquals(Map.of(), sites("00"));
	}

	/** Computer Math Games IV: two entries store a number that later decides how much is fetched. */
	@Test
	public void aConstantThatTheEntryStores() throws Exception {
		// CLR @>8310 / BR >6107 / ST @>8310,>1 / FETCH / CEQ @>8310,>1 / BR >6110 / FETCH / RTN
		builder.setBytes("0x6100", "86 10 41 07 be 10 01 88 00 d6 10 01 41 10 88 01 00");
		assertEquals(Map.of(addr("0x6003"), 1), sites("f0 00"));
		builder.setBytes("0x6000", "06 61 04 f0 f1 00");
		assertEquals(Map.of(addr("0x6003"), 2), new GplInlineBytes(program).sites(List.of(addr("0x6000"))));
	}

	/** A CASE on the fetched byte: the first way fetches one more, the second does not. */
	@Test
	public void aCaseOnTheFetchedByte() throws Exception {
		// FETCH @>8300 / CASE @>8300 / BR >6108 / BR >610A / FETCH @>8301 / RTN
		builder.setBytes("0x6100", "88 00 8a 00 41 08 41 0a 88 01 00");
		assertEquals(Map.of(addr("0x6003"), 2), sites("00 f1 00"));
		assertEquals(Map.of(addr("0x6003"), 1), sites("01 00"));
	}

	/** Touch Typing Tutor: the first byte tells how many follow, and a counter goes up to it. */
	@Test
	public void aListWithItsLengthInFront() throws Exception {
		// FETCH @>834C / ST @>834E,>1 / BR >6109 / INC @>834E / CGT @>834E,@>834C / BS >6112 /
		// FETCH @>8351 / BR >6107 / RTN
		builder.setBytes("0x6100", "88 4c be 4e 01 41 09 90 4e cc 4e 4c 61 12 88 51 41 07 00");
		assertEquals(Map.of(addr("0x6003"), 4), sites("03 f0 f1 f2 00"));
		assertEquals(Map.of(addr("0x6003"), 1), sites("00 00"));
	}

	/** Two loops that wait, one in the other, have too many rounds to count along with. */
	@Test
	public void aLoopThatWaits() throws Exception {
		// FETCH / CLR @>8310 / CLR @>8311 / INC @>8311 / CZ @>8311 / BR >6106 / INC @>8310 / CZ @>8310 / BR >6104 / RTN
		builder.setBytes("0x6100", "88 00 86 10 86 11 90 11 8e 11 41 06 90 10 8e 10 41 04 00");
		assertEquals(Map.of(addr("0x6003"), 1), sites("f0 00"));
	}

	/** Computer Math Games II: bytes that one way reads as items of FMT are code on another. */
	@Test
	public void codeThatIsAlsoInAFormat() throws Exception {
		builder.setBytes("0x6100", "88 00 8e 00 61 10 41 12"); // FETCH @>8300 / CZ @>8300 / BS >6110 / BR >6112
		builder.setBytes("0x6110", "08 80 88 00 00 fb 00"); // FMT COL+, COL+, HTEXT, FEND / RTN; at >6112 FETCH / RTN
		assertEquals(Map.of(addr("0x6003"), 2), sites("f0 f1 00"));
		assertEquals(Map.of(addr("0x6003"), 1), sites("00 00"));
	}

	/** Diagnostic Tests: a key leads back to the menu, from where nothing returns to the caller. */
	@Test
	public void aWayBackToTheMenu() throws Exception {
		builder.setBytes("0x6000", "aa 01 01 00 00 00 60 10 00 00 00 00 00 00 00 00"); // a header with one program
		builder.setBytes("0x6010", "00 00 60 20 01 41");
		builder.setBytes("0x6020", "06 61 00 f0 88 10 05 60 20"); // CALL >6100, a byte / FETCH @>8310 / B >6020
		builder.setBytes("0x6100", "88 00 8e 75 61 07 00 05 60 20"); // FETCH / CZ @>8375 / BS >6107 / RTN / B >6020
		assertEquals(Map.of(addr("0x6023"), 1), new GplInlineBytes(program).sites(List.of(addr("0x6020"))));
	}

	/** Video Chess: each branch past a store doubles what can be known, and none of it matters. */
	@Test
	public void manyBranchesPastStores() throws Exception {
		builder.setBytes("0x6100", "88 00 8e 00 61 08 88 01"); // FETCH @>8300 / CZ @>8300 / BS >6108 / FETCH @>8301
		int at = 0x6108;
		for (int i = 0; i < 16; i++, at += 6) { // CZ @>8340 / BS past / CLR @>8310+i
			builder.setBytes("0x%x".formatted(at), "8e 40 61 %02x 86 %02x".formatted(at + 6 & 0xFF, 0x10 + i));
		}
		builder.setBytes("0x%x".formatted(at), "00");
		assertEquals(Map.of(addr("0x6003"), 2), sites("f0 f1 00"));
		assertEquals(Map.of(addr("0x6003"), 1), sites("00 00"));
	}

	/** Routines that call each other in a circle, one of which changes the cell that ends a loop. */
	@Test
	public void aCircleOfCallsThatChangesAKnownCell() throws Exception {
		// FETCH @>8300 / CZ @>8300 / BS >6108 / FETCH @>8301 /
		// CALL >6200 / CLR @>8310 / CALL >6300 / CZ @>8310 / BS >610D / RTN
		builder.setBytes("0x6100", "88 00 8e 00 61 08 88 01 06 62 00 86 10 06 63 00 8e 10 61 0d 00");
		// CZ @>8320 / BS >6207 / CALL >6300 / ST @>8310,@>8322 / RTN
		builder.setBytes("0x6200", "8e 20 62 07 06 63 00 bc 10 22 00");
		builder.setBytes("0x6300", "8e 21 63 07 06 62 00 00"); // CZ @>8321 / BS >6307 / CALL >6200 / RTN
		assertEquals(Map.of(addr("0x6003"), 2), sites("f0 f1 00"));
		assertEquals(Map.of(addr("0x6003"), 1), sites("00 00"));
	}

	/** Diagnostic Tests: one way returns past the BR after the CALL, which is code. */
	@Test
	public void aReturnThatSkipsABranch() throws Exception {
		// CEQ @>8300,>5 / BS >6108 / DINCT *@>8373 / RTN; the caller calls >6200 after its BR
		builder.setBytes("0x6100", "d6 00 05 61 08 95 90 73 00");
		builder.setBytes("0x6200", "88 00 00"); // FETCH / RTN
		assertEquals(Map.of(addr("0x6008"), 1), sites("40 09 06 62 00 f0 00"));
	}

	/** Computer Math Games III and IV: the copied return address is put back at a byte that is computed. */
	@Test
	public void aTextReadThroughACopyOfTheReturnAddress() throws Exception {
		// BR >6102 / MOVE / DST @>8331,*@>8373 / CALL >6200 / CZ / BS >6119 / CEQ @>8333,>E / BS >611A /
		// RTN / DST *@>8373,@>8331 / RTN
		builder.setBytes("0x6100", "41 02 35 00 14 af 11 43 02 bd 31 90 73 06 62 00 8e 07 61 19 " +
			"d6 33 0e 61 1a 00 bd 90 73 31 00");
		builder.setBytes("0x6200", "be 07 01 a6 33 f1 00"); // ST / SUB @>8333,>F1 / RTN
		assertEquals(Map.of(addr("0x6003"), 3), sites("f2 38 ff 00"));
		builder.setBytes("0x6200", "be 07 01 a6 33 f0 00"); // >FE ends it
		assertEquals(Map.of(addr("0x6003"), 2), sites("f2 fe ff 00"));
		builder.setBytes("0x6200", "be 07 01 a6 34 f1 00"); // another cell: the end is not known
		assertEquals(Map.of(), sites("f2 38 ff 00"));
	}

	/** The console's GROM is not loaded: >0010 is known to take a byte, >0018 none. */
	@Test
	public void consoleRoutines() throws Exception {
		builder.setBytes("0x6100", "06 00 18 06 00 10 08 88 00 00"); // CALL, CALL and >08, FETCH, RTN
		assertEquals(Map.of(addr("0x6003"), 1, addr("0x6106"), 1), sites("f0 00"));
	}

	/** >001A and >001C take two; >001C is an error, after which nothing goes on. */
	@Test
	public void consoleRoutinesThatFetch() throws Exception {
		builder.setBytes("0x6100", "06 00 1a 01 02 88 00 00"); // CALL and two bytes, FETCH, RTN
		assertEquals(Map.of(addr("0x6003"), 1, addr("0x6103"), 2), sites("f0 00"));
		builder.setBytes("0x6100", "06 00 1c 88 00 00 00 00");
		assertEquals(Map.of(addr("0x6103"), 2), sites("00 00"));
	}

	/** >001E runs a BASIC program; code follows only when the program is not there itself. */
	@Test
	public void aBasicProgramAfterItsCall() throws Exception {
		builder.setBytes("0x6200", "00 14 62 09 00 0a 62 00"); // lines 20 and 10
		builder.setBytes("0x6000", "06 00 1e 62 00 62 07 05 60 20");
		GplInlineBytes counter = new GplInlineBytes(program);
		assertEquals(Map.of(addr("0x6003"), 4), counter.sites(List.of(addr("0x6000"))));
		assertTrue(counter.reached().containsKey(addr("0x6007")));
		builder.setBytes("0x6206", "60 07");
		counter = new GplInlineBytes(program);
		assertEquals(Map.of(addr("0x6003"), 4), counter.sites(List.of(addr("0x6000"))));
		assertEquals(1, counter.reached().size());
	}

	/** Household Budget Management: a loop up to >FF, with other tests and a call between. */
	@Test
	public void aLanguageUpToAnEndByte() throws Exception {
		// FETCH @>8329 / CALL >6200 / CHE @>8329,>E0 / BS >610E / CLR @>8330 / BR >6100 / CEQ @>8329,>FF / BR >6100 / RTN
		builder.setBytes("0x6100", "88 29 06 62 00 ca 29 e0 61 0e 86 30 41 00 d6 29 ff 41 00 00");
		builder.setBytes("0x6200", "86 31 00"); // CLR @>8331 / RTN
		assertEquals(Map.of(addr("0x6003"), 4), sites("01 e5 02 ff 00"));
		builder.setBytes("0x6200", "86 29 00"); // changes the byte: the end is not known
		assertEquals(Map.of(), sites("01 e5 02 ff 00"));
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

	/** The way to an error exit says nothing about how many bytes the routine takes when all is well. */
	@Test
	public void aRoutineThatCanGiveUpItsCallers() throws Exception {
		builder.setBytes("0x6100", "88 00 8e 01 61 07 00 be 73 8a 88 01 06 00 1c"); // ... BS >6107, RTN, ST ...
		assertEquals(Map.of(addr("0x6003"), 1, addr("0x610f"), 2), sites("f0 00"));
	}

	/** One that then returns goes to the outermost caller, which can be this one. */
	@Test
	public void aRoutineThatReturnsToTheOutermostCaller() throws Exception {
		builder.setBytes("0x6100", "88 00 be 73 80 00"); // FETCH, ST @>8373,>80, RTN
		builder.setBytes("0x6000", "06 61 00 f0 00");
		analyze();
		assertEquals(addr("0x6004"), program.getListing().getInstructionAt(addr("0x6000")).getFallThrough());
	}

	/** An error exit takes the number of the error, empties the stack of return addresses and goes on. */
	@Test
	public void aRoutineThatGivesUpItsCallers() throws Exception {
		builder.setBytes("0x6100", "88 00 be 73 8a 05 62 00"); // FETCH, ST @>8373,>8A, B >6200
		builder.setBytes("0x6200", "88 01 06 00 1c"); // FETCH of another byte, CALL >001C
		assertEquals(Map.of(addr("0x6003"), 1, addr("0x6205"), 2), sites("f0 06 61 00 f1"));
		builder.setBytes("0x6000", "8e 00 60 08 06 61 00 f0 06 61 00 f1"); // CZ, BS over the first call
		analyze();
		assertNull(program.getListing().getInstructionAt(addr("0x6004")).getFallThrough());
		assertTrue(program.getListing().getDataAt(addr("0x6007")).isDefined());
		assertNotNull(program.getListing().getInstructionAt(addr("0x6008")));
	}

	/** XML >74 takes a byte and XML >7E as many as its first one says, in a title that has these routines. */
	@Test
	public void machineCodeOfExtendedBasic() throws Exception {
		builder.setBytes("0x6000", "0f 74 b6 0f 7e 00 b3 0f 7e 01 0f 7e 02 01 02 03 0f 84 03 08 04 0f 75 0f 74 b6");
		List<Address> start = List.of(addr("0x6000"));
		assertEquals(Map.of(), new GplInlineBytes(program).sites(start));
		extendedBasic();
		assertEquals(Map.of(addr("0x6002"), 1, addr("0x6005"), 2, addr("0x6009"), 1, addr("0x600c"), 4,
			addr("0x6012"), 3), new GplInlineBytes(program).sites(start));
	}

	/** XML >8F with >02 goes to one of the BRs after it, each of which jumps. */
	@Test
	public void aCaseInMachineCode() throws Exception {
		builder.setBytes("0x6000", "0f 8f 00 0f 8f 02 41 00 41 10 41 20 00");
		builder.setBytes("0x6100", "00");
		builder.setBytes("0x6110", "0f 75 00");
		builder.setBytes("0x6120", "00");
		extendedBasic();
		analyze();
		analyze();
		var listing = program.getListing();
		assertEquals(addr("0x6006"), listing.getInstructionAt(addr("0x6003")).getFallThrough());
		assertEquals(Set.of(addr("0x6006"), addr("0x6008"), addr("0x600a")),
			Set.of(listing.getInstructionAt(addr("0x6003")).getFlows()));
		for (String at : new String[] { "0x6100", "0x6110", "0x6120" }) {
			assertNotNull(at, listing.getInstructionAt(addr(at)));
		}
		assertNull(listing.getInstructionAt(addr("0x600c")));
		assertNull(listing.getInstructionAt(addr("0x6110")).getFallThrough());
	}

	private void extendedBasic() throws Exception {
		inTx(program, "title", () -> program.getOptions(Program.PROGRAM_INFO)
				.setString(TiGromLoader.GROM_PROPERTY, "program \"TI EXTENDED BASIC\" >6000"));
	}

	private void analyze() throws Exception {
		inTx(program, "analyze", () -> {
			program.getSymbolTable().addExternalEntryPoint(addr("0x6000"));
			var log = new MessageLog();
			AddressSet all = new AddressSet(program.getMemory());
			new GplArgumentDataAnalyzer().added(program, all, TaskMonitor.DUMMY, log);
			new DisassembleCommand(addr("0x6000"), null, true).applyTo(program);
			new GplInlineBytesAnalyzer().added(program, all, TaskMonitor.DUMMY, log);
			new GplInlineBytesAnalyzer().added(program, all, TaskMonitor.DUMMY, log);
		});
	}

	/** The bytes are data, the code goes on after them, and a CASE has its row and no more. */
	@Test
	public void theAnalyzersLayTheBytesOut() throws Exception {
		builder.setBytes("0x6100", "88 00 88 01 00");
		builder.setBytes("0x6000", "06 61 00 f0 f1 8a 00 41 00 41 00 00");
		analyze();
		var listing = program.getListing();
		assertTrue(listing.getDataAt(addr("0x6003")).isDefined());
		assertTrue(listing.getDataAt(addr("0x6004")).isDefined());
		assertEquals(addr("0x6005"), listing.getInstructionAt(addr("0x6000")).getFallThrough());
		assertEquals("CASE", listing.getInstructionAt(addr("0x6005")).getMnemonicString());
		Reference[] row = program.getReferenceManager().getReferencesFrom(addr("0x6005"));
		assertEquals(2, List.of(row).stream().filter(r -> r.getReferenceType().isJump()).count());
	}
}
