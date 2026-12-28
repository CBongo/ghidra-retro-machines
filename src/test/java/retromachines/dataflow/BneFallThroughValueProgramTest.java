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
package retromachines.dataflow;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;
import static retromachines.dataflow.StoredValueScannerTestSupport.NO_HOOKS;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import ghidra.program.database.ProgramBuilder;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.listing.Instruction;

import retromachines.banking.MechanismState;
import retromachines.support.AbstractBundledLanguageTest;

/**
 * What a {@code BNE} that was not taken says about a register (bead grm-s91l), in the shape of
 * Wizards &amp; Warriors' copy helper: a {@code DEX / BNE} loop, then {@code STX}. The bytes are
 * made for this test.
 */
public class BneFallThroughValueProgramTest extends AbstractBundledLanguageTest {

	private ProgramBuilder builder;
	private ProgramDB program;

	@Before
	public void setUp() throws Exception {
		builder = newBuilder("Test", "6502:LE:16:default");
		uninitializedRam(builder, ".ram", "0x0", 0x800);
		builder.createMemory("PRG", "0x8000", 0x1000);
		program = builder.getProgram();
	}

	@After
	public void tearDown() {
		builder.dispose();
	}

	private void code(String addr, String hex) throws Exception {
		builder.setBytes(addr, hex, false);
		builder.disassemble(addr, hex.replace(" ", "").length() / 2, false);
	}

	/** The byte the store at {@code addr} writes, or null when it is not fully known. */
	private Integer stored(String addr, char reg) {
		Instruction store = program.getListing().getInstructionAt(builder.addr(addr));
		Integer walked = StoredValueScanner.resolveStoredValueScan(program, store, reg,
			MechanismState.unknown(), 0xFF, NO_HOOKS, RegisterEnv.NONE).value().exact();
		assertEquals("the two evaluators disagree", StoredValueScanner.constantRegisterValue(
			program, store, reg, NO_HOOKS, RegisterEnv.NONE, new StoredValueScanner.Budget(64)),
			walked);
		return walked;
	}

	@Test
	public void aFinishedCountdownLeavesZero() throws Exception {
		// L: LDA ($64),Y / STA $0207 / INY / DEX / BNE L / STX $0200
		code("0x8000", "b1 64 8d 07 02 c8 ca d0 f7 8e 00 02");
		assertEquals(Integer.valueOf(0), stored("0x8009", 'X'));
		// Y was stepped too, but the branch did not test it.
		assertNull(stored("0x8009", 'Y'));
	}

	@Test
	public void yAndAnInstructionThatSparesTheFlagsWork() throws Exception {
		// L: DEY / STA $0300,Y / BNE L / STY $0200
		code("0x8000", "88 99 00 03 d0 fa 8c 00 02");
		assertEquals(Integer.valueOf(0), stored("0x8006", 'Y'));
	}

	@Test
	public void aFinishedCountUpLeavesItsLimit() throws Exception {
		// L: INX / CPX #$06 / BNE L / STX $0200, then the same with CPX $10
		code("0x8000", "e8 e0 06 d0 fb 8e 00 02");
		assertEquals(Integer.valueOf(6), stored("0x8005", 'X'));
		code("0x8020", "e8 e4 10 d0 fb 8e 00 02");
		assertNull(stored("0x8025", 'X'));
	}

	@Test
	public void flagsSetByAnotherRegisterSayNothing() throws Exception {
		// L: DEX / LDA $10 / BNE L / STX $0200
		code("0x8000", "ca a5 10 d0 fb 8e 00 02");
		assertNull(stored("0x8005", 'X'));
	}

	@Test
	public void anotherWayToTheStoreDeclines() throws Exception {
		// L: DEX / BNE L / STX $0200, and JMP to the STX from elsewhere
		code("0x8000", "ca d0 fd 8e 00 02");
		code("0x8100", "4c 03 80");
		assertNull(stored("0x8003", 'X'));
	}

	@Test
	public void anotherWayToTheBranchDeclines() throws Exception {
		// The branch is entered with flags the DEX before it did not set.
		code("0x8000", "ca d0 fd 8e 00 02");
		code("0x8100", "4c 01 80");
		assertNull(stored("0x8003", 'X'));
	}

	@Test
	public void theTakenSideSaysNothing() throws Exception {
		// DEX / BNE $8010 / RTS; $8010: STX $0200, asked about on the arm that comes from the BNE
		code("0x8000", "ca d0 0d 60");
		code("0x8010", "8e 00 02");
		Instruction store = program.getListing().getInstructionAt(builder.addr("0x8010"));
		RegisterEnv env = RegisterEnv.onArms(
			java.util.Map.of(builder.addr("0x8010"), builder.addr("0x8001")));
		assertNull(StoredValueScanner.resolveStoredValueScan(program, store, 'X',
			MechanismState.unknown(), 0xFF, NO_HOOKS, env).value().exact());
	}
}
