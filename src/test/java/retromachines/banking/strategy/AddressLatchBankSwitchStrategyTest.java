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
package retromachines.banking.strategy;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertThrows;

import org.junit.Before;
import org.junit.Test;

import com.google.gson.JsonObject;

import ghidra.program.database.ProgramBuilder;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.listing.Instruction;

import retromachines.banking.MechanismState;
import retromachines.support.AbstractBundledLanguageTest;

/** {@link AddressLatchBankSwitchStrategy} on TMS9900 code (bead grm-1.12.10). */
public class AddressLatchBankSwitchStrategyTest extends AbstractBundledLanguageTest {

	private static final int MASK = 0x3F;

	private ProgramBuilder builder;
	private ProgramDB program;
	private AddressLatchBankSwitchStrategy strategy;
	private int next = 0xA000;

	@Before
	public void setUp() throws Exception {
		builder = newBuilder("Test", "TMS9900:BE:16:retro");
		builder.createMemory("code", "0xa000", 0x1000);
		program = builder.getProgram();
		strategy = new AddressLatchBankSwitchStrategy();
		strategy.configure(program, params(0x6000, 0x7FFF, MASK), MASK);
	}

	private static JsonObject params(int start, int end, int mask) {
		JsonObject p = new JsonObject();
		p.addProperty("start", start);
		p.addProperty("end", end);
		p.addProperty("shift", 1);
		p.addProperty("mask", mask);
		return p;
	}

	private Instruction code(String bytes) throws Exception {
		String at = "0x" + Integer.toHexString(next);
		next += 0x10;
		builder.setBytes(at, bytes, true);
		Instruction ins = program.getListing().getInstructionAt(builder.addr(at));
		assertNotNull("did not disassemble: " + bytes, ins);
		return ins;
	}

	private int bank(String bytes) throws Exception {
		BankSwitchStrategy.SwitchOutcome out =
			strategy.computeSwitchOutcome(program, code(bytes), MechanismState.unknown());
		if (out == null) {
			return -1;
		}
		assertEquals(BankSwitchStrategy.ValueStop.RESOLVED, out.stop());
		assertEquals(MASK, out.value().knownMask());
		return out.value().bits();
	}

	@Test
	public void theAddressIsTheBankWhateverIsWritten() throws Exception {
		assertEquals(1, bank("04 e0 60 02")); // CLR @>6002
		assertEquals(1, bank("07 20 60 02")); // SETO @>6002
		assertEquals(0, bank("c8 0b 60 00")); // MOV R11,@>6000
		assertEquals(1, bank("d8 0b 60 02")); // MOVB R11,@>6002
		assertEquals(63, bank("04 e0 7f fe")); // CLR @>7FFE
	}

	@Test
	public void otherAccessesAreNotSwitches() throws Exception {
		assertEquals(-1, bank("c0 60 60 02")); // MOV @>6002,R1 reads
		assertEquals(-1, bank("04 e0 83 02")); // CLR @>8302 is RAM
		assertEquals(-1, bank("04 d1")); // CLR *R1: the address is not in the instruction
		assertEquals(-1, bank("06 a0 60 02")); // BL @>6002
	}

	@Test
	public void aHelperNeedsNothingFromItsCaller() throws Exception {
		BankSwitchStrategy.HelperDeposit d =
			strategy.callerIndependentDeposit(program, code("04 e0 60 02"));
		assertEquals(MASK, d.ownedMask());
		assertEquals(1, d.value().bits());
		assertFalse(strategy.consumesHelperArgument());
		assertNull(strategy.computeSwitchOutcome(program, code("04 c1"), MechanismState.unknown()));
	}

	@Test
	public void configureRejectsBadParams() {
		AddressLatchBankSwitchStrategy s = new AddressLatchBankSwitchStrategy();
		for (JsonObject bad : new JsonObject[] { params(0x7FFF, 0x6000, MASK),
			params(0x6000, 0x7FFF, 0x7F), new JsonObject() }) {
			assertThrows(IllegalArgumentException.class, () -> s.configure(program, bad, MASK));
		}
	}
}
