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
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;

import org.junit.Before;
import org.junit.Test;

import com.google.gson.JsonObject;

import ghidra.program.model.address.Address;

import retromachines.banking.BankState;
import retromachines.banking.strategy.MemoryLatchBankSwitchStrategy;
import retromachines.dataflow.HelperArgumentRecovery.CallEffect;
import retromachines.dataflow.HelperDiscovery.HelperModel;
import retromachines.support.AbstractProgramTest;

/**
 * A latch helper that switches to its caller's bank, does some work and then leaves a fixed bank
 * (bead grm-s91l), in the shape of Wizards &amp; Warriors' copy helper. Its two writes store
 * different registers, so the model has no argument register. The bytes are made for this test.
 */
public class LastWriteConstantHelperProgramTest extends AbstractProgramTest {

	@Before
	public void setUp() throws Exception {
		builder = newBuilder("Test", "6502:LE:16:default");
		builder.createMemory("PRG", "0x8000", 0x8000);
		program = builder.getProgram();
		// LDA #$01 / LDX #$10 / JSR $9100
		builder.setBytes("0x8000", "a9 01 a2 10 20 00 91", true);
	}

	private CallEffect effect(String helperBytes, String... sites) throws Exception {
		builder.setBytes("0x9100", helperBytes, true);
		builder.createFunction("0x9100");
		JsonObject params = new JsonObject();
		params.addProperty("start", 0xC000);
		params.addProperty("end", 0xFFFF);
		MemoryLatchBankSwitchStrategy strategy = new MemoryLatchBankSwitchStrategy();
		strategy.configure(program, params, 7);
		List<Address> at = new ArrayList<>();
		for (String s : sites) {
			at.add(builder.addr(s));
		}
		HelperModel helper = new HelperModel(null, builder.addr("0x9100"), null, null, 7, 0,
			strategy, at.get(at.size() - 1), at.get(0), null, at);
		return HelperArgumentRecovery.recoverCallArgument(program, instructionAt("0x8004"), helper,
			BankState.unknown(), new HashMap<>(), new HashMap<>());
	}

	@Test
	public void theCountdownsZeroIsTheBankAfterTheCall() throws Exception {
		// STA $C000 / L: LDA ($64),Y / STA $2007 / INY / DEX / BNE L / STX $C000 / RTS
		CallEffect e = effect("8d 00 c0 b1 64 8d 07 20 c8 ca d0 f7 8e 00 c0 60", "0x9100",
			"0x910c");
		assertTrue(e.argumentResolved());
		assertEquals(new BankState(7, 0), e.state());
	}

	@Test
	public void aReturnBeforeTheLastWriteLeavesItUnknown() throws Exception {
		// STA $C000 / BMI out / LDX #$00 / STX $C000 / out: RTS
		CallEffect e = effect("8d 00 c0 30 05 a2 00 8e 00 c0 60", "0x9100", "0x9107");
		assertFalse(e.argumentResolved());
		assertEquals(0, e.state().knownMask());
	}

	@Test
	public void twoLastWritesKeepTheBitsTheyShare() throws Exception {
		// STA $C000 / BMI b / LDX #$02 / STX $C000 / RTS / b: LDY #$03 / STY $C000 / RTS
		CallEffect e = effect("8d 00 c0 30 06 a2 02 8e 00 c0 60 a0 03 8c 00 c0 60", "0x9100",
			"0x9107", "0x910d");
		assertEquals(new BankState(6, 2), e.state());
	}

	@Test
	public void aCallInTheBodyDeclines() throws Exception {
		// STA $C000 / JSR $9200 / LDX #$00 / STX $C000 / RTS: $9200 is not followed
		builder.setBytes("0x9200", "60", true);
		CallEffect e = effect("8d 00 c0 20 00 92 a2 00 8e 00 c0 60", "0x9100", "0x9108");
		assertFalse(e.argumentResolved());
	}
}
