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
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.junit.Before;
import org.junit.Test;

import com.google.gson.JsonObject;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;

import retromachines.banking.BankState;
import retromachines.banking.strategy.BankStrategyRegistry.ConfiguredMechanism;
import retromachines.banking.strategy.MemoryLatchBankSwitchStrategy;
import retromachines.dataflow.HelperArgumentRecovery.CallEffect;
import retromachines.dataflow.HelperDiscovery.HelperModel;
import retromachines.support.AbstractProgramTest;

/**
 * Bank helpers whose caller also chooses the bank register ({@link SlotHelpers}, bead grm-4u74), on
 * a board with two 4-bit registers: {@code $5114} is state bits 0-3 and {@code $5115} bits 4-7. The
 * helper is {@code $9100}, the caller {@code $8000}; the bytes are made for this test.
 */
public class SlotHelperProgramTest extends AbstractProgramTest {

	/** PHA / LDA $70 / BPL +3 / JSR $9200 / PLA / STA $070C,X / STA $5113,X / RTS */
	private static final String HELPER = "48 a5 70 10 03 20 00 92 68 9d 0c 07 9d 13 51 60";

	private List<ConfiguredMechanism> mechanisms;

	@Before
	public void setUp() throws Exception {
		builder = newBuilder("Test", "6502:LE:16:default");
		builder.createMemory("PRG", "0x8000", 0x8000);
		program = builder.getProgram();
		builder.setBytes("0x9200", "a5 70 29 7f 85 70 60", true); // keeps X, not A
		builder.createFunction("0x9200");
		mechanisms = new ArrayList<>();
		mechanisms.add(latch(0x5114, 0));
		mechanisms.add(latch(0x5115, 4));
	}

	private ConfiguredMechanism latch(int register, int lsb) {
		JsonObject params = new JsonObject();
		params.addProperty("start", register);
		params.addProperty("end", register);
		params.addProperty("mask", 0x0F);
		MemoryLatchBankSwitchStrategy strategy = new MemoryLatchBankSwitchStrategy();
		strategy.configure(program, params, 0x0F);
		return new ConfiguredMechanism(strategy, 0x0F << lsb, lsb);
	}

	private HelperModel model(String helperBytes, Address... switchSites) throws Exception {
		builder.setBytes("0x9100", helperBytes, true);
		Function f = builder.createFunction("0x9100");
		return SlotHelpers.withSlotHelpers(program, Map.of(), mechanisms, Set.of(switchSites))
				.get(f);
	}

	/** The effect of the {@code JSR $9100} that follows two 2-byte loads in a caller. */
	private CallEffect effect(HelperModel helper, String at, String bytes) throws Exception {
		assertNotNull(helper);
		builder.setBytes(at, bytes, true);
		return HelperArgumentRecovery.recoverCallArgument(program,
			program.getListing().getInstructionAt(builder.addr(at).add(4)), helper,
			BankState.unknown(), new HashMap<>(), new HashMap<>());
	}

	@Test
	public void theIndexChoosesTheRegister() throws Exception {
		// LDA #$1C / LDX #$01 / JSR $9100, then the same with X = 2
		HelperModel helper = model(HELPER);
		CallEffect first = effect(helper, "0x8000", "a9 1c a2 01 20 00 91");
		assertTrue(first.argumentResolved());
		assertEquals(0x0F, first.ownedMask());
		assertEquals(new BankState(0x0F, 0x0C), first.state());

		CallEffect second = effect(helper, "0x8100", "a9 1d a2 02 20 00 91");
		assertEquals(0xF0, second.ownedMask());
		assertEquals(new BankState(0xF0, 0xD0), second.state());
	}

	@Test
	public void anUnknownIndexLeavesEveryReachableRegisterUnknown() throws Exception {
		// LDX $52 / LDA #$1C
		CallEffect e = effect(model(HELPER), "0x8000", "a6 52 a9 1c 20 00 91");
		assertFalse(e.argumentResolved());
		assertEquals(0xFF, e.ownedMask());
		assertEquals(0, e.state().knownMask());
	}

	@Test
	public void anIndexThatReachesNoBankRegisterSwitchesNothing() throws Exception {
		assertEquals(0,
			effect(model(HELPER), "0x8000", "a9 1c a2 00 20 00 91").ownedMask());
	}

	@Test
	public void anUnknownBankOwnsOnlyItsOwnRegister() throws Exception {
		// LDA $54 / LDX #$02
		CallEffect e = effect(model(HELPER), "0x8000", "a5 54 a2 02 20 00 91");
		assertFalse(e.argumentResolved());
		assertEquals(0xF0, e.ownedMask());
	}

	@Test
	public void aHelperThatCanSkipTheStoreIsNotOne() throws Exception {
		// BEQ over the store / STA $5113,X / RTS
		assertNull(model("f0 03 9d 13 51 60"));
	}

	@Test
	public void aHelperThatLoadsItsOwnBankIsNotOne() throws Exception {
		assertNull(model("a9 01 9d 13 51 60"));
	}

	@Test
	public void aHelperThatSetsItsOwnIndexIsNotOne() throws Exception {
		assertNull(model("a2 01 9d 13 51 60"));
	}

	@Test
	public void aStoreThatReachesNoBankRegisterIsNotOne() throws Exception {
		assertNull(model("9d 00 03 60"));
	}

	@Test
	public void anotherSwitchInTheBodyDeclines() throws Exception {
		assertNull(model("9d 13 51 8d 14 51 60", addr(0x9103)));
	}
}
