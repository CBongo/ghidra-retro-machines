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
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertThrows;

import org.junit.Before;
import org.junit.Test;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;

import ghidra.program.database.ProgramBuilder;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.listing.Instruction;

import retromachines.support.AbstractBundledLanguageTest;
import retromachines.banking.MechanismState;
/**
 * {@link SoftSwitchBankSwitchStrategy} on a 6502 program (bead grm-1.10.8): the Apple IIe language
 * card and write-only switches, with the Apple field layout (LCRAM bit 0, LCWRITE 1, LCBANK1 2,
 * ALTZP 3, RAMRD 4, RAMWRT 5, STORE80 6).
 */
public class SoftSwitchBankSwitchStrategyTest extends AbstractBundledLanguageTest {

	private static final int LCRAM = 1;
	private static final int LCWRITE = 2;
	private static final int LCBANK1 = 4;
	private static final int RAMRD = 0x10;
	private static final String[] FIELDS = { "LCRAM", "LCWRITE", "LCBANK1", "ALTZP", "RAMRD",
		"RAMWRT", "STORE80" };

	private ProgramBuilder builder;
	private ProgramDB program;
	private SoftSwitchBankSwitchStrategy strategy;
	private int next;

	@Before
	public void setUp() throws Exception {
		builder = newBuilder("Test", "6502:LE:16:default");
		builder.createMemory(".text", "0x8000", 0x1000);
		program = builder.getProgram();
		strategy = new SoftSwitchBankSwitchStrategy();
		strategy.configure(program, appleParams(), 0x7F);
	}

	private static JsonObject layout() {
		JsonObject layout = new JsonObject();
		for (int i = 0; i < FIELDS.length; i++) {
			JsonObject f = new JsonObject();
			f.addProperty("lsb", i);
			f.addProperty("width", 1);
			layout.add(FIELDS[i], f);
		}
		return layout;
	}

	private static JsonObject entry(long address, String access, String field, int value) {
		JsonObject e = new JsonObject();
		e.addProperty("address", address);
		e.addProperty("access", access);
		JsonObject sets = new JsonObject();
		sets.addProperty(field, value);
		e.add("sets", sets);
		return e;
	}

	private static JsonObject appleParams() {
		JsonArray entries = new JsonArray();
		for (int n = 0; n < 16; n++) {
			JsonObject e = new JsonObject();
			e.addProperty("address", 0xC080 + n);
			e.addProperty("access", "any");
			JsonObject sets = new JsonObject();
			sets.addProperty("LCRAM", (n & 3) == 0 || (n & 3) == 3 ? 1 : 0);
			sets.addProperty("LCWRITE", (n & 3) == 1 || (n & 3) == 3 ? 1 : 0);
			sets.addProperty("LCBANK1", (n & 8) != 0 ? 1 : 0);
			e.add("sets", sets);
			entries.add(e);
		}
		entries.add(entry(0xC002, "write", "RAMRD", 0));
		entries.add(entry(0xC003, "write", "RAMRD", 1));
		JsonObject params = new JsonObject();
		params.add("entries", entries);
		params.add("_field_layout", layout());
		return params;
	}

	private MechanismState run(String bytes) throws Exception {
		return run(bytes, MechanismState.unknown());
	}

	private MechanismState run(String bytes, MechanismState in) throws Exception {
		String at = "0x" + Integer.toHexString(0x8000 + 0x10 * next++);
		builder.setBytes(at, bytes, true);
		Instruction instr = program.getListing().getInstructionAt(builder.addr(at));
		assertNotNull("did not disassemble: " + bytes, instr);
		BankSwitchStrategy.SwitchOutcome outcome = strategy.computeSwitchOutcome(program, instr, in);
		if (outcome == null) {
			return null;
		}
		assertEquals(BankSwitchStrategy.ValueStop.RESOLVED, outcome.stop());
		return outcome.value();
	}

	@Test
	public void ldaC083EnablesRamReadAndWriteInBank2() throws Exception {
		MechanismState s = run("ad 83 c0");
		assertEquals(LCRAM | LCWRITE | LCBANK1, s.knownMask());
		assertEquals(LCRAM | LCWRITE, s.bits());
	}

	@Test
	public void bitC082ReadsRomWriteProtected() throws Exception {
		MechanismState s = run("2c 82 c0");
		assertEquals(LCRAM | LCWRITE | LCBANK1, s.knownMask());
		assertEquals(0, s.bits());
	}

	@Test
	public void ldaC08bSelectsBank1() throws Exception {
		MechanismState s = run("ad 8b c0");
		assertEquals(LCBANK1 | LCRAM | LCWRITE, s.bits());
	}

	@Test
	public void staC003SetsRamrdButLdaC003IsNotASwitch() throws Exception {
		MechanismState s = run("8d 03 c0");
		assertEquals(RAMRD, s.knownMask());
		assertEquals(RAMRD, s.bits());
		assertNull(run("ad 03 c0"));
	}

	@Test
	public void indexedFormIsNotASwitch() throws Exception {
		assertNull(run("bd 80 c0")); // LDA $C080,X
	}

	@Test
	public void readModifyWriteCounts() throws Exception {
		MechanismState s = run("ee 83 c0"); // INC $C083
		assertEquals(LCRAM | LCWRITE, s.bits());
	}

	@Test
	public void echoesTheInStateOnOtherBits() throws Exception {
		MechanismState s = run("8d 03 c0", MechanismState.fullyKnown(LCRAM, LCRAM));
		assertEquals(RAMRD | LCRAM, s.knownMask());
		assertEquals(RAMRD | LCRAM, s.bits());
	}

	@Test
	public void callsAndJumpsAreNotSwitches() throws Exception {
		assertNull(run("20 83 c0")); // JSR $C083
		assertNull(run("4c 83 c0")); // JMP $C083
	}

	@Test
	public void configureRejectsBadParams() {
		SoftSwitchBankSwitchStrategy s = new SoftSwitchBankSwitchStrategy();
		JsonObject unknownField = withEntries(entry(0xC080, "any", "NOPE", 1));
		assertThrows(IllegalArgumentException.class, () -> s.configure(program, unknownField, 0x7F));
		JsonObject badAccess = withEntries(entry(0xC080, "poke", "LCRAM", 1));
		assertThrows(IllegalArgumentException.class, () -> s.configure(program, badAccess, 0x7F));
		JsonObject dup = withEntries(entry(0xC080, "read", "LCRAM", 1),
			entry(0xC080, "any", "LCRAM", 0));
		assertThrows(IllegalArgumentException.class, () -> s.configure(program, dup, 0x7F));
		JsonObject tooBig = withEntries(entry(0xC080, "any", "LCRAM", 2));
		assertThrows(IllegalArgumentException.class, () -> s.configure(program, tooBig, 0x7F));
		// read and write at one address are distinct pairs
		JsonObject ok = withEntries(entry(0xC080, "read", "LCRAM", 1),
			entry(0xC080, "write", "LCRAM", 0));
		s.configure(program, ok, 0x7F);
	}

	private static JsonObject withEntries(JsonObject... es) {
		JsonArray a = new JsonArray();
		for (JsonObject e : es) {
			a.add(e);
		}
		JsonObject p = new JsonObject();
		p.add("entries", a);
		p.add("_field_layout", layout());
		return p;
	}
}
