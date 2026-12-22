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

import org.junit.Before;
import org.junit.Test;

import com.google.gson.JsonObject;

import generic.test.AbstractGenericTest;
import ghidra.program.database.ProgramBuilder;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;

import retromachines.support.AbstractBundledLanguageTest;
import retromachines.banking.MechanismState;
import retromachines.dataflow.PartialByte;
import retromachines.dataflow.StoredValueScanner;
/**
 * De-risks the headless Ghidra program-fixture path inside a Gradle {@code Test} task
 * (bead grm-32f.1 spike): {@link AbstractGenericTest} must bootstrap {@code Application},
 * and {@link ProgramBuilder} must resolve the shipped 6502 language, entirely outside the
 * Ghidra GUI/headless-analyzer launcher. {@code ToyProgramBuilder} is deliberately NOT used
 * here -- its {@code Toy:*:builder} pseudo-language is not part of the binary install and
 * throws {@code LanguageNotFoundException}; {@code "6502:LE:16:default"} is a real shipped
 * language and works from a plain {@code ProgramBuilder}. It extends
 * {@link AbstractBundledLanguageTest} so the whole module shares one grafted application
 * layout (bead grm-2pi).
 * <p>
 * Template: {@code ghidra.app.analyzers.CondenseFillerBytesAnalyzerTest} in the Ghidra
 * source tree (Features/Base/src/test), with {@code ToyProgramBuilder} swapped for
 * {@code ProgramBuilder} and a 6502 instruction sequence in place of its Toy-language one.
 * <p>
 * Exercises real extension logic (Option A from the task brief): builds a tiny
 * {@code LDA #imm ; STA $01} sequence and runs it through
 * {@link RegisterWriteBankSwitchStrategy#computeSwitch}, which internally delegates to the
 * package-private {@link StoredValueScanner#resolveStoredValue} backward mask-algebra
 * scan -- the same production path {@code BoardBankAnalyzer} drives.
 */
public class BankStrategyProgramTest extends AbstractBundledLanguageTest {

	private ProgramBuilder builder;
	private ProgramDB program;

	public BankStrategyProgramTest() {
		super();
	}

	@Before
	public void setUp() throws Exception {
		builder = newBuilder("Test", "6502:LE:16:default");
		builder.createMemory(".zp", "0x0", 0x100);
		builder.createMemory(".text", "0x8000", 0x1000);
		program = builder.getProgram();
	}

	@Test
	public void programResolvesShippedSixFiveOhTwoLanguageHeadlessly() {
		assertEquals("6502:LE:16:default", program.getLanguage().getLanguageID().getIdAsString());
		assertNotNull(program.getMemory().getBlock(".text"));
	}

	@Test
	public void registerWriteStrategyRecoversStoredBankValue() throws Exception {
		// LDA #$05 ; STA $01 -- the "set bank via immediate load" idiom RegisterWrite
		// BankSwitchStrategy's javadoc documents (C64 $01 port, mask == whole byte here).
		builder.setBytes("0x8000", "a9 05", true); // LDA #$05
		builder.setBytes("0x8002", "85 01", true); // STA $01

		Listing listing = program.getListing();
		Instruction storeInstr = listing.getInstructionAt(builder.addr("0x8002"));
		assertNotNull("STA $01 did not disassemble", storeInstr);

		JsonObject params = new JsonObject();
		params.addProperty("address", 1);

		RegisterWriteBankSwitchStrategy strategy = new RegisterWriteBankSwitchStrategy();
		strategy.configure(program, params, 0xFF);

		MechanismState result = strategy.computeSwitch(program, storeInstr, MechanismState.unknown());

		assertEquals(0xFF, result.knownMask());
		assertEquals(0x05, result.bits());
	}

	/** INC and DEC over all known bytes, and over partly known ones against every completion. */
	@Test
	public void stepMatchesTheArithmeticOnEveryKnownBit() {
		for (int mask = 0; mask < 256; mask++) {
			for (int bits = 0; bits < 256; bits++) {
				if ((bits & ~mask) != 0) {
					continue;
				}
				for (boolean up : new boolean[] { true, false }) {
					int same = 0xFF;
					int first = -1;
					for (int full = 0; full < 256; full++) {
						if ((full & mask) == bits) {
							int next = full + (up ? 1 : -1) & 0xFF;
							first = first < 0 ? next : first;
							same &= ~(next ^ first);
						}
					}
					PartialByte got = PartialByte.of(mask, bits).step(up);
					String what = String.format("mask %02X bits %02X up=%b", mask, bits, up);
					// Exactly the bits every possible byte agrees on.
					assertEquals(what, same & 0xFF, got.knownMask());
					assertEquals(what, first & same, got.bits() & got.knownMask());
				}
			}
		}
	}

	/** grm-1.11.6: {@code DEC $D301} (Atari OS off) and its kin step the tracked state. */
	@Test
	public void registerWriteStrategyStepsIncAndDec() throws Exception {
		builder.createMemory(".io", "0xD300", 0x100);
		builder.setBytes("0x8000", "ce 01 d3", true); // DEC $D301
		builder.setBytes("0x8003", "ee 01 d3", true); // INC $D301
		builder.setBytes("0x8006", "0e 01 d3", true); // ASL $D301
		JsonObject params = new JsonObject();
		params.addProperty("address", 0xD301);
		RegisterWriteBankSwitchStrategy strategy = new RegisterWriteBankSwitchStrategy();
		strategy.configure(program, params, 0xFF);
		Listing listing = program.getListing();
		Instruction dec = listing.getInstructionAt(builder.addr("0x8000"));
		Instruction inc = listing.getInstructionAt(builder.addr("0x8003"));

		assertEquals(MechanismState.fullyKnown(0xFF, 0xFE),
			strategy.computeSwitch(program, dec, MechanismState.fullyKnown(0xFF, 0xFF)));
		assertEquals(MechanismState.fullyKnown(0xFF, 0xFF),
			strategy.computeSwitch(program, inc, MechanismState.fullyKnown(0xFF, 0xFE)));
		// Only bit 0 known: it is all DEC needs to turn the OS off.
		MechanismState partial = strategy.computeSwitch(program, dec, new MechanismState(1, 1));
		assertEquals(1, partial.knownMask());
		assertEquals(0, partial.bits() & 1);
		assertEquals(0, strategy.computeSwitch(program, dec, MechanismState.unknown()).knownMask());
		// ASL is still not modeled.
		assertEquals(0, strategy.computeSwitch(program,
			listing.getInstructionAt(builder.addr("0x8006")),
			MechanismState.fullyKnown(0xFF, 0xFF)).knownMask());
	}
}
