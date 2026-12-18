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

import org.junit.Before;
import org.junit.Test;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;


import retromachines.support.AbstractProgramTest;
import retromachines.banking.MechanismState;
/**
 * Pins {@link SerialShiftBankSwitchStrategy}'s handling of a read-modify-write into the MMC1
 * shift-register range (bead grm-4kc) -- the self-modifying reset idiom, which used to poison
 * the whole mechanism at the one instruction whose value is most determinable.
 * <p>
 * This is the first JUnit coverage this strategy has had; before it, serial-shift was exercised
 * only by the headless {@code nesserialtest}/{@code nesmmc1test} fixtures.
 * <p>
 * <b>Fixture technique.</b> The idiom needs an instruction that writes a byte inside its own
 * encoding, with a CHOSEN value. Pointing an {@code INC} at its own address always reads the
 * opcode {@code $EE} (that is bionic's real case, and it is tested), so to reach other bytes the
 * tests point the instruction at its own OPERAND-LOW byte and pick the address so that byte is
 * the value under test: {@code INC $80FF} placed at {@code $80FE} encodes {@code EE FF 80}, so
 * the byte it reads at {@code $80FF} is {@code $FF}. That is how Bill &amp; Ted's and
 * Shinsenden's documented cases are reproduced exactly.
 * <p>
 * Every case runs against an in-state where all three fields are KNOWN, so a poison is visible
 * as knowledge being destroyed rather than merely absent.
 */
public class SerialShiftStrategyProgramTest extends AbstractProgramTest {

	/** mirroring(2) | prg_mode(2) | prg_bank(5), matching machines/nes-mmc1.yaml. */
	private static final int STATE_MASK = 0x1FF;
	private static final int PRG_MODE_MASK = 0x0C;
	private static final int PRG_MODE_3 = 3 << 2;


	@Before
	public void setUp() throws Exception {
		builder = newBuilder("Test", "6502:LE:16:default");
		builder.createMemory("PRG", "0x8000", 0x8000);
		program = builder.getProgram();
	}

	private static JsonObject pos(int lsb, int width) {
		JsonObject o = new JsonObject();
		o.addProperty("lsb", lsb);
		o.addProperty("width", width);
		return o;
	}

	private static JsonObject field(String name, int shift, int bits) {
		JsonObject o = new JsonObject();
		o.addProperty("name", name);
		o.addProperty("shift", shift);
		o.addProperty("bits", bits);
		return o;
	}

	private static JsonObject target(JsonObject... fields) {
		JsonArray arr = new JsonArray();
		for (JsonObject f : fields) {
			arr.add(f);
		}
		JsonObject o = new JsonObject();
		o.add("fields", arr);
		return o;
	}

	/** The real MMC1 mechanism: whole-range serial port, Control + PRG targets, bit-7 reset. */
	private SerialShiftBankSwitchStrategy mmc1() {
		JsonObject layout = new JsonObject();
		layout.add("mirroring", pos(0, 2));
		layout.add("prg_mode", pos(2, 2));
		layout.add("prg_bank", pos(4, 5));

		JsonObject targets = new JsonObject();
		targets.add("0", target(field("mirroring", 0, 2), field("prg_mode", 2, 2)));
		targets.add("3", target(field("prg_bank", 0, 5)));

		JsonObject reset = new JsonObject();
		reset.addProperty("prg_mode", 3);

		JsonObject params = new JsonObject();
		params.addProperty("start", 0x8000);
		params.addProperty("end", 0xFFFF);
		params.add("_field_layout", layout);
		params.add("targets", targets);
		params.add("reset", reset);

		SerialShiftBankSwitchStrategy strategy = new SerialShiftBankSwitchStrategy();
		strategy.configure(program, params, STATE_MASK);
		return strategy;
	}

	/** Everything known and zero, so a poison shows up as knowledge destroyed. */
	private static MechanismState allKnownZero() {
		return MechanismState.fullyKnown(STATE_MASK, 0);
	}

	/**
	 * Runs the strategy over the instruction at {@code address} and asserts it was recognized
	 * as a mechanism write at all -- if it was not, the fixture failed to produce a write
	 * reference and the test would otherwise pass vacuously.
	 */
	private MechanismState switchAt(String address) {
		MechanismState result = mmc1().computeSwitch(program, instructionAt(address), allKnownZero());
		assertNotNull("fixture produced no mechanism write at " + address +
			" -- no write reference? the test would prove nothing", result);
		return result;
	}

	private void assertReset(MechanismState result) {
		assertEquals("prg_mode should be fully known after a reset: " + result, PRG_MODE_MASK,
			result.knownMask() & PRG_MODE_MASK);
		assertEquals("reset must deposit prg_mode=3: " + result, PRG_MODE_3,
			result.bits() & PRG_MODE_MASK);
	}

	private void assertPoisoned(MechanismState result) {
		assertEquals("every tracked field should have been poisoned: " + result, 0,
			result.knownMask());
	}

	// ------------------------------------------------------------------
	// Tier A -- the first bus write is the unmodified byte, whatever the op
	// ------------------------------------------------------------------

	/**
	 * Bionic Commando's actual RESET, byte for byte: {@code $FFE1: EE E1 FF  INC $FFE1}, an
	 * INC on its own opcode. Here at {@code $8010} so the encoding is identical in shape.
	 * {@code $EE} has bit 7 set, so it resets the shifter and forces prg_mode=3.
	 */
	@Test
	public void incOnItsOwnOpcodeIsAReset() throws Exception {
		builder.setBytes("0x8010", "ee 10 80", true); // INC $8010 -- reads its own $EE

		assertReset(switchAt("0x8010"));
	}

	/**
	 * Bill &amp; Ted's Excellent Adventure: INC on a location holding {@code $FF}, so the two
	 * bus writes are {@code $FF} then {@code $00} -- bit 7 set, then clear. The wiki says the
	 * second write is ignored for data and that a bit-7 reset is never ignored, so this IS a
	 * reset. It is the case that proves the rule must be an OR: requiring bit 7 in BOTH writes
	 * would decline a reset a real game depends on.
	 */
	@Test
	public void incOnAnFfByteIsAResetEvenThoughTheSecondWriteIsZero() throws Exception {
		builder.setBytes("0x80fe", "ee ff 80", true); // INC $80FF -- reads its own operand $FF

		assertReset(switchAt("0x80fe"));
	}

	/**
	 * Tier A asks nothing about the operation, which is the whole point: a bit-7-set first
	 * write resets whatever the instruction does with the value afterwards. {@code LSR} can
	 * never SET bit 7, so under a result-only rule this would be declined.
	 */
	@Test
	public void lsrOnAByteWithBit7SetIsStillAReset() throws Exception {
		builder.setBytes("0x80fe", "4e ff 80", true); // LSR $80FF -- reads its own operand $FF

		assertReset(switchAt("0x80fe"));
	}

	// ------------------------------------------------------------------
	// Tier B -- bit 7 arrives on the second write (INC/DEC only)
	// ------------------------------------------------------------------

	/** Shinsenden's direction: clear then set. {@code $7F + 1 = $80}, so the second write resets. */
	@Test
	public void incThatCarriesIntoBit7IsAReset() throws Exception {
		builder.setBytes("0x807e", "ee 7f 80", true); // INC $807F -- reads its own operand $7F

		assertReset(switchAt("0x807e"));
	}

	/** {@code DEC $00 = $FF}: the other way to set bit 7 on the second write. */
	@Test
	public void decThatBorrowsIntoBit7IsAReset() throws Exception {
		builder.setBytes("0x80ff", "ce 00 81", true); // DEC $8100 -- reads its own operand $00

		assertReset(switchAt("0x80ff"));
	}

	/** Neither write sets bit 7: a data write whose shifted contribution cannot be attributed. */
	@Test
	public void incWithBit7ClearInBothWritesPoisons() throws Exception {
		builder.setBytes("0x807d", "ee 7e 80", true); // INC $807E -- reads its own operand $7E

		assertPoisoned(switchAt("0x807d"));
	}

	// ------------------------------------------------------------------
	// Deliberately not modeled -- pinned so adding them is a conscious act
	// ------------------------------------------------------------------

	/**
	 * {@code ASL $7F = $FE}, so the true answer is "reset" -- but no surveyed game spells the
	 * reset with a shift, and the fallback already raises a WARNING bookmark, so an instance
	 * would surface rather than hide. This test exists so that adding {@code ASL}/{@code ROL}
	 * later is a deliberate change with a failing assertion to flip, not an accident.
	 */
	@Test
	public void aslThatWouldCarryBit6IntoBit7IsNotModeled() throws Exception {
		builder.setBytes("0x807e", "0e 7f 80", true); // ASL $807F -- reads its own operand $7F

		assertPoisoned(switchAt("0x807e"));
	}

	/** {@code ROR} puts the CARRY in bit 7, which is genuinely underivable here. */
	@Test
	public void rorWithBit7ClearIsNotModeled() throws Exception {
		builder.setBytes("0x807e", "6e 7f 80", true); // ROR $807F -- reads its own operand $7F

		assertPoisoned(switchAt("0x807e"));
	}

	/**
	 * A read-modify-write whose target is in ANOTHER 16K region than the instruction. Which
	 * bank is mapped there depends on the PRG mode and bank, so the byte is not derivable --
	 * even though the listing holds a bit-7-set {@code $FF} there, it stays declined.
	 */
	@Test
	public void rmwIntoAnotherRegionStillPoisons() throws Exception {
		builder.setBytes("0xc000", "ff", true);
		builder.setBytes("0x8010", "ee 00 c0", true); // INC $C000 -- another 16K region

		assertPoisoned(switchAt("0x8010"));
	}

	/**
	 * Dr. Mario's RESET (grm-dos9.8): {@code ff16: INC $FF00}, where {@code $FF00} holds
	 * {@code $D8} -- RESET's own {@code CLD}. Same 16K region as the instruction, so the same
	 * bank in every MMC1 mode; the dummy write has bit 7 set.
	 */
	@Test
	public void rmwInTheSameRegionReadsTheInstructionsBank() throws Exception {
		builder.setBytes("0xff00", "d8", true);
		builder.setBytes("0xff16", "ee 00 ff", true); // INC $FF00

		assertReset(switchAt("0xff16"));
	}

	/** Same region, bit 7 clear in both writes: still a poison, not a guess. */
	@Test
	public void rmwInTheSameRegionWithBit7ClearStillPoisons() throws Exception {
		builder.setBytes("0xff00", "10", true);
		builder.setBytes("0xff16", "ee 00 ff", true); // INC $FF00 -- $10 then $11

		assertPoisoned(switchAt("0xff16"));
	}

	// ------------------------------------------------------------------
	// The ordinary path must not regress
	// ------------------------------------------------------------------

	/** The STA spelling of the same reset (Zelda/Metroid's quad-reset) is untouched. */
	@Test
	public void plainBit7StoreIsStillAReset() throws Exception {
		builder.setBytes("0x8000", "a9 80", true); // LDA #$80
		builder.setBytes("0x8002", "8d 00 80", true); // STA $8000

		assertReset(switchAt("0x8002"));
	}

	/** A bit-7-clear store that is not part of a 5-write chain still poisons. */
	@Test
	public void isolatedBit7ClearStoreStillPoisons() throws Exception {
		builder.setBytes("0x8000", "a9 02", true); // LDA #$02
		builder.setBytes("0x8002", "8d 00 80", true); // STA $8000

		assertPoisoned(switchAt("0x8002"));
	}

	// ------------------------------------------------------------------
	// Recognizer A2 (grm-hsv.7): unknown bit 7 in a repeated-value run, prg_mode known 3
	// ------------------------------------------------------------------

	/** Everything known, prg_mode = 3: a reset would change no tracked field. */
	private static MechanismState knownWithPrgMode3() {
		return MechanismState.fullyKnown(STATE_MASK, PRG_MODE_3 | 0x01 | (0x05 << 4));
	}

	/** {@code PLA} then five {@code STA}s to {@code addr}: A is unknown, bit 7 included. */
	private void repeatRunOfUnknownA(int addr) throws Exception {
		builder.setBytes("0x8000", "68", true); // PLA
		String lo = String.format("%02x", addr & 0xFF);
		String hi = String.format("%02x", (addr >> 8) & 0xFF);
		for (int i = 0; i < 5; i++) {
			builder.setBytes(String.format("0x%04x", 0x8001 + 3 * i), "8d " + lo + " " + hi, true);
		}
	}

	private MechanismState switchAt(String address, MechanismState in) {
		MechanismState result = mmc1().computeSwitch(program, instructionAt(address), in);
		assertNotNull("fixture produced no mechanism write at " + address, result);
		return result;
	}

	/**
	 * ff1 fe5b's shape: five stores of one unknown A to a CHR register. All five share bit 7,
	 * so all reset or none does; with prg_mode already 3 a reset changes nothing tracked, and a
	 * CHR commit is discarded. Every write echoes the in-state.
	 */
	@Test
	public void unknownBit7RepeatRunToChrEchoesWhenPrgModeIs3() throws Exception {
		repeatRunOfUnknownA(0xBFFF);
		for (int i = 0; i < 5; i++) {
			String at = String.format("0x%04x", 0x8001 + 3 * i);
			assertEquals("write " + (i + 1) + " must echo", knownWithPrgMode3(),
				switchAt(at, knownWithPrgMode3()));
		}
	}

	/**
	 * ff1 fe5b-fe76 byte for byte in shape: after {@code JSR $fe06} (A unknown to the scanner),
	 * five {@code STA $BFFF} then five {@code STA $DFFF}. One run of ten, two CHR commits; every
	 * store echoes.
	 */
	@Test
	public void unknownBit7TenStoreRunIsTwoCommits() throws Exception {
		builder.setBytes("0x8000", "68", true); // PLA
		for (int i = 0; i < 10; i++) {
			builder.setBytes(String.format("0x%04x", 0x8001 + 3 * i),
				i < 5 ? "8d ff bf" : "8d ff df", true);
		}
		for (int i = 0; i < 10; i++) {
			String at = String.format("0x%04x", 0x8001 + 3 * i);
			assertEquals("write " + (i + 1) + " must echo", knownWithPrgMode3(),
				switchAt(at, knownWithPrgMode3()));
		}
	}

	/** A1 (bit 7 known clear) on a ten-store run: the second five commits A's bit 0 to PRG. */
	@Test
	public void knownValueTenStoreRunCommitsEachFive() throws Exception {
		builder.setBytes("0x8000", "a9 01", true); // LDA #$01
		for (int i = 0; i < 10; i++) {
			builder.setBytes(String.format("0x%04x", 0x8002 + 3 * i),
				i < 5 ? "8d ff bf" : "8d 00 e0", true);
		}
		MechanismState in = allKnownZero();
		assertEquals("write 5 (CHR0) is discarded", in, switchAt("0x800e", in));
		assertEquals("write 6 starts the PRG group", in, switchAt("0x8011", in));
		MechanismState out = switchAt("0x801d", in);
		assertEquals("prg_bank = 0x1F from five 1-bits: " + out, 0x1F << 4,
			out.bits() & (0x1F << 4));
		assertEquals(STATE_MASK, out.knownMask());
	}

	/** The precondition is load-bearing: with prg_mode 0 a reset WOULD change it, so poison. */
	@Test
	public void unknownBit7RepeatRunPoisonsWhenPrgModeIsNot3() throws Exception {
		repeatRunOfUnknownA(0xBFFF);
		assertPoisoned(switchAt("0x8001", allKnownZero()));
		assertPoisoned(switchAt("0x800d", allKnownZero()));
	}

	/**
	 * A PRG-target run: none-reset commits 0x00 or 0x1F (bit 0 unknown here), all-reset keeps
	 * prg_bank. Only prg_bank's bits are lost; mirroring and prg_mode stay known.
	 */
	@Test
	public void unknownBit7RepeatRunToPrgForgetsOnlyPrgBank() throws Exception {
		repeatRunOfUnknownA(0xE000);
		MechanismState in = knownWithPrgMode3();
		assertEquals("write 1 echoes", in, switchAt("0x8001", in));
		MechanismState out = switchAt("0x800d", in);
		assertEquals("only prg_bank is forgotten: " + out, 0x0F, out.knownMask());
		assertEquals(in.bits() & 0x0F, out.bits() & 0x0F);
	}

	/**
	 * Owner ruling 2026-11-06: STA/LSR chains are NOT covered. Write 1's bit 7 alone is
	 * unknown, and a reset there would leave the shifter part-filled after writes 2-5.
	 */
	@Test
	public void unknownBit7ShiftChainStillPoisonsWhenPrgModeIs3() throws Exception {
		builder.setBytes("0x8000", "68", true); // PLA
		builder.setBytes("0x8001", "8d 00 e0 4a 8d 00 e0 4a 8d 00 e0 4a 8d 00 e0 4a 8d 00 e0",
			true);
		assertPoisoned(switchAt("0x8001", knownWithPrgMode3()));
	}

	// ------------------------------------------------------------------
	// effectDependsOnPriorState() -- grm-izu: the fix for false "requires on entry"
	// violations: serial-shift never reads tracked state back, so an unknown outcome here
	// is never evidence a dispatch needed a state bit it lacked (see the class javadoc's
	// "Strategy-match cache compatibility" paragraph and BankSwitchStrategy's own javadoc).
	// ------------------------------------------------------------------

	/**
	 * {@code cacheable()} stays {@code false} (positions 1-4 and the poison branch echo
	 * {@code inState}), but the mechanism overrides {@code effectDependsOnPriorState()} to
	 * {@code false} explicitly rather than inheriting the {@code !cacheable()} default,
	 * because MMC1's shift register is write-only and never resolves a load back to tracked
	 * state.
	 */
	@Test
	public void effectDoesNotDependOnPriorStateEvenThoughNotCacheable() {
		SerialShiftBankSwitchStrategy strategy = mmc1();

		assertFalse("serial-shift's match/echo behavior keeps it non-cacheable",
			strategy.cacheable());
		assertFalse(
			"serial-shift's registers are write-only, so an unknown outcome is never " +
				"evidence of a missing state bit",
			strategy.effectDependsOnPriorState());
	}

	// ------------------------------------------------------------------
	// callerIndependentDeposit() -- grm-5l14: a helper call reaching a self-modifying RMW
	// reset (megaman/megaman2's RESET vector, called as a "helper" from belt-and-suspenders
	// re-resets elsewhere in each ROM) must not poison for want of an argument register the
	// mechanism never reads. See BankSwitchStrategy.callerIndependentDeposit's javadoc and
	// HelperArgumentRecovery.recoverCallArgument's argReg==null branch for how this plugs in.
	// ------------------------------------------------------------------

	/**
	 * Megaman2's actual RESET, byte for byte in shape: an {@code INC} on its own opcode. Same
	 * fixture as {@link #incOnItsOwnOpcodeIsAReset}, but asking the call-site deposit method
	 * directly rather than the direct-dataflow {@link BankSwitchStrategy#computeSwitch}.
	 */
	@Test
	public void callerIndependentDepositResetsFromSelfModifyingOpcode() throws Exception {
		builder.setBytes("0x8010", "ee 10 80", true); // INC $8010 -- reads its own $EE

		BankSwitchStrategy.HelperDeposit deposit =
			mmc1().callerIndependentDeposit(program, instructionAt("0x8010"));

		assertNotNull("the self-modifying reset idiom is caller-independent -- see grm-5l14",
			deposit);
		assertEquals("only prg_mode is owned -- mirroring/prg_bank are untouched by a reset",
			PRG_MODE_MASK, deposit.ownedMask());
		assertEquals("prg_mode should be fully known: " + deposit.value(), PRG_MODE_MASK,
			deposit.value().knownMask() & PRG_MODE_MASK);
		assertEquals("a reset deposits prg_mode=3: " + deposit.value(), PRG_MODE_3,
			deposit.value().bits() & PRG_MODE_MASK);
	}

	/** Tier B (the carry-into-bit-7 case) must resolve here exactly as it does directly. */
	@Test
	public void callerIndependentDepositResetsFromCarryIntoBit7() throws Exception {
		builder.setBytes("0x807e", "ee 7f 80", true); // INC $807F -- reads its own operand $7F

		BankSwitchStrategy.HelperDeposit deposit =
			mmc1().callerIndependentDeposit(program, instructionAt("0x807e"));

		assertNotNull(deposit);
		assertEquals(PRG_MODE_MASK, deposit.ownedMask());
		assertEquals(PRG_MODE_3, deposit.value().bits() & PRG_MODE_MASK);
	}

	/**
	 * An ordinary {@code STA} has a real argument register -- {@code recoverCallArgument} never
	 * even reaches {@code argReg == null} for it, but this method must decline anyway rather
	 * than silently discard the caller's value if it were ever asked.
	 */
	@Test
	public void callerIndependentDepositDeclinesAnOrdinaryStore() throws Exception {
		builder.setBytes("0x8000", "a9 80", true); // LDA #$80
		builder.setBytes("0x8002", "8d 00 80", true); // STA $8000

		assertNull(mmc1().callerIndependentDeposit(program, instructionAt("0x8002")));
	}

	/** An RMW this strategy cannot resolve (bit 7 clear in both writes) stays a poison, not a guess. */
	@Test
	public void callerIndependentDepositDeclinesAnUnresolvedRmw() throws Exception {
		builder.setBytes("0x807d", "ee 7e 80", true); // INC $807E -- reads its own operand $7E

		assertNull(mmc1().callerIndependentDeposit(program, instructionAt("0x807d")));
	}

	/** An RMW into another 16K region is still declined: that byte's bank is not derivable. */
	@Test
	public void callerIndependentDepositDeclinesAnRmwIntoAnotherRegion() throws Exception {
		builder.setBytes("0xc000", "ff", true);
		builder.setBytes("0x8010", "ee 00 c0", true); // INC $C000 -- another 16K region

		assertNull(mmc1().callerIndependentDeposit(program, instructionAt("0x8010")));
	}

	/** Dr. Mario's same-region reset resolves at a call site too (grm-dos9.8). */
	@Test
	public void callerIndependentDepositResetsFromTheSameRegion() throws Exception {
		builder.setBytes("0xff00", "d8", true);
		builder.setBytes("0xff16", "ee 00 ff", true); // INC $FF00

		BankSwitchStrategy.HelperDeposit deposit =
			mmc1().callerIndependentDeposit(program, instructionAt("0xff16"));

		assertNotNull(deposit);
		assertEquals(PRG_MODE_3, deposit.value().bits() & PRG_MODE_MASK);
	}

	/** An instruction that never writes the mechanism range at all is not this shape either. */
	@Test
	public void callerIndependentDepositDeclinesAnUnrelatedInstruction() throws Exception {
		builder.setBytes("0x8000", "a9 80", true); // LDA #$80 -- not a write at all

		assertNull(mmc1().callerIndependentDeposit(program, instructionAt("0x8000")));
	}
}
