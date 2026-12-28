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
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertTrue;
import static retromachines.dataflow.HelperDiscovery.calledHelper;
import static retromachines.dataflow.HelperDiscovery.findSecondTierHelpers;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

import org.junit.Before;
import org.junit.Test;

import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.symbol.SourceType;

import retromachines.dataflow.HelperDiscovery.HelperModel;
import retromachines.dataflow.HelperDiscovery.SecondTierResult;

import retromachines.support.AbstractProgramTest;
import retromachines.banking.BankDataflowEngine;
import retromachines.banking.BankState;
import retromachines.banking.strategy.BankSwitchStrategy;
/**
 * Pins {@link HelperDiscovery#findSecondTierHelpers} (bead grm-ylm6): the megaman2
 * {@code FUN_c628}/{@code FUN_c70c} shape -- a function that forwards a register argument taken
 * from ITS OWN caller into a real helper, then makes a FURTHER call to that same helper (a
 * restore) before returning -- which is exactly the shape {@link HelperDiscovery#findCallEdgeWrappers}
 * declines on ("a second known-helper call").
 * <p>
 * <b>The load-bearing property under test is the CORRECTNESS FIX, not merely admission.</b> An
 * earlier version of this pass modeled the wrapper like an ordinary call-edge wrapper --
 * {@code constState} inherited (null) and {@code argReg} set to the traced register -- which made
 * {@code BankDataflowEngine.runDataflow} deposit the RELAYED ARGUMENT as the state after the
 * wrapper's OWN call sites return: wrong, since the wrapper's further call restores a DIFFERENT,
 * fixed bank before returning. {@link #outerCallSitesGetTheRestoredConstantNeverTheRelayedArgument}
 * is the regression test for exactly that defect, and is the one this file's own review comments
 * call the important deliverable -- every other test here pins a narrower admission/decline
 * boundary, but that one pins the actual VALUE a caller of the wrapper would see.
 * <p>
 * Deliberately shaped like {@link TailCallCompositionProgramTest} and
 * {@link HelperCallEdgeWrapperProgramTest}: hand-built {@link HelperModel}s registered directly in
 * a map, driving the discovery pass with no board descriptor and no analyzer state -- the fast
 * JUnit tier. {@code switchResults} is {@code Map.of()} throughout unless a test needs it to
 * reject a candidate, for the same reason {@link HelperWrapperProgramTest} documents.
 */
public class SecondTierHelperProgramTest extends AbstractProgramTest {

	private static final int FULL_MASK = 0x0F;

	private Map<Function, HelperModel> helpers;

	@Before
	public void setUp() throws Exception {
		builder = newBuilder("Test", "6502:LE:16:default");
		builder.createMemory("PRG", "0x8000", 0x8000);
		program = builder.getProgram();
		helpers = new LinkedHashMap<>();
	}


	/**
	 * The wrapped helper: a one-instruction mechanism write ({@code STA $E000}) immediately
	 * followed by {@code RTS}, registered as a caller-dependent (argReg {@code 'A'}) helper whose
	 * {@code firstSite} is its own entry -- Mega Man 2's {@code FUN_c000} shape (recon notes:
	 * "the first instruction of FUN_c000 is STA $29", though this fixture uses an absolute
	 * mechanism address rather than modeling MMC1's actual serial shift, since only the ARGUMENT
	 * plumbing this bead changes is under test). {@code strategy} is left {@code null}, matching
	 * {@link TailCallCompositionProgramTest#argHelper}'s precedent -- {@code recoverCallArgument}
	 * (called both by {@code findSecondTierHelpers} to resolve a restore and, in production, by
	 * {@code runDataflow} for an ordinary call) falls back to the register scan alone when a
	 * helper carries no strategy, which is all a plain {@code LDA #imm} restore needs.
	 */
	private Function wrappedHelper(long at) throws Exception {
		builder.setBytes(hex(at), "8d 00 e0 60", true); // STA $E000 ; RTS
		Function f = builder.createEmptyFunction("wrapped", hex(at), 4, null);
		helpers.put(f, new HelperModel(f, f.getEntryPoint(), null, 'A', FULL_MASK, 0,
			null, f.getEntryPoint(), f.getEntryPoint(), null));
		return f;
	}

	private SecondTierResult discover() {
		return findSecondTierHelpers(program, helpers, Map.of());
	}

	// ------------------------------------------------------------------
	// The correctness fix: the wrapper's OWN model must carry the RESTORED
	// constant, never the relayed argument
	// ------------------------------------------------------------------

	/**
	 * <b>The deliverable.</b> A wrapper that relays a caller's argument into a real helper and
	 * then restores a DIFFERENT, fixed constant before returning. Two distinct outer callers
	 * relay two DIFFERENT values (0x0B and 0x03, megaman2's own real-ROM constants at
	 * {@code 8451}/{@code 96bd}) to prove the wrapper's exposed model does not vary with, and
	 * never surfaces, either one -- only the restored constant (0x0D) may ever reach a caller as
	 * post-call state.
	 * <p>
	 * This is checked at the level that actually decides {@code BankDataflowEngine.runDataflow}'s
	 * fold: that method's call-handling is exactly
	 * {@code helper.constState() != null ? new CallEffect(helper.constState(), helper.effectMask())
	 * : recoverCallArgument(...)} -- with {@code constState} set (as asserted below), the SECOND,
	 * caller-dependent branch is provably unreachable for this model, which is what makes the
	 * relayed argument structurally impossible to ship as post-call state, not merely absent from
	 * this particular fixture.
	 */
	@Test
	public void outerCallSitesGetTheRestoredConstantNeverTheRelayedArgument() throws Exception {
		wrappedHelper(0x9500);
		// The wrapper: relay is its own entry (forwards WHATEVER A holds on entry), some
		// unrelated body work, then a restore to a DIFFERENT fixed constant.
		builder.setBytes("0x9200", "20 00 95", true); // JSR $9500 <- relay, IS the entry
		builder.setBytes("0x9203", "ea", true); // NOP        <- stand-in for body work
		builder.setBytes("0x9204", "a9 0d", true); // LDA #$0D   -- restore: a DIFFERENT constant
		builder.setBytes("0x9206", "20 00 95", true); // JSR $9500  <- restore
		builder.setBytes("0x9209", "60", true); // RTS
		Function wrapper = builder.createEmptyFunction("wrapper", "0x9200", 10, null);

		// Two callers relaying two DIFFERENT arguments -- neither may ever surface as post-call
		// state at the OTHER caller, or at either one.
		builder.setBytes("0x9300", "a9 0b", true); // LDA #$0B
		builder.setBytes("0x9302", "20 00 92", true); // JSR wrapper
		builder.setBytes("0x9305", "60", true); // RTS
		builder.createEmptyFunction("callerA", "0x9300", 6, null);

		builder.setBytes("0x9310", "a9 03", true); // LDA #$03
		builder.setBytes("0x9312", "20 00 92", true); // JSR wrapper
		builder.setBytes("0x9315", "60", true); // RTS
		builder.createEmptyFunction("callerB", "0x9310", 6, null);

		SecondTierResult result = discover();
		HelperModel model = result.helpers().get(wrapper);
		assertNotNull("wrapper was not admitted", model);

		BankState restored = BankState.fullyKnown(FULL_MASK, 0x0D);
		assertEquals("the wrapper's own model must carry the RESTORED constant as constState -- "
			+ "not null (which would route outer calls through recoverCallArgument and deposit "
			+ "the relayed argument instead)", restored, model.constState());
		assertNull("argReg must be null: a constState-bearing model is never consulted for one, "
			+ "and a non-null value here would be a latent trap for a future edit", model.argReg());

		Instruction callA = program.getListing().getInstructionAt(addr(0x9302));
		Instruction callB = program.getListing().getInstructionAt(addr(0x9312));
		HelperModel resolvedFromA = calledHelper(program, callA, result.helpers());
		HelperModel resolvedFromB = calledHelper(program, callB, result.helpers());

		assertSame("callerA's JSR must resolve to the wrapper's own model", model, resolvedFromA);
		assertSame("callerB's JSR must resolve to the SAME model as callerA's -- the wrapper "
			+ "exposes exactly one exit state, not one per caller", model, resolvedFromB);
		assertEquals("callerA relayed 0x0B; the model exposed to it must still be the restored "
			+ "0x0D, never the relayed value", restored, resolvedFromA.constState());
		assertEquals("callerB relayed 0x03; the model exposed to it must still be the restored "
			+ "0x0D, never the relayed value", restored, resolvedFromB.constState());
	}

	/**
	 * When the restore call's own argument does NOT resolve, the whole wrapper must be declined
	 * -- never admitted with a guessed or absent exit state. The relay is reported as a FORWARDED
	 * site instead (bead grm-ntid), whose note says nothing about the exit state.
	 */
	@Test
	public void aFurtherCallWhoseArgumentDoesNotResolveDeclinesTheWholeWrapper() throws Exception {
		wrappedHelper(0x9500);
		builder.setBytes("0x9060", "20 00 95", true); // JSR $9500 <- relay, IS the entry
		builder.setBytes("0x9063", "ea", true); // NOP
		builder.setBytes("0x9064", "ad 34 12", true); // LDA $1234 -- opaque, unresolvable load
		builder.setBytes("0x9067", "20 00 95", true); // JSR $9500 <- restore, UNRESOLVABLE
		builder.setBytes("0x906a", "60", true); // RTS
		Function wrapper =
			builder.createEmptyFunction("wrapperUnresolvedRestore", "0x9060", 11, null);

		SecondTierResult result = discover();

		assertNull("a wrapper whose restore cannot be resolved must be declined entirely",
			result.helpers().get(wrapper));
		assertEquals("only the relay forwards the caller's register",
			Set.of(addr(0x9060)), result.forwardedSites());
	}

	// ------------------------------------------------------------------
	// Structural admission/decline boundary
	// ------------------------------------------------------------------

	/**
	 * Megaman2's {@code FUN_c628}/{@code FUN_c70c} shape byte-for-byte: the relay call IS the
	 * wrapper's own first instruction (so the caller's A must survive zero bytes to reach it --
	 * the trivial case), a NOP or two stand in for the PPU/RAM work between the two calls, then a
	 * constant restore and RTS.
	 */
	@Test
	public void theZeroLengthRelayShapeComposesTheRestoredConstant() throws Exception {
		Function wrapped = wrappedHelper(0x9500);
		builder.setBytes("0x9000", "20 00 95", true); // JSR $9500 <- relay, IS the entry
		builder.setBytes("0x9003", "ea", true); // NOP        <- stand-in for PPU/RAM work
		builder.setBytes("0x9004", "a9 0d", true); // LDA #$0D
		builder.setBytes("0x9006", "20 00 95", true); // JSR $9500 <- restore
		builder.setBytes("0x9009", "60", true); // RTS
		Function wrapper = builder.createEmptyFunction("wrapper", "0x9000", 10, null);

		SecondTierResult result = discover();

		HelperModel model = result.helpers().get(wrapper);
		assertNotNull("wrapper was not admitted as a second-tier helper", model);
		assertEquals(BankState.fullyKnown(FULL_MASK, 0x0D), model.constState());
		assertNull("argReg must be null on a constState-bearing composed model", model.argReg());
		assertNull("relay must be null -- nothing downstream consults it once constState is set",
			model.relay());
		assertNull("strategy must be null -- unused once constState is set", model.strategy());
		assertEquals(FULL_MASK, model.effectMask());
		assertTrue("the relay call site must be reported for warning suppression",
			result.relayCallSites().contains(addr(0x9000)));

		// The wrapped helper's own entry, untouched, is a no-op pass-through: findSecondTierHelpers
		// is purely additive.
		assertSame(helpers.get(wrapped), result.helpers().get(wrapped));
	}

	/**
	 * Anti-vacuity: exactly ONE call to the wrapped helper (no restore) must NOT be admitted here
	 * -- that shape is {@code findCallEdgeWrappers}' job, and this pass exists ONLY for the
	 * further-call case that one declines on.
	 */
	@Test
	public void aSingleCallWithNoFurtherCallIsNotAdmittedHere() throws Exception {
		wrappedHelper(0x9500);
		builder.setBytes("0x9010", "20 00 95", true); // JSR $9500 <- the only call
		builder.setBytes("0x9013", "60", true); // RTS
		Function wrapper = builder.createEmptyFunction("wrapperNoRestore", "0x9010", 4, null);

		SecondTierResult result = discover();

		assertNull("a single-call body belongs to findCallEdgeWrappers, not this pass",
			result.helpers().get(wrapper));
		assertTrue(result.relayCallSites().isEmpty());
	}

	/**
	 * A SECOND further call to the same wrapped helper (three calls total) is out of scope and
	 * must decline rather than guess how to fold several restores together.
	 */
	@Test
	public void aSecondFurtherCallToTheSameHelperIsRejected() throws Exception {
		wrappedHelper(0x9500);
		builder.setBytes("0x9070", "20 00 95", true); // JSR $9500 <- relay, IS the entry
		builder.setBytes("0x9073", "a9 05", true); // LDA #$05
		builder.setBytes("0x9075", "20 00 95", true); // JSR $9500 <- further call 1
		builder.setBytes("0x9078", "a9 0d", true); // LDA #$0D
		builder.setBytes("0x907a", "20 00 95", true); // JSR $9500 <- further call 2
		builder.setBytes("0x907d", "60", true); // RTS
		Function wrapper = builder.createEmptyFunction("wrapperTwoRestores", "0x9070", 14, null);

		SecondTierResult result = discover();

		assertNull("more than one further call must decline, not fold arbitrarily",
			result.helpers().get(wrapper));
		assertEquals(Set.of(addr(0x9070)), result.forwardedSites());
	}

	/** A second call to a DIFFERENT known helper stays conservative and declines. */
	@Test
	public void aSecondCallToADifferentHelperIsRejected() throws Exception {
		wrappedHelper(0x9500);
		Function otherWrapped = wrappedHelper(0x9600);
		builder.setBytes("0x9020", "20 00 95", true); // JSR $9500 <- relay
		builder.setBytes("0x9023", "20 00 96", true); // JSR $9600 <- a DIFFERENT known helper
		builder.setBytes("0x9026", "60", true); // RTS
		Function wrapper = builder.createEmptyFunction("wrapperDiffHelper", "0x9020", 7, null);

		SecondTierResult result = discover();

		assertNull("a second call to a different helper must decline, not guess",
			result.helpers().get(wrapper));
		assertSame(helpers.get(otherWrapped), result.helpers().get(otherWrapped));
	}

	/**
	 * A function that writes a mechanism of its OWN in its body is a helper, not a wrapper --
	 * {@code switchResults} says so, and that must reject regardless of any calls present.
	 */
	@Test
	public void aBodyThatWritesItsOwnMechanismIsRejected() throws Exception {
		Function wrapped = wrappedHelper(0x9500);
		builder.setBytes("0x9030", "8d 10 e0", true); // STA $E010 <- its OWN mechanism write
		builder.setBytes("0x9033", "20 00 95", true); // JSR $9500
		builder.setBytes("0x9036", "a9 0d", true); // LDA #$0D
		builder.setBytes("0x9038", "20 00 95", true); // JSR $9500 again
		builder.setBytes("0x903b", "60", true); // RTS
		Function wrapper = builder.createEmptyFunction("wrapperOwnMechanism", "0x9030", 12, null);

		Map<Address, BankDataflowEngine.SwitchResult> switchResults =
			Map.of(addr(0x9030), new BankDataflowEngine.SwitchResult(BankState.unknown(),
				FULL_MASK, 0, null, BankSwitchStrategy.ValueStop.ANALYZER_LIMIT));
		SecondTierResult result = findSecondTierHelpers(program, helpers, switchResults);

		assertNull(result.helpers().get(wrapper));
		assertSame(helpers.get(wrapped), result.helpers().get(wrapped));
	}

	// ------------------------------------------------------------------
	// The register-transfer generalization (c78d's TXA shape)
	// ------------------------------------------------------------------

	/**
	 * Mega Man 2's {@code FUN_c760}/{@code c78d} shape, WITHOUT the branch (the straight-line
	 * baseline; the diamond itself is pinned by
	 * {@link #aDiamondThatNeverWritesTheRegisterIsAdmittedWithOriginX}, bead grm-46ch): the caller supplies the bank in X, a straight run of unrelated
	 * X-preserving work happens, then {@code TXA} moves it into A immediately before the relay.
	 * Proves admission survives a register-to-register transfer -- the register is not hardcoded
	 * to the accumulator -- even though the resulting model (constState-only, per the correctness
	 * fix) no longer reports the traced register by name.
	 */
	@Test
	public void aRegisterTransferShapeIsStillAdmitted() throws Exception {
		wrappedHelper(0x9500);
		builder.setBytes("0x9040", "18", true); // CLC        -- unrelated, does not touch X
		builder.setBytes("0x9041", "98", true); // TYA        -- unrelated, does not touch X
		builder.setBytes("0x9042", "8a", true); // TXA        <- the transfer: A := X
		builder.setBytes("0x9043", "20 00 95", true); // JSR $9500  <- relay, reads A
		builder.setBytes("0x9046", "ea", true); // NOP        -- stand-in for body work
		builder.setBytes("0x9047", "a9 0d", true); // LDA #$0D
		builder.setBytes("0x9049", "20 00 95", true); // JSR $9500  <- restore
		builder.setBytes("0x904c", "60", true); // RTS
		Function wrapper = builder.createEmptyFunction("wrapperTransfer", "0x9040", 13, null);

		SecondTierResult result = discover();

		HelperModel model = result.helpers().get(wrapper);
		assertNotNull("the transfer shape must be admitted", model);
		assertEquals(BankState.fullyKnown(FULL_MASK, 0x0D), model.constState());
		assertTrue(result.relayCallSites().contains(addr(0x9043)));
	}

	// ------------------------------------------------------------------
	// Crossing a branch (bead grm-46ch): the register's origin on ALL paths
	// ------------------------------------------------------------------

	/**
	 * Megaman2's {@code FUN_c760}, diamond included (hand-trimmed: the shift/ROR prologue is
	 * dropped, the control flow and the register effects that matter are kept byte-faithful).
	 * The not-taken arm of the {@code BCC} is {@code ntArm} (exactly two bytes) followed by a
	 * {@code JMP} to the join; the taken arm is {@code LDA $09}/{@code ADC #9}; the join stores,
	 * computes with Y, then {@code TXA} and the relay -- X is never written on a default arm.
	 * Returns the wrapper (body 0x27 bytes from {@code base}); the relay is at {@code base+0x1D}.
	 */
	private Function diamondWrapper(long base, String ntArm) throws Exception {
		long join = base + 0x13;
		String jmp = String.format("4c %02x %02x", join & 0xff, join >> 8);
		builder.setBytes(hex(base),
			"a5 fd 85 09 a5 fd c9 08 90 05 " + ntArm + " " + jmp + " a5 09 69 09 " +
				"8d b6 03 18 98 65 09 85 09 8a 20 00 95 ea a9 0d 20 00 95 60",
			true);
		return builder.createEmptyFunction("diamond" + Long.toHexString(base), hex(base), 0x27,
			null);
	}

	/**
	 * <b>The deliverable of grm-46ch.</b> A diamond between entry and the relay, with X untouched
	 * on both arms, is admitted -- the origin of the relayed A is X on every path -- where the
	 * straight-line predicate declined it for having a branch at all.
	 */
	@Test
	public void aDiamondThatNeverWritesTheRegisterIsAdmittedWithOriginX() throws Exception {
		wrappedHelper(0x9500);
		Function wrapper = diamondWrapper(0x9100, "a5 09"); // LDA $09 on both arms

		assertEquals(Character.valueOf('X'), HelperDiscovery.inboundRegisterOrigin(program,
			wrapper, addr(0x911d), 'A', Map.of()));
		SecondTierResult result = discover();

		HelperModel model = result.helpers().get(wrapper);
		assertNotNull("the diamond-shaped FUN_c760 must be admitted", model);
		assertEquals(BankState.fullyKnown(FULL_MASK, 0x0D), model.constState());
		assertTrue(result.relayCallSites().contains(addr(0x911d)));
	}

	/** One arm defines X locally ({@code LDX #5}), so at the join X is not inbound: decline. */
	@Test
	public void aDiamondWhoseArmDefinesTheRegisterIsDeclined() throws Exception {
		wrappedHelper(0x9500);
		Function wrapper = diamondWrapper(0x9100, "a2 05"); // LDX #5 on the not-taken arm

		assertNull(HelperDiscovery.inboundRegisterOrigin(program, wrapper, addr(0x911d), 'A',
			Map.of()));
		assertNull(discover().helpers().get(wrapper));
	}

	/**
	 * The smallest diamond: {@code CPX #8 / BCC}; not-taken arm is the single byte {@code ntArm}
	 * then {@code JMP} to the join; the taken arm is the single byte {@code tArm}, falling into
	 * the join; the relay is at {@code base+9}. Neither arm uses X's or Y's value except through
	 * the transfer under test.
	 */
	private Function smallDiamond(long base, String ntArm, String tArm) throws Exception {
		long join = base + 9;
		builder.setBytes(hex(base), "e0 08 90 04 " + ntArm + " " +
			String.format("4c %02x %02x", join & 0xff, join >> 8) + " " + tArm +
			" 20 00 95 ea a9 0d 20 00 95 60", true);
		return builder.createEmptyFunction("small" + Long.toHexString(base), hex(base), 0x13,
			null);
	}

	/** Anti-vacuity for the next two tests: both arms {@code TXA} -- agreement is admitted. */
	@Test
	public void aDiamondWhoseArmsAgreeOnTheTransferIsAdmitted() throws Exception {
		wrappedHelper(0x9500);
		Function wrapper = smallDiamond(0x9200, "8a", "8a");

		assertEquals(Character.valueOf('X'), HelperDiscovery.inboundRegisterOrigin(program,
			wrapper, addr(0x9209), 'A', Map.of()));
		assertNotNull(discover().helpers().get(wrapper));
	}

	/** One arm {@code TXA}, the other {@code TYA}: A is X on one path, Y on the other. Decline. */
	@Test
	public void aDiamondWhoseArmsDisagreeOnTheTransferIsDeclined() throws Exception {
		wrappedHelper(0x9500);
		Function wrapper = smallDiamond(0x9200, "8a", "98");

		assertNull(HelperDiscovery.inboundRegisterOrigin(program, wrapper, addr(0x9209), 'A',
			Map.of()));
		assertNull(discover().helpers().get(wrapper));
	}

	/**
	 * An arm that returns before the relay: the relay is not THE behaviour of the wrapper, so
	 * even though the surviving path would resolve, the wrapper must decline.
	 */
	@Test
	public void aDiamondWithAnArmThatReturnsBeforeTheRelayIsDeclined() throws Exception {
		wrappedHelper(0x9500);
		Function wrapper = smallDiamond(0x9200, "60", "8a"); // RTS on the not-taken arm

		assertNull(HelperDiscovery.inboundRegisterOrigin(program, wrapper, addr(0x9209), 'A',
			Map.of()));
		assertNull(discover().helpers().get(wrapper));
	}

	/**
	 * An arm that writes a recognized mechanism: asked of the primitive directly, since the
	 * discovery loop independently rejects any body containing a mechanism write and would mask
	 * whether the region walk itself notices.
	 */
	@Test
	public void aDiamondWithAnArmThatWritesAMechanismIsDeclined() throws Exception {
		wrappedHelper(0x9500);
		Function wrapper = smallDiamond(0x9200, "8a", "8a");
		BankDataflowEngine.SwitchResult mech = new BankDataflowEngine.SwitchResult(
			BankState.unknown(), FULL_MASK, 0, null, BankSwitchStrategy.ValueStop.ANALYZER_LIMIT);

		assertNull(HelperDiscovery.inboundRegisterOrigin(program, wrapper, addr(0x9209), 'A',
			Map.of(addr(0x9204), mech)));
		assertEquals("control: the same region with no mechanism recorded resolves",
			Character.valueOf('X'), HelperDiscovery.inboundRegisterOrigin(program, wrapper,
				addr(0x9209), 'A', Map.of()));
	}

	/**
	 * A register genuinely defined LOCALLY (an immediate load, not a transfer) between entry and
	 * the relay is NOT a second-tier argument at all, and must decline.
	 */
	@Test
	public void aLocallyDefinedRegisterIsNotASecondTierArgument() throws Exception {
		wrappedHelper(0x9500);
		builder.setBytes("0x9050", "a9 07", true); // LDA #$07   -- A is LOCAL, not inbound
		builder.setBytes("0x9052", "20 00 95", true); // JSR $9500
		builder.setBytes("0x9055", "a9 0d", true); // LDA #$0D
		builder.setBytes("0x9057", "20 00 95", true); // JSR $9500
		builder.setBytes("0x905a", "60", true); // RTS
		Function wrapper = builder.createEmptyFunction("wrapperLocalConst", "0x9050", 11, null);

		SecondTierResult result = discover();

		assertNull("a locally-defined register must decline, not be misreported as inbound",
			result.helpers().get(wrapper));
	}

	/**
	 * The same decline, one level further: the register reaches the relay only via a transfer
	 * whose SOURCE was itself defined locally (an {@code LDX #imm} before the {@code TXA}), which
	 * must decline exactly as a direct local definition does -- proving the trace does not stop
	 * at the first transfer it finds without checking what feeds it.
	 */
	@Test
	public void aLocallyDefinedTransferSourceIsNotASecondTierArgument() throws Exception {
		wrappedHelper(0x9500);
		builder.setBytes("0x9080", "a2 09", true); // LDX #$09   -- X is LOCAL, not inbound
		builder.setBytes("0x9082", "8a", true); // TXA        -- A := X, but X was never inbound
		builder.setBytes("0x9083", "20 00 95", true); // JSR $9500
		builder.setBytes("0x9086", "a9 0d", true); // LDA #$0D
		builder.setBytes("0x9088", "20 00 95", true); // JSR $9500
		builder.setBytes("0x908b", "60", true); // RTS
		Function wrapper =
			builder.createEmptyFunction("wrapperLocalTransferSource", "0x9080", 12, null);

		SecondTierResult result = discover();

		assertNull("a locally-defined transfer SOURCE must decline too",
			result.helpers().get(wrapper));
	}

	/**
	 * A function already recognized some other way (present in the input map) is left alone --
	 * this pass only ever looks at functions {@code helpers} does not already cover, which is what
	 * keeps it from being able to disturb an already-admitted model (blmaster's call-edge wrapper
	 * shape included, though not reproduced here).
	 */
	@Test
	public void anAlreadyRecognizedFunctionIsNeverRevisited() throws Exception {
		Function already = wrappedHelper(0x9060);
		HelperModel original = helpers.get(already);

		SecondTierResult result = discover();

		assertSame(original, result.helpers().get(already));
		assertFalse(result.relayCallSites().contains(already.getEntryPoint()));
	}

	// ------------------------------------------------------------------
	// CallEffect#asSecondTierRelay
	// ------------------------------------------------------------------

	/**
	 * The small record-level contract {@code BankDataflowEngine.runDataflow} relies on: only
	 * {@code secondTierRelay} changes, and only when applied -- everything else about the effect
	 * (including, notably, {@code argumentResolved}, which stays whatever it already was) is
	 * carried through unchanged.
	 */
	@Test
	public void asSecondTierRelayFlipsOnlyItsOwnField() {
		HelperArgumentRecovery.CallEffect base =
			new HelperArgumentRecovery.CallEffect(BankState.unknown(), FULL_MASK, false, false);

		HelperArgumentRecovery.CallEffect flipped = base.asSecondTierRelay();

		assertFalse(base.secondTierRelay());
		assertTrue(flipped.secondTierRelay());
		assertEquals(base.state(), flipped.state());
		assertEquals(base.ownedMask(), flipped.ownedMask());
		assertEquals(base.argumentResolved(), flipped.argumentResolved());
		assertEquals(base.noInboundArgument(), flipped.noInboundArgument());
	}

	// ------------------------------------------------------------------
	// Forwarded arguments with no composable exit (bead grm-ntid)
	// ------------------------------------------------------------------

	/**
	 * TMNT's {@code FUN_d1c9}: the relay is the entry, and the restoring tail ({@code LDA $21 /
	 * JSR helper}) is a second range BELOW it, so the body is not contiguous and address order is not
	 * flow order. No model (the exit bank is whatever {@code $21} holds), but the relay is reported.
	 */
	@Test
	public void aRelayWithItsRestoreTailBelowTheEntryIsForwarded() throws Exception {
		wrappedHelper(0x9500);
		builder.setBytes("0x9080", "a5 21 20 00 95 60", true); // LDA $21 ; JSR $9500 ; RTS
		builder.setBytes("0x90a0", "20 00 95 ea 4c 80 90", true); // JSR $9500 ; NOP ; JMP $9080
		Function wrapper = twoRangeFunction("wrapperSplit", 0x90a0, 0x90a6, 0x9080, 0x9085);

		SecondTierResult result = discover();

		assertNull(result.helpers().get(wrapper));
		assertEquals(Set.of(addr(0x90a0)), result.forwardedSites());
		assertTrue(result.relayCallSites().contains(addr(0x90a0)));
	}

	/**
	 * The same tail in a function of its own: the relay's body then holds one switch call and a
	 * jump, and the jump is what shows that a later switch decides the exit bank.
	 */
	@Test
	public void aRelayWhoseRestoreTailIsAnotherFunctionIsForwarded() throws Exception {
		wrappedHelper(0x9500);
		builder.setBytes("0x9080", "a5 21 20 00 95 60", true); // LDA $21 ; JSR $9500 ; RTS
		builder.createEmptyFunction("restore", "0x9080", 6, null);
		builder.setBytes("0x90a0", "20 00 95 ea 4c 80 90", true); // JSR $9500 ; NOP ; JMP $9080
		builder.createEmptyFunction("wrapperTail", "0x90a0", 7, null);

		assertEquals(Set.of(addr(0x90a0)), discover().forwardedSites());
	}

	/** A jump to code that switches nothing leaves this call as the exit bank: not reported. */
	@Test
	public void aRelayWhoseTailSwitchesNothingIsNotForwarded() throws Exception {
		wrappedHelper(0x9500);
		builder.setBytes("0x9080", "a5 21 60", true); // LDA $21 ; RTS
		builder.createEmptyFunction("plain", "0x9080", 3, null);
		builder.setBytes("0x90a0", "20 00 95 ea 4c 80 90", true);
		builder.createEmptyFunction("wrapperPlainTail", "0x90a0", 7, null);

		assertTrue(discover().forwardedSites().isEmpty());
	}

	/** The same shape whose first call loads its own bank forwards nothing. */
	@Test
	public void aFirstCallThatLoadsItsOwnBankIsNotForwarded() throws Exception {
		wrappedHelper(0x9500);
		builder.setBytes("0x9080", "a5 21 20 00 95 60", true);
		builder.setBytes("0x90a0", "a5 30 20 00 95 4c 80 90", true); // LDA $30 ; JSR ; JMP
		twoRangeFunction("wrapperOwnBank", 0x90a0, 0x90a7, 0x9080, 0x9085);

		assertTrue(discover().forwardedSites().isEmpty());
	}

	private Function twoRangeFunction(String name, long entry, long entryEnd, long tail,
			long tailEnd) throws Exception {
		AddressSet body = new AddressSet(addr(entry), addr(entryEnd));
		body.add(addr(tail), addr(tailEnd));
		int tx = program.startTransaction("function");
		try {
			return program.getFunctionManager().createFunction(name, addr(entry), body,
				SourceType.ANALYSIS);
		}
		finally {
			program.endTransaction(tx, true);
		}
	}
}
