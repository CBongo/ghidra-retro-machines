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
import java.util.List;
import java.util.Set;

import org.junit.Before;
import org.junit.Test;

import ghidra.program.database.ProgramBuilder;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.SourceType;

import retromachines.support.AbstractProgramTest;
import retromachines.banking.strategy.BankSwitchStrategy;
import retromachines.banking.MechanismState;
/**
 * {@code ProgramBuilder} coverage of bead grm-zsxz increment Z2, RAM SAVE-SLOT forwarding across
 * calls and joins: {@code SaveSlotForwarding.saveSlotForwarded}, the RAM-slot model in X1's
 * backward all-paths skeleton (see {@link CrossBlockPushPullProgramTest} for the stack-slot
 * model). The shape is Blaster Master's {@code FUN_e9b8}: {@code LDA $DB / STA $D3 / JSR ... /
 * LDA $D3 / <switch>}, reduced here to a direct {@code STA $8000} site scanned under hooks that
 * carry a state oracle.
 */
public class CrossCallSaveSlotProgramTest extends AbstractProgramTest {


	@Before
	public void setUp() throws Exception {
		builder = newBuilder("Test", "6502:LE:16:default");
		MemoryBlock zp = builder.createMemory(".zp", "0x0", 0x100);
		builder.createMemory("PRG", "0x8000", 0x8000);
		program = builder.getProgram();
		inTx(program, "set block write permission", () -> {
			zp.setWrite(true);
		});
	}

	private void assertBank(int expected, PartialByte actual) {
		assertEquals("tracked bits not fully known: " + actual, 0xFF, actual.knownMask());
		assertEquals(expected, actual.bits());
	}

	private void assertDeclined(StoredValueScanner.Scan scan) {
		assertEquals("expected no tracked bit pinned down, got " + scan.value(), 0,
			scan.value().knownMask());
		assertEquals("a declined proof must leave today's ANALYZER_LIMIT stop",
			BankSwitchStrategy.ValueStop.ANALYZER_LIMIT, scan.stop());
	}

	/** Oracle hooks: a (wholly unknown, non-null) state everywhere, a state oracle, and $DB as
	 *  the one live-bank mirror. */
	private static StoredValueScanner.Hooks oracleHooks(Address mirror, boolean stateAvailable) {
		return new StoredValueScanner.Hooks() {
			@Override
			public boolean isMechanismWrite(Instruction instr) {
				return false;
			}

			@Override
			public PartialByte resolveLoad(Instruction loadInstr, Address resolvedTarget,
					MechanismState inStateAtStore) {
				return null;
			}

			@Override
			public MechanismState stateAt(Address addr) {
				return stateAvailable ? MechanismState.unknown() : null;
			}

			@Override
			public boolean hasStateOracle() {
				return true;
			}

			@Override
			public boolean isLiveBankMirror(Address target) {
				return mirror != null && mirror.equals(target);
			}
		};
	}

	/**
	 * Bead grm-hsv.14: a second, unresolvable writer of {@code cell}, never reached ({@code LDA
	 * $40 / STA cell / RTS} at {@code $F000}). In these fixtures the cell's only other store is
	 * a constant, so {@link ShadowBits} would otherwise infer the cell's whole value from the
	 * image and answer the load as its last resort; this keeps the test about the walk it pins.
	 */
	private void defeatShadowBitsInference(int cell) throws Exception {
		put(0xf000, String.format("a5 40 85 %02x 60", cell));
	}

	private StoredValueScanner.Hooks oracle() {
		return oracleHooks(builder.addr("0xdb"), true);
	}

	private StoredValueScanner.Scan scan(String storeAddress, StoredValueScanner.Hooks hooks) {
		return StoredValueScanner.resolveStoredValueScan(program, instructionAt(storeAddress), 'A',
			MechanismState.unknown(), 0xFF, hooks, RegisterEnv.NONE);
	}

	/** {@code <source> / STA $D3 / JSR $C040 / LDA $D3 / STA $8000}; returns the site. */
	private String saveCallRestore(String sourceHex) throws Exception {
		put("0xc000", sourceHex); // 2-byte source: LDA $DB or LDA #imm
		put("0xc002", "85 d3"); // STA $D3      -- the save
		put("0xc004", "20 40 c0"); // JSR $C040
		put("0xc007", "a5 d3"); // LDA $D3      -- the reload
		put("0xc009", "8d 00 80"); // STA $8000
		return "0xc009";
	}

	// ==================================================================
	// 1. Straight-line save / call / restore, non-writing callee
	// ==================================================================

	/** The blmaster shape: a mirror read saved into $D3, a call that writes only $10, the reload
	 *  -> RESTORED_BANK, with the read-back naming $DB and the carrier naming $D3. */
	@Test
	public void saveCallRestoreOfMirrorIsRestored() throws Exception {
		String site = saveCallRestore("a5 db"); // LDA $DB
		put("0xc040", "a9 01"); // LDA #$01
		put("0xc042", "85 10"); // STA $10    -- a different cell
		put("0xc044", "60"); // RTS

		StoredValueScanner.Scan scan = scan(site, oracle());
		assertEquals(BankSwitchStrategy.ValueStop.RESTORED_BANK, scan.stop());
		StoredValueScanner.ReadBack rb = scan.readBack();
		assertNotNull(rb);
		assertEquals(builder.addr("0xdb"), rb.cell());
		assertEquals(builder.addr("0xc000"), rb.readAt());
		assertNotNull("the save slot must be recorded as the carrier", rb.slot());
		assertEquals(builder.addr("0xd3"), rb.slot().cell());
		assertEquals(builder.addr("0xc002"), rb.slot().store());
		assertEquals(builder.addr("0xc007"), rb.slot().load());
		assertFalse(rb.slot().indirectStoresAssumed());
	}

	/** The same shape with an immediate source: resolves to the number. */
	@Test
	public void saveCallRestoreOfImmediateResolves() throws Exception {
		String site = saveCallRestore("a9 05"); // LDA #$05
		put("0xc040", "60"); // RTS
		assertBank(5, scan(site, oracle()).value());
	}

	/** A transitive callee chain, none writing the slot: still resolves. */
	@Test
	public void transitiveCleanCalleesResolve() throws Exception {
		String site = saveCallRestore("a9 05");
		put("0xc040", "20 50 c0"); // JSR $C050
		put("0xc043", "60"); // RTS
		put("0xc050", "e6 10"); // INC $10    -- a different cell
		put("0xc052", "60"); // RTS
		assertBank(5, scan(site, oracle()).value());
	}

	// ==================================================================
	// 2. A writer in the callee closure -> declines
	// ==================================================================

	@Test
	public void calleeStoringTheSlotDeclines() throws Exception {
		String site = saveCallRestore("a9 05");
		put("0xc040", "85 d3"); // STA $D3    -- the callee overwrites the slot
		put("0xc042", "60"); // RTS
		assertDeclined(scan(site, oracle()));
	}

	@Test
	public void transitiveCalleeWritingTheSlotDeclines() throws Exception {
		String site = saveCallRestore("a9 05");
		put("0xc040", "20 50 c0"); // JSR $C050
		put("0xc043", "60"); // RTS
		put("0xc050", "e6 d3"); // INC $D3    -- two levels down
		put("0xc052", "60"); // RTS
		assertDeclined(scan(site, oracle()));
	}

	/** An unknown-index store whose window ($00C0..$01BF) covers $D3 but whose base is not
	 *  within INDEXED_SLOT_REACH of it is stepped over under the named assumption (grm-mej.37). */
	@Test
	public void indexedStoreAwayFromTheSlotResolvesUnderTheNamedAssumption() throws Exception {
		String site = saveCallRestore("a5 db"); // LDA $DB
		put("0xc040", "9d c0 00"); // STA $00C0,X
		put("0xc043", "60"); // RTS
		StoredValueScanner.Scan scan = scan(site, oracle());
		assertEquals(BankSwitchStrategy.ValueStop.RESTORED_BANK, scan.stop());
		assertNotNull(scan.readBack().slot());
		assertTrue("the proof relied on the named assumption and must say so",
			scan.readBack().slot().indirectStoresAssumed());
	}

	/** cv3 e865's shape: {@code STA $F0,X} reaches $22 only by wrapping page zero -- assumed. */
	@Test
	public void zeroPageIndexedStoreReachingTheSlotByWrapResolves() throws Exception {
		put("0xc000", "a5 db"); // LDA $DB
		put("0xc002", "85 22"); // STA $22      -- the save
		put("0xc004", "20 40 c0"); // JSR $C040
		put("0xc007", "a5 22"); // LDA $22      -- the reload
		put("0xc009", "8d 00 80"); // STA $8000
		put("0xc040", "95 f0"); // STA $F0,X
		put("0xc042", "60"); // RTS
		StoredValueScanner.Scan scan = scan("0xc009", oracle());
		assertEquals(BankSwitchStrategy.ValueStop.RESTORED_BANK, scan.stop());
		assertTrue(scan.readBack().slot().indirectStoresAssumed());
	}

	/** ... but one based ON the slot (reach 0) is still a writer. */
	@Test
	public void indexedStoreBasedOnTheSlotDeclines() throws Exception {
		String site = saveCallRestore("a9 05");
		put("0xc040", "95 d3"); // STA $D3,X
		put("0xc042", "60"); // RTS
		assertDeclined(scan(site, oracle()));
	}

	/** ... but one whose window misses it is not. */
	@Test
	public void indexedStoreMissingTheSlotResolves() throws Exception {
		String site = saveCallRestore("a9 05");
		put("0xc040", "9d 00 03"); // STA $0300,X -- $0300..$03FF
		put("0xc043", "60"); // RTS
		assertBank(5, scan(site, oracle()).value());
	}

	/** blmaster ea3a's shape: {@code LDX #$7A / STA $00,X / STA $01,X} writes exactly $7A/$7B,
	 *  provably not $D3 -- the constant index pins the cell. */
	@Test
	public void constantIndexZeroPageStoreMissingTheSlotResolves() throws Exception {
		String site = saveCallRestore("a9 05");
		put("0xc040", "a2 7a"); // LDX #$7A
		put("0xc042", "95 00"); // STA $00,X  -> $7A
		put("0xc044", "95 01"); // STA $01,X  -> $7B
		put("0xc046", "60"); // RTS
		assertBank(5, scan(site, oracle()).value());
	}

	/** The same constant-index form aimed AT the slot is a writer. */
	@Test
	public void constantIndexZeroPageStoreHittingTheSlotDeclines() throws Exception {
		String site = saveCallRestore("a9 05");
		put("0xc040", "a2 d3"); // LDX #$D3
		put("0xc042", "95 00"); // STA $00,X  -> $D3
		put("0xc044", "60"); // RTS
		assertDeclined(scan(site, oracle()));
	}

	/** Zero-page wrap: {@code $FF,X} with X=$D4 writes ($FF+$D4) mod $100 = $D3. */
	@Test
	public void constantIndexWrapsInsidePageZeroOntoTheSlotDeclines() throws Exception {
		String site = saveCallRestore("a9 05");
		put("0xc040", "a2 d4"); // LDX #$D4
		put("0xc042", "95 ff"); // STA $FF,X  -> $D3 (wraps)
		put("0xc044", "60"); // RTS
		assertDeclined(scan(site, oracle()));
	}

	/** ... and with X=$01 it wraps to $00, missing the slot. */
	@Test
	public void constantIndexWrapMissingTheSlotResolves() throws Exception {
		String site = saveCallRestore("a9 05");
		put("0xc040", "a2 01"); // LDX #$01
		put("0xc042", "95 ff"); // STA $FF,X  -> $00 (wraps)
		put("0xc044", "60"); // RTS
		assertBank(5, scan(site, oracle()).value());
	}

	/** Absolute indexed with a constant Y aimed at the slot: {@code $00CE+5 = $00D3}. */
	@Test
	public void constantIndexAbsoluteStoreHittingTheSlotDeclines() throws Exception {
		String site = saveCallRestore("a9 05");
		put("0xc040", "a0 05"); // LDY #$05
		put("0xc042", "99 ce 00"); // STA $00CE,Y -> $00D3
		put("0xc045", "60"); // RTS
		assertDeclined(scan(site, oracle()));
	}

	/** X redefined from memory between the constant and the store: not provable -> the
	 *  conservative any-zero-page rule applies and the proof declines. */
	@Test
	public void indexRedefinedBetweenDefinitionAndStoreIsConservative() throws Exception {
		String site = saveCallRestore("a9 05");
		put("0xc040", "a2 7a"); // LDX #$7A
		put("0xc042", "a6 20"); // LDX $20     -- X now unknown
		put("0xc044", "95 00"); // STA $00,X
		put("0xc046", "60"); // RTS
		assertDeclined(scan(site, oracle()));
	}

	/** A call between the constant and the store that clobbers X: conservative. (A callee that
	 *  provably preserves X -- a bare {@code RTS} -- no longer counts, since grm-mej.13.) */
	@Test
	public void indexClobberedByACallIsConservative() throws Exception {
		String site = saveCallRestore("a9 05");
		put("0xc040", "a2 7a"); // LDX #$7A
		put("0xc042", "20 60 c0"); // JSR $C060
		put("0xc045", "95 00"); // STA $00,X
		put("0xc047", "60"); // RTS
		put("0xc060", "a6 20"); // LDX $20  -- the callee clobbers X
		put("0xc062", "60"); // RTS
		assertDeclined(scan(site, oracle()));
	}

	/** X set on only one arm of a join: not a constant at the store -> conservative. */
	@Test
	public void indexAcrossAJoinIsConservative() throws Exception {
		String site = saveCallRestore("a9 05");
		put("0xc040", "a5 21"); // LDA $21
		put("0xc042", "f0 02"); // BEQ $C046
		put("0xc044", "a2 7a"); // LDX #$7A
		put("0xc046", "95 00"); // STA $00,X  -- join: X is $7A or the caller's
		put("0xc048", "60"); // RTS
		assertDeclined(scan(site, oracle()));
	}

	/** blmaster e6fe/ce02 (bead grm-mej.15): {@code LDX #$1F / LDA #0 / L: STA $58,X / DEX /
	 *  BPL L} writes exactly $58..$77, so a callee holding it does not write $D3. */
	@Test
	public void countedLoopMissingTheSlotResolves() throws Exception {
		String site = saveCallRestore("a9 05");
		put("0xc040", "a2 1f"); // LDX #$1F
		put("0xc042", "a9 00"); // LDA #0
		put("0xc044", "95 58"); // L: STA $58,X
		put("0xc046", "ca"); // DEX
		put("0xc047", "10 fb"); // BPL L
		put("0xc049", "60"); // RTS
		assertBank(5, scan(site, oracle()).value());
	}

	/** blmaster e8d8's shape: {@code LDX #1 / L: STA $F5,X / DEX / BPL L} -- $F5..$F6. */
	@Test
	public void shortCountedLoopMissingTheSlotResolves() throws Exception {
		String site = saveCallRestore("a9 05");
		put("0xc040", "a2 01"); // LDX #1
		put("0xc042", "95 f5"); // L: STA $F5,X
		put("0xc044", "ca"); // DEX
		put("0xc045", "10 fb"); // BPL L
		put("0xc047", "60"); // RTS
		assertBank(5, scan(site, oracle()).value());
	}

	/** The same loop whose window covers the slot ($C0..$DF) is a writer. */
	@Test
	public void countedLoopCoveringTheSlotDeclines() throws Exception {
		String site = saveCallRestore("a9 05");
		put("0xc040", "a2 1f"); // LDX #$1F
		put("0xc042", "95 c0"); // L: STA $C0,X  -> $C0..$DF
		put("0xc044", "ca"); // DEX
		put("0xc045", "10 fb"); // BPL L
		put("0xc047", "60"); // RTS
		assertDeclined(scan(site, oracle()));
	}

	/** A counted loop whose zero-page window wraps onto the slot: $E0,X for X in 0..$F3 reaches
	 *  ($E0+$F3) mod $100 = $D3. */
	@Test
	public void countedLoopWrappingOntoTheSlotDeclines() throws Exception {
		String site = saveCallRestore("a9 05");
		put("0xc040", "a2 f3"); // LDX #$F3
		put("0xc042", "95 e0"); // L: STA $E0,X
		put("0xc044", "ca"); // DEX
		put("0xc045", "d0 fb"); // BNE L  -> X in 1..$F3
		put("0xc047", "60"); // RTS
		assertDeclined(scan(site, oracle()));
	}

	/** A loop the recognizer cannot bound (unknown seed) is an unknown index: $58 is not the
	 *  slot, so it is stepped over under the named assumption (grm-mej.37; stepping loops are not
	 *  exempt, owner ruling). Before that it kept the any-zero-page rule. */
	@Test
	public void unboundedLoopResolvesUnderTheNamedAssumption() throws Exception {
		String site = saveCallRestore("a9 05");
		put("0xc040", "a6 20"); // LDX $20
		put("0xc042", "95 58"); // L: STA $58,X
		put("0xc044", "ca"); // DEX
		put("0xc045", "10 fb"); // BPL L
		put("0xc047", "60"); // RTS
		assertBank(5, scan(site, oracle()).value());
	}

	// ------------------------------------------------------------------
	// Known branch outcomes prune the census (bead grm-uurl)
	// ------------------------------------------------------------------

	/** blmaster ebf2: {@code LDA #0 / STA $2006 / BEQ} is always taken, so the BRK it would fall
	 *  into (a data table disassembled as code) is unreachable and the census stays clean. */
	@Test
	public void alwaysTakenBranchSkipsFallThroughIntoData() throws Exception {
		String site = saveCallRestore("a9 05");
		put("0xc040", "a9 00"); // LDA #0
		put("0xc042", "8d 06 20"); // STA $2006
		put("0xc045", "f0 01"); // BEQ $C048
		put("0xc047", "00"); // BRK -- data, reached only by the impossible fall-through
		put("0xc048", "60"); // RTS
		assertBank(5, scan(site, oracle()).value());
	}

	/** ... and a never-taken branch drops its target instead. */
	@Test
	public void neverTakenBranchSkipsItsTarget() throws Exception {
		String site = saveCallRestore("a9 05");
		put("0xc040", "a9 01"); // LDA #1
		put("0xc042", "f0 01"); // BEQ $C045 -- never
		put("0xc044", "60"); // RTS
		put("0xc045", "00"); // BRK
		assertBank(5, scan(site, oracle()).value());
	}

	/** Flags from memory are unknown: both successors stay live, the BRK is reached. */
	@Test
	public void unknownFlagsKeepBothSuccessors() throws Exception {
		String site = saveCallRestore("a9 05");
		put("0xc040", "a5 20"); // LDA $20
		put("0xc042", "f0 01"); // BEQ $C045
		put("0xc044", "00"); // BRK
		put("0xc045", "60"); // RTS
		defeatShadowBitsInference(0xd3);
		assertDeclined(scan(site, oracle()));
	}

	private Boolean outcome(String branchAddress) {
		return StoredValueScanner.knownBranchOutcome(program, instructionAt(branchAddress));
	}

	@Test
	public void branchOutcomeFollowsTheFlagSetter() throws Exception {
		put("0xc100", "a9 80"); // LDA #$80
		put("0xc102", "30 00"); // BMI -> taken (N)
		put("0xc104", "a2 01"); // LDX #1
		put("0xc106", "ca"); // DEX  -> 0
		put("0xc107", "d0 00"); // BNE -> not taken
		put("0xc109", "a0 80"); // LDY #$80
		put("0xc10b", "48"); // PHA  -- leaves N/Z alone
		put("0xc10c", "10 00"); // BPL -> not taken
		put("0xc10e", "60");
		assertEquals(Boolean.TRUE, outcome("0xc102"));
		assertEquals(Boolean.FALSE, outcome("0xc107"));
		assertEquals(Boolean.FALSE, outcome("0xc10c"));
	}

	/** ADC with D unknown: admitted under the evaluator's binary-mode assumption (the
	 *  default), so {@code CLC / LDA #0 / ADC #0} sets Z. A carry branch is not modeled. */
	@Test
	public void adcFlagsUnderTheBinaryModeAssumption() throws Exception {
		put("0xc100", "18"); // CLC
		put("0xc101", "a9 00"); // LDA #0
		put("0xc103", "69 00"); // ADC #0
		put("0xc105", "f0 00"); // BEQ -> taken
		put("0xc107", "90 00"); // BCC -> not modeled
		put("0xc109", "60");
		assertEquals(Boolean.TRUE, outcome("0xc105"));
		assertEquals(null, outcome("0xc107"));
	}

	/** D provably clear ({@code CLD}) admits SBC: $05 - $05 = 0 -> BNE not taken. */
	@Test
	public void sbcFlagsWithDecimalProvablyClear() throws Exception {
		put("0xc100", "d8"); // CLD
		put("0xc101", "38"); // SEC
		put("0xc102", "a9 05"); // LDA #5
		put("0xc104", "e9 05"); // SBC #5
		put("0xc106", "d0 00"); // BNE -> not taken
		put("0xc108", "60");
		assertEquals(Boolean.FALSE, outcome("0xc106"));
	}

	/** D provably SET: A's value does not determine NMOS decimal-mode flags -> declines. */
	@Test
	public void adcFlagsWithDecimalSetDecline() throws Exception {
		put("0xc100", "f8"); // SED
		put("0xc101", "18"); // CLC
		put("0xc102", "a9 00"); // LDA #0
		put("0xc104", "69 00"); // ADC #0
		put("0xc106", "f0 00"); // BEQ
		put("0xc108", "60");
		assertEquals(null, outcome("0xc106"));
	}

	/** A join between the setter and the branch: another path may arrive with other flags. */
	@Test
	public void joinBeforeTheBranchDeclines() throws Exception {
		put("0xc0f0", "4c 02 c1"); // JMP $C102
		put("0xc100", "a9 00"); // LDA #0
		put("0xc102", "f0 00"); // BEQ -- also reached from c0f0
		put("0xc104", "60");
		assertEquals(null, outcome("0xc102"));
	}

	// ==================================================================
	// 3. An unresolvable callee closure -> declines
	// ==================================================================

	@Test
	public void indirectJumpInCalleeDeclines() throws Exception {
		String site = saveCallRestore("a9 05");
		put("0xc040", "6c 20 00"); // JMP ($0020)
		defeatShadowBitsInference(0xd3);
		assertDeclined(scan(site, oracle()));
	}

	/** A push-then-return dispatch hides its targets from the listing. */
	@Test
	public void returnDispatchInCalleeDeclines() throws Exception {
		String site = saveCallRestore("a9 05");
		put("0xc040", "a9 c0"); // LDA #$C0
		put("0xc042", "48"); // PHA
		put("0xc043", "a9 5f"); // LDA #$5F
		put("0xc045", "48"); // PHA
		put("0xc046", "60"); // RTS        -- "returns" to $C060
		defeatShadowBitsInference(0xd3);
		assertDeclined(scan(site, oracle()));
	}

	// ==================================================================
	// 4. The named assumption: an indirect store is not a writer
	// ==================================================================

	@Test
	public void indirectStoreInCalleeResolvesUnderTheNamedAssumption() throws Exception {
		String site = saveCallRestore("a5 db"); // LDA $DB
		put("0xc040", "a0 00"); // LDY #$00
		put("0xc042", "91 20"); // STA ($20),Y -- INDIRECT_STORES_DO_NOT_WRITE_SLOT
		put("0xc044", "60"); // RTS

		StoredValueScanner.Scan scan = scan(site, oracle());
		assertEquals(BankSwitchStrategy.ValueStop.RESTORED_BANK, scan.stop());
		assertNotNull(scan.readBack().slot());
		assertTrue("the proof relied on the named assumption and must say so",
			scan.readBack().slot().indirectStoresAssumed());
	}

	// ==================================================================
	// 5. Joins
	// ==================================================================

	/** Both arms of a diamond reach the same store: resolves. */
	@Test
	public void joinWhereBothArmsReachTheSameStoreResolves() throws Exception {
		put("0xc000", "a9 05"); // LDA #$05
		put("0xc002", "85 d3"); // STA $D3
		put("0xc004", "a5 20"); // LDA $20
		put("0xc006", "f0 03"); // BEQ $C00B
		put("0xc008", "20 40 c0"); // JSR $C040
		put("0xc00b", "a5 d3"); // LDA $D3     -- the join
		put("0xc00d", "8d 00 80"); // STA $8000
		put("0xc040", "60"); // RTS
		assertBank(5, scan("0xc00d", oracle()).value());
	}

	/** Each arm stores its own value: different stores on different paths -> declines. */
	@Test
	public void armsStoringDifferentValuesDecline() throws Exception {
		put("0xc000", "a5 20"); // LDA $20
		put("0xc002", "f0 07"); // BEQ $C00B
		put("0xc004", "a9 01"); // LDA #$01
		put("0xc006", "85 d3"); // STA $D3     -- arm A's store
		put("0xc008", "4c 0f c0"); // JMP $C00F
		put("0xc00b", "a9 02"); // LDA #$02
		put("0xc00d", "85 d3"); // STA $D3     -- arm B's store
		put("0xc00f", "20 40 c0"); // JSR $C040 -- the join
		put("0xc012", "a5 d3"); // LDA $D3
		put("0xc014", "8d 00 80"); // STA $8000
		put("0xc040", "60"); // RTS
		defeatShadowBitsInference(0xd3);
		assertDeclined(scan("0xc014", oracle()));
	}

	/** A read-modify-write of the slot on the path is a writer, not a source: declines. */
	@Test
	public void readModifyWriteOnThePathDeclines() throws Exception {
		put("0xc000", "a9 05"); // LDA #$05
		put("0xc002", "85 d3"); // STA $D3
		put("0xc004", "e6 d3"); // INC $D3
		put("0xc006", "20 40 c0"); // JSR $C040
		put("0xc009", "a5 d3"); // LDA $D3
		put("0xc00b", "8d 00 80"); // STA $8000
		put("0xc040", "60"); // RTS
		assertDeclined(scan("0xc00b", oracle()));
	}

	// ==================================================================
	// 6. Caps
	// ==================================================================

	/** {@code LDA #5 / STA $D3 / NOP * n / LDA $D3 / STA $8000}: one spend for the load node,
	 *  one per NOP, one for the terminal store -- {@code n + 2} against the 384-node cap. */
	private String nopChain(int n) throws Exception {
		put("0xc000", "a9 05");
		put("0xc002", "85 d3");
		for (int k = 0; k < n; k++) {
			put(String.format("0x%x", 0xc004 + k), "ea");
		}
		int load = 0xc004 + n;
		put(String.format("0x%x", load), "a5 d3");
		put(String.format("0x%x", load + 2), "8d 00 80");
		return String.format("0x%x", load + 2);
	}

	@Test
	public void spanAtTheNodeCapResolves() throws Exception {
		assertBank(5, scan(nopChain(382), oracle()).value());
	}

	@Test
	public void spanOverTheNodeCapDeclines() throws Exception {
		defeatShadowBitsInference(0xd3);
		assertDeclined(scan(nopChain(383), oracle()));
	}

	// ==================================================================
	// 7. No oracle / no state -> today's answer exactly
	// ==================================================================

	@Test
	public void noOracleHooksDeclineByteIdentically() throws Exception {
		// A mirror source: the save-slot proof (a read-back carried across the call) needs the
		// oracle. Since grm-hsv.9 a CONSTANT is forwarded across a clean call with no oracle.
		String site = saveCallRestore("a5 db");
		put("0xc040", "60"); // RTS
		StoredValueScanner.Hooks direct = new StoredValueScanner.Hooks() {
			@Override
			public boolean isMechanismWrite(Instruction instr) {
				return false;
			}

			@Override
			public PartialByte resolveLoad(Instruction loadInstr, Address resolvedTarget,
					MechanismState inStateAtStore) {
				return null;
			}
		};
		assertDeclined(scan(site, direct));
	}

	/** An oracle that has no state at the store abandons (never withdraw-and-continue). */
	@Test
	public void noStateAtTheStoreDeclines() throws Exception {
		String site = saveCallRestore("a9 05");
		put("0xc040", "60"); // RTS
		defeatShadowBitsInference(0xd3);
		assertDeclined(scan(site, oracleHooks(builder.addr("0xdb"), false)));
	}

	// ==================================================================
	// 8. Per-run memo
	// ==================================================================

	@Test
	public void proofAndCensusAreMemoized() throws Exception {
		// A mirror source: an immediate would be resolved by plain cell forwarding across the
		// clean call (grm-hsv.9) before the save-slot proof was ever asked.
		String site = saveCallRestore("a5 db");
		put("0xc040", "60"); // RTS
		StoredValueScanner.ProofMemo memo = new StoredValueScanner.ProofMemo();
		StoredValueScanner.Hooks base = oracle();
		StoredValueScanner.Hooks memoHooks = new StoredValueScanner.Hooks() {
			@Override
			public boolean isMechanismWrite(Instruction instr) {
				return base.isMechanismWrite(instr);
			}

			@Override
			public PartialByte resolveLoad(Instruction loadInstr, Address resolvedTarget,
					MechanismState inStateAtStore) {
				return null;
			}

			@Override
			public MechanismState stateAt(Address addr) {
				return MechanismState.unknown();
			}

			@Override
			public boolean hasStateOracle() {
				return true;
			}

			@Override
			public boolean isLiveBankMirror(Address target) {
				return base.isLiveBankMirror(target);
			}

			@Override
			public StoredValueScanner.ProofMemo saveSlotMemo() {
				return memo;
			}
		};
		assertEquals(BankSwitchStrategy.ValueStop.RESTORED_BANK, scan(site, memoHooks).stop());
		assertEquals(1, memo.slotProofs.size());
		assertEquals(1, memo.censuses.size());
		assertEquals(BankSwitchStrategy.ValueStop.RESTORED_BANK, scan(site, memoHooks).stop());
		assertEquals(1, memo.slotProofs.size());
	}

	// ==================================================================
	// 9. A JUMP in from another function (bead grm-mej.22)
	// ==================================================================

	/**
	 * Routine B ({@code c010}) saves the shadow into $22, calls, and {@code JMP}s into the tail of
	 * routine T ({@code c030}), whose {@code c033 LDA $22 / STA $8000} nothing else reaches.
	 * {@code storeSaves} false replaces B's save with NOPs, so B's arm walks to B's entry.
	 */
	private void crossFunctionTail(boolean storeSaves) throws Exception {
		put("0xc010", storeSaves ? "a5 21 85 22" : "ea ea ea ea"); // B: LDA $21 / STA $22
		put("0xc014", "20 00 c2"); // B: JSR $c200
		put("0xc017", "4c 33 c0"); // B: JMP $c033  -- into T's tail
		put("0xc030", "85 22"); // T: STA $22  -- off every path; else $22 is never stored at all
		put("0xc032", "60"); // T: RTS
		put("0xc033", "a5 22"); // T: LDA $22   -- the reload
		put("0xc035", "8d 00 80"); // T: STA $8000
		put("0xc038", "60"); // T: RTS
		put("0xc200", "85 10"); // far: STA $10 -- a different cell
		put("0xc202", "60"); // far: RTS
		createFunctions("routineB", "0xc010", "0xc019", "routineT", "0xc030", "0xc038",
			"far", "0xc200", "0xc202");
	}

	private void createFunctions(String... nameStartEnd) {
		inTx(program, "create functions", () -> {
			try {
				for (int i = 0; i < nameStartEnd.length; i += 3) {
					program.getFunctionManager()
						.createFunction(nameStartEnd[i], builder.addr(nameStartEnd[i + 1]),
							new AddressSet(builder.addr(nameStartEnd[i + 1]),
								builder.addr(nameStartEnd[i + 2])),
							SourceType.ANALYSIS);
				}
			}
			catch (Exception e) {
				throw new AssertionError(e);
			}
		});
	}

	@Test
	public void saveReachedByAJumpFromAnotherFunctionRestores() throws Exception {
		crossFunctionTail(true);
		StoredValueScanner.Scan scan = scan("0xc035", oracleHooks(builder.addr("0x21"), true));
		assertEquals(BankSwitchStrategy.ValueStop.RESTORED_BANK, scan.stop());
		assertEquals(builder.addr("0x21"), scan.readBack().cell());
		assertEquals(builder.addr("0xc010"), scan.readBack().readAt());
		assertEquals(builder.addr("0xc012"), scan.readBack().slot().store());
		assertNull(scan.readBack().slot().storedVia());
	}

	/** The per-node entry abandon still applies in the other function. */
	@Test
	public void crossFunctionArmReachingItsEntryDeclines() throws Exception {
		crossFunctionTail(false);
		assertDeclined(scan("0xc035", oracleHooks(builder.addr("0x21"), true)));
	}

	// ==================================================================
	// 10. A SAVE HELPER the paths call (bead grm-mej.23)
	// ==================================================================

	/** cv3's FUN_e2e0, reduced: {@code PHA / LDA $21 / STA $22 / PLA / STA $21 / STA $8000 /
	 *  RTS} -- the old shadow saved into $22 before the switch. */
	private static final String SAVE_HELPER = "48 a5 21 85 22 68 85 21 8d 00 80 60";

	/**
	 * cv3's trampolines into the shared {@code e67f} epilogue, reduced. Routine A ({@code c000})
	 * is {@code LDA #1 / JSR helper / JSR far} and falls into the tail {@code c008 LDA $22 /
	 * c00a STA $8000}; routine B ({@code c010}, when {@code withB}) is {@code LDA #2 / JSR helper
	 * / JSR far / JMP c008}. The helper is at {@code c100}, the far callee at {@code c200}.
	 */
	private void trampolines(String helperHex, String farHex, boolean withB) throws Exception {
		put("0xc000", "a9 01"); // A: LDA #$01
		put("0xc002", "20 00 c1"); // A: JSR helper
		put("0xc005", "20 00 c2"); // A: JSR far
		put("0xc008", "a5 22"); // tail: LDA $22  -- the reload
		put("0xc00a", "8d 00 80"); // tail: STA $8000
		put("0xc00d", "60"); // tail: RTS
		if (withB) {
			put("0xc010", "a9 02"); // B: LDA #$02
			put("0xc012", "20 00 c1"); // B: JSR helper
			put("0xc015", "20 00 c2"); // B: JSR far
			put("0xc018", "4c 08 c0"); // B: JMP $c008  -- into A's tail
		}
		put("0xc100", helperHex);
		put("0xc200", farHex);
		if (withB) {
			createFunctions("routineA", "0xc000", "0xc00d", "routineB", "0xc010", "0xc01a");
		}
		else {
			createFunctions("routineA", "0xc000", "0xc00d");
		}
	}

	/** Oracle hooks with $21 as the mirror; no state at {@code noState}, a mechanism write at
	 *  {@code mechanism}; every stateAt query is recorded in {@code queried}. */
	private StoredValueScanner.Hooks helperHooks(Set<Address> noState, Set<Address> mechanism,
			List<Address> queried) {
		Address mirror = builder.addr("0x21");
		return new StoredValueScanner.Hooks() {
			@Override
			public boolean isMechanismWrite(Instruction instr) {
				return mechanism.contains(instr.getMinAddress());
			}

			@Override
			public PartialByte resolveLoad(Instruction loadInstr, Address resolvedTarget,
					MechanismState inStateAtStore) {
				return null;
			}

			@Override
			public MechanismState stateAt(Address addr) {
				queried.add(addr);
				return noState.contains(addr) ? null : MechanismState.unknown();
			}

			@Override
			public boolean hasStateOracle() {
				return true;
			}

			@Override
			public boolean isLiveBankMirror(Address target) {
				return mirror.equals(target);
			}
		};
	}

	private StoredValueScanner.Scan helperScan() {
		return scan("0xc00a", helperHooks(Set.of(), Set.of(), new ArrayList<>()));
	}

	@Test
	public void sharedEpilogueThroughSaveHelperRestoresOnEveryArm() throws Exception {
		trampolines(SAVE_HELPER, "85 10 60", true); // far: STA $10 / RTS
		List<Address> queried = new ArrayList<>();
		StoredValueScanner.Scan scan = scan("0xc00a", helperHooks(Set.of(), Set.of(), queried));
		assertEquals(BankSwitchStrategy.ValueStop.RESTORED_BANK, scan.stop());
		StoredValueScanner.ReadBack rb = scan.readBack();
		assertEquals(builder.addr("0x21"), rb.cell());
		assertEquals(2, rb.reads().size());
		List<Address> vias = new ArrayList<>();
		for (StoredValueScanner.ReadBack arm : rb.reads()) {
			assertEquals(builder.addr("0xc101"), arm.readAt());
			assertEquals(builder.addr("0x22"), arm.slot().cell());
			assertEquals(builder.addr("0xc103"), arm.slot().store());
			assertEquals(builder.addr("0xc008"), arm.slot().load());
			vias.add(arm.slot().storedVia());
		}
		assertEquals(List.of(builder.addr("0xc002"), builder.addr("0xc012")), vias);
		// each arm is resolved under its own CALL's state, never the store's merged one
		assertTrue(queried.contains(builder.addr("0xc002")));
		assertTrue(queried.contains(builder.addr("0xc012")));
		assertFalse(queried.contains(builder.addr("0xc103")));
	}

	@Test
	public void singleCallThroughSaveHelperRestores() throws Exception {
		trampolines(SAVE_HELPER, "85 10 60", false);
		StoredValueScanner.Scan scan = helperScan();
		assertEquals(BankSwitchStrategy.ValueStop.RESTORED_BANK, scan.stop());
		assertEquals(1, scan.readBack().reads().size());
		assertEquals(builder.addr("0xc002"), scan.readBack().slot().storedVia());
	}

	/** cv3's e725 arm: the far callee itself calls the save helper, so the outer reload gets
	 *  the bank live INSIDE the far call. The far call is a dirty census, not a save helper. */
	@Test
	public void farCalleeNestingTheSaveHelperDeclines() throws Exception {
		trampolines(SAVE_HELPER, "20 00 c1 60", true); // far: JSR helper / RTS
		assertDeclined(helperScan());
	}

	@Test
	public void noStateAtOneCallDeclines() throws Exception {
		trampolines(SAVE_HELPER, "85 10 60", true);
		assertDeclined(scan("0xc00a",
			helperHooks(Set.of(builder.addr("0xc012")), Set.of(), new ArrayList<>())));
	}

	/** A switch before the read inside the helper: the call's state is not the read's. */
	@Test
	public void mechanismWriteBeforeTheHelperStoreDeclines() throws Exception {
		trampolines("8d 00 80 a5 21 85 22 60", "85 10 60", true); // STA $8000 / LDA $21 / STA $22
		assertDeclined(scan("0xc00a",
			helperHooks(Set.of(), Set.of(builder.addr("0xc100")), new ArrayList<>())));
	}

	@Test
	public void branchBeforeTheHelperStoreDeclines() throws Exception {
		trampolines("a5 21 f0 00 85 22 60", "85 10 60", true); // LDA $21 / BEQ +0 / STA $22
		assertDeclined(helperScan());
	}

	@Test
	public void helperRewritingTheSlotAfterItsStoreDeclines() throws Exception {
		trampolines("a5 21 85 22 e6 22 60", "85 10 60", true); // LDA $21 / STA $22 / INC $22
		assertDeclined(helperScan());
	}

	/** Only a read-back is adopted through a helper: an immediate keeps today's answer. */
	@Test
	public void helperStoringAnImmediateKeepsTodaysAnswer() throws Exception {
		trampolines("a9 05 85 22 60", "85 10 60", true); // LDA #$05 / STA $22
		defeatShadowBitsInference(0x22);
		assertDeclined(helperScan());
	}

	/** One arm saves on its own path, the other through the helper: different stores. */
	@Test
	public void directAndHelperArmsDecline() throws Exception {
		put("0xc002", "85 22 ea"); // A: STA $22 / NOP  -- saves on its own path
		trampolinesKeepingA(SAVE_HELPER, "85 10 60");
		assertDeclined(helperScan());
	}

	/** {@link #trampolines} with A's first five bytes left as the caller wrote them. */
	private void trampolinesKeepingA(String helperHex, String farHex) throws Exception {
		put("0xc000", "a5 21"); // A: LDA $21
		put("0xc005", "20 00 c2"); // A: JSR far
		put("0xc008", "a5 22"); // tail: LDA $22
		put("0xc00a", "8d 00 80"); // tail: STA $8000
		put("0xc00d", "60"); // tail: RTS
		put("0xc010", "a9 02"); // B: LDA #$02
		put("0xc012", "20 00 c1"); // B: JSR helper
		put("0xc015", "20 00 c2"); // B: JSR far
		put("0xc018", "4c 08 c0"); // B: JMP $c008
		put("0xc100", helperHex);
		put("0xc200", farHex);
		createFunctions("routineA", "0xc000", "0xc00d", "routineB", "0xc010", "0xc01a");
	}

	// ==================================================================
	// 11. Far calls into a realized OVERLAY (bead grm-mej.24)
	// ==================================================================

	/**
	 * {@link #trampolines} with the far callee in a banked window, the way cv3 lays it out: the
	 * base block is split into a {@code $8000-$BFFF} window and a fixed {@code $C000} bank, and
	 * an overlay {@code W8000_B8} realizes one bank image over {@code $8000-$9FFF}. Both
	 * routines {@code JSR $8200}; when {@code retarget}, each call's flow lands in
	 * {@code W8000_B8::8200} (as the analyzer retargets cv3's {@code e67c JSR} to
	 * {@code W8000_M2_B8::b1fb}), else it stays on the window's base-space home bytes.
	 * {@code extra} is address/hex pairs placed before any caller is disassembled.
	 */
	private void overlayTrampolines(String farHex, boolean retarget, String... extra)
			throws Exception {
		inTx(program, "split the window from the fixed bank", () -> {
			program.getMemory()
					.split(program.getMemory().getBlock(builder.addr("0x8000")),
						builder.addr("0xc000"));
		});
		builder.createOverlayMemory("W8000_B8", "0x8000", 0x2000);
		for (int i = 0; i < extra.length; i += 2) {
			put(extra[i], extra[i + 1]);
		}
		put("0xc100", SAVE_HELPER);
		put("0x8200", farHex); // the window's base-space home bytes
		put("W8000_B8::8200", farHex);
		put("0xc000", "a9 01"); // A: LDA #$01
		put("0xc002", "20 00 c1"); // A: JSR helper
		put("0xc005", "20 00 82"); // A: JSR $8200  -- the far call
		put("0xc008", "a5 22"); // tail: LDA $22
		put("0xc00a", "8d 00 80"); // tail: STA $8000
		put("0xc00d", "60"); // tail: RTS
		put("0xc010", "a9 02"); // B: LDA #$02
		put("0xc012", "20 00 c1"); // B: JSR helper
		put("0xc015", "20 00 82"); // B: JSR $8200
		put("0xc018", "4c 08 c0"); // B: JMP $c008
		createFunctions("routineA", "0xc000", "0xc00d", "routineB", "0xc010", "0xc01a");
		if (retarget) {
			inTx(program, "retarget the far calls into the overlay", () -> {
				for (String call : List.of("0xc005", "0xc015")) {
					program.getReferenceManager().removeAllReferencesFrom(builder.addr(call));
					program.getReferenceManager()
							.addMemoryReference(builder.addr(call),
								builder.addr("W8000_B8::8200"), RefType.UNCONDITIONAL_CALL,
								SourceType.ANALYSIS, 0);
				}
			});
		}
	}

	/** The census walks the overlay callee: it is one bank image, so its bytes are the ones
	 *  that run, and they write only $10. */
	@Test
	public void farCallIntoAnOverlayIsAKnownBankAndRestores() throws Exception {
		overlayTrampolines("85 10 60", true); // far: STA $10 / RTS
		StoredValueScanner.Scan scan = helperScan();
		assertEquals(BankSwitchStrategy.ValueStop.RESTORED_BANK, scan.stop());
		assertEquals(2, scan.readBack().reads().size());
	}

	/** The same far call left on the window's base-space bytes: which bank runs there is not
	 *  known, so the census still abandons. */
	@Test
	public void farCallIntoTheBaseWindowStillDeclines() throws Exception {
		overlayTrampolines("85 10 60", false);
		assertDeclined(helperScan());
	}

	@Test
	public void overlayCalleeWritingTheSlotDeclines() throws Exception {
		overlayTrampolines("85 22 60", true); // far: STA $22 / RTS
		assertDeclined(helperScan());
	}

	/** Inside the overlay, a call out to base-space banked bytes outside its image (cv3's
	 *  $C000 window under bank_5116) is unknown again. */
	@Test
	public void overlayCalleeCallingIntoTheBaseWindowDeclines() throws Exception {
		overlayTrampolines("20 00 a0 60", true, // far: JSR $a000 / RTS
			"0xa000", "85 10 60"); // base window, outside the overlay's $8000-$9FFF image
		assertDeclined(helperScan());
	}

	/** Intra-overlay flow and fixed-bank flow out of the overlay are both walked. */
	@Test
	public void overlayCalleeCallingWithinItselfAndTheFixedBankRestores() throws Exception {
		overlayTrampolines("20 00 83 20 00 c3 60", true, // far: JSR $8300 / JSR $c300 / RTS
			"0xc300", "85 10 60", // fixed bank: STA $10 / RTS
			"W8000_B8::8300", "85 11 60"); // same image: STA $11 / RTS
		assertEquals(BankSwitchStrategy.ValueStop.RESTORED_BANK, helperScan().stop());
	}

	// ==================================================================
	// 12. Index registers the CALL SITE proves (bead grm-mej.25)
	// ==================================================================

	/** {@code LDA #5 / STA $D3 / <xload> / JSR $C040 / LDA $D3 / STA $8000}; returns the site. */
	private String saveIndexedCallRestore(String xLoadHex) throws Exception {
		return saveIndexedCallRestore(xLoadHex, "40 c0");
	}

	/** {@link #saveIndexedCallRestore(String)} calling {@code calleeLeHex} (little-endian). */
	private String saveIndexedCallRestore(String xLoadHex, String calleeLeHex) throws Exception {
		put("0xc000", "a9 05"); // LDA #$05
		put("0xc002", "85 d3"); // STA $D3      -- the save
		put("0xc004", xLoadHex); // 2-byte X load: LDX #imm or LDX $zp
		put("0xc006", "20 " + calleeLeHex); // JSR callee
		put("0xc009", "a5 d3"); // LDA $D3      -- the reload
		put("0xc00b", "8d 00 80"); // STA $8000
		return "0xc00b";
	}

	/** cv3's e899, a 16-bit add on a zero-page pointer selected by X: {@code CLC / ADC $00,X /
	 *  STA $00,X / BCC + / INC $01,X / + RTS}. */
	private void addHelper() throws Exception {
		put("0xc040", "18"); // CLC
		put("0xc041", "75 00"); // ADC $00,X
		put("0xc043", "95 00"); // STA $00,X
		put("0xc045", "90 02"); // BCC $C049
		put("0xc047", "f6 01"); // INC $01,X
		put("0xc049", "60"); // RTS
	}

	/** cv3 ec27 {@code LDX #$00 / JSR e899}: under X=0 the helper writes only $00/$01. */
	@Test
	public void callerConstantIndexPlacesTheCalleeStore() throws Exception {
		String site = saveIndexedCallRestore("a2 00"); // LDX #$00
		addHelper();
		assertBank(5, scan(site, oracle()).value());
	}

	/** The same helper handed X=$D3 writes the slot. */
	@Test
	public void callerConstantIndexAimedAtTheSlotDeclines() throws Exception {
		String site = saveIndexedCallRestore("a2 d3"); // LDX #$D3
		addHelper();
		assertDeclined(scan(site, oracle()));
	}

	/** ... as does X=$D2, through the helper's {@code INC $01,X}. */
	@Test
	public void callerConstantIndexReachingTheSlotThroughIncDeclines() throws Exception {
		String site = saveIndexedCallRestore("a2 d2"); // LDX #$D2
		addHelper();
		assertDeclined(scan(site, oracle()));
	}

	/** An index the call site cannot prove keeps the any-zero-page rule. */
	@Test
	public void unknownCallerIndexDeclines() throws Exception {
		String site = saveIndexedCallRestore("a6 20"); // LDX $20
		addHelper();
		assertDeclined(scan(site, oracle()));
	}

	/** A callee that loops back to its own entry sees X other than the caller's
	 *  ({@code STA $00,X / INX / BNE entry} sweeps the zero page): the census runs state-free. */
	@Test
	public void calleeLoopingBackToItsEntryDeclines() throws Exception {
		String site = saveIndexedCallRestore("a2 00"); // LDX #$00
		put("0xc040", "95 00"); // STA $00,X
		put("0xc042", "e8"); // INX
		put("0xc043", "d0 fb"); // BNE $C040  -- back into the entry
		put("0xc045", "60"); // RTS
		assertDeclined(scan(site, oracle()));
	}

	/** cv3 ec04's shape: the crossed call enters with X unknown, the callee sets
	 *  {@code LDX #$00} and then calls the add helper from inside a loop, behind a join no
	 *  backward walk crosses. Forward propagation carries X=0 into the nested helper. */
	@Test
	public void nestedHelperBehindALoopJoinIsPlaced() throws Exception {
		String site = saveIndexedCallRestore("a6 20", "50 c0"); // LDX $20 -- unknown at the call
		put("0xc050", "a2 00"); // LDX #$00
		put("0xc052", "a9 02"); // LDA #$02   -- loop head (a join)
		put("0xc054", "20 40 c0"); // JSR $C040 (the add helper)
		put("0xc057", "a5 21"); // LDA $21
		put("0xc059", "d0 f7"); // BNE $C052
		put("0xc05b", "60"); // RTS
		addHelper();

		assertBank(5, scan(site, oracle()).value());
	}

	/** The same loop stepping X each pass reaches the helper with every X: declines. */
	@Test
	public void nestedHelperInALoopSteppingXDeclines() throws Exception {
		String site = saveIndexedCallRestore("a6 20", "50 c0");
		put("0xc050", "a2 00"); // LDX #$00
		put("0xc052", "a9 02"); // LDA #$02
		put("0xc054", "20 40 c0"); // JSR $C040
		put("0xc057", "e8"); // INX
		put("0xc058", "d0 f8"); // BNE $C052
		put("0xc05a", "60"); // RTS
		addHelper();

		assertDeclined(scan(site, oracle()));
	}

	/** A call that does not preserve X between the LDX and the helper call: X is unknown after
	 *  it, so the helper's store is unplaced. */
	@Test
	public void nonPreservingCallBeforeTheNestedHelperDeclines() throws Exception {
		String site = saveIndexedCallRestore("a6 20", "50 c0");
		put("0xc050", "a2 00"); // LDX #$00
		put("0xc052", "20 60 c0"); // JSR $C060 -- clobbers X
		put("0xc055", "a9 02"); // LDA #$02
		put("0xc057", "20 40 c0"); // JSR $C040
		put("0xc05a", "60"); // RTS
		put("0xc060", "a6 20"); // LDX $20
		put("0xc062", "60"); // RTS
		addHelper();

		assertDeclined(scan(site, oracle()));
	}

	/** The census memo keys on the call site's registers, so the same callee entered with a
	 *  different X is never answered from this entry. */
	@Test
	public void censusMemoKeysOnTheCallerIndex() throws Exception {
		String site = saveIndexedCallRestore("a2 00"); // LDX #$00
		addHelper();
		StoredValueScanner.ProofMemo memo = new StoredValueScanner.ProofMemo();
		assertBank(5, scan(site, memoOracle(memo)).value());
		assertEquals(Set.of(new StoredValueScanner.CensusKey(builder.addr("0xc040"), 0xd3, 0, null)),
			memo.censuses.keySet());
	}

	private StoredValueScanner.Hooks memoOracle(StoredValueScanner.ProofMemo memo) {
		return new StoredValueScanner.Hooks() {
			@Override
			public boolean isMechanismWrite(Instruction instr) {
				return false;
			}

			@Override
			public PartialByte resolveLoad(Instruction loadInstr, Address resolvedTarget,
					MechanismState inStateAtStore) {
				return null;
			}

			@Override
			public MechanismState stateAt(Address addr) {
				return MechanismState.unknown();
			}

			@Override
			public boolean hasStateOracle() {
				return true;
			}

			@Override
			public StoredValueScanner.ProofMemo saveSlotMemo() {
				return memo;
			}
		};
	}
}
