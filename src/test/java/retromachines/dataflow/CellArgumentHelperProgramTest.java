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

import java.util.HashMap;
import java.util.Map;
import java.util.Set;

import org.junit.Before;
import org.junit.Test;

import com.google.gson.JsonObject;

import ghidra.program.database.ProgramBuilder;
import ghidra.program.model.address.Address;
import ghidra.program.model.mem.MemoryBlock;

import retromachines.banking.BankMirrors;
import retromachines.banking.BankState;
import retromachines.banking.MechanismState;
import retromachines.banking.strategy.BankSwitchStrategy;
import retromachines.banking.strategy.MemoryLatchBankSwitchStrategy;
import retromachines.dataflow.HelperArgumentRecovery.CallEffect;
import retromachines.dataflow.HelperArgumentRecovery.StateOracle;
import retromachines.dataflow.HelperDiscovery.HelperModel;
import retromachines.support.AbstractProgramTest;

/**
 * {@code ProgramBuilder} coverage of two beads about a bank that arrives in a RAM CELL.
 * <p>
 * <b>grm-m95.5, zero-page-cell helper arguments.</b> Dragon Ball Z Datach's helper is
 * {@code LDA $59 / STA $8008 / RTS}: no register argument, the bank is in {@code $59}. The helper's
 * mini-inline scan stops at the opaque RAM load, so the call site's own straight-line code
 * (the last store to {@code $59} in its basic block) is consulted for exactly that load
 * ({@link RegisterEnv#callerCellLoad}): an immediate resolves, a pull of an earlier
 * ROM-identifying read is a restore, and a store between the setup and the call, a flow join, or
 * an unplaceable write each leave the honest unresolved answer.
 * <p>
 * <b>grm-m95.7, composite-index identity table.</b> Dragon Power's helper
 * ({@code LDA $F2 / ASL / ASL / ORA $F9 / TAY / LDA $FFCC,Y / STA $FFCC,Y}) indexes a table by
 * {@code (cell << 2) | low}; when the table's latch field equals the high part for every low value,
 * the stored field is the cell's value and recovery continues from the cell
 * ({@code CompositeIndex}, {@code Hooks.compositeIdentityTable}).
 */
public class CellArgumentHelperProgramTest extends AbstractProgramTest {

	@Before
	public void setUp() throws Exception {
		builder = newBuilder("Test", "6502:LE:16:default");
		MemoryBlock zp = builder.createMemory(".zp", "0x0", 0x100);
		builder.createMemory("PRG", "0x8000", 0x8000);
		program = builder.getProgram();
		makeWritable(zp);
	}

	// ------------------------------------------------------------------
	// Fixtures
	// ------------------------------------------------------------------

	private MemoryLatchBankSwitchStrategy latch() {
		JsonObject params = new JsonObject();
		params.addProperty("start", 0xE000);
		params.addProperty("end", 0xFFFF);
		params.addProperty("mask", 0x07);
		MemoryLatchBankSwitchStrategy latch = new MemoryLatchBankSwitchStrategy();
		latch.configure(program, params, 0x07);
		return latch;
	}

	/** Dragon Power's GxROM latch shape: PRG field at bits 4-5. */
	private MemoryLatchBankSwitchStrategy gxLatch() {
		JsonObject params = new JsonObject();
		params.addProperty("start", 0xE000);
		params.addProperty("end", 0xFFFF);
		params.addProperty("mask", 0x03);
		params.addProperty("shift", 4);
		MemoryLatchBankSwitchStrategy latch = new MemoryLatchBankSwitchStrategy();
		latch.configure(program, params, 0x03);
		return latch;
	}

	/** {@code LDA $59 / STA $E000 / RTS} at $9100; the switch site is $9102. */
	private void layCellHelper() throws Exception {
		put("0x9100", "a5 59 8d 00 e0 60");
	}

	private HelperModel cellHelper(MemoryLatchBankSwitchStrategy latch) {
		return new HelperModel(null, builder.addr("0x9100"), null, 'A', 0x07, 0, latch,
			builder.addr("0x9102"), builder.addr("0x9102"), null);
	}

	/**
	 * {@code oracle} is null in the tests of the straight-line forwarding itself: with an oracle
	 * the older save-slot fallback (grm-zsxz) can also resolve a cell load, which would let those
	 * tests pass without exercising {@code RegisterEnv.callerCellLoads} at all.
	 */
	private CallEffect recover(String callAddr, HelperModel helper, StateOracle oracle) {
		return HelperArgumentRecovery.recoverCallArgument(program, instructionAt(callAddr), helper,
			BankState.unknown(), new HashMap<>(), new HashMap<>(), RegisterEnv.NONE, oracle);
	}

	private void observeIdentityMirror(MemoryLatchBankSwitchStrategy latch) {
		latch.observeMirrors(BankMirrors.of(program.getAddressFactory().getDefaultAddressSpace(),
			Map.of(0x10L, Set.of(BankMirrors.Kind.ROM_IDENTIFYING))));
	}

	// ==================================================================
	// grm-m95.5: the caller's store to the argument cell
	// ==================================================================

	/** {@code LDA #5 / STA $59 / JSR helper}: the immediate resolves, bank 5. */
	@Test
	public void immediateStoredToTheCellResolves() throws Exception {
		put("0x8000", "a9 05 85 59 20 00 91"); // LDA #5 / STA $59 / JSR $9100
		layCellHelper();
		CallEffect effect = recover("0x8004", cellHelper(latch()), null);
		assertTrue("an immediate stored to the cell just before the call must resolve",
			effect.argumentResolved());
		assertEquals(0x07, effect.state().knownMask());
		assertEquals(5, effect.state().bits());
	}

	/** {@code LDY #6 / STY $59 / JSR helper}: the stored register need not be A (dbz d313). */
	@Test
	public void yRegisterStoredToTheCellResolves() throws Exception {
		put("0x8000", "a0 06 84 59 20 00 91"); // LDY #6 / STY $59 / JSR $9100
		layCellHelper();
		CallEffect effect = recover("0x8004", cellHelper(latch()), null);
		assertTrue(effect.argumentResolved());
		assertEquals(6, effect.state().bits());
	}

	/** The LAST store to the cell wins: a later store between setup and call replaces the value. */
	@Test
	public void aLaterStoreToTheCellWins() throws Exception {
		put("0x8000", "a9 05 85 59 a9 02 85 59 20 00 91"); // 5 -> $59, then 2 -> $59, JSR
		layCellHelper();
		CallEffect effect = recover("0x8008", cellHelper(latch()), null);
		assertTrue(effect.argumentResolved());
		assertEquals(2, effect.state().bits());
	}

	/** A later store of an UNKNOWN value hides the earlier immediate: nothing stale is reported. */
	@Test
	public void aLaterUnknownStoreBlocksTheEarlierImmediate() throws Exception {
		put("0x8000", "a9 05 85 59 a5 30 85 59 20 00 91"); // 5 -> $59, LDA $30 -> $59, JSR
		layCellHelper();
		CallEffect effect = recover("0x8008", cellHelper(latch()), null);
		assertFalse("the intervening store of an unresolvable byte must block the setup",
			effect.argumentResolved());
	}

	/**
	 * An unplaceable store ({@code STA ($40),Y}) between setup and call may land on the cell, so the
	 * caller-side cell scan itself declines. (Asked of the scan directly: end to end, the older
	 * save-slot fallback, grm-zsxz, has its own policy for indirect stores and can still answer.)
	 */
	@Test
	public void anUnplaceableStoreBetweenSetupAndCallBlocks() throws Exception {
		put("0x8000", "a9 05 85 59 91 40 20 00 91"); // 5 -> $59, STA ($40),Y, JSR
		layCellHelper();
		StoredValueScanner.Scan scan = LocalStoreForwarding.callerCellScan(program,
			instructionAt("0x8006"), builder.addr("0x59"), MechanismState.unknown(), 0x07,
			StoredValueScanner.Hooks.INERT, RegisterEnv.NONE);
		assertEquals(0, scan.value().knownMask());
		assertNull(scan.readBack());
	}

	/** A branch target between the store and the call: another path reaches the call, so decline. */
	@Test
	public void aJoinBetweenSetupAndCallBlocks() throws Exception {
		put("0x8000", "d0 02"); // BNE $8004
		put("0x8002", "a9 05"); // LDA #5
		put("0x8004", "85 59"); // STA $59   <- join: reached with A unknown on the taken path
		put("0x8006", "ea"); // NOP
		put("0x8007", "d0 01"); // BNE $800a  (makes the JSR a join target)
		put("0x8009", "ea"); // NOP
		put("0x800a", "20 00 91"); // JSR $9100   <- join
		layCellHelper();
		CallEffect effect = recover("0x800a", cellHelper(latch()), null);
		assertFalse("a join between the store and the call must not be walked across",
			effect.argumentResolved());
	}

	/**
	 * The helper WRITES the cell before loading it ({@code INC $59 / LDA $59 / STA $E000}): the
	 * cell no longer holds what the caller left, so the caller's value must not be attributed.
	 */
	@Test
	public void aCellTheHelperWritesBeforeTheLoadIsNotTheCallersValue() throws Exception {
		put("0x8000", "a9 05 85 59 20 00 91");
		put("0x9100", "e6 59 a5 59 8d 00 e0 60"); // INC $59 / LDA $59 / STA $E000 / RTS
		HelperModel helper = new HelperModel(null, builder.addr("0x9100"), null, 'A', 0x07, 0,
			latch(), builder.addr("0x9104"), builder.addr("0x9104"), null);
		CallEffect effect = recover("0x8004", helper, null);
		assertFalse(effect.argumentResolved());
	}

	/**
	 * The restore idiom ({@code PLA / STA $59 / JSR helper}, dbz d2f9): the byte pushed earlier
	 * was a read of the ROM-identifying mirror, so when the oracle cannot name the bank the call
	 * is a RESTORE of it -- unresolved, but carrying the read-back.
	 */
	@Test
	public void restoreFromTheStackKeepsTheReadBack() throws Exception {
		put("0x8000", "a5 10 48 20 00 90 68 85 59 20 00 91");
		// LDA $10 / PHA / JSR sub / PLA / STA $59 / JSR helper
		put("0x9000", "60");
		layCellHelper();
		MemoryLatchBankSwitchStrategy latch = latch();
		observeIdentityMirror(latch);
		CallEffect effect = recover("0x8009", cellHelper(latch), a -> BankState.unknown());
		assertFalse(effect.argumentResolved());
		StoredValueScanner.ReadBack readBack = effect.readBack();
		assertNotNull("the pulled byte is an unmodified read of the mirror", readBack);
		assertEquals(builder.addr("0x10"), readBack.cell());
		assertEquals(builder.addr("0x8000"), readBack.readAt());
	}

	/** The same restore idiom when the tracked state names the pushed bank: it resolves to it. */
	@Test
	public void restoreFromTheStackResolvesWhenTheOracleKnowsTheBank() throws Exception {
		put("0x8000", "a5 10 48 20 00 90 68 85 59 20 00 91");
		put("0x9000", "60");
		layCellHelper();
		MemoryLatchBankSwitchStrategy latch = latch();
		observeIdentityMirror(latch);
		Address pha = builder.addr("0x8002");
		StateOracle oracle =
			a -> pha.equals(a) ? BankState.fullyKnown(0x07, 3) : BankState.unknown();
		CallEffect effect = recover("0x8009", cellHelper(latch), oracle);
		assertTrue(effect.argumentResolved());
		assertEquals(3, effect.state().bits());
	}

	// ==================================================================
	// grm-m95.7: composite-index identity table
	// ==================================================================

	/** Dragon Power's table at $E100: entry i = ((i >> 2) << 4) | (i & 3). */
	private static final String COMPOSITE_TABLE =
		"00 01 02 03 10 11 12 13 20 21 22 23 30 31 32 33";

	/**
	 * {@code LDA $F2 / ASL / ASL / <low> / TAY / LDA $E100,Y / STA $E100,Y / RTS} at $9100, where
	 * {@code low} is the given ORA (or nothing). Returns the switch site (the STA).
	 */
	private Address layCompositeHelper(String lowOra) throws Exception {
		StringBuilder code = new StringBuilder("a5 f2 0a 0a ");
		int len = 4;
		if (lowOra != null) {
			code.append(lowOra).append(' ');
			len += lowOra.split(" ").length;
		}
		code.append("a8 b9 00 e1 99 00 e1 60");
		put("0x9100", code.toString());
		builder.setBytes("0xe100", COMPOSITE_TABLE);
		put("0x8000", "85 f2"); // an ordinary store to $F2 somewhere, so it is not "never stored"
		return builder.addr(0x9100 + len + 1 + 3);
	}

	/** The table is an identity over the PRG field for every low value: accepted -> a NOTE class. */
	@Test
	public void compositeIdentityTableClassifiesTheCellAsTheHelpersArgument() throws Exception {
		Address site = layCompositeHelper("05 f9"); // ORA $F9
		MemoryLatchBankSwitchStrategy latch = gxLatch();
		BankSwitchStrategy.ValueStop stop = latch.classifyHelperBodyGap(program,
			instructionAt(site), MechanismState.unknown(), builder.addr("0x9100"));
		assertEquals(BankSwitchStrategy.ValueStop.HELPER_CELL_ARGUMENT, stop);
	}

	/** A table that fails for ONE low value (entry 3's field is wrong) is refused. */
	@Test
	public void compositeTableFailingForOneLowValueIsRefused() throws Exception {
		Address site = layCompositeHelper("05 f9");
		builder.setBytes("0xe103", "13"); // entry 3 should carry PRG field 0, carries 1
		MemoryLatchBankSwitchStrategy latch = gxLatch();
		BankSwitchStrategy.ValueStop stop = latch.classifyHelperBodyGap(program,
			instructionAt(site), MechanismState.unknown(), builder.addr("0x9100"));
		assertEquals(BankSwitchStrategy.ValueStop.ANALYZER_LIMIT, stop);
	}

	/** A table shorter than the field's range (4 entries missing at the top) is refused. */
	@Test
	public void compositeTableShorterThanTheFieldRangeIsRefused() throws Exception {
		Address site = layCompositeHelper("05 f9");
		builder.setBytes("0xe10c", "00 00 00 00"); // entries 12..15 (h = 3) are not the identity
		MemoryLatchBankSwitchStrategy latch = gxLatch();
		BankSwitchStrategy.ValueStop stop = latch.classifyHelperBodyGap(program,
			instructionAt(site), MechanismState.unknown(), builder.addr("0x9100"));
		assertEquals(BankSwitchStrategy.ValueStop.ANALYZER_LIMIT, stop);
	}

	/** The cell is WRITTEN inside the helper before its load: no longer the caller's argument. */
	@Test
	public void compositeCellWrittenByTheHelperIsNotAnArgument() throws Exception {
		put("0x9100", "e6 f2 a5 f2 0a 0a 05 f9 a8 b9 00 e1 99 00 e1 60");
		// INC $F2 / LDA $F2 / ASL / ASL / ORA $F9 / TAY / LDA $E100,Y / STA $E100,Y / RTS
		builder.setBytes("0xe100", COMPOSITE_TABLE);
		put("0x8000", "85 f2");
		MemoryLatchBankSwitchStrategy latch = gxLatch();
		BankSwitchStrategy.ValueStop stop = latch.classifyHelperBodyGap(program,
			instructionAt("0x910c"), MechanismState.unknown(), builder.addr("0x9100"));
		assertEquals(BankSwitchStrategy.ValueStop.ANALYZER_LIMIT, stop);
	}

	/** ORA before the shifts is {@code (A | low) << k}: not the composite shape, declined. */
	@Test
	public void oraBeforeTheShiftsIsNotComposite() throws Exception {
		put("0x9100", "a5 f2 05 f9 0a 0a a8 b9 00 e1 99 00 e1 60");
		builder.setBytes("0xe100", COMPOSITE_TABLE);
		put("0x8000", "85 f2");
		MemoryLatchBankSwitchStrategy latch = gxLatch();
		BankSwitchStrategy.ValueStop stop = latch.classifyHelperBodyGap(program,
			instructionAt("0x910a"), MechanismState.unknown(), builder.addr("0x9100"));
		assertEquals(BankSwitchStrategy.ValueStop.ANALYZER_LIMIT, stop);
	}

	/**
	 * A plain {@code LDA $59 / STA latch} stays an analyzer-limit warning (grm-rr5p, pinned by the
	 * nesmirrortest c102 criterion): only the composite shape earns the cell-argument note.
	 */
	@Test
	public void plainCellLoadStaysAnAnalyzerLimit() throws Exception {
		layCellHelper();
		put("0x8000", "85 59"); // $59 is stored somewhere
		BankSwitchStrategy.ValueStop stop = latch().classifyHelperBodyGap(program,
			instructionAt("0x9102"), MechanismState.unknown(), builder.addr("0x9100"));
		assertEquals(BankSwitchStrategy.ValueStop.ANALYZER_LIMIT, stop);
	}

	/**
	 * With the low part PROVEN to fit ({@code ORA #$01}) and the cell stored a known in-range
	 * value inside the helper, the composite rule resolves the field to the cell's value.
	 */
	@Test
	public void provenLowPartAndKnownCellResolvesTheField() throws Exception {
		put("0x9100", "a9 02 85 f2 a5 f2 0a 0a 09 01 a8 b9 00 e1 99 00 e1 60");
		// LDA #2 / STA $F2 / LDA $F2 / ASL / ASL / ORA #1 / TAY / LDA $E100,Y / STA $E100,Y / RTS
		builder.setBytes("0xe100", COMPOSITE_TABLE);
		MemoryLatchBankSwitchStrategy latch = gxLatch();
		MechanismState state = latch.computeSwitchOutcome(program, instructionAt("0x910e"),
			MechanismState.unknown(), RegisterEnv.entryStopOnly(builder.addr("0x9100"))).value();
		assertEquals(0x03, state.knownMask());
		assertEquals(2, state.bits());
	}

	/** A known cell value OUTSIDE the field's range is never placed (the lookup runs off the table). */
	@Test
	public void outOfRangeCellValueIsNotPlaced() throws Exception {
		put("0x9100", "a9 05 85 f2 a5 f2 0a 0a 09 01 a8 b9 00 e1 99 00 e1 60");
		builder.setBytes("0xe100", COMPOSITE_TABLE);
		MemoryLatchBankSwitchStrategy latch = gxLatch();
		MechanismState state = latch.computeSwitchOutcome(program, instructionAt("0x910e"),
			MechanismState.unknown(), RegisterEnv.entryStopOnly(builder.addr("0x9100"))).value();
		assertEquals("a value past the field range must not be claimed", 0, state.knownMask());
	}

	/** An UNPROVEN low part ({@code ORA $F9}) never places a bank, even for a known cell value. */
	@Test
	public void unprovenLowPartNeverPlacesABank() throws Exception {
		put("0x9100", "a9 02 85 f2 a5 f2 0a 0a 05 f9 a8 b9 00 e1 99 00 e1 60");
		// ... ORA $F9 -- $F9 is stored from an unknown register elsewhere
		builder.setBytes("0xe100", COMPOSITE_TABLE);
		put("0x8000", "a5 30 85 f9");
		MemoryLatchBankSwitchStrategy latch = gxLatch();
		MechanismState state = latch.computeSwitchOutcome(program, instructionAt("0x910e"),
			MechanismState.unknown(), RegisterEnv.entryStopOnly(builder.addr("0x9100"))).value();
		assertEquals(0, state.knownMask());
	}

	// ==================================================================
	// grm-x2mu: table[argument] -- an indexed load from bank-invariant ROM
	// ==================================================================

	private BankSwitchStrategy.ValueStop bodyGap(String site) {
		return latch().classifyHelperBodyGap(program, instructionAt(site), MechanismState.unknown(),
			builder.addr("0x9100"));
	}

	private BankSwitchStrategy.ValueStop bodyGapAt(String site, String entry) {
		return latch().classifyHelperBodyGap(program, instructionAt(site), MechanismState.unknown(),
			builder.addr(entry));
	}

	private void makeFunction(String start, String endInclusive) throws Exception {
		inTx(program, "create function", () -> { program.getFunctionManager().createFunction(
			"F" + start, builder.addr(start),
			new ghidra.program.model.address.AddressSet(builder.addr(start), builder.addr(endInclusive)),
			ghidra.program.model.symbol.SourceType.ANALYSIS); });
	}

	/** rygar's FUN_c0ec shape: {@code LDA $E100,X / STA $E000}, X untouched since the entry. */
	@Test
	public void indexedLoadFromBankInvariantRomThroughTheEntryRegisterIsTheArgument()
			throws Exception {
		put("0x9100", "bd 00 e1 8d 00 e0 60");
		builder.setBytes("0xe100", "05 01 03 07");
		assertEquals(BankSwitchStrategy.ValueStop.HELPER_ARGUMENT, bodyGap("0x9103"));
	}

	/** What the table holds does not matter: zeros are still table[argument]. */
	@Test
	public void theTablesContentsDoNotMatter() throws Exception {
		put("0x9100", "bd 00 e1 8d 00 e0 60");
		builder.setBytes("0xe100", "00 00 00 00");
		assertEquals(BankSwitchStrategy.ValueStop.HELPER_ARGUMENT, bodyGap("0x9103"));
	}

	/** The helper loads the index register itself: it is no longer the caller's argument. */
	@Test
	public void indexRegisterRedefinedInsideTheHelperIsNotTheArgument() throws Exception {
		put("0x9100", "a6 50 bd 00 e1 8d 00 e0 60"); // LDX $50 / LDA $E100,X / STA $E000
		builder.setBytes("0xe100", "05 01 03 07");
		put("0x8000", "86 50");
		assertEquals(BankSwitchStrategy.ValueStop.ANALYZER_LIMIT, bodyGap("0x9105"));
	}

	/**
	 * The index register is rebuilt from a RAM cell INSIDE the routine and the table load is not
	 * a separate entry: {@code LDA $0a / BPL / AND #3 / TAX / LDA tbl,X / STA latch}, entered at
	 * the top. Nothing the caller passed reaches the table index.
	 */
	@Test
	public void indexRegisterDerivedFromRamInsideTheRoutineIsNotTheArgument() throws Exception {
		put("0x9100", "a5 0a 10 0a 29 03 aa bd 00 e1 8d 00 e0 60 60");
		builder.setBytes("0xe100", "05 01 03 07");
		put("0x8000", "85 0a");
		assertEquals(BankSwitchStrategy.ValueStop.ANALYZER_LIMIT, bodyGap("0x910a"));
	}

	/**
	 * adventure_island's b817, the real shape: the helper's entry IS the table load (called by a
	 * JSR), but the instruction before it, {@code TAX} after {@code LDA $0a / AND #3}, FALLS
	 * THROUGH into it from another routine. On that path X is {@code $0a & 3}, which no call site
	 * judges, so the store is not the argument.
	 */
	@Test
	public void aFallInFromARoutineThatBuildsTheIndexIsNotTheArgument() throws Exception {
		put("0x9100", "a5 0a 10 0a 29 03 aa bd 00 e1 8d 00 e0 60 60");
		builder.setBytes("0xe100", "05 01 03 07");
		put("0x8000", "85 0a");
		put("0x9200", "20 07 91 60"); // JSR $9107 -- the helper's call site
		makeFunction("0x9100", "0x9106");
		makeFunction("0x9107", "0x910d");
		assertEquals(BankSwitchStrategy.ValueStop.ANALYZER_LIMIT, bodyGapAt("0x910a", "0x9107"));
	}

	/** The fall-in predecessor is in no function: nothing proves its register, so refuse. */
	@Test
	public void aFallInFromCodeInNoFunctionIsNotTheArgument() throws Exception {
		put("0x9100", "aa bd 00 e1 8d 00 e0 60"); // TAX falls into the entry
		builder.setBytes("0xe100", "05 01 03 07");
		makeFunction("0x9101", "0x9107");
		assertEquals(BankSwitchStrategy.ValueStop.ANALYZER_LIMIT, bodyGapAt("0x9104", "0x9101"));
	}

	/**
	 * contra's c142: the routine falling into the helper ({@code LDA $8000 / STA $07EC}) leaves Y
	 * alone, so on that path Y is still what ITS caller passed.
	 */
	@Test
	public void aFallInThatLeavesTheIndexRegisterUntouchedIsStillTheArgument() throws Exception {
		put("0x9100", "ad 00 80 8d ec 07 b9 00 e1 99 00 e1 60");
		builder.setBytes("0xe100", "05 01 03 07");
		makeFunction("0x9100", "0x9105");
		makeFunction("0x9106", "0x910c");
		assertEquals(BankSwitchStrategy.ValueStop.HELPER_ARGUMENT, bodyGapAt("0x9109", "0x9106"));
	}

	/** lifeforce's e621: the fall-in routine does {@code TAY}, so Y is its caller's A. */
	@Test
	public void aFallInThatCopiesTheCallersRegisterIsStillTheArgument() throws Exception {
		put("0x9100", "a8 ad 00 80 85 27 b9 00 e1 8d 00 e0 60");
		builder.setBytes("0xe100", "05 01 03 07");
		makeFunction("0x9100", "0x9105");
		makeFunction("0x9106", "0x910c");
		assertEquals(BankSwitchStrategy.ValueStop.HELPER_ARGUMENT, bodyGapAt("0x9109", "0x9106"));
	}

	/** A table in writable RAM is not bank-invariant ROM: the byte can be anything. */
	@Test
	public void tableInWritableMemoryIsNotTheArgument() throws Exception {
		put("0x9100", "bd 80 00 8d 00 e0 60"); // LDA $0080,X / STA $E000
		assertTrue(bodyGap("0x9103") != BankSwitchStrategy.ValueStop.HELPER_ARGUMENT);
	}

	/** The rule is a classification: the direct-path value stays unknown. */
	@Test
	public void theValueIsNeverChanged() throws Exception {
		put("0x9100", "bd 00 e1 8d 00 e0 60");
		builder.setBytes("0xe100", "05 01 03 07");
		MemoryLatchBankSwitchStrategy latch = latch();
		BankSwitchStrategy.SwitchOutcome direct = latch.computeSwitchOutcome(program,
			instructionAt("0x9103"), MechanismState.unknown(), RegisterEnv.NONE);
		assertEquals(0, direct.value().knownMask());
		assertEquals(BankSwitchStrategy.ValueStop.ANALYZER_LIMIT, direct.stop());
		BankSwitchStrategy.SwitchOutcome atEntry = latch.computeSwitchOutcome(program,
			instructionAt("0x9103"), MechanismState.unknown(),
			RegisterEnv.entryStopOnly(builder.addr("0x9100")));
		assertEquals(0, atEntry.value().knownMask());
	}
}
