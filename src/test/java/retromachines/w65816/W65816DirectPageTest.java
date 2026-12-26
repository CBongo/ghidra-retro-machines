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
package retromachines.w65816;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import java.math.BigInteger;

import org.junit.Before;
import org.junit.Test;

import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.lang.Register;
import ghidra.program.model.lang.RegisterValue;
import ghidra.program.model.listing.Function;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.task.TaskMonitor;

import retromachines.support.AbstractProgramTest;
import retromachines.snes.SnesRomLoader;
/** grm-9nxj.22 slice 1: {@link W65816DirectPageAnalyzer}. Code at $8000, M=X=E=0. */
public class W65816DirectPageTest extends AbstractProgramTest {

	@Before
	public void setUp() throws Exception {
		builder = newBuilder("Test", "65816:LE:24:retro");
		MemoryBlock rom = builder.createMemory(".rom", "0x8000", 0x1000);
		program = builder.getProgram();
		inTx(program, "format", () -> program.setExecutableFormat(SnesRomLoader.NAME));
		setWritable(rom, false);
		inTx(program, "rom executable", () -> rom.setExecute(true));
		for (String f : new String[] { "ctx_EF", "ctx_MF", "ctx_XF" }) {
			Register r = program.getLanguage().getRegister(f);
			inTx(program, "set " + f, () -> program.getProgramContext()
					.setValue(r, builder.addr("0x8000"), builder.addr("0x8fff"), BigInteger.ZERO));
		}
	}

	/** Lays, decodes, makes a function over [8000, 8000+n) and analyzes it. */
	private void run(String bytes) throws Exception {
		builder.setBytes("0x8000", bytes, false);
		int n = bytes.split(" ").length;
		builder.disassemble("0x8000", n, false);
		Address end = addr(0x8000L + n - 1);
		inTx(program, "function", () -> program.getFunctionManager().createFunction("F",
			addr(0x8000), new AddressSet(addr(0x8000), end), SourceType.ANALYSIS));
		W65816DirectPageAnalyzer a = new W65816DirectPageAnalyzer();
		assertTrue(a.canAnalyze(program));
		inTx(program, "analyze", () -> a.added(program, new AddressSet(addr(0x8000), end),
			TaskMonitor.DUMMY, new MessageLog()));
	}

	private Integer dpAt(long at) {
		RegisterValue v = program.getProgramContext().getRegisterValue(
			program.getRegister("DP"), addr(at));
		return v != null && v.hasValue() ? v.getUnsignedValue().intValue() : null;
	}

	private Reference dataRef(long at) {
		for (Reference r : program.getReferenceManager().getReferencesFrom(addr(at))) {
			if (r.isMemoryReference() && !r.getReferenceType().isFlow()) {
				return r;
			}
		}
		return null;
	}

	@Test
	public void ldxPhxPldSetsDp() throws Exception {
		run("a2 00 06 da 2b 85 3d 60");   // LDX #$0600 ; PHX ; PLD ; STA <$3d ; RTS
		assertNull(dpAt(0x8000));
		assertNull("DP is the OLD value while PLD executes", dpAt(0x8004));
		assertEquals(Integer.valueOf(0x600), dpAt(0x8005));
		Reference r = dataRef(0x8005);
		assertNotNull(r);
		assertEquals(addr(0x063d), r.getToAddress());
		assertEquals(RefType.WRITE, r.getReferenceType());
	}

	@Test
	public void peaPldSetsDp() throws Exception {
		run("f4 00 06 2b a5 3d 60");   // PEA #$0600 ; PLD ; LDA <$3d ; RTS
		assertEquals(Integer.valueOf(0x600), dpAt(0x8004));
		Reference r = dataRef(0x8004);
		assertNotNull(r);
		assertEquals(addr(0x063d), r.getToAddress());
		assertEquals(RefType.READ, r.getReferenceType());
	}

	@Test
	public void phdPldRestoresKnownDp() throws Exception {
		// LDX #$0600 ; PHX ; PLD ; PHD ; LDX #$0700 ; PHX ; PLD ; PLD ; STA <$3d ; RTS
		run("a2 00 06 da 2b 0b a2 00 07 da 2b 2b 85 3d 60");
		assertEquals(Integer.valueOf(0x600), dpAt(0x800c));
		assertEquals(addr(0x063d), dataRef(0x800c).getToAddress());
	}

	@Test
	public void eightBitImmediateIsRejected() throws Exception {
		run("e2 10 a2 06 da 2b 85 3d 60");   // SEP #$10 ; LDX #$06 ; PHX(1 byte) ; PLD ; STA <$3d
		assertNull(dpAt(0x8006));
		assertNull(dataRef(0x8006));
	}

	/** grm-9nxj.35: runs the absolute-long reference analyzer over the decoded bytes. */
	private void runLong(String bytes) throws Exception {
		builder.setBytes("0x8000", bytes, false);
		int n = bytes.split(" ").length;
		builder.disassemble("0x8000", n, false);
		W65816AbsLongRefAnalyzer a = new W65816AbsLongRefAnalyzer();
		assertTrue(a.canAnalyze(program));
		inTx(program, "analyze", () -> a.added(program,
			new AddressSet(addr(0x8000), addr(0x8000L + n - 1)), TaskMonitor.DUMMY,
			new MessageLog()));
	}

	@Test
	public void absLongReadAndWriteGetReferences() throws Exception {
		builder.createMemory(".wram", "0x7e0000", 0x2000);
		runLong("af 10 01 7e 8f 20 01 7e");   // LDA $7e0110 ; STA $7e0120
		Reference r = dataRef(0x8000);
		assertNotNull(r);
		assertEquals(addr(0x7e0110), r.getToAddress());
		assertEquals(RefType.READ, r.getReferenceType());
		assertTrue(r.isPrimary());
		assertEquals(0, r.getOperandIndex());
		Reference w = dataRef(0x8004);
		assertNotNull(w);
		assertEquals(addr(0x7e0120), w.getToAddress());
		assertEquals(RefType.WRITE, w.getReferenceType());
	}

	@Test
	public void absLongIndexedReferencesBase() throws Exception {
		builder.createMemory(".wram", "0x7e0000", 0x2000);
		runLong("bf 00 01 7e");   // LDA $7e0100,X
		Reference r = dataRef(0x8000);
		assertNotNull(r);
		assertEquals(addr(0x7e0100), r.getToAddress());
		assertEquals(RefType.READ, r.getReferenceType());
	}

	/** grm-9nxj.36: an I/O register target is a reference like any other, typed by access. */
	@Test
	public void absLongIoRegisterTargetGetsReference() throws Exception {
		builder.createMemory("IO_00_2100", "0x2100", 0x100);
		runLong("8f 00 21 00 af 37 21 00");   // STA $002100 (INIDISP) ; LDA $002137 (SLHV)
		Reference w = dataRef(0x8000);
		assertNotNull(w);
		assertEquals(addr(0x2100), w.getToAddress());
		assertEquals(RefType.WRITE, w.getReferenceType());
		Reference r = dataRef(0x8004);
		assertNotNull(r);
		assertEquals(addr(0x2137), r.getToAddress());
		assertEquals(RefType.READ, r.getReferenceType());
	}

	@Test
	public void absLongOutsideMemoryGetsNoReference() throws Exception {
		runLong("af 00 00 7f");   // LDA $7f0000: no block there
		assertNull(dataRef(0x8000));
	}

	@Test
	public void conflictingDpAtMergeStaysUnknown() throws Exception {
		// LDX #$600 ; PHX ; PLD ; BEQ +5 ; LDX #$700 ; PHX ; PLD ; STA <$3d ; RTS
		run("a2 00 06 da 2b f0 05 a2 00 07 da 2b 85 3d 60");
		assertEquals(Integer.valueOf(0x600), dpAt(0x8005));   // the BEQ itself
		assertNull(dpAt(0x800c));
		assertNull(dataRef(0x800c));
	}

	@Test
	public void agreeingDpAtMergeStaysKnown() throws Exception {
		// LDX #$600 ; PHX ; PLD ; BEQ +1 ; NOP ; STA <$3d ; RTS
		run("a2 00 06 da 2b f0 01 ea 85 3d 60");
		assertEquals(Integer.valueOf(0x600), dpAt(0x8008));
	}

	/** Lays code at {@code at} and makes a function over it. */
	private void lay(String at, String bytes, String name) throws Exception {
		builder.setBytes(at, bytes, false);
		int n = bytes.split(" ").length;
		builder.disassemble(at, n, false);
		Address start = addr(Long.decode(at));
		inTx(program, "function " + name, () -> program.getFunctionManager().createFunction(name,
			start, new AddressSet(start, start.add(n - 1)), SourceType.ANALYSIS));
	}

	private void analyzeAll() throws Exception {
		W65816DirectPageAnalyzer a = new W65816DirectPageAnalyzer();
		inTx(program, "analyze", () -> a.added(program,
			new AddressSet(addr(0x8000), addr(0x8fff)), TaskMonitor.DUMMY, new MessageLog()));
	}

	/** A -> B -> A, and A also calls D (TCD): B must not be cached as preserving. */
	@Test
	public void mutualRecursionIsNotCachedOptimistically() throws Exception {
		lay("0x8100", "20 00 82 20 00 83 60", "A");   // JSR B ; JSR D ; RTS
		lay("0x8200", "20 00 81 60", "B");            // JSR A ; RTS
		lay("0x8300", "5b 60", "D");                  // TCD ; RTS
		// LDX #$600 ; PHX ; PLD ; JSR A ; LDX #$600 ; PHX ; PLD ; JSR B ; STA <$3d ; RTS
		lay("0x8000", "a2 00 06 da 2b 20 00 81 a2 00 06 da 2b 20 00 82 85 3d 60", "C");
		analyzeAll();
		assertEquals(Integer.valueOf(0x600), dpAt(0x8005));
		assertNull("A does not preserve", dpAt(0x8008));
		assertEquals(Integer.valueOf(0x600), dpAt(0x800d));
		assertNull("B reaches D's TCD through A", dpAt(0x8010));
	}

	/** A callee that tail-jumps to a function doing TCD does not preserve DP. */
	@Test
	public void tailJumpToTcdFunctionDoesNotPreserve() throws Exception {
		lay("0x8200", "4c 00 83", "E");   // JMP $8300
		lay("0x8300", "5b 60", "D");      // TCD ; RTS
		lay("0x8000", "a2 00 06 da 2b 20 00 82 85 3d 60", "C");
		analyzeAll();
		assertNull(dpAt(0x8008));
	}

	/** A callee that tail-jumps to a harmless function keeps DP. */
	@Test
	public void tailJumpToHarmlessFunctionPreserves() throws Exception {
		lay("0x8200", "4c 00 83", "E");   // JMP $8300
		lay("0x8300", "ea 60", "D");      // NOP ; RTS
		lay("0x8000", "a2 00 06 da 2b 20 00 82 85 3d 60", "C");
		analyzeAll();
		assertEquals(Integer.valueOf(0x600), dpAt(0x8008));
	}

	/**
	 * FF2's RESET shape: a loop back to the entry after TXS merges a poisoned stack in, and the
	 * LDX/PHX/PLD after it must still set DP, since a push onto an unknown stack pulls back exactly.
	 */
	@Test
	public void pushAfterPoisonedStackStillPairs() throws Exception {
		// LDX #$0600 ; PHX ; PLD ; LDX #$02ff ; TXS ; STA <$3d ; JMP $8000
		run("a2 00 06 da 2b a2 ff 02 9a 85 3d 4c 00 80");
		assertRef(0x8009, 0x063d, RefType.WRITE);
	}

	// ---- slice 2 (grm-9nxj.26): entry DP seeded from agreeing callers ----

	private static final String SET_600_CALL_8200 = "a2 00 06 da 2b 20 00 82 60";   // ... JSR $8200

	/** A callee whose only caller has DP=$0600 starts with DP=$0600. */
	@Test
	public void callerSeedsCallee() throws Exception {
		lay("0x8200", "85 3d 60", "S");   // STA <$3d ; RTS
		lay("0x8000", SET_600_CALL_8200, "C");
		analyzeAll();
		assertEquals(Integer.valueOf(0x600), dpAt(0x8200));
		assertRef(0x8200, 0x063d, RefType.WRITE);
	}

	/** Seeding is transitive: C -> S -> T. */
	@Test
	public void seedReachesCalleesCallee() throws Exception {
		lay("0x8300", "a5 10 60", "T");      // LDA <$10 ; RTS
		lay("0x8200", "20 00 83 60", "S");   // JSR $8300 ; RTS
		lay("0x8000", SET_600_CALL_8200, "C");
		analyzeAll();
		assertRef(0x8300, 0x0610, RefType.READ);
	}

	/** Two callers with different DP leave the callee unknown. */
	@Test
	public void disagreeingCallersLeaveEntryUnknown() throws Exception {
		lay("0x8200", "85 3d 60", "S");
		lay("0x8000", SET_600_CALL_8200, "C");
		lay("0x8100", "a2 00 07 da 2b 20 00 82 60", "D");   // DP=$0700 ; JSR $8200
		analyzeAll();
		assertNull(dpAt(0x8200));
		assertNull(dataRef(0x8200));
	}

	/**
	 * grm-9nxj.28: a caller with an unknown DP is ignored, so the one known caller seeds the
	 * callee, and the entry carries a warning saying a way in was ignored.
	 */
	@Test
	public void unknownCallerIsIgnoredWithAWarning() throws Exception {
		lay("0x8200", "85 3d 60", "S");
		lay("0x8000", SET_600_CALL_8200, "C");
		lay("0x8100", "20 00 82 60", "D");   // JSR $8200 with D's own (unknown) entry DP
		analyzeAll();
		assertEquals(Integer.valueOf(0x600), dpAt(0x8200));
		assertRef(0x8200, 0x063d, RefType.WRITE);
		assertEquals("DP assumed $0600 at entry: 1 of 2 ways in carry it, 1 with unknown DP ignored",
			dpWarning(0x8200));
	}

	/** Only unknown callers: nothing to seed from. */
	@Test
	public void onlyUnknownCallersLeaveEntryUnknown() throws Exception {
		lay("0x8200", "85 3d 60", "S");
		lay("0x8100", "20 00 82 60", "D");
		analyzeAll();
		assertNull(dpAt(0x8200));
		assertNull(dpWarning(0x8200));
	}

	/** Every caller known and agreeing: seeded, and no warning. */
	@Test
	public void allKnownCallersSeedWithoutWarning() throws Exception {
		lay("0x8200", "85 3d 60", "S");
		lay("0x8000", SET_600_CALL_8200, "C");
		analyzeAll();
		assertEquals(Integer.valueOf(0x600), dpAt(0x8200));
		assertNull(dpWarning(0x8200));
	}

	/**
	 * FF2's main-loop shape: the routine is called from a known-DP caller and also jumps back to
	 * its own entry. The self-jump is unknown until the routine is seeded, then agrees.
	 */
	@Test
	public void loopBackToOwnEntryDoesNotBlockTheSeed() throws Exception {
		lay("0x8200", "85 3d 4c 00 82", "S");   // STA <$3d ; JMP $8200
		lay("0x8000", SET_600_CALL_8200, "C");
		analyzeAll();
		assertRef(0x8200, 0x063d, RefType.WRITE);
		assertNull("the self-jump agrees once seeded", dpWarning(0x8200));
	}

	/**
	 * A known caller that is only known because of a seed still counts: C (DP $0600) seeds M,
	 * which then calls S; S's other caller is unknown and ignored.
	 */
	@Test
	public void seededCallerSeedsItsCallee() throws Exception {
		lay("0x8300", "85 3d 60", "S");
		lay("0x8200", "20 00 83 60", "M");   // JSR $8300
		lay("0x8100", "20 00 83 60", "D");   // JSR $8300, DP unknown
		lay("0x8000", SET_600_CALL_8200, "C");
		analyzeAll();
		assertRef(0x8300, 0x063d, RefType.WRITE);
	}

	/** Known callers that disagree: left unknown, with a conflict warning naming both. */
	@Test
	public void disagreeingCallersGetAConflictWarning() throws Exception {
		lay("0x8200", "85 3d 60", "S");
		lay("0x8000", SET_600_CALL_8200, "C");
		lay("0x8100", "a2 00 07 da 2b 20 00 82 60", "D");
		analyzeAll();
		assertNull(dpAt(0x8200));
		assertEquals("DP conflict at entry: ways in carry $0600, $0700; entry DP left unknown",
			dpWarning(0x8200));
	}

	/**
	 * grm-9nxj.38 (w_ff2 thunk 048004 -> 048107): a conflict at a thunk's entry reaches the
	 * thunk's target as the same conflict, rather than leaving it unseeded (or, solved in another
	 * order, seeded from whichever caller's DP arrived first).
	 */
	@Test
	public void conflictPassesThroughATailJumpThunk() throws Exception {
		lay("0x8300", "85 3d 60", "S");      // STA <$3d ; RTS
		lay("0x8200", "4c 00 83", "T");      // JMP $8300
		lay("0x8000", SET_600_CALL_8200, "C");
		lay("0x8100", "a2 00 07 da 2b 20 00 82 60", "D");   // DP=$0700 ; JSR $8200
		analyzeAll();
		assertNull(dpAt(0x8300));
		assertNull(dataRef(0x8300));
		assertEquals("DP conflict at entry: ways in carry $0600, $0700; entry DP left unknown",
			dpWarning(0x8300));
	}

	/** A conflict entry that sets its own DP before the jump still seeds the target cleanly. */
	@Test
	public void conflictEntryThatSetsDpStillSeedsItsTarget() throws Exception {
		lay("0x8300", "85 3d 60", "S");
		lay("0x8200", "a2 00 08 da 2b 4c 00 83", "T");   // DP=$0800 ; JMP $8300
		lay("0x8000", SET_600_CALL_8200, "C");
		lay("0x8100", "a2 00 07 da 2b 20 00 82 60", "D");
		analyzeAll();
		assertRef(0x8300, 0x083d, RefType.WRITE);
		assertNull(dpWarning(0x8300));
	}

	/**
	 * grm-9nxj.50 (FF3 {@code $C2:5864}): F pushes two argument words and calls P, which moves its
	 * return address over them ({@code LDA $01,S ; STA $05,S}), pulls four bytes and returns. F's
	 * stack is empty again, so its {@code PEA #$0700 ; PLD ; RTS} hands $0700 back to H.
	 */
	@Test
	public void calleeThatDropsItsArgumentsBalancesTheCaller() throws Exception {
		lay("0x8100", "a3 01 83 05 68 68 60", "P");
		lay("0x8000", "f4 11 11 f4 22 22 20 00 81 f4 00 07 2b 60", "F");
		lay("0x8200", "20 00 80 a5 10 60", "H");
		analyzeAll();
		assertEquals(Integer.valueOf(0x700), dpAt(0x8203));
		assertRef(0x8203, 0x0710, RefType.READ);
	}

	/** The same tail storing to $03,S is no argument drop: F's exit stack is not balanced. */
	@Test
	public void aMisplacedReturnAddressCopyIsNotAnArgumentDrop() throws Exception {
		lay("0x8100", "a3 01 83 03 68 68 60", "P");
		lay("0x8000", "f4 11 11 f4 22 22 20 00 81 f4 00 07 2b 60", "F");
		lay("0x8200", "20 00 80 a5 10 60", "H");
		analyzeAll();
		assertNull(dpAt(0x8203));
	}

	/** Re-analysis does not stack a second warning on the same entry. */
	@Test
	public void reanalysisReplacesTheWarning() throws Exception {
		lay("0x8200", "85 3d 60", "S");
		lay("0x8000", SET_600_CALL_8200, "C");
		lay("0x8100", "20 00 82 60", "D");
		analyzeAll();
		analyzeAll();
		assertEquals(1, program.getBookmarkManager().getBookmarks(addr(0x8200)).length);
	}

	private String dpWarning(long at) {
		for (var b : program.getBookmarkManager().getBookmarks(addr(at))) {
			if (b.getCategory().equals(W65816DirectPageAnalyzer.BOOKMARK_CATEGORY)) {
				return b.getComment();
			}
		}
		return null;
	}

	// ---- hardware-plausibility tie-break (grm-2zlg) ----

	/** Two callers into $8200, one with D=lo, one with D=hi (little-endian high bytes given). */
	private void twoDirectPages(String loHi, String hiHi) throws Exception {
		lay("0x8000", "a2 00 " + loHi + " da 2b 20 00 82 60", "C1");
		lay("0x8100", "a2 00 " + hiHi + " da 2b 20 00 82 60", "C2");
	}

	private String plausibleNote(long at) {
		for (var b : program.getBookmarkManager().getBookmarks(addr(at))) {
			if (b.getCategory().equals(W65816DirectPageAnalyzer.PLAUSIBLE_CATEGORY)) {
				return b.getComment();
			}
		}
		return null;
	}

	@Test
	public void dpConflictResolvesToTheCandidateWhoseOperandsAreNotOpenBus() throws Exception {
		twoDirectPages("01", "22");
		lay("0x8200", "a5 10 60", "H");   // LDA <$10: $2210 is open bus, $0110 is RAM
		analyzeAll();
		assertEquals(Integer.valueOf(0x100), dpAt(0x8200));
		assertNull(dpWarning(0x8200));
		assertNotNull(plausibleNote(0x8200));
	}

	/** grm-1.10.15: no SNES bus on another 65816 machine, so the open-bus tie-break is off. */
	@Test
	public void openBusTieBreakIsSnesOnly() throws Exception {
		inTx(program, "format", () -> program.setExecutableFormat("Apple II Program"));
		twoDirectPages("01", "22");
		lay("0x8200", "a5 10 60", "H");
		analyzeAll();
		assertNull(dpAt(0x8200));
		assertNull(plausibleNote(0x8200));
	}

	@Test
	public void dpConflictStaysWhenBothCandidatesArePlausible() throws Exception {
		twoDirectPages("06", "07");
		lay("0x8200", "a5 3d 60", "H");
		analyzeAll();
		assertNull(dpAt(0x8200));
		assertNull(plausibleNote(0x8200));
		assertNotNull(dpWarning(0x8200));
	}

	@Test
	public void dpConflictStaysWhenBothCandidatesAreOpenBus() throws Exception {
		twoDirectPages("22", "30");
		lay("0x8200", "a5 10 60", "H");
		analyzeAll();
		assertNull(dpAt(0x8200));
		assertNull(plausibleNote(0x8200));
	}

	@Test
	public void aDpOperandAfterAnInFunctionDWriteIsNotEvidence() throws Exception {
		twoDirectPages("01", "22");
		// LDX #$0600 ; PHX ; PLD ; LDA <$10 ; RTS : the operand's D is no longer the entry D.
		lay("0x8200", "a2 00 06 da 2b a5 10 60", "H");
		analyzeAll();
		assertNull(dpAt(0x8200));
		assertNull(plausibleNote(0x8200));
	}

	@Test
	public void readingAWriteOnlyRegisterRejectsThatCandidate() throws Exception {
		twoDirectPages("01", "21");
		lay("0x8200", "a5 05 60", "H");   // LDA <$05: $2105 (BGMODE) is write-only; $0105 is RAM
		analyzeAll();
		assertEquals(Integer.valueOf(0x100), dpAt(0x8200));
		assertNotNull(plausibleNote(0x8200));
	}

	@Test
	public void writingPpuRegistersThroughD2100StaysPlausible() throws Exception {
		twoDirectPages("01", "21");
		lay("0x8200", "85 05 60", "H");   // STA <$05: the PPU fast-page idiom, a legal write
		analyzeAll();
		assertNull(dpAt(0x8200));
		assertNull(plausibleNote(0x8200));
	}

	/** A callee that sets DP to a constant and returns hands that DP back to its caller. */
	@Test
	public void calleeExitDpReturnsToCaller() throws Exception {
		lay("0x8200", "a2 00 06 da 2b 60", "S");   // LDX #$0600 ; PHX ; PLD ; RTS
		lay("0x8000", "20 00 82 85 3d 60", "C");   // JSR $8200 ; STA <$3d ; RTS
		analyzeAll();
		assertRef(0x8003, 0x063d, RefType.WRITE);
	}

	/** A callee that pulls its own return address does not plainly return: no exit DP. */
	@Test
	public void calleePullingItsReturnHasNoExitDp() throws Exception {
		lay("0x8200", "68 a2 00 06 da 2b 60", "S");   // PLA ; LDX #$0600 ; PHX ; PLD ; RTS
		lay("0x8000", "20 00 82 85 3d 60", "C");
		analyzeAll();
		assertNull(dataRef(0x8003));
	}

	// ---- slice 3 (grm-9nxj.27): a callee that returns the DP it was given ----

	private static final String SET_600_CALL_8200_STA = "a2 00 06 da 2b 20 00 82 85 3d 60";

	/**
	 * FF2's {@code $04:8000} shape: a thunk JSRs a body that brackets its own DP change with
	 * PHD ... TCD ... PLD. The caller keeps its DP across the call.
	 */
	@Test
	public void bracketedDpChangeReturnsCallersDp() throws Exception {
		lay("0x8200", "20 00 83 60", "THUNK");   // JSR $8300 ; RTS
		// PHD ; LDA #$1e00 ; TCD ; STA <$10 ; PLD ; RTS
		lay("0x8300", "0b a9 00 1e 5b 85 10 2b 60", "BODY");
		lay("0x8000", SET_600_CALL_8200_STA, "C");
		analyzeAll();
		assertRef(0x8008, 0x063d, RefType.WRITE);
		assertRef(0x8305, 0x1e10, RefType.WRITE);   // the body itself, seeded with $0600 then TCD
	}

	/**
	 * FF2's {@code $14:fd00} shape: the callee is a JMP thunk (no return of its own) into a body
	 * that brackets its DP change. The tail jump returns what its target returns.
	 */
	@Test
	public void tailJumpThunkToBracketedBodyKeepsCallersDp() throws Exception {
		lay("0x8200", "4c 00 83", "JTHUNK");   // JMP $8300
		lay("0x8300", "0b a9 00 1e 5b 85 10 2b 60", "BODY");
		lay("0x8000", SET_600_CALL_8200_STA, "C");
		analyzeAll();
		assertRef(0x8008, 0x063d, RefType.WRITE);
	}

	/** The same, with the JMP carrying a CALL_RETURN flow override (a terminal call). */
	@Test
	public void callReturnOverrideJmpIsATailCall() throws Exception {
		lay("0x8200", "a9 00 00 4c 00 83", "JTHUNK");   // LDA #$0000 ; JMP $8300 (FF2 $00:e65e)
		lay("0x8300", "0b a9 00 1e 5b 85 10 2b 60", "BODY");
		inTx(program, "override", () -> program.getListing().getInstructionAt(addr(0x8203))
				.setFlowOverride(ghidra.program.model.listing.FlowOverride.CALL_RETURN));
		lay("0x8000", SET_600_CALL_8200_STA, "C");
		analyzeAll();
		assertRef(0x8008, 0x063d, RefType.WRITE);
	}

	/**
	 * F-Zero {@code $00:D0AA} (grm-9nxj.52): {@code PHK / PER / JML} into an RTL routine is a far
	 * call that comes back to the code after the JML, and the thunk returns by its own RTS. Before
	 * pushedCall the thunk's exits read as its target's RTL with its own pushes still on the
	 * stack, and the caller lost its DP.
	 */
	@Test
	public void farCallThunkReturnsByItsOwnRtsWithCallersDp() throws Exception {
		lay("0x8300", "6b", "FAR");   // RTL
		// PHK ; PER +3 (pushes $8207) ; JML $00:8300 -- returns to $8208
		lay("0x8200", "4b 62 03 00 5c 00 83 00", "FTHUNK");
		builder.setBytes("0x8208", "60", false);   // the continuation's RTS, in no function
		builder.disassemble("0x8208", 1, false);
		lay("0x8000", SET_600_CALL_8200_STA, "C");
		analyzeAll();
		assertRef(0x8008, 0x063d, RefType.WRITE);
	}

	/** {@code PHK / JSR} into an RTL routine is a hand-rolled JSL: it comes back. */
	@Test
	public void phkJsrIntoRtlRoutineFallsThrough() throws Exception {
		lay("0x8300", "6b", "L");   // RTL
		// LDX #$0600 ; PHX ; PLD ; PHK ; JSR $8300 ; STA <$3d ; RTS
		lay("0x8000", "a2 00 06 da 2b 4b 20 00 83 85 3d 60", "C");
		analyzeAll();
		assertRef(0x8009, 0x063d, RefType.WRITE);
	}

	/**
	 * grm-9nxj.49's rule, now in the DP analyzer too: any byte but a PHK of the caller's bank
	 * sends the callee's RTL elsewhere, so the JSR has no fall-through (FF3 {@code ee74a4}).
	 */
	@Test
	public void phbJsrIntoRtlRoutineDoesNotFallThrough() throws Exception {
		lay("0x8300", "6b", "L");   // RTL
		// LDX #$0600 ; PHX ; PLD ; PHB ; JSR $8300 ; STA <$3d ; RTS
		lay("0x8000", "a2 00 06 da 2b 8b 20 00 83 85 3d 60", "C");
		analyzeAll();
		assertNull(dpAt(0x8009));
	}

	/** Rule A (grm-9nxj.27): an untargeted JMP (abs) in a callee hands back the DP it was given. */
	@Test
	public void untargetedIndirectJmpKeepsEntryDp() throws Exception {
		lay("0x8200", "6c 3d 06", "DISPATCH");   // JMP ($063d), no resolved targets
		lay("0x8000", SET_600_CALL_8200_STA, "C");
		analyzeAll();
		assertRef(0x8008, 0x063d, RefType.WRITE);
	}

	/** The FF2 $00:E0D0 shape: the JMP (abs) has resolved targets, all outside the body. */
	@Test
	public void resolvedOutOfBodyIndirectJmpKeepsEntryDp() throws Exception {
		lay("0x8200", "6c 3d 06", "DISPATCH");   // JMP ($063d)
		inTx(program, "targets", () -> {
			program.getReferenceManager().addMemoryReference(addr(0x8200), addr(0x8900),
				RefType.COMPUTED_JUMP, SourceType.ANALYSIS, 0);
			program.getReferenceManager().addMemoryReference(addr(0x8200), addr(0x8910),
				RefType.COMPUTED_JUMP, SourceType.ANALYSIS, 0);
		});
		lay("0x8000", SET_600_CALL_8200_STA, "C");
		analyzeAll();
		assertRef(0x8008, 0x063d, RefType.WRITE);
	}

	/**
	 * Option 1 (owner: handlers do not change DP en route): the dispatch JMP's in-body handlers are
	 * not walked, so a handler that does TCD without restoring still summarizes as returns-entry-DP.
	 * Documents the optimistic assumption.
	 */
	@Test
	public void inBodyDispatchHandlerChangingDpIsIgnored() throws Exception {
		// JMP ($063d) ; handler: LDA #$1e00 ; TCD ; RTS
		lay("0x8200", "6c 3d 06 a9 00 1e 5b 60", "DISPATCH");
		inTx(program, "target", () -> program.getReferenceManager().addMemoryReference(
			addr(0x8200), addr(0x8203), RefType.COMPUTED_JUMP, SourceType.ANALYSIS, 0));
		lay("0x8000", SET_600_CALL_8200_STA, "C");
		analyzeAll();
		assertRef(0x8008, 0x063d, RefType.WRITE);
	}

	/** A path that changes DP (TCD) and then does the untargeted JMP returns that DP. */
	@Test
	public void untargetedIndirectJmpAfterTcdReturnsChangedDp() throws Exception {
		lay("0x8200", "a9 00 1e 5b 6c 3d 06", "DISPATCH");   // LDA #$1e00 ; TCD ; JMP ($063d)
		lay("0x8000", SET_600_CALL_8200_STA, "C");
		analyzeAll();
		assertRef(0x8008, 0x1e3d, RefType.WRITE);
	}

	/** An RTS path and an untargeted-JMP path, both with the entry DP, summarize as returns-entry-DP. */
	@Test
	public void rtsPathAndUntargetedJmpPathBothReturnEntryDp() throws Exception {
		// PHD ; LDA #$1e00 ; TCD ; PLD ; BEQ +1 ; RTS ; JMP ($063d)
		lay("0x8200", "0b a9 00 1e 5b 2b f0 01 60 6c 3d 06", "S");
		lay("0x8000", SET_600_CALL_8200_STA, "C");
		analyzeAll();
		assertRef(0x8008, 0x063d, RefType.WRITE);
	}

	/**
	 * CT {@code $c7:0a39}: beside its plain RTS, an abort path pulls its own return address and
	 * jumps into an outer routine's shared {@code PLD / RTL} epilogue. That path never returns to
	 * the call, so the RTS alone decides the summary.
	 */
	@Test
	public void unwindingAbortPathDoesNotSpoilTheSummary() throws Exception {
		lay("0x8400", "2b 6b", "EPI");   // PLD ; RTL
		// BCS $8203 ; RTS ; PLA ; PLA ; PLA ; JMP $8400
		lay("0x8200", "b0 01 60 68 68 68 4c 00 84", "S");
		lay("0x8000", SET_600_CALL_8200_STA, "C");
		analyzeAll();
		assertRef(0x8008, 0x063d, RefType.WRITE);
	}

	/** With only the unwinding exit there is no plain return to summarize. */
	@Test
	public void onlyAnUnwindingExitHasNoSummary() throws Exception {
		lay("0x8400", "2b 6b", "EPI");
		lay("0x8200", "68 68 4c 00 84", "S");   // PLA ; PLA ; JMP $8400
		lay("0x8000", SET_600_CALL_8200_STA, "C");
		analyzeAll();
		assertNull(dataRef(0x8008));
	}

	/**
	 * Pull the return address, push it back (inline arguments, adjusted): no plain return, so a
	 * DP the callee sets is not passed back.
	 */
	@Test
	public void repushedReturnAddressHasNoSummary() throws Exception {
		// PLA ; LDX #$0700 ; PHX ; PLD ; PHA ; RTS
		lay("0x8200", "68 a2 00 07 da 2b 48 60", "S");
		lay("0x8000", SET_600_CALL_8200_STA, "C");
		analyzeAll();
		assertNull(dataRef(0x8008));
	}

	/** A tail jump to a body that sets a constant DP returns that constant. */
	@Test
	public void tailJumpThunkToConstantBodyReturnsConstant() throws Exception {
		lay("0x8200", "4c 00 83", "JTHUNK");
		lay("0x8300", "a2 00 07 da 2b 60", "BODY");   // LDX #$0700 ; PHX ; PLD ; RTS
		lay("0x8000", SET_600_CALL_8200_STA, "C");
		analyzeAll();
		assertRef(0x8008, 0x073d, RefType.WRITE);
	}

	/** A path that skips the PLD returns the callee's own DP, not the caller's: unknown. */
	@Test
	public void bracketSkippedOnOnePathIsUnknown() throws Exception {
		lay("0x8200", "20 00 83 60", "THUNK");
		// PHD ; LDA #$1e00 ; TCD ; BEQ +1 ; PLD ; RTS
		lay("0x8300", "0b a9 00 1e 5b f0 01 2b 60", "BODY");
		lay("0x8000", SET_600_CALL_8200_STA, "C");
		analyzeAll();
		assertNull(dataRef(0x8008));
	}

	// ---- grm-9nxj.30/.31: summaries past Ghidra's body, and recursion ----

	/** Decoded code with no function over it. */
	private void layCode(String at, String bytes) throws Exception {
		builder.setBytes(at, bytes, false);
		builder.disassemble(at, bytes.split(" ").length, false);
	}

	/**
	 * FF2 {@code $01:8D2F}'s shape: a stub sets X and branches into a shared tail Ghidra made no
	 * function of. The summary follows the branch past the body.
	 */
	@Test
	public void sharedTailWithoutFunctionIsWalked() throws Exception {
		lay("0x8200", "a2 00 a6 80 7b", "STUB");   // LDX #$a600 ; BRA $8280
		layCode("0x8280", "0b a9 00 1e 5b 2b 60");  // PHD ; LDA #$1e00 ; TCD ; PLD ; RTS
		lay("0x8000", SET_600_CALL_8200_STA, "C");
		analyzeAll();
		assertRef(0x8008, 0x063d, RefType.WRITE);
	}

	/** FF2 {@code $00:e66b}: a conditional branch to another function's entry is a tail call. */
	@Test
	public void conditionalBranchToFunctionEntryIsATailCall() throws Exception {
		lay("0x8200", "f0 7e 60", "S");   // BEQ $8280 ; RTS
		lay("0x8280", "0b a9 00 1e 5b 85 10 2b 60", "BODY");   // bracketed DP change
		lay("0x8000", SET_600_CALL_8200_STA, "C");
		analyzeAll();
		assertRef(0x8008, 0x063d, RefType.WRITE);
	}

	/** The same, but the branch target returns its own DP: the two exits disagree. */
	@Test
	public void conditionalTailCallDisagreeingWithRtsIsUnknown() throws Exception {
		lay("0x8200", "f0 7e 60", "S");
		lay("0x8280", "a2 00 07 da 2b 60", "BODY");   // LDX #$0700 ; PHX ; PLD ; RTS
		lay("0x8000", SET_600_CALL_8200_STA, "C");
		analyzeAll();
		assertNull(dataRef(0x8008));
	}

	/**
	 * FF2's {@code df63 -> ... -> efa5 -> df63} cycle, shrunk: A brackets a DP change around a
	 * call to B, which may call A back. Assuming A returns its entry DP is confirmed by A's walk.
	 */
	@Test
	public void recursionThroughBracketedBodyReturnsCallersDp() throws Exception {
		// PHD ; LDA #$1e00 ; TCD ; JSR B ; PLD ; RTS
		lay("0x8100", "0b a9 00 1e 5b 20 00 82 2b 60", "A");
		lay("0x8200", "f0 03 20 00 81 60", "B");   // BEQ +3 ; JSR A ; RTS
		// LDX #$600 ; PHX ; PLD ; JSR A ; STA <$3d ; RTS
		lay("0x8000", "a2 00 06 da 2b 20 00 81 85 3d 60", "C");
		analyzeAll();
		assertRef(0x8008, 0x063d, RefType.WRITE);
	}

	/**
	 * A recursive callee that returns a constant: the first assumption (entry DP) is refuted by
	 * its walk, and the retry assuming the constant is confirmed.
	 */
	@Test
	public void refutedRecursionAssumptionIsRetried() throws Exception {
		// BEQ +3 ; JSR A ; LDA #$1e00 ; TCD ; RTS
		lay("0x8100", "f0 03 20 00 81 a9 00 1e 5b 60", "A");
		lay("0x8000", "a2 00 06 da 2b 20 00 81 85 3d 60", "C");
		analyzeAll();
		assertRef(0x8008, 0x1e3d, RefType.WRITE);
	}

	private void ref(long from, long to, RefType t) throws Exception {
		inTx(program, "ref", () -> program.getReferenceManager().addMemoryReference(
			addr(from), addr(to), t, SourceType.ANALYSIS, 0));
	}

	/** grm-9nxj.62: pointer-shaped data bytes are not a confirmed way in, and not a veto. */
	@Test
	public void dataReferenceToEntryDoesNotBlockKnownCallers() throws Exception {
		lay("0x8200", "85 3d 60", "S");
		lay("0x8000", SET_600_CALL_8200, "C");
		ref(0x8800, 0x8200, RefType.DATA);
		analyzeAll();
		assertEquals(Integer.valueOf(0x600), dpAt(0x8200));
	}

	/** A data reference alone is no way in: the entry has none, so stays unseeded. */
	@Test
	public void dataReferenceAloneDoesNotSeed() throws Exception {
		lay("0x8200", "85 3d 60", "S");
		ref(0x8800, 0x8200, RefType.DATA);
		analyzeAll();
		assertNull(dpAt(0x8200));
	}

	/** An instruction's own read of the entry's bytes is no veto either. */
	@Test
	public void loadOfEntryBytesDoesNotBlockSeeding() throws Exception {
		lay("0x8200", "85 3d 60", "S");
		lay("0x8000", SET_600_CALL_8200, "C");
		lay("0x8400", "af 00 82 00 60", "R");   // LDA $008200
		ref(0x8400, 0x8200, RefType.READ);
		analyzeAll();
		assertEquals(Integer.valueOf(0x600), dpAt(0x8200));
	}

	/** A computed flow reference (a resolved dispatch) is a way in, alongside a data pointer. */
	@Test
	public void computedFlowReferenceStillCounts() throws Exception {
		lay("0x8200", "85 3d 60", "S");
		lay("0x8000", SET_600_CALL_8200, "C");
		ref(0x8800, 0x8200, RefType.DATA);
		ref(0x8005, 0x8200, RefType.COMPUTED_JUMP);
		analyzeAll();
		assertEquals(Integer.valueOf(0x600), dpAt(0x8200));
	}

	/** A pushed code address (PEA) no RTS-trick analyzer confirmed still vetoes. */
	@Test
	public void unconfirmedPeaOfEntryStillBlocksSeeding() throws Exception {
		lay("0x8200", "85 3d 60", "S");
		lay("0x8000", SET_600_CALL_8200, "C");
		lay("0x8400", "f4 00 82 60", "P");   // PEA $8200 ; RTS
		ref(0x8400, 0x8200, RefType.DATA);
		analyzeAll();
		assertNull(dpAt(0x8200));
	}

	/** The same PEA backed by a computed jump (the RTS trick resolved) counts as a way in. */
	@Test
	public void confirmedPeaOfEntryDoesNotBlockSeeding() throws Exception {
		lay("0x8200", "85 3d 60", "S");
		lay("0x8000", SET_600_CALL_8200, "C");
		lay("0x8400", "f4 00 82 60", "P");
		ref(0x8400, 0x8200, RefType.DATA);
		ref(0x8403, 0x8200, RefType.COMPUTED_JUMP);
		analyzeAll();
		assertEquals(Integer.valueOf(0x600), dpAt(0x8200));
	}

	/** An external entry point (a vector target) is never seeded. */
	@Test
	public void externalEntryIsNotSeeded() throws Exception {
		lay("0x8200", "85 3d 60", "S");
		lay("0x8000", SET_600_CALL_8200, "C");
		inTx(program, "entry", () -> program.getSymbolTable().addExternalEntryPoint(addr(0x8200)));
		analyzeAll();
		assertNull(dpAt(0x8200));
	}

	/** Indexed, indirect, long and indexed-indirect dp forms all reference DP + dp. */
	@Test
	public void indexedAndIndirectFormsReferenceDpPlusOffset() throws Exception {
		// LDX #$0600 ; PHX ; PLD ; STA <$10,X ; LDA (<$10),Y ; LDA [<$10] ; LDA (<$10,X) ; RTS
		run("a2 00 06 da 2b 95 10 b1 10 a7 10 a1 10 60");
		assertRef(0x8005, 0x0610, RefType.WRITE);
		assertRef(0x8007, 0x0610, RefType.READ);
		assertRef(0x8009, 0x0610, RefType.READ);
		assertRef(0x800b, 0x0610, RefType.READ);
	}

	// ---- grm-9nxj.55: the page-alignment proof carries a jumper's stack into jump-entered code ----

	/**
	 * FF3's shared epilogue shape: A pushes D and jumps into B, whose PLD pulls A's PHD. B is
	 * entered by that jump alone, so the proof judges it with A's stack.
	 */
	@Test
	public void plDOfAJumpEnteredEpilogueIsProvenByTheJumpersPhd() throws Exception {
		lay("0x8000", "0b 4c 00 81", "A");   // PHD ; JMP $8100
		lay("0x8100", "2b 6b", "B");   // PLD ; RTL
		analyzeAll();
		assertTrue(W65816DirectPageAnalyzer.proven(program));
	}

	/** The same epilogue also called with an empty stack: that way in cannot be proven. */
	@Test
	public void plDOfAnEpilogueAlsoCalledIsNotProven() throws Exception {
		lay("0x8000", "0b 4c 00 81", "A");   // PHD ; JMP $8100
		lay("0x8100", "2b 6b", "B");   // PLD ; RTL
		lay("0x8200", "20 00 81 60", "C");   // JSR $8100 ; RTS
		analyzeAll();
		assertFalse(W65816DirectPageAnalyzer.proven(program));
	}

	/** A jumper that pushed nothing hands over nothing: the PLD pulls below. */
	@Test
	public void plDOfAJumpEnteredEpilogueWithoutPhdIsNotProven() throws Exception {
		lay("0x8000", "4c 00 81", "A");   // JMP $8100
		lay("0x8100", "2b 6b", "B");
		analyzeAll();
		assertFalse(W65816DirectPageAnalyzer.proven(program));
	}

	// ---- grm-949h.13: a provisional summary is reused, and only while it holds ----

	/**
	 * A ring of 24 routines, each calling the next one twice and the last calling the first. Every
	 * summary leans on the first routine's, so none is final until the first is judged; judging
	 * each again at every call would take 2^24 walks or more.
	 */
	@Test(timeout = 60_000)
	public void aRingOfRoutinesIsJudgedOnce() throws Exception {
		int n = 24;
		for (int i = 0; i < n; i++) {
			int next = 0x10 * ((i + 1) % n);
			String jsr = String.format("20 %02x %02x", next & 0xff, 0x80 + (next >> 8));
			// PHD ; TCD ; JSR next ; JSR next ; PLD ; RTS
			lay(String.format("0x%x", 0x8000 + 0x10 * i),
				"0b 5b " + jsr + " " + jsr + " 2b 60", "R" + i);
		}
		analyzeAll();
		for (int i = 0; i < n; i++) {
			Function f = program.getFunctionManager().getFunctionAt(addr(0x8000 + 0x10 * i));
			assertEquals("R" + i, W65816DirectPageAnalyzer.DP_PRESERVED,
				f.getCallingConventionName());
		}
	}

	/**
	 * R0 first assumes it hands back its entry DP, and is found to return $0600. R1 and R2 were
	 * judged under that refuted assumption, so their held summaries must not be reused.
	 */
	@Test
	public void aHeldSummaryIsDroppedWithTheAssumptionItLeanedOn() throws Exception {
		lay("0x8000", "20 00 81 20 00 82 a2 00 06 da 2b 60", "R0");   // JSR R1 ; JSR R2 ; DP=$0600
		lay("0x8100", "20 00 82 20 00 80 60", "R1");   // JSR R2 ; JSR R0 ; RTS
		lay("0x8200", "20 00 80 60", "R2");   // JSR R0 ; RTS
		lay("0x8300", "20 00 81 a5 3d 60", "C1");   // JSR R1 ; LDA <$3d ; RTS
		lay("0x8400", "20 00 82 a5 3d 60", "C2");
		analyzeAll();
		assertEquals(Integer.valueOf(0x600), dpAt(0x8303));
		assertEquals(Integer.valueOf(0x600), dpAt(0x8403));
	}

	/**
	 * grm-uqms: B is judged first and assumed to hand back its entry DP. Below it P leans on A,
	 * and A on B. When A settles, P still rests on the guess about B, through A, so P must not
	 * become final: B turns out to return $0600, and so then do A and P.
	 */
	@Test
	public void aSummaryIsNotFinalWhileWhatItLeanedOnIsProvisional() throws Exception {
		lay("0x8000", "20 00 81 60", "C");   // JSR B ; RTS
		lay("0x8100", "20 00 82 a2 00 06 da 2b 60", "B");   // JSR A ; DP=$0600 ; RTS
		lay("0x8200", "20 00 83 20 00 81 60", "A");   // JSR P ; JSR B ; RTS
		lay("0x8300", "20 00 82 60", "P");   // JSR A ; RTS
		// LDX #$1e00 ; PHX ; PLD ; JSR P ; LDA <$3d ; RTS
		lay("0x8400", "a2 00 1e da 2b 20 00 83 a5 3d 60", "D");
		analyzeAll();
		assertEquals(Integer.valueOf(0x600), dpAt(0x8408));
	}

	private void assertRef(long from, long to, RefType type) {
		Reference r = dataRef(from);
		assertNotNull("no reference at " + Long.toHexString(from), r);
		assertEquals(addr(to), r.getToAddress());
		assertEquals(type, r.getReferenceType());
	}
}
