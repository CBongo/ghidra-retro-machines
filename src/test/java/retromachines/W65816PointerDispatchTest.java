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
package retromachines;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;

import java.math.BigInteger;

import org.junit.Before;
import org.junit.Test;

import ghidra.program.model.lang.Register;

/**
 * {@link W65816JumpTableAnalyzer#pointerDispatch}: the pointer-variable dispatch shapes measured
 * on the snes-analysis rows (bead grm-9nxj.5.8).
 */
public class W65816PointerDispatchTest extends AbstractProgramTest {

	@Before
	public void setUp() throws Exception {
		builder = newBuilder("Test", "65816:LE:24:retro");
		builder.createMemory(".text", "0x8000", 0x1000);
		program = builder.getProgram();
		setContext("0x8000", "0x8fff", "ctx_EF", 0);
	}

	private W65816JumpTableAnalyzer.Dispatch dispatchAt(String bytes, String jumpAt)
			throws Exception {
		builder.setBytes("0x8000", bytes, false);
		builder.disassemble("0x8000", 0x40, false);
		return W65816JumpTableAnalyzer.pointerDispatch(program.getListing(), instructionAt(jumpAt));
	}

	/** FF3 $C0:77FE: REP #$20 / LDA long,X / STA $2D / SEP #$20 / JMP ($002D). */
	@Test
	public void sixteenBitLoadAndStore() throws Exception {
		var d = dispatchAt("c2 20 bf 00 81 00 85 2d e2 20 6c 2d 00", "0x800a");
		assertNotNull(d);
		assertEquals(addr("0x8100"), d.table());
		assertEquals(0L, d.targetBank());
		assertEquals(addr("0x8002"), d.index().getMinAddress());
	}

	/** FF2 $00:E0D0: byte pairs into direct page $3D/$3E, jumped through ($063D): D=$0600. */
	@Test
	public void bytePairsMatchDirectPageByLowByte() throws Exception {
		var d = dispatchAt("bd 00 81 85 3d bd 01 81 85 3e 6c 3d 06", "0x800a");
		assertNotNull(d);
		assertEquals(addr("0x8100"), d.table());
	}

	/** FF2 $03:869C: byte pairs plus LDA #$03 / STA ptr+2 / JML [ptr]: targets in bank $03. */
	@Test
	public void longPointerTakesTheConstantBank() throws Exception {
		var d = dispatchAt("bd 00 81 85 80 bd 01 81 85 81 a9 03 85 82 dc 80 00", "0x800e");
		assertNotNull(d);
		assertEquals(addr("0x8100"), d.table());
		assertEquals(0x030000L, d.targetBank());
	}

	/**
	 * grm-9nxj.23, Metal Combat $01:E74A: 16-bit lo/hi load, then an 8-bit bank load from T+2,X,
	 * PHA / PLB: a table of 3-byte (lo, hi, bank) entries, each entry its own bank.
	 */
	@Test
	public void bankByteLoadedFromTablePlusTwoIsALongTable() throws Exception {
		var d = dispatchAt(A1, "0x8014");
		assertNotNull(d);
		assertEquals(addr("0x8100"), d.table());
		assertEquals(3, d.stride());
		assertTrue(d.bankPerEntry());
		assertFalse("PHA / PLB nets no return address", d.callLike());
		assertEquals(addr("0x8002"), d.index().getMinAddress());
	}

	/**
	 * Tetris Attack $00:A70B: two overlapping 16-bit loads (T,X and T+1,X) fill ptr..ptr+2, and a
	 * return address is pushed before the JML: a call through the table.
	 */
	@Test
	public void overlappingSixteenBitLoadsIsALongTableCalledThrough() throws Exception {
		var d = dispatchAt("c2 20 bd 00 81 85 00 bd 01 81 85 01 e2 20 a9 80 48 c2 20 a9 23 a7 48 " +
			"dc 00 00", "0x8017");
		assertNotNull(d);
		assertEquals(addr("0x8100"), d.table());
		assertTrue(d.bankPerEntry());
		assertTrue("a return address is pushed", d.callLike());
	}

	/**
	 * grm-9nxj.71, Metal Combat {@code $80:90CD}: the pointer is built from a long table, the
	 * bank byte behind a {@code CMP #$7D / BEQ} sentinel guard, then CALLED through a thunk that
	 * is nothing but {@code JML [$00]}. The call is the dispatch; the thunk's jump carries it.
	 */
	private static final String THUNK =
		"c2 30 ad 6d 02 0a 6d 6d 02 aa " +  // 8000 REP #$30 ; LDA $026D ; ASL ; ADC $026D ; TAX
		"e2 20 bf 02 81 00 c9 7d f0 12 " +  // 800A SEP #$20 ; LDA $008102,X ; CMP #$7D ; BEQ $8026
		"85 02 48 ab c2 20 bf 00 81 00 " +  // 8014 STA $02 ; PHA ; PLB ; REP #$20 ; LDA $008100,X
		"85 00 22 30 80 00 6b ea 6b " +     // 801E STA $00 ; JSL $008030 ; RTL ; NOP ; RTL (8026)
		"ea ea ea ea ea ea ea ea 6b " +     // 8027-802F (the RTL keeps 802F from falling in)
		"dc 00 00";                         // 8030 JML [$0000]

	@Test
	public void callThroughPointerJumpThunkIsALongTable() throws Exception {
		var d = dispatchAt(THUNK, "0x8020");
		assertNotNull(d);
		assertEquals(addr("0x8100"), d.table());
		assertTrue(d.bankPerEntry());
		assertTrue("the JSL pushed a return address", d.callLike());
		assertEquals(addr("0x8030"), d.via().getMinAddress());
		assertEquals("the BEQ guard's sentinel bank", 0x7d, d.skipBank());
		assertEquals(addr("0x801a"), d.index().getMinAddress());
		assertNull("the thunk's jump alone has no stores before it",
			W65816JumpTableAnalyzer.pointerDispatch(program.getListing(), instructionAt("0x8030")));
	}

	/**
	 * grm-9nxj.72, Metal Combat {@code $8B:A2CD}: two overlapping 16-bit stores, the HIGH pair
	 * first -- {@code LDA T+1,X / STA $01} writes bytes 1-2, {@code LDA T,X / STA $00} bytes 0-1
	 * -- then a call through a {@code JML [$00]} thunk: a (lo, hi, bank) table at T.
	 */
	private static final String HIGH_PAIR_FIRST =
		"c2 30 ad 6d 02 aa " +              // 8000 REP #$30 ; LDA $026D ; TAX
		"bf 01 81 00 85 01 " +              // 8006 LDA $008101,X ; STA $01
		"bf 00 81 00 85 00 " +              // 800C LDA $008100,X ; STA $00
		"22 20 80 00 6b " +                 // 8012 JSL $008020 ; RTL
		"ea ea ea ea ea ea ea ea 6b " +     // 8017-801F (the RTL keeps 801F from falling in)
		"dc 00 00";                         // 8020 JML [$0000]

	@Test
	public void highPairStoredFirstIsALongTable() throws Exception {
		var d = dispatchAt(HIGH_PAIR_FIRST, "0x8012");
		assertNotNull(d);
		assertEquals(addr("0x8100"), d.table());
		assertTrue(d.bankPerEntry());
		assertEquals(addr("0x8020"), d.via().getMinAddress());
		assertEquals(addr("0x800c"), d.index().getMinAddress());
	}

	/** The high pair read from T+2,X does not overlap the low pair's table: not matched. */
	@Test
	public void highPairFromAnotherOffsetIsNotMatched() throws Exception {
		assertNull(dispatchAt(HIGH_PAIR_FIRST.replace("bf 01 81 00", "bf 02 81 00"), "0x8012"));
	}

	/**
	 * grm-9nxj.74, Metal Combat {@code $82:800A}: a word OFFSET table, a base added, the pointer's
	 * low two bytes stored from Y (after two INYs) and its bank from a 16-bit immediate store to
	 * ptr+1 -- the target is {@code $82:(base + word + 2)}.
	 */
	private static final String Y_OFFSET =
		"c2 30 ad 6d 02 aa " +              // 8000 REP #$30 ; LDA $026D ; TAX
		"bd 00 81 18 69 00 81 a8 " +        // 8006 LDA $8100,X ; CLC ; ADC #$8100 ; TAY
		"b9 00 00 10 0d " +                 // 800E LDA $0000,Y ; BPL 8020
		"a9 00 82 85 01 " +                 // 8013 LDA #$8200 ; STA $01
		"c8 c8 84 00 " +                    // 8018 INY ; INY ; STY $00
		"22 30 80 00 6b " +                 // 801C JSL $008030 ; RTL
		"ea ea ea ea ea ea ea ea ea ea ea ea ea ea 6b " +   // 8021-802F (RTL: nothing falls into 8030)
		"dc 00 00";                         // 8030 JML [$0000]

	@Test
	public void yPointerFromOffsetTablePlusBase() throws Exception {
		var d = dispatchAt(Y_OFFSET, "0x801c");
		assertNotNull(d);
		assertEquals(addr("0x8100"), d.table());
		assertEquals(0x820000L, d.targetBank());
		assertEquals(0x8102, d.addend());
		assertFalse(d.bankPerEntry());
		assertTrue(d.callLike());
		assertEquals(addr("0x8030"), d.via().getMinAddress());
		assertEquals(addr("0x8006"), d.index().getMinAddress());
	}

	/** Without the CLC the carry is unknown, so the base addition is not a plain add. */
	@Test
	public void yPointerWithoutClcIsNotMatched() throws Exception {
		assertNull(dispatchAt(Y_OFFSET.replace("bd 00 81 18 69", "bd 00 81 ea 69"), "0x801c"));
	}

	/** A DEY between the TAY and the STY is a write to Y other than INY. */
	@Test
	public void yPointerAdjustedByDeyIsNotMatched() throws Exception {
		assertNull(dispatchAt(Y_OFFSET.replace("c8 c8 84 00", "c8 88 84 00"), "0x801c"));
	}

	/** Y copied from X (not an accumulator holding a table word plus base) is not matched. */
	@Test
	public void yPointerFromTxyIsNotMatched() throws Exception {
		assertNull(dispatchAt(Y_OFFSET.replace("69 00 81 a8", "69 00 81 9b"), "0x801c"));
	}

	/** The bank byte read from a different table than lo/hi (a RAM table, say) is not a long table. */
	@Test
	public void bankByteFromAnotherTableIsNotMatched() throws Exception {
		assertNull(dispatchAt(A1.replace("bf 02 81 00", "bf 02 82 00"), "0x8014"));
	}

	/** X changes between the lo/hi load and the bank load: not one entry. */
	@Test
	public void indexChangingBeforeTheBankLoadIsNotMatched() throws Exception {
		assertNull(dispatchAt(A1.replace("e2 20 bf 02", "e8 e2 20 bf 02"), "0x8015"));
	}

	private static final String A1 = "c2 20 bf 00 81 00 85 0f e2 20 bf 02 81 00 85 11 48 ab c2 20 " +
		"dc 0f 00";

	/** grm-a3l7 item 12: STX / STY / STZ into the pointer are not a table load (by what is stored). */
	@Test
	public void indexRegisterOrZeroStoredIntoPointerIsNotMatched() throws Exception {
		assertNull(dispatchAt("bd 00 81 86 3d bd 01 81 85 3e 6c 3d 00", "0x800a"));
	}

	@Test
	public void zeroStoredIntoPointerIsNotMatched() throws Exception {
		assertNull(dispatchAt("bd 00 81 64 3d bd 01 81 85 3e 6c 3d 00", "0x800a"));
	}

	/** INX between the two loads: they read different entries, so it is not one word table. */
	@Test
	public void indexChangingBetweenLoadsIsNotMatched() throws Exception {
		assertNull(dispatchAt("bd 00 81 85 3d e8 bd 01 81 85 3e 6c 3d 00", "0x800b"));
	}

	/** The high byte loaded from somewhere other than table+1. */
	@Test
	public void splitTablesAreNotMatched() throws Exception {
		assertNull(dispatchAt("bd 00 81 85 3d bd 00 82 85 3e 6c 3d 00", "0x800a"));
	}

	/** FF3 $C2:47F8: LDA $3A6E / BEQ skip / TAX / JMP ($80F5,X) never reads entry 0. */
	@Test
	public void beqGuardedIndexStartsAtTheSecondEntry() throws Exception {
		builder.setBytes("0x8000", "ad 6e 3a f0 03 aa 7c f5 80", false);
		builder.disassemble("0x8000", 0x20, false);
		var d = W65816JumpTableAnalyzer.dispatchOf(program.getListing(), instructionAt("0x8006"));
		assertEquals(addr("0x80f7"), d.table());
	}

	/**
	 * grm-9nxj.25: a table laid one entry past the operand (the BEQ guard above) is referenced,
	 * but not as the operand's primary reference, so the operand still shows its own value.
	 */
	@Test
	public void tableRefOffTheOperandIsNotPrimary() throws Exception {
		builder.setBytes("0x8000", "ad 6e 3a f0 03 aa 7c f5 80", false);
		builder.disassemble("0x8000", 0x20, false);
		var site = instructionAt("0x8006");
		inTx(program, "refer", () -> {
			W65816JumpTableAnalyzer.referTable(program, site, addr("0x80f7"));
			W65816JumpTableAnalyzer.referTable(program, site, addr("0x80f7"));	// idempotent
		});
		var refs = program.getReferenceManager().getReferencesFrom(addr("0x8006"));
		int n = 0;
		for (var r : refs) {
			if (r.getToAddress().equals(addr("0x80f7"))) {
				n++;
				assertEquals(false, r.isPrimary());
			}
		}
		assertEquals(1, n);
	}

	/** Without the guard the table starts where the operand says. */
	@Test
	public void unguardedIndexStartsAtTheFirstEntry() throws Exception {
		builder.setBytes("0x8000", "ad 6e 3a aa 7c f5 80", false);
		builder.disassemble("0x8000", 0x20, false);
		var d = W65816JumpTableAnalyzer.dispatchOf(program.getListing(), instructionAt("0x8004"));
		assertEquals(addr("0x80f5"), d.table());
	}

	/** CT $C7:0161..0174, 8-bit A, 16-bit X: guards, mask, shift, then the stack transfer. */
	private static final String CT_C7_0173 =
		"c9 10 90 2d c9 18 b0 0d 29 0f 0a eb a9 00 48 eb 48 fa 7c d9 0a";

	private int capAt(String bytes, String jumpAt) throws Exception {
		setContext("0x8000", "0x8fff", "ctx_MF", 1);
		setContext("0x8000", "0x8fff", "ctx_XF", 0);
		builder.setBytes("0x8000", bytes, false);
		builder.disassemble("0x8000", bytes.split(" ").length, false);
		return W65816JumpTableAnalyzer.indexCap(program.getListing(), instructionAt(jumpAt));
	}

	/**
	 * grm-9nxj.24, CT $C7:0173: the CMP range guards folded through AND #$0F cap the table at 8
	 * (the owner confirmed 8 entries at $0AD9); the zero-extending XBA/PHA/PLX transfer counts
	 * as the TAX.
	 */
	@Test
	public void cmpGuardsThroughStackTransferCapAtEight() throws Exception {
		assertEquals(8, capAt(CT_C7_0173, "0x8012"));
	}

	/** The same tail entered at the AND (no guards in the straight run): the mask's sixteen. */
	@Test
	public void maskWithoutGuardsCapsAtSixteen() throws Exception {
		assertEquals(16, capAt("29 0f 0a eb a9 00 48 eb 48 fa 7c d9 0a", "0x800a"));
	}

	/** A transfer that pushes a nonzero high byte is not a TAX: nothing bounds the index. */
	@Test
	public void transferWithNonzeroHighByteIsNotMatched() throws Exception {
		assertEquals(W65816JumpTables.MAX_ENTRIES,
			capAt("29 0f 0a eb a9 01 48 eb 48 fa 7c d9 0a", "0x800a"));
	}

	/**
	 * grm-a3l7 item 12: what sits between TAX and the dispatch is judged by whether it writes X,
	 * not by mnemonic. SEP #$10 only zeroes XHigh, a store and LDY leave X alone.
	 */
	@Test
	public void sepBetweenTaxAndDispatchIsSkipped() throws Exception {
		assertEquals(16, capAt("29 0f 0a aa e2 10 7c d9 0a", "0x8006"));
	}

	@Test
	public void storeBetweenTaxAndDispatchIsSkipped() throws Exception {
		assertEquals(16, capAt("29 0f 0a aa 8d 00 02 7c d9 0a", "0x8007"));
	}

	@Test
	public void ldyBetweenTaxAndDispatchIsSkipped() throws Exception {
		assertEquals(16, capAt("29 0f 0a aa a0 00 00 7c d9 0a", "0x8007"));
	}

	/** An instruction that writes X between TAX and the dispatch ends the derivation. */
	@Test
	public void writerOfXBetweenTaxAndDispatchStops() throws Exception {
		assertEquals(W65816JumpTables.MAX_ENTRIES, capAt("29 0f 0a aa e8 7c d9 0a", "0x8005"));
	}

	/** {@code indexCap} for {@code stride}-byte entries over 16-bit A and X code. */
	private int wideCapAt(String bytes, String loadAt, int stride) throws Exception {
		setContext("0x8000", "0x8fff", "ctx_MF", 0);
		setContext("0x8000", "0x8fff", "ctx_XF", 0);
		builder.setBytes("0x8000", bytes, false);
		builder.disassemble("0x8000", bytes.split(" ").length, false);
		return W65816JumpTableAnalyzer.indexCap(program.getListing(), instructionAt(loadAt), stride);
	}

	/**
	 * grm-9nxj.69, Metal Combat $01:E742: LDA $14D6 / CMP #$0011 / BMI +2 / BRA * / ASL A /
	 * ADC $14D6 / TAX / LDA $81E76D,X. The guard is met by its taken BMI, and the tripled index
	 * reaches entry 16 of a stride-3 table: 17 entries.
	 */
	private static final String METAL_COMBAT_E742 =
		"ad d6 14 c9 11 00 30 02 80 fe 0a 6d d6 14 aa bf 6d e7 81";

	@Test
	public void takenSignGuardBoundsTripledIndex() throws Exception {
		assertEquals(17, wideCapAt(METAL_COMBAT_E742, "0x800f", 3));
	}

	/**
	 * grm-9nxj.69, Battle Clash $80:9650: LDA $0C44 / ASL A / ADC $0C44 / TAX / LDA $966B,X
	 * (no CLC). Nothing bounds the index, so a stride-3 table gets the long ceiling.
	 */
	@Test
	public void unboundedTripledIndexGetsLongCeiling() throws Exception {
		assertEquals(W65816JumpTables.MAX_LONG_ENTRIES,
			wideCapAt("ad 44 0c 0a 6d 44 0c aa bd 6b 96", "0x8008", 3));
	}

	/** A fall-through carry guard before ASL / CLC / ADC: CMP #$0005 / BCS -- five entries. */
	@Test
	public void carryGuardBoundsTripledIndexWithClc() throws Exception {
		assertEquals(5,
			wideCapAt("ad 44 0c c9 05 00 b0 09 0a 18 6d 44 0c aa bd 6b 96", "0x800e", 3));
	}

	/** ADC of another cell is no tripling: the guard bounds a different value, so no cap. */
	@Test
	public void adcOfAnotherCellIsNoTripling() throws Exception {
		assertEquals(W65816JumpTables.MAX_LONG_ENTRIES,
			wideCapAt("ad 44 0c c9 05 00 b0 09 0a 18 6d 45 0c aa bd 6b 96", "0x800e", 3));
	}

	/** A branch that is one of two ways into the ASL is no guard: no cap. */
	@Test
	public void takenBranchWithFallThroughIntoTargetIsNoGuard() throws Exception {
		// LDA / CMP #$11 / BMI +0 (to the next instruction, which is also the fall-through).
		assertEquals(W65816JumpTables.MAX_LONG_ENTRIES,
			wideCapAt("ad d6 14 c9 11 00 30 00 0a 6d d6 14 aa bf 6d e7 81", "0x800d", 3));
	}

	private void setContext(String start, String end, String field, int value) throws Exception {
		Register register = program.getLanguage().getRegister(field);
		assertNotNull("no context field named " + field, register);
		inTx(program, "set " + field, () -> {
			program.getProgramContext()
					.setValue(register, builder.addr(start), builder.addr(end),
						BigInteger.valueOf(value));
		});
	}
}
