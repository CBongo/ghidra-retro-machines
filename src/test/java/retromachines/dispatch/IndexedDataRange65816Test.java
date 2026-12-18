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
package retromachines.dispatch;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import java.math.BigInteger;

import org.junit.Before;
import org.junit.Test;

import ghidra.program.model.address.AddressSet;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.symbol.OffsetReference;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.task.TaskMonitor;

import retromachines.support.AbstractProgramTest;
import retromachines.descriptor.DescriptorHints;
import retromachines.dataflow.IndexWidth;
import retromachines.dataflow.PcodeShapes;
/**
 * grm-9nxj.41.5/.7: {@link IndexedDataRangeAnalyzer} on the 65816 (8- and 16-bit index sites) and the
 * lowest-index-only re-anchor of a countdown whose nonzero init is proven by local path guards.
 * Code at $8000 (ROM), tables at $9000, E=0 M=1 X=1 unless a test says otherwise (X = 0 is the
 * 16-bit index).
 */
public class IndexedDataRange65816Test extends AbstractProgramTest {

	private IndexedDataRangeAnalyzer.Counts counts;

	@Before
	public void setUp() throws Exception {
		builder = newBuilder("Test", "65816:LE:24:retro");
		var prg = builder.createMemory("PRG", "0x8000", 0x8000);
		program = builder.getProgram();
		setWritable(prg, false);
		inTx(program, "rom executable", () -> prg.setExecute(true));
		ctx("ctx_EF", 0x8000, 0xffff, 0);
		ctx("ctx_MF", 0x8000, 0xffff, 1);
		ctx("ctx_XF", 0x8000, 0xffff, 1);
	}

	private void ctx(String name, long from, long to, int v) throws Exception {
		Register r = program.getLanguage().getRegister(name);
		inTx(program, "set " + name, () -> program.getProgramContext()
				.setValue(r, addr(from), addr(to), BigInteger.valueOf(v)));
	}

	/** Stand-in for the DBR reference analyzer: a READ reference per abs,X/abs,Y operand. */
	private void addOperandReferences() {
		inTx(program, "refs", () -> {
			for (Instruction i : program.getListing().getInstructions(true)) {
				if (i.getLength() != 3 || i.getNumOperands() != 1 || i.getFlowType().isJump() ||
					i.getFlowType().isCall() || i.getReferencesFrom().length > 0) {
					continue;
				}
				boolean idx = IndexWidth.indexLetter(i) != 0;
				long base = -1;
				for (Object o : i.getOpObjects(0)) {
					idx |= o instanceof Register;
					if (o instanceof ghidra.program.model.scalar.Scalar sc) {
						base = sc.getUnsignedValue();
					}
				}
				if (idx && base >= 0) {
					program.getReferenceManager().addMemoryReference(i.getMinAddress(),
						addr(base), RefType.READ, SourceType.ANALYSIS, 0);
				}
			}
		});
	}

	private void run() throws Exception {
		addOperandReferences();
		inTx(program, "analyze", () -> {
			counts = IndexedDataRangeAnalyzer.analyze(program,
				new AddressSet(addr(0x8000), addr(0xffff)), TaskMonitor.DUMMY);
		});
	}

	private OffsetReference primaryOffsetRef(String at) {
		for (Reference r : instructionAt(at).getReferencesFrom()) {
			if (r.isMemoryReference() && r.isPrimary() && r.getOperandIndex() == 0) {
				return r instanceof OffsetReference o ? o : null;
			}
		}
		return null;
	}

	private Data arrayAt(long a) {
		Data d = program.getListing().getDefinedDataAt(addr(a));
		return d != null && d.getNumComponents() > 0 ? d : null;
	}

	@Test
	public void analyzerRunsOn65816() throws Exception {
		assertTrue(new IndexedDataRangeAnalyzer().canAnalyze(program));
	}

	/** The 6502 smb shape on the 65816 with X = 1: LDX #4 / L: CMP $9000,X / DEX / BNE L. */
	@Test
	public void eightBitCountdownLoopActs() throws Exception {
		countdown();
		run();
		assertEquals(1, counts.byLoop);
		assertEquals(1, counts.refsMoved);
		OffsetReference ref = primaryOffsetRef("0x8002");
		assertNotNull("offset reference", ref);
		assertEquals(addr(0x9001), ref.getBaseAddress());
		assertEquals(addr(0x9000), ref.getToAddress());
		Data arr = arrayAt(0x9001);
		assertNotNull(arr);
		assertEquals(4, arr.getLength());
	}

	private void ramCountdown(String table) throws Exception {
		put("0x8000", "a2 04"); // LDX #4
		put("0x8002", "dd " + table); // L: CMP table,X
		put("0x8005", "ca"); // DEX
		put("0x8006", "d0 fa"); // BNE L
		put("0x8008", "60"); // RTS
	}

	/** grm-9nxj.41.9: a proven range in writable RAM re-anchors the reference, defines no data. */
	@Test
	public void writableRamRangeReanchorsWithoutTyping() throws Exception {
		makeWritable(builder.createMemory("RAM", "0x2000", 0x1000));
		ramCountdown("00 20");
		run();
		assertEquals(1, counts.provenRam);
		assertEquals(0, counts.proven);
		assertEquals(0, counts.byLoop);
		assertEquals(1, counts.refsMoved);
		assertEquals(0, counts.arraysCreated);
		OffsetReference ref = primaryOffsetRef("0x8002");
		assertNotNull("offset reference", ref);
		assertEquals(addr(0x2001), ref.getBaseAddress());
		assertEquals(addr(0x2000), ref.getToAddress());
		assertNull("never sized", arrayAt(0x2001));
		assertNull(program.getListing().getDefinedDataAt(addr(0x2001)));
	}

	/** A volatile (IO) block still declines, and counts as a block decline. */
	@Test
	public void volatileBlockStillDeclines() throws Exception {
		var io = builder.createMemory("IO", "0x3000", 0x1000);
		inTx(program, "volatile", () -> io.setVolatile(true));
		ramCountdown("00 30");
		run();
		assertEquals(0, counts.provenRam);
		assertEquals(0, counts.proven);
		assertEquals(1, counts.declinedBlock);
		assertEquals(1, counts.blkVolatile);
		assertNull(primaryOffsetRef("0x8002"));
	}

	private void countdown() throws Exception {
		put("0x8000", "a2 04"); // LDX #4
		put("0x8002", "dd 00 90"); // L: CMP $9000,X
		put("0x8005", "ca"); // DEX
		put("0x8006", "d0 fa"); // BNE L
		put("0x8008", "60"); // RTS
	}

	/** One instruction of the loop body decoded with X = 0 poisons the proof, though the read is X = 1. */
	@Test
	public void mixedWidthInTheLoopBodyIsDeclined() throws Exception {
		ctx("ctx_XF", 0x8005, 0x8005, 0); // the DEX
		countdown();
		run();
		assertEquals(0, counts.proven);
		assertNull(arrayAt(0x9001));
		assertNull(primaryOffsetRef("0x8002"));
	}

	/** CPX #4 / BCS / LDA $9000,X: the guard walk matches XLow, and the table is 4 bytes. */
	@Test
	public void guardProvenReadActs() throws Exception {
		put("0x8000", "e0 04"); // CPX #4
		put("0x8002", "b0 03"); // BCS $8007
		put("0x8004", "bd 00 90"); // LDA $9000,X
		put("0x8007", "60"); // RTS
		run();
		assertEquals(1, counts.byGuard);
		Data arr = arrayAt(0x9000);
		assertNotNull(arr);
		assertEquals(4, arr.getLength());
	}

	/** An X = 0 compare in front of the read is not the 8-bit guard: declined. */
	@Test
	public void sixteenBitGuardIsDeclined() throws Exception {
		ctx("ctx_XF", 0x8000, 0x8003, 0);
		put("0x8000", "e0 04 00"); // CPX #4 (16 bit)
		put("0x8003", "b0 03"); // BCS $8008
		put("0x8005", "bd 00 90"); // LDA $9000,X  (X = 1 here)
		put("0x8008", "60");
		run();
		assertEquals(0, counts.byGuard);
		assertEquals(0, counts.proven);
		assertNull(arrayAt(0x9000));
	}

	/**
	 * w_fzero 0084f6: LDX $9f / BEQ out / BMI out / LDY #$80 / L: LDA $9000,X / DEX / BNE L. The
	 * guards give init in [1,$7f]; the loop's lowest index is 1 whatever the init, so the
	 * reference moves to $9001, and no array is created (the top is unknown).
	 */
	@Test
	public void guardProvenNonzeroInitReanchorsWithoutAnArray() throws Exception {
		beqBmiCountdown();
		run();
		assertEquals(1, counts.byLoopLo);
		assertEquals(0, counts.byLoop);
		assertEquals(1, counts.refsMoved);
		OffsetReference ref = primaryOffsetRef("0x8008");
		assertNotNull("offset reference", ref);
		assertEquals(addr(0x9001), ref.getBaseAddress());
		assertEquals("to stays the operand", addr(0x9000), ref.getToAddress());
		assertNull("never sized", arrayAt(0x9001));
		assertEquals(0, counts.arraysCreated);
	}

	private void beqBmiCountdown() throws Exception {
		put("0x8000", "a6 9f"); // LDX $9f
		put("0x8002", "f0 0a"); // BEQ out
		put("0x8004", "30 08"); // BMI out
		put("0x8006", "a0 80"); // LDY #$80  (rewrites N/Z: the branches above are not Y's)
		put("0x8008", "bd 00 90"); // L: LDA $9000,X
		put("0x800b", "ca"); // DEX
		put("0x800c", "d0 fa"); // BNE L
		put("0x800e", "60"); // out: RTS
	}

	/** BEQ alone proves nonzero (the sign is unconstrained): still lo = 1. */
	@Test
	public void beqAloneAlsoReanchors() throws Exception {
		put("0x8000", "a6 9f"); // LDX $9f
		put("0x8002", "f0 08"); // BEQ out
		put("0x8004", "bd 00 90"); // L: LDA $9000,X
		put("0x8007", "ca"); // DEX
		put("0x8008", "d0 fa"); // BNE L
		put("0x800a", "60"); // out
		run();
		assertEquals(1, counts.byLoopLo);
		assertNotNull(primaryOffsetRef("0x8004"));
	}

	/**
	 * grm-9nxj.41.6, the w_fzero 00853b shape: LDX $9f / BEQ out / BPL out / TXA / AND #$7f / TAX /
	 * L: LDA $9000,X / DEX / BNE L. The guards leave $9f in $81..$ff, so the init is $01..$7f and
	 * is 0 only for $80: reachable without a hint, excluded by the cell's value set.
	 */
	private void maskedFromCell() throws Exception {
		put("0x8000", "a6 9f"); // LDX $9f
		put("0x8002", "f0 0c"); // BEQ out
		put("0x8004", "10 0a"); // BPL out
		put("0x8006", "8a"); // TXA
		put("0x8007", "29 7f"); // AND #$7f
		put("0x8009", "aa"); // TAX
		put("0x800a", "bd 00 90"); // L: LDA $9000,X
		put("0x800d", "ca"); // DEX
		put("0x800e", "d0 fa"); // BNE L
		put("0x8010", "60"); // out
	}

	/** Stand-in for the DP reference analyzer: the LDX $9f's READ reference lands on $00009f. */
	private void cellHint(String valuesJson) {
		inTx(program, "cell ref + hint", () -> {
			program.getReferenceManager().addMemoryReference(addr(0x8000), addr(0x9f), RefType.READ,
				SourceType.ANALYSIS, 0);
			if (valuesJson != null) {
				program.getOptions(ghidra.program.model.listing.Program.PROGRAM_INFO).setString(
					DescriptorHints.CELL_VALUES_PROPERTY,
					"{\"source\":\"t\",\"cells\":[{\"cell\":159,\"values\":" + valuesJson + "}]}");
			}
		});
	}

	@Test
	public void cellValuesHintProvesMaskedInitNonzero() throws Exception {
		maskedFromCell();
		cellHint("[0,1,2,3,129,131]");
		run();
		assertEquals(1, counts.byLoopLo);
		OffsetReference ref = primaryOffsetRef("0x800a");
		assertNotNull("offset reference", ref);
		assertEquals(addr(0x9001), ref.getBaseAddress());
	}

	@Test
	public void withoutTheHintTheMaskedInitDeclines() throws Exception {
		maskedFromCell();
		cellHint(null);
		run();
		assertEquals(0, counts.byLoopLo);
		assertNull(primaryOffsetRef("0x800a"));
	}

	@Test
	public void aHintHoldingTheSignBitAloneDeclines() throws Exception {
		maskedFromCell();
		cellHint("[0,1,128,129]"); // $80 & $7f = 0
		run();
		assertEquals(0, counts.byLoopLo);
		assertNull(primaryOffsetRef("0x800a"));
	}

	/** w_fzero 00853b: AND #$7f / TAX leaves X in [0,$7f]; 0 is reachable, so nothing moves. */
	@Test
	public void maskedInitWithZeroReachableIsDeclined() throws Exception {
		put("0x8000", "a5 9f"); // LDA $9f
		put("0x8002", "29 7f"); // AND #$7f
		put("0x8004", "aa"); // TAX
		put("0x8005", "bd 00 90"); // L: LDA $9000,X
		put("0x8008", "ca"); // DEX
		put("0x8009", "d0 fa"); // BNE L
		put("0x800b", "60");
		run();
		assertEquals(0, counts.byLoopLo);
		assertEquals(0, counts.proven);
		assertEquals(0, counts.refsMoved);
		assertNull(primaryOffsetRef("0x8005"));
	}

	/** The same mask followed by BEQ excludes 0: re-anchored. */
	@Test
	public void maskedInitWithBeqIsNonzero() throws Exception {
		put("0x8000", "a5 9f"); // LDA $9f
		put("0x8002", "29 7f"); // AND #$7f
		put("0x8004", "aa"); // TAX
		put("0x8005", "f0 06"); // BEQ out
		put("0x8007", "bd 00 90"); // L: LDA $9000,X
		put("0x800a", "ca"); // DEX
		put("0x800b", "d0 fa"); // BNE L
		put("0x800d", "60"); // out
		run();
		assertEquals(1, counts.byLoopLo);
		assertNotNull(primaryOffsetRef("0x8007"));
	}

	/** A join between the load and the loop (another branch into the BEQ) declines. */
	@Test
	public void joinOnThePathDeclines() throws Exception {
		put("0x8000", "d0 02"); // BNE $8004
		put("0x8002", "a6 9f"); // LDX $9f
		put("0x8004", "f0 06"); // BEQ out   (entered from both)
		put("0x8006", "bd 00 90"); // L: LDA $9000,X
		put("0x8009", "ca"); // DEX
		put("0x800a", "d0 fa"); // BNE L
		put("0x800c", "60"); // out
		run();
		assertEquals(0, counts.byLoopLo);
		assertNull(primaryOffsetRef("0x8006"));
	}

	/** A call between the load and the loop may write X: declined. */
	@Test
	public void callOnThePathDeclines() throws Exception {
		put("0x8000", "a6 9f"); // LDX $9f
		put("0x8002", "f0 0b"); // BEQ out
		put("0x8004", "20 00 81"); // JSR $8100
		put("0x8007", "bd 00 90"); // L: LDA $9000,X
		put("0x800a", "ca"); // DEX
		put("0x800b", "d0 fa"); // BNE L
		put("0x800d", "60"); // out
		put("0x8100", "60");
		run();
		assertEquals(0, counts.byLoopLo);
		assertNull(primaryOffsetRef("0x8007"));
	}

	/** A branch on flags some later instruction rewrote says nothing about X. */
	@Test
	public void branchOnRewrittenFlagsDeclines() throws Exception {
		put("0x8000", "a6 9f"); // LDX $9f
		put("0x8002", "a0 80"); // LDY #$80   (flags now describe Y)
		put("0x8004", "f0 08"); // BEQ out
		put("0x8006", "bd 00 90"); // L: LDA $9000,X
		put("0x8009", "ca"); // DEX
		put("0x800a", "d0 fa"); // BNE L
		put("0x800c", "60"); // out
		run();
		assertEquals(0, counts.byLoopLo);
		assertNull(primaryOffsetRef("0x8006"));
	}

	private void x16() throws Exception {
		ctx("ctx_XF", 0x8000, 0xffff, 0);
	}

	/** LDX #$0100 / L: LDA $9000,X / DEX / BNE L with X = 0: reads 1..$100. */
	private void countdown16() throws Exception {
		x16();
		put("0x8000", "a2 00 01"); // LDX #$0100 (16 bit)
		put("0x8003", "bd 00 90"); // L: LDA $9000,X
		put("0x8006", "ca"); // DEX
		put("0x8007", "d0 fa"); // BNE L
		put("0x8009", "60");
	}

	@Test
	public void sixteenBitCountdownLoopActs() throws Exception {
		countdown16();
		run();
		assertEquals(1, counts.byLoop);
		assertEquals(0, counts.declinedWidth);
		OffsetReference ref = primaryOffsetRef("0x8003");
		assertNotNull("offset reference", ref);
		assertEquals(addr(0x9001), ref.getBaseAddress());
		assertEquals(addr(0x9000), ref.getToAddress());
		Data arr = arrayAt(0x9001);
		assertNotNull(arr);
		assertEquals(256, arr.getLength());
	}

	/** LDX #0 / L: LDA $9000,X / INX / CPX #$0200 / BNE L with X = 0: reads 0..$1ff. */
	@Test
	public void sixteenBitCountUpActs() throws Exception {
		x16();
		put("0x8000", "a2 00 00"); // LDX #0 (16 bit)
		put("0x8003", "bd 00 90"); // L: LDA $9000,X
		put("0x8006", "e8"); // INX
		put("0x8007", "e0 00 02"); // CPX #$0200 (a 2-byte immediate)
		put("0x800a", "d0 f7"); // BNE L
		put("0x800c", "60");
		run();
		assertEquals(1, counts.byLoop);
		Data arr = arrayAt(0x9000);
		assertNotNull(arr);
		assertEquals(512, arr.getLength());
	}

	/** One instruction of a 16-bit loop body decoded with X = 1 is a mixed-width decline, counted apart. */
	@Test
	public void mixedWidthBodyOfA16BitLoopIsDeclined() throws Exception {
		x16();
		ctx("ctx_XF", 0x8006, 0x8006, 1); // the DEX
		put("0x8000", "a2 00 01"); // LDX #$0100 (16 bit)
		put("0x8003", "bd 00 90"); // L: LDA $9000,X
		put("0x8006", "ca"); // DEX (X = 1)
		put("0x8007", "d0 fa"); // BNE L
		put("0x8009", "60");
		run();
		assertEquals(0, counts.proven);
		assertEquals(1, counts.declinedWidthMixed);
		assertEquals(0, counts.declinedWidth);
		assertNull(arrayAt(0x9001));
		assertNull(primaryOffsetRef("0x8003"));
	}

	/** CPX #$0010 / BCS / LDA $9000,X with X = 0: a guard on the 16-bit X, 16 bytes. */
	@Test
	public void sixteenBitGuardActs() throws Exception {
		x16();
		put("0x8000", "e0 10 00"); // CPX #$0010 (2-byte immediate)
		put("0x8003", "b0 03"); // BCS $8008
		put("0x8005", "bd 00 90"); // LDA $9000,X
		put("0x8008", "60");
		run();
		assertEquals(1, counts.byGuard);
		Data arr = arrayAt(0x9000);
		assertNotNull(arr);
		assertEquals(16, arr.getLength());
	}

	/** A 2-byte immediate above $ff is not truncated: CPX #$0110 bounds X to 0..$10f. */
	@Test
	public void sixteenBitGuardImmediateIsNotMaskedTo8Bits() throws Exception {
		x16();
		put("0x8000", "e0 10 01"); // CPX #$0110
		put("0x8003", "b0 03"); // BCS $8008
		put("0x8005", "bd 00 90"); // LDA $9000,X
		put("0x8008", "60");
		run();
		assertEquals(1, counts.byGuard);
		Data arr = arrayAt(0x9000);
		assertNotNull(arr);
		assertEquals(0x110, arr.getLength());
	}

	/**
	 * Trap 1: LDA #5 (M = 1) / TAX with X = 0 copies the whole C, hidden high byte included, so the
	 * constant does not give X: the countdown from it is declined.
	 */
	@Test
	public void tax16FromEightBitConstantIsDeclined() throws Exception {
		x16();
		put("0x8000", "a9 05"); // LDA #5 (M = 1)
		put("0x8002", "aa"); // TAX (X = C)
		put("0x8003", "bd 00 90"); // L: LDA $9000,X
		put("0x8006", "ca"); // DEX
		put("0x8007", "d0 fa"); // BNE L
		put("0x8009", "60");
		run();
		assertEquals(0, counts.proven);
		assertEquals(0, counts.byLoopLo);
		assertNull(arrayAt(0x9001));
		assertNull(primaryOffsetRef("0x8003"));
	}

	/** Trap 1 for a guard: CMP #5 (M = 1) / BCS / TAX (X = 0) bounds only the low byte of A. */
	@Test
	public void tax16AfterEightBitAccumulatorGuardIsDeclined() throws Exception {
		x16();
		put("0x8000", "c9 05"); // CMP #5 (M = 1)
		put("0x8002", "b0 04"); // BCS $8008
		put("0x8004", "aa"); // TAX (X = C)
		put("0x8005", "bd 00 90"); // LDA $9000,X
		put("0x8008", "60");
		run();
		assertEquals(0, counts.proven);
		assertNull(arrayAt(0x9000));
	}

	/** The M = 0 twin of the above is exact: CMP #$0005 compares the whole C, TAX copies it. */
	@Test
	public void tax16AfterSixteenBitAccumulatorGuardActs() throws Exception {
		x16();
		ctx("ctx_MF", 0x8000, 0xffff, 0);
		put("0x8000", "c9 05 00"); // CMP #$0005 (M = 0)
		put("0x8003", "b0 04"); // BCS $8009
		put("0x8005", "aa"); // TAX
		put("0x8006", "bd 00 90"); // LDA $9000,X
		put("0x8009", "60");
		run();
		assertEquals(1, counts.byGuard);
		Data arr = arrayAt(0x9000);
		assertNotNull(arr);
		assertEquals(5, arr.getLength());
	}

	/** Trap 2: TXA with M = 1 copies one byte, so a guard on A is not a guard on the 16-bit X. */
	@Test
	public void txaOneByteGuardDoesNotBoundSixteenBitX() throws Exception {
		x16();
		put("0x8000", "8a"); // TXA (A = XLow)
		put("0x8001", "c9 05"); // CMP #5
		put("0x8003", "b0 03"); // BCS $8008
		put("0x8005", "bd 00 90"); // LDA $9000,X
		put("0x8008", "60");
		run();
		assertEquals(0, counts.proven);
		assertNull(arrayAt(0x9000));
	}

	/**
	 * Trap 3: a 16-bit read at $FFF0 + $1F runs past the end of the ROM block (into the next bank
	 * on the hardware): the span is not in one block, so it is declined.
	 */
	@Test
	public void sixteenBitReadCrossingTheBlockEndIsDeclined() throws Exception {
		x16();
		put("0x8000", "e0 20 00"); // CPX #$0020
		put("0x8003", "b0 03"); // BCS $8008
		put("0x8005", "bd f0 ff"); // LDA $FFF0,X
		put("0x8008", "60");
		run();
		assertEquals(0, counts.proven);
		assertEquals(1, counts.declinedBlock);
		assertNull(arrayAt(0xfff0));
	}

	/** Trap 4: a proven span longer than the array cap is counted and left undefined. */
	@Test
	public void hugeSixteenBitRangeIsNotSized() throws Exception {
		x16();
		put("0x8000", "e0 00 20"); // CPX #$2000
		put("0x8003", "b0 03"); // BCS $8008
		put("0x8005", "bd 00 90"); // LDA $9000,X
		put("0x8008", "60");
		run();
		assertEquals(1, counts.byGuard);
		assertEquals(1, counts.arraysSkippedCap);
		assertEquals(0, counts.arraysCreated);
		assertNull(arrayAt(0x9000));
	}

	/** LDX $009f / BEQ out / L: LDA $9000,X / DEX / BNE L with X = 0: lowest index 1, no array. */
	@Test
	public void sixteenBitGuardProvenNonzeroInitReanchorsWithoutAnArray() throws Exception {
		x16();
		put("0x8000", "ae 9f 00"); // LDX $009f (16 bit, absolute)
		put("0x8003", "f0 06"); // BEQ out
		put("0x8005", "bd 00 90"); // L: LDA $9000,X
		put("0x8008", "ca"); // DEX
		put("0x8009", "d0 fa"); // BNE L
		put("0x800b", "60"); // out
		run();
		assertEquals(1, counts.byLoopLo);
		assertEquals(1, counts.refsMoved);
		OffsetReference ref = primaryOffsetRef("0x8005");
		assertNotNull("offset reference", ref);
		assertEquals(addr(0x9001), ref.getBaseAddress());
		assertNull("never sized", arrayAt(0x9001));
	}

	/** Without the BEQ a 16-bit init may be 0: declined. */
	@Test
	public void sixteenBitUnguardedInitIsDeclined() throws Exception {
		x16();
		put("0x8000", "a6 9f"); // LDX $9f (16 bit)
		put("0x8002", "bd 00 90"); // L: LDA $9000,X
		put("0x8005", "ca"); // DEX
		put("0x8006", "d0 fa"); // BNE L
		put("0x8008", "60");
		run();
		assertEquals(0, counts.proven);
		assertNull(primaryOffsetRef("0x8002"));
	}

	// ---- grm-9nxj.41.8: PcodeShapes.loadDestination reads a 16-bit memory load

	/** LDX/LDY/LDA abs with X or M = 0 are two byte LOADs ORed into the whole 2-byte register. */
	@Test
	public void loadDestinationReadsSixteenBitMemoryLoads() throws Exception {
		x16();
		ctx("ctx_MF", 0x8000, 0xffff, 0);
		put("0x8000", "ae 9f 00"); // LDX $009f
		put("0x8003", "ac 9f 00"); // LDY $009f
		put("0x8006", "ad 9f 00"); // LDA $009f (M = 0)
		put("0x8009", "b9 00 90"); // LDA $9000,Y
		var lang = program.getLanguage();
		assertEquals(lang.getRegister("X"), PcodeShapes.loadDestination(instructionAt("0x8000")));
		assertEquals(lang.getRegister("Y"), PcodeShapes.loadDestination(instructionAt("0x8003")));
		assertEquals(lang.getRegister("C"), PcodeShapes.loadDestination(instructionAt("0x8006")));
		assertEquals(lang.getRegister("C"), PcodeShapes.loadDestination(instructionAt("0x8009")));
	}

	/** Not a pure memory load: computed, constant, copied or pulled values do not qualify. */
	@Test
	public void loadDestinationDeclinesWhatIsNotAPureSixteenBitLoad() throws Exception {
		x16();
		ctx("ctx_MF", 0x8000, 0xffff, 0);
		put("0x8000", "0d 9f 00"); // ORA $009f (A | word)
		put("0x8003", "6d 9f 00"); // ADC $009f
		put("0x8006", "fa"); // PLX (stack LOADs)
		put("0x8007", "a9 34 12"); // LDA #$1234
		put("0x800a", "aa"); // TAX
		put("0x800b", "2d 9f 00"); // AND $009f
		for (String a : new String[] { "0x8000", "0x8003", "0x8006", "0x8007", "0x800a", "0x800b" }) {
			assertNull(a, PcodeShapes.loadDestination(instructionAt(a)));
		}
	}

	/** The 8-bit loads are unchanged: X = 1 LDX writes XLow only. */
	@Test
	public void loadDestinationEightBitLoadUnchanged() throws Exception {
		put("0x8000", "ae 9f 00"); // LDX $009f (X = 1)
		assertEquals(program.getLanguage().getRegister("XLow"),
			PcodeShapes.loadDestination(instructionAt("0x8000")));
	}

	/** LDY $009f / BEQ out / L: LDA $9000,Y / DEY / BNE L: the nonzero init now comes from p-code. */
	@Test
	public void sixteenBitLdyGuardProvenNonzeroInitReanchors() throws Exception {
		x16();
		put("0x8000", "ac 9f 00"); // LDY $009f
		put("0x8003", "f0 06"); // BEQ out
		put("0x8005", "b9 00 90"); // L: LDA $9000,Y
		put("0x8008", "88"); // DEY
		put("0x8009", "d0 fa"); // BNE L
		put("0x800b", "60");
		run();
		assertEquals(1, counts.byLoopLo);
		OffsetReference ref = primaryOffsetRef("0x8005");
		assertNotNull("offset reference", ref);
		assertEquals(addr(0x9001), ref.getBaseAddress());
	}

	/** LDA #$0100 (M = 0) / TAX (X = 0) copies all of C: the countdown reads 1..$100. */
	@Test
	public void sixteenBitImmediateAccumulatorTaxInitActs() throws Exception {
		x16();
		ctx("ctx_MF", 0x8000, 0xffff, 0);
		put("0x8000", "a9 00 01"); // LDA #$0100
		put("0x8003", "aa"); // TAX
		put("0x8004", "bd 00 90"); // L: LDA $9000,X
		put("0x8007", "ca"); // DEX
		put("0x8008", "d0 fa"); // BNE L
		put("0x800a", "60");
		run();
		assertEquals(1, counts.byLoop);
		Data arr = arrayAt(0x9001);
		assertNotNull(arr);
		assertEquals(256, arr.getLength());
	}
}
