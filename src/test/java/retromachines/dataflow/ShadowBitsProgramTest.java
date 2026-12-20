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
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static retromachines.dataflow.StoredValueScannerTestSupport.NO_HOOKS;

import java.util.List;

import org.junit.Before;
import org.junit.Test;

import ghidra.program.model.listing.Bookmark;
import ghidra.program.model.listing.BookmarkType;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;

import retromachines.banking.MechanismState;
import retromachines.descriptor.DescriptorHints;
import retromachines.support.AbstractProgramTest;

/**
 * Tier-2 coverage of bead grm-hsv.14: {@link ShadowBits}' store census (inference with no hint,
 * and the {@code banking.shadow_bits} hint checked against the same census), its consumption by
 * {@link StoredValueScanner}, and the scanner's partially known {@code AND}/{@code ORA} operand
 * algebra that the Metroid case needs before the cell is ever consulted.
 * <p>
 * The motivating shape is Metroid's MMC1 Control commit helper, reproduced at {@code $8020}:
 * <pre>
 *   LSR / LSR / LSR / AND #$01 / STA $00     ; $00 = (arg &gt;&gt; 3) &amp; 1: seven bits known
 *   LDA $25 / AND #$FE / ORA $00 / STA $25   ; re-commit the shadow, changing only bit 0
 *   STA $8000                                ; the mechanism write
 * </pre>
 * with {@code $25} initialized by {@code LDA #$0E / STA $25}.
 */
public class ShadowBitsProgramTest extends AbstractProgramTest {

	@Before
	public void setUp() throws Exception {
		builder = newBuilder("Test", "6502:LE:16:default");
		MemoryBlock zp = builder.createMemory(".zp", "0x0", 0x100);
		MemoryBlock ram = builder.createMemory(".ram", "0x100", 0x700);
		builder.createMemory("PRG", "0x8000", 0x8000);
		program = builder.getProgram();
		makeWritable(zp);
		makeWritable(ram);
	}

	private PartialByte fixed(int cell) {
		return ShadowBits.fixedBits(program, addr(cell));
	}

	private static void assertKnown(int knownMask, int bits, PartialByte actual) {
		assertNotNull("expected fixed bits, got none", actual);
		assertEquals("known mask of " + actual, knownMask, actual.knownMask());
		assertEquals("bits of " + actual, bits, actual.bits());
	}

	/** Metroid's init plus its commit helper (see the class javadoc). */
	private void metroidShape() throws Exception {
		builder.setBytes("0x8000", "a9 0e 85 25 60", true); // LDA #$0E / STA $25 / RTS
		builder.setBytes("0x8020", "4a 4a 4a 29 01 85 00", true); // LSR x3 / AND #$01 / STA $00
		builder.setBytes("0x8027", "a5 25 29 fe 05 00 85 25", true); // LDA $25/AND #$FE/ORA $00/STA $25
		builder.setBytes("0x802f", "8d 00 80 60", true); // STA $8000 / RTS
	}

	private void setHint(String bitsJson) throws Exception {
		inTx(program, "shadow_bits hint", () -> program.getOptions(Program.PROGRAM_INFO)
				.setString(DescriptorHints.SHADOW_BITS_PROPERTY,
					"{\"source\":\"machines/games/test.gmap\",\"bits\":[" + bitsJson + "]}"));
	}

	// ------------------------------------------------------------------
	// Inference (no hint)
	// ------------------------------------------------------------------

	/** Two constant stores: the bits they agree on are fixed, the one they differ on is not. */
	@Test
	public void constantOnlyCellFixesTheAgreeingBits() throws Exception {
		builder.setBytes("0x8000", "a9 03 85 25 60", true); // LDA #$03 / STA $25
		builder.setBytes("0x8010", "a9 01 85 25 60", true); // LDA #$01 / STA $25
		assertKnown(0xFD, 0x01, fixed(0x25));
	}

	/** The Metroid shape: a read-modify-write that preserves bits 1-7 keeps $0E's. */
	@Test
	public void preservingReadModifyWriteKeepsTheConstantBits() throws Exception {
		metroidShape();
		assertKnown(0xFE, 0x0E, fixed(0x25));
		ShadowBits.Census census = ShadowBits.census(program, addr(0x25));
		assertEquals(2, census.direct().size());
	}

	/** An INC of the cell is a write the census does not model: the cell is declined. */
	@Test
	public void incOfTheCellDeclinesIt() throws Exception {
		builder.setBytes("0x8000", "a9 0e 85 25 60", true); // LDA #$0E / STA $25
		builder.setBytes("0x8010", "e6 25 60", true); // INC $25
		assertNull(fixed(0x25));
	}

	/** Constants that disagree on every bit fix nothing. */
	@Test
	public void disagreeingConstantsFixNothing() throws Exception {
		builder.setBytes("0x8000", "a9 00 85 25 60", true); // LDA #$00 / STA $25
		builder.setBytes("0x8010", "a9 ff 85 25 60", true); // LDA #$FF / STA $25
		assertNull(fixed(0x25));
	}

	/** A wholly unresolvable direct store declines the cell for inference. */
	@Test
	public void unresolvableStoreDeclinesInference() throws Exception {
		builder.setBytes("0x8000", "a9 0e 85 25 60", true); // LDA #$0E / STA $25
		builder.setBytes("0x8010", "a5 40 85 25 60", true); // LDA $40 / STA $25
		assertNull(fixed(0x25));
	}

	/** An indexed store the save-slot writer test places on the cell declines it. */
	@Test
	public void placedIndexedStoreDeclinesTheCell() throws Exception {
		builder.setBytes("0x8000", "a9 0e 85 25 60", true); // LDA #$0E / STA $25
		builder.setBytes("0x8010", "a2 05 a9 0e 95 20 60", true); // LDX #5/LDA #$0E/STA $20,X
		assertNull(fixed(0x25));
	}

	/**
	 * Store-shaped bytes naming the cell outside every disassembled instruction (code the census
	 * cannot see -- ff1's undisassembled {@code fb00 STX $99}) decline inference.
	 */
	@Test
	public void undisassembledStoreBytesDeclineInference() throws Exception {
		builder.setBytes("0x8000", "a9 0e 85 25 60", true); // LDA #$0E / STA $25
		builder.setBytes("0x8040", "86 25", false); // STX $25, never disassembled
		assertNull(fixed(0x25));
		setHint("{\"cell\":37,\"mask\":254,\"value\":14,\"provenance\":\"test\"}");
		assertKnown(0xFE, 0x0E, fixed(0x25));
	}

	// ------------------------------------------------------------------
	// The hint, checked against the same census
	// ------------------------------------------------------------------

	/** An unresolvable store is "stated, not checked" for a hint, which applies. */
	@Test
	public void unresolvableStoreIsStatedNotCheckedForAHint() throws Exception {
		builder.setBytes("0x8000", "a9 0e 85 25 60", true); // LDA #$0E / STA $25
		builder.setBytes("0x8010", "a5 40 85 25 60", true); // LDA $40 / STA $25
		setHint("{\"cell\":37,\"mask\":240,\"value\":0,\"provenance\":\"test\"}");
		assertKnown(0xF0, 0x00, fixed(0x25));
		List<String> lines = ShadowBits.report(program);
		assertEquals(1, lines.size());
		assertTrue(lines.get(0), lines.get(0).contains("applied") &&
			lines.get(0).contains("1 store(s) with masked bits unresolved"));
	}

	/** A hint is unioned with what inference already fixes. */
	@Test
	public void hintBitsAreUnionedWithInferredBits() throws Exception {
		metroidShape();
		setHint("{\"cell\":37,\"mask\":1,\"value\":0,\"provenance\":\"test\"}");
		// bit 0 is stated (and not contradicted: c4c3's bit 0 is unresolved), bits 1-7 inferred
		assertKnown(0xFF, 0x0E, fixed(0x25));
	}

	/** A constant store that disagrees on a masked bit refuses the hint and bookmarks the store. */
	@Test
	public void contradictedHintIsRefusedWithAWarning() throws Exception {
		builder.setBytes("0x8000", "a9 0e 85 25 60", true); // LDA #$0E / STA $25
		builder.setBytes("0x8010", "a5 40 85 25 60", true); // LDA $40 / STA $25 (no inference)
		setHint("{\"cell\":37,\"mask\":15,\"value\":15,\"provenance\":\"test\"}");
		assertNull(fixed(0x25));
		List<String> lines = inTxGet(program, "report", () -> ShadowBits.report(program));
		assertTrue(lines.get(0), lines.get(0).contains("was not applied"));
		Bookmark mark = program.getBookmarkManager().getBookmark(addr(0x8002),
			BookmarkType.WARNING, ShadowBits.BOOKMARK_CATEGORY);
		assertNotNull(mark);
		assertTrue(mark.getComment(), mark.getComment().contains("store at 8002"));
	}

	// ------------------------------------------------------------------
	// Consumption and the partial-operand algebra
	// ------------------------------------------------------------------

	/** The Metroid mechanism write: bits 1-7 known through $25's fixed bits, bit 0 unknown. */
	@Test
	public void metroidCommitResolvesExceptTheArgumentBit() throws Exception {
		metroidShape();
		PartialByte value = StoredValueScanner.resolveStoredValue(program,
			instructionAt("0x802f"), 'A', MechanismState.unknown(), 0xFF, NO_HOOKS);
		assertKnown(0xFE, 0x0E, value);
	}

	/** ORA with an operand known in bits 1-7 only: those compose, bit 0 is unknown. */
	@Test
	public void partiallyKnownOraOperandComposesItsKnownBits() throws Exception {
		builder.setBytes("0x8000", "a5 40 4a 29 01 85 00", true); // LDA $40/LSR/AND #1/STA $00
		builder.setBytes("0x8007", "a9 f0 05 00 8d 00 80", true); // LDA #$F0 / ORA $00 / STA $8000
		PartialByte value = StoredValueScanner.resolveStoredValue(program,
			instructionAt("0x800b"), 'A', MechanismState.unknown(), 0xFF, NO_HOOKS);
		assertKnown(0xFE, 0xF0, value);
	}

	/**
	 * AND with an operand known in bits 4-7 (all 0): those clear, and bits 0-3 are unknown --
	 * conservatively, even where the base's own 0 would have pinned them.
	 */
	@Test
	public void partiallyKnownAndOperandClearsItsKnownZeroBits() throws Exception {
		builder.setBytes("0x8000", "a5 40 29 0f 85 00", true); // LDA $40 / AND #$0F / STA $00
		builder.setBytes("0x8006", "a9 3c 25 00 8d 00 80", true); // LDA #$3C / AND $00 / STA $8000
		PartialByte value = StoredValueScanner.resolveStoredValue(program,
			instructionAt("0x800a"), 'A', MechanismState.unknown(), 0xFF, NO_HOOKS);
		assertKnown(0xF0, 0x00, value);
	}
}
