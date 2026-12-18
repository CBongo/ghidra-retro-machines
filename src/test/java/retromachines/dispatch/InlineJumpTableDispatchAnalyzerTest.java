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
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import java.util.List;

import org.junit.Test;

import ghidra.app.util.importer.MessageLog;
import ghidra.program.database.ProgramBuilder;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.data.Pointer;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.task.TaskMonitor;

import retromachines.support.AbstractBundledLanguageTest;
import retromachines.flow.DecidedBranchAnalyzer;
/**
 * Coverage for grm-j2kl: the "JSR inline jump table" / SMB "JumpEngine" idiom. No ROM bytes are
 * copied in anywhere here -- every shape is a hand-built minimal reproduction of the idiom
 * described in the bead (smb's {@code 8e04} dispatcher and db3's {@code 803a}).
 *
 * <p>Split into three groups: pure recognizer coverage ({@link InlineJumpTableDispatch#recognizeDispatcher}),
 * pure bound coverage ({@link InlineJumpTableDispatch#tableEntriesAt}), and one end-to-end run of
 * {@link InlineJumpTableDispatchAnalyzer} against a synthetic call site.
 */
public class InlineJumpTableDispatchAnalyzerTest extends AbstractBundledLanguageTest {

	/** A 9-entry table at 0x9500 (targets below it); a ref added by {@code extra} at entry 9. */
	private InlineJumpTableDispatch.CallSiteScan scanWithEntry9(String what,
			java.util.function.BiConsumer<ProgramDB, Address> extra, long... own)
			throws Exception {
		ProgramDB program = freshProgram();
		long tableStart = 0x9500;
		Address entry9 = addr(tableStart + 2L * 9);
		inTx(program, what, () -> {
			for (int i = 0; i < 9; i++) {
				long target = 0x8500 + 0x10L * i;
				builder.setBytes(String.format("0x%x", tableStart + 2L * i),
					String.format("%02x %02x", target & 0xff, (target >> 8) & 0xff), false);
			}
			builder.setBytes("0x9512", "00 85 00 85", false);   // a tenth and eleventh word
			builder.setBytes("0x8500", "ea 60", false);   // plausible code: the tail is not trimmed
			extra.accept(program, entry9);
		});
		java.util.Set<Address> ownSet = new java.util.HashSet<>();
		for (long o : own) {
			ownSet.add(addr(o));
		}
		return InlineJumpTableDispatch.scanTable(program, addr(tableStart), ownSet);
	}

	/** grm-gipk.16.7: a DATA ref from an instruction elsewhere (another dispatcher's table load). */
	@Test
	public void entryReferencedByADataRefFromOutsideEndsTheTable() throws Exception {
		var scan = scanWithEntry9("data ref", (p, e) -> p.getReferenceManager()
				.addMemoryReference(addr(0xb000), e, RefType.DATA, SourceType.ANALYSIS, 0));
		assertEquals(InlineJumpTableDispatch.Cut.ENTRY_REFERENCED, scan.cut);
		assertEquals(9, scan.kept.size());
		assertTrue(scan.trimmed.isEmpty());
		assertTrue(scan.endNote, scan.endNote.startsWith("from b000 (DATA"));
	}

	/** The same ref from one of the dispatch's own instructions does not count. */
	@Test
	public void entryReferencedIgnoresTheOwnDispatchInstruction() throws Exception {
		var scan = scanWithEntry9("own ref", (p, e) -> p.getReferenceManager()
				.addMemoryReference(addr(0xb000), e, RefType.DATA, SourceType.ANALYSIS, 0),
			0xb000);
		assertTrue(scan.cut != InlineJumpTableDispatch.Cut.ENTRY_REFERENCED);
		assertTrue(scan.kept.size() > 9);
	}

	/** Refs sourced inside the table's own extent (our laid words, over-read) never count. */
	@Test
	public void entryReferencedIgnoresRefsFromInsideTheTable() throws Exception {
		var scan = scanWithEntry9("inside ref", (p, e) -> p.getReferenceManager()
				.addMemoryReference(addr(0x9510), e, RefType.DATA, SourceType.ANALYSIS, 0));
		assertTrue(scan.cut != InlineJumpTableDispatch.Cut.ENTRY_REFERENCED);
		assertTrue(scan.kept.size() > 9);
	}

	/** A fall-through ref is no cue. */
	@Test
	public void entryReferencedIgnoresFallthrough() throws Exception {
		var scan = scanWithEntry9("fallthrough", (p, e) -> p.getReferenceManager()
				.addMemoryReference(addr(0xb000), e, RefType.FALL_THROUGH, SourceType.ANALYSIS, 0));
		assertTrue(scan.cut != InlineJumpTableDispatch.Cut.ENTRY_REFERENCED);
	}

	/** A bare label is only a soft term: it does not end a table under the hard-only policy. */
	@Test
	public void entryReferencedLabelAloneIsSoft() throws Exception {
		var scan = scanWithEntry9("label", (p, e) -> {
			try {
				p.getSymbolTable().createLabel(e, "other_table", SourceType.USER_DEFINED);
			}
			catch (Exception ex) {
				throw new RuntimeException(ex);
			}
		});
		assertTrue(scan.cut != InlineJumpTableDispatch.Cut.ENTRY_REFERENCED);
		assertTrue(scan.kept.size() > 9);
	}

	/** A ref to entry 0 (the dispatcher's own operand) is never asked about. */
	@Test
	public void entryReferencedNeverFiresAtEntryZero() throws Exception {
		var scan = scanWithEntry9("entry0", (p, e) -> p.getReferenceManager()
				.addMemoryReference(addr(0xb000), addr(0x9500), RefType.DATA, SourceType.ANALYSIS, 0));
		assertTrue(scan.cut != InlineJumpTableDispatch.Cut.ENTRY_REFERENCED);
		assertTrue(scan.kept.size() > 9);
	}

	private static final String LANG = "6502:LE:16:default";

	private ProgramBuilder builder;

	private Address addr(long offset) {
		return builder.addr(String.format("0x%x", offset));
	}

	private ProgramDB freshProgram() throws Exception {
		builder = newBuilder("Test", LANG);
		uninitializedRam(builder, ".zp", "0x0", 0x100);
		builder.createMemory(".text", "0x8000", 0x8000); // 0x8000-0xffff, ROM
		return builder.getProgram();
	}

	// ---------------------------------------------------------------------
	// Recognizer: positive shapes.
	// ---------------------------------------------------------------------

	/** The smb 8e04 shape: ASL/TAY BEFORE the PLA pair, no save/restore noise. */
	@Test
	public void recognizesSmbShapeDispatcher() throws Exception {
		ProgramDB program = freshProgram();
		long entry = 0x8e00;
		builder.setBytes(String.format("0x%x", entry),
			"0a a8 68 85 04 68 85 05 c8 b1 04 85 06 c8 b1 04 85 07 6c 06 00", true);

		Boolean result = InlineJumpTableDispatch.recognizeDispatcher(program, addr(entry));
		assertEquals(Boolean.TRUE, result);
	}

	/** The db3 803a shape: a harmless STY save before the index is captured, INY BEFORE the PLA
	 *  pair, and a harmless LDY restore after both loads. */
	@Test
	public void recognizesDb3ShapeDispatcherWithSaveRestoreNoise() throws Exception {
		ProgramDB program = freshProgram();
		long entry = 0x803a;
		// STY $10; ASL A; TAY; INY; PLA; STA $11; PLA; STA $12;
		// LDA ($11),Y; STA $13; INY; LDA ($11),Y; STA $14; LDY $10; JMP ($0013)
		builder.setBytes(String.format("0x%x", entry),
			"84 10 0a a8 c8 68 85 11 68 85 12 b1 11 85 13 c8 b1 11 85 14 a4 10 6c 13 00", true);

		Boolean result = InlineJumpTableDispatch.recognizeDispatcher(program, addr(entry));
		assertEquals(Boolean.TRUE, result);
	}

	/** The tmnt c702 shape (grm-qa5z): the LDY restore sits between the high-byte load and its
	 *  store, and that store overwrites the very cell Y was saved in. */
	@Test
	public void recognizesTmntShapeDispatcherWithRestoreBeforeHighStore() throws Exception {
		ProgramDB program = freshProgram();
		long entry = 0xc702;
		// ASL A; STY $03; TAY; INY; PLA; STA $00; PLA; STA $01;
		// LDA ($00),Y; STA $02; INY; LDA ($00),Y; LDY $03; STA $03; JMP ($0002)
		builder.setBytes(String.format("0x%x", entry),
			"0a 84 03 a8 c8 68 85 00 68 85 01 b1 00 85 02 c8 b1 00 a4 03 85 03 6c 02 00", true);

		Boolean result = InlineJumpTableDispatch.recognizeDispatcher(program, addr(entry));
		assertEquals(Boolean.TRUE, result);
	}

	/** The megaman3 8023 shape (grm-gipk.4): the lo byte is parked on the stack (PHA) and popped
	 *  into the base pointer's own cell after the hi byte is stored, which doubles as the vector. */
	@Test
	public void recognizesPhaPlaParkedLoByteShape() throws Exception {
		ProgramDB program = freshProgram();
		long entry = 0x8023;
		// ASL A; TAY; INY; PLA; STA $c1; PLA; STA $c2; LDA ($c1),Y; PHA; INY; LDA ($c1),Y;
		// STA $c2; PLA; STA $c1; JMP ($00c1)
		builder.setBytes(String.format("0x%x", entry),
			"0a a8 c8 68 85 c1 68 85 c2 b1 c1 48 c8 b1 c1 85 c2 68 85 c1 6c c1 00", true);

		assertEquals(Boolean.TRUE, InlineJumpTableDispatch.recognizeDispatcher(program, addr(entry)));
	}

	/** The metroid_u c27c shape (grm-gipk.26): the lo byte is parked in X (TAX) and stored into
	 *  the vector's low cell by STX after the hi byte; X and Y saved before, restored after. */
	private static final String TAX_PARKED =
		// ASL A; STY $6a; STX $69; TAY; INY; PLA; STA $0c; PLA; STA $0d; LDA ($0c),Y; TAX; INY;
		// LDA ($0c),Y; STA $0d; STX $0c; LDX $69; LDY $6a; JMP ($000c)
		"0a 84 6a 86 69 a8 c8 68 85 0c 68 85 0d b1 0c aa c8 b1 0c 85 0d 86 0c a6 69 a4 6a 6c 0c 00";

	@Test
	public void recognizesTaxParkedLoByteShape() throws Exception {
		ProgramDB program = freshProgram();
		builder.setBytes("0xc27c", TAX_PARKED, true);

		assertEquals(Boolean.TRUE, InlineJumpTableDispatch.recognizeDispatcher(program, addr(0xc27c)));
	}

	/** The megaman 9562 shape (grm-gipk.31; also megaman2/bionic 8556, lwings 9556): the index
	 *  arrives in X and a leading TXA moves it to A, then the TAX-parked vector as above. */
	@Test
	public void recognizesIndexInXShape() throws Exception {
		ProgramDB program = freshProgram();
		// TXA; ASL A; TAY; INY; PLA; STA $f4; PLA; STA $f5; LDA ($f4),Y; TAX; INY; LDA ($f4),Y;
		// STA $f5; STX $f4; JMP ($00f4)  -- bytes from the pinned megaman image
		builder.setBytes("0x9562",
			"8a 0a a8 c8 68 85 f4 68 85 f5 b1 f4 aa c8 b1 f4 85 f5 86 f4 6c f4 00", true);

		assertEquals(Boolean.TRUE, InlineJumpTableDispatch.recognizeDispatcher(program, addr(0x9562)));
	}

	/** TXA after the ASL would replace the doubled index with raw X: not this shape. */
	@Test
	public void declinesTxaAfterAsl() throws Exception {
		ProgramDB program = freshProgram();
		builder.setBytes("0x9600",
			"0a 8a a8 c8 68 85 f4 68 85 f5 b1 f4 aa c8 b1 f4 85 f5 86 f4 6c f4 00", true);

		assertEquals(Boolean.FALSE, InlineJumpTableDispatch.recognizeDispatcher(program, addr(0x9600)));
	}

	@Test
	public void declinesDoubleTxa() throws Exception {
		ProgramDB program = freshProgram();
		builder.setBytes("0x9640",
			"8a 8a 0a a8 c8 68 85 f4 68 85 f5 b1 f4 aa c8 b1 f4 85 f5 86 f4 6c f4 00", true);

		assertEquals(Boolean.FALSE, InlineJumpTableDispatch.recognizeDispatcher(program, addr(0x9640)));
	}

	/** cv2 9e7e (grm-gipk.32): X AND Y both saved to absolute RAM cells, both restored. */
	@Test
	public void recognizesTwoAbsoluteSavesShape() throws Exception {
		ProgramDB program = freshProgram();
		uninitializedRam(builder, ".ram", "0x100", 0x700);
		// ASL A; STX $015d; STY $015c; TAY; INY; PLA; STA $a7; PLA; STA $a8; LDA ($a7),Y; TAX; INY;
		// LDA ($a7),Y; STA $a8; STX $a7; LDY $015c; LDX $015d; JMP ($00a7)
		builder.setBytes("0x9e7e", "0a 8e 5d 01 8c 5c 01 a8 c8 68 85 a7 68 85 a8 b1 a7 aa c8 b1 a7 " +
			"85 a8 86 a7 ac 5c 01 ae 5d 01 6c a7 00", true);

		assertEquals(Boolean.TRUE, InlineJumpTableDispatch.recognizeDispatcher(program, addr(0x9e7e)));
	}

	/** lifeforce ef1a (grm-gipk.32): the lo byte parked in a zero-page temp, copied in last. */
	@Test
	public void recognizesTempCellParkedLoByteShape() throws Exception {
		ProgramDB program = freshProgram();
		// ASL A; STY $02; TAY; INY; PLA; STA $00; PLA; STA $01; LDA ($00),Y; STA $03; INY;
		// LDA ($00),Y; STA $01; LDA $03; STA $00; LDY $02; JMP ($0000)
		builder.setBytes("0xef1a", "0a 84 02 a8 c8 68 85 00 68 85 01 b1 00 85 03 c8 b1 00 85 01 " +
			"a5 03 85 00 a4 02 6c 00 00", true);

		assertEquals(Boolean.TRUE, InlineJumpTableDispatch.recognizeDispatcher(program, addr(0xef1a)));
	}

	/** The temp-cell form must copy back from the SAME temp cell. */
	@Test
	public void declinesTempCellReloadFromOtherCell() throws Exception {
		ProgramDB program = freshProgram();
		// ... STA $03 ... STA $01; LDA $04 (not $03); STA $00; JMP ($0000)
		builder.setBytes("0xef80", "0a a8 c8 68 85 00 68 85 01 b1 00 85 03 c8 b1 00 85 01 " +
			"a5 04 85 00 6c 00 00", true);

		assertEquals(Boolean.FALSE, InlineJumpTableDispatch.recognizeDispatcher(program, addr(0xef80)));
	}

	/** dbz_datach c9f0 (grm-gipk.32): CLC / ADC #1 ... ADC #0 bumps the pointer instead of INY. */
	@Test
	public void recognizesPointerBumpShape() throws Exception {
		ProgramDB program = freshProgram();
		// STY $5c; ASL A; TAY; PLA; CLC; ADC #1; STA $5a; PLA; ADC #0; STA $5b; LDA ($5a),Y;
		// STA $58; INY; LDA ($5a),Y; STA $59; LDY $5c; JMP ($0058)
		builder.setBytes("0xc9f0", "84 5c 0a a8 68 18 69 01 85 5a 68 69 00 85 5b b1 5a 85 58 c8 " +
			"b1 5a 85 59 a4 5c 6c 58 00", true);

		assertEquals(Boolean.TRUE, InlineJumpTableDispatch.recognizeDispatcher(program, addr(0xc9f0)));
	}

	/** Without the hi byte's ADC #0 the bump is half done (a carry out of the lo byte is lost). */
	@Test
	public void declinesPointerBumpWithoutHiCarry() throws Exception {
		ProgramDB program = freshProgram();
		builder.setBytes("0xca40", "0a a8 68 18 69 01 85 5a 68 85 5b b1 5a 85 58 c8 " +
			"b1 5a 85 59 6c 58 00", true);

		assertEquals(Boolean.FALSE, InlineJumpTableDispatch.recognizeDispatcher(program, addr(0xca40)));
	}

	/** bionic d7e1 behind the d6a0 JMP thunk (grm-gipk.32): STX p comes before STA p+1. */
	@Test
	public void recognizesStxBeforeHiStoreBehindThunk() throws Exception {
		ProgramDB program = freshProgram();
		// STX $1b; ASL A; TAY; INY; PLA; STA $17; PLA; STA $18; LDA ($17),Y; TAX; INY;
		// LDA ($17),Y; STX $19; STA $1a; LDX $1b; JMP ($0019)
		builder.setBytes("0xd7e1", "86 1b 0a a8 c8 68 85 17 68 85 18 b1 17 aa c8 b1 17 86 19 85 1a " +
			"a6 1b 6c 19 00", true);
		builder.setBytes("0xd6a0", "4c e1 d7", true);

		assertEquals(Boolean.TRUE, InlineJumpTableDispatch.recognizeDispatcher(program, addr(0xd6a0)));
	}

	/** cv3 e886 (grm-gipk.32): callers load the doubled index into Y; the entry opens with INY. */
	@Test
	public void recognizesCallerSuppliedYEntry() throws Exception {
		ProgramDB program = freshProgram();
		// INY; PLA; STA $00; PLA; STA $01; LDA ($00),Y; STA $02; INY; LDA ($00),Y; STA $03;
		// JMP ($0002)
		builder.setBytes("0xe886", "c8 68 85 00 68 85 01 b1 00 85 02 c8 b1 00 85 03 6c 02 00", true);

		assertEquals(Boolean.TRUE, InlineJumpTableDispatch.recognizeDispatcher(program, addr(0xe886)));
	}

	/** An INY that is not the first instruction cannot stand in for the caller's Y. */
	@Test
	public void declinesCallerSuppliedYAfterSave() throws Exception {
		ProgramDB program = freshProgram();
		builder.setBytes("0xe8c0", "84 04 c8 68 85 00 68 85 01 b1 00 85 02 c8 b1 00 85 03 6c 02 00",
			true);

		assertEquals(Boolean.FALSE, InlineJumpTableDispatch.recognizeDispatcher(program, addr(0xe8c0)));
	}

	/** A JMP abs trampoline in front of the dispatcher (metroid_u's banked $8024: JMP $C27C). */
	@Test
	public void recognizesDispatcherBehindJmpTrampoline() throws Exception {
		ProgramDB program = freshProgram();
		builder.setBytes("0xc27c", TAX_PARKED, true);
		builder.setBytes("0x8024", "4c 7c c2", true);

		assertEquals(Boolean.TRUE, InlineJumpTableDispatch.recognizeDispatcher(program, addr(0x8024)));
	}

	/** The X-parked variant pushed nothing, so a PLA where the megaman3 shape has one is wrong. */
	@Test
	public void declinesTaxParkedWithPla() throws Exception {
		ProgramDB program = freshProgram();
		// ... LDA ($0c),Y; TAX; INY; LDA ($0c),Y; STA $0d; PLA; STA $0c; JMP ($000c)
		builder.setBytes("0x8200",
			"0a a8 c8 68 85 0c 68 85 0d b1 0c aa c8 b1 0c 85 0d 68 85 0c 6c 0c 00", true);

		assertEquals(Boolean.FALSE, InlineJumpTableDispatch.recognizeDispatcher(program, addr(0x8200)));
	}

	@Test
	public void declinesTaxParkedStxIntoWrongZeroPageByte() throws Exception {
		ProgramDB program = freshProgram();
		// the STX stores to $0e, not $0c (= hi cell $0d minus one)
		builder.setBytes("0x8240",
			"0a a8 c8 68 85 0c 68 85 0d b1 0c aa c8 b1 0c 85 0d 86 0e 6c 0e 00", true);

		assertEquals(Boolean.FALSE, InlineJumpTableDispatch.recognizeDispatcher(program, addr(0x8240)));
	}

	/** The punchout aea3 shape (grm-4kgk): the megaman3 PHA/PLA vector, with Y saved to and
	 *  restored from an ABSOLUTE RAM cell rather than zero page. */
	@Test
	public void recognizesAbsoluteRamSaveRestoreShape() throws Exception {
		ProgramDB program = freshProgram();
		uninitializedRam(builder, ".ram", "0x100", 0x700);
		long entry = 0xaea3;
		// STY $04c9; ASL A; TAY; PLA; STA $ee; PLA; STA $ef; INY; LDA ($ee),Y; PHA; INY;
		// LDA ($ee),Y; STA $ef; PLA; STA $ee; LDY $04c9; JMP ($00ee)
		builder.setBytes(String.format("0x%x", entry),
			"8c c9 04 0a a8 68 85 ee 68 85 ef c8 b1 ee 48 c8 b1 ee 85 ef 68 85 ee ac c9 04 6c ee 00",
			true);

		assertEquals(Boolean.TRUE, InlineJumpTableDispatch.recognizeDispatcher(program, addr(entry)));
	}

	/** The same shape, but the "save" writes into ROM -- on NES a mapper register, i.e. a bank
	 *  switch, which is never harmless noise. */
	@Test
	public void declinesAbsoluteSaveIntoRom() throws Exception {
		ProgramDB program = freshProgram();
		long entry = 0xaea3;
		builder.setBytes(String.format("0x%x", entry),
			"8c 00 80 0a a8 68 85 ee 68 85 ef c8 b1 ee 48 c8 b1 ee 85 ef 68 85 ee ac 00 80 6c ee 00",
			true);

		assertEquals(Boolean.FALSE, InlineJumpTableDispatch.recognizeDispatcher(program, addr(entry)));
	}

	/** An absolute restore must read back the cell the save wrote. */
	@Test
	public void declinesAbsoluteRestoreFromDifferentCell() throws Exception {
		ProgramDB program = freshProgram();
		uninitializedRam(builder, ".ram", "0x100", 0x700);
		long entry = 0xaea3;
		builder.setBytes(String.format("0x%x", entry),
			"8c c9 04 0a a8 68 85 ee 68 85 ef c8 b1 ee 48 c8 b1 ee 85 ef 68 85 ee ac ca 04 6c ee 00",
			true);

		assertEquals(Boolean.FALSE, InlineJumpTableDispatch.recognizeDispatcher(program, addr(entry)));
	}

	/** An unbalanced PHA: the lo byte is pushed and never popped. */
	@Test
	public void declinesPhaWithoutBalancingPla() throws Exception {
		ProgramDB program = freshProgram();
		long entry = 0x8100;
		// ... LDA ($c1),Y; PHA; INY; LDA ($c1),Y; STA $c2; JMP ($00c1)   -- PLA/STA missing
		builder.setBytes(String.format("0x%x", entry),
			"0a a8 c8 68 85 c1 68 85 c2 b1 c1 48 c8 b1 c1 85 c2 6c c1 00", true);

		assertEquals(Boolean.FALSE, InlineJumpTableDispatch.recognizeDispatcher(program, addr(entry)));
	}

	@Test
	public void declinesPhaPlaWithExtraStackOpBetween() throws Exception {
		ProgramDB program = freshProgram();
		long entry = 0x8140;
		// as the megaman3 shape, with a PHP between the hi store and the PLA
		builder.setBytes(String.format("0x%x", entry),
			"0a a8 c8 68 85 c1 68 85 c2 b1 c1 48 c8 b1 c1 85 c2 08 68 85 c1 6c c1 00", true);

		assertEquals(Boolean.FALSE, InlineJumpTableDispatch.recognizeDispatcher(program, addr(entry)));
	}

	@Test
	public void declinesPhaPlaWithExtraPlaBetween() throws Exception {
		ProgramDB program = freshProgram();
		long entry = 0x8180;
		// a stray PLA between the PHA and the second load
		builder.setBytes(String.format("0x%x", entry),
			"0a a8 c8 68 85 c1 68 85 c2 b1 c1 48 68 c8 b1 c1 85 c2 68 85 c1 6c c1 00", true);

		assertEquals(Boolean.FALSE, InlineJumpTableDispatch.recognizeDispatcher(program, addr(entry)));
	}

	@Test
	public void declinesPhaPlaIntoWrongZeroPageByte() throws Exception {
		ProgramDB program = freshProgram();
		long entry = 0x81c0;
		// the PLA stores to $c3, not $c1 (= hi cell $c2 minus one)
		builder.setBytes(String.format("0x%x", entry),
			"0a a8 c8 68 85 c1 68 85 c2 b1 c1 48 c8 b1 c1 85 c2 68 85 c3 6c c3 00", true);

		assertEquals(Boolean.FALSE, InlineJumpTableDispatch.recognizeDispatcher(program, addr(entry)));
	}

	// ---------------------------------------------------------------------
	// Recognizer: declines.
	// ---------------------------------------------------------------------

	/** A different idiom entirely: an inline-ARGUMENT routine that pops its return address and
	 *  returns via RTS, never reaching the two loads + indirect JMP shape. */
	@Test
	public void declinesInlineArgumentRoutine() throws Exception {
		ProgramDB program = freshProgram();
		long entry = 0x8f00;
		// PLA; STA $04; PLA; STA $05; RTS
		builder.setBytes(String.format("0x%x", entry), "68 85 04 68 85 05 60", true);

		Boolean result = InlineJumpTableDispatch.recognizeDispatcher(program, addr(entry));
		assertEquals(Boolean.FALSE, result);
	}

	/** Near-miss on the smb shape: the INY between the two indirect loads is missing, so the
	 *  second load reads at the same Y as the first instead of Y+1. */
	@Test
	public void declinesNearMissMissingInyBetweenLoads() throws Exception {
		ProgramDB program = freshProgram();
		long entry = 0x8f40;
		// ASL A; TAY; PLA; STA $04; PLA; STA $05; INY; LDA ($04),Y; STA $06;
		// LDA ($04),Y; STA $07; JMP ($0006)   -- missing the second INY
		builder.setBytes(String.format("0x%x", entry),
			"0a a8 68 85 04 68 85 05 c8 b1 04 85 06 b1 04 85 07 6c 06 00", true);

		Boolean result = InlineJumpTableDispatch.recognizeDispatcher(program, addr(entry));
		assertEquals(Boolean.FALSE, result);
	}

	// ---------------------------------------------------------------------
	// Bound: pure logic over raw table bytes (no JSR needed).
	// ---------------------------------------------------------------------

	/** The db3 9d0a table shape: 10 real entries whose lowest target sits exactly at
	 *  {@code tableStart + 20} (mirroring 9d1e = 9d0a + 10*2), followed by an 11th entry that
	 *  would collide with that lowest target's own bytes -- cut there, per grm-eyn's rule. */
	@Test
	public void boundsTableAtLowestTargetLikeDb3() throws Exception {
		ProgramDB program = freshProgram();
		long tableStart = 0x9d0a;
		inTx(program, "build table", () -> {
			for (int i = 0; i < 11; i++) {
				long target = tableStart + 20 + 2L * i;
				builder.setBytes(String.format("0x%x", tableStart + 2L * i),
					String.format("%02x %02x", target & 0xff, (target >> 8) & 0xff), false);
			}
		});

		List<Address> entries = InlineJumpTableDispatch.tableEntriesAt(program, addr(tableStart));
		assertEquals(10, entries.size());
		for (int i = 0; i < 10; i++) {
			assertEquals(addr(tableStart + 20 + 2L * i), entries.get(i));
		}
	}

	/** A table entry whose word decodes into RAM (uninitialized memory) rather than code: not
	 *  something the site's own address space can hold code at, so the scan stops there. */
	@Test
	public void boundsTableAtFirstEntryIntoUninitializedMemory() throws Exception {
		ProgramDB program = freshProgram();
		long tableStart = 0x9e00;
		inTx(program, "build table", () -> {
			for (int i = 0; i < 3; i++) {
				long target = tableStart + 40 + 2L * i;
				builder.setBytes(String.format("0x%x", tableStart + 2L * i),
					String.format("%02x %02x", target & 0xff, (target >> 8) & 0xff), false);
				builder.setBytes(String.format("0x%x", target), "60", false); // RTS
			}
			// 4th entry: points into the zero-page RAM block, which is uninitialized.
			builder.setBytes(String.format("0x%x", tableStart + 6), "50 00", false);
		});

		List<Address> entries = InlineJumpTableDispatch.tableEntriesAt(program, addr(tableStart));
		assertEquals(3, entries.size());
	}

	/**
	 * Handlers on BOTH sides of the table, the common JumpEngine layout (smb's c282 enemy-ID
	 * table: 55 entries, targets from c2f0 up and c787 up). Below-table targets are ignored for
	 * the bound; the table ends where the lowest above-table target begins, even though the
	 * words after that point would still read as valid ROM addresses.
	 */
	@Test
	public void boundsStraddlingTableAtLowestAboveTableTarget() throws Exception {
		ProgramDB program = freshProgram();
		long tableStart = 0x9500;
		// Three below the table, then 0x950c = tableStart + 6 entries * 2, then one further up.
		long[] targets = { 0x8100, 0x8110, 0x8120, 0x9520, 0x950c, 0x9530 };
		inTx(program, "build table", () -> {
			for (int i = 0; i < targets.length; i++) {
				builder.setBytes(String.format("0x%x", tableStart + 2L * i),
					String.format("%02x %02x", targets[i] & 0xff, (targets[i] >> 8) & 0xff), false);
			}
			// The handler at 950c: its bytes, read as a word, point back into ROM (0x8120).
			builder.setBytes("0x950c", "20 81", false);
		});

		InlineJumpTableDispatch.CallSiteScan scan =
			InlineJumpTableDispatch.scanTable(program, addr(tableStart));
		assertEquals(InlineJumpTableDispatch.Cut.ABOVE_TABLE_TARGET, scan.cut);
		assertEquals(6, scan.kept.size());
		for (int i = 0; i < targets.length; i++) {
			assertEquals(addr(targets[i]), scan.kept.get(i));
		}
	}

	/**
	 * A table that ends only at an invalid word, whose last two words are really the next
	 * routine's bytes: one lands mid-instruction of existing code, one on a BRK. Both are
	 * trimmed; the real entries before them are kept. A mid-table entry is never judged: the
	 * trim stops at the first plausible target from the end.
	 */
	@Test
	public void trimsImplausibleTailOfTableEndingAtInvalidWord() throws Exception {
		ProgramDB program = freshProgram();
		long tableStart = 0x9500;
		inTx(program, "build table", () -> {
			builder.setBytes("0x8100", "ea 60", false); // NOP; RTS
			builder.setBytes("0x8110", "a9 00", true); // LDA #$00, disassembled
			builder.setBytes("0x8120", "00 00", false); // BRK
			// 8100, 8111 (mid-LDA, but NOT at the tail), 8100, then 8111 and 8120 at the tail,
			// then 0050 (RAM) ends the table.
			builder.setBytes(String.format("0x%x", tableStart),
				"00 81 11 81 00 81 11 81 20 81 50 00", false);
		});

		InlineJumpTableDispatch.CallSiteScan scan =
			InlineJumpTableDispatch.scanTable(program, addr(tableStart));
		assertEquals(InlineJumpTableDispatch.Cut.INVALID_WORD, scan.cut);
		assertEquals(List.of(addr(0x8100), addr(0x8111), addr(0x8100)), scan.kept);
	}

	/**
	 * Nothing ends the table within {@link InlineJumpTableDispatch#MAX_TABLE_ENTRIES}: every word
	 * is a valid ROM address below the table, so no above-table target ever bounds it. No
	 * length can be trusted, so the whole site is declined.
	 */
	@Test
	public void declinesSiteWhenNothingEndsTheTable() throws Exception {
		ProgramDB program = freshProgram();
		long tableStart = 0x9500;
		inTx(program, "build table", () -> {
			for (int i = 0; i <= InlineJumpTableDispatch.MAX_TABLE_ENTRIES; i++) {
				builder.setBytes(String.format("0x%x", tableStart + 2L * i), "00 81", false);
			}
		});

		InlineJumpTableDispatch.CallSiteScan scan =
			InlineJumpTableDispatch.scanTable(program, addr(tableStart));
		assertEquals(InlineJumpTableDispatch.Cut.DECLINED, scan.cut);
		assertTrue(scan.kept.isEmpty());
	}

	/**
	 * A table of EXACTLY {@link InlineJumpTableDispatch#MAX_TABLE_ENTRIES} entries whose lowest
	 * target sits right after it (dbz_datach cd73, grm-gipk.32): the cut is seen and the table kept,
	 * not declined for reaching the cap.
	 */
	@Test
	public void keepsTableOfExactlyMaxEntries() throws Exception {
		ProgramDB program = freshProgram();
		long tableStart = 0x9500;
		int n = InlineJumpTableDispatch.MAX_TABLE_ENTRIES;
		long end = tableStart + 2L * n;
		inTx(program, "build table", () -> {
			builder.setBytes(String.format("0x%x", tableStart), String.format("%02x %02x",
				end & 0xff, end >> 8), false);
			for (int i = 1; i < n + 4; i++) {
				builder.setBytes(String.format("0x%x", tableStart + 2L * i), String.format("%02x %02x",
					(end + 1) & 0xff, (end + 1) >> 8), false);
			}
		});

		InlineJumpTableDispatch.CallSiteScan scan =
			InlineJumpTableDispatch.scanTable(program, addr(tableStart));
		assertEquals(InlineJumpTableDispatch.Cut.ABOVE_TABLE_TARGET, scan.cut);
		assertEquals(n, scan.kept.size());
	}

	/**
	 * grm-j2kl follow-up item 3: a table inside a BANKED OVERLAY (the switchable window) whose
	 * entries point into the FIXED bank -- always represented in the base/physical space, never
	 * overlaid. Resolving the target in the overlay space alone would find no memory block there
	 * (the overlay only has a block over the switchable range) and wrongly stop the scan; this
	 * must instead resolve into the physical space, mirroring how a direct JSR/JMP from that
	 * overlay into the fixed bank resolves.
	 */
	@Test
	public void resolvesTargetInFixedBankWhenTableIsInBankedOverlay() throws Exception {
		builder = newBuilder("Test", LANG);
		uninitializedRam(builder, ".zp", "0x0", 0x100);
		builder.createMemory("PRG_HI", "0xc000", 0x4000); // fixed bank, base/physical space
		var overlay = builder.createOverlayMemory("PRG_LO_B1", "0x8000", 0x4000); // switchable
		ProgramDB program = builder.getProgram();

		long tableStart = 0x9000; // inside the overlay window
		long target0 = 0xc010; // fixed bank -- base/physical space only
		long target1 = 0xc020;
		inTx(program, "build table", () -> {
			builder.setBytes(String.format("PRG_LO_B1::%x", tableStart),
				String.format("%02x %02x %02x %02x", target0 & 0xff, (target0 >> 8) & 0xff,
					target1 & 0xff, (target1 >> 8) & 0xff),
				false);
			builder.setBytes(String.format("0x%x", target0), "ea 60", false);
			builder.setBytes(String.format("0x%x", target1), "ea 60", false);
		});

		var overlaySpace = overlay.getStart().getAddressSpace();
		Address tableStartAddr = overlaySpace.getAddress(tableStart);
		InlineJumpTableDispatch.CallSiteScan scan =
			InlineJumpTableDispatch.scanTable(program, tableStartAddr);
		assertEquals(2, scan.kept.size());

		var physicalSpace = overlaySpace.getPhysicalSpace();
		assertEquals(physicalSpace, scan.kept.get(0).getAddressSpace());
		assertEquals(target0, scan.kept.get(0).getOffset());
		assertEquals(physicalSpace, scan.kept.get(1).getAddressSpace());
		assertEquals(target1, scan.kept.get(1).getOffset());
	}

	/**
	 * grm-rnf0's new positive bound: a real FLOW reference (zelda's {@code e691 BEQ $e6b8}) lands
	 * at the position the 10th table word would otherwise occupy, from a source BEFORE the table
	 * starts. The table must end there, keeping only the 9 real entries before it -- mirroring
	 * zelda's {@code e6a6} table exactly (9 entries, cut at {@code e6b8}).
	 */
	@Test
	public void cutsTableAtRanIntoCodeBoundLikeZelda() throws Exception {
		ProgramDB program = freshProgram();
		long tableStart = 0x9500;
		long branchSource = 0x9490; // before the table -- real code
		long realCodeAddr = tableStart + 2L * 9; // where entry 9 would start
		inTx(program, "build table", () -> {
			for (int i = 0; i < 9; i++) {
				long target = 0x8500 + 0x10L * i; // below the table -- never bounds it
				builder.setBytes(String.format("0x%x", tableStart + 2L * i),
					String.format("%02x %02x", target & 0xff, (target >> 8) & 0xff), false);
			}
			builder.setBytes(String.format("0x%x", realCodeAddr), "a4 98", false); // LDY $98
			program.getReferenceManager().addMemoryReference(addr(branchSource), addr(realCodeAddr),
				RefType.CONDITIONAL_JUMP, SourceType.ANALYSIS, 0);
		});

		InlineJumpTableDispatch.CallSiteScan scan =
			InlineJumpTableDispatch.scanTable(program, addr(tableStart));
		assertEquals(InlineJumpTableDispatch.Cut.RAN_INTO_CODE, scan.cut);
		assertEquals(9, scan.kept.size());
		assertTrue("a positive bound must not trim anything", scan.trimmed.isEmpty());
	}

	/**
	 * grm-rnf0: a table entry pointing into a DIFFERENT banked window than the table's own block
	 * (the table lives in the fixed bank; the target is in the switchable {@code $8000} window,
	 * whose HOME occupant's bytes here are a lone {@code BRK} -- implausible if judged, like
	 * zelda's handlers would be if read through the wrong bank). Cross-window entries at the tail
	 * must survive the implausible-tail trim: only the state-side pass (BoardBankAnalyzer, once it
	 * knows the live bank) can judge them.
	 */
	@Test
	public void doesNotTrimCrossWindowTailEntry() throws Exception {
		builder = newBuilder("Test", LANG);
		uninitializedRam(builder, ".zp", "0x0", 0x100);
		builder.createMemory("PRG_HI", "0xc000", 0x4000); // fixed bank -- the table lives here
		builder.createMemory("W8000_HOME", "0x8000", 0x4000); // $8000 window's home occupant
		builder.createOverlayMemory("W8000_B1", "0x8000", 0x4000); // another bank of that window
		ProgramDB program = builder.getProgram();

		long tableStart = 0xc100;
		long crossWindowTarget = 0xb517; // inside the $8000 window
		inTx(program, "build table", () -> {
			builder.setBytes(String.format("0x%x", crossWindowTarget), "00 00", false); // BRK BRK
			builder.setBytes(String.format("0x%x", tableStart),
				String.format("%02x %02x 50 00", crossWindowTarget & 0xff,
					(crossWindowTarget >> 8) & 0xff), // then 0x0050 -- RAM, INVALID_WORD
				false);
		});

		InlineJumpTableDispatch.CallSiteScan scan =
			InlineJumpTableDispatch.scanTable(program, addr(tableStart));
		assertEquals(InlineJumpTableDispatch.Cut.INVALID_WORD, scan.cut);
		assertEquals(1, scan.kept.size());
		assertEquals(crossWindowTarget, scan.kept.get(0).getOffset());
		assertTrue("a cross-window tail entry must not be trimmed", scan.trimmed.isEmpty());
	}

	/**
	 * grm-rnf0, end to end: {@link InlineJumpTableDispatchAnalyzer} must lay a cross-window entry
	 * as pointer data with a base-space DATA reference (what {@code BoardBankAnalyzer}'s state-side
	 * pass needs to find and resolve), but must NOT disassemble or create a function at that
	 * base-space address -- those bytes belong to whichever bank the state-side pass finds live,
	 * not necessarily the HOME bank these base-space bytes hold.
	 */
	@Test
	public void crossWindowEntryIsNotDisassembledInBaseSpace() throws Exception {
		builder = newBuilder("Test", LANG);
		uninitializedRam(builder, ".zp", "0x0", 0x100);
		builder.createMemory("PRG_HI", "0xc000", 0x4000); // fixed bank
		builder.createMemory("W8000_HOME", "0x8000", 0x4000); // $8000 window's home occupant
		builder.createOverlayMemory("W8000_B1", "0x8000", 0x4000); // another bank of that window
		ProgramDB program = builder.getProgram();

		long dispatch = 0xc000;
		long caller = 0xc100;
		long crossWindowTarget = 0xb517; // inside the $8000 window -- NOT this table's own block
		long sameSpaceTarget = 0xc200; // in the fixed bank, same as the table -- disassembled as usual

		builder.setBytes(String.format("0x%x", dispatch),
			"0a a8 68 85 04 68 85 05 c8 b1 04 85 06 c8 b1 04 85 07 6c 06 00", false);
		builder.setBytes(String.format("0x%x", caller),
			String.format("20 %02x %02x %02x %02x %02x %02x", dispatch & 0xff, (dispatch >> 8) & 0xff,
				crossWindowTarget & 0xff, (crossWindowTarget >> 8) & 0xff, sameSpaceTarget & 0xff,
				(sameSpaceTarget >> 8) & 0xff),
			false);
		builder.setBytes(String.format("0x%x", crossWindowTarget), "ea ea ea ea ea 60", false); // plausible
		builder.setBytes(String.format("0x%x", sameSpaceTarget), "ea 60", false);
		// end-of-table marker: an invalid (RAM) word right after the two entries above.
		builder.setBytes(String.format("0x%x", caller + 7), "50 00", false);

		builder.disassemble(String.format("0x%x", dispatch), 20, true);
		builder.disassemble(String.format("0x%x", caller), 3, true);

		InlineJumpTableDispatchAnalyzer analyzer = new InlineJumpTableDispatchAnalyzer();
		assertTrue(analyzer.canAnalyze(program));
		inTx(program, "analyze", () -> {
			analyzer.added(program, new AddressSet(addr(caller), addr(caller + 2)), TaskMonitor.DUMMY,
				new MessageLog());
		});

		Address entry0 = addr(caller + 3);
		Data data0 = program.getListing().getDataAt(entry0);
		assertNotNull("cross-window entry must still be laid as pointer data", data0);
		assertTrue("cross-window entry must still be a pointer", data0.isPointer());
		boolean sawBaseRef = false;
		for (Reference ref : data0.getReferencesFrom()) {
			if (ref.getToAddress().getOffset() == crossWindowTarget) {
				sawBaseRef = true;
			}
		}
		assertTrue("cross-window entry must keep its base-space DATA reference", sawBaseRef);
		assertNull("cross-window target must NOT be disassembled in base space",
			program.getListing().getInstructionAt(addr(crossWindowTarget)));
		assertNull("cross-window target must get no function in base space",
			program.getFunctionManager().getFunctionAt(addr(crossWindowTarget)));

		Address entry1 = addr(caller + 5);
		Data data1 = program.getListing().getDataAt(entry1);
		assertNotNull("same-space entry must still be laid as pointer data", data1);
		assertNotNull("same-space target must be disassembled as usual",
			program.getListing().getInstructionAt(addr(sameSpaceTarget)));
	}

	// ---------------------------------------------------------------------
	// End to end: the analyzer against a synthetic call site.
	// ---------------------------------------------------------------------

	@Test
	public void resolvesCallSiteAndClearsFallthroughGarbage() throws Exception {
		ProgramDB program = freshProgram();
		long dispatch = 0x8e00;
		long caller = 0x9000;
		long target0 = 0x9200;
		long target1 = 0x9300;
		long target2 = 0x9400;

		builder.setBytes(String.format("0x%x", dispatch),
			"0a a8 68 85 04 68 85 05 c8 b1 04 85 06 c8 b1 04 85 07 6c 06 00", false);
		// JSR dispatch; table of 3 words, little-endian, low byte 0x00 so the FIRST table byte
		// alone decodes as a lone BRK (terminal) when stock linear disassembly falls through the
		// JSR into it -- a deliberately small, controllable stand-in for the "AND $xx" garbage
		// the bead describes at smb 8218.
		builder.setBytes(String.format("0x%x", caller),
			String.format("20 %02x %02x 00 %02x 00 %02x 00 %02x", dispatch & 0xff,
				(dispatch >> 8) & 0xff, (target0 >> 8) & 0xff, (target1 >> 8) & 0xff,
				(target2 >> 8) & 0xff),
			false);
		builder.setBytes(String.format("0x%x", target0), "ea 60", false); // NOP; RTS
		builder.setBytes(String.format("0x%x", target1), "ea 60", false);
		builder.setBytes(String.format("0x%x", target2), "ea 60", false);

		// Simulate stock disassembly: decode the dispatcher body (as if reached via the call),
		// then the JSR and its fallthrough into the table -- exactly what leaves garbage there
		// today.
		builder.disassemble(String.format("0x%x", dispatch), 20, true);
		// Restrict the window to the JSR plus the table's first byte: DisassembleCommand's
		// restricted set (ProgramBuilder.disassemble passes the same set as both the seed and the
		// restriction) would otherwise stop disassembly from ever reaching the fallthrough at all,
		// which is not what stock analysis does -- it only needs to reach far enough to show a
		// garbage instruction exists there for the precondition check below.
		builder.disassemble(String.format("0x%x", caller), 4, true);

		Instruction jsr = program.getListing().getInstructionAt(addr(caller));
		assertNotNull("JSR must be disassembled before the analyzer runs", jsr);
		assertNotNull("dispatcher body must be disassembled (followed via the call) before the " +
			"analyzer runs", program.getListing().getInstructionAt(addr(dispatch)));
		Instruction garbage = program.getListing().getInstructionAt(addr(caller + 3));
		assertNotNull("precondition: stock disassembly left a garbage instruction at the table",
			garbage);

		InlineJumpTableDispatchAnalyzer analyzer = new InlineJumpTableDispatchAnalyzer();
		assertTrue(analyzer.canAnalyze(program));
		inTx(program, "analyze", () -> {
			analyzer.added(program, new AddressSet(addr(caller), addr(caller + 2)),
				TaskMonitor.DUMMY, new MessageLog());
		});

		Function dispatcher = program.getFunctionManager().getFunctionAt(addr(dispatch));
		assertNotNull("dispatcher function must exist after analysis", dispatcher);
		assertFalse("dispatcher stays returning: its target returns to the caller's caller " +
			"(grm-0fzb)", dispatcher.hasNoReturn());

		jsr = program.getListing().getInstructionAt(addr(caller));
		assertNull("JSR must no longer fall through into the table", jsr.getFallThrough());

		assertNull("the garbage instruction at the table must be gone",
			program.getListing().getInstructionAt(addr(caller + 3)));

		for (int i = 0; i < 3; i++) {
			Address entryAddr = addr(caller + 3 + 2L * i);
			Data data = program.getListing().getDataAt(entryAddr);
			assertNotNull("table entry " + i + " must be data", data);
			assertTrue("table entry " + i + " must be a pointer", data.isPointer());
			Pointer ptrType = (Pointer) data.getDataType();
			assertEquals(2, ptrType.getLength());
		}

		assertNotNull("target0 must be disassembled",
			program.getListing().getInstructionAt(addr(target0)));
		assertNotNull("target1 must be disassembled",
			program.getListing().getInstructionAt(addr(target1)));
		assertNotNull("target2 must be disassembled",
			program.getListing().getInstructionAt(addr(target2)));
	}

	/**
	/**
	 * grm-gipk.5 (cv3 a374 {@code BEQ $a384}): DecidedBranch clears a dead fall-through BEFORE the
	 * table that restores its owner runs. The restored code then branches into the cleared region;
	 * that branch target must come back too, not stay an undecoded target of a live flow reference.
	 * The restored code also falls through (NOPs) into the existing 9110, so the disassembler decodes
	 * on through 9114 as part of that run and drops the whole trailing block when it overlaps the
	 * existing code -- the BEQ target is then silently skipped as "already disassembled".
	 * <pre>
	 *   9110 LDA #$94 / 9112 BNE $9122     ; decided: 9114 is the dead fall-through, cleared
	 *   9114 LDA #$95 / 9116 RTS           ; reached only by the BEQ below
	 *   9100 LDA $054e / 9103 BEQ $9114    ; table entry 0 -- not decoded when the clear runs
	 * </pre>
	 */
	@Test
	public void tableRestoreFollowsBranchIntoRegionDecidedBranchCleared() throws Exception {
		builder = newBuilder("Test", LANG);
		uninitializedRam(builder, ".zp", "0x0", 0x100);
		builder.createMemory("PRG_HI", "0xc000", 0x4000); // fixed bank
		builder.createMemory("W8000_HOME", "0x8000", 0x4000);
		var overlay = builder.createOverlayMemory("W8000_B22", "0x8000", 0x4000);
		ProgramDB program = builder.getProgram();
		var space = overlay.getStart().getAddressSpace();

		long dispatch = 0xc000;
		builder.setBytes(String.format("0x%x", dispatch),
			"0a a8 68 85 04 68 85 05 c8 b1 04 85 06 c8 b1 04 85 07 6c 06 00", false);
		builder.setBytes("W8000_B22::9000", "20 00 c0 00 91 00 92 00 93", false);
		builder.setBytes("W8000_B22::9100", "ad 4e 05 f0 0f ea ea ea ea ea ea ea ea ea ea ea", false);
		builder.setBytes("W8000_B22::9110", "a9 94 d0 0e a9 95 60", false);
		builder.setBytes("W8000_B22::9122", "60", false);
		builder.setBytes("W8000_B22::9200", "ea 60", false);
		builder.setBytes("W8000_B22::9300", "ea 60", false);

		builder.disassemble(String.format("0x%x", dispatch), 20, true);
		builder.disassemble("W8000_B22::9000", 4, true);
		builder.disassemble("W8000_B22::9110", 7, true);
		Address a9114 = space.getAddress(0x9114);
		Address a9100 = space.getAddress(0x9100);
		Address a9103 = space.getAddress(0x9103);
		assertNotNull("control: dead fall-through decoded before the clear",
			program.getListing().getInstructionAt(a9114));

		inTx(program, "decided", () -> {
			new DecidedBranchAnalyzer().added(program,
				program.getMemory().getLoadedAndInitializedAddressSet(), TaskMonitor.DUMMY,
				new MessageLog());
		});
		assertNull("control: DecidedBranch cleared the dead fall-through",
			program.getListing().getInstructionAt(a9114));
		assertNull("control: table owner not decoded yet",
			program.getListing().getInstructionAt(a9100));

		InlineJumpTableDispatchAnalyzer analyzer = new InlineJumpTableDispatchAnalyzer();
		inTx(program, "table", () -> {
			analyzer.added(program,
				new AddressSet(space.getAddress(0x9000), space.getAddress(0x9002)),
				TaskMonitor.DUMMY, new MessageLog());
		});

		assertNotNull("table entry restored", program.getListing().getInstructionAt(a9100));
		Instruction beq = program.getListing().getInstructionAt(a9103);
		assertNotNull(beq);
		assertTrue("control: the restored BEQ holds a flow reference to 9114",
			java.util.Arrays.asList(beq.getFlows()).contains(a9114));
		assertNotNull("the BEQ's target must be decoded, not left undecoded",
			program.getListing().getInstructionAt(a9114));
	}
}
