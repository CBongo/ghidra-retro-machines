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
import static org.junit.Assert.assertTrue;

import java.util.HashMap;
import java.util.Map;
import java.util.Set;
import java.util.function.IntPredicate;
import java.util.function.IntUnaryOperator;

import org.junit.Test;

/**
 * Pure tests of {@link PartialInterpreter6502#runInlineThunk} (bead grm-m95.1) on a SYNTHETIC
 * copy of dbz2's inline-argument far-call thunk: the return address is popped, the bank and target
 * are read through it, the bank is stored to the ROM window (a mechanism write) and a
 * {@code JMP (P)} dereferences the target.
 */
public class PartialInterpreter6502InlineThunkTest {

	private static final int THUNK = 0xd000;
	private static final int MECH_PC = 0xd030;

	private final Map<Integer, Integer> image = new HashMap<>();

	private void put(int at, int... bytes) {
		for (int i = 0; i < bytes.length; i++) {
			image.put(at + i, bytes[i] & 0xff);
		}
	}

	private IntUnaryOperator rom() {
		return a -> image.getOrDefault(a & 0xffff, -1);
	}

	private void thunk() {
		put(THUNK, 0x68, 0x85, 0x19, 0x68, 0x85, 0x1a, // PLA STA $19 PLA STA $1a
			0xa0, 0x01, 0xb1, 0x19, 0x85, 0x18, // LDY #1 / LDA ($19),Y / STA $18
			0xc8, 0xb1, 0x19, 0x85, 0x1b, // INY / LDA ($19),Y / STA $1b
			0xc8, 0xb1, 0x19, 0x85, 0x1c, // INY / LDA ($19),Y / STA $1c
			0xa5, 0x18, 0x20, 0x30, 0xd0, // LDA $18 / JSR mech
			0x20, 0x40, 0xd0, 0x60); // JSR jump / RTS
		put(MECH_PC, 0x8d, 0x08, 0x80, 0x60); // STA $8008 / RTS
		put(0x00d040, 0x6c, 0x1b, 0x00); // JMP ($001b)
	}

	@Test
	public void readsBankAndTargetFromTheCallSitesInlineBytes() {
		thunk();
		put(0xc833, 0x05, 0x01, 0x80); // call site c830: JSR thunk / .byte 5 / .word $8001
		PartialInterpreter6502.FarCallOutcome out = PartialInterpreter6502.runInlineThunk(rom(),
			THUNK, 0xc832, pc -> pc == MECH_PC);
		assertFalse(out.declined());
		assertEquals(Set.of(new PartialInterpreter6502.FarCallHit(MECH_PC, 5, 0x8001, 0xd040)), out.hits());
	}

	@Test
	public void eachCallSiteGetsItsOwnAnswer() {
		thunk();
		put(0xc833, 0x05, 0x01, 0x80, 0x20, 0xd0, 0x00, 0x06, 0x04, 0x80);
		var a = PartialInterpreter6502.runInlineThunk(rom(), THUNK, 0xc832, pc -> pc == MECH_PC);
		var b = PartialInterpreter6502.runInlineThunk(rom(), THUNK, 0xc838, pc -> pc == MECH_PC);
		assertEquals(0x8001, a.hits().iterator().next().target());
		assertEquals(6, b.hits().iterator().next().mechValue());
		assertEquals(0x8004, b.hits().iterator().next().target());
	}

	@Test
	public void aStoreTheModelDoesNotCallAMechanismWriteAbandonsThePath() {
		thunk();
		put(0xc833, 0x05, 0x01, 0x80);
		var out = PartialInterpreter6502.runInlineThunk(rom(), THUNK, 0xc832, pc -> false);
		assertTrue(out.hits().isEmpty());
		assertFalse(out.declined());
	}

	@Test
	public void unknownInlineBytesRecordNothing() {
		thunk(); // the inline bytes are not in the image: reads are unknown
		var out = PartialInterpreter6502.runInlineThunk(rom(), THUNK, 0xc832, pc -> pc == MECH_PC);
		assertTrue(out.hits().isEmpty());
	}

	// ---- the zero-page-parameter shape (bead grm-m95.3) ----------------------------------------

	private static final int ZP_THUNK = 0xd100;
	private static final int ZP_MECH = 0xd130;

	/** {@code JSR mech / LDY $58 / LDA $8001,Y / STA $5A / LDA $8002,Y / STA $5B / JMP ($005A)};
	 *  mech is {@code LDA $59 / STA $8008 / RTS}. */
	private void zpThunk() {
		put(ZP_THUNK, 0x20, 0x30, 0xd1, 0xa4, 0x58, 0xb9, 0x01, 0x80, 0x85, 0x5a, 0xb9, 0x02, 0x80,
			0x85, 0x5b, 0x6c, 0x5a, 0x00);
		put(ZP_MECH, 0xa5, 0x59, 0x8d, 0x08, 0x80, 0x60);
		put(0x8001, 0x11, 0x80, 0x22, 0x80, 0x33, 0x80); // the home view's table: must not be read
	}

	private IntPredicate zpMech() {
		return pc -> pc == ZP_MECH + 2;
	}

	/** Bank 5 only: its word at $8003 (offset 2) is $9100. */
	private PartialInterpreter6502.BankedRom bank5() {
		return (mechPc, mechValue, addr) -> {
			if (addr >= 0x8000 && addr < 0xc000) {
				int[] tab = { 0x00, 0x00, 0x00, 0x91 }; // $8001.. : the word at $8003 is 00 91
				int off = addr - 0x8001;
				return mechValue == 5 && off >= 0 && off < tab.length ? tab[off] : -1;
			}
			return rom().applyAsInt(addr);
		};
	}

	@Test
	public void bankedReadsSeeTheSwitchedBankNotTheHomeView() {
		zpThunk();
		// caller: LDA #2 / STA $58 / LDA #5 / STA $59 / JSR thunk
		put(0xc800, 0xa9, 0x02, 0x85, 0x58, 0xa9, 0x05, 0x85, 0x59, 0x20, 0x00, 0xd1);
		var out = PartialInterpreter6502.runFarCallFrom(rom(), bank5(), 0xc800, 0xc80b, zpMech(), null,
			PartialInterpreter6502.MAX_STATES);
		assertFalse(out.declined());
		// table words at $8003/$8004 of bank 5 = 00 91 -> $9100; the home view would give $8022
		var hit = new PartialInterpreter6502.FarCallHit(ZP_MECH + 2, 5, 0x9100, ZP_THUNK + 15);
		assertEquals(Set.of(hit), out.hits());
		assertEquals(Set.of(hit), out.readAfterMech());
		assertTrue(out.indirectAfterMech());
		assertTrue(out.bankedWordRead());
		assertFalse(out.unknownBank());
		// without the bank-aware reader the same run reads the home view
		var plain = PartialInterpreter6502.runFarCallFrom(rom(), null, 0xc800, 0xc80b, zpMech(), null,
			PartialInterpreter6502.MAX_STATES);
		assertEquals(0x8022, plain.hits().iterator().next().target());
	}

	@Test
	public void theGateSeesAMechanismWriteThenAnIndirectJumpWithEverythingUnknown() {
		zpThunk();
		var out = PartialInterpreter6502.runFarCallFrom(rom(), null, ZP_THUNK, -1, zpMech(), null, 2000);
		assertFalse(out.declined());
		assertTrue(out.hits().isEmpty());
		assertTrue(out.indirectAfterMech());
		assertTrue(out.bankedWordRead());
		assertTrue(out.unknownBank());
	}

	@Test
	public void aPreambleThatLeavesTheBankUnknownRecordsAnUnknownBank() {
		zpThunk();
		// a run that starts after the STA $59 (a label between it and the JSR): nothing is seeded
		put(0xc800, 0xa9, 0x02, 0x85, 0x58, 0xa9, 0x05, 0x85, 0x59, 0x20, 0x00, 0xd1);
		var out = PartialInterpreter6502.runFarCallFrom(rom(), bank5(), 0xc808, 0xc80b, zpMech(), null,
			PartialInterpreter6502.MAX_STATES);
		assertTrue(out.hits().isEmpty());
		assertTrue(out.unknownBank());
	}

	@Test
	public void aTableReadInTheFixedBankIsNotAReadOfTheNewBank() {
		zpThunk();
		// the window is $8000-$bfff only: a thunk that read its table at $c51f would not count
		put(0xd200, 0xa4, 0x58, 0xb9, 0x1f, 0xc5, 0x85, 0x5a, 0x6c, 0x5a, 0x00); // LDY / LDA $c51f,Y ...
		put(ZP_MECH, 0xa5, 0x59, 0x8d, 0x08, 0x80, 0x4c, 0x00, 0xd2);
		var out = PartialInterpreter6502.runFarCallFrom(rom(), null, ZP_MECH, -1, zpMech(),
			a -> a >= 0x8000 && a < 0xc000, 2000);
		assertTrue(out.indirectAfterMech());
		assertFalse(out.bankedWordRead());
	}
}
