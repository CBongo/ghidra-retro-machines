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
		assertEquals(Set.of(new PartialInterpreter6502.FarCallHit(MECH_PC, 5, 0x8001)), out.hits());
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
}
