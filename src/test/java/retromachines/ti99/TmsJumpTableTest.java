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
package retromachines.ti99;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

import org.junit.Test;

/** {@link TmsJumpTable} (bead grm-1.12.37) on the forms seen in cartridges. Pure logic. */
public class TmsJumpTableTest {

	private final Map<Integer, Integer> words = new HashMap<>();
	private final TreeMap<Integer, Integer> code = new TreeMap<>();

	private final TmsJumpTable.View view = new TmsJumpTable.View() {
		@Override
		public int word(int address) {
			return address >= 0x6000 && address < 0x8000 && (address & 1) == 0 ? words.getOrDefault(address, 0x04C1)
					: -1;
		}

		@Override
		public int before(int address) {
			Integer at = code.lowerKey(address);
			return at == null || code.get(at) != address ? -1 : at;
		}

		@Override
		public boolean isCode(int address) {
			Integer at = code.floorKey(address);
			return at != null && address < code.get(at);
		}

		@Override
		public boolean isStart(int address) {
			return TmsJumpTable.starts(this::word).contains(address);
		}
	};

	private void put(int at, int... values) {
		for (int i = 0; i < values.length; i++) {
			words.put(at + 2 * i, values[i]);
		}
	}

	/** Puts instructions at {@code at} and reads the table of the last one. */
	private TmsJumpTable read(int at, int... values) {
		put(at, values);
		int last = at;
		for (int a = at; a < at + 2 * values.length;) {
			int length = TmsCode.at(view::word, a).length();
			code.put(a, a + length);
			last = a;
			a += length;
		}
		return TmsJumpTable.at(view, last);
	}

	/** Parsec: SRL R4,1 / MOV @>6300(R4),R4 / B *R4. The word after the table is odd. */
	@Test
	public void addresses() {
		put(0x6300, 0x6A16, 0x6A36, 0x69C8, 0x6A36, 0x701D);
		assertEquals(new TmsJumpTable(0x6300, 4, List.of(0x6A16, 0x6A36, 0x69C8)),
			read(0x6100, 0x0914, 0xC124, 0x6300, 0x0454));
	}

	/** Burgertime: the table ends at the code that it leads to. */
	@Test
	public void endsAtItsLowestTarget() {
		put(0x6300, 0x6306, 0x6306, 0x6320, 0x6400);
		assertEquals(3, read(0x6100, 0xC062, 0x6300, 0x0451).words());
	}

	/** Pole Position: the address is odd, because the index is. */
	@Test
	public void anOddAddress() {
		put(0x6300, 0x6400, 0x6402, 0x6404, 0x2F2D);
		assertEquals(new TmsJumpTable(0x6302, 2, List.of(0x6402, 0x6404)), read(0x6100, 0xC2AA, 0x6301, 0x045A));
	}

	/** Mancala: the next table follows, and a 0 is tested for. */
	@Test
	public void endsWhereAnotherBegins() {
		put(0x6300, 0x6400, 0, 0x6402, 0x6404, 0x6406, 0x6408);
		put(0x6200, 0xC069, 0x6306, 0x0451);
		assertEquals(new TmsJumpTable(0x6300, 3, List.of(0x6400, 0x6402)),
			read(0x6100, 0xC069, 0x6300, 0x1301, 0x0451));
	}

	/** Jungle Hunt: CI R4,6 / JH. */
	@Test
	public void aLimit() {
		put(0x6300, 0x6400, 0x6402, 0x6404, 0x6406, 0x6408);
		assertEquals(4, read(0x6100, 0x0284, 6, 0x1B03, 0xC124, 0x6300, 0x0454).words());
	}

	/** Q*bert: AI R3,>6300 / MOV *R3,R3. Chicken Coop: LI R10,>6300 / A R9,R10 / MOV *R10+,R10. */
	@Test
	public void theAddressIsAdded() {
		put(0x6300, 0x6400, 0x6402, 1);
		assertEquals(2, read(0x6100, 0x0223, 0x6300, 0xC0D3, 0x0453).words());
		assertEquals(2, read(0x6200, 0x020A, 0x6300, 0xA289, 0xC2BA, 0x045A).words());
	}

	/** Ant Eater: pairs of a character and an offset, up to a 0. LI R1 / MOV *R1+,R2 / JEQ / CB / JNE / ANDI / AI / B. */
	@Test
	public void offsetsFromAList() {
		put(0x6300, 0xFF38, 0x5002, 0x0614, 0, 0x0F0C);
		assertEquals(new TmsJumpTable(0x6300, 4, List.of(0x6638, 0x6602, 0x6614)),
			read(0x6100, 0x0201, 0x6300, 0xC0B1, 0x1319, 0x90A0, 0x8375, 0x16FB, 0x0242, 0x00FF, 0x0222, 0x6600,
				0x0452));
	}

	/** Frogger: pairs of a routine and its data. LI R4 / MOV *R4+,R8 / JEQ / MOV *R4+,R10 / LI R11 / B *R8. */
	@Test
	public void pairsFromAList() {
		put(0x6300, 0x6456, 0x65B0, 0x644C, 0x658C, 0x6460, 0x657A, 0x6456, 0x65CA, 0, 0x0060);
		assertEquals(new TmsJumpTable(0x6300, 9, 2, List.of(0x6456, 0x644C, 0x6460)),
			read(0x6100, 0x0204, 0x6300, 0xC234, 0x1350, 0xC2B4, 0x020B, 0x6150, 0x0458));
	}

	/** Extended BASIC: the same in a loop with a count; the negative offsets go elsewhere. */
	@Test
	public void offsetsFromALoop() {
		put(0x6300, 0x2002, 0x2180, 0x2210, 0x2304);
		int[] loop = { 0xC0E6, 0x6300, 0x9203, 0x1306, 0x1B01, 0x05C6, 0x0286, 6, 0x16F7, 0x1001, // to JMP
			0x0A83, 0x1102, 0x06C3, 0x0463, 0x6600 };
		assertEquals(new TmsJumpTable(0x6300, 3, List.of(0x6602, 0x6610)), read(0x6100, loop));
	}

	/** Face Maker: B @>6300(R5) into B @x / B @y. Burgertime: into JMPs. */
	@Test
	public void rowsOfJumps() {
		put(0x6300, 0x0460, 0x6400, 0x0460, 0x6410, 0x06A0, 0x6420);
		assertEquals(new TmsJumpTable(-1, 0, List.of(0x6300, 0x6304)), read(0x6100, 0xA145, 0x0465, 0x6300));
		put(0x6320, 0x1003, 0x1004, 0x1005, 0x0285);
		assertEquals(3, read(0x6200, 0x0A15, 0x0465, 0x6320).targets().size());
	}

	/** Ms. Pac-Man: MOVB *R8,R6 / JLT / SRL R6,5 / AI R6,>6300 / B *R6, into pieces of 8 bytes. */
	@Test
	public void piecesOfCode() {
		put(0x6300, 0x06A0, 0x6024, 0x6052, 0, 0x06A0, 0x6024, 0x605A, 0, 0xCF81, 0xCF82, 0x06A0, 0x7814, 0x04C1);
		assertEquals(new TmsJumpTable(-1, 0, List.of(0x6300, 0x6308, 0x6310)),
			read(0x6100, 0xD198, 0x1104, 0x0956, 0x0226, 0x6300, 0x0456));
		assertNull(read(0x6140, 0xC198, 0x1104, 0x0956, 0x0226, 0x6300, 0x0456)); // a word, not a byte
		assertNull(read(0x6180, 0xD198, 0x1104, 0x0956, 0x0226, 0x6310, 0x0456)); // no B or BL there
	}

	@Test
	public void noTable() {
		assertNull(read(0x6100, 0xC2CA, 0x045B)); // a return
		assertNull(read(0x6110, 0xC2A0, 0x8300, 0x045A)); // a word that is always the same
		put(0x6300, 0x6400, 0x6402);
		assertNull(read(0x6120, 0xC124, 0x6300, 0x06A0, 0x7000, 0x0454)); // a call may change R4
		assertNull(read(0x6140, 0xC124, 0x6300, 0xA105, 0x0454)); // R5 is not known
	}
}
