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

import java.util.ArrayList;
import java.util.List;
import java.util.function.IntPredicate;
import java.util.function.IntUnaryOperator;

/**
 * A jump table that is indexed downwards from its last entry (bead grm-1.12.26). Pure logic.
 * <p>
 * Extended BASIC runs a statement by its token, &gt;80 and up:
 * {@code AI R7,>FEAC / JGT x / MOV @>69FC(R7),R7 / JLT y / B *R7}. The index is not above 0, so the
 * table ends at &gt;69FC. That the token is &gt;80 or more is known only from the status that a called
 * routine leaves, so the decompiler takes the table to begin at token 0, in the code before it.
 *
 * @param start the address of the first entry
 * @param entries the entries in order
 * @param negative an entry with the top bit set is not jumped to, because of the {@code JLT}
 */
record TmsNegativeTable(int start, List<Integer> entries, boolean negative) {

	private static final int AI = 0x0220;
	private static final int JLT = 0x1100;
	private static final int JGT = 0x1500;

	/**
	 * Reads the table of the {@code B *Rn} at {@code jump}.
	 *
	 * @param memory gives the word at an even address, or a negative number where there is none
	 * @param code whether an address is in an instruction that is known
	 * @param target whether an address can be jumped to
	 * @return null when the code before the jump has another form, or the table has less than two entries
	 */
	static TmsNegativeTable at(IntUnaryOperator memory, int jump, IntPredicate code, IntPredicate target) {
		int op = memory.applyAsInt(jump);
		if (op < 0 || (op & 0xFFF0) != 0x0450 || (op & 15) == 0) {
			return null;
		}
		int n = op & 15;
		boolean negative = (memory.applyAsInt(jump - 2) & 0xFF00) == JLT;
		int load = jump - (negative ? 6 : 4);
		if (memory.applyAsInt(load) != (0xC020 | n << 6 | n) || // MOV @base(Rn),Rn
			(memory.applyAsInt(load - 2) & 0xFF00) != JGT || memory.applyAsInt(load - 6) != (AI | n)) {
			return null;
		}
		int lowest = memory.applyAsInt(load - 4); // the index for the lowest value, 0, before the AI
		int base = memory.applyAsInt(load + 2);
		if (lowest < 0x8000 || (lowest & 1) != 0 || base < 0 || (base & 1) != 0) {
			return null;
		}
		List<Integer> entries = new ArrayList<>();
		int at = base;
		for (; at >= base - (0x10000 - lowest); at -= 2) {
			int entry = memory.applyAsInt(at);
			boolean special = negative && entry >= 0x8000;
			if (entry < 0 || code.test(at) || (!special && ((entry & 1) != 0 || !target.test(entry)))) {
				break;
			}
			entries.add(0, entry);
		}
		return entries.size() < 2 ? null : new TmsNegativeTable(at + 2, List.copyOf(entries), negative);
	}

	/** Whether {@code entry} is an address that the jump goes to. */
	boolean isTarget(int entry) {
		return !negative || entry < 0x8000;
	}
}
