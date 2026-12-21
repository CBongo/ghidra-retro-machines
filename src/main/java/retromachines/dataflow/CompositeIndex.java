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

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;

import retromachines.flow.MosOperands;

/**
 * A COMPOSITE table index: the index register of an absolute-indexed load was built, in straight
 * line code, as {@code (cellA << k) | low} -- Dragon Power's helper
 * ({@code LDA $F2 / ASL / ASL / ORA $F9 / TAY / LDA $FFCC,Y}) is the worked case, with
 * {@code cellA = $F2}, {@code k = 2} and {@code low = $F9} (bead grm-m95.7).
 * <p>
 * This is the shape recognizer only; whether the table BEHIND such an index is an identity over
 * the mechanism's field is the strategy's question
 * ({@link StoredValueScanner.Hooks#compositeIdentityTable}), and what bounds {@code low} is
 * {@link Parts#lowBounded}. The recognizer is deliberately narrow: it matches one exact
 * straight-line sequence, walked backward from the load along the scanner's own
 * {@link StoredValueScanner#pathPredecessor} (so it stops at a join or a block start exactly as
 * every other backward walk does), and declines anything else:
 * <pre>
 *   LD A,cellA            ; plain non-indexed load of one RAM cell
 *   ASL A  (k times, k &gt;= 1)
 *   ORA low               ; optional; an immediate or a plain cell, and only AFTER the shifts
 *   TAX / TAY             ; the index register the load uses (or none: the load indexes A's own copy)
 *   LDA base,idx
 * </pre>
 * The {@code ORA} must come AFTER the shifts: {@code (A | low) << k} is a different index and is
 * not what the table check proves anything about.
 */
final class CompositeIndex {

	private static final int MAX_STEPS = 12;

	private CompositeIndex() {
	}

	/**
	 * What {@link #parse} found.
	 *
	 * @param highLoad       the {@code LDA cellA} instruction
	 * @param afterHighLoad  the instruction right after it (the one whose input A is the cell's
	 *                       value -- what a scan of "A before it" resolves)
	 * @param highCell       {@code cellA}
	 * @param shiftBits      {@code k}
	 * @param lowImmediate   the {@code ORA #imm} operand, or {@code null}
	 * @param lowCell        the {@code ORA cell} operand, or {@code null}
	 */
	record Parts(Instruction highLoad, Instruction afterHighLoad, Address highCell, int shiftBits,
			Integer lowImmediate, Address lowCell) {

		/**
		 * Whether {@code low} is PROVEN to fit in {@code k} bits, so it cannot leak into the high
		 * part of the index: no {@code ORA} at all, an immediate below {@code 2^k}, or a cell
		 * whose bits {@code k..7} are fixed zero ({@link ShadowBits}: every store in the image
		 * writes a value with those bits clear). A bare unproven cell is NOT bounded, however
		 * plausible its use looks -- {@code ShadowBits} is the only proof this accepts.
		 */
		boolean lowBounded(Program program, StoredValueScanner.Hooks hooks) {
			int limit = 1 << shiftBits;
			if (lowImmediate != null) {
				return lowImmediate >= 0 && lowImmediate < limit;
			}
			if (lowCell == null) {
				return true;
			}
			PartialByte fixed = ShadowBits.fixedBitsFor(program, lowCell, hooks);
			if (fixed == null) {
				return false;
			}
			int high = PartialByte.BYTE_MASK & ~(limit - 1);
			return (fixed.knownMask() & high) == high && (fixed.bits() & high) == 0;
		}
	}

	/**
	 * Recognizes the composite index feeding {@code load} (an absolute-indexed load through
	 * {@code idxReg}, {@code 'X'} or {@code 'Y'}), or returns {@code null}.
	 */
	static Parts parse(Program program, Instruction load, char idxReg, RegisterEnv env) {
		Listing listing = program.getListing();
		char tracking = idxReg;
		int shifts = 0;
		Integer lowImm = null;
		Address lowCell = null;
		boolean sawLow = false;
		Instruction cur = load;
		for (int i = 0; i < MAX_STEPS; i++) {
			Instruction prev = StoredValueScanner.pathPredecessor(program, listing, cur, env);
			if (prev == null) {
				return null;
			}
			if (tracking != 'A') {
				// The only instruction accepted between the load and the accumulator is the
				// transfer that fills the index register from it.
				if (!Character.valueOf('A').equals(MosOperands.transferSource(prev, tracking))) {
					return null;
				}
				tracking = 'A';
			}
			else if (MosOperands.isOrOnAccumulator(prev)) {
				if (sawLow || shifts != 0) {
					return null; // one ORA, and only after every shift
				}
				sawLow = true;
				if (MosOperands.isImmediate(prev)) {
					lowImm = MosOperands.immediateOperandValue(prev);
					if (lowImm == null) {
						return null;
					}
				}
				else {
					lowCell = MosOperands.plainAbsoluteTarget(prev);
					if (lowCell == null) {
						return null;
					}
				}
			}
			else if (MosOperands.isAslAccumulator(prev)) {
				shifts++;
			}
			else if (MosOperands.loadsInto(prev, 'A') && !MosOperands.isImmediate(prev)) {
				Address cell = MosOperands.plainAbsoluteTarget(prev);
				if (cell == null || shifts == 0) {
					return null;
				}
				return new Parts(prev, cur, cell, shifts, lowImm, lowCell);
			}
			else {
				return null;
			}
			cur = prev;
		}
		return null;
	}
}
