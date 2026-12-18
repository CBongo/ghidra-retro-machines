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
package retromachines.banking;


import retromachines.dataflow.BitKnowledge;
/**
 * Per-bit knowledge of a board's bank state: bit {@code b} of {@code bits} is meaningful
 * iff bit {@code b} of {@code knownMask} is set. Only bits within the descriptor's state
 * mask are ever tracked (every {@code BankState} in the engine is constructed already
 * reduced to that mask). {@code knownMask == 0} is the bottom of the lattice ("nothing
 * known"); the dataflow merge at control-flow joins ({@link #merge}) only ever shrinks
 * {@code knownMask}, so the worklist fixpoint terminates.
 * <p>
 * This is the value+mask model of Ghidra's {@code RegisterValue}, reimplemented on ints.
 * Binding it to a real context register (so {@code ProgramContext} carries it natively)
 * needs an <em>application-layer</em> bank-state register to exist. The bundled 6510
 * language (grm-bk6) deliberately does <em>not</em> declare one: it is system-neutral and
 * models only the on-die {@code PORT} register, since the port bits' banking meaning is
 * C64 board wiring, not CPU architecture. So that channel awaits a per-system pspec alias
 * or the RFC #9349 resolution hook; until then the engine stamps a context register only
 * when the program's language actually declares one (today: none).
	 *
	 * @param knownMask bits whose values are known
	 * @param bits the known bit values; bits outside {@code knownMask} are insignificant
 */
public record BankState(int knownMask, int bits) implements BitKnowledge {

	private static final BankState BOTTOM = new BankState(0, 0);

	/**
	 * Returns the bottom element of the bank-state lattice.
	 *
	 * @return the state in which no bank bit is known
	 */
	public static BankState unknown() {
		return BOTTOM;
	}

	/**
	 * Constructs a state whose tracked bits are all known.
	 *
	 * @param mask the bits tracked by the result
	 * @param value the values of those bits
	 * @return a state in which every bit in {@code mask} is known
	 */
	public static BankState fullyKnown(int mask, int value) {
		return new BankState(mask, value & mask);
	}

	/**
	 * Joins two states at a control-flow merge point: a bit is known in the result only
	 * if it is known -- and agrees -- in both inputs. Monotone ({@code knownMask} only
	 * ever shrinks as more predecessors are merged in).
	 *
	 * @param a one incoming state
	 * @param b the other incoming state
	 * @return the greatest state whose known bits agree in both inputs
	 */
	public static BankState merge(BankState a, BankState b) {
		int agree = ~(a.bits() ^ b.bits());
		int knownMask = a.knownMask() & b.knownMask() & agree;
		int bits = a.bits() & knownMask;
		return new BankState(knownMask, bits);
	}

	/**
	 * This state restricted to {@code mask}, and NOT shifted: it stays in BOARD coordinates,
	 * with every bit outside {@code mask} unknown (bead grm-ze06.3). The engine uses it for a
	 * helper call's annotation state, which echoes the in-state only within the helper's own
	 * bits (see {@code CallSwitch}). It needs no lsb -- contrast
	 * {@link MechanismPlacement#toLocal}, which also shifts down to bit 0 -- so it is safe on a
	 * composed helper model whose union mask has no single placement (grm-wiwv; it briefly
	 * lived on {@code MechanismPlacement} as {@code window}, which forced exactly that).
	 *
	 * @param mask the board bits to keep
	 * @return the restricted state
	 */
	public BankState restrictedTo(int mask) {
		return new BankState(knownMask & mask, bits & mask);
	}

	/**
	 * The effective bank state used for reference retargeting and switch comments: bits
	 * known here keep their tracked value; any bit left unknown is assumed to hold its
	 * {@code banking.initial_state} value. Degrades gracefully -- a fully known state is
	 * unaffected, and a wholly unknown state falls back entirely to the initial state.
	 *
	 * @param initialState the descriptor's fallback state for unknown bits
	 * @param mask the board-state bits to include
	 * @return the effective state restricted to {@code mask}
	 */
	public int effective(int initialState, int mask) {
		return (bits & knownMask) | (initialState & ~knownMask & mask);
	}
}
