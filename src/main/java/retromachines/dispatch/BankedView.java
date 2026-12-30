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

import java.util.Arrays;
import java.util.function.IntUnaryOperator;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;

import retromachines.banking.BankContext;
import retromachines.banking.BankState;
import retromachines.descriptor.IoMap;

/**
 * Which loaded byte the processor sees at each address, while code is run on a concrete CPU (beads
 * grm-m36q.11 and grm-m36q.4). A bank is known when the descriptor says that it never changes,
 * when the run has switched it in, or when code that is known to be mapped lies in it.
 */
final class BankedView {

	private static final int PAGES = 0x100;

	private final Program program;
	private final BankContext banks;
	/** Where each page is, under the banks of the moment; found when first used. */
	private final Address[] pages = new Address[PAGES];
	private final boolean[] looked = new boolean[PAGES];
	private Address[] mapped = {};
	private BankState state;
	/** The first of the two registers of a multiplier, or -1. */
	private final int multiplier;

	/**
	 * Creates a view.
	 *
	 * @param program the program
	 * @param banks its banks, or null when it has none
	 */
	BankedView(Program program, BankContext banks) {
		this.program = program;
		this.banks = banks;
		multiplier = IoMap.of(program).multiplier();
	}

	/** {@return whether a multiplier takes a factor at {@code addr}, and gives a product byte} */
	boolean isMultiplier(int addr) {
		return multiplier >= 0 && (addr == multiplier || addr == multiplier + 1);
	}

	/**
	 * The byte of the product that is read at {@code addr}.
	 *
	 * @param addr one of the two registers
	 * @param written tells what was last written to a register
	 * @return the byte
	 */
	int product(int addr, IntUnaryOperator written) {
		int product = written.applyAsInt(multiplier) * written.applyAsInt(multiplier + 1);
		return addr == multiplier ? product & 0xff : product >> 8;
	}

	/**
	 * Goes back to the banks that never change.
	 *
	 * @param known addresses in banks that are mapped as well
	 */
	void reset(Address... known) {
		mapped = known;
		state = banks == null ? null : banks.fixedState();
		Arrays.fill(looked, false);
	}

	/** {@return the banks of the moment} */
	BankState state() {
		return state;
	}

	/** {@return whether writing {@code value} at {@code offset} switches a bank; it then has} */
	boolean switchedBy(int offset, int value) {
		BankState after = banks == null ? null : banks.afterWrite(state, offset, value);
		if (after == null) {
			return false;
		}
		state = after;
		Arrays.fill(looked, false);
		return true;
	}

	/** {@return the byte the processor sees at {@code offset}, or null if its bank is not known} */
	Address locate(int offset) {
		int page = offset >> 8;
		if (!looked[page]) {
			looked[page] = true;
			pages[page] = find(page << 8);
		}
		return pages[page] == null ? null : pages[page].add(offset & 0xff);
	}

	private Address find(int offset) {
		Address base = program.getAddressFactory().getDefaultAddressSpace().getAddress(offset);
		Address banked = banks == null ? null : banks.resolveUnder(state, base);
		if (banked != null) {
			return banked;
		}
		for (Address known : mapped) {
			Address at = StreamWalker.in(known.getAddressSpace(), offset);
			MemoryBlock block = program.getMemory().getBlock(known);
			if (at != null && block != null && block.contains(at)) {
				return at;
			}
		}
		MemoryBlock block = program.getMemory().getBlock(base);
		return block == null || SplitDispatchTableAnalyzer.isBanked(program, block) ? null : base;
	}
}
