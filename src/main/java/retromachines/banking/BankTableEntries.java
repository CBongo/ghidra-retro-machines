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

import java.util.ArrayList;
import java.util.List;

import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressOverflowException;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Reference;

import retromachines.dataflow.LoopIdioms;
import retromachines.dataflow.RegisterEnv;
import retromachines.dataflow.StoredValueScanner;

/**
 * The entries of a short ROM table that a bank argument is read from with an unknown index (bead
 * grm-ntid). TMNT's {@code dd23} is the shape: {@code LDY $5C / LDA $DD89,Y / JSR $CEA7}, where
 * {@code $DD89} holds {@code 04 03} and {@code $DD8B} is the next routine.
 * <p>
 * Nothing in the image states a table's length, so this accepts only a table whose end is visible:
 * <ul>
 * <li>its bytes run up to an instruction that something flows to, with no other instruction before
 * it. A table of {@code n} bytes followed by code cannot be read past the {@code n}th without
 * taking an opcode for a bank;
 * <li>it has 2 to {@code maxEntries} bytes, and nothing refers to a byte after the first (a second
 * table packed behind this one would be referred to);
 * <li>its bytes are the ones the CPU sees: in ROM, and in the loading instruction's own block or
 * outside every switchable window.
 * </ul>
 * The caller must still check that each entry is a bank.
 *
 * @param load the address of the indexed load
 * @param values the table's bytes, in order
 */
record BankTableEntries(Address load, List<Integer> values) {

	/**
	 * The table read by the nearest absolute-indexed ROM load before {@code call} in its straight-line
	 * code, or {@code null}. Whether that load supplies the argument is for the caller to establish.
	 */
	static BankTableEntries feeding(Program program, Instruction call, int maxSteps,
			int maxEntries) {
		Listing listing = program.getListing();
		Instruction cur = call;
		for (int i = 0; i < maxSteps; i++) {
			cur = StoredValueScanner.pathPredecessor(program, listing, cur, RegisterEnv.NONE);
			if (cur == null || cur.getFlowType().isCall()) {
				return null;
			}
			Address base = !isRegisterLoad(cur) ? null
					: LoopIdioms.indexedBase(cur);
			if (base != null) {
				List<Integer> values = entriesAt(program, cur, base, maxEntries);
				return values == null ? null : new BankTableEntries(cur.getMinAddress(), values);
			}
		}
		return null;
	}

	private static boolean isRegisterLoad(Instruction instr) {
		String mnemonic = instr.getMnemonicString();
		return "LDA".equals(mnemonic) || "LDX".equals(mnemonic) || "LDY".equals(mnemonic);
	}

	private static List<Integer> entriesAt(Program program, Instruction load, Address base,
			int maxEntries) {
		if (!readsTheMappedByte(program, load, base)) {
			return null;
		}
		Listing listing = program.getListing();
		List<Integer> values = new ArrayList<>();
		try {
			for (int i = 0; i <= maxEntries; i++) {
				Address at = base.addNoWrap(i);
				Instruction code = listing.getInstructionContaining(at);
				if (code != null) {
					boolean ends = i >= 2 && code.getMinAddress().equals(at) && isFlowedTo(program, at);
					return ends ? values : null;
				}
				if (i > 0 && program.getReferenceManager().hasReferencesTo(at)) {
					return null;
				}
				values.add(program.getMemory().getByte(at) & 0xFF);
			}
		}
		catch (AddressOverflowException | MemoryAccessException e) {
			return null;
		}
		return null; // no end within reach
	}

	private static boolean isFlowedTo(Program program, Address at) {
		for (Reference ref : program.getReferenceManager().getReferencesTo(at)) {
			if (ref.getReferenceType().isFlow()) {
				return true;
			}
		}
		return false;
	}

	/** Whether the byte stored at {@code base} is the one the CPU reads when {@code load} runs. */
	private static boolean readsTheMappedByte(Program program, Instruction load, Address base) {
		MemoryBlock block = program.getMemory().getBlock(base);
		if (block == null || block.isWrite() || !block.isInitialized()) {
			return false;
		}
		if (block.contains(load.getMinAddress())) {
			return true;
		}
		if (block.isOverlay()) {
			return false;
		}
		for (MemoryBlock other : program.getMemory().getBlocks()) {
			if (other.isOverlay() && other.getStart().getOffset() <= base.getOffset() &&
				base.getOffset() <= other.getEnd().getOffset()) {
				return false;
			}
		}
		return true;
	}
}
