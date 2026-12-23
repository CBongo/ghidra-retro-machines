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
package retromachines.atari8;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

import retromachines.dispatch.IndirectJumpConstantPointer;

/**
 * An address a program stores as two constant bytes, low and high, in one straight line of code
 * (beads grm-1.11.24 and grm-1.11.12): an interrupt vector or the display list pointer.
 */
final class StoredPointer {

	/** How far back the store of the other byte may be. */
	private static final int PAIR_LOOKBACK = 8;

	private StoredPointer() {
	}

	/** Whether {@code in} stores to either byte of the pointer at {@code cell}. */
	static boolean isWrite(Instruction in, int cell) {
		return IndirectJumpConstantPointer.isDirectWriteTo(in, cell) ||
			IndirectJumpConstantPointer.isDirectWriteTo(in, cell + 1);
	}

	/** The address complete in {@code cell} once {@code in} has stored its byte, or -1. */
	static int completedBy(Program program, int cell, Instruction in, TaskMonitor monitor)
			throws CancelledException {
		boolean low = IndirectJumpConstantPointer.isDirectWriteTo(in, cell);
		Integer value = IndirectJumpConstantPointer.storedConstant(program, in, monitor);
		if (value == null) {
			return -1;
		}
		Instruction at = in;
		for (int i = 0; i < PAIR_LOOKBACK; i++) {
			Address from = at.getFallFrom();
			at = from == null ? null : program.getListing().getInstructionAt(from);
			if (at == null || at.getFlowType().isCall()) {
				return -1;
			}
			if (IndirectJumpConstantPointer.isDirectWriteTo(at, low ? cell + 1 : cell)) {
				Integer other = IndirectJumpConstantPointer.storedConstant(program, at, monitor);
				return other == null ? -1 : low ? other << 8 | value : value << 8 | other;
			}
		}
		return -1;
	}

	/**
	 * Where the program's own bytes for {@code target} are: beside the code that stores the pointer,
	 * else in the base space, else in the one overlay that has them (RAM under a ROM). Null when
	 * nothing was loaded there or several overlays have it.
	 */
	static Address locate(Program program, int target, Instruction site) {
		Address beside = site.getMinAddress().getAddressSpace().getAddress(target);
		if (loaded(program.getMemory().getBlock(beside))) {
			return beside;
		}
		Address base = program.getAddressFactory().getDefaultAddressSpace().getAddress(target);
		if (loaded(program.getMemory().getBlock(base))) {
			return base;
		}
		Address found = null;
		for (MemoryBlock b : program.getMemory().getBlocks()) {
			if (b.isOverlay() && loaded(b) && target >= b.getStart().getOffset() &&
				target <= b.getEnd().getOffset()) {
				if (found != null) {
					return null;
				}
				found = b.getStart().getAddressSpace().getAddress(target);
			}
		}
		return found;
	}

	private static boolean loaded(MemoryBlock block) {
		return block != null && block.isInitialized();
	}
}
