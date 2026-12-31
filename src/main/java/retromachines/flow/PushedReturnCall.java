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
package retromachines.flow;

import java.util.HashSet;
import java.util.Set;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.FlowOverride;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.symbol.FlowType;
import ghidra.program.model.symbol.Reference;

/**
 * The 6502 call made by hand (bead grm-oua7): a routine pushes a constant return address and jumps
 * through a pointer, so that the {@code RTS} of the routine it jumps to comes back.
 * <pre>
 *   LDA #hi / PHA / LDA #lo / PHA / ... / JMP (ptr) / [NOP] / continuation
 * </pre>
 * {@code RTS} adds 1 to the address it pulls. With a {@code PHP} after the pushes, the routine
 * comes back by {@code RTI}, which adds nothing: Romance of the Three Kingdoms II calls its system
 * this way, as other machines do with a software interrupt.
 *
 * <p>The continuation has to follow the jump, or the one byte after it (the game pushes the
 * address of a {@code NOP} there and so returns behind it). Its bytecode interpreter also pushes
 * the address of its own loop, far from the jump, at {@code $EF2A}; that code is reached already
 * and is left alone.
 *
 * @see PushedReturnCallAnalyzer
 */
public final class PushedReturnCall {

	/** How many instructions there may be from the first load to the jump. */
	private static final int MAX_WINDOW = 24;

	/** How many bytes the continuation may be behind the end of the jump. */
	private static final int MAX_GAP = 1;

	/** A call made by hand: where it comes back to, and the instructions that push the return. */
	record Site(Address continuation, Set<Address> pushes) {
	}

	private PushedReturnCall() {
	}

	/** The call that {@code jump} makes, or null if it is not conclusively one. */
	static Site recognize(Instruction jump) {
		if (!isIndirectJump(jump)) {
			return null;
		}
		Set<Address> pushes = new HashSet<>();
		boolean status = false;
		Integer low = null;
		Instruction cur = jump;
		for (int n = 0; n < MAX_WINDOW; n++) {
			Instruction prev = cur.getPrevious();
			if (prev == null || !cur.getMinAddress().equals(prev.getFallThrough()) ||
				!isStraight(prev) || isJumpedTo(cur)) {
				return null;
			}
			cur = prev;
			int delta = MosOperands.rawStackDelta(prev);
			if (MosOperands.rebasesStackPointer(prev) || delta > 0) {
				return null;
			}
			if (delta == 0) {
				continue;
			}
			pushes.add(prev.getMinAddress());
			if (!MosOperands.pushesA(prev)) {
				if (status || low != null || !"PHP".equals(prev.getMnemonicString())) {
					return null;
				}
				status = true;
				continue;
			}
			Integer pushed = constantInA(prev);
			if (pushed == null) {
				return null;
			}
			if (low == null) {
				low = pushed;
				continue;
			}
			return site(jump, pushed << 8 | low, status, pushes);
		}
		return null;
	}

	private static Site site(Instruction jump, int word, boolean status, Set<Address> pushes) {
		Address next = jump.getMaxAddress().next();
		if (next == null) {
			return null;
		}
		long gap = (word + (status ? 0 : 1) & 0xffff) - next.getOffset();
		return gap < 0 || gap > MAX_GAP ? null : new Site(next.add(gap), pushes);
	}

	/**
	 * Whether {@code instr} pushes a part of the return address of a call made by hand. The routine
	 * that is called pulls it, so for the code around the call it is not on the stack, the same as
	 * the address that a {@code JSR} pushes. Only calls that {@link PushedReturnCallAnalyzer} has
	 * marked count.
	 */
	public static boolean isReturnPush(Instruction instr) {
		Instruction before = instr.getPrevious();
		if (before == null || (constantInA(instr) == null && !MosOperands.pushesA(before))) {
			return false; // most pushes: neither LDA #n / PHA nor the PHP behind it
		}
		Instruction cur = instr;
		for (int n = 0; n < MAX_WINDOW; n++) {
			cur = cur.getNext();
			if (cur == null) {
				return false;
			}
			if (!isStraight(cur)) {
				if (!isMarked(cur)) {
					return false;
				}
				Site site = recognize(cur);
				return site != null && site.pushes().contains(instr.getMinAddress());
			}
		}
		return false;
	}

	/** Whether {@code instr} is a jump that {@link PushedReturnCallAnalyzer} has made a call. */
	public static boolean isMarked(Instruction instr) {
		return instr.getFlowOverride() == FlowOverride.CALL && instr.getFallThrough() != null &&
			isIndirectJump(instr);
	}

	private static boolean isIndirectJump(Instruction instr) {
		FlowType own = instr.getPrototype().getFlowType(instr.getInstructionContext());
		return own.isJump() && own.isComputed() && !own.isConditional() &&
			instr.getLength() == 3 && instr.getNumOperands() == 1;
	}

	/** The byte that {@code push} pushes when the instruction before it is {@code LDA #byte}. */
	private static Integer constantInA(Instruction push) {
		Instruction load = push.getPrevious();
		if (load == null || !push.getMinAddress().equals(load.getFallThrough()) ||
			!MosOperands.isImmediateLoadInto(load, 'A') || isJumpedTo(push)) {
			return null;
		}
		return MosOperands.immediateOperandValue(load);
	}

	private static boolean isStraight(Instruction instr) {
		FlowType flow = instr.getFlowType();
		return !flow.isJump() && !flow.isCall() && !flow.isTerminal() && !flow.isConditional() &&
			instr.getFallThrough() != null;
	}

	private static boolean isJumpedTo(Instruction instr) {
		for (Reference r : instr.getReferenceIteratorTo()) {
			if (r.getReferenceType().isFlow()) {
				return true;
			}
		}
		return false;
	}
}
