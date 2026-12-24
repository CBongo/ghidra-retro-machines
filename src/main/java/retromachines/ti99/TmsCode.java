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

import java.util.function.IntUnaryOperator;

/**
 * One decoded TMS9900 instruction, as far as the workspace analysis needs it (bead grm-1.12.11):
 * its operands, and whether each is read or written. Pure logic.
 *
 * @param op the instruction word
 * @param length in bytes, with the operands' address words
 * @param source the general source operand, or null
 * @param dest the destination operand, or null
 * @param immediate the immediate word, or -1
 */
record TmsCode(int op, int length, Operand source, Operand dest, int immediate) {

	static final int LINK = 11;

	/**
	 * An operand.
	 *
	 * @param mode 0 {@code Rn}, 1 {@code *Rn}, 2 {@code @addr} or {@code @addr(Rn)}, 3 {@code *Rn+}
	 * @param register the register, which for mode 2 is 0 when there is no index
	 * @param address the address word of mode 2, else -1
	 * @param size 1 or 2 bytes
	 * @param read the operand's value is read
	 * @param write the operand is written. Neither, when only its address is used (B, BL, BLWP, XOP)
	 */
	record Operand(int mode, int register, int address, int size, boolean read, boolean write) {

		/** The operand is a value at a fixed address. */
		boolean isFixed() {
			return mode == 2 && register == 0 && (read || write);
		}
	}

	boolean isBlwp() {
		return (op & 0xFFC0) == 0x0400;
	}

	boolean isBl() {
		return (op & 0xFFC0) == 0x0680;
	}

	boolean isB() {
		return (op & 0xFFC0) == 0x0440;
	}

	boolean isLwpi() {
		return op == 0x02E0;
	}

	boolean isRtwp() {
		return op == 0x0380;
	}

	/** JMP and the conditional jumps. */
	boolean isJump() {
		return op >= 0x1000 && op < 0x1D00;
	}

	/** The fixed address that B, BL or BLWP names, or -1. */
	int target() {
		return source != null && !source.read && !source.write && source.mode == 2 &&
			source.register == 0 ? source.address & 0xFFFE : -1;
	}

	/**
	 * Decodes the instruction at {@code pc}.
	 *
	 * @param memory gives the word at an even address, or a negative number where there is none
	 * @return null where there is no memory or no instruction
	 */
	static TmsCode at(IntUnaryOperator memory, int pc) {
		int op = memory.applyAsInt(pc);
		if (op < 0) {
			return null;
		}
		Words words = new Words(memory, pc + 2);
		Operand source = null;
		Operand dest = null;
		int immediate = -1;
		if (op >= 0x4000) {
			int size = (op & 0x1000) != 0 ? 1 : 2;
			int kind = op >> 13;
			source = words.operand(op, size, true, false);
			dest = words.operand(op >> 6, size, kind != 6, kind != 4); // 6 MOV, 4 C
		}
		else if (op >= 0x2000) {
			int kind = op >> 10 & 15;
			int field = op >> 6 & 15;
			switch (kind) {
				case 0xB -> source = words.operand(op, 2, false, false); // XOP
				case 0xC, 0xD -> { // LDCR, STCR
					int size = field >= 1 && field <= 8 ? 1 : 2;
					source = words.operand(op, size, kind == 0xC, kind == 0xD);
				}
				default -> {
					source = words.operand(op, 2, true, false);
					dest = new Operand(0, field, -1, 2, true, kind != 8 && kind != 9); // COC, CZC
				}
			}
		}
		else if (op >= 0x0800) {
			if (op < 0x1000) { // shifts
				dest = new Operand(0, op & 15, -1, 2, true, true);
			}
		}
		else if (op >= 0x0400) {
			int kind = op >> 6 & 15;
			switch (kind) {
				case 0x0, 0x1, 0xA -> source = words.operand(op, 2, false, false); // BLWP, B, BL
				case 0x2 -> source = words.operand(op, 2, true, false); // X
				case 0x3, 0xC -> source = words.operand(op, 2, false, true); // CLR, SETO
				case 0xE, 0xF -> {
					return null;
				}
				default -> source = words.operand(op, 2, true, true);
			}
		}
		else if (op >= 0x0200 && op < 0x02E0) {
			int kind = op >> 5 & 7;
			if (kind < 5) {
				immediate = words.next();
			}
			dest = new Operand(0, op & 15, -1, 2, kind >= 1 && kind <= 4, kind != 4); // 4 CI
		}
		else if (op == 0x02E0 || op == 0x0300) {
			immediate = words.next();
		}
		else if (op < 0x0200) {
			return null;
		}
		return new TmsCode(op, words.pc - pc, source, dest, immediate);
	}

	/** Reads the words after the instruction word. */
	private static final class Words {
		private final IntUnaryOperator memory;
		private int pc;

		Words(IntUnaryOperator memory, int pc) {
			this.memory = memory;
			this.pc = pc;
		}

		int next() {
			int w = memory.applyAsInt(pc & 0xFFFF);
			pc += 2;
			return w;
		}

		Operand operand(int bits, int size, boolean read, boolean write) {
			int mode = bits >> 4 & 3;
			return new Operand(mode, bits & 15, mode == 2 ? next() : -1, size, read, write);
		}
	}
}
