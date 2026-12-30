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

import ghidra.program.model.listing.Program;

import retromachines.cpu.Nmos6502;
import retromachines.cpu.Spc700;

/**
 * A processor that {@link HandlerRuns} runs handlers on, and what it has to know about the
 * instructions to say what a handler does with memory (bead grm-m36q.7).
 */
interface HandlerCpu {

	/** How an instruction gets at its data. */
	enum Access {
		/** At an address it names. */
		NAMED,
		/** At a named address plus an index, or at an index. */
		INDEXED,
		/** Through a pointer in the cell {@link HandlerCpu#pointerCell}. */
		POINTER,
		/** On the processor's stack. */
		STACK
	}

	/** {@return the processor of {@code program}, on {@code bus}} */
	static HandlerCpu of(Program program, Nmos6502.Bus bus) {
		return StreamWalker.isSpc700(program) ? new OnSpc700(bus) : new On6502(bus);
	}

	int a();

	int x();

	int y();

	int s();

	int pc();

	void setA(int v);

	void setX(int v);

	void setY(int v);

	void setS(int v);

	void setPc(int v);

	/** Sets carry and zero from two bits, and clears what changes how the code runs. */
	void setFlags(int bits);

	/** {@return whether the next instruction could be run} */
	boolean step();

	int length(int op);

	boolean isBranch(int op);

	/** {@return whether {@code op} calls the address in the two bytes after it} */
	boolean isCall(int op);

	boolean isReturn(int op);

	/** {@return what a return adds to the word it takes from the stack} */
	int returnBias();

	/** {@return whether {@code op} jumps to an address it takes from memory} */
	boolean isIndirectJump(int op);

	/** {@return where an indirect jump finds its target, given the word after the opcode} */
	int jumpCell(int word);

	Access access(int op);

	/** {@return the cell of the pointer that {@code op} uses, given the byte after the opcode} */
	int pointerCell(int op, int operand);

	/** {@return whether {@code op} loads X from the address after it} */
	boolean loadsX(int op);

	/** {@return whether {@code op} stores X at the address after it} */
	boolean storesX(int op);

	/** {@return whether {@code op} compares with the byte after it} */
	boolean comparesNumber(int op);

	/** {@return the register {@code op} compares with, or subtracts from; else -1} */
	int comparedRegister(int op);

	/** The 6502. */
	final class On6502 implements HandlerCpu {

		private final Nmos6502 cpu;

		private On6502(Nmos6502.Bus bus) {
			cpu = new Nmos6502(bus, true);
		}

		@Override
		public int a() {
			return cpu.a();
		}

		@Override
		public int x() {
			return cpu.x();
		}

		@Override
		public int y() {
			return cpu.y();
		}

		@Override
		public int s() {
			return cpu.s();
		}

		@Override
		public int pc() {
			return cpu.pc();
		}

		@Override
		public void setA(int v) {
			cpu.setA(v);
		}

		@Override
		public void setX(int v) {
			cpu.setX(v);
		}

		@Override
		public void setY(int v) {
			cpu.setY(v);
		}

		@Override
		public void setS(int v) {
			cpu.setS(v);
		}

		@Override
		public void setPc(int v) {
			cpu.setPc(v);
		}

		@Override
		public void setFlags(int bits) {
			cpu.setP(0x20 | bits);
		}

		@Override
		public boolean step() {
			return cpu.step();
		}

		@Override
		public int length(int op) {
			return Nmos6502.length(op);
		}

		@Override
		public boolean isBranch(int op) {
			return Nmos6502.isBranch(op);
		}

		@Override
		public boolean isCall(int op) {
			return op == 0x20;
		}

		@Override
		public boolean isReturn(int op) {
			return op == 0x60;
		}

		@Override
		public int returnBias() {
			return 1;
		}

		@Override
		public boolean isIndirectJump(int op) {
			return op == 0x6c;
		}

		@Override
		public int jumpCell(int word) {
			return word;
		}

		@Override
		public Access access(int op) {
			if (op == 0x48 || op == 0x08 || op == 0x68 || op == 0x28 || op == 0x20 || op == 0x60) {
				return Access.STACK;
			}
			return switch (op & 0x1f) {
				case 0x11, 0x01, 0x13, 0x03 -> Access.POINTER;
				case 0x1d, 0x19, 0x15, 0x1e, 0x16 -> Access.INDEXED;
				default -> op == 0xbc || op == 0xb4 || op == 0x94 ? Access.INDEXED : Access.NAMED;
			};
		}

		@Override
		public int pointerCell(int op, int operand) {
			return operand;
		}

		@Override
		public boolean loadsX(int op) {
			return op == 0xa6 || op == 0xae;
		}

		@Override
		public boolean storesX(int op) {
			return op == 0x86 || op == 0x8e;
		}

		@Override
		public boolean comparesNumber(int op) {
			return op == 0xc9 || op == 0xe0 || op == 0xc0;
		}

		@Override
		public int comparedRegister(int op) {
			return switch (op) {
				case 0xe0, 0xe4, 0xec -> cpu.x();
				case 0xc0, 0xc4, 0xcc -> cpu.y();
				default -> (op & 0xc3) == 0xc1 && (op & 0xe0) != 0xa0 ? cpu.a() : -1;
			};
		}
	}

	/** The SPC700. */
	final class OnSpc700 implements HandlerCpu {

		private final Spc700 cpu;

		private OnSpc700(Nmos6502.Bus bus) {
			cpu = new Spc700(bus);
		}

		@Override
		public int a() {
			return cpu.a();
		}

		@Override
		public int x() {
			return cpu.x();
		}

		@Override
		public int y() {
			return cpu.y();
		}

		@Override
		public int s() {
			return cpu.s();
		}

		@Override
		public int pc() {
			return cpu.pc();
		}

		@Override
		public void setA(int v) {
			cpu.setA(v);
		}

		@Override
		public void setX(int v) {
			cpu.setX(v);
		}

		@Override
		public void setY(int v) {
			cpu.setY(v);
		}

		@Override
		public void setS(int v) {
			cpu.setS(v);
		}

		@Override
		public void setPc(int v) {
			cpu.setPc(v);
		}

		@Override
		public void setFlags(int bits) {
			cpu.setP(bits); // the direct page is page 0
		}

		@Override
		public boolean step() {
			return cpu.step();
		}

		@Override
		public int length(int op) {
			return Spc700.length(op);
		}

		@Override
		public boolean isBranch(int op) {
			return Spc700.isBranch(op);
		}

		@Override
		public boolean isCall(int op) {
			return op == 0x3f;
		}

		@Override
		public boolean isReturn(int op) {
			return op == 0x6f;
		}

		@Override
		public int returnBias() {
			return 0;
		}

		@Override
		public boolean isIndirectJump(int op) {
			return op == 0x1f;
		}

		@Override
		public int jumpCell(int word) {
			return word + cpu.x() & 0xffff;
		}

		@Override
		public Access access(int op) {
			boolean odd = (op & 0x10) != 0;
			return switch (op & 0x0f) {
				case 0x01 -> Access.STACK; // TCALL
				case 0x04, 0x05 -> odd ? Access.INDEXED : Access.NAMED;
				case 0x06 -> Access.INDEXED;
				case 0x07 -> Access.POINTER;
				case 0x09 -> op == 0x99 || op == 0xb9 || op == 0xd9 || op == 0xf9 ||
					(odd && op < 0x80) ? Access.INDEXED : Access.NAMED;
				case 0x0b -> odd && op != 0xdb && op != 0xfb && op >= 0xc0 ? Access.NAMED
						: odd ? Access.INDEXED : Access.NAMED;
				case 0x0d -> Access.STACK; // PUSH; the others use no memory
				case 0x0e -> op == 0xde ? Access.INDEXED
						: op == 0x8e || op == 0xae || op == 0xce || op == 0xee ? Access.STACK
								: Access.NAMED;
				case 0x0f -> op == 0xaf || op == 0xbf ? Access.INDEXED
						: op == 0x3f || op == 0x4f || op == 0x6f || op == 0x7f ? Access.STACK
								: Access.NAMED;
				default -> Access.NAMED;
			};
		}

		@Override
		public int pointerCell(int op, int operand) {
			return (op & 0x10) == 0 ? operand + cpu.x() & 0xff : operand;
		}

		@Override
		public boolean loadsX(int op) {
			return op == 0xf8 || op == 0xe9;
		}

		@Override
		public boolean storesX(int op) {
			return op == 0xd8 || op == 0xc9;
		}

		@Override
		public boolean comparesNumber(int op) {
			return op == 0x68 || op == 0xc8 || op == 0xad;
		}

		@Override
		public int comparedRegister(int op) {
			return switch (op) {
				case 0xc8, 0x3e, 0x1e -> cpu.x();
				case 0xad, 0x7e, 0x5e -> cpu.y();
				case 0x2e, 0xde -> cpu.a(); // CBNE
				default -> {
					int kind = op & 0xe0;
					int column = op & 0x0f;
					boolean withA = column >= 4 && column <= 8 && op != 0x78 && op != 0xb8;
					yield withA && (kind == 0x60 || kind == 0xa0) ? cpu.a() : -1;
				}
			};
		}
	}
}
