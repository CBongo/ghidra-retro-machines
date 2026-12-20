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
package retromachines.cpu;

import java.util.Arrays;

/**
 * A small NMOS 6502 interpreter for running the loaders that live inside file systems
 * (grm-1.10.42: the Electronic Arts Apple II boot stage is found by running its own code with its
 * disk routines hooked). Pure logic, no Ghidra types. It is shared so that other 6502 machines
 * can reuse it.
 * <p>
 * Only the documented opcodes run. {@link #step()} returns false, leaving {@code PC} on the
 * instruction, for {@code BRK} or an undocumented opcode: a caller treats that as the end of
 * the run. Decimal-mode {@code ADC}/{@code SBC} follow the NMOS flag behaviour, {@code JMP
 * ($xxFF)} reads its high byte from the start of the same page, and the stack wraps inside page 1.
 * There is no cycle counting and no interrupt. Bits 4 and 5 of {@code P} are kept as written.
 * <p>
 * Hooks are the caller's: look at {@link #pc()} before each {@link #step()} and, to replace a
 * routine, do the work and call {@link #rts()}.
 */
// Flag and address arithmetic reads best as the 6502 databooks write it, without grouping.
@SuppressWarnings("OperatorPrecedence")
public final class Nmos6502 {

	/** The memory the CPU sees. {@code addr} is 0-0xFFFF, values 0-0xFF. */
	public interface Bus {
		int read(int addr);

		void write(int addr, int value);
	}

	private static final int IMP = 0, IMM = 1, ZP = 2, ZPX = 3, ZPY = 4, ABS = 5, ABX = 6,
			ABY = 7, IZX = 8, IZY = 9, REL = 10, IND = 11;

	private static final int N = 0x80, V = 0x40, D = 0x08, I = 0x04, Z = 0x02, C = 0x01;

	/** Addressing mode per opcode, -1 for BRK and every undocumented opcode. */
	private static final int[] MODE = new int[256];
	private static final int[] SIZE = { 1, 2, 2, 2, 2, 3, 3, 3, 2, 2, 2, 3 };
	private static final int[] ALU_MODES = { IZX, ZP, IMM, ABS, IZY, ZPX, ABY, ABX };

	static {
		Arrays.fill(MODE, -1);
		for (int aaa = 0; aaa < 8; aaa++) {
			for (int bbb = 0; bbb < 8; bbb++) {
				if (aaa != 4 || bbb != 2) {
					MODE[aaa << 5 | bbb << 2 | 1] = ALU_MODES[bbb];
				}
			}
		}
		int[] shifts = { 0x0A, 0x06, 0x0E, 0x16, 0x1E };
		int[] shiftModes = { IMP, ZP, ABS, ZPX, ABX };
		for (int aaa = 0; aaa < 4; aaa++) {
			for (int k = 0; k < 5; k++) {
				MODE[aaa << 5 | shifts[k]] = shiftModes[k];
			}
		}
		for (int aaa = 6; aaa < 8; aaa++) {
			for (int k = 1; k < 5; k++) {
				MODE[aaa << 5 | shifts[k]] = shiftModes[k];
			}
		}
		def(IMM, 0xA2);
		def(ZP, 0x86, 0xA6);
		def(ABS, 0x8E, 0xAE);
		def(ZPY, 0x96, 0xB6);
		def(ABY, 0xBE);
		def(IMP, 0x8A, 0x9A, 0xAA, 0xBA, 0xCA, 0xEA);
		def(IMM, 0xA0, 0xC0, 0xE0);
		def(ZP, 0x24, 0x84, 0xA4, 0xC4, 0xE4);
		def(ABS, 0x2C, 0x4C, 0x8C, 0xAC, 0xCC, 0xEC, 0x20);
		def(ZPX, 0x94, 0xB4);
		def(ABX, 0xBC);
		def(IND, 0x6C);
		def(REL, 0x10, 0x30, 0x50, 0x70, 0x90, 0xB0, 0xD0, 0xF0);
		def(IMP, 0x40, 0x60, 0x08, 0x28, 0x48, 0x68, 0x88, 0xA8, 0xC8, 0xE8, 0x18, 0x38, 0x58, 0x78,
			0x98, 0xB8, 0xD8, 0xF8);
	}

	private static void def(int mode, int... ops) {
		for (int op : ops) {
			MODE[op] = mode;
		}
	}

	private final Bus bus;
	private int a, x, y, s, pc, p = 0x20;

	public Nmos6502(Bus bus) {
		this.bus = bus;
	}

	public int a() {
		return a;
	}

	public int x() {
		return x;
	}

	public int y() {
		return y;
	}

	/** The stack pointer's low byte; the stack is page 1. */
	public int s() {
		return s;
	}

	public int pc() {
		return pc;
	}

	/** The status byte, bits 4 and 5 as last set. */
	public int p() {
		return p;
	}

	public void setA(int v) {
		a = v & 0xFF;
	}

	public void setX(int v) {
		x = v & 0xFF;
	}

	public void setY(int v) {
		y = v & 0xFF;
	}

	public void setS(int v) {
		s = v & 0xFF;
	}

	public void setPc(int v) {
		pc = v & 0xFFFF;
	}

	public void setP(int v) {
		p = v & 0xFF;
	}

	/** Do an {@code RTS} without fetching one: for replacing a routine with a hook. */
	public void rts() {
		int lo = pull();
		int hi = pull();
		pc = ((hi << 8 | lo) + 1) & 0xFFFF;
	}

	/** True when the opcode is a documented one that {@link #step()} runs (not BRK). */
	public static boolean isDocumented(int opcode) {
		return MODE[opcode & 0xFF] >= 0;
	}

	/** Byte length of a documented opcode (not BRK), 0 for BRK and every undocumented one. */
	public static int length(int opcode) {
		int mode = MODE[opcode & 0xFF];
		return mode < 0 ? 0 : SIZE[mode];
	}

	/** True for the eight conditional relative branches. */
	public static boolean isBranch(int opcode) {
		return MODE[opcode & 0xFF] == REL;
	}

	/** Execute one instruction. False, with nothing changed, for BRK or an undocumented opcode. */
	public boolean step() {
		int at = pc;
		int op = bus.read(at);
		int mode = MODE[op];
		if (mode < 0) {
			return false;
		}
		int size = SIZE[mode];
		int lo = size > 1 ? bus.read((at + 1) & 0xFFFF) : 0;
		int hi = size > 2 ? bus.read((at + 2) & 0xFFFF) : 0;
		int next = (at + size) & 0xFFFF;
		int ea = switch (mode) {
			case IMM -> (at + 1) & 0xFFFF;
			case ZP -> lo;
			case ZPX -> (lo + x) & 0xFF;
			case ZPY -> (lo + y) & 0xFF;
			case ABS -> hi << 8 | lo;
			case ABX -> ((hi << 8 | lo) + x) & 0xFFFF;
			case ABY -> ((hi << 8 | lo) + y) & 0xFFFF;
			case IZX -> zpWord((lo + x) & 0xFF);
			case IZY -> (zpWord(lo) + y) & 0xFFFF;
			case IND -> {
				int w = hi << 8 | lo;
				yield bus.read(w) | bus.read(w & 0xFF00 | (w + 1) & 0xFF) << 8;
			}
			default -> 0;
		};
		pc = next;
		if ((op & 3) == 1) {
			alu(op >> 5, ea);
		}
		else if (mode == REL) {
			int flag = switch (op >> 6) {
				case 0 -> N;
				case 1 -> V;
				case 2 -> C;
				default -> Z;
			};
			boolean set = (p & flag) != 0;
			if (set == ((op & 0x20) != 0)) {
				pc = (next + (byte) lo) & 0xFFFF;
			}
		}
		else {
			other(op, mode, ea, next);
		}
		return true;
	}

	private int zpWord(int zp) {
		return bus.read(zp) | bus.read((zp + 1) & 0xFF) << 8;
	}

	private void alu(int aaa, int ea) {
		if (aaa == 4) {
			bus.write(ea, a);
			return;
		}
		int v = bus.read(ea);
		switch (aaa) {
			case 0 -> a = nz(a | v);
			case 1 -> a = nz(a & v);
			case 2 -> a = nz(a ^ v);
			case 3 -> adc(v);
			case 5 -> a = nz(v);
			case 6 -> compare(a, v);
			default -> sbc(v);
		}
	}

	private void other(int op, int mode, int ea, int next) {
		switch (op) {
			case 0x4C, 0x6C -> pc = ea;
			case 0x20 -> {
				int r = (next - 1) & 0xFFFF;
				push(r >> 8);
				push(r & 0xFF);
				pc = ea;
			}
			case 0x60 -> rts();
			case 0x40 -> {
				p = pull();
				int lo = pull();
				pc = lo | pull() << 8;
			}
			case 0x08 -> push(p | 0x30);
			case 0x28 -> p = pull();
			case 0x48 -> push(a);
			case 0x68 -> a = nz(pull());
			case 0x88 -> y = nz(y - 1);
			case 0xA8 -> y = nz(a);
			case 0xC8 -> y = nz(y + 1);
			case 0xE8 -> x = nz(x + 1);
			case 0xCA -> x = nz(x - 1);
			case 0xAA -> x = nz(a);
			case 0x8A -> a = nz(x);
			case 0x98 -> a = nz(y);
			case 0xBA -> x = nz(s);
			case 0x9A -> s = x;
			case 0x18 -> p &= ~C;
			case 0x38 -> p |= C;
			case 0x58 -> p &= ~I;
			case 0x78 -> p |= I;
			case 0xB8 -> p &= ~V;
			case 0xD8 -> p &= ~D;
			case 0xF8 -> p |= D;
			case 0xEA -> {
			}
			case 0x24, 0x2C -> {
				int v = bus.read(ea);
				p = p & ~(N | V | Z) | v & (N | V) | ((a & v) == 0 ? Z : 0);
			}
			case 0x84, 0x8C, 0x94 -> bus.write(ea, y);
			case 0x86, 0x8E, 0x96 -> bus.write(ea, x);
			case 0xA0, 0xA4, 0xAC, 0xB4, 0xBC -> y = nz(bus.read(ea));
			case 0xA2, 0xA6, 0xAE, 0xB6, 0xBE -> x = nz(bus.read(ea));
			case 0xC0, 0xC4, 0xCC -> compare(y, bus.read(ea));
			case 0xE0, 0xE4, 0xEC -> compare(x, bus.read(ea));
			default -> shiftOrStep(op, mode, ea);
		}
	}

	/** ASL ROL LSR ROR (op bits 5-7 = 0-3) and DEC INC (6-7), memory or accumulator. */
	private void shiftOrStep(int op, int mode, int ea) {
		int v = mode == IMP ? a : bus.read(ea);
		int c = p & C;
		switch (op >> 5) {
			case 0 -> {
				p = p & ~C | v >> 7;
				v = v << 1;
			}
			case 1 -> {
				p = p & ~C | v >> 7;
				v = v << 1 | c;
			}
			case 2 -> {
				p = p & ~C | v & 1;
				v = v >> 1;
			}
			case 3 -> {
				p = p & ~C | v & 1;
				v = v >> 1 | c << 7;
			}
			case 6 -> v = v - 1;
			default -> v = v + 1;
		}
		v = nz(v);
		if (mode == IMP) {
			a = v;
		}
		else {
			bus.write(ea, v);
		}
	}

	private int nz(int v) {
		v &= 0xFF;
		p = p & ~(N | Z) | v & N | (v == 0 ? Z : 0);
		return v;
	}

	private void compare(int r, int v) {
		int t = r - v;
		p = p & ~C | (t >= 0 ? C : 0);
		nz(t);
	}

	private void adc(int v) {
		int c = p & C;
		int t = a + v + c;
		int overflow = ~(a ^ v) & (a ^ t) & 0x80;
		if ((p & D) == 0) {
			p = p & ~(V | C) | (overflow != 0 ? V : 0) | (t > 0xFF ? C : 0);
			a = nz(t);
			return;
		}
		int lo = (a & 15) + (v & 15) + c;
		if (lo > 9) {
			lo += 6;
		}
		int hi = (a >> 4) + (v >> 4) + (lo > 15 ? 1 : 0);
		int mid = hi << 4 | lo & 15;
		p = p & ~(N | V | Z | C) | mid & N | (~(a ^ v) & (a ^ mid) & 0x80) >> 1 & V |
			((t & 0xFF) == 0 ? Z : 0);
		if (hi > 9) {
			hi += 6;
		}
		p |= hi > 15 ? C : 0;
		a = (hi << 4 | lo & 15) & 0xFF;
	}

	private void sbc(int v) {
		int c = p & C;
		int t = a - v - (1 - c);
		int overflow = (a ^ v) & (a ^ t) & 0x80;
		int old = a;
		p = p & ~(V | C) | (overflow != 0 ? V : 0) | (t >= 0 ? C : 0);
		nz(t);
		if ((p & D) == 0) {
			a = t & 0xFF;
			return;
		}
		int lo = (old & 15) - (v & 15) + c - 1;
		if (lo < 0) {
			lo = ((lo - 6) & 15) - 16;
		}
		int r = (old & 0xF0) - (v & 0xF0) + lo;
		if (r < 0) {
			r -= 0x60;
		}
		a = r & 0xFF;
	}

	private void push(int v) {
		bus.write(0x100 | s, v & 0xFF);
		s = (s - 1) & 0xFF;
	}

	private int pull() {
		s = (s + 1) & 0xFF;
		return bus.read(0x100 | s);
	}
}
