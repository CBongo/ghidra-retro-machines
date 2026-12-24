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

import java.util.Arrays;
import java.util.function.IntUnaryOperator;

/**
 * Bytes known to be constant at one point of a TMS9900 routine (bead grm-1.12.13). Pure logic.
 * <p>
 * Registers are RAM at the workspace pointer, and programs use both names for one byte:
 * {@code MOVB @>8301,@>8C02} sends the low byte of R0 when WP is >8300. So the state is the scratchpad,
 * >8300-83FF, by address. Only when WP is unknown or elsewhere are the registers kept apart.
 * <p>
 * A store through an unknown pointer is taken to leave the current registers alone, as the
 * decompiler's register model does; the rest of the scratchpad becomes unknown.
 */
final class TmsConstants {

	static final int UNKNOWN = -1;
	private static final int PAD = 0x8300;
	private static final int PAD_SIZE = 0x100;

	/** What an instruction stored to a fixed address outside the scratchpad, or null. */
	record Store(int address, int size, int high, int low) {
		/** The word, or {@link #UNKNOWN}. */
		int word() {
			return TmsConstants.word(high, low);
		}
	}

	private final int[] pad = new int[PAD_SIZE];
	private final int[] registers = new int[32];
	private int wp = UNKNOWN;

	TmsConstants() {
		forget();
	}

	TmsConstants(TmsConstants other) {
		become(other);
	}

	/**
	 * Forgets everything but what the console keeps in its own workspace, >83E0 (console ROM >0024):
	 * R13 is the GROM read port and R15 the video address port.
	 */
	void forget() {
		Arrays.fill(pad, UNKNOWN);
		Arrays.fill(registers, UNKNOWN);
		pad[0xFA] = 0x98;
		pad[0xFB] = 0x00;
		pad[0xFE] = 0x8C;
		pad[0xFF] = 0x02;
	}

	/** Takes over everything from {@code other}. */
	void become(TmsConstants other) {
		System.arraycopy(other.pad, 0, pad, 0, pad.length);
		System.arraycopy(other.registers, 0, registers, 0, registers.length);
		wp = other.wp;
	}

	/** Sets WP for the next instruction; {@link #UNKNOWN} is allowed. */
	void workspace(int now) {
		if (now != wp) {
			Arrays.fill(registers, UNKNOWN);
			wp = now;
		}
	}

	/** After a {@code BLWP}: the registers whose bit is set in {@code written} have changed. */
	void afterBlwp(int written) {
		TmsConstants before = new TmsConstants(this);
		forget();
		for (int n = 0; n < 16; n++) {
			if ((written >> n & 1) == 0) {
				setRegister(n, 0, before.register(n, 0));
				setRegister(n, 1, before.register(n, 1));
			}
		}
	}

	/** Keeps only what both know. Returns whether this changed. */
	boolean join(TmsConstants other) {
		boolean changed = join(pad, other.pad);
		changed |= join(registers, other.registers);
		if (wp != other.wp && wp != UNKNOWN) {
			workspace(UNKNOWN);
			changed = true;
		}
		return changed;
	}

	private static boolean join(int[] a, int[] b) {
		boolean changed = false;
		for (int i = 0; i < a.length; i++) {
			if (a[i] != UNKNOWN && a[i] != b[i]) {
				a[i] = UNKNOWN;
				changed = true;
			}
		}
		return changed;
	}

	private static int word(int high, int low) {
		return high < 0 || low < 0 ? UNKNOWN : high << 8 | low;
	}

	private boolean inPad() {
		return wp >= PAD && wp <= PAD + PAD_SIZE - 32;
	}

	private int register(int n, int half) {
		return inPad() ? pad[wp - PAD + 2 * n + half] : registers[2 * n + half];
	}

	private void setRegister(int n, int half, int value) {
		if (inPad()) {
			pad[wp - PAD + 2 * n + half] = value;
		}
		else {
			registers[2 * n + half] = value;
		}
	}

	/** The word in a register, or {@link #UNKNOWN}. */
	int register(int n) {
		return word(register(n, 0), register(n, 1));
	}

	/** The known address outside the scratchpad that {@code c} reads its source from, or {@link #UNKNOWN}. */
	int fixedRead(TmsCode c) {
		TmsCode.Operand o = c.source();
		if (o == null || !o.read() || o.mode() == 0) {
			return UNKNOWN;
		}
		return new TmsConstants(this).place(o).at;
	}

	void setRegister(int n, int value) {
		set(2 * n, value);
	}

	/** WP as {@link #workspace} last set it. */
	int workspace() {
		return wp;
	}

	/** Whether the registers are in the scratchpad, where another workspace's code can reach them. */
	boolean registersInPad() {
		return inPad();
	}

	/** Where an operand is: a register byte (0 to 31), or memory, or unknown. */
	private record Place(boolean inRegister, int at) {
	}

	private Place place(TmsCode.Operand o) {
		int r = o.register();
		switch (o.mode()) {
			case 0:
				return new Place(true, 2 * r);
			case 2:
				if (r == 0) {
					return new Place(false, o.address());
				}
				int index = register(r);
				return new Place(false, index < 0 ? UNKNOWN : index + o.address() & 0xFFFF);
			default:
				int at = register(r);
				if (o.mode() == 3) {
					set(2 * r, at < 0 ? UNKNOWN : at + o.size() & 0xFFFF);
				}
				return new Place(false, at);
		}
	}

	private void set(int register, int value) {
		setRegister(register / 2, 0, value < 0 ? UNKNOWN : value >> 8);
		setRegister(register / 2, 1, value < 0 ? UNKNOWN : value & 0xFF);
	}

	private int read(Place p, int half, int size, IntUnaryOperator rom) {
		if (p.inRegister) {
			return register(p.at / 2, half);
		}
		if (p.at < 0) {
			return UNKNOWN;
		}
		int at = size == 2 ? (p.at & 0xFFFE) + half : p.at;
		return at >= PAD && at < PAD + PAD_SIZE ? pad[at - PAD] : rom.applyAsInt(at);
	}

	private Store write(Place p, int size, int high, int low) {
		if (p.inRegister) {
			setRegister(p.at / 2, 0, high);
			if (size == 2) {
				setRegister(p.at / 2, 1, low);
			}
			return null;
		}
		if (p.at < 0) {
			forgetAllButRegisters();
			return null;
		}
		int at = size == 2 ? p.at & 0xFFFE : p.at;
		if (at >= PAD && at < PAD + PAD_SIZE) {
			pad[at - PAD] = high;
			if (size == 2) {
				pad[at - PAD + 1] = low;
			}
		}
		return new Store(at, size, high, size == 2 ? low : UNKNOWN);
	}

	private void forgetAllButRegisters() {
		afterBlwp(0);
	}

	/**
	 * Does one instruction. Calls and {@code X} are for the caller, with {@link #forget} or
	 * {@link #afterBlwp}.
	 *
	 * @param rom gives the byte at an address that cannot change, or {@link #UNKNOWN}
	 * @return the store to memory, if there was one with a known address
	 */
	Store step(TmsCode c, IntUnaryOperator rom) {
		int op = c.op();
		if (op >= 0x4000) {
			return two(c, rom);
		}
		if (op >= 0x3400 && op < 0x3800) { // STCR
			return write(place(c.source()), c.source().size(), UNKNOWN, UNKNOWN);
		}
		if (op >= 0x3000 && op < 0x3400) { // LDCR: only a *Rn+ changes anything
			place(c.source());
			return null;
		}
		if (op >= 0x2000 && op < 0x4000) {
			return three(c, rom);
		}
		if (op >= 0x0800 && op < 0x0C00) {
			shift(op);
			return null;
		}
		if (op >= 0x0400 && op < 0x0800) {
			return one(c, rom);
		}
		if (op >= 0x0200 && op < 0x02E0) {
			immediate(op, c.immediate());
		}
		return null;
	}

	/** COC, CZC, XOR, XOP, MPY, DIV. */
	private Store three(TmsCode c, IntUnaryOperator rom) {
		int d = c.op() >> 6 & 15;
		Place s = place(c.source());
		switch (c.op() >> 10) {
			case 0xA -> { // XOR
				int a = word(read(s, 0, 2, rom), read(s, 1, 2, rom));
				int b = register(d);
				set(2 * d, a < 0 || b < 0 ? UNKNOWN : a ^ b);
			}
			case 0xE, 0xF -> {
				set(2 * d, UNKNOWN);
				set(2 * (d + 1 & 15), UNKNOWN);
			}
			case 0xB -> forget();
			default -> {
				// a comparison
			}
		}
		return null;
	}

	private Store two(TmsCode c, IntUnaryOperator rom) {
		int size = c.source().size();
		Place s = place(c.source());
		int[] a = { read(s, 0, size, rom), size == 2 ? read(s, 1, size, rom) : 0 };
		Place d = place(c.dest());
		int kind = c.op() >> 13;
		if (kind == 4) { // C, CB
			return null;
		}
		if (kind == 6) { // MOV, MOVB
			return write(d, size, a[0], a[1]);
		}
		int[] b = { read(d, 0, size, rom), size == 2 ? read(d, 1, size, rom) : 0 };
		int[] v = { UNKNOWN, UNKNOWN };
		if (kind == 2 || kind == 7) { // SZC, SOC
			for (int i = 0; i < 2; i++) {
				v[i] = kind == 2 ? and(b[i], a[i] < 0 ? UNKNOWN : ~a[i] & 0xFF) : or(b[i], a[i]);
			}
		}
		else {
			int x = word(b[0], b[1]);
			int y = word(a[0], a[1]);
			if (x >= 0 && y >= 0) {
				int sum = (kind == 5 ? x + y : x - y) & 0xFFFF; // A, S
				v[0] = sum >> 8;
				v[1] = sum & 0xFF;
			}
		}
		return write(d, size, v[0], v[1]);
	}

	private static int and(int a, int b) {
		return a == 0 || b == 0 ? 0 : a < 0 || b < 0 ? UNKNOWN : a & b;
	}

	private static int or(int a, int b) {
		return a == 0xFF || b == 0xFF ? 0xFF : a < 0 || b < 0 ? UNKNOWN : a | b;
	}

	private Store one(TmsCode c, IntUnaryOperator rom) {
		int kind = c.op() >> 6 & 15;
		if (kind <= 2 || kind == 0xA) {
			forget(); // BLWP, B, X, BL
			return null;
		}
		Place p = place(c.source());
		int high = read(p, 0, 2, rom);
		int low = read(p, 1, 2, rom);
		if (kind == 0xB) { // SWPB
			return write(p, 2, /* high= */ low, /* low= */ high);
		}
		int v = word(high, low);
		int now = switch (kind) {
			case 0x3 -> 0; // CLR
			case 0xC -> 0xFFFF; // SETO
			default -> v < 0 ? UNKNOWN : switch (kind) {
				case 0x4 -> -v & 0xFFFF; // NEG
				case 0x5 -> ~v & 0xFFFF; // INV
				case 0x6 -> v + 1 & 0xFFFF; // INC
				case 0x7 -> v + 2 & 0xFFFF; // INCT
				case 0x8 -> v - 1 & 0xFFFF; // DEC
				case 0x9 -> v - 2 & 0xFFFF; // DECT
				case 0xD -> v > 0x8000 ? 0x10000 - v : v; // ABS
				default -> UNKNOWN;
			};
		};
		return write(p, 2, now < 0 ? UNKNOWN : now >> 8, now < 0 ? UNKNOWN : now & 0xFF);
	}

	private void shift(int op) {
		int r = op & 15;
		int count = op >> 4 & 15;
		if (count == 0) {
			int r0 = register(0);
			if (r0 < 0) {
				set(2 * r, UNKNOWN);
				return;
			}
			count = (r0 & 15) == 0 ? 16 : r0 & 15;
		}
		int kind = op >> 8 & 3;
		int high = register(r, 0);
		int low = register(r, 1);
		if (count == 8 && kind != 0) { // whole bytes: half of the register may be unknown
			setRegister(r, 1, kind == 2 ? 0 : high);
			setRegister(r, 0, kind == 1 ? 0 : low);
			return;
		}
		int v = word(high, low);
		set(2 * r, v < 0 ? UNKNOWN : switch (kind) {
			case 0 -> (short) v >> count & 0xFFFF; // SRA
			case 1 -> v >> count; // SRL
			case 2 -> v << count & 0xFFFF; // SLA
			default -> ((v >> count) | (v << (16 - count))) & 0xFFFF; // SRC
		});
	}

	private void immediate(int op, int value) {
		int r = op & 15;
		int high = register(r, 0);
		int low = register(r, 1);
		switch (op >> 5 & 7) {
			case 0 -> set(2 * r, value); // LI
			case 1 -> { // AI
				int v = word(high, low);
				set(2 * r, v < 0 || value < 0 ? UNKNOWN : v + value & 0xFFFF);
			}
			case 2 -> { // ANDI
				setRegister(r, 0, value < 0 ? UNKNOWN : and(high, value >> 8));
				setRegister(r, 1, value < 0 ? UNKNOWN : and(low, value & 0xFF));
			}
			case 3 -> { // ORI
				setRegister(r, 0, value < 0 ? UNKNOWN : or(high, value >> 8));
				setRegister(r, 1, value < 0 ? UNKNOWN : or(low, value & 0xFF));
			}
			case 4 -> {
				// CI
			}
			default -> set(2 * r, UNKNOWN); // STWP, STST
		}
	}
}
