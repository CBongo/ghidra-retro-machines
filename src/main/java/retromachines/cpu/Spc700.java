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

/**
 * A small SPC700 interpreter for running parts of a sound driver (bead grm-m36q.7). Pure logic, no
 * Ghidra types; it sees memory through the same {@link Nmos6502.Bus} as the 6502.
 * <p>
 * All opcodes run except {@code BRK}, {@code SLEEP} and {@code STOP}: {@link #step()} returns false
 * for those and leaves {@code PC} on the instruction. There is no cycle counting, and the reads
 * that the processor makes without using the value are left out. Timers, ports and the DSP are the
 * bus's business.
 */
// Flag and address arithmetic reads best as the databooks write it, without grouping.
@SuppressWarnings("OperatorPrecedence")
public final class Spc700 {

	private static final int N = 0x80, V = 0x40, P = 0x20, H = 0x08, I = 0x04, Z = 0x02, C = 0x01;
	private static final int TCALL_0 = 0xffde;

	/** Bytes per instruction, a row for each high digit of the opcode. */
	private static final String LENGTHS = "1123231223323131" + "2123233231221133" + "1123231223323132" + "2123233231221123" +
		"1123231223323132" + "2123233231221133" + "1123231223323131" + "2123233231221121" +
		"1123231223323213" + "2123233231221111" + "1123231223323211" + "2123233231221111" +
		"1123231223323211" + "2123233222221131" + "1123231223323111" + "2123233222321121";

	private final Nmos6502.Bus bus;
	private int a, x, y, s, pc, p;

	/** Creates a CPU on {@code bus}. */
	public Spc700(Nmos6502.Bus bus) {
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

	public int s() {
		return s;
	}

	public int pc() {
		return pc;
	}

	public int p() {
		return p;
	}

	public void setA(int v) {
		a = v & 0xff;
	}

	public void setX(int v) {
		x = v & 0xff;
	}

	public void setY(int v) {
		y = v & 0xff;
	}

	public void setS(int v) {
		s = v & 0xff;
	}

	public void setPc(int v) {
		pc = v & 0xffff;
	}

	public void setP(int v) {
		p = v & 0xff;
	}

	/** {@return the length of the instruction with this opcode} */
	public static int length(int op) {
		return LENGTHS.charAt(op) - '0';
	}

	/** {@return whether {@code op} branches or goes on, depending on a flag, a bit or a value} */
	public static boolean isBranch(int op) {
		int low = op & 0x1f;
		return low == 0x10 || (op & 0x0f) == 3 || op == 0x2e || op == 0xde || op == 0x6e ||
			op == 0xfe;
	}

	/**
	 * Runs one instruction.
	 *
	 * @return false, with nothing changed, when it is one that stops the processor
	 */
	public boolean step() {
		int op = bus.read(pc);
		if (op == 0x0f || op == 0xef || op == 0xff) {
			return false;
		}
		pc = pc + 1 & 0xffff;
		int column = op & 0x0f;
		switch (column) {
			case 0 -> flagOrBranch(op);
			case 1 -> {
				push16(pc);
				pc = read16(TCALL_0 - 2 * (op >> 4));
			}
			case 2 -> {
				int at = dp(fetch());
				int bit = 1 << (op >> 5);
				int v = bus.read(at);
				bus.write(at, (op & 0x10) == 0 ? v | bit : v & ~bit);
			}
			case 3 -> {
				int v = bus.read(dp(fetch()));
				branch((v >> (op >> 5) & 1) == ((op & 0x10) == 0 ? 1 : 0));
			}
			case 4, 5, 6, 7, 8, 9 -> {
				if (op < 0xc0) {
					arithmetic(op);
				}
				else {
					move(op);
				}
			}
			case 0x0a -> bitOrWord(op);
			case 0x0b, 0x0c -> shiftOrCount(op);
			case 0x0d -> registers(op);
			case 0x0e -> mixed(op);
			default -> flow(op);
		}
		return true;
	}

	// ---------------------------------------------------------------- columns

	private void flagOrBranch(int op) {
		switch (op) {
			case 0x10 -> branch((p & N) == 0);
			case 0x30 -> branch((p & N) != 0);
			case 0x50 -> branch((p & V) == 0);
			case 0x70 -> branch((p & V) != 0);
			case 0x90 -> branch((p & C) == 0);
			case 0xb0 -> branch((p & C) != 0);
			case 0xd0 -> branch((p & Z) == 0);
			case 0xf0 -> branch((p & Z) != 0);
			case 0x20 -> p &= ~P;
			case 0x40 -> p |= P;
			case 0x60 -> p &= ~C;
			case 0x80 -> p |= C;
			case 0xa0 -> p |= I;
			case 0xc0 -> p &= ~I;
			case 0xe0 -> p &= ~(V | H);
			default -> {
				// NOP
			}
		}
	}

	/** OR, AND, EOR, CMP, ADC and SBC, in columns 4 to 9. */
	private void arithmetic(int op) {
		int kind = op >> 5;
		switch (op & 0x1f) {
			case 0x09 -> {
				int source = bus.read(dp(fetch()));
				onMemory(kind, dp(fetch()), source);
			}
			case 0x18 -> {
				int number = fetch();
				onMemory(kind, dp(fetch()), number);
			}
			case 0x19 -> {
				int source = bus.read(dp(y));
				onMemory(kind, dp(x), source);
			}
			case 0x08 -> a = compute(kind, a, fetch());
			default -> a = compute(kind, a, bus.read(address(op)));
		}
	}

	private void onMemory(int kind, int at, int source) {
		int v = compute(kind, bus.read(at), source);
		if (kind != 3) {
			bus.write(at, v);
		}
	}

	private int compute(int kind, int left, int right) {
		return switch (kind) {
			case 0 -> nz(left | right);
			case 1 -> nz(left & right);
			case 2 -> nz(left ^ right);
			case 3 -> {
				compare(left, right);
				yield left;
			}
			case 4 -> adc(left, right);
			default -> adc(left, right ^ 0xff);
		};
	}

	/** The address that an accumulator instruction in columns 4 to 7 names. */
	private int address(int op) {
		return switch (op & 0x1f) {
			case 0x04 -> dp(fetch());
			case 0x05 -> fetch16();
			case 0x06 -> dp(x);
			case 0x07 -> readDp16(fetch() + x);
			case 0x14 -> dp(fetch() + x);
			case 0x15 -> fetch16() + x & 0xffff;
			case 0x16 -> fetch16() + y & 0xffff;
			default -> readDp16(fetch()) + y & 0xffff;
		};
	}

	/** The rows from C0 on, in columns 4 to 9. */
	private void move(int op) {
		switch (op) {
			case 0xc8 -> compare(x, fetch());
			case 0xc9 -> bus.write(fetch16(), x);
			case 0xd8 -> bus.write(dp(fetch()), x);
			case 0xd9 -> bus.write(dp(fetch() + y), x);
			case 0xe8 -> a = nz(fetch());
			case 0xe9 -> x = nz(bus.read(fetch16()));
			case 0xf8 -> x = nz(bus.read(dp(fetch())));
			case 0xf9 -> x = nz(bus.read(dp(fetch() + y)));
			default -> {
				int at = address(op);
				if (op < 0xe0) {
					bus.write(at, a);
				}
				else {
					a = nz(bus.read(at));
				}
			}
		}
	}

	private void bitOrWord(int op) {
		if ((op & 0x10) == 0) {
			int operand = fetch16();
			int at = operand & 0x1fff;
			int bit = operand >> 13;
			int v = bus.read(at);
			int set = v >> bit & 1;
			int carry = p & C;
			switch (op) {
				case 0x0a -> carry(carry | set);
				case 0x2a -> carry(carry | set ^ 1);
				case 0x4a -> carry(carry & set);
				case 0x6a -> carry(carry & (set ^ 1));
				case 0x8a -> carry(carry ^ set);
				case 0xaa -> carry(set);
				case 0xca -> bus.write(at, v & ~(1 << bit) | carry << bit);
				default -> bus.write(at, v ^ 1 << bit);
			}
			return;
		}
		int cell = fetch();
		int ya = y << 8 | a;
		switch (op) {
			case 0x1a, 0x3a -> {
				int v = readDp16(cell) + (op == 0x1a ? -1 : 1) & 0xffff;
				writeDp16(cell, v);
				nz16(v);
			}
			case 0x5a -> {
				int v = readDp16(cell);
				carry(ya >= v ? 1 : 0);
				nz16(ya - v & 0xffff);
			}
			case 0x7a -> addWord(ya, readDp16(cell), 0);
			case 0x9a -> addWord(ya, readDp16(cell) ^ 0xffff, 1);
			case 0xba -> setYa(nz16(readDp16(cell)));
			case 0xda -> writeDp16(cell, ya);
			default -> {
				int v = bus.read(dp(cell)); // MOV dp,dp
				bus.write(dp(fetch()), v);
			}
		}
	}

	private void shiftOrCount(int op) {
		switch (op) {
			case 0xcb -> bus.write(dp(fetch()), y);
			case 0xcc -> bus.write(fetch16(), y);
			case 0xdb -> bus.write(dp(fetch() + x), y);
			case 0xdc -> y = nz(y - 1 & 0xff);
			case 0xeb -> y = nz(bus.read(dp(fetch())));
			case 0xec -> y = nz(bus.read(fetch16()));
			case 0xfb -> y = nz(bus.read(dp(fetch() + x)));
			case 0xfc -> y = nz(y + 1 & 0xff);
			default -> {
				int kind = op >> 5;
				if ((op & 0x1f) == 0x1c) {
					a = shifted(kind, a);
					return;
				}
				int at = (op & 0x1f) == 0x0c ? fetch16()
						: dp(fetch() + ((op & 0x10) != 0 ? x : 0));
				bus.write(at, shifted(kind, bus.read(at)));
			}
		}
	}

	/** ASL, ROL, LSR, ROR, DEC, INC. */
	private int shifted(int kind, int v) {
		int carry = p & C;
		return switch (kind) {
			case 0, 1 -> {
				carry(v >> 7);
				yield nz(v << 1 & 0xff | (kind == 1 ? carry : 0));
			}
			case 2, 3 -> {
				carry(v & 1);
				yield nz(v >> 1 | (kind == 3 ? carry << 7 : 0));
			}
			case 4 -> nz(v - 1 & 0xff);
			default -> nz(v + 1 & 0xff);
		};
	}

	private void registers(int op) {
		switch (op) {
			case 0x0d -> push(p);
			case 0x2d -> push(a);
			case 0x4d -> push(x);
			case 0x6d -> push(y);
			case 0x1d -> x = nz(x - 1 & 0xff);
			case 0x3d -> x = nz(x + 1 & 0xff);
			case 0x5d -> x = nz(a);
			case 0x7d -> a = nz(x);
			case 0x8d -> y = nz(fetch());
			case 0x9d -> x = nz(s);
			case 0xad -> compare(y, fetch());
			case 0xbd -> s = x;
			case 0xcd -> x = nz(fetch());
			case 0xdd -> a = nz(y);
			case 0xed -> p ^= C;
			default -> y = nz(a);
		}
	}

	private void mixed(int op) {
		switch (op) {
			case 0x0e, 0x4e -> {
				int at = fetch16();
				int v = bus.read(at);
				nz(a - v & 0xff);
				bus.write(at, op == 0x0e ? v | a : v & ~a);
			}
			case 0x1e -> compare(x, bus.read(fetch16()));
			case 0x3e -> compare(x, bus.read(dp(fetch())));
			case 0x5e -> compare(y, bus.read(fetch16()));
			case 0x7e -> compare(y, bus.read(dp(fetch())));
			case 0x2e -> branch(bus.read(dp(fetch())) != a);
			case 0xde -> branch(bus.read(dp(fetch() + x)) != a);
			case 0x6e -> {
				int at = dp(fetch());
				int v = bus.read(at) - 1 & 0xff;
				bus.write(at, v);
				branch(v != 0);
			}
			case 0xfe -> {
				y = y - 1 & 0xff;
				branch(y != 0);
			}
			case 0x8e -> p = pull();
			case 0xae -> a = pull();
			case 0xce -> x = pull();
			case 0xee -> y = pull();
			case 0x9e -> divide();
			default -> { // DAS
				if ((p & C) == 0 || a > 0x99) {
					a = a - 0x60 & 0xff;
					p &= ~C;
				}
				if ((p & H) == 0 || (a & 0x0f) > 9) {
					a = a - 6 & 0xff;
				}
				nz(a);
			}
		}
	}

	private void flow(int op) {
		switch (op) {
			case 0x1f -> pc = read16(fetch16() + x);
			case 0x2f -> branch(true);
			case 0x3f -> {
				int to = fetch16();
				push16(pc);
				pc = to;
			}
			case 0x4f -> {
				int to = 0xff00 | fetch();
				push16(pc);
				pc = to;
			}
			case 0x5f -> pc = fetch16();
			case 0x6f -> pc = pull() | pull() << 8;
			case 0x7f -> {
				p = pull();
				pc = pull() | pull() << 8;
			}
			case 0x8f -> {
				int number = fetch();
				bus.write(dp(fetch()), number);
			}
			case 0x9f -> a = nz(a >> 4 | a << 4 & 0xf0);
			case 0xaf -> {
				bus.write(dp(x), a);
				x = x + 1 & 0xff;
			}
			case 0xbf -> {
				a = nz(bus.read(dp(x)));
				x = x + 1 & 0xff;
			}
			case 0xcf -> {
				setYa(y * a);
				nz(y);
			}
			default -> { // DAA
				if ((p & C) != 0 || a > 0x99) {
					a = a + 0x60 & 0xff;
					p |= C;
				}
				if ((p & H) != 0 || (a & 0x0f) > 9) {
					a = a + 6 & 0xff;
				}
				nz(a);
			}
		}
	}

	// ---------------------------------------------------------------- arithmetic

	private int adc(int left, int right) {
		int sum = left + right + (p & C);
		p &= ~(V | H | C);
		p |= (~(left ^ right) & (left ^ sum) & 0x80) != 0 ? V : 0;
		p |= ((left ^ right ^ sum) & 0x10) != 0 ? H : 0;
		p |= sum > 0xff ? C : 0;
		return nz(sum & 0xff);
	}

	private void addWord(int left, int right, int one) {
		int sum = left + right + one;
		p &= ~(V | H | C);
		p |= (~(left ^ right) & (left ^ sum) & 0x8000) != 0 ? V : 0;
		p |= ((left ^ right ^ sum) & 0x1000) != 0 ? H : 0;
		p |= sum > 0xffff ? C : 0;
		setYa(nz16(sum & 0xffff));
	}

	/** DIV YA,X: past a quotient of 511 the processor's method gives another result. */
	private void divide() {
		int ya = y << 8 | a;
		p &= ~(V | H);
		p |= y >= x ? V : 0;
		p |= (y & 0x0f) >= (x & 0x0f) ? H : 0;
		if (y < x << 1) {
			a = ya / x & 0xff;
			y = ya % x;
		}
		else {
			int over = ya - (x << 9);
			a = 0xff - over / (0x100 - x) & 0xff;
			y = x + over % (0x100 - x) & 0xff;
		}
		nz(a);
	}

	private void compare(int left, int right) {
		carry(left >= right ? 1 : 0);
		nz(left - right & 0xff);
	}

	private void carry(int bit) {
		p = p & ~C | bit & 1;
	}

	private int nz(int v) {
		p = p & ~(N | Z) | v & N | (v == 0 ? Z : 0);
		return v;
	}

	private int nz16(int v) {
		p = p & ~(N | Z) | v >> 8 & N | (v == 0 ? Z : 0);
		return v;
	}

	private void setYa(int v) {
		y = v >> 8 & 0xff;
		a = v & 0xff;
	}

	// ---------------------------------------------------------------- memory

	private int fetch() {
		int v = bus.read(pc);
		pc = pc + 1 & 0xffff;
		return v;
	}

	private int fetch16() {
		int low = fetch();
		return low | fetch() << 8;
	}

	private void branch(boolean taken) {
		int distance = (byte) fetch();
		if (taken) {
			pc = pc + distance & 0xffff;
		}
	}

	private int dp(int cell) {
		return ((p & P) != 0 ? 0x100 : 0) | cell & 0xff;
	}

	private int read16(int at) {
		int low = bus.read(at & 0xffff);
		return low | bus.read(at + 1 & 0xffff) << 8;
	}

	private int readDp16(int cell) {
		int low = bus.read(dp(cell));
		return low | bus.read(dp(cell + 1)) << 8;
	}

	private void writeDp16(int cell, int v) {
		bus.write(dp(cell), v & 0xff);
		bus.write(dp(cell + 1), v >> 8);
	}

	private void push(int v) {
		bus.write(0x100 | s, v);
		s = s - 1 & 0xff;
	}

	private void push16(int v) {
		push(v >> 8);
		push(v & 0xff);
	}

	private int pull() {
		s = s + 1 & 0xff;
		return bus.read(0x100 | s);
	}
}
