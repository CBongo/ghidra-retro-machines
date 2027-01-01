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

import java.util.function.Consumer;
import java.util.function.UnaryOperator;

import retromachines.dispatch.HandlerRuns.Run;
import retromachines.spc700.SpcSnapshotLoader;

/**
 * What a value is, in terms of the operands of a command and of the memory before it (bead
 * grm-m36q.4). {@link FormulaFinder} finds them; {@link Op} says what each kind means.
 *
 * @param op the kind
 * @param x the first part, or null
 * @param y the second part, or null
 * @param z the third part, or null
 * @param n a number, an address or an operand's offset
 */
record Formula(Op op, Formula x, Formula y, Formula z, int n) {

	/** The kinds. Words are 16 bits, low byte first. */
	enum Op {
		/** The number {@code n}. */
		NUMBER(""),
		/** The operand byte at {@code n}. */
		BYTE(""),
		/** The same, with its sign extended. */
		SIGNED(""),
		/** The operand word at {@code n}. */
		WORD(""),
		/** The address of the command. */
		HERE(""),
		/** The address the interpreter's index counts from: the start of the stream's block. */
		BASE(""),
		/** The byte in the cell at {@code n}. */
		CELL8(""),
		/** The word in the cell at {@code n}. */
		CELL16(""),
		/** The index that chooses the stream. */
		INDEX(""),
		/** The byte at address {@code x}. */
		LOAD8(""),
		/** The word at address {@code x}. */
		LOAD16(""),
		/** The sound chip's register {@code n}, or the one that {@code x} chooses. */
		DSP(""),
		/** What was on top of the interpreter's stack, and is taken off it. */
		POP(""),
		ADD("+"),
		SUB("-"),
		MUL("*"),
		DIV("/"),
		MOD("%"),
		SDIV("/"),
		SMOD("%"),
		SHL("<<"),
		SHR(">>"),
		SAR(">>"),
		AND("&"),
		/** {@code x} without the bits of {@code y}. */
		CLEAR("& ~"),
		OR("|"),
		XOR("^"),
		NOT("~"),
		NEG("-"),
		EQ("=="),
		NE("!="),
		LT("<"),
		LE("<="),
		SLT("<"),
		SLE("<="),
		/** The step from {@code y} to {@code x} in {@code z} steps, in 1/256, rounded to 0. */
		STEP(""),
		/** {@code y} if {@code x} is not 0, else {@code z}. */
		IF("");

		final String sign;

		Op(String sign) {
			this.sign = sign;
		}

		/** {@return whether the order of the two parts does not matter} */
		boolean commutes() {
			return this == ADD || this == MUL || this == AND || this == OR || this == XOR ||
				this == EQ || this == NE;
		}

		/** {@return whether the parts are taken as signed numbers} */
		boolean signed() {
			return this == SDIV || this == SMOD || this == SAR || this == SLT || this == SLE;
		}

		/** {@return whether the result is 0 or 1} */
		boolean compares() {
			return this == EQ || this == NE || this == LT || this == LE || this == SLT ||
				this == SLE;
		}

		/**
		 * Works out {@code x op y}.
		 *
		 * @param x the first number, not negative
		 * @param y the second
		 * @param bits how wide they are, 8 or 16
		 * @return the result, or -1 when there is none: a division by zero
		 */
		int apply(int x, int y, int bits) {
			int sx = bits == 8 ? (byte) x : (short) x;
			int sy = bits == 8 ? (byte) y : (short) y;
			return switch (this) {
				case ADD -> x + y & 0xffff;
				case SUB -> x - y & 0xffff;
				case MUL -> x * y & 0xffff;
				case DIV -> y == 0 ? -1 : x / y;
				case MOD -> y == 0 ? -1 : x % y;
				case SDIV -> y == 0 ? -1 : sx / sy & 0xffff;
				case SMOD -> y == 0 ? -1 : sx % sy & 0xffff;
				case SHL -> y >= 16 ? 0 : x << y & 0xffff;
				case SHR -> y >= 16 ? 0 : x >> y;
				case SAR -> sx >> Math.min(y, 15) & 0xffff;
				case AND -> x & y;
				case CLEAR -> x & ~y;
				case OR -> x | y;
				case XOR -> x ^ y;
				case EQ -> x == y ? 1 : 0;
				case NE -> x != y ? 1 : 0;
				case LT -> x < y ? 1 : 0;
				case LE -> x <= y ? 1 : 0;
				case SLT -> sx < sy ? 1 : 0;
				case SLE -> sx <= sy ? 1 : 0;
				default -> throw new IllegalStateException(name());
			};
		}
	}

	/** How the parts of a command are written. */
	interface Names {

		/** {@return the cell of {@code size} bytes at {@code addr}} */
		String cell(int addr, int size);

		/** {@return the operand of {@code size} bytes at {@code offset}} */
		String operand(int offset, int size, boolean signed);

		/**
		 * {@return the name of the variable at {@code offset} from where the word at {@code cell}
		 * points, or null when there is none}
		 */
		default String variable(int cell, int offset) {
			return null;
		}
	}

	/** So many registers of the sound chip are for one voice. */
	private static final int VOICE_REGISTERS = 10;

	/** Names a cell by its address, and an operand by its place. */
	static final Names PLAIN = new Names() {
		@Override
		public String cell(int addr, int size) {
			return String.format("$%02x", addr);
		}

		@Override
		public String operand(int offset, int size, boolean signed) {
			return (signed ? "signed " : "") + (offset == 0 ? "opcode" : "arg" + offset);
		}
	};

	/** {@return the step from {@code from} to {@code to} in {@code steps} steps, in 1/256} */
	static int step(int to, int from, int steps) {
		return (to - from) * 0x100 / steps & 0xffff;
	}

	/** {@return the constant {@code n}} */
	static Formula number(int n) {
		return of(Op.NUMBER, n);
	}

	/** {@return an operand, a cell or another thing with a number} */
	static Formula of(Op op, int n) {
		return new Formula(op, null, null, null, n);
	}

	/** {@return an operation on one value} */
	static Formula of(Op op, Formula x) {
		return new Formula(op, x, null, null, 0);
	}

	/** {@return an operation on two values} */
	static Formula of(Op op, Formula x, Formula y) {
		return new Formula(op, x, y, null, 0);
	}

	/** {@return {@code x} plus {@code n}, which is taken as negative from 0xff00 on} */
	static Formula plus(Formula x, int n) {
		return (n & 0xffff) == 0 ? x : of(Op.ADD, x, number(n & 0xffff));
	}

	/** {@return {@code x} plus {@code y}, with an operand last} */
	static Formula sum(Formula x, Formula y) {
		boolean operand = x.op == Op.BYTE || x.op == Op.SIGNED || x.op == Op.WORD;
		return operand ? of(Op.ADD, y, x) : of(Op.ADD, x, y);
	}

	/** {@return whether this is the number {@code v}} */
	boolean isNumber(int v) {
		return op == Op.NUMBER && n == v;
	}

	/** {@return whether this is where the stream is, or its block} */
	boolean isPosition() {
		return op == Op.HERE || op == Op.BASE;
	}

	/** {@return whether this has a word in it, not only bytes and numbers} */
	boolean isWide() {
		return switch (op) {
			case SIGNED, WORD, HERE, BASE, CELL16, LOAD16, POP, STEP -> true;
			case NUMBER, BYTE, CELL8, INDEX, LOAD8, DSP -> false;
			default -> !op.compares() && ((x != null && x.isWide()) || (y != null && y.isWide()) ||
				(z != null && z.isWide()));
		};
	}

	/** {@return this with every part replaced as {@code by} says, the outermost first} */
	Formula replace(UnaryOperator<Formula> by) {
		Formula f = by.apply(this);
		if (!f.equals(this)) {
			return f;
		}
		return new Formula(op, x == null ? null : x.replace(by), y == null ? null : y.replace(by),
			z == null ? null : z.replace(by), n);
	}

	/** {@return whether {@code f} is this or a part of it} */
	boolean has(Formula f) {
		return equals(f) || (x != null && x.has(f)) || (y != null && y.has(f)) ||
			(z != null && z.has(f));
	}

	/** {@return whether {@code f} is a part of this other than in the address of a load} */
	boolean moves(Formula f) {
		return equals(f) || (op != Op.LOAD8 && op != Op.LOAD16 &&
			((x != null && x.moves(f)) || (y != null && y.moves(f)) || (z != null && z.moves(f))));
	}

	/** {@return the constant this adds to {@code base}, or null if it is something else} */
	Integer distanceFrom(Formula base) {
		return equals(base) ? Integer.valueOf(0)
				: op == Op.ADD && x.equals(base) && y.op == Op.NUMBER
						? Integer.valueOf((short) y.n) : null;
	}

	/** {@return a comparison that is 0 where this is 1} */
	Formula negated() {
		return switch (op) {
			case EQ -> of(Op.NE, x, y);
			case NE -> of(Op.EQ, x, y);
			case LT -> of(Op.LE, y, x);
			case LE -> of(Op.LT, y, x);
			case SLT -> of(Op.SLE, y, x);
			case SLE -> of(Op.SLT, y, x);
			default -> of(Op.EQ, this, number(0));
		};
	}

	/** Shows this and every part of it to {@code to}. */
	void visit(Consumer<Formula> to) {
		to.accept(this);
		for (Formula part : new Formula[] { x, y, z }) {
			if (part != null) {
				part.visit(to);
			}
		}
	}

	/**
	 * Works out the value in one run.
	 *
	 * @param r the run
	 * @return the value, or -1 when there is none
	 */
	int in(Run r) {
		int a = x == null ? 0 : x.in(r);
		if (a < 0) {
			return -1;
		}
		return switch (op) {
			case NUMBER -> n;
			case BYTE -> r.stream[n];
			case SIGNED -> (byte) r.stream[n] & 0xffff;
			case WORD -> r.stream[n] | r.stream[n + 1] << 8;
			case HERE -> r.at;
			case BASE -> r.base;
			case CELL8 -> r.before(n);
			case CELL16 -> r.before(n) | r.before(n + 1) << 8;
			case INDEX -> r.x;
			case LOAD8 -> r.before(a);
			case LOAD16 -> r.before(a) | r.before(a + 1) << 8;
			case POP, DSP -> -1;
			case NOT -> ~a & 0xffff;
			case NEG -> -a & 0xffff;
			case IF -> a != 0 ? y.in(r) : z.in(r);
			case STEP -> {
				int b = y.in(r);
				int c = z.in(r);
				yield b < 0 || c <= 0 ? -1 : step(a, b, c);
			}
			default -> {
				int b = y.in(r);
				yield b < 0 ? -1 : op.apply(a, b, x.isWord() || y.isWord() ? 16 : 8);
			}
		};
	}

	/**
	 * Fills in the operands of one command.
	 *
	 * @param bytes the command
	 * @return this with every part worked out that depends on nothing else
	 */
	Formula with(int[] bytes) {
		if (op == Op.BYTE || op == Op.SIGNED) {
			return n >= bytes.length ? this
					: number(op == Op.BYTE ? bytes[n] : (byte) bytes[n] & 0xffff);
		}
		if (op == Op.WORD) {
			return n + 1 >= bytes.length ? this : number(bytes[n] | bytes[n + 1] << 8);
		}
		if (x == null) {
			return this;
		}
		Formula a = x.with(bytes);
		if (op == Op.IF && a.op == Op.NUMBER) {
			return a.n != 0 ? y.with(bytes) : z.with(bytes);
		}
		Formula b = y == null ? null : y.with(bytes);
		if (op.sign.isEmpty() || y == null || a.op != Op.NUMBER || b.op != Op.NUMBER) {
			return op == Op.ADD && b.isNumber(0) ? a
					: new Formula(op, a, b, z == null ? null : z.with(bytes), n);
		}
		int v = op.apply(a.n, b.n, x.isWord() || y.isWord() ? 16 : 8);
		return v < 0 ? of(op, a, b) : number(v);
	}

	/** Whether this is taken as 16 bits wide when it is a part of a signed operation. */
	private boolean isWord() {
		return isWide() || (op == Op.NUMBER && n > 0xff);
	}

	/** {@return this in words} */
	String text(Names names) {
		return switch (op) {
			case NUMBER -> hex(n);
			case BYTE -> names.operand(n, 1, false);
			case SIGNED -> names.operand(n, 1, true);
			case WORD -> names.operand(n, 2, false);
			case HERE -> "here";
			case BASE -> "base";
			case CELL8 -> names.cell(n, 1);
			case CELL16 -> names.cell(n, 2);
			case INDEX -> "X";
			case LOAD8 -> x.variable(names) != null ? byteOf(x.variable(names))
					: "byte[" + x.text(names) + "]";
			case LOAD16 -> x.variable(names) != null ? x.variable(names)
					: "word[" + x.text(names) + "]";
			case POP -> "pop()";
			case DSP -> "DSP " + (x == null ? SpcSnapshotLoader.dspName(n) : voiceRegister(names));
			case NOT, NEG -> op.sign + x.part(names);
			case STEP -> "(" + x.part(names) + " - " + y.part(names) + ") * 0x100 /s " +
				z.part(names);
			case IF -> x.text(names) + " ? " + y.part(names) + " : " + z.part(names);
			case ADD -> variable(names) != null ? "&" + variable(names)
					: y.op == Op.NUMBER && y.n >= 0xff00
					? (x.op == Op.ADD ? x.text(names) : x.part(names)) + " - " + hex(0x10000 - y.n)
					: sum(names);
			case CLEAR -> x.part(names) + " & ~" + y.part(names);
			default -> x.part(names) + " " + op.sign + (op.signed() ? "s " : " ") + y.part(names);
		};
	}

	/** A parameter is always pushed as a word, but a local variable can be a byte. */
	private static String byteOf(String variable) {
		return variable.startsWith("param") ? "low(" + variable + ")" : "byte " + variable;
	}

	/** The variable this is the address of, or null. */
	private String variable(Names names) {
		return op == Op.ADD && x.op == Op.CELL16 && y.op == Op.NUMBER ? names.variable(x.n, y.n)
				: null;
	}

	/** A register of the voice that an index chooses: {@code ADSR1[...]}. */
	private String voiceRegister(Names names) {
		boolean sum = x.op == Op.ADD && x.y.op == Op.NUMBER;
		int reg = sum ? x.y.n : 0;
		return reg >= VOICE_REGISTERS ? "[" + x.text(names) + "]"
				: SpcSnapshotLoader.dspName(reg).substring("V0".length()) + "[" +
					(sum ? x.x : x).text(names) + "]";
	}

	private String sum(Names names) {
		String right = y.part(names);
		String left = x.op == Op.ADD ? x.text(names) : x.part(names);
		return right.startsWith("-") ? left + " - " + right.substring(1) : left + " + " + right;
	}

	/** {@return this in words, in parentheses when it has more than one part} */
	String part(Names names) {
		boolean whole = x == null || op == Op.LOAD8 || op == Op.LOAD16 || op == Op.DSP;
		return whole ? text(names) : "(" + text(names) + ")";
	}

	/** {@return {@code n} in decimal when it is a digit, else in hex} */
	static String hex(int n) {
		return n < 10 ? Integer.toString(n) : String.format("0x%x", n);
	}
}
