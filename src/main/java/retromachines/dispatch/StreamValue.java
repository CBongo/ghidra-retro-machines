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
/**
 * A symbolic value in {@link StreamWalker} (bead grm-m36q.1): what a byte or word is in terms of
 * the opcode just fetched and of the memory as it was at that fetch.
 *
 * @param kind which of the forms below
 * @param a see {@link Kind}
 * @param b see {@link Kind}
 * @param c see {@link Kind}
 * @param d see {@link Kind}
 * @param lo the low byte of a pair; a mark on the kinds that say so
 * @param hi the high byte of a pair
 */
record StreamValue(Kind kind, long a, long b, long c, long d, StreamValue lo, StreamValue hi) {

	/** The forms a value can take. */
	enum Kind {
		/** Unknown, plus the constant {@code a}. */
		UNKNOWN,
		/**
		 * The number {@code a}. When a command is run on its real bytes, {@code b} is the offset of
		 * the operand byte it was read from, and {@code c} that of the high byte of a word.
		 */
		CONST,
		/** An unknown flag; read from flag cell {@code a}, and negated when {@code b} is 1. */
		FLAG,
		/**
		 * What cell {@code a} held at the fetch, plus {@code b}; not exact when {@code c} is 1.
		 * {@code d} is 1 more than the offset of the operand added to it, if one was. {@code lo} is
		 * set when the index register the stream is read with has been added.
		 */
		START,
		/**
		 * The 16-bit pointer with its low byte in cell {@code a}, plus {@code b}; not exact when
		 * {@code c} is 1. {@code d} is 1 when the stream's saved index is included.
		 */
		POINTER,
		/**
		 * {@code a + c * (byte + b) + d} for the fetched byte; {@code c} is negative for a
		 * complemented byte, and {@code lo} is set once bits have been masked or shifted out.
		 */
		FETCHED,
		/** The table byte at {@code a}, chosen by the fetched byte (the rest as above). */
		TABLE,
		/**
		 * The stream byte {@code a} after the opcode; {@code b} is 1 when the offset is unknown,
		 * {@code c} when the byte has been changed, {@code d} when it has a table base added.
		 */
		STREAM,
		/** Two bytes, plus {@code a}. */
		PAIR
	}

	static final StreamValue UNKNOWN = of(Kind.UNKNOWN, 0);
	static final StreamValue FLAG = of(Kind.FLAG, 0);
	static final StreamValue FETCHED = new StreamValue(Kind.FETCHED, 0, 0, 1, 0, null, null);

	/** {@return a value of a kind that needs only one number} */
	static StreamValue of(Kind kind, long a) {
		return new StreamValue(kind, a, 0, 0, 0, null, null);
	}

	/** {@return the constant {@code v}} */
	static StreamValue konst(long v) {
		return of(Kind.CONST, v);
	}

	/** {@return what {@code cell} held at the fetch, plus {@code delta}} */
	static StreamValue start(long cell, long delta, boolean exact) {
		return new StreamValue(Kind.START, cell, delta, exact ? 0 : 1, 0, null, null);
	}

	/** {@return the stream byte {@code offset} after the opcode} */
	static StreamValue stream(long offset, boolean known) {
		return new StreamValue(Kind.STREAM, offset, known ? 0 : 1, 0, 0, null, null);
	}

	/** {@return whether this is of kind {@code k}} */
	boolean is(Kind k) {
		return kind == k;
	}

	/** {@return whether this is the constant {@code v}} */
	boolean isConst(long v) {
		return kind == Kind.CONST && a == v;
	}

	/** {@return whether this is an exact offset from what a cell or pointer held} */
	boolean isExact() {
		return (kind == Kind.START || kind == Kind.POINTER) && c == 0;
	}

	/** {@return whether this has moved from what the cell held} */
	boolean moved() {
		return b != 0 || c != 0 || hasIndex();
	}

	/** {@return whether this is a pointer byte to which the stream's index has been added} */
	boolean hasIndex() {
		return kind == Kind.START && lo != null;
	}

	/** {@return whether the value still depends on which byte was fetched} */
	boolean follows() {
		return is(Kind.FETCHED) || is(Kind.TABLE) ||
			(is(Kind.PAIR) && (lo.follows() || hi.follows()));
	}

	/** {@return this fetched byte shifted left} */
	StreamValue scaled(long shift) {
		return new StreamValue(Kind.FETCHED, 0, b, c << shift, d << shift, lo, null);
	}

	/** {@return this fetched byte with bits masked or shifted out: it still selects, by slot} */
	StreamValue masked() {
		return new StreamValue(Kind.FETCHED, a, b, c, d, FLAG, null);
	}

	/** {@return the word with these two bytes} */
	static StreamValue pair(StreamValue lo, StreamValue hi) {
		if (lo.is(Kind.CONST) && hi.is(Kind.CONST)) {
			boolean operand = lo.b != 0 && hi.b != 0;
			return new StreamValue(Kind.CONST, lo.a | hi.a << 8, operand ? lo.b : 0,
				operand ? hi.b : 0, 0, null, null);
		}
		if (lo.is(Kind.FETCHED) && hi.is(Kind.CONST)) {
			return new StreamValue(Kind.FETCHED, lo.a + (hi.a << 8), lo.b, lo.c, lo.d, lo.lo, null);
		}
		return new StreamValue(Kind.PAIR, 0, 0, 0, 0, lo, hi);
	}

	/** {@return byte {@code i} of this} */
	StreamValue part(int i) {
		return switch (kind) {
			case CONST -> i == 0 && a < 0x100 && c == 0 ? this : konst((a >> (8 * i)) & 0xff);
			case FETCHED -> i > 0 ? konst(a >> 8 & 0xff)
					: c == 1 ? new StreamValue(Kind.FETCHED, 0, a + b + d & 0xff, 1, 0, lo, null)
							: new StreamValue(Kind.FETCHED, 0, b, c, a + d, lo, null);
			case PAIR -> a != 0 ? UNKNOWN : i == 0 ? lo : hi;
			case POINTER -> UNKNOWN;
			case UNKNOWN, FLAG, START, TABLE, STREAM -> i == 0 ? this : konst(0);
		};
	}
}
