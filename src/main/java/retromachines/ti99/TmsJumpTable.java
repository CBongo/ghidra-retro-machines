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

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.function.IntPredicate;
import java.util.function.IntUnaryOperator;

/**
 * The table behind a computed jump (bead grm-1.12.37). Pure logic.
 * <p>
 * The decompiler does not know that the CPU reads words at even addresses only, nor often how long a table is. In
 * 90 cartridges it got 17 of about 55 tables wrong. So this looks back from the {@code B} for the word that is
 * loaded from a table, and does with each word of the table what the code does with it on the way to the jump:
 * nothing, when the words are addresses, or for instance {@code ANDI R2,>FF / AI R2,>6606}. The table ends before a word that
 * leads to no code, at the first address that it leads to, where the table of another
 * jump begins, or at the limit that a {@code CI} gives.
 * <p>
 * Without such a load, {@code B @x(Rn)} can jump into a row of {@code B @y} or {@code JMP}, and {@code B *Rn}
 * into pieces of code of one size (bead grm-1.12.45).
 *
 * @param start the address of the first word, or -1 for a row of jumps
 * @param words how many words the table has
 * @param width how many words an entry has; the first one leads to the target
 * @param targets where the jump goes, without duplicates
 */
record TmsJumpTable(int start, int words, int width, List<Integer> targets) {

	/** A table with one word in each entry. */
	TmsJumpTable(int start, int words, List<Integer> targets) {
		this(start, words, 1, targets);
	}

	private static final int MAX_BACK = 16;
	private static final int MAX_WORDS = 256;
	private static final int NO_JUMP = -2;
	private static final int END = -3;
	private static final int NONE = -1;

	private static final int JLT = 0x11;
	private static final int JEQ = 0x13;
	private static final int JGT = 0x15;
	private static final int JNE = 0x16;
	private static final int JH = 0x1B;

	/** An instruction, where it is, and what runs after it. */
	private record Step(int at, TmsCode code, int next) {
	}

	/** What the code around the jump needs to know about memory. */
	interface View {
		/** The word at an even address, or a negative number where there is none. */
		int word(int address);

		/** The start of the instruction that ends before {@code address}, or -1. */
		int before(int address);

		/** Whether {@code address} is in an instruction. */
		boolean isCode(int address);

		/** Whether the table of a jump begins at {@code address}: see {@link #starts}. */
		boolean isStart(int address);
	}

	/**
	 * The tables in the simplest form, {@code MOV @x(Rn),Rm / B *Rm}, perhaps with a conditional jump
	 * between. Tables often follow each other, and nothing else tells where one ends. This looks at
	 * all words, so that it makes no difference what is disassembled already.
	 */
	static Set<Integer> starts(IntUnaryOperator memory) {
		Set<Integer> starts = new HashSet<>();
		for (int at = 0x2000; at < 0xFFFA; at += 2) {
			int op = memory.applyAsInt(at);
			if (op >> 12 != 0xC || (op & 0x0C30) != 0x0020 || (op & 15) == 0) {
				continue;
			}
			int b = 0x0450 | (op >> 6 & 15);
			int next = memory.applyAsInt(at + 4);
			if (next == b || (next >= 0x1100 && next < 0x1D00 && memory.applyAsInt(at + 6) == b)) {
				starts.add(memory.applyAsInt(at + 2) + 1 & 0xFFFE);
			}
		}
		return starts;
	}

	/** Reads the table of the {@code B} at {@code jump}, or returns null. */
	static TmsJumpTable at(View view, int jump) {
		TmsCode b = TmsCode.at(view::word, jump);
		if (b == null || !b.isB() || b.source().mode() == 0 || b.source().mode() == 3 ||
			b.source().register() == 0 || (b.source().mode() == 1 && b.source().register() == TmsCode.LINK)) {
			return null;
		}
		int base = b.source().mode() == 2 ? b.source().address() : 0;
		int register = b.source().register();
		List<Step> back = back(view, jump);
		int load = lastWrite(back, 0, register, true);
		TmsJumpTable table = load < 0 ? null : read(view, back, load, register, base);
		return table != null ? table : base != 0 ? row(view, base) : pieces(view, back, register);
	}

	/** The instructions before {@code jump}, the nearest first, up to a call. */
	private static List<Step> back(View view, int jump) {
		List<Step> steps = new ArrayList<>();
		int at = jump;
		while (steps.size() < MAX_BACK) {
			int before = view.before(at);
			TmsCode c = before < 0 ? null : TmsCode.at(view::word, before);
			if (c != null && (c.isB() || c.isRtwp() || (c.op() & 0xFF00) == 0x1000)) {
				before = jumpTo(view, before, at);
				c = before < 0 ? null : TmsCode.at(view::word, before);
			}
			if (c == null || c.isBl()) {
				break;
			}
			steps.add(new Step(before, c, at));
			at = before;
		}
		return steps;
	}

	/** The conditional jump to {@code target} that is nearest before {@code from}, or -1. */
	private static int jumpTo(View view, int from, int target) {
		int at = from;
		for (int i = 0; i < MAX_BACK; i++) {
			at = view.before(at);
			TmsCode c = at < 0 ? null : TmsCode.at(view::word, at);
			if (c == null) {
				return NONE;
			}
			if (c.isJump() && jumpTarget(at, c) == target) {
				return at;
			}
		}
		return NONE;
	}

	private static int jumpTarget(int at, TmsCode c) {
		return at + 2 + 2 * (byte) c.op();
	}

	/** Whether {@code c} changes {@code register}. */
	private static boolean writes(TmsCode c, int register) {
		if (c.op() >= 0x0200 && c.op() < 0x0280) { // LI, AI, ANDI, ORI
			return (c.op() & 15) == register;
		}
		for (TmsCode.Operand o : new TmsCode.Operand[] { c.source(), c.dest() }) {
			if (o != null && o.register() == register && (o.mode() == 3 || (o.mode() == 0 && o.write()))) {
				return true;
			}
		}
		return false;
	}

	private static boolean isMove(TmsCode c, int register) {
		return c.op() >> 12 == 0xC && c.dest().mode() == 0 && c.dest().register() == register;
	}

	/** Whether {@code c} is {@code MOV *Rn+,x} with this register. */
	private static boolean isNextWord(TmsCode c, int register) {
		return c.op() >> 12 == 0xC && c.source().mode() == 3 && c.source().register() == register;
	}

	/** The index of the {@code MOV} that loads {@code register}. The others before it are arithmetic. */
	private static int lastWrite(List<Step> back, int from, int register, boolean arithmetic) {
		for (int i = from; i < back.size(); i++) {
			TmsCode c = back.get(i).code();
			if (isMove(c, register)) {
				return i;
			}
			if (writes(c, register) && (!arithmetic || apply(c, register, 0) < 0)) {
				return NONE;
			}
		}
		return NONE;
	}

	/** What {@code c} makes of {@code value} in {@code register}, or -1 when that is not known. */
	private static int apply(TmsCode c, int register, int value) {
		int op = c.op();
		if (op >> 12 == 0xA && c.source().mode() == 0 && c.source().register() == register &&
			c.dest().mode() == 0) {
			return 2 * value & 0xFFFF;
		}
		if ((op & 15) != register) {
			return NONE;
		}
		int n = op >> 4 & 15;
		return switch (op & 0xFFF0) {
			case 0x0220 -> value + c.immediate() & 0xFFFF;
			case 0x0240 -> value & c.immediate();
			case 0x0580 -> value + 1 & 0xFFFF;
			case 0x05C0 -> value + 2 & 0xFFFF;
			case 0x0600 -> value - 1 & 0xFFFF;
			case 0x0640 -> value - 2 & 0xFFFF;
			case 0x06C0 -> (value << 8 | value >> 8) & 0xFFFF;
			default -> n == 0 ? NONE : switch (op >> 8) {
				case 0x08 -> (short) value >> n & 0xFFFF;
				case 0x09 -> value >> n;
				case 0x0A -> value << n & 0xFFFF;
				default -> NONE;
			};
		};
	}

	private static TmsJumpTable read(View view, List<Step> back, int load, int register, int base) {
		TmsCode.Operand from = back.get(load).code().source();
		int start = NONE;
		int limit = MAX_WORDS;
		boolean one = false; // the code goes through the table entry by entry, up to a 0
		int width = 1;
		if (from.mode() == 2 && from.register() != 0) {
			start = from.address();
			limit = limit(view, back, load, from.register());
		}
		else if (from.mode() == 1 || from.mode() == 3) {
			int r = from.register();
			for (int i = load + 1; i < back.size() && start < 0; i++) {
				TmsCode c = back.get(i).code();
				if ((c.op() & 0xFFF0) == 0x0220 || (c.op() & 0xFFF0) == 0x0200) { // AI, LI
					if ((c.op() & 15) == r) {
						start = c.immediate();
						one = (c.op() & 0xFFF0) == 0x0200 && from.mode() == 3 && r != register &&
							back.subList(load + 1, i).stream().noneMatch(s -> writes(s.code(), r));
						if (one) {
							// MOV *R4+,R8 / MOV *R4+,R10 / B *R8 (bead grm-1.12.42)
							width += (int) back.subList(0, load).stream().filter(s -> isNextWord(s.code(), r)).count();
						}
					}
				}
				else if (writes(c, r) && c.op() >> 12 != 0xA) { // A Rx,Rn between LI Rn and this
					return null;
				}
			}
		}
		if (start < 0) {
			return null;
		}
		start = start + 1 & 0xFFFE; // the CPU leaves out bit 0; the index is odd when the address is
		return words(view, back, load, register, base, start, limit, one, width);
	}

	private static TmsJumpTable words(View view, List<Step> back, int load, int register, int base, int start,
			int limit, boolean one, int width) {
		List<Integer> targets = new ArrayList<>();
		int lowest = 0x10000;
		int count = 0;
		int end = 0;
		for (; count < limit; count++) {
			int at = start + 2 * width * count;
			int word = at >= lowest || view.isCode(at) || (count > 0 && view.isStart(at)) ? NONE : view.word(at);
			int target = word < 0 ? NONE : follow(back, load, register, word);
			if (target == END && one) {
				end = 1;
				break;
			}
			if (target == NO_JUMP || target == END) {
				continue;
			}
			target = target < 0 ? NONE : target + base & 0xFFFF;
			if (!isTarget(view, target) || (target >= start && target <= at + 1)) {
				break;
			}
			if (target > at) {
				lowest = Math.min(lowest, target);
			}
			if (!targets.contains(target)) {
				targets.add(target);
			}
		}
		return targets.size() < 2 ? null : new TmsJumpTable(start, width * count + end, width, List.copyOf(targets));
	}

	private static boolean isTarget(View view, int target) {
		return target >= 0 && (target & 1) == 0 && TmsCode.at(view::word, target) != null &&
			view.word(target) >= 0x0200; // less is no instruction
	}

	/**
	 * What becomes of {@code word} between the load and the jump: the register at the jump, or
	 * {@link #END} when the word is 0 and the code tests for that, or {@link #NO_JUMP} when a condition
	 * leads elsewhere.
	 */
	private static int follow(List<Step> back, int load, int register, int word) {
		int value = word;
		boolean fresh = true; // the status is that of the value
		for (int i = load - 1; i >= 0; i--) {
			TmsCode c = back.get(i).code();
			if (c.isJump()) {
				int kind = c.op() >> 8;
				boolean known = fresh && back.get(i).next() == back.get(i).at() + 2; // else this way is by the jump
				if (known && kind == JEQ && value == 0) {
					return i == load - 1 ? END : NO_JUMP;
				}
				if (known && ((kind == JLT && value >= 0x8000) || (kind == JGT && value > 0 && value < 0x8000))) {
					return NO_JUMP;
				}
				continue;
			}
			if (writes(c, register)) {
				value = apply(c, register, value);
				fresh = true;
			}
			else {
				fresh = false;
			}
		}
		return value;
	}

	/** How many words an index that is compared with a constant can reach. */
	private static int limit(View view, List<Step> back, int load, int index) {
		int at = back.get(load).at();
		for (int i = 0; i < MAX_BACK; i++) { // a loop over the table
			TmsCode c = TmsCode.at(view::word, at);
			if (c == null || c.isB()) {
				break;
			}
			at += c.length();
			if (c.op() == (0x0280 | index) && view.word(at) >> 8 == JNE) {
				return Math.min(MAX_WORDS, c.immediate() / 2);
			}
		}
		for (int i = 0; i < back.size() - 1; i++) {
			TmsCode c = back.get(i + 1).code();
			if (c.op() != (0x0280 | index)) { // CI
				if (i + 1 > load && writes(c, index)) {
					break;
				}
				continue;
			}
			int kind = back.get(i).code().op() >> 8;
			int n = c.immediate();
			if (kind == JH || kind == JGT) {
				return Math.min(MAX_WORDS, n / 2 + 1);
			}
		}
		return MAX_WORDS;
	}

	/**
	 * {@code MOVB x,R6 / SRL R6,5 / AI R6,base / B *R6}: a number selects one of the pieces of code at
	 * {@code base}, here of 8 bytes. Each begins with a {@code B} or {@code BL}, but the last one can be any
	 * code.
	 */
	private static TmsJumpTable pieces(View view, List<Step> back, int register) {
		if (back.size() < 2 || back.get(0).code().op() != (0x0220 | register)) { // AI
			return null;
		}
		int shift = back.get(1).code().op();
		int n = shift >> 4 & 15;
		if ((shift & 0xFF0F) != (0x0900 | register) || n < 2 || n > 6) { // SRL
			return null;
		}
		boolean isByte = false;
		for (int i = 2; i < back.size(); i++) {
			TmsCode c = back.get(i).code();
			if (writes(c, register)) {
				isByte = c.op() >> 12 == 0xD && c.dest().mode() == 0 && c.dest().register() == register;
				break;
			}
		}
		int size = 1 << (8 - n);
		int base = back.get(0).code().immediate();
		if (!isByte || (base & 1) != 0) {
			return null;
		}
		List<Integer> targets = new ArrayList<>();
		for (int at = base; targets.size() < MAX_WORDS && isTarget(view, at); at += size) {
			targets.add(at);
			int op = view.word(at);
			if (op != 0x0460 && op != 0x06A0) {
				break;
			}
		}
		return targets.size() < 3 ? null : new TmsJumpTable(NONE, 0, List.copyOf(targets));
	}

	/** Jumps in a row at {@code base}. */
	private static TmsJumpTable row(View view, int base) {
		List<Integer> targets = new ArrayList<>();
		int first = view.word(base);
		int step = first == 0x0460 ? 4 : first >= 0x1000 && first < 0x1100 ? 2 : 0;
		if (step == 0 || (base & 1) != 0) {
			return null;
		}
		for (int at = base; targets.size() < MAX_WORDS; at += step) {
			int word = view.word(at);
			if (step == 4 ? word != 0x0460 : word < 0x1000 || word >= 0x1100) {
				break;
			}
			targets.add(at);
		}
		return targets.size() < 2 ? null : new TmsJumpTable(NONE, 0, List.copyOf(targets));
	}
}
