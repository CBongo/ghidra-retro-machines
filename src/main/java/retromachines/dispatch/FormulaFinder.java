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

import java.nio.IntBuffer;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.SortedSet;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.function.IntUnaryOperator;

import retromachines.dispatch.Formula.Op;
import retromachines.dispatch.HandlerRuns.Run;

/**
 * Finds the formula behind a value that many runs of a handler have given (bead grm-m36q.4): the
 * simplest one that is right in every run.
 *
 * <p>The terms are what the handler has read: operands, cells, and bytes and words in memory whose
 * address is itself a formula. A value is tried as a number, a term, a term and a number, two
 * terms, and bits of two terms. When nothing fits, the runs are divided by the way a branch went,
 * and each part is tried; the condition must then have a formula too.
 *
 * <p>Nothing here looks at instructions, so two handlers that do the same in different ways get the
 * same formula.
 */
final class FormulaFinder {

	/** Fewer runs than this prove nothing. */
	static final int MIN_RUNS = 12;
	private static final int MAX_TERMS = 60;
	private static final int MAX_DEPTH = 2;
	/** One in so many runs has to write at a place. */
	private static final int PLACES = 16;
	/** A run that touches more addresses than this is in a loop. */
	private static final int MAX_SET = 12;
	private static final Op[] PAIRS = { Op.ADD, Op.SUB, Op.AND, Op.OR, Op.XOR, Op.MUL, Op.SHL,
		Op.SHR, Op.SAR, Op.CLEAR };
	/** The parts of a byte that are most often tested for zero. */
	private static final int[] ZERO_TESTS =
		{ 0x7f, 0x3f, 0x1f, 0x0f, 0x07, 0x03, 0xf0, 0xe0, 0xc0, 0x70, 0x60, 0x30 };
	/** Tried last: what a division by zero gives is not looked at, and may be the point. */
	private static final Op[] DIVISIONS = { Op.DIV, Op.MOD, Op.SDIV, Op.SMOD };
	private static final Op[] TESTS = { Op.EQ, Op.NE, Op.LT, Op.LE, Op.SLT, Op.SLE };

	/** Something with a known value in each run. */
	private static final class Term {
		final Formula formula;
		final int[] values;
		final int size;

		Term(Formula formula, int[] values, int size) {
			this.formula = formula;
			this.values = values;
			this.size = size;
		}
	}

	private final HandlerRuns.Run[] runs;
	private final boolean dsp;
	private final int[] all;
	private final List<Term> terms = new ArrayList<>();
	/** The terms, without what a place held that is looked at just now. */
	private final List<Term> inputs;
	/** The conditions of the branches, which are the same for everything a handler changes. */
	private final Map<List<Object>, Optional<Formula>> conditions = new HashMap<>();
	private final List<Set<IntBuffer>> known = List.of(new HashSet<>(), new HashSet<>());
	private final Map<Integer, boolean[]> taken = new HashMap<>();
	private final Map<Integer, boolean[]> passed = new HashMap<>();
	/** The memory that is read or written at addresses that differ from run to run. */
	private final List<SortedSet<Integer>> far = new ArrayList<>();

	/**
	 * Collects the terms.
	 *
	 * @param runs the runs of one handler
	 * @param cells the cells that instructions name themselves
	 * @param severalOpcodes whether the runs have different opcode bytes
	 * @param indexed whether the X register chooses the stream
	 * @param dsp whether there is a sound chip whose registers are 16 apart
	 */
	FormulaFinder(List<Run> runs, SortedSet<Integer> cells, boolean severalOpcodes,
			boolean indexed, boolean dsp) {
		this.dsp = dsp;
		this.runs = runs.toArray(new Run[0]);
		all = new int[this.runs.length];
		Arrays.setAll(all, i -> i);
		// a table that happens to lie behind the stream in a run or two is no operand
		int[] reaches = runs.stream().mapToInt(r -> r.reach).sorted().toArray();
		int reach = reaches[Math.max(0, reaches.length - MIN_RUNS / 2)];
		SortedSet<Integer> read = new TreeSet<>();
		Set<Integer> branches = new TreeSet<>();
		for (Run r : runs) {
			for (int c : r.reads) {
				if (cells.contains(c)) {
					read.add(c);
				}
			}
			branches.addAll(r.branches.keySet());
			SortedSet<Integer> away = new TreeSet<>(r.reads);
			away.removeAll(cells);
			far.add(away);
		}
		for (int k = severalOpcodes ? 0 : 1; k <= reach; k++) {
			int at = k;
			add(Formula.of(Op.BYTE, k), 1, i -> this.runs[i].stream[at]);
			if (k > 0 && k < reach) {
				add(Formula.of(Op.WORD, k), 2,
					i -> this.runs[i].stream[at] | this.runs[i].stream[at + 1] << 8);
			}
			if (k > 0) {
				add(Formula.of(Op.SIGNED, k), 2, i -> (byte) this.runs[i].stream[at] & 0xffff);
			}
		}
		for (int c : read) {
			add(Formula.of(Op.CELL8, c), 1, i -> this.runs[i].before(c));
			if (read.contains(c + 1)) {
				add(Formula.of(Op.CELL16, c), 2, i -> word(this.runs[i], c));
			}
		}
		if (indexed) {
			add(Formula.of(Op.INDEX, 0), 1, i -> this.runs[i].x);
		}
		Formula here = Formula.of(Op.HERE, 0);
		Formula base = Formula.of(Op.BASE, 0);
		add(here, 2, i -> this.runs[i].at);
		if (runs.stream().anyMatch(r -> r.base != r.at)) {
			add(base, 2, i -> this.runs[i].base);
			add(Formula.of(Op.SUB, here, base), 1, i -> this.runs[i].at - this.runs[i].base);
		}
		for (int layer = 0; layer < 2; layer++) {
			addLoads();
		}
		for (int pc : branches) {
			boolean[] went = new boolean[all.length];
			boolean[] was = new boolean[all.length];
			for (int i : all) {
				Boolean b = this.runs[i].branches.get(pc);
				went[i] = b != null && b;
				was[i] = b != null && !b;
			}
			taken.put(pc, went);
			passed.put(pc, was);
		}
		// where the stream happens to be decides nothing
		inputs = terms.stream().filter(t -> !isPosition(t)).toList();
	}

	private static boolean isPosition(Term t) {
		return t.formula.isPosition() || (t.formula.x() != null && t.formula.x().isPosition());
	}

	private static int word(Run r, int addr) {
		return r.before(addr) | r.before(addr + 1) << 8;
	}

	private void add(Formula f, int size, IntUnaryOperator value) {
		if (terms.size() >= MAX_TERMS) {
			return;
		}
		int[] v = new int[all.length];
		Arrays.setAll(v, value);
		if (known.get(size - 1).add(IntBuffer.wrap(v))) {
			terms.add(new Term(f, v, size));
		}
	}

	private void addLoads() {
		for (Term at : addresses(far, 3)) {
			int both = 0;
			int one = 0;
			for (int i : all) {
				if (far.get(i).contains(at.values[i])) {
					one++;
					both += far.get(i).contains(at.values[i] + 1 & 0xffff) ? 1 : 0;
				}
			}
			boolean pair = both * 4 >= one * 3;
			add(Formula.of(Op.LOAD8, at.formula), 1, i -> runs[i].before(at.values[i]));
			if (pair) {
				add(Formula.of(Op.LOAD16, at.formula), 2, i -> word(runs[i], at.values[i]));
			}
		}
	}

	/**
	 * Addresses that lie in the runs' own sets.
	 *
	 * @param sets addresses, by run
	 * @param least one in this many runs must have it
	 */
	private List<Term> addresses(List<SortedSet<Integer>> sets, int least) {
		List<Term> out = new ArrayList<>();
		Set<IntBuffer> seen = new HashSet<>();
		int[][] at = new int[all.length][];
		Arrays.setAll(at, i -> sets.get(i).size() > MAX_SET ? new int[0]
				: sets.get(i).stream().mapToInt(Integer::intValue).toArray());
		int[] counts = new int[0x10000];
		int enough = Math.max(MIN_RUNS, all.length / least);
		List<Term> bases = new ArrayList<>(terms);
		for (Term x : List.copyOf(terms)) {
			if (x.size == 1) {
				bases.add(times(x, 2));
				bases.add(shifted(x, 1));
				bases.add(shifted(x, 2));
				bases.add(times(x, 4));
				if (dsp) {
					bases.add(voice(x));
					bases.add(shifted(x, 3));
					bases.add(shifted(x, 4));
					bases.add(swapped(x));
				}
			}
		}
		int single = bases.size();
		for (Term x : List.copyOf(terms)) {
			if (x.size != 2 || isPosition(x)) {
				continue;
			}
			for (int n = 0; n < single; n++) {
				Term y = bases.get(n);
				if (!y.formula.equals(x.formula) && !isPosition(y)) {
					int[] v = new int[all.length];
					Arrays.setAll(v, i -> x.values[i] + y.values[i] & 0xffff);
					bases.add(new Term(Formula.sum(x.formula, y.formula), v, 2));
				}
			}
		}
		for (Term b : bases) {
			if (isPosition(b)) {
				continue;
			}
			// how far each address is from the base: the right distance is there in most runs
			SortedSet<Integer> right = new TreeSet<>();
			for (int i : all) {
				for (int a : at[i]) {
					int c = a - b.values[i] & 0xffff;
					if (++counts[c] == enough) {
						right.add(c);
					}
				}
			}
			for (int i : all) {
				for (int a : at[i]) {
					counts[a - b.values[i] & 0xffff] = 0;
				}
			}
			for (int c : right) {
				int[] v = new int[all.length];
				Arrays.setAll(v, i -> b.values[i] + c & 0xffff);
				if (seen.add(IntBuffer.wrap(v))) {
					out.add(new Term(Formula.plus(b.formula, c), v, 2));
				}
			}
		}
		return out;
	}

	/** A byte shifted left as a byte: the top bits are lost. */
	private Term shifted(Term x, int by) {
		int[] v = new int[all.length];
		Arrays.setAll(v, i -> x.values[i] << by & 0xff);
		return new Term(Formula.of(Op.AND, Formula.of(Op.SHL, x.formula, Formula.number(by)),
			Formula.number(0xff)), v, 1);
	}

	/** 8 times an index of which bit 4 is for sound effects: 16 times the number of the voice. */
	private Term voice(Term x) {
		int[] v = new int[all.length];
		Arrays.setAll(v, i -> x.values[i] << 3 & 0x7f);
		return new Term(Formula.of(Op.AND, Formula.of(Op.SHL, x.formula, Formula.number(3)),
			Formula.number(0x7f)), v, 1);
	}

	/** A byte with its halves swapped, which makes 16 times a small one. */
	private Term swapped(Term x) {
		int[] v = new int[all.length];
		Arrays.setAll(v, i -> (x.values[i] << 4 | x.values[i] >> 4) & 0xff);
		return new Term(Formula.of(Op.AND,
			Formula.of(Op.OR, Formula.of(Op.SHL, x.formula, Formula.number(4)),
				Formula.of(Op.SHR, x.formula, Formula.number(4))),
			Formula.number(0xff)), v, 1);
	}

	private Term times(Term x, int by) {
		int[] v = new int[all.length];
		Arrays.setAll(v, i -> x.values[i] * by & 0xffff);
		return new Term(Formula.of(Op.MUL, x.formula, Formula.number(by)), v, 2);
	}

	/** The addresses that many runs have in common: a register that only some of them write. */
	private List<Term> fixed(List<SortedSet<Integer>> sets) {
		Map<Integer, Integer> count = new TreeMap<>();
		sets.forEach(s -> s.forEach(a -> count.merge(a, 1, Integer::sum)));
		List<Term> out = new ArrayList<>();
		count.forEach((a, n) -> {
			if (n >= Math.max(MIN_RUNS, all.length / PLACES)) {
				int[] v = new int[all.length];
				Arrays.fill(v, a);
				out.add(new Term(Formula.number(a), v, 2));
			}
		});
		return out;
	}

	/**
	 * Finds formulas for addresses that differ from run to run.
	 *
	 * @param sets the addresses of each run
	 * @return the formulas, with their value in each run; perhaps not for all addresses
	 */
	Map<Formula, int[]> placesIn(List<SortedSet<Integer>> sets) {
		Map<Formula, int[]> out = new LinkedHashMap<>();
		List<SortedSet<Integer>> left = new ArrayList<>();
		sets.forEach(s -> left.add(new TreeSet<>(s)));
		List<Term> found = addresses(sets, PLACES);
		if (dsp) {
			found.addAll(0, fixed(sets));
		}
		while (true) {
			Term best = null;
			int most = Math.max(MIN_RUNS, all.length / PLACES) - 1;
			for (Term t : found) {
				int hits = 0;
				for (int i : all) {
					hits += left.get(i).contains(t.values[i]) ? 1 : 0;
				}
				if (hits > most) {
					most = hits;
					best = t;
				}
			}
			if (best == null) {
				break;
			}
			for (int i : all) {
				left.get(i).remove(best.values[i]);
			}
			int first = best.values[0]; // a constant of the program can stand for the address
			out.put(Arrays.stream(best.values).allMatch(v -> v == first) ? Formula.number(first)
					: best.formula, best.values);
		}
		return out;
	}

	/**
	 * Finds the formula of a value.
	 *
	 * @param values the value in each run
	 * @param size how many bytes it has
	 * @param use whether a run counts
	 * @param old what the place held before, or null
	 * @return the formula, or null
	 */
	Formula find(int[] values, int size, boolean[] use, int[] old, Formula oldName) {
		int[] idx = Arrays.stream(all).filter(i -> use[i]).toArray();
		if (idx.length < MIN_RUNS) {
			return null;
		}
		if (old != null && terms.stream().noneMatch(t -> t.formula.equals(oldName))) {
			terms.add(0, new Term(oldName, old, size));
			try {
				return find(values, size, idx, 0);
			}
			finally {
				terms.remove(0);
			}
		}
		return find(values, size, idx, 0);
	}

	private Formula find(int[] t, int size, int[] idx, int depth) {
		Formula f = simple(t, size, idx);
		if (f != null || depth >= MAX_DEPTH) {
			return f;
		}
		for (int pc : new TreeSet<>(taken.keySet())) {
			for (int way = 0; way < 2; way++) {
				boolean[] side = way == 0 ? taken.get(pc) : passed.get(pc);
				int[] yes = Arrays.stream(idx).filter(i -> side[i]).toArray();
				int[] no = Arrays.stream(idx).filter(i -> !side[i]).toArray();
				if (yes.length < MIN_RUNS / 2 || no.length < MIN_RUNS / 2) {
					continue;
				}
				List<Object> key = List.of(pc, way, IntBuffer.wrap(idx));
				Formula test = conditions.computeIfAbsent(key,
					k -> Optional.ofNullable(condition(side, idx))).orElse(null);
				if (test == null) {
					continue;
				}
				Formula a = find(t, size, yes, depth + 1);
				if (a != null && holds(a, t, size, no)) {
					return a; // it only was not simple enough to be found for all
				}
				Formula b = a == null ? null : find(t, size, no, depth + 1);
				if (b != null && holds(b, t, size, yes)) {
					return b;
				}
				if (b != null) {
					return new Formula(Op.IF, test, a, b, 0);
				}
			}
		}
		return null;
	}

	private boolean holds(Formula f, int[] t, int size, int[] idx) {
		int mask = size == 1 ? 0xff : 0xffff;
		return Arrays.stream(idx).allMatch(i -> {
			int v = f.in(runs[i]);
			return v >= 0 && (v & mask) == t[i];
		});
	}

	// ---------------------------------------------------------------- one formula

	/** The value of something in each run. */
	private interface Value {
		int in(int run);
	}

	private static boolean fits(int[] t, int mask, int[] idx, Value v) {
		int defined = 0;
		for (int i : idx) {
			int x = v.in(i);
			if (x < 0) {
				continue;
			}
			if ((x & mask) != t[i]) {
				return false;
			}
			defined++;
		}
		return defined * 4 >= idx.length * 3;
	}

	private Formula simple(int[] t, int size, int[] idx) {
		int mask = size == 1 ? 0xff : 0xffff;
		int first = idx[0];
		if (fits(t, mask, idx, i -> t[first])) {
			return Formula.number(t[first]);
		}
		for (Term x : terms) {
			if (x.size <= size && fits(t, mask, idx, i -> x.values[i])) {
				return x.formula;
			}
		}
		for (Term x : terms) {
			if (x.size <= size) {
				Formula f = withNumber(t, mask, idx, x);
				if (f != null) {
					return f;
				}
			}
		}
		for (Term x : terms) {
			if (x.size == 2 && size == 1 && fits(t, mask, idx, i -> x.values[i] >> 8)) {
				return Formula.of(Op.SHR, x.formula, Formula.number(8));
			}
		}
		if (size == 2) {
			for (Term x : terms) {
				Term twice = x.size == 1 ? shifted(x, 1) : null;
				int c = twice == null ? 0 : t[idx[0]] - twice.values[idx[0]] & mask;
				if (twice != null && fits(t, mask, idx, i -> twice.values[i] + c)) {
					return Formula.plus(twice.formula, c);
				}
			}
		}
		for (int m = 0; m < terms.size(); m++) {
			for (int n = 0; n < terms.size(); n++) {
				Term x = terms.get(m);
				Term y = terms.get(n);
				if (m == n || x.size > size || y.size > size ||
					(x.formula.n() == y.formula.n() && x.formula.x() == null &&
						y.formula.op() == Op.SIGNED)) {
					continue;
				}
				Formula f = pair(t, mask, idx, x, y, n < m);
				if (f != null) {
					return f;
				}
			}
		}
		Formula field = bitField(t, size, idx);
		if (field != null) {
			return field;
		}
		Formula step = dsp && size == 2 ? step(t, idx) : null;
		if (step != null) {
			return step;
		}
		Formula other = notSum(t, size, mask, idx);
		return other != null ? other : division(t, size, mask, idx);
	}

	private Formula division(int[] t, int size, int mask, int[] idx) {
		for (Term x : terms) {
			for (Term y : terms) {
				int bits = x.size == 1 && y.size == 1 ? 8 : 16;
				for (Op op : DIVISIONS) {
					// x / x is 1 or not looked at, which would pass for a formula
					if (x.size <= size && y.size <= size && !x.formula.equals(y.formula) &&
						!(op.signed() && bits < 8 * size) &&
						fits(t, mask, idx, i -> op.apply(x.values[i], y.values[i], bits))) {
						return Formula.of(op, x.formula, y.formula);
					}
				}
			}
		}
		return null;
	}

	/** Some bits of a word: shifted by one byte, and masked with an entry of a table. */
	private Formula bitField(int[] t, int size, int[] idx) {
		for (Term x : terms) {
			for (Term by : terms) {
				if (size != 2 || x.size != 2 || by.size != 1 || isPosition(x) ||
					by.formula.x() != null) {
					continue;
				}
				int[] v = new int[all.length];
				Arrays.setAll(v, i -> Op.SHR.apply(x.values[i], by.values[i], 16));
				for (Term m : terms) {
					if (m.formula.op() == Op.LOAD16 &&
						fits(t, 0xffff, idx, i -> v[i] & m.values[i])) {
						return Formula.of(Op.AND, Formula.of(Op.SHR, x.formula, by.formula),
							m.formula);
					}
				}
			}
		}
		return null;
	}

	/** What a fade adds each time: the way to a target, divided by the number of steps. */
	private Formula step(int[] t, int[] idx) {
		for (Term x : terms) {
			if (x.size != 1) {
				continue;
			}
			Term half = new Term(Formula.of(Op.AND, x.formula, Formula.number(0x7f)),
				Arrays.stream(x.values).map(v -> v & 0x7f).toArray(), 1);
			for (Term to : List.of(x, half, shifted(x, 1))) {
				for (Term from : terms) {
					if (from.size != 1) {
						continue;
					}
					for (Term n : terms) {
						if (n.size == 1 && fits(t, 0xffff, idx, i -> n.values[i] == 0 ? -1
								: Formula.step(to.values[i], from.values[i], n.values[i]))) {
							return new Formula(Op.STEP, to.formula, from.formula, n.formula, 0);
						}
					}
				}
			}
		}
		return null;
	}

	private Formula notSum(int[] t, int size, int mask, int[] idx) {
		if (mask == 0xffff || oneBit(t, idx)) {
			Formula f = test(t, idx);
			if (f != null) {
				return f;
			}
		}
		return size == 1 ? bits(t, idx) : null;
	}

	private static boolean oneBit(int[] t, int[] idx) {
		return Arrays.stream(idx).allMatch(i -> t[i] < 2);
	}

	private Formula withNumber(int[] t, int mask, int[] idx, Term x) {
		int first = idx[0];
		Formula f = x.formula;
		int plus = t[first] - x.values[first] & mask;
		if (fits(t, mask, idx, i -> x.values[i] + plus)) {
			int signed = mask == 0xff && plus >= 0x80 ? plus | 0xff00 : plus;
			return Formula.plus(f, signed);
		}
		int from = t[first] + x.values[first] & mask;
		if (fits(t, mask, idx, i -> from - x.values[i] & 0xffff)) {
			return from == 0 ? Formula.of(Op.NEG, f)
					: from == mask ? Formula.of(Op.NOT, f)
							: Formula.of(Op.SUB, Formula.number(from), f);
		}
		if (mask == 0xff) {
			for (int low : new int[] { 0x7f, 0x3f, 0x1f, 0x0f }) {
				for (int by : new int[] { 1, -1 }) { // a counter beside other bits
					if (fits(t, mask, idx,
						i -> (x.values[i] & low) + by | (x.values[i] & ~low))) {
						return Formula.of(Op.OR,
							Formula.plus(Formula.of(Op.AND, f, Formula.number(low)), by),
							Formula.of(Op.AND, f, Formula.number(~low & 0xff)));
					}
				}
			}
		}
		for (int k = 1; k < 8; k++) {
			int n = k;
			if (fits(t, mask, idx, i -> x.values[i] << n)) {
				return Formula.of(Op.SHL, f, Formula.number(k));
			}
			int plusShifted = t[first] - (x.values[first] << n) & mask;
			if (mask == 0xffff && fits(t, mask, idx, i -> (x.values[i] << n) + plusShifted)) {
				return Formula.plus(Formula.of(Op.MUL, f, Formula.number(1 << n)), plusShifted);
			}
			if (fits(t, mask, idx, i -> x.values[i] >> n)) {
				return Formula.of(Op.SHR, f, Formula.number(k));
			}
		}
		for (int k = 0; k < 8; k++) {
			Formula part = k == 0 ? f : Formula.of(Op.SHR, f, Formula.number(k));
			int n = k;
			int same = mask;
			for (int i : idx) {
				same &= ~(x.values[i] >> n ^ t[i]);
			}
			int kept = same;
			int flipped = 0;
			for (int i : idx) {
				flipped |= x.values[i] >> n & kept;
			}
			if ((flipped & kept) != 0 && fits(t, mask, idx, i -> x.values[i] >> n & kept)) {
				return Formula.of(Op.AND, part, Formula.number(kept & flipped));
			}
			int ones = mask;
			for (int i : idx) {
				ones &= t[i];
			}
			int set = ones;
			if (set != 0 && fits(t, mask, idx, i -> x.values[i] >> n | set)) {
				return Formula.of(Op.OR, part, Formula.number(set));
			}
		}
		return null;
	}

	private static Formula pair(int[] t, int mask, int[] idx, Term x, Term y, boolean later) {
		int bits = x.size == 1 && y.size == 1 ? 8 : 16;
		for (Op op : PAIRS) {
			if ((op.commutes() && later) || (op.signed() && bits == 8 && mask != 0xff)) {
				continue;
			}
			if (fits(t, mask, idx, i -> op.apply(x.values[i], y.values[i], bits))) {
				return op == Op.ADD ? Formula.sum(x.formula, y.formula)
						: Formula.of(op, x.formula, y.formula);
			}
		}
		int first = idx[0];
		if (!later) {
			int c = t[first] - x.values[first] - y.values[first] & mask;
			if (fits(t, mask, idx, i -> x.values[i] + y.values[i] + c)) {
				return Formula.plus(Formula.sum(x.formula, y.formula),
					mask == 0xff && c >= 0x80 ? c | 0xff00 : c);
			}
		}
		return null;
	}

	/** Each bit is that of one of two terms, or of either, or fixed. */
	private Formula bits(int[] t, int[] idx) {
		List<Term> withMoved = new ArrayList<>(terms);
		for (Term x : terms) {
			for (int by = 1; by < 8 && x.formula.op() == Op.BYTE; by++) { // put in place first
				withMoved.add(moved(x, Op.SHL, by));
				withMoved.add(moved(x, Op.SHR, by));
			}
		}
		for (Term x : withMoved.subList(terms.size(), withMoved.size())) {
			int same = 0xff;
			int zero = 0xff;
			for (int i : idx) {
				same &= ~(x.values[i] ^ t[i]);
				zero &= ~t[i];
			}
			if ((same | zero) == 0xff && zero != 0xff) {
				return masked(x.formula, same & ~zero);
			}
		}
		for (int m = 0; m < terms.size(); m++) {
			for (int n = m + 1; n < withMoved.size(); n++) {
				Term x = terms.get(m);
				Term y = withMoved.get(n);
				if (x.size != 1 || y.size != 1) {
					continue;
				}
				int fromX = 0xff;
				int fromY = 0xff;
				int either = 0xff;
				int zero = 0xff;
				int one = 0xff;
				for (int i : idx) {
					fromX &= ~(x.values[i] ^ t[i]);
					fromY &= ~(y.values[i] ^ t[i]);
					either &= ~((x.values[i] | y.values[i]) ^ t[i]);
					zero &= ~t[i];
					one &= t[i];
				}
				fromX &= ~(zero | one);
				fromY &= ~(zero | one | fromX);
				either &= ~(zero | one | fromX | fromY);
				if ((fromX | fromY | either | zero | one) != 0xff ||
					(fromX | either) == 0 || (fromY | either) == 0) {
					continue;
				}
				Formula f = Formula.of(Op.OR, masked(x.formula, fromX | either),
					masked(y.formula, fromY | either));
				return one == 0 ? f : Formula.of(Op.OR, f, Formula.number(one));
			}
		}
		return null;
	}

	private Term moved(Term x, Op op, int by) {
		int[] v = new int[x.values.length];
		Arrays.setAll(v, i -> op.apply(x.values[i], by, 8) & 0xff);
		return new Term(Formula.of(op, x.formula, Formula.number(by)), v, 1);
	}

	private static Formula masked(Formula f, int mask) {
		return mask == 0xff ? f : Formula.of(Op.AND, f, Formula.number(mask));
	}

	// ---------------------------------------------------------------- conditions

	/**
	 * Finds the condition that decides something.
	 *
	 * @param side whether it is so in each run
	 * @param use whether a run counts
	 * @return a comparison, or null
	 */
	Formula condition(boolean[] side, boolean[] use) {
		return condition(side, Arrays.stream(all).filter(i -> use[i]).toArray());
	}

	private Formula condition(boolean[] side, int[] idx) {
		int[] t = new int[side.length];
		Arrays.setAll(t, i -> side[i] ? 1 : 0);
		return test(t, idx);
	}

	/**
	 * A comparison that is 1 and 0 where {@code t} is. What a place held that the handler does not
	 * read cannot decide anything, so only the terms from the start count.
	 */
	private Formula test(int[] t, int[] idx) {
		List<Term> terms = inputs;
		int ones = 0;
		for (int i : idx) {
			if (t[i] > 1) {
				return null;
			}
			ones += t[i];
		}
		if (ones < MIN_RUNS / 2 || idx.length - ones < MIN_RUNS / 2) {
			return null;
		}
		for (Term x : terms) {
			Formula f = testNumber(t, idx, x);
			if (f != null) {
				return f;
			}
		}
		for (int m = 0; m < terms.size(); m++) {
			for (int n = 0; n < terms.size(); n++) {
				Term x = terms.get(m);
				Term y = terms.get(n);
				if (m == n) {
					continue;
				}
				int bits = x.size == 1 && y.size == 1 ? 8 : 16;
				for (Op op : TESTS) {
					if ((!op.commutes() || m < n) &&
						fits(t, 1, idx, i -> op.apply(x.values[i], y.values[i], bits))) {
						return Formula.of(op, x.formula, y.formula);
					}
				}
				Formula f = x.size == 1 && y.size == 1 ? testBits(t, idx, x, y) : null;
				if (f != null) {
					return f;
				}
			}
		}
		return testCommon(t, idx);
	}

	/** Whether two bytes have a bit in common, or one of two bytes with a third. */
	private Formula testCommon(int[] t, int[] idx) {
		List<Term> bytes = inputs.stream()
				.filter(x -> x.size == 1 && x.formula.op() != Op.BYTE)
				.toList();
		for (Term z : bytes) {
			for (int m = 0; m < bytes.size(); m++) {
				Term x = bytes.get(m);
				// a sound driver asks whether something else has the voice
				for (int n = m; n < (dsp ? bytes.size() : m + 1); n++) {
					Term y = bytes.get(n);
					for (Op op : new Op[] { Op.EQ, Op.NE }) {
						if (x != z && y != z && fits(t, 1, idx,
							i -> op.apply((x.values[i] | y.values[i]) & z.values[i], 0, 8))) {
							return Formula.of(op, Formula.of(Op.AND, x == y ? x.formula
									: Formula.of(Op.OR, x.formula, y.formula), z.formula),
								Formula.number(0));
						}
					}
				}
			}
		}
		return null;
	}

	/** Compares {@code x} with some bits of {@code y}: the rest of that byte is another thing. */
	private static Formula testBits(int[] t, int[] idx, Term x, Term y) {
		for (int mask : new int[] { 0x7f, 0x3f, 0x1f, 0x0f }) {
			for (Op op : new Op[] { Op.EQ, Op.NE }) {
				if (fits(t, 1, idx, i -> op.apply(x.values[i], y.values[i] & mask, 8))) {
					return Formula.of(op, x.formula, masked(y.formula, mask));
				}
			}
		}
		return null;
	}

	private static Formula testNumber(int[] t, int[] idx, Term x) {
		int top = x.size == 1 ? 0x80 : 0x8000;
		int maxOne = -1;
		int minOne = 0x10000;
		int maxZero = -1;
		int minZero = 0x10000;
		for (int i : idx) {
			int v = x.values[i];
			if (t[i] == 1) {
				maxOne = Math.max(maxOne, v);
				minOne = Math.min(minOne, v);
			}
			else {
				maxZero = Math.max(maxZero, v);
				minZero = Math.min(minZero, v);
			}
		}
		int one = minOne;
		int zero = minZero;
		int flip = top; // turns the order of signed numbers into that of unsigned ones
		int maxLow = -1;
		int minHigh = 0x10000;
		int maxLowNot = -1;
		int minHighNot = 0x10000;
		for (int i : idx) {
			int v = x.values[i] ^ flip;
			maxLow = t[i] == 1 ? Math.max(maxLow, v) : maxLow;
			minHigh = t[i] == 0 ? Math.min(minHigh, v) : minHigh;
			maxLowNot = t[i] == 0 ? Math.max(maxLowNot, v) : maxLowNot;
			minHighNot = t[i] == 1 ? Math.min(minHighNot, v) : minHighNot;
		}
		Formula f = x.formula;
		if (minOne == maxOne && fits(t, 1, idx, i -> x.values[i] == one ? 1 : 0)) {
			return Formula.of(Op.EQ, f, Formula.number(one));
		}
		if (minZero == maxZero && fits(t, 1, idx, i -> x.values[i] == zero ? 0 : 1)) {
			return Formula.of(Op.NE, f, Formula.number(zero));
		}
		if (maxOne + 1 == minZero) {
			return Formula.of(Op.LT, f, Formula.number(minZero));
		}
		if (maxZero + 1 == minOne) {
			return Formula.of(Op.LE, Formula.number(minOne), f);
		}
		for (int mask : ZERO_TESTS) {
			if (x.size == 1 && fits(t, 1, idx, i -> (x.values[i] & mask) == 0 ? 1 : 0)) {
				return Formula.of(Op.EQ, Formula.of(Op.AND, f, Formula.number(mask)),
					Formula.number(0));
			}
			if (x.size == 1 && fits(t, 1, idx, i -> (x.values[i] & mask) != 0 ? 1 : 0)) {
				return Formula.of(Op.NE, Formula.of(Op.AND, f, Formula.number(mask)),
					Formula.number(0));
			}
		}
		if (maxLow + 1 == minHigh && minHigh != flip) {
			return Formula.of(Op.SLT, f, Formula.number(minHigh ^ flip));
		}
		if (maxLowNot + 1 == minHighNot && minHighNot != flip) {
			return Formula.of(Op.SLE, Formula.number(minHighNot ^ flip), f);
		}
		for (int bit = top; bit > 0; bit >>= 1) {
			int b = bit;
			if (fits(t, 1, idx, i -> (x.values[i] & b) != 0 ? 1 : 0)) {
				return Formula.of(Op.NE, Formula.of(Op.AND, f, Formula.number(b)),
					Formula.number(0));
			}
			if (fits(t, 1, idx, i -> (x.values[i] & b) == 0 ? 1 : 0)) {
				return Formula.of(Op.EQ, Formula.of(Op.AND, f, Formula.number(b)),
					Formula.number(0));
			}
		}
		return null;
	}
}
