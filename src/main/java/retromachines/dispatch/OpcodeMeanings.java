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

import java.util.ArrayList;
import java.util.Arrays;
import java.util.BitSet;
import java.util.Collection;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.SortedMap;
import java.util.SortedSet;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.WeakHashMap;
import java.util.stream.Collectors;
import java.util.stream.IntStream;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Program;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

import retromachines.dispatch.Formula.Op;
import retromachines.dispatch.HandlerRuns.End;
import retromachines.dispatch.HandlerRuns.Patch;
import retromachines.dispatch.HandlerRuns.Run;
import retromachines.dispatch.InterpreterDetector.Interpreter;
import retromachines.dispatch.OpcodeMeaning.Kind;
import retromachines.dispatch.OpcodeMeaning.Statement;

/**
 * Works out what each opcode of an interpreter does (bead grm-m36q.4).
 *
 * <p><b>Method.</b> {@link HandlerRuns} runs a handler on a few hundred made-up states, and
 * {@link FormulaFinder} looks for the formula behind each cell, byte of memory and stream position
 * it has changed. Romance of the Three Kingdoms II {@code 86} becomes
 * {@code word[$04 + arg1] = $08}. How the handler is written does not matter.
 *
 * <p><b>What all opcodes show together.</b> Two cells that some opcode treats as a word are a word
 * for the others too. A cell that is always written before it is read is scratch, and left out. A
 * pointer that one opcode moves one way while it stores there, and another moves back while it
 * loads, is a stack.
 *
 * <p><b>How sure it is.</b> A formula is right in every run. The meaning is whole when everything
 * the handler changes has one, and the runs have been through every instruction the handler can
 * come to. Otherwise {@link OpcodeMeaning#gaps} says what is missing, which often is where a game
 * does something of its own.
 */
final class OpcodeMeanings {

	private static final int MIN_RUNS = 48;
	/** More places than this are a block. */
	private static final int MAX_PLACES = 12;
	private static final int MAX_NAMED = 4;
	private static final int MAX_ROUNDS = 6;
	/** What happens in fewer runs than this can be too little to go by. */
	private static final int RARE = 16;
	/** When more instructions than this never run, nothing is worked out. */
	private static final int MAX_MISSED = 16;

	/**
	 * What the opcodes of an interpreter do.
	 *
	 * @param opcodes what each does, by number; without those that could not be run
	 * @param words the cells that hold a word, by their low byte
	 * @param stack the cell of the interpreter's own stack pointer, or null
	 * @param savedIndex the cells that hold the index register while a handler uses it
	 * @param changes what the code of every tick changes while a counter runs
	 * @param notes what the bytes are that do not go through the table, if they are notes; or null
	 */
	record Result(SortedMap<Integer, OpcodeMeaning> opcodes, Set<Integer> words,
			Formula stack, Set<Integer> savedIndex, List<Fades.Change> changes, NoteBytes notes) {}

	// the results hold addresses, and so the program's address factory, but not the program
	private static final Map<Program, Map<List<Object>, Result>> CACHE = new WeakHashMap<>();

	/** A byte that may be the low one of a word: where it is, and what comes after it. */
	private record Place(Formula base, int offset, boolean cell) {

		Place next() {
			return new Place(base, offset + 1, cell);
		}

		Formula address() {
			return cell ? Formula.number(offset) : Formula.plus(base, offset);
		}

		Formula old(int size) {
			return cell ? Formula.of(size == 1 ? Op.CELL8 : Op.CELL16, offset)
					: Formula.of(size == 1 ? Op.LOAD8 : Op.LOAD16, address());
		}
	}

	/** What the runs of one opcode have shown. */
	private static final class Seen {
		final BytecodeOpcode opcode;
		final Map<Place, Formula> bytes = new LinkedHashMap<>();
		final Map<Place, Formula> words = new LinkedHashMap<>();
		/** The places it changes; one without a formula is in neither map. */
		final Set<Place> changed = new LinkedHashSet<>();
		/** The bits that change in some run, for a place that changes in many. */
		final Map<Place, Integer> moved = new HashMap<>();
		/** The places it writes at, when some addresses are still without one; else null. */
		Set<Formula> placed;
		final List<Statement> blocks = new ArrayList<>();
		final List<Statement> flow = new ArrayList<>();
		final List<String> gaps = new ArrayList<>();
		/** Where the stream goes on, or null when that is not known or it never does. */
		Formula next;
		/** The native routine, or null, and when it is called. */
		Formula target;
		Formula targetWhen;
		/** When it returns to the interpreter's caller; null when it never does or always. */
		Formula returnsWhen;
		final Map<Patch, BitSet> untried = new LinkedHashMap<>();
		final Set<Integer> written = new HashSet<>();
		final Set<Integer> readFirst = new HashSet<>();
		final Set<Integer> reread = new HashSet<>();

		Seen(BytecodeOpcode opcode) {
			this.opcode = opcode;
		}

		/** Whether what has been worked out is right for {@code r}. */
		boolean holds(Run r, Set<Integer> cells) {
			Set<Integer> known = new HashSet<>();
			for (Place p : changed) {
				int at = p.address().in(r);
				known.add(at);
				Formula one = bytes.get(p);
				if (one != null && !same(one.in(r), r.after(at), 0xff)) {
					return false;
				}
			}
			for (Map.Entry<Place, Formula> e : words.entrySet()) {
				int at = e.getKey().address().in(r);
				if (!same(e.getValue().in(r), r.after(at) | r.after(at + 1) << 8, 0xffff)) {
					return false;
				}
			}
			if (next != null && r.next >= 0 && !same(next.in(r), r.next, 0xffff)) {
				return false;
			}
			if (target != null && r.target >= 0 && !same(target.in(r), r.target, 0xffff)) {
				return false;
			}
			if (targetWhen != null && targetWhen.in(r) != (r.target >= 0 ? 1 : 0)) {
				return false;
			}
			if (returnsWhen != null && returnsWhen.in(r) != (r.end == End.RETURN ? 1 : 0)) {
				return false;
			}
			if (!gaps.isEmpty()) {
				return true;
			}
			if (!blocks.isEmpty()) {
				return blockHolds(blocks.get(0), r, blockOf(r, cells));
			}
			for (int a : r.writes.keySet()) {
				if (!known.contains(a) && !r.isPosition(a) && r.after(a) != r.before(a)) {
					return false; // it changes something new
				}
			}
			return true;
		}

		/** A run in which something changes that has no formula and too few runs to find one. */
		Run rare(List<Run> runs, List<Run> every, Set<Integer> cells) {
			if (placed != null) {
				for (Run r : every) {
					SortedSet<Integer> left = blockOf(r, cells);
					left.removeIf(a -> r.after(a) == r.before(a));
					placed.forEach(f -> left.remove(f.in(r)));
					if (!left.isEmpty()) {
						return r;
					}
				}
			}
			for (Place p : changed) {
				if (bytes.containsKey(p) || words.containsKey(p)) {
					continue;
				}
				if (runs.stream().filter(r -> changes(r, p)).count() >= RARE) {
					continue;
				}
				for (Run r : every) {
					if (changes(r, p)) {
						return r;
					}
				}
			}
			return null;
		}

		private static boolean changes(Run r, Place p) {
			int at = p.address().in(r);
			return at >= 0 && r.after(at) != r.before(at);
		}

		private static boolean blockHolds(Statement b, Run r, SortedSet<Integer> written) {
			int size = b.size().in(r);
			int to = b.place().in(r);
			int from = b.value().in(r);
			if (!written.isEmpty() && written.last() - written.first() + 1 != written.size()) {
				return true; // over the end of memory, or into a cell
			}
			if (size != written.size() || (size > 0 && to != written.first())) {
				return false;
			}
			for (int a : written) {
				int was = b.kind() == Kind.FILL ? from : r.before(from + a - to & 0xffff);
				if (r.after(a) != was) {
					return false;
				}
			}
			return true;
		}

		private static boolean same(int value, int seen, int mask) {
			return value < 0 || (value & mask) == (seen & mask);
		}
	}

	private final HandlerRuns runner;
	private final List<Seen> seen = new ArrayList<>();
	private final Set<Place> words = new HashSet<>();
	private final Set<Integer> scratch = new HashSet<>();
	/** The stack pointer, and how far a push moves it; null when there is no stack. */
	private Formula stack;

	private OpcodeMeanings(Program program, Interpreter interpreter) {
		runner = new HandlerRuns(program, interpreter);
	}

	/**
	 * Works out the opcodes of an interpreter.
	 *
	 * @param program the program
	 * @param interpreter the interpreter
	 * @param monitor checked for each opcode
	 * @return what they do
	 * @throws CancelledException if the monitor is cancelled
	 */
	static Result of(Program program, Interpreter interpreter, TaskMonitor monitor)
			throws CancelledException {
		// the analyzer runs again whenever there is more code, mostly not in the handlers
		List<Object> key = new ArrayList<>(List.of(interpreter.table(), interpreter.jump(),
			interpreter.sites()));
		interpreter.opcodes().forEach(o -> key.add(List.of(o.opcode(), o.handler(), o.code())));
		if (interpreter.ahead() != null) {
			interpreter.ahead().opcodes().forEach(o -> key.add(o.code()));
		}
		synchronized (CACHE) {
			Map<List<Object>, Result> known =
				CACHE.computeIfAbsent(program, p -> new HashMap<>());
			Result r = known.get(key);
			if (r == null) {
				r = find(program, interpreter, monitor);
				if (interpreter.ahead() != null) {
					Map<Integer, OpcodeMeaning> there =
						find(program, interpreter.ahead(), monitor).opcodes();
					r.opcodes()
							.replaceAll((o, m) -> there.containsKey(o) ? m.with(there.get(o)) : m);
				}
				known.put(key, r);
			}
			return r;
		}
	}

	private static Result find(Program program, Interpreter interpreter, TaskMonitor monitor)
			throws CancelledException {
		OpcodeMeanings m = new OpcodeMeanings(program, interpreter);
		SortedMap<Integer, OpcodeMeaning> out = new TreeMap<>();
		if (!m.runner.usable()) {
			return new Result(out, Set.of(), null, Set.of(), List.of(), null);
		}
		for (BytecodeOpcode o : interpreter.opcodes()) {
			monitor.checkCancelled();
			List<Run> runs = m.runner.runsOf(o);
			if (runs.size() >= FormulaFinder.MIN_RUNS) {
				m.seen.add(m.look(o, runs));
			}
		}
		m.findWords();
		m.findScratch();
		List<Fades.Change> changes =
			Fades.find(program, interpreter, m.runner, m.storedBytes(), monitor);
		for (Fades.Change c : changes) {
			// the handler may use it up, but it stays for the code of every tick
			for (Formula kept : new Formula[] { c.counter(), c.delay(), c.goal() }) {
				if (kept != null && kept.op() == Op.NUMBER) {
					m.scratch.remove(kept.n());
				}
			}
		}
		Map<Seen, List<Statement>> plain = new LinkedHashMap<>();
		for (Seen s : m.seen) {
			plain.put(s, m.statements(s));
		}
		m.findStack(plain.values());
		Map<Integer, Formula> next = new HashMap<>();
		m.seen.forEach(s -> next.put(s.opcode.opcode(), s.next));
		Map<Integer, Statement> trials = ScriptTrials.find(interpreter, m.runner, next);
		plain.forEach((s, list) -> {
			List<Statement> does = new ArrayList<>(m.withStack(list));
			does.addAll(s.flow);
			Statement tried = trials.get(s.opcode.opcode());
			if (tried != null) {
				does.add(0, tried);
			}
			List<OpcodeMeaning.Fade> fades = Fades.startedBy(changes, does);
			String verb = s.gaps.isEmpty() || tried != null ? OpcodeVerbs.of(does, fades) : null;
			out.put(s.opcode.opcode(),
				new OpcodeMeaning(verb, does, fades, s.gaps, s.untried, null));
		});
		Set<Integer> wordCells = new TreeSet<>();
		m.words.stream().filter(Place::cell).forEach(p -> wordCells.add(p.offset()));
		return new Result(out, wordCells, m.stack, m.runner.indexCells(),
			changes, NoteBytes.find(m.runner, monitor));
	}

	// ---------------------------------------------------------------- one opcode

	/**
	 * Explains one opcode. Once its formulas fit, they are tried on every value of every byte the
	 * handler reads: a special value is seldom among a few hundred random ones. The runs that
	 * break a formula join the others, and it is looked for again.
	 */
	private Seen look(BytecodeOpcode o, List<Run> first) {
		if (missed(o).size() > MAX_MISSED) {
			Seen none = new Seen(o); // a whole routine of its own: not worth the time
			coverage(none, first);
			return none;
		}
		if (first.size() < HandlerRuns.COUNT / 2 &&
			first.stream().anyMatch(r -> r.end == End.LOST)) {
			Seen none = new Seen(o); // junk leads it astray, or it is no handler
			none.gaps.add("runs into something that cannot be run, or never ends");
			return none;
		}
		List<Run> runs = new ArrayList<>(first);
		SortedSet<Integer> cells = cellsOf(runs);
		Map<Patch, BitSet> untried = new LinkedHashMap<>();
		List<Run> every = runner.everyValue(o, runs, cells, untried);
		for (int round = 0;; round++) {
			Seen s = look(o, runs, cells);
			s.untried.putAll(untried);
			Run odd = null;
			for (Run r : every) {
				if (!s.holds(r, cells)) {
					odd = r;
					break;
				}
			}
			boolean broken = odd != null;
			if (odd == null) {
				odd = s.rare(runs, every, cells);
			}
			if (odd == null) {
				return s;
			}
			if (round == MAX_ROUNDS) {
				if (broken) { // else it is only a place that has not been found
					s.gaps.add("does something else for some values");
				}
				return s;
			}
			runs.addAll(runner.like(o, odd, cells));
			cells = cellsOf(runs); // it may use a cell that no other run comes to
		}
	}

	private Seen look(BytecodeOpcode o, List<Run> runs, SortedSet<Integer> cells) {
		Seen s = new Seen(o);
		FormulaFinder finder = new FormulaFinder(runs, cells, runner.bytesFor(o).size() > 1,
			runner.isIndexed(), runner.hasDsp());
		boolean[] all = new boolean[runs.size()];
		Arrays.fill(all, true);
		SortedSet<Integer> fixed = new TreeSet<>();
		List<SortedSet<Integer>> far = new ArrayList<>();
		for (Run r : runs) {
			SortedSet<Integer> away = new TreeSet<>();
			for (int a : r.writes.keySet()) {
				if (r.isPosition(a)) {
					continue;
				}
				if (cells.contains(a) && !runner.isLoaded(a)) {
					s.written.add(a);
					fixed.add(a);
				}
				else if (!r.writes.get(a).equals(r.before(a))) {
					away.add(a);
				}
			}
			far.add(away);
			for (int a : cells) {
				if (r.reads.contains(a)) {
					s.readFirst.add(a);
				}
				if (r.reread.contains(a)) {
					s.reread.add(a);
				}
			}
		}
		for (int c : fixed) {
			fit(s, finder, runs, all, new Place(null, c, true), i -> c, true);
			if (runs.stream().noneMatch(r -> r.isPosition(c - 1))) {
				fit(s, finder, runs, all, new Place(null, c - 1, true), i -> c - 1, false);
			}
		}
		stores(s, finder, runs, all, far, cells);
		flow(s, finder, runs, all);
		coverage(s, runs);
		return s;
	}

	/** The addresses that instructions name in many runs, not those that junk has led to. */
	private static SortedSet<Integer> cellsOf(List<Run> runs) {
		Map<Integer, Integer> count = new HashMap<>();
		for (Run r : runs) {
			Set<Integer> touched = new HashSet<>(r.reads);
			touched.addAll(r.writes.keySet());
			for (int a : touched) {
				count.merge(a, r.direct.contains(a) ? 1000 : 1, Integer::sum);
			}
		}
		SortedSet<Integer> out = new TreeSet<>();
		count.forEach((a, n) -> {
			if (n * 2 >= runs.size()) {
				out.add(a);
			}
		});
		return out;
	}

	/** The address of something in each run. */
	private interface Where {
		int in(int run);
	}

	/** Finds what a place holds afterwards, as a byte and as the low byte of a word. */
	private static void fit(Seen s, FormulaFinder finder, List<Run> runs, boolean[] use,
			Place place, Where where, boolean alone) {
		int n = runs.size();
		int[] before = new int[n];
		int[] after = new int[n];
		boolean byteMoves = false;
		boolean moves = false;
		for (int i = 0; i < n; i++) {
			int a = where.in(i);
			Run r = runs.get(i);
			before[i] = r.before(a) | r.before(a + 1) << 8;
			after[i] = r.after(a) | r.after(a + 1) << 8;
			byteMoves |= ((before[i] ^ after[i]) & 0xff) != 0;
			moves |= before[i] != after[i];
		}
		if (moves && !s.words.containsKey(place)) {
			Formula f = finder.find(after, 2, use, before, place.old(2));
			if (f != null) {
				s.words.put(place, f);
			}
		}
		if (alone && byteMoves && s.changed.add(place)) {
			Formula f = finder.find(low(after), 1, use, low(before), place.old(1));
			if (f != null) {
				s.bytes.put(place, f);
			}
			int[] bits = IntStream.range(0, n)
					.map(i -> (before[i] ^ after[i]) & 0xff)
					.filter(b -> b != 0)
					.toArray();
			if (bits.length >= MIN_RUNS) {
				s.moved.put(place, Arrays.stream(bits).reduce(0, (a, b) -> a | b));
			}
		}
	}

	private static int[] low(int[] v) {
		return Arrays.stream(v).map(x -> x & 0xff).toArray();
	}

	private static Place placeOf(Formula f) {
		return f.op() == Op.NUMBER ? new Place(null, f.n(), true)
				: f.op() == Op.ADD && f.y().op() == Op.NUMBER
						? new Place(f.x(), (short) f.y().n(), false)
						: new Place(f, 0, false);
	}

	/** What it writes at addresses that differ from run to run. */
	private void stores(Seen s, FormulaFinder finder, List<Run> runs, boolean[] all,
			List<SortedSet<Integer>> far, Set<Integer> cells) {
		int most = far.stream().mapToInt(Set::size).max().orElse(0);
		if (most == 0) {
			return;
		}
		if (most > MAX_PLACES) {
			Statement b = block(finder, runs, all, far, cells);
			if (b == null) {
				s.gaps.add("writes a block of memory");
			}
			else {
				s.blocks.add(b);
			}
			return;
		}
		Map<Formula, int[]> places = finder.placesIn(far);
		boolean whole = true;
		for (int i = 0; i < far.size(); i++) {
			SortedSet<Integer> left = new TreeSet<>(far.get(i));
			int run = i;
			places.values().forEach(at -> left.remove(at[run]));
			whole &= left.isEmpty();
		}
		if (!whole) {
			s.placed = places.keySet();
			s.gaps.add("writes memory at an address not worked out");
			return;
		}
		places.forEach((f, at) -> {
			Place p = placeOf(f);
			fit(s, finder, runs, all, p, i -> at[i], true);
			fit(s, finder, runs, all, new Place(p.base(), p.offset() - 1, p.cell()), i -> at[i] - 1,
				false);
		});
	}

	/** A copy, or one byte again and again. */
	private static Statement block(FormulaFinder finder, List<Run> runs, boolean[] all,
			List<SortedSet<Integer>> far, Set<Integer> cells) {
		int n = runs.size();
		int[] to = new int[n];
		int[] from = new int[n];
		int[] size = new int[n];
		int[] byteValue = new int[n];
		boolean[] some = new boolean[n];
		boolean[] whole = all.clone();
		int torn = 0;
		boolean fill = true;
		boolean copy = true;
		for (int i = 0; i < n; i++) {
			Run r = runs.get(i);
			SortedSet<Integer> w = blockOf(r, cells);
			size[i] = w.size();
			some[i] = !w.isEmpty() && !far.get(i).isEmpty();
			if (w.isEmpty()) {
				continue;
			}
			to[i] = w.first();
			if (w.last() - w.first() + 1 != w.size()) {
				torn++; // over the end of memory, or into a cell
				whole[i] = false;
				some[i] = false;
				continue;
			}
			byteValue[i] = r.after(to[i]);
			SortedSet<Integer> source = new TreeSet<>();
			for (int a : r.reads) {
				if (!cells.contains(a) && !r.isPosition(a)) {
					source.add(a);
				}
			}
			copy &= source.size() == w.size();
			from[i] = source.isEmpty() ? 0 : source.first();
			for (int k = 0; k < w.size(); k++) {
				fill &= r.after(to[i] + k) == byteValue[i];
				copy &= r.after(to[i] + k) == r.before(from[i] + k);
			}
		}
		Formula place = finder.find(to, 2, some, null, null);
		Formula count = finder.find(size, 2, whole, null, null);
		if (place == null || count == null || (!fill && !copy) || torn * 8 > n) {
			return null;
		}
		Formula value = fill ? finder.find(byteValue, 1, some, null, null)
				: finder.find(from, 2, some, null, null);
		return value == null ? null
				: new Statement(fill ? Kind.FILL : Kind.COPY, null, place, value, count, null);
	}

	private static SortedSet<Integer> blockOf(Run r, Set<Integer> cells) {
		SortedSet<Integer> w = new TreeSet<>();
		for (int a : r.writes.keySet()) {
			if (!cells.contains(a) && !r.isPosition(a)) {
				w.add(a);
			}
		}
		return w;
	}

	private static void flow(Seen s, FormulaFinder finder, List<Run> runs, boolean[] all) {
		int n = runs.size();
		int[] next = new int[n];
		int[] target = new int[n];
		boolean[] returns = new boolean[n];
		boolean[] goesOn = new boolean[n];
		boolean[] calls = new boolean[n];
		boolean lost = false;
		for (int i = 0; i < n; i++) {
			Run r = runs.get(i);
			returns[i] = r.end == End.RETURN;
			goesOn[i] = r.next >= 0;
			calls[i] = r.target >= 0;
			next[i] = Math.max(r.next, 0);
			target[i] = Math.max(r.target, 0);
			lost |= r.end == End.LOST || (r.end == End.NEXT && r.next < 0);
		}
		if (lost) {
			s.gaps.add("runs into something that cannot be run");
		}
		if (any(calls)) {
			Formula to = finder.find(target, 2, calls, null, null);
			Formula when = when(finder, calls, all);
			if (to == null || (when == null && !every(calls))) {
				s.gaps.add("calls native code at an address not worked out");
			}
			else {
				boolean back = runs.stream().noneMatch(r -> r.end == End.JUMP);
				s.target = to;
				s.targetWhen = when;
				s.flow.add(new Statement(back ? Kind.CALL : Kind.JUMP, when, null, to, null, null));
			}
		}
		if (any(goesOn)) {
			Formula to = finder.find(next, 2, goesOn, null, null);
			if (to == null) {
				s.gaps.add("goes on at an address not worked out");
			}
			else {
				s.next = to;
				goOn(s, to);
			}
		}
		if (any(returns)) {
			Formula when = when(finder, returns, all);
			if (when == null && !every(returns)) {
				s.gaps.add("returns to the interpreter's caller on a condition not worked out");
			}
			else {
				s.returnsWhen = when;
				s.flow.add(new Statement(Kind.RETURN, when, null, null, null, null));
			}
		}
	}

	private static void goOn(Seen s, Formula to) {
		if (to.distanceFrom(Formula.of(Op.HERE, 0)) != null) {
			return; // to the next command
		}
		if (to.isNumber(0)) {
			s.flow.add(new Statement(Kind.END, null, null, null, null, null));
			return;
		}
		if (to.op() == Op.IF) {
			boolean first = to.y().distanceFrom(Formula.of(Op.HERE, 0)) != null;
			boolean second = to.z().distanceFrom(Formula.of(Op.HERE, 0)) != null;
			if (first != second) {
				s.flow.add(new Statement(Kind.GOTO, first ? to.x().negated() : to.x(), null,
					first ? to.z() : to.y(), null, null));
				return;
			}
		}
		s.flow.add(new Statement(Kind.GOTO, null, null, to, null, null));
	}

	/** The condition under which {@code side} is so, or null: always, or not known. */
	private static Formula when(FormulaFinder finder, boolean[] side, boolean[] all) {
		return every(side) ? null : finder.condition(side, all);
	}

	private static boolean any(boolean[] v) {
		for (boolean b : v) {
			if (b) {
				return true;
			}
		}
		return false;
	}

	private static boolean every(boolean[] v) {
		for (boolean b : v) {
			if (!b) {
				return false;
			}
		}
		return true;
	}

	private SortedSet<Address> missed(BytecodeOpcode o) {
		SortedSet<Address> out = new TreeSet<>(runner.ownCode(o));
		out.removeIf(a -> runner.covered.contains((int) a.getOffset() & 0xffff));
		return out;
	}

	/** Notes the instructions of the handler that no run came to. */
	private void coverage(Seen s, List<Run> runs) {
		if (runs.size() < MIN_RUNS) {
			s.gaps.add("only " + runs.size() + " runs count");
		}
		SortedSet<Address> missed = missed(s.opcode);
		if (!missed.isEmpty()) {
			s.gaps.add("never ran " + missed.stream()
					.limit(MAX_NAMED)
					.map(Address::toString)
					.collect(Collectors.joining(", ")) +
				(missed.size() > MAX_NAMED ? " and " + (missed.size() - MAX_NAMED) + " more" : ""));
		}
	}

	// ---------------------------------------------------------------- all opcodes together

	private void findWords() {
		Map<Place, Integer> votes = new HashMap<>();
		for (Seen s : seen) {
			s.words.forEach((p, f) -> {
				if (s.changed.contains(p) && s.changed.contains(p.next()) && carries(f)) {
					votes.merge(p, 1, Integer::sum);
				}
				voteForPointers(f, votes);
				if (!p.cell()) {
					voteForPointers(p.base(), votes);
				}
			});
			for (Statement o : s.flow) {
				if (o.value() != null) {
					voteForPointers(o.value(), votes);
				}
			}
		}
		List<Place> order = new ArrayList<>(votes.keySet());
		order.sort((a, b) -> votes.get(a).equals(votes.get(b))
				? (a.offset() + "" + a.base()).compareTo(b.offset() + "" + b.base())
				: votes.get(b) - votes.get(a));
		for (Place p : order) {
			if (!words.contains(p.next()) &&
				!words.contains(new Place(p.base(), p.offset() - 1, p.cell()))) {
				words.add(p);
			}
		}
	}

	/** Whether the two bytes of {@code f} depend on each other: they are one number. */
	private static boolean carries(Formula f) {
		return switch (f.op()) {
			case SIGNED, STEP -> true;
			case ADD, SUB -> f.isWide() || (f.y().n() > 0xff && f.y().n() < 0xff00);
			case MUL, DIV, MOD, SDIV, SMOD, SHL, SHR, SAR, NEG -> f.isWide();
			case IF -> carries(f.y()) || carries(f.z());
			default -> false;
		};
	}

	/** A cell that holds an address is a word. */
	private static void voteForPointers(Formula f, Map<Place, Integer> votes) {
		if (f.op() == Op.LOAD8 || f.op() == Op.LOAD16) {
			f.x().visit(p -> {
				if (p.op() == Op.CELL16) {
					votes.merge(new Place(null, p.n(), true), 1, Integer::sum);
				}
			});
		}
		for (Formula part : new Formula[] { f.x(), f.y(), f.z() }) {
			if (part != null) {
				voteForPointers(part, votes);
			}
		}
	}

	private void findScratch() {
		Map<Integer, Integer> written = new HashMap<>();
		Map<Integer, Integer> reread = new HashMap<>();
		Set<Integer> live = new HashSet<>();
		for (Seen s : seen) {
			s.written.forEach(a -> written.merge(a, 1, Integer::sum));
			s.written.stream()
					.filter(s.reread::contains)
					.forEach(a -> reread.merge(a, 1, Integer::sum));
			live.addAll(s.readFirst);
		}
		written.forEach((a, n) -> {
			if (!live.contains(a) && (n == seen.size() || reread.getOrDefault(a, 0) * 2 >= n)) {
				scratch.add(a);
			}
		});
	}

	/** The addresses of all bytes that some opcode changes. */
	private Set<Formula> storedBytes() {
		Set<Formula> out = new LinkedHashSet<>();
		for (Seen s : seen) {
			s.changed.forEach(p -> out.add(runner.named(p.address())));
			new TreeSet<>(s.written).forEach(a -> out.add(Formula.number(a)));
		}
		return out;
	}

	private List<Statement> statements(Seen s) {
		List<Statement> out = new ArrayList<>();
		Set<Place> done = new HashSet<>();
		List<String> open = new ArrayList<>();
		List<Place> places = new ArrayList<>(s.changed);
		places.sort(Comparator.comparing((Place p) -> String.valueOf(p.base()))
				.thenComparingInt(Place::offset));
		for (Place p : places) {
			if (done.contains(p) || (p.cell() && scratch.contains(p.offset()))) {
				continue;
			}
			Place before = new Place(p.base(), p.offset() - 1, p.cell());
			Place low = words.contains(before) ? before : p;
			Formula word = words.contains(low) ? s.words.get(low) : null;
			if (word != null) {
				done.add(low);
				done.add(low.next());
				out.add(change(low, word, 2));
				continue;
			}
			done.add(p);
			Formula one = s.bytes.get(p);
			if (one == null) {
				int moved = s.moved.getOrDefault(p, 0xff);
				open.add((moved == 0xff ? "" : ChangeText.bits(moved) + " of ") +
					runner.named(p.old(1)).text(Formula.PLAIN));
			}
			else {
				Formula both = runner.isDsp(p.offset()) ? null
						: wordOf(one, s.bytes.get(p.next()));
				if (both != null) {
					done.add(p.next());
				}
				out.add(change(p, both == null ? one : both, both == null ? 1 : 2));
			}
		}
		if (!open.isEmpty()) {
			s.gaps.add("changes " + open.stream()
					.distinct()
					.limit(MAX_NAMED)
					.collect(Collectors.joining(", ")) +
				(open.size() > MAX_NAMED ? " and more" : "") + " in a way not worked out");
		}
		out.addAll(s.blocks);
		return out;
	}

	private Statement change(Place p, Formula by, int size) {
		Formula value = runner.named(by);
		if (runner.isDsp(p.offset())) {
			return new Statement(Kind.DSP, null, runner.named(p.old(1)), value,
				Formula.number(size), null);
		}
		return new Statement(p.cell() ? Kind.SET : Kind.STORE, null,
			p.cell() ? p.old(size) : p.address(), value, Formula.number(size), null);
	}

	/** The word cell whose two bytes {@code low} and {@code high} are, or null. */
	private Formula wordOf(Formula low, Formula high) {
		return low.op() == Op.CELL8 && high != null && high.op() == Op.CELL8 &&
			high.n() == low.n() + 1 && words.contains(new Place(null, low.n(), true))
					? Formula.of(Op.CELL16, low.n()) : null;
	}

	// ---------------------------------------------------------------- the stack

	private static Integer moveOf(List<Statement> does, Formula cell) {
		for (Statement s : does) {
			if (s.kind() == Kind.SET && s.place().equals(cell)) {
				Integer by = s.value().distanceFrom(cell);
				return by == null || by == 0 || Math.abs(by) > 4 ? null : by;
			}
		}
		return null;
	}

	private void findStack(Collection<List<Statement>> opcodes) {
		Map<Formula, Integer> pushes = new HashMap<>();
		Map<Formula, Integer> pops = new HashMap<>();
		for (List<Statement> does : opcodes) {
			for (Statement s : does) {
				if (s.kind() != Kind.SET || moveOf(does, s.place()) == null) {
					continue;
				}
				for (Statement o : does) {
					if (o.kind() == Kind.STORE && o.place().moves(s.place())) {
						pushes.merge(s.place(), 1, Integer::sum);
					}
					else if (o.value() != null && loadsAt(o.value(), s.place())) {
						pops.merge(s.place(), 1, Integer::sum);
					}
				}
			}
		}
		pushes.keySet().retainAll(pops.keySet());
		stack = pushes.keySet()
				.stream()
				.max((a, b) -> pushes.get(a).equals(pushes.get(b)) ? b.n() - a.n()
						: pushes.get(a) - pushes.get(b))
				.orElse(null);
	}

	private static boolean loadsAt(Formula f, Formula cell) {
		boolean load = f.op() == Op.LOAD8 || f.op() == Op.LOAD16;
		return (load && f.x().has(cell)) || (f.x() != null && loadsAt(f.x(), cell)) ||
			(f.y() != null && loadsAt(f.y(), cell)) || (f.z() != null && loadsAt(f.z(), cell));
	}

	/** Says push and pop where the opcode moves the stack pointer. */
	private List<Statement> withStack(List<Statement> does) {
		if (stack == null) {
			return does;
		}
		Integer by = moveOf(does, stack);
		boolean moves = does.stream().anyMatch(s -> s.kind() == Kind.SET &&
			s.place().equals(stack));
		List<Statement> out = new ArrayList<>();
		if (!moves || by == null) {
			for (Statement s : does) {
				Integer below = s.kind() == Kind.STORE ? s.place().distanceFrom(stack) : null;
				if (below == null || below >= 0) {
					out.add(s); // what a call leaves beyond the top is no result
				}
			}
			return out;
		}
		boolean used = false;
		for (Statement s : does) {
			if (s.kind() == Kind.SET && s.place().equals(stack)) {
				continue;
			}
			if (s.kind() == Kind.STORE && s.place().moves(stack)) {
				out.add(new Statement(Kind.PUSH, null, null, s.value(), null, null));
				used = true;
				continue;
			}
			Formula value = s.value() == null ? null : popped(s.value());
			Formula place = s.place() == null ? null : popped(s.place());
			used |= (value != null && !value.equals(s.value())) ||
				(place != null && !place.equals(s.place()));
			out.add(new Statement(s.kind(), s.when(), place, value, s.size(), s.note()));
		}
		if (!used) {
			return does;
		}
		// one thing comes off the stack, also when it is used twice
		for (Statement s : out) {
			if (s.kind() == Kind.SET && s.value().op() == Op.POP) {
				List<Statement> once = new ArrayList<>(List.of(s));
				for (Statement o : out) {
					if (!o.equals(s)) {
						Formula at = o.place() == null ? null : o.place()
								.replace(p -> p.op() == Op.POP ? s.place() : p);
						once.add(new Statement(o.kind(), o.when(), at, o.value(), o.size(),
							o.note()));
					}
				}
				return once;
			}
		}
		return out;
	}

	private Formula popped(Formula f) {
		return f.replace(p -> (p.op() == Op.LOAD8 || p.op() == Op.LOAD16) && p.x().has(stack)
				? Formula.of(Op.POP, 0) : p);
	}
}
