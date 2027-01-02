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
import java.util.Collection;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.SortedMap;
import java.util.TreeSet;
import java.util.function.Predicate;
import java.util.stream.Collectors;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

import retromachines.dispatch.Formula.Op;
import retromachines.dispatch.HandlerRuns.Run;
import retromachines.dispatch.InterpreterDetector.Interpreter;
import retromachines.dispatch.OpcodeMeaning.Fade;
import retromachines.dispatch.OpcodeMeaning.Fade.Upper;
import retromachines.dispatch.OpcodeMeaning.Kind;
import retromachines.dispatch.OpcodeMeaning.Statement;

/**
 * Finds what a program changes little by little while a counter runs (bead grm-m36q.32), such as a
 * fade of the volume or a slide of the pitch. An opcode only stores the counter and the step; the
 * code that a music driver runs at every tick does the rest.
 *
 * <p><b>Method.</b> Each byte that an opcode stores may be a counter. {@link HandlerRuns} runs the
 * code outside the handlers from every place that reads it. It is a counter when that code takes 1
 * off it, and what moves by the contents of another place at the same time is what fades. That has
 * to end: either it stays as it is when the counter is 0, or the step is cleared at the last tick.
 * A vibrato, which starts its counter again and turns its step around, does neither.
 */
final class Fades {

	private static final int SEEDS = 24;
	private static final int STEPS = 400;
	/** Made-up states can be impossible ones, so some runs may go another way. */
	private static final double MOST = 0.75;
	/** So many runs are searched for places; the others only check them. */
	private static final int NAMERS = 3;
	/** So many instructions and blocks before a load of the counter can belong to it. */
	private static final int BACK = 16;
	private static final int BLOCKS = 2;
	/** More than any counter's value in the runs that begin with a delay. */
	private static final int DELAY = 0x55;
	/** Voices have a small index, and code may do something else for a big one. */
	private static final int INDEXES = 0x10;

	/**
	 * What the code of every tick does. All but {@code wide} are addresses.
	 *
	 * @param counter the counter, a byte
	 * @param delay a counter that has to run out before this one starts, or null
	 * @param value what changes
	 * @param wide whether that and the step are words
	 * @param step what is added to it at each tick
	 * @param upper the higher bytes of both, lowest first, when they are kept apart; else empty
	 * @param goal what its high byte, or only byte, is set to at the last tick; or null
	 */
	record Change(Formula counter, Formula delay, Formula value, boolean wide, Formula step,
			List<Upper> upper, Formula goal) {

		@Override
		public String toString() {
			String size = wide ? "word" : "byte";
			return size + "[" + value.text(Formula.PLAIN) + "] += " + size + "[" +
				step.text(Formula.PLAIN) + "]" +
				upper.stream()
						.map(u -> ", then byte[" + u.place().text(Formula.PLAIN) + "] += byte[" +
							u.step().text(Formula.PLAIN) + "]")
						.collect(Collectors.joining()) +
				" while byte[" + counter.text(Formula.PLAIN) + "]" +
				(delay == null ? "" : " after byte[" + delay.text(Formula.PLAIN) + "]") +
				(goal == null ? "" : ", then to byte[" + goal.text(Formula.PLAIN) + "]");
		}

		/** {@return the byte of the value that is set to the goal} */
		private Formula top() {
			return contents(wide ? shifted(value, 1) : value, false);
		}
	}

	private final Program program;
	private final HandlerRuns runner;
	private final Collection<Formula> stored;
	private final Set<Address> handlers = new HashSet<>();
	private final StateWalk walk;
	/** The cell that points at the voice's block, or -1. */
	private final int pointer;

	private Fades(Program program, Interpreter i, HandlerRuns runner, Collection<Formula> stored,
			TaskMonitor monitor) throws CancelledException {
		this.program = program;
		this.runner = runner;
		this.stored = stored;
		i.opcodes().forEach(o -> handlers.addAll(o.code()));
		long home = i.stream().homeLo();
		boolean indexed = (home & StreamWalker.INDEXED) != 0;
		pointer = (home & StreamWalker.THROUGH) != 0 ? (int) home & 0xffff : -1;
		walk = new StateWalk(program, new StreamWalker.Cpu(program), runner.indexCells(),
			i.stream().homeHi() == home + 1 ? 2 : 1);
		Set<Address> from = new TreeSet<>();
		i.opcodes().forEach(o -> from.add(o.handler()));
		if (indexed) {
			from.add(i.stream().fetch());
		}
		walk.run(from, indexed, monitor);
		walk.run(StateWalk.routinesNear(program, i.jump()), false, monitor);
	}

	/**
	 * Finds the changes.
	 *
	 * @param program the program
	 * @param i the interpreter
	 * @param runner runs its code
	 * @param stored the addresses of the bytes that its opcodes store
	 * @param monitor checked for each of them
	 * @return the changes
	 * @throws CancelledException if the monitor is cancelled
	 */
	static List<Change> find(Program program, Interpreter i, HandlerRuns runner,
			Collection<Formula> stored, TaskMonitor monitor) throws CancelledException {
		Fades f = new Fades(program, i, runner, stored, monitor);
		List<Change> out = new ArrayList<>();
		for (Formula counter : stored) {
			monitor.checkCancelled();
			for (Address site : f.readsOf(counter)) {
				for (Address start : f.startsOf(site)) {
					for (Change c : f.at((int) start.getOffset() & 0xffff, counter)) {
						Change same = out.stream()
								.filter(o -> o.counter.equals(c.counter) && o.value.equals(c.value))
								.findFirst()
								.orElse(null);
						if (same == null) {
							out.add(c);
						}
						else if (same.delay == null && c.delay != null &&
							same.step.equals(c.step)) {
							out.set(out.indexOf(same), c); // from further back, it shows
						}
					}
				}
			}
		}
		// two bytes of a longer number look like a word when few runs carry into them
		List<Change> longer = out.stream().filter(c -> !c.upper.isEmpty()).toList();
		out.removeIf(c -> longer.stream()
				.anyMatch(l -> l.counter.equals(c.counter) &&
					l.upper.stream().anyMatch(u -> u.place().equals(c.value))));
		return out;
	}

	/** The places outside the handlers that load the byte. */
	private Set<Address> readsOf(Formula at) {
		Set<Address> out = new TreeSet<>();
		if (at.op() == Op.NUMBER) {
			add(walk.byCell.get(at.n()), out);
		}
		Formula base = baseOf(at);
		int n = offsetOf(at);
		if (base.op() == Op.INDEX) {
			add(walk.byIndex.get(n), out);
			add(walk.byAny.get(n), out);
		}
		if (base.op() == Op.CELL16) {
			SortedMap<Integer, StateWalk.Use> uses = walk.byPointer.get(base.n());
			add(uses == null ? null : uses.get(n), out);
		}
		out.removeAll(handlers);
		return out;
	}

	/**
	 * Where to run from: the load itself, and the blocks before it, since the code may copy the
	 * step to a cell of its own and look at the counter only then.
	 */
	private List<Address> startsOf(Address site) {
		List<Address> out = new ArrayList<>(List.of(site));
		Instruction i = program.getListing().getInstructionAt(site);
		for (int n = 0; n < BACK && i != null && out.size() <= BLOCKS; n++) {
			Instruction before = i.getPrevious();
			if (before == null || !i.getAddress().equals(before.getFallThrough())) {
				before = branchTo(i);
			}
			if (before == null) {
				break;
			}
			i = before;
			if (program.getFunctionManager().getFunctionAt(i.getAddress()) != null ||
				isFlowedTo(i)) {
				out.add(i.getAddress());
			}
		}
		return out;
	}

	private static boolean isFlowedTo(Instruction i) {
		ReferenceIterator to = i.getReferenceIteratorTo();
		while (to.hasNext()) {
			if (to.next().getReferenceType().isFlow()) {
				return true;
			}
		}
		return false;
	}

	/** The first branch to {@code i} from code before it, or null. */
	private Instruction branchTo(Instruction i) {
		Instruction first = null;
		ReferenceIterator to = i.getReferenceIteratorTo();
		while (to.hasNext()) {
			Reference r = to.next();
			if (r.getReferenceType().isJump() && r.getFromAddress().compareTo(i.getAddress()) < 0 &&
				(first == null || r.getFromAddress().compareTo(first.getAddress()) < 0)) {
				first = program.getListing().getInstructionAt(r.getFromAddress());
			}
		}
		return first;
	}

	private static void add(StateWalk.Use use, Set<Address> out) {
		if (use != null) {
			out.addAll(use.reads);
		}
	}

	// ---------------------------------------------------------------- the code of one tick

	private List<Change> at(int pc, Formula counter) {
		List<Run> idle = new ArrayList<>();
		List<Run> on = counting(pc, counter, null, idle);
		Formula delay = null;
		if (on.size() * 2 < SEEDS) {
			for (Formula d : stored) {
				if (!d.equals(counter) && idle.stream().anyMatch(r -> r.reads.contains(at(d, r)))) {
					List<Run> later = counting(pc, counter, d, new ArrayList<>());
					if (later.size() * 2 >= SEEDS && delays(pc, counter, d)) {
						on = later;
						delay = d;
						break;
					}
				}
			}
			if (delay == null) {
				return List.of();
			}
		}
		List<Run> off = new ArrayList<>();
		List<Run> last = new ArrayList<>();
		for (Run r : on) {
			off.add(run(r.seed, pc, counter, 0, delay, 0));
			last.add(run(r.seed, pc, counter, 1, delay, 0));
		}
		List<Change> out = new ArrayList<>();
		for (boolean wide : new boolean[] { true, false }) {
			for (Map.Entry<Formula, Formula> e : moved(on, counter, wide).entrySet()) {
				Formula v = e.getKey();
				Formula step = e.getValue();
				boolean stays = most(off, r -> !r.first.containsKey(at(v, r)));
				boolean cleared = most(last, r -> r.writes.containsKey(at(step, r)) &&
					after(r, step, wide) == 0);
				// a loop that adds up a table counts down too, but nobody sets its numbers
				boolean set = runner.isWritable(at(step, on.get(0)));
				if (set && (stays || cleared)) {
					out.add(new Change(counter, delay, v, wide, step,
						wide ? List.of() : upper(on, v, counter), goal(last, v, wide, counter)));
				}
			}
		}
		return out;
	}

	/** The runs in which the counter goes down by 1; the others go to {@code idle}. */
	private List<Run> counting(int pc, Formula counter, Formula delay, List<Run> idle) {
		List<Run> out = new ArrayList<>();
		for (int seed = 0; seed < SEEDS; seed++) {
			Run r = run(seed, pc, counter, 3 + seed, delay, 0);
			boolean counts = r.first.getOrDefault(at(counter, r), -1) == 2 + seed;
			(counts ? out : idle).add(r);
		}
		return out;
	}

	/** Whether {@code delay} counts down first, and the counter waits for it. */
	private boolean delays(int pc, Formula counter, Formula delay) {
		int waits = 0;
		for (int seed = 0; seed < SEEDS; seed++) {
			Run r = run(seed, pc, counter, 3 + seed, delay, DELAY);
			waits += r.first.getOrDefault(at(delay, r), -1) == DELAY - 1 &&
				!r.first.containsKey(at(counter, r)) ? 1 : 0;
		}
		return waits * 2 >= SEEDS;
	}

	private Run run(int seed, int pc, Formula counter, int value, Formula delay, int wait) {
		int x = seed % INDEXES;
		// the field of a block is read with its offset in Y
		int y = baseOf(counter).op() == Op.CELL16 ? offsetOf(counter) : -1;
		Run probe = runner.from(seed, pc, x, y, Map.of(), 0);
		Map<Integer, Integer> given = new HashMap<>();
		if (delay != null) {
			given.put(at(delay, probe), wait);
		}
		given.put(at(counter, probe), value);
		return runner.from(seed, pc, x, y, given, STEPS);
	}

	/** What changes by the contents of another place in all runs, and that place. */
	private Map<Formula, Formula> moved(List<Run> runs, Formula counter, boolean wide) {
		Map<Formula, Formula> out = new LinkedHashMap<>();
		for (Run one : runs.subList(0, Math.min(NAMERS, runs.size()))) {
			moved(one, runs, counter, wide, out);
		}
		return out;
	}

	private void moved(Run one, List<Run> runs, Formula counter, boolean wide,
			Map<Formula, Formula> out) {
		for (int a : new TreeSet<>(one.first.keySet())) {
			if (a == at(counter, one) || one.isPosition(a) ||
				(!wide && (one.first.containsKey(a + 1) || one.first.containsKey(a - 1)))) {
				continue;
			}
			for (Formula v : named(one, a, counter)) {
				if (!most(runs, r -> change(r, v, wide) >= 0) ||
					runs.stream().filter(r -> change(r, v, wide) > 0).count() * 2 < runs.size()) {
					continue;
				}
				for (int b : new TreeSet<>(one.reads)) {
					for (Formula s : named(one, b, counter)) {
						if (most(runs, r -> before(r, s, wide) == change(r, v, wide))) {
							out.putIfAbsent(v, s);
						}
					}
				}
			}
		}
	}

	/** The bytes that go up by another place, and by one more when the last one carries. */
	private List<Upper> upper(List<Run> runs, Formula low, Formula counter) {
		List<Upper> out = new ArrayList<>();
		Run one = runs.get(0);
		Set<Formula> done = new HashSet<>(Set.of(low));
		for (Formula last = low; last != null;) {
			Formula below = last;
			last = null;
			for (int a : new TreeSet<>(one.first.keySet())) {
				for (Formula v : named(one, a, counter)) {
					Formula s = done.contains(v) ? null : carried(runs, one, below, v, counter);
					if (s != null && last == null) {
						out.add(new Upper(v, s));
						done.add(v);
						last = v;
					}
				}
			}
		}
		return out;
	}

	/** What is added to {@code v} along with the carry out of {@code below}, or null. */
	private Formula carried(List<Run> runs, Run one, Formula below, Formula v, Formula counter) {
		Predicate<Run> carry = r -> r.first.getOrDefault(at(below, r), 0xff) < before(r, below,
			false);
		if (runs.stream().noneMatch(carry) || runs.stream().allMatch(carry)) {
			return null;
		}
		for (int b : new TreeSet<>(one.reads)) {
			for (Formula s : named(one, b, counter)) {
				if (most(runs, r -> change(r, v, false) == (before(r, s, false) +
					(carry.test(r) ? 1 : 0) & 0xff))) {
					return s;
				}
			}
		}
		return null;
	}

	private static boolean most(List<Run> runs, Predicate<Run> is) {
		return runs.stream().filter(is).count() >= runs.size() * MOST;
	}

	/** What the value is set to at the last tick, or null. */
	private Formula goal(List<Run> last, Formula value, boolean wide, Formula counter) {
		Formula top = wide ? shifted(value, 1) : value;
		Run one = last.get(0);
		for (int b : new TreeSet<>(one.reads)) {
			for (Formula g : named(one, b, counter)) {
				if (!g.equals(top) &&
					most(last, r -> r.after(at(top, r)) == r.before(at(g, r)))) {
					return g;
				}
			}
		}
		return null;
	}

	/**
	 * What an address can be in all runs: itself, in the voice's arrays, or in its block. What
	 * counts for a voice changes things of that voice, and a counter for all changes those of all.
	 */
	private List<Formula> named(Run r, int a, Formula counter) {
		List<Formula> out = new ArrayList<>();
		if (counter.op() == Op.NUMBER) {
			out.add(Formula.number(a));
			return out;
		}
		if (a >= r.x) {
			out.add(Formula.plus(Formula.of(Op.INDEX, 0), a - r.x));
		}
		if (pointer >= 0) {
			int d = a - (r.before(pointer) | r.before(pointer + 1) << 8);
			if (d >= 0 && d < 0x100) {
				out.add(Formula.plus(Formula.of(Op.CELL16, pointer), d));
			}
		}
		return out;
	}

	private static int at(Formula place, Run r) {
		return place.in(r) & 0xffff;
	}

	private static int before(Run r, Formula place, boolean wide) {
		int a = at(place, r);
		return r.before(a) | (wide ? r.before(a + 1) << 8 : 0);
	}

	private static int after(Run r, Formula place, boolean wide) {
		int a = at(place, r);
		return r.after(a) | (wide ? r.after(a + 1) << 8 : 0);
	}

	/** By how much it goes up the first time, or -1 when it is not written. */
	private static int change(Run r, Formula place, boolean wide) {
		int a = at(place, r);
		if (!r.first.containsKey(a) || (wide && !r.first.containsKey(a + 1))) {
			return -1;
		}
		int now = r.first.get(a) | (wide ? r.first.get(a + 1) << 8 : 0);
		return now - before(r, place, wide) & (wide ? 0xffff : 0xff);
	}

	// ---------------------------------------------------------------- places

	private static boolean isSum(Formula place) {
		return place.op() == Op.ADD && place.y().op() == Op.NUMBER;
	}

	private static Formula baseOf(Formula place) {
		return isSum(place) ? place.x() : place;
	}

	private static int offsetOf(Formula place) {
		return isSum(place) ? place.y().n() : 0;
	}

	private static Formula shifted(Formula place, int by) {
		return place.op() == Op.NUMBER ? Formula.number(place.n() + by)
				: Formula.plus(baseOf(place), offsetOf(place) + by);
	}

	/** What is at {@code place}. */
	private static Formula contents(Formula place, boolean wide) {
		return place.op() == Op.NUMBER ? Formula.of(wide ? Op.CELL16 : Op.CELL8, place.n())
				: Formula.of(wide ? Op.LOAD16 : Op.LOAD8, place);
	}

	// ---------------------------------------------------------------- what an opcode starts

	/**
	 * Says which changes an opcode starts.
	 *
	 * @param changes what the code of every tick does
	 * @param does what the opcode does
	 * @return the fades
	 */
	static List<Fade> startedBy(List<Change> changes, List<Statement> does) {
		List<Fade> out = new ArrayList<>();
		for (Change c : changes) {
			Statement count = storeTo(c.counter, false, does);
			Formula ticks = count == null ? null : only(count.value(), count);
			if (ticks == null || ticks.isNumber(0)) {
				continue; // it leaves the counter alone, or stops a fade
			}
			Statement step = storeTo(c.step, c.wide, does);
			Statement goal = c.goal == null ? null : storeTo(c.goal, false, does);
			Formula to = step == null ? null : targetOf(step.value(), c.top(), ticks);
			Formula end = goal == null ? null : only(goal.value(), goal);
			if (to == null) {
				to = end;
			}
			Set<Formula> when = new HashSet<>();
			conditions(count.value(), ticks, when);
			if (step != null) {
				conditions(step.value(), only(step.value(), step), when);
			}
			Formula target = to;
			// with no time there is no fade, and one to where it already is does nothing
			when.removeIf(w -> (w.has(ticks) && w.y() != null && w.y().isNumber(0)) ||
				(target != null && w.has(target) && w.has(c.top())));
			if (when.size() > 1) {
				continue;
			}
			Statement delay = c.delay == null ? null : storeTo(c.delay, false, does);
			Set<Statement> parts = new HashSet<>();
			parts.add(count);
			if (step != null) {
				parts.add(step);
			}
			if (goal != null && to != null && to.equals(end)) {
				parts.add(goal);
			}
			if (delay != null) {
				parts.add(delay);
			}
			out.add(new Fade(when.isEmpty() ? null : when.iterator().next(),
				to != null ? c.top() : contents(c.value, c.wide), to,
				to != null ? null : contents(c.step, c.wide),
				c.upper.stream()
						.map(u -> new Upper(contents(u.place(), false), contents(u.step(), false)))
						.toList(),
				ticks,
				delay == null ? null : delay.value(), step == null, parts));
		}
		return out;
	}

	private static Statement storeTo(Formula place, boolean wide, List<Statement> does) {
		for (Statement s : does) {
			boolean word = s.size() != null && s.size().isNumber(2);
			if (s.when() == null && word == wide && ((s.kind() == Kind.STORE &&
				s.place().equals(place)) ||
				(s.kind() == Kind.SET && place.isNumber(s.place().n())))) {
				return s;
			}
		}
		return null;
	}

	/** The one value other than 0 and the old one that {@code f} can have, 0, or null. */
	private static Formula only(Formula f, Statement of) {
		Set<Formula> values = new HashSet<>();
		leaves(f, values);
		values.remove(contentsOf(of));
		if (values.size() > 1) {
			values.remove(Formula.number(0));
		}
		return values.size() == 1 ? values.iterator().next() : null;
	}

	private static Formula contentsOf(Statement s) {
		return s.kind() == Kind.SET ? s.place() : contents(s.place(), s.size().isNumber(2));
	}

	private static void leaves(Formula f, Set<Formula> out) {
		if (f.op() == Op.IF) {
			leaves(f.y(), out);
			leaves(f.z(), out);
		}
		else {
			out.add(f);
		}
	}

	/** Collects what has to hold for {@code f} to be {@code value}. */
	private static boolean conditions(Formula f, Formula value, Set<Formula> out) {
		if (f.op() != Op.IF) {
			return f.equals(value);
		}
		Set<Formula> yes = new HashSet<>();
		Set<Formula> no = new HashSet<>();
		boolean first = conditions(f.y(), value, yes);
		boolean second = conditions(f.z(), value, no);
		if (first) {
			out.addAll(yes);
		}
		if (second) {
			out.addAll(no);
		}
		if (first != second) {
			out.add(first ? f.x() : f.x().negated());
		}
		return first || second;
	}

	/** Where the step leads to, if it is the way from {@code from} divided by the time. */
	private static Formula targetOf(Formula step, Formula from, Formula ticks) {
		Set<Formula> found = new HashSet<>();
		step.visit(f -> {
			if (f.op() == Op.STEP && f.y().equals(from) && f.z().equals(ticks)) {
				found.add(f.x());
			}
		});
		return found.size() == 1 ? found.iterator().next() : null;
	}
}
