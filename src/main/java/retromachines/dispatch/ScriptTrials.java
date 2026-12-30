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
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.SortedMap;
import java.util.TreeMap;

import retromachines.dispatch.BytecodeOpcode.Effect;
import retromachines.dispatch.Formula.Op;
import retromachines.dispatch.InterpreterDetector.Interpreter;
import retromachines.dispatch.OpcodeMeaning.Kind;
import retromachines.dispatch.OpcodeMeaning.Statement;

/**
 * Finds repeats and calls by playing small scripts on the interpreter (bead grm-m36q.4).
 *
 * <p>A repeat is spread over a counter, a saved position and perhaps an index of the slot in use,
 * in as many ways as there are drivers. What it does is always the same: a part of the script is
 * played so many times. So scripts are written that use the opcode with several counts, and the
 * number of passes is counted. Then repeats are put inside each other until that goes wrong, which
 * tells how many slots there are. Calls are tried in the same way.
 */
final class ScriptTrials {

	private static final int[] COUNTS = { 2, 3, 5, 20 };
	/** Deeper than this is not tried. */
	private static final int MAX_DEPTH = 8;
	private static final int MAX_COMMANDS = 3000;
	private static final int STEP = 0x20;

	private final HandlerRuns runner;
	private final int base;
	private final Map<Integer, Integer> script = new HashMap<>();

	private ScriptTrials(HandlerRuns runner) {
		this.runner = runner;
		base = runner.scriptPage() << 8;
	}

	/**
	 * Looks for repeats and calls.
	 *
	 * @param interpreter the interpreter
	 * @param runner runs it
	 * @param next where the stream goes on after each opcode, as far as it is known
	 * @return the statements that say so, by opcode
	 */
	static SortedMap<Integer, Statement> find(Interpreter interpreter, HandlerRuns runner,
			Map<Integer, Formula> next) {
		SortedMap<Integer, Statement> out = new TreeMap<>();
		ScriptTrials t = new ScriptTrials(runner);
		List<BytecodeOpcode> saves = new ArrayList<>();
		List<BytecodeOpcode> loads = new ArrayList<>();
		for (BytecodeOpcode o : interpreter.opcodes()) {
			if (o.length() < 1 || runner.bytesFor(o).isEmpty()) {
				continue;
			}
			Integer word = wordOf(next.get(o.opcode()));
			if (word != null && o.effects().contains(Effect.GOTO)) {
				Statement s = t.repeat(o, word);
				if (s != null) {
					out.put(o.opcode(), s);
				}
			}
			if (o.effects().contains(Effect.SAVE)) {
				saves.add(o);
			}
			if (o.effects().contains(Effect.LOAD)) {
				loads.add(o);
			}
		}
		for (BytecodeOpcode a : saves) {
			for (BytecodeOpcode b : loads) {
				if (out.containsKey(a.opcode()) && out.containsKey(b.opcode())) {
					continue;
				}
				t.pair(a, b, wordOf(next.get(a.opcode())), out);
			}
		}
		return out;
	}

	/** The offset of the operand word that a stream can go on at, or null. */
	private static Integer wordOf(Formula next) {
		if (next == null) {
			return null;
		}
		List<Integer> words = new ArrayList<>();
		next.visit(f -> {
			if (f.op() == Op.WORD) {
				words.add(f.n());
			}
		});
		return words.isEmpty() ? null : words.get(0);
	}

	private int put(int at, BytecodeOpcode o, int countAt, int count, Integer word, int to) {
		for (int k = 0; k < o.length(); k++) {
			script.put(at + k, k == 0 ? runner.bytesFor(o).get(0) : k == countAt ? count : 0);
		}
		if (word != null) {
			script.put(at + word, to & 0xff);
			script.put(at + word + 1, to >> 8);
		}
		return at + o.length();
	}

	private List<Integer> play(int max) {
		List<Integer> out = runner.play(script, base, max);
		script.clear();
		return out;
	}

	private static int visits(List<Integer> played, int at) {
		int n = 0;
		for (int a : played) {
			n += a == at ? 1 : 0;
		}
		return n;
	}

	/** The passes up to the first command at {@code end}, or -1 when it never comes there. */
	private static int passes(List<Integer> played, int at, int end) {
		int last = played.indexOf(end);
		return last < 0 ? -1 : visits(played.subList(0, last), at);
	}

	// ---------------------------------------------------------------- one opcode that jumps back

	/** A command that jumps back to an address until it has done so often enough. */
	private Statement repeat(BytecodeOpcode o, int word) {
		for (int k = 1; k < o.length(); k++) {
			if (k == word || k == word + 1) {
				continue;
			}
			Integer more = null;
			for (int n : COUNTS) {
				int end = put(base, o, k, n, word, base);
				int seen = passes(play(MAX_COMMANDS), base, end);
				if (seen < 2 || (more != null && more != seen - n) || Math.abs(seen - n) > 1) {
					more = null;
					break;
				}
				more = seen - n;
			}
			if (more == null) {
				continue;
			}
			int none = put(base, o, k, 0, word, base);
			int zero = passes(play(MAX_COMMANDS), base, none);
			int n = 2 - more;
			int depth = 1;
			while (depth < MAX_DEPTH && nests(o, k, n, word, depth + 1)) {
				depth++;
			}
			return new Statement(Kind.REPEAT, null, null, Formula.of(Op.WORD, word),
				times(k, more, zero), nesting(depth));
		}
		return null;
	}

	/** Whether {@code depth} repeats that all go back to the same place work, twice each. */
	private boolean nests(BytecodeOpcode o, int k, int n, int word, int depth) {
		int at = base;
		for (int d = 0; d < depth; d++) {
			at = put(at, o, k, n, word, base);
		}
		return passes(play(MAX_COMMANDS), base, at) == 1 << depth;
	}

	/**
	 * How often something is played.
	 *
	 * @param k where the count is
	 * @param more what is added to it
	 * @param zero how often it is played when the count is 0, or -1: for ever
	 */
	private static Formula times(int k, int more, int zero) {
		Formula count = Formula.of(Op.BYTE, k);
		Formula times = more == 0 ? count : Formula.plus(count, more);
		return zero == more ? times
				: new Formula(Op.IF, Formula.of(Op.EQ, count, Formula.number(0)),
					Formula.number(zero < 0 ? OpcodeMeaning.FOREVER : zero), times, 0);
	}

	private static String nesting(int depth) {
		return depth == 0 ? null : depth == 1 ? "cannot be nested"
				: "can be nested " + depth + " deep" + (depth == MAX_DEPTH ? " or more" : "");
	}

	// ---------------------------------------------------------------- a start and an end

	private void pair(BytecodeOpcode a, BytecodeOpcode b, Integer word,
			SortedMap<Integer, Statement> out) {
		if (word != null) {
			call(a, b, word, out);
			return;
		}
		for (BytecodeOpcode counter : List.of(a, b)) {
			for (int k = 1; k < counter.length(); k++) {
				boolean first = counter.equals(a);
				Integer more = null;
				for (int n : COUNTS) {
					int seen = passes(a, b, first, k, n, 1);
					if (seen < 2 || (more != null && more != seen - n) ||
						Math.abs(seen - n) > 1) {
						more = null;
						break;
					}
					more = seen - n;
				}
				if (more == null) {
					continue;
				}
				int zero = passes(a, b, first, k, 0, 1);
				int depth = 1;
				while (depth < MAX_DEPTH &&
					passes(a, b, first, k, 2 - more, depth + 1) == 1 << (depth + 1)) {
					depth++;
				}
				Statement s = new Statement(Kind.REPEAT, null, null, null, times(k, more, zero),
					nesting(depth));
				Statement other = new Statement(Kind.REPEAT, null, null, null, null,
					first ? "end" : "start");
				out.put(a.opcode(), first ? s : other);
				out.put(b.opcode(), first ? other : s);
				return;
			}
		}
	}

	/** How often the innermost part of {@code depth} nested repeats is played, or -1. */
	private int passes(BytecodeOpcode a, BytecodeOpcode b, boolean first, int k, int n,
			int depth) {
		int at = base;
		for (int d = 0; d < depth; d++) {
			at = put(at, a, first ? k : -1, n, null, 0);
		}
		int inner = at;
		for (int d = 0; d < depth; d++) {
			at = put(at, b, first ? -1 : k, n, null, 0);
		}
		return passes(play(MAX_COMMANDS), inner, at);
	}

	private void call(BytecodeOpcode a, BytecodeOpcode b, int word,
			SortedMap<Integer, Statement> out) {
		Formula times = null;
		int countAt = -1;
		int once = 0;
		for (int k = 1; k < a.length() && countAt < 0; k++) {
			Integer more = k == word || k == word + 1 ? null : counted(a, b, word, k);
			if (more != null) {
				countAt = k;
				once = 1 - more;
				times = times(k, more, called(a, b, word, k, 0));
			}
		}
		int depth = 0;
		while (depth < MAX_DEPTH && returns(a, b, word, countAt, once, depth + 1)) {
			depth++;
		}
		if (depth == 0 && times == null) {
			return;
		}
		out.put(a.opcode(), new Statement(Kind.CALL_STREAM, null, null, Formula.of(Op.WORD, word),
			times, nesting(depth)));
		out.put(b.opcode(),
			new Statement(Kind.CALL_STREAM, null, null, null, null, "return from a call"));
	}

	/** What to add to the operand at {@code k} for the number of times, or null. */
	private Integer counted(BytecodeOpcode a, BytecodeOpcode b, int word, int k) {
		Integer more = null;
		for (int n : COUNTS) {
			int seen = called(a, b, word, k, n);
			if (seen < 2 || (more != null && more != seen - n) || Math.abs(seen - n) > 1) {
				return null;
			}
			more = seen - n;
		}
		return more;
	}

	/** How often a stream is played that is called with a count, or -1. */
	private int called(BytecodeOpcode a, BytecodeOpcode b, int word, int k, int n) {
		int to = base + STEP;
		int after = put(base, a, k, n, word, to);
		put(after, b, -1, 0, null, 0);
		put(to, b, -1, 0, null, 0);
		return passes(play(MAX_COMMANDS), to, after);
	}

	/** Whether calls inside each other come back in turn. */
	private boolean returns(BytecodeOpcode a, BytecodeOpcode b, int word, int countAt, int count,
			int depth) {
		List<Integer> expected = new ArrayList<>();
		List<Integer> back = new ArrayList<>();
		for (int d = 0; d < depth; d++) {
			int at = base + d * STEP;
			int after = put(at, a, countAt, count, word, at + STEP);
			put(after, b, -1, 0, null, 0);
			expected.add(at);
			back.add(0, after);
		}
		int last = base + depth * STEP;
		put(last, b, -1, 0, null, 0);
		expected.add(last);
		expected.addAll(back);
		List<Integer> played = play(expected.size());
		return played.size() >= expected.size() &&
			played.subList(0, expected.size()).equals(expected);
	}
}
