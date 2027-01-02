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
import java.util.BitSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

import retromachines.dispatch.Formula.Names;
import retromachines.dispatch.HandlerRuns.Input;
import retromachines.dispatch.HandlerRuns.Patch;

/**
 * What an opcode does, as far as {@link OpcodeMeanings} has worked it out (bead grm-m36q.4).
 *
 * @param verb a word for it, such as {@code push}; null when there is none, or it is not certain
 * @param statements what it does, in order
 * @param fades what it starts that goes on at every tick; the stores that do it are statements too
 * @param gaps what is not worked out; empty when nothing is left
 * @param untried the values, of an operand or a cell, with which no run came to an end
 * @param ahead what the driver's look-ahead does with it ({@link LookAhead}), or null when that
 *            only skips it
 */
record OpcodeMeaning(String verb, List<Statement> statements, List<Fade> fades, List<String> gaps,
		Map<Patch, BitSet> untried, OpcodeMeaning ahead) {

	private static final String AHEAD = "in the look-ahead: ";

	/** A meaning without a fade or a look-ahead. */
	OpcodeMeaning(String verb, List<Statement> statements, List<String> gaps,
			Map<Patch, BitSet> untried) {
		this(verb, statements, List.of(), gaps, untried, null);
	}

	/**
	 * This, with what the look-ahead does. An opcode whose handler does nothing gets its name from
	 * there: it is no {@code nop}.
	 *
	 * @param there the same opcode in the look-ahead
	 * @return both
	 */
	OpcodeMeaning with(OpcodeMeaning there) {
		if (there.statements.isEmpty() && there.isWhole()) {
			return this;
		}
		boolean sets = there.statements.stream()
				.allMatch(s -> s.kind == Kind.SET || s.kind == Kind.STORE);
		return new OpcodeMeaning(!"nop".equals(verb) ? verb : sets ? there.verb : null, statements,
			fades, gaps, untried, there);
	}

	/** The kinds of a statement. */
	enum Kind {
		/** Puts {@code value} in the cell {@code place}. */
		SET,
		/** Puts {@code value} in memory at the address {@code place}. */
		STORE,
		/** Puts {@code value} in the sound chip's register {@code place}. */
		DSP,
		/** Puts {@code value} on the interpreter's stack. */
		PUSH,
		/** The stream goes on at {@code value}. */
		GOTO,
		/** Calls native code at {@code value}. */
		CALL,
		/** Jumps to native code at {@code value}. */
		JUMP,
		/** Ends the stream. */
		END,
		/** Goes back to the interpreter's caller. */
		RETURN,
		/** Copies {@code size} bytes from {@code value} to {@code place}. */
		COPY,
		/** Fills {@code size} bytes at {@code place} with {@code value}. */
		FILL,
		/**
		 * Plays the part from {@code value} on, or from the command after the start, {@code size}
		 * times in all. Without a size it is the other end of such a repeat.
		 */
		REPEAT,
		/** Plays the stream at {@code value} and comes back; without a value it comes back. */
		CALL_STREAM,
		/** Goes on at the case that {@code value} chooses. */
		SWITCH
	}

	/**
	 * One thing it does.
	 *
	 * @param kind the kind
	 * @param when the condition, or null
	 * @param place where, or null
	 * @param value what, or null
	 * @param size how many bytes; null when {@code value} says it
	 * @param note more words
	 */
	record Statement(Kind kind, Formula when, Formula place, Formula value, Formula size,
			String note) {

		/** Whether two bytes are stored: {@code size} says so, as a number has no width. */
		private boolean isWord() {
			return size != null && size.isNumber(2);
		}

		/** {@return this in words; {@code brief} leaves out where a stream goes on} */
		String text(Names names, boolean brief) {
			String s = switch (kind) {
				case SET -> ChangeText.of(place.text(names), place, value, place.isWide(), names);
				case STORE -> ChangeText.of(
					Formula.of(isWord() ? Formula.Op.LOAD16 : Formula.Op.LOAD8, place).text(names),
					Formula.of(isWord() ? Formula.Op.LOAD16 : Formula.Op.LOAD8, place), value,
					isWord(), names);
				case DSP -> ChangeText.of(place.text(names), place, value, false, names);
				case PUSH -> "push " + value.text(names);
				case GOTO -> brief ? "goto" : "goto " + value.text(names);
				case CALL -> "call native code" + (brief ? "" : " at " + value.text(names));
				case JUMP -> "jump to native code at " + value.text(names);
				case END -> "end the stream";
				case RETURN -> "return to the interpreter's caller";
				case COPY -> "copy " + size.text(names) + " bytes from [" + value.text(names) +
					"] to [" + place.text(names) + "]";
				case FILL -> "fill " + size.text(names) + " bytes at [" + place.text(names) +
					"] with " + value.text(names);
				case REPEAT -> size == null ? note + " of a repeat"
						: "repeat" + (value == null || brief ? "" : " from " + value.text(names)) +
							", " + times(size, names) + how(brief);
				case CALL_STREAM -> value == null ? note
						: "call the stream" + (brief ? "" : " at " + value.text(names)) +
							(size == null ? "" : ", " + times(size, names)) + how(brief);
				case SWITCH -> "switch on " + value.text(names);
			};
			return when == null ? s : "if " + when.text(names) + " " + s;
		}

		/** This with the operands filled in, or null when it then does nothing. */
		private Statement with(int[] bytes) {
			Formula cond = when == null ? null : when.with(bytes);
			if (cond != null && cond.isNumber(0)) {
				return null;
			}
			Formula to = value == null ? null : value.with(bytes);
			if (kind == Kind.SET && place.equals(to)) {
				return null;
			}
			boolean always = cond != null && cond.op() == Formula.Op.NUMBER;
			return new Statement(kind, always ? null : cond,
				place == null ? null : place.with(bytes), to,
				size == null ? null : size.with(bytes), note);
		}

		private String how(boolean brief) {
			return brief || note == null ? "" : ", " + note;
		}

		private static String times(Formula n, Names names) {
			if (n.op() == Formula.Op.IF) {
				return times(n.z(), names) + " (" + times(n.y(), names) + " when " +
					n.x().x().text(names) + " is 0)";
			}
			return n.isNumber(FOREVER) ? "for ever"
					: n.op() == Formula.Op.NUMBER ? n.n() + (n.n() == 1 ? " time" : " times")
							: n.text(names) + " times";
		}
	}

	/**
	 * Something that changes little by little from now on, until a counter has run out. Where it
	 * goes to is right but for a rounded step, which can leave it a little short.
	 *
	 * @param when the condition, or null
	 * @param place what changes
	 * @param to what it goes to, or null when that is not known
	 * @param step what is added at each tick, when {@code to} is null
	 * @param upper the higher bytes of both, when they are kept apart; else empty
	 * @param ticks for how long
	 * @param delay how many ticks go by first, or null
	 * @param later whether something else than this opcode sets the step
	 * @param parts the statements that start it
	 */
	record Fade(Formula when, Formula place, Formula to, Formula step, List<Upper> upper,
			Formula ticks, Formula delay, boolean later, Set<Statement> parts) {

		/**
		 * A higher byte.
		 *
		 * @param place where it is
		 * @param step what is added to it, and the carry
		 */
		record Upper(Formula place, Formula step) {}

		/** {@return this in words} */
		String text(Names names) {
			String time = ticks.part(names) + (ticks.isNumber(1) ? " tick" : " ticks");
			return (when == null ? "" : "if " + when.text(names) + " ") + place.text(names) +
				(to != null ? " goes to " + to.text(names) + " in " + time
						: " += " + step.text(names) + upper.stream()
								.map(u -> ", with carry " + u.place.text(names) + " += " +
									u.step.text(names))
								.collect(Collectors.joining()) +
							" at each tick, for " + time) +
				(delay == null || delay.isNumber(0) ? ""
						: ", after " + delay.part(names) +
							(delay.isNumber(1) ? " tick" : " ticks"));
		}

		/** This with the operands filled in, or null when nothing fades. */
		private Fade with(int[] bytes) {
			Formula cond = when == null ? null : when.with(bytes);
			Formula time = ticks.with(bytes);
			if (time.isNumber(0) || (cond != null && cond.isNumber(0))) {
				return null;
			}
			return new Fade(cond != null && cond.op() == Formula.Op.NUMBER ? null : cond, place,
				to == null ? null : to.with(bytes), step, upper, time,
				delay == null ? null : delay.with(bytes), later, parts);
		}
	}

	private static final int MAX_RANGES = 4;
	/** Stands for a repeat without an end. */
	static final int FOREVER = 0xffff;

	/**
	 * What one command does, with its operands filled in.
	 *
	 * @param names how cells are written
	 * @param bytes the command
	 * @return the words, perhaps none: what is plain from the command itself is left out
	 */
	String text(Names names, int[] bytes) {
		boolean known = gaps.isEmpty() && isTried(bytes);
		List<Statement> said = new ArrayList<>();
		for (Statement s : statements) {
			boolean whole = s.kind == Kind.REPEAT || s.kind == Kind.CALL_STREAM ||
				s.kind == Kind.SWITCH;
			boolean plain = s.when == null && (s.kind == Kind.CALL || s.kind == Kind.GOTO ||
				s.kind == Kind.RETURN || s.kind == Kind.END);
			Statement filled = s.with(bytes);
			if (whole) {
				return filled.text(names, true);
			}
			if (known && !plain && filled != null && !isPartOfFade(s)) {
				said.add(filled);
			}
		}
		List<String> out = new ArrayList<>();
		for (Fade f : fades) {
			Fade filled = f.with(bytes);
			if (filled != null) {
				out.add(filled.text(names));
			}
		}
		out.addAll(texts(said, names, true));
		String later = ahead == null ? "" : ahead.text(names, bytes);
		if (!later.isEmpty()) {
			out.add(AHEAD + later);
		}
		return String.join("; ", out);
	}

	/** {@return whether nothing is left to work out in the handler} */
	boolean isWhole() {
		return gaps.isEmpty() && untried.isEmpty();
	}

	/** {@return what is not worked out, in words} */
	String gapText() {
		if (!gaps.isEmpty()) {
			return String.join("; ", gaps);
		}
		List<String> out = new ArrayList<>();
		untried.forEach((p, values) -> out.add("runs too long to tell when " + switch (p.input()) {
			case OPERAND -> "arg" + p.which();
			case CELL -> String.format("$%02x", p.which());
			case FAR -> "a byte in memory";
		} + " is " + ranges(values)));
		return String.join("; ", out);
	}

	private static String ranges(BitSet values) {
		List<String> out = new ArrayList<>();
		for (int from = values.nextSetBit(0); from >= 0;) {
			int to = values.nextClearBit(from) - 1;
			out.add(from == to ? String.format("%02x", from)
					: String.format("%02x-%02x", from, to));
			from = values.nextSetBit(to + 1);
		}
		return out.size() > MAX_RANGES
				? String.join(", ", out.subList(0, MAX_RANGES)) + " and others"
				: String.join(", ", out);
	}

	/** Whether the operands of a command are values that were tried. */
	private boolean isTried(int[] bytes) {
		return untried.entrySet()
				.stream()
				.noneMatch(e -> e.getKey().input() == Input.OPERAND &&
					e.getKey().which() < bytes.length &&
					e.getValue().get(bytes[e.getKey().which()]));
	}

	/** {@return what it does in words, the look-ahead included} */
	String fullText(Names names) {
		String own = text(names);
		return ahead == null ? own : (own.isEmpty() ? "" : own + "; ") + aheadText(names);
	}

	/** {@return what the look-ahead does with it, in words; there has to be one} */
	String aheadText(Names names) {
		String s = ahead.statements.stream()
				.map(x -> x.kind == Kind.RETURN && x.when == null ? "stop" : x.text(names, false))
				.collect(Collectors.joining("; "));
		return AHEAD + (ahead.isWhole() ? s
				: (s.isEmpty() ? "" : s + "; ") + "not worked out: " + ahead.gapText());
	}

	/** {@return what it does in words, one thing in each, the look-ahead last} */
	List<String> lines(Names names) {
		List<String> out = ownTexts(names);
		if (ahead != null) {
			out.add(aheadText(names));
		}
		return out;
	}

	/** {@return what the handler does in words} */
	String text(Names names) {
		return String.join("; ", ownTexts(names));
	}

	private List<String> ownTexts(Names names) {
		List<String> out = new ArrayList<>();
		fades.forEach(f -> out.add(f.text(names)));
		out.addAll(texts(statements.stream().filter(s -> !isPartOfFade(s)).toList(), names,
			false));
		return out;
	}

	private boolean isPartOfFade(Statement s) {
		return fades.stream().anyMatch(f -> f.parts().contains(s));
	}

	/** Whether two cells get what the other one held: the values are those before the command. */
	private static boolean isSwap(List<Statement> all) {
		return all.size() == 2 && all.stream()
				.allMatch(s -> s.kind == Kind.SET && s.when == null) &&
			all.get(0).value.equals(all.get(1).place) && all.get(1).value.equals(all.get(0).place);
	}

	/**
	 * {@return the statements in words} What is put in a cell and also goes elsewhere, such as from
	 * the copy of a register to the register, is worked out in words only for the cell.
	 */
	private static List<String> texts(List<Statement> all, Names names, boolean brief) {
		List<String> out = new ArrayList<>();
		if (isSwap(all)) {
			return new ArrayList<>(List.of("swap " + all.get(0).place.text(names) + " and " +
				all.get(1).place.text(names)));
		}
		for (Statement s : all) {
			String text = s.text(names, brief);
			for (Statement cell : s.kind == Kind.DSP ? all : List.<Statement> of()) {
				if (cell.when == null && !cell.isWord() && cell.value != null &&
					cell.value.x() != null && cell.value.op() != Formula.Op.IF &&
					(cell.kind == Kind.STORE ||
						(cell.kind == Kind.SET && !cell.place.isWide()))) {
					String where = cell.place.text(names);
					String is = " = " + cell.value.text(names);
					int at = text.indexOf(is);
					String rest = at < 0 ? "?" : text.substring(at + is.length());
					if (rest.isEmpty() || rest.startsWith(" if ")) {
						text = text.substring(0, at) + " = the new value of " +
							(cell.kind == Kind.STORE ? "byte[" + where + "]" : where) + rest;
						break;
					}
				}
			}
			out.add(text);
		}
		return out;
	}
}
