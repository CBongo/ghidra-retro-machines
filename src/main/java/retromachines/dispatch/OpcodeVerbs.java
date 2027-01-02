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

import java.util.HashSet;
import java.util.List;
import java.util.Set;

import retromachines.dispatch.Formula.Op;
import retromachines.dispatch.OpcodeMeaning.Fade;
import retromachines.dispatch.OpcodeMeaning.Kind;
import retromachines.dispatch.OpcodeMeaning.Statement;

/**
 * One word for what an opcode does (bead grm-m36q.4), so that a listing of a script reads like
 * code: {@code push_8e} says more than {@code op_8e}. The number stays, as two opcodes can do the
 * same to different cells.
 */
final class OpcodeVerbs {

	private static final Set<String> WORK =
		Set.of("mul", "div", "mod", "shl", "shr", "add", "sub", "and", "or", "xor");

	private OpcodeVerbs() {
		// static only
	}

	/**
	 * Names an opcode.
	 *
	 * @param does everything it does
	 * @param fades what it starts that goes on at every tick
	 * @return the word, or null when none fits
	 */
	static String of(List<Statement> does, List<Fade> fades) {
		if (!fades.isEmpty()) {
			if (!fades.stream().allMatch(Fade::later)) {
				return "fade";
			}
			// something else, such as the next note, decides how far it goes
			if (fades.stream().noneMatch(f -> does.stream().anyMatch(s -> sets(s, f)))) {
				return "slide";
			}
		}
		return of(does);
	}

	/** Whether {@code s} sets what {@code f} changes, or its high byte. */
	private static boolean sets(Statement s, Fade f) {
		Formula at = f.place().x() == null ? Formula.number(f.place().n()) : f.place().x();
		return (s.kind() == Kind.SET && at.isNumber(s.place().n())) ||
			(s.kind() == Kind.STORE && s.place().equals(at));
	}

	private static String of(List<Statement> does) {
		if (does.isEmpty()) {
			return "nop";
		}
		Statement last = does.get(does.size() - 1);
		if (does.size() > 1 && last.kind() == Kind.RETURN && last.when() == null) {
			// one command at a time: that it returns says nothing about this one
			return of(does.subList(0, does.size() - 1));
		}
		for (Statement s : does) {
			switch (s.kind()) {
				case CALL:
					return "call_native";
				case JUMP:
					return "jump_native";
				case REPEAT:
					return s.size() != null ? "repeat" : "repeat_" + s.note();
				case CALL_STREAM:
					return s.value() != null ? "call" : "return";
				case END:
					return s.when() == null ? "end" : null;
				case RETURN:
					return s.when() == null ? "yield" : "yield_if";
				case GOTO:
					return does.size() > 1 ? null : s.when() == null &&
						s.value().op() != Op.IF ? "goto" : "goto_if";
				case COPY:
					return "copy";
				case FILL:
					return "fill";
				default:
					break;
			}
		}
		if (does.size() > 1) {
			String main = mainVerb(does);
			if (main != null) {
				return main;
			}
			return isSwap(does) ? "swap" : does.stream().allMatch(OpcodeVerbs::sets) ? "set" : null;
		}
		Statement s = does.get(0);
		return switch (s.kind()) {
			case PUSH -> "push";
			case STORE -> "store";
			case SET -> verb(s.place(), s.value());
			case DSP -> "set_dsp";
			default -> null;
		};
	}

	/** The verb of the one thing that is worked out, when the rest only spoils its inputs. */
	private static String mainVerb(List<Statement> does) {
		int main = -1;
		for (int i = 0; i < does.size(); i++) {
			Statement s = does.get(i);
			boolean works = s.kind() == Kind.SET && s.value().has(s.place()) &&
				WORK.contains(String.valueOf(verb(s.place(), s.value())));
			if (works && main < 0) {
				main = i;
			}
			else if (s.kind() != Kind.SET) {
				return null;
			}
		}
		if (main < 0) {
			return null;
		}
		Statement work = does.get(main);
		for (int i = 0; i < does.size(); i++) {
			if (i != main && !reads(work.value(), does.get(i).place())) {
				return null;
			}
		}
		return verb(work.place(), work.value());
	}

	/** Whether {@code f} depends on the cell at {@code place}, or on a byte of it. */
	private static boolean reads(Formula f, Formula place) {
		int[] hits = { 0 };
		f.visit(p -> {
			boolean cell = p.op() == Op.CELL8 || p.op() == Op.CELL16;
			hits[0] += cell && p.n() >= place.n() - 1 && p.n() <= place.n() + 1 ? 1 : 0;
		});
		return hits[0] > 0;
	}

	private static boolean isSwap(List<Statement> does) {
		return does.size() == 2 && does.get(0).kind() == Kind.SET &&
			does.get(1).kind() == Kind.SET && does.get(0).value().equals(does.get(1).place()) &&
			does.get(1).value().equals(does.get(0).place());
	}

	private static boolean sets(Statement s) {
		return (s.kind() == Kind.SET || s.kind() == Kind.STORE) && s.value().x() == null;
	}

	private static String verb(Formula place, Formula value) {
		boolean own = value.has(place);
		return switch (value.op()) {
			case POP -> "pop";
			case LOAD8, LOAD16 -> "load";
			case INDEX, HERE, BASE -> "set";
			case NUMBER, BYTE, SIGNED, WORD, CELL8, CELL16, DSP, STEP -> "set";
			case ADD -> !own ? "set" : value.distanceFrom(place) != null &&
				value.distanceFrom(place) < 0 ? "sub" : "add";
			case SUB -> "sub";
			case MUL -> "mul";
			case DIV, SDIV -> "div";
			case MOD, SMOD -> "mod";
			case SHL -> "shl";
			case SHR, SAR -> "shr";
			case AND -> "and";
			case CLEAR -> own ? "clear_bits" : "and_not";
			case OR -> own && value.x().op() == Op.AND ? "set_bits" : "or";
			case XOR -> "xor";
			case NOT -> "not";
			case NEG -> "neg";
			case EQ -> "test_eq";
			case NE -> "test_ne";
			case LT, SLT -> value.x().equals(place) ? "test_lt" : "test_gt";
			case LE, SLE -> value.x().equals(place) ? "test_le" : "test_ge";
			case IF -> {
				// cases that give a number or leave the cell alone do not name it
				Set<String> verbs = new HashSet<>();
				for (Formula f : List.of(value.y(), value.z())) {
					if (f.op() != Op.NUMBER && !f.equals(place)) {
						String v = verb(place, f);
						if (v != null) {
							verbs.add(v);
						}
					}
				}
				yield verbs.size() == 1 ? verbs.iterator().next() : null;
			}
			default -> null;
		};
	}
}
