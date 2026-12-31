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
import java.util.List;

import retromachines.dispatch.Formula.Names;
import retromachines.dispatch.Formula.Op;

/**
 * Words for a change of one place in memory (bead grm-m36q.2): "set bit 7 of $10" for
 * {@code $10 = $10 | 0x80}, and "bits 0-4 of $10 = bits 0-4 of arg1" for a field that is put in
 * between the others. A condition comes last, so that it is clear what it is for.
 */
final class ChangeText {

	private final String place;
	private final Formula old;
	private final int full;
	private final Names names;

	private ChangeText(String place, Formula old, boolean word, Names names) {
		this.place = place;
		this.old = old;
		this.names = names;
		full = word ? 0xffff : 0xff;
	}

	/**
	 * Says how a place changes.
	 *
	 * @param place the place in words
	 * @param old what it held before
	 * @param value what it holds afterwards
	 * @param word whether it is two bytes
	 * @param names how cells and operands are written
	 * @return the words
	 */
	static String of(String place, Formula old, Formula value, boolean word, Names names) {
		ChangeText t = new ChangeText(place, old, word, names);
		List<String> when = new ArrayList<>();
		Formula to = value;
		while (to.op() == Op.IF) {
			Branches b = t.branches(to);
			if (b == null) {
				break;
			}
			when.add(b.when);
			to = b.value;
		}
		boolean choice = !when.isEmpty() && to.op() == Op.IF && t.keptBy(to) == 0;
		String change = choice ? place + " = " + to.part(names) : t.change(to);
		return change + (when.isEmpty() ? "" : " if " + String.join(" and ", when));
	}

	/** What a place becomes when a condition holds; it stays as it is when not. */
	private record Branches(String when, Formula value) {}

	/** {@return the only new value of {@code f}, or null when there are several} */
	private Branches branches(Formula f) {
		List<String> when = new ArrayList<>();
		Formula rest = f;
		Formula value = null;
		while (rest.op() == Op.IF) {
			boolean first = value != null ? rest.y().equals(value)
					: rest.y().op() != Op.IF && !rest.y().equals(old);
			Formula one = first ? rest.y() : rest.z();
			if (value != null && !one.equals(value)) {
				return null;
			}
			value = one;
			when.add((first ? rest.x() : rest.x().negated()).text(names));
			rest = first ? rest.z() : rest.y();
		}
		return !rest.equals(old) ? null
				: new Branches(when.size() == 1 ? when.get(0)
						: "(" + String.join(" or ", when) + ")", value);
	}

	/** {@return the bits of a mask in words, such as {@code bits 0-3 and 7}} */
	static String bits(int mask) {
		List<String> ranges = new ArrayList<>();
		for (int from = 0; from < 16; from++) {
			if ((mask >> from & 1) != 0) {
				int to = from;
				while ((mask >> (to + 1) & 1) != 0) {
					to++;
				}
				ranges.add(from == to ? "" + from : from + "-" + to);
				from = to;
			}
		}
		int last = ranges.size() - 1;
		return (Integer.bitCount(mask) == 1 ? "bit " : "bits ") + (last < 1 ? ranges.get(0)
				: String.join(", ", ranges.subList(0, last)) + " and " + ranges.get(last));
	}

	private String change(Formula value) {
		Integer by = value.distanceFrom(old);
		if (by != null && by != 0) {
			return place + (by < 0 ? " -= " + Formula.hex(-by) : " += " + Formula.hex(by));
		}
		Bits b = bitsOf(value);
		if (b != null && b.keep != 0 && b.keep != full) {
			return fields(b);
		}
		int kept = value.op() == Op.IF ? keptBy(value) : 0;
		int changed = full & ~kept;
		if (kept != 0 && changed != 0 && (changed & changed + 1) == 0) {
			return bits(changed) + " of " + place + " = " + without(value, changed).text(names);
		}
		if (value.op() == Op.OR) {
			Bits x = bitsOf(value.x());
			Bits y = bitsOf(value.y());
			boolean first = x != null && x.isOnlyKept();
			if (first || (y != null && y.isOnlyKept())) {
				Formula other = first ? value.y() : value.x();
				if (!other.has(old)) {
					return "clear " + bits(full & ~(first ? x : y).keep) + " of " + place +
						", then " + place + " |= " + other.text(names);
				}
			}
		}
		if (value.x() != null && value.y() != null) {
			boolean first = value.x().equals(old);
			Formula other = first ? value.y() : value.x();
			if (first || (value.op().commutes() && value.y().equals(old))) {
				String with = other.text(names);
				switch (value.op()) {
					case ADD:
						return place + " += " + with;
					case OR:
						return place + " |= " + with;
					case AND:
						return place + " &= " + with;
					case CLEAR:
						return place + " &= ~" + other.part(names);
					case XOR:
						return other.op() == Op.NUMBER ? "flip " + bits(other.n()) + " of " + place
								: place + " ^= " + with;
					default:
						break;
				}
			}
		}
		return place + " = " + value.text(names);
	}

	/** {@return the bits that stay in all branches, or 0 when the branches differ in that} */
	private int keptBy(Formula f) {
		if (f.op() == Op.IF) {
			int a = keptBy(f.y());
			return a == keptBy(f.z()) ? a : 0;
		}
		Bits b = bitsOf(f);
		return b == null || b.fields.size() + (b.set == 0 ? 0 : 1) > 1 ? 0 : b.keep;
	}

	/** {@return the branches without the bits that stay} */
	private Formula without(Formula f, int changed) {
		if (f.op() == Op.IF) {
			return new Formula(Op.IF, f.x(), without(f.y(), changed), without(f.z(), changed), 0);
		}
		Bits b = bitsOf(f);
		if (b.fields.isEmpty()) {
			return Formula.number(b.set);
		}
		Field field = b.fields.get(0);
		return field.mask == reach(field.from) ? field.from
				: Formula.of(Op.AND, field.from, Formula.number(field.mask));
	}

	private String fields(Bits b) {
		int cleared = full & ~b.keep & ~b.set;
		for (Field f : b.fields) {
			cleared &= ~f.mask;
		}
		String set = b.set == 0 ? "" : "set " + bits(b.set);
		String clear = cleared == 0 ? "" : "clear " + bits(cleared);
		String constant = set + (set.isEmpty() || clear.isEmpty() ? "" : " and ") + clear;
		if (b.fields.isEmpty()) {
			int all = b.set | cleared;
			int low = Integer.numberOfTrailingZeros(all);
			boolean number = b.set != 0 && cleared != 0 && (all >> low & (all >> low) + 1) == 0;
			return number ? bits(all) + " of " + place + " = " + Formula.hex(b.set >> low)
					: constant + " of " + place;
		}
		List<String> out = new ArrayList<>();
		for (Field f : b.fields) {
			out.add(bits(f.mask) + (out.isEmpty() ? " of " + place : "") + " = " + f.source());
		}
		if (!constant.isEmpty()) {
			out.add("and " + constant);
		}
		return String.join(", ", out);
	}

	/** Bits that come from somewhere else. */
	private final class Field {
		final Formula from;
		final int mask;

		Field(Formula from, int mask) {
			this.from = from;
			this.mask = mask;
		}

		/** {@return where they come from, in words} */
		String source() {
			Formula by = from.y();
			if (by != null && by.op() == Op.NUMBER && by.n() < 16) {
				if (from.op() == Op.SHL) {
					return bits(mask >> by.n()) + " of " + from.x().part(names);
				}
				if (from.op() == Op.SHR) {
					return bits(mask << by.n() & 0xffff) + " of " + from.x().part(names);
				}
			}
			return bits(mask) + " of " + from.part(names);
		}
	}

	/** What becomes of each bit: it stays, is set, comes from a formula, or else is cleared. */
	private final class Bits {
		final int keep;
		final int set;
		final List<Field> fields;

		Bits(int keep, int set, List<Field> fields) {
			this.keep = keep;
			this.set = set;
			this.fields = fields.stream().filter(f -> f.mask != 0).toList();
		}

		/** {@return this with the bits outside {@code mask} cleared} */
		Bits masked(int mask) {
			return new Bits(keep & mask, set & mask,
				fields.stream().map(f -> new Field(f.from, f.mask & mask)).toList());
		}

		/** {@return whether some bits stay and the others are cleared} */
		boolean isOnlyKept() {
			return keep != 0 && keep != full && set == 0 && fields.isEmpty();
		}

		/** {@return the bits that come from somewhere else} */
		int fieldBits() {
			return fields.stream().mapToInt(f -> f.mask).reduce(0, (x, y) -> x | y);
		}
	}

	/** {@return the bits of {@code f}, or null when they do not come from one place each} */
	private Bits bitsOf(Formula f) {
		if (f.equals(old)) {
			return new Bits(full, 0, List.of());
		}
		if (f.op() == Op.NUMBER) {
			return new Bits(0, f.n() & full, List.of());
		}
		if (f.op() == Op.AND || f.op() == Op.CLEAR) {
			boolean second = f.y().op() == Op.NUMBER;
			if (second || (f.op() == Op.AND && f.x().op() == Op.NUMBER)) {
				Bits b = bitsOf(second ? f.x() : f.y());
				int mask = second ? f.y().n() : f.x().n();
				return b == null ? null : b.masked(f.op() == Op.CLEAR ? ~mask : mask);
			}
		}
		if (f.op() == Op.OR) {
			Bits a = bitsOf(f.x());
			Bits b = bitsOf(f.y());
			if (a == null || b == null) {
				return null;
			}
			int set = a.set | b.set;
			Bits c = a.masked(~set);
			Bits d = b.masked(~set);
			if (((c.keep | c.fieldBits()) & (d.keep | d.fieldBits())) != 0) {
				return null; // both can set the same bit
			}
			List<Field> fields = new ArrayList<>(c.fields);
			fields.addAll(d.fields);
			return new Bits(c.keep | d.keep, set, fields);
		}
		return new Bits(0, 0, List.of(new Field(f, reach(f) & full)));
	}

	/** {@return the bits that can be set in {@code f}} */
	private static int reach(Formula f) {
		return switch (f.op()) {
			case NUMBER -> f.n();
			case BYTE, CELL8, LOAD8, DSP, INDEX -> 0xff;
			case AND -> reach(f.x()) & reach(f.y());
			case SHL -> f.y().op() == Op.NUMBER && f.y().n() < 16
					? reach(f.x()) << f.y().n() & 0xffff : 0xffff;
			case SHR -> f.y().op() == Op.NUMBER && f.y().n() < 16 ? reach(f.x()) >> f.y().n()
					: 0xffff;
			default -> 0xffff;
		};
	}
}
