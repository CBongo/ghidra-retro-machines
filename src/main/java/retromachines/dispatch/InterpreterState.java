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
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.SortedMap;
import java.util.SortedSet;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.stream.Collectors;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

import retromachines.descriptor.DescriptorHints.StatedField;
import retromachines.descriptor.DescriptorHints.StatedVoice;
import retromachines.dispatch.Formula.Op;
import retromachines.dispatch.InterpreterDetector.Interpreter;
import retromachines.dispatch.OpcodeMeaning.Kind;
import retromachines.dispatch.OpcodeMeaning.Statement;
import retromachines.dispatch.StateWalk.Use;

/**
 * What an interpreter keeps in memory (bead grm-m36q.5): cells of its own, and for each voice of a
 * music driver, or each object that runs a script, the same fields again.
 *
 * <p><b>Two layouts.</b> A voice has a block, which a pointer cell leads to: the fields are at
 * constant distances from the pointer. Or each field is an array, and a register holds the voice:
 * the fields are at constant distances from the index. {@link StateWalk} finds the distances in the
 * handlers and in the other routines of the driver.
 *
 * <p><b>How many voices.</b> For blocks, what the driver adds to the pointer is the size, and the
 * number is where the cell that the same routine counts down starts. For arrays, it is the distance
 * that most arrays have from the next one.
 *
 * <p><b>Names.</b> What the game descriptor says comes first. A field that an opcode sets to one of
 * its operands gets the name the descriptor gives that operand, when no other field would get it
 * too. The position in the stream and the counter of a repeat are known from the opcodes. Any other
 * field is named after its place.
 *
 * @param owner the interpreter whose voices they are
 * @param pointer the cell of the pointer to the voice's block, or -1 for arrays
 * @param base the first voice's block, or -1 when that is not known
 * @param stride how far it is from one voice to the next: the size of a block, or what is added to
 *            the index; 0 when that is not known
 * @param count the number of voices, or 0 when that is not known
 * @param fields the fields of a voice, by offset in the block or by address of the first voice's
 * @param cells the other cells, by address
 */
record InterpreterState(Interpreter owner, int pointer, int base, int stride, int count,
		SortedMap<Integer, Field> fields, SortedMap<Integer, Field> cells) {

	private static final int MIN_VOICES = 2;
	private static final int MAX_VOICES = 32;
	private static final int MAX_BLOCK = 0x100;
	/** This many arrays have to be equally far apart to say how long they are. */
	private static final int MIN_GAPS = 3;
	private static final int MAX_LISTED = 8;

	/**
	 * A field of a voice, or a cell.
	 *
	 * @param at the offset or address
	 * @param size 1 or 2 bytes
	 * @param name the name, or null
	 * @param reads the instructions that read it
	 * @param writes the instructions that write it
	 */
	record Field(int at, int size, String name, SortedSet<Address> reads,
			SortedSet<Address> writes) {}

	/** An interpreter and what is known of its opcodes. */
	record Known(Interpreter interpreter, OpcodeMeanings.Result meanings) {}

	/** {@return whether each voice has a block of its own} */
	boolean isBlock() {
		return pointer >= 0;
	}

	/** {@return whether there is anything to say about voices} */
	boolean hasVoices() {
		return !fields.isEmpty();
	}

	/**
	 * Works out the state of the interpreters of a program.
	 *
	 * @param program the program
	 * @param all its interpreters
	 * @param monitor checked while the code is followed
	 * @return one state for each interpreter, in the same order. Two that use the same blocks, such
	 *         as music and sound effects, are described together by the one that keeps its position
	 *         there; the other has cells only
	 * @throws CancelledException if the monitor is cancelled
	 */
	static List<InterpreterState> of(Program program, List<Known> all, TaskMonitor monitor)
			throws CancelledException {
		List<InterpreterState> out = new ArrayList<>();
		for (Known k : all) {
			out.add(new Finder(program, k, all, monitor).find());
		}
		return out;
	}

	/**
	 * {@return who uses a field, in words: opcodes and routines}
	 *
	 * @param program the program
	 * @param at the instructions that do it
	 * @param all the interpreters
	 */
	String users(Program program, Set<Address> at, List<Known> all) {
		SortedSet<String> names = new TreeSet<>();
		SortedSet<String> opcodes = new TreeSet<>();
		for (Address a : at) {
			boolean handler = false;
			for (Known k : all) {
				for (BytecodeOpcode o : k.interpreter.opcodes()) {
					if (o.code().contains(a)) {
						handler = true;
						opcodes.add(k.interpreter.table().equals(owner.table()) ? o.title()
								: o.title() + " of table " + k.interpreter.table());
					}
				}
			}
			Function f = program.getFunctionManager().getFunctionContaining(a);
			if (!handler) {
				names.add((f == null ? a : f.getEntryPoint()).toString());
			}
		}
		List<String> out = new ArrayList<>();
		if (!opcodes.isEmpty()) {
			out.add((opcodes.size() == 1 ? "opcode " : "opcodes ") + listed(opcodes));
		}
		if (!names.isEmpty()) {
			out.add(listed(names));
		}
		return String.join(" and ", out);
	}

	private static String listed(SortedSet<String> names) {
		return names.stream().limit(MAX_LISTED).collect(Collectors.joining(", ")) +
			(names.size() > MAX_LISTED ? " and " + (names.size() - MAX_LISTED) + " more" : "");
	}

	/** Does the work for one interpreter. */
	private static final class Finder {
		private final Program program;
		private final Known known;
		private final List<Known> all;
		private final TaskMonitor monitor;
		private final Interpreter i;
		private final StreamWalker.Cpu cpu;
		private final StatedVoice stated;
		/** Names by the field they would be for, before it is known which are unique. */
		private final Map<String, Set<Integer>> named = new HashMap<>();
		/** Fields and cells that an opcode treats as a word. */
		private final Set<Integer> words = new HashSet<>();

		Finder(Program program, Known known, List<Known> all, TaskMonitor monitor) {
			this.program = program;
			this.known = known;
			this.all = all;
			this.monitor = monitor;
			i = known.interpreter;
			cpu = new StreamWalker.Cpu(program);
			stated = i.stated() == null ? null : i.stated().voice();
		}

		InterpreterState find() throws CancelledException {
			SortedMap<Integer, Field> cells = cells();
			long home = i.stream().homeLo();
			boolean through = (home & StreamWalker.THROUGH) != 0;
			boolean indexed = (home & StreamWalker.INDEXED) != 0;
			InterpreterState none = new InterpreterState(i, -1, -1, 0, 0, new TreeMap<>(), cells);
			if (through == indexed) {
				return none; // one stream, or a pointer that itself is in an array
			}
			StateWalk walk = new StateWalk(program, cpu, known.meanings.savedIndex(),
				i.stream().homeHi() == home + 1 ? 2 : 1);
			Set<Address> handlers = new TreeSet<>();
			for (Known k : all) {
				if (through || k.interpreter.equals(i)) {
					k.interpreter.opcodes().forEach(o -> handlers.add(o.handler()));
				}
			}
			if (indexed) {
				handlers.add(i.stream().fetch());
			}
			walk.run(handlers, indexed, monitor);
			walk.run(StateWalk.routinesNear(program, i.jump()), false, monitor);
			return through ? blocks(walk, (int) home & 0xffff, cells) : arrays(walk, cells);
		}

		// ------------------------------------------------------------ names from the opcodes

		/** Where {@code place} is in a voice, or -1. */
		private int fieldAt(Formula place) {
			boolean sum = place.op() == Op.ADD && place.y().op() == Op.NUMBER;
			Formula base = sum ? place.x() : place;
			int offset = sum ? place.y().n() : 0;
			long home = i.stream().homeLo();
			if ((home & StreamWalker.THROUGH) != 0) {
				return base.op() == Op.CELL16 && base.n() == (home & 0xffff) && offset < MAX_BLOCK
						? offset : -1;
			}
			return base.op() == Op.INDEX ? offset : -1;
		}

		private interface Place {
			int of(Formula f);
		}

		/** Collects the names that the opcodes of {@code k} give to places of one kind. */
		private void nameBy(Known k, Kind kind, Place place) {
			for (BytecodeOpcode o : k.interpreter.opcodes()) {
				OpcodeMeaning m = k.meanings.opcodes().get(o.opcode());
				if (m == null) {
					continue;
				}
				List<Statement> sets = m.statements()
						.stream()
						.filter(s -> s.kind() == kind && place.of(s.place()) >= 0)
						.toList();
				for (Statement s : sets) {
					int at = place.of(s.place());
					if (s.size() != null && s.size().isNumber(2)) {
						words.add(at);
					}
					Set<Integer> operands = new TreeSet<>();
					operandsOf(s.value(), operands);
					if (o.stated() != null && operands.size() == 1) {
						String name = o.stated().operands().get(operands.iterator().next());
						if (name != null) {
							named.computeIfAbsent(name, n -> new TreeSet<>()).add(at);
						}
					}
				}
				long others = m.statements()
						.stream()
						.filter(s -> s.kind() == Kind.SET || s.kind() == Kind.STORE)
						.count();
				if (sets.size() == 1 && others == 1 && m.statements()
						.stream()
						.anyMatch(s -> s.kind() == Kind.REPEAT && s.size() != null)) {
					named.computeIfAbsent("repeat_count", n -> new TreeSet<>())
							.add(place.of(sets.get(0).place()));
				}
			}
		}

		/** The operands that end up in {@code f}, not those that only decide something. */
		private static void operandsOf(Formula f, Set<Integer> out) {
			if (f.op() == Op.BYTE || f.op() == Op.WORD || f.op() == Op.SIGNED) {
				out.add(f.n());
			}
			if (f.op() == Op.LOAD8 || f.op() == Op.LOAD16 || f.op().compares()) {
				return;
			}
			if (f.x() != null && f.op() != Op.IF) {
				operandsOf(f.x(), out);
			}
			if (f.y() != null) {
				operandsOf(f.y(), out);
			}
			if (f.z() != null) {
				operandsOf(f.z(), out);
			}
		}

		/** The names that only {@code at} has, joined; or null. */
		private String nameOf(int at) {
			StatedField f = stated == null ? null : stated.fields().get(at);
			if (f != null) {
				return f.name();
			}
			Set<String> names = new LinkedHashSet<>();
			named.entrySet()
					.stream()
					.filter(e -> e.getValue().equals(Set.of(at)) && !isStated(e.getKey()))
					.map(Map.Entry::getKey)
					.sorted()
					.forEach(names::add);
			return names.isEmpty() || names.size() > 2 ? null : String.join("_", names);
		}

		/** Whether the descriptor gives this name to a field: another one cannot have it. */
		private boolean isStated(String name) {
			return stated != null &&
				stated.fields().values().stream().anyMatch(f -> f.name().equals(name));
		}

		// ------------------------------------------------------------ cells

		private SortedMap<Integer, Field> cells() {
			SortedMap<Integer, Field> out = new TreeMap<>();
			SortedMap<Integer, Use> uses = new TreeMap<>();
			nameBy(known, Kind.SET, Formula::n);
			long home = i.stream().homeLo();
			if (home <= 0xffff && i.stream().homeHi() == home + 1) {
				named.put("stream", Set.of((int) home));
				words.add((int) home);
				uses.put((int) home, new Use());
			}
			if (known.meanings.stack() != null) {
				named.put("stack", Set.of(known.meanings.stack().n()));
			}
			MachineRegisters registers = MachineRegisters.of(known.meanings);
			if (registers != null) {
				registers.names().forEach((at, name) -> named.put(name, Set.of(at)));
			}
			for (BytecodeOpcode o : i.opcodes()) {
				OpcodeMeaning m = known.meanings.opcodes().get(o.opcode());
				for (Statement s : m == null ? List.<Statement> of() : m.statements()) {
					if (s.kind() == Kind.SET) {
						uses.computeIfAbsent(s.place().n(), c -> new Use()).writes.add(o.handler());
					}
					else if (s.place() != null) {
						reads(s.place(), o, uses);
					}
					for (Formula f : new Formula[] { s.value(), s.when(), s.size() }) {
						if (f != null) {
							reads(f, o, uses);
						}
					}
				}
			}
			words.addAll(known.meanings.words());
			uses.forEach((at, use) -> {
				if (!words.contains(at - 1)) {
					out.put(at, new Field(at, words.contains(at) ? 2 : 1, nameOf(at), use.reads,
						use.writes));
				}
			});
			named.clear();
			words.clear();
			return out;
		}

		private static void reads(Formula in, BytecodeOpcode o, SortedMap<Integer, Use> uses) {
			in.visit(f -> {
				if (f.op() == Op.CELL8 || f.op() == Op.CELL16) {
					uses.computeIfAbsent(f.n(), c -> new Use()).reads.add(o.handler());
				}
			});
		}

		// ------------------------------------------------------------ one block for each voice

		private InterpreterState blocks(StateWalk walk, int pointer,
				SortedMap<Integer, Field> cells) {
			for (Known k : all) {
				nameBy(k, Kind.STORE, this::fieldAt);
			}
			int position = (int) (i.stream().homeLo() >> StreamWalker.THROUGH_SHIFT & 0xff);
			named.put("stream", Set.of(position));
			words.add(position);
			SortedMap<Address, Integer> steps =
				walk.steps.getOrDefault(pointer, new TreeMap<>());
			Set<Integer> sizes = new HashSet<>(steps.values());
			int size = sizes.size() == 1 ? sizes.iterator().next() : 0;
			int base = constant(walk, pointer) < 0 || constant(walk, pointer + 1) < 0 ? -1
					: constant(walk, pointer) | constant(walk, pointer + 1) << 8;
			int count = countedWith(walk, steps.keySet());
			if (stated != null) {
				size = stated.size() > 0 ? stated.size() : size;
				base = stated.start() >= 0 ? stated.start() : base;
				count = stated.count() > 0 ? stated.count() : count;
			}
			SortedMap<Integer, Use> uses =
				new TreeMap<>(walk.byPointer.getOrDefault(pointer, new TreeMap<>()));
			int end = size > 0 ? size : MAX_BLOCK;
			uses.keySet().removeIf(at -> at < 0 || at >= end);
			Field own = cells.get(pointer);
			cells.put(pointer, new Field(pointer, 2, "voice_ptr",
				own == null ? new TreeSet<>() : own.reads,
				own == null ? new TreeSet<>() : own.writes));
			cells.remove(pointer + 1);
			return new InterpreterState(i, pointer, base, Math.max(size, 0), count,
				fieldsOf(uses), cells);
		}

		/** The only constant that is stored in {@code cell}, or -1. */
		private static int constant(StateWalk walk, int cell) {
			Set<Integer> values =
				new HashSet<>(walk.constants.getOrDefault(cell, new TreeMap<>()).values());
			return values.size() == 1 ? values.iterator().next() : -1;
		}

		/** Where the cells start that a routine counts down while it goes from voice to voice. */
		private int countedWith(StateWalk walk, Set<Address> steps) {
			Set<Integer> counts = new HashSet<>();
			for (Address at : steps) {
				Function f = program.getFunctionManager().getFunctionContaining(at);
				if (f == null) {
					continue;
				}
				walk.steps.forEach((cell, by) -> by.forEach((where, n) -> {
					if (n != -1 || !f.getBody().contains(where)) {
						return;
					}
					walk.constants.getOrDefault(cell, new TreeMap<>()).forEach((init, from) -> {
						if (f.getBody().contains(init) && from >= MIN_VOICES &&
							from <= MAX_VOICES) {
							counts.add(from);
						}
					});
				}));
			}
			return counts.size() == 1 ? counts.iterator().next() : 0;
		}

		private SortedMap<Integer, Field> fieldsOf(SortedMap<Integer, Use> uses) {
			if (stated != null) {
				stated.fields().forEach((at, f) -> uses.computeIfAbsent(at, k -> new Use()));
			}
			SortedMap<Integer, Field> out = new TreeMap<>();
			int free = Integer.MIN_VALUE;
			for (Map.Entry<Integer, Use> e : uses.entrySet()) {
				int at = e.getKey();
				if (at < free) {
					continue; // the high byte of a word
				}
				StatedField f = stated == null ? null : stated.fields().get(at);
				boolean word = (f != null && f.size() > 0) ? f.size() == 2
						: words.contains(at) &&
							(stated == null || !stated.fields().containsKey(at + 1));
				SortedSet<Address> reads = new TreeSet<>(e.getValue().reads);
				SortedSet<Address> writes = new TreeSet<>(e.getValue().writes);
				Use high = word ? uses.get(at + 1) : null;
				if (high != null) {
					reads.addAll(high.reads);
					writes.addAll(high.writes);
				}
				out.put(at, new Field(at, word ? 2 : 1, nameOf(at), reads, writes));
				free = at + (word ? 2 : 1);
			}
			return out;
		}

		// ------------------------------------------------------------ one array for each field

		private InterpreterState arrays(StateWalk walk, SortedMap<Integer, Field> cells) {
			nameBy(known, Kind.STORE, this::fieldAt);
			int low = (int) i.stream().homeLo() & 0xffff;
			int high = (int) i.stream().homeHi() & 0xffff;
			int stride = high == low + 1 ? 2 : 1;
			if (stride == 2) {
				named.put("stream", Set.of(low));
				words.add(low);
			}
			else {
				named.put("stream_low", Set.of(low));
				named.put("stream_high", Set.of(high));
			}
			SortedMap<Integer, Use> uses = new TreeMap<>(walk.byIndex);
			uses.keySet().removeIf(at -> !isState(at, walk));
			walk.byAny.forEach((at, use) -> {
				if (uses.containsKey(at)) {
					uses.get(at).reads.addAll(use.reads);
					uses.get(at).writes.addAll(use.writes);
				}
			});
			int apart = apart(startsOf(uses, stride));
			int count = apart > 0 ? apart / stride : 0;
			if (stated != null) {
				count = stated.count() > 0 ? stated.count() : count;
				apart = count * stride;
			}
			if (count > 0) {
				dropOverlaps(uses, stride, apart);
			}
			return new InterpreterState(i, -1, -1, stride, count, fieldsOf(uses), cells);
		}

		/** Whether {@code at} is memory that the program writes by an index: not a table. */
		private boolean isState(int at, StateWalk walk) {
			Address a =
				program.getAddressFactory().getDefaultAddressSpace().getAddress(at);
			MemoryBlock block = program.getMemory().getBlock(a);
			Instruction code = program.getListing().getInstructionContaining(a);
			Use any = walk.byAny.get(at);
			return block != null && block.isWrite() && !block.isVolatile() && code == null &&
				(!walk.byIndex.get(at).writes.isEmpty() || (any != null && !any.writes.isEmpty()));
		}

		/** Where the arrays start: two that are interleaved are one here. */
		private static List<Integer> startsOf(SortedMap<Integer, Use> uses, int stride) {
			List<Integer> out = new ArrayList<>();
			int last = Integer.MIN_VALUE;
			for (int at : uses.keySet()) {
				if (at >= last + stride) {
					out.add(at);
					last = at;
				}
			}
			return out;
		}

		/** The distance that most arrays have from the next one, or 0. */
		private static int apart(List<Integer> starts) {
			SortedMap<Integer, Integer> count = new TreeMap<>();
			for (int n = 1; n < starts.size(); n++) {
				count.merge(starts.get(n) - starts.get(n - 1), 1, Integer::sum);
			}
			int best = 0;
			for (int gap : count.keySet()) {
				if (gap >= MIN_VOICES && gap <= 2 * MAX_VOICES && count.get(gap) >= MIN_GAPS &&
					(best == 0 || count.get(gap) > count.get(best))) {
					best = gap;
				}
			}
			return best;
		}

		/** Of two arrays that overlap, one is not indexed by voice: that with fewer uses. */
		private static void dropOverlaps(SortedMap<Integer, Use> uses, int stride, int apart) {
			List<Integer> kept = new ArrayList<>();
			for (int at : startsOf(uses, stride)) {
				while (!kept.isEmpty() && at < kept.get(kept.size() - 1) + apart &&
					weight(uses, at, stride) > weight(uses, kept.get(kept.size() - 1), stride)) {
					kept.removeLast();
				}
				if (kept.isEmpty() || at >= kept.get(kept.size() - 1) + apart) {
					kept.add(at);
				}
			}
			uses.keySet().removeIf(at -> kept.stream().noneMatch(k -> at >= k && at < k + stride));
		}

		private static int weight(SortedMap<Integer, Use> uses, int at, int stride) {
			int n = 0;
			for (Use u : uses.subMap(at, at + stride).values()) {
				n += u.reads.size() + u.writes.size();
			}
			return n;
		}
	}

	/** {@return the name of the field, or one made from its place} */
	static String nameOf(Field f) {
		return f.name() != null ? f.name() : String.format(Locale.ROOT, "field_%02x", f.at());
	}
}
