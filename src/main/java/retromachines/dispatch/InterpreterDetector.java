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
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.SortedSet;
import java.util.TreeSet;
import java.util.stream.Collectors;

import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressOverflowException;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Reference;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

import retromachines.descriptor.DescriptorHints;
import retromachines.descriptor.DescriptorHints.StatedInterpreter;
import retromachines.dispatch.BytecodeOpcode.Effect;
import retromachines.dispatch.StreamWalker.Hit;
import retromachines.dispatch.StreamWalker.State;
import retromachines.dispatch.StreamWalker.Stream;

/**
 * Finds embedded bytecode interpreters: game scripts, virtual machines, music drivers (bead
 * grm-ljnv). Reads the listing only; {@link BytecodeInterpreterAnalyzer} writes the result.
 *
 * <p><b>The dispatch.</b> From each byte loaded through a pointer cell shortly before a computed
 * jump, the byte is followed on p-code until it selects the target of a jump. The stack is kept as
 * memory at known addresses, so these are all the same case: {@code JMP (q)} after two table loads,
 * the {@code RTS} trick, a jump instruction built in RAM, and a table inline after the {@code JSR}
 * (the popped return address is a constant). A routine that only fetches the byte is followed into
 * its callers. Romance of the Three Kingdoms II {@code E517}: {@code LDA ($06),Y / INC $06 / ... /
 * TAX / LDA $ECE6,X / STA $00 / LDA $EDE6,X / STA $01 / JMP ($0000)}.
 *
 * <p><b>The handlers.</b> Each table entry that is code runs the same way, to see what it does to
 * the stream pointer ({@link Effect}). An object state machine also jumps through a table indexed
 * by a byte loaded through a pointer. What it does not do is advance that pointer and then load it
 * from the bytes it points at, so {@link Interpreter#isInterpreter} asks for both.
 *
 * <p><b>Heuristic, by design.</b> Values are symbolic, a branch on an unknown flag takes both
 * arms, and a store through an unknown pointer is taken to miss the cells in use. A result is
 * therefore evidence for a comment. Only a stream whose start and opcode lengths are certain
 * ({@link BytecodeStreams}) changes the listing. Not found: a stream whose
 * position is an index added to a fixed base before each fetch (Dragon Power {@code 87C2}), a
 * chain of compares in place of a table, and handlers that are not disassembled. About nine in
 * ten hits of the byte-level survey with the same rules ({@code tools/recon/interpscan.py}) were
 * interpreters.
 */
final class InterpreterDetector {

	/** The fewest different handlers a dispatch needs. */
	private static final int MIN_HANDLERS = 3;

	private static final int MAX_CALLERS = 60;
	private static final int BACK_STEPS = 60;
	private static final int BACK_NODES = 3000;

	/** How far before the fetch the pointer may be loaded. */
	private static final int PROLOGUE = 24;

	/**
	 * One dispatch on a byte of a stream.
	 *
	 * @param stream the fetch, and where the stream's position is kept
	 * @param jump the jump the byte selects
	 * @param table the first byte of the table (its low bytes)
	 * @param highTable the first high byte
	 * @param opcodes the opcodes, in table order
	 * @param slots whether the opcodes are only slot numbers, the byte having been masked
	 * @param advances whether the dispatch code itself moves the pointer on
	 * @param callSite the call that fetches the opcode, or null when no routine does it
	 * @param sites every place that fetches an opcode for this dispatch: a load, or such a call
	 * @param stated what the game descriptor says about it, or null
	 * @param ahead the loop that looks ahead in the same stream ({@link LookAhead}), or null
	 * @param before what the code between a fetch routine and the table does to the stream pointer:
	 *            some commands are told by a comparison, and never come to the table
	 */
	record Interpreter(Stream stream, Address jump, Address table, Address highTable,
			List<BytecodeOpcode> opcodes, boolean slots, boolean advances, Address callSite,
			Set<Address> sites, StatedInterpreter stated, Interpreter ahead,
			Set<Effect> before) {

		/** {@return the name the game descriptor gives it, or null} */
		String name() {
			return stated == null ? null : stated.name();
		}

		/** {@return the opcodes whose handler has {@code effect}, perhaps none} */
		SortedSet<Integer> opcodes(Effect effect) {
			SortedSet<Integer> out = new TreeSet<>();
			for (BytecodeOpcode o : opcodes) {
				if (o.effects().contains(effect)) {
					out.add(o.opcode());
				}
			}
			return out;
		}

		/** {@return this with its look-ahead, which also says how long opcodes are} */
		private Interpreter with(Interpreter found) {
			List<BytecodeOpcode> known = new ArrayList<>();
			for (int n = 0; n < opcodes.size(); n++) {
				BytecodeOpcode there = found.opcodes.get(n);
				known.add(there.skipped() > 0 ? opcodes.get(n).skippedBy(there.skipped())
						: opcodes.get(n));
			}
			return new Interpreter(stream, jump, table, highTable, known, slots, advances,
				callSite, sites, stated, found, before);
		}

		private boolean has(Effect effect) {
			return !opcodes(effect).isEmpty();
		}

		/** Whether the stream pointer moves on, and some handler treats it as a program counter. */
		boolean isInterpreter() {
			// a goto moves on by other means, and a handler with no known end says nothing
			long known = opcodes.stream()
					.filter(o -> !o.ends().isEmpty() && !o.effects().contains(Effect.GOTO))
					.count();
			boolean moves = advances || opcodes(Effect.ADVANCE).size() * 2L > known;
			return moves && (has(Effect.GOTO) || has(Effect.NATIVE) || has(Effect.RESUME) ||
				(has(Effect.SAVE) && has(Effect.LOAD)) ||
				before.containsAll(List.of(Effect.SAVE, Effect.LOAD)));
		}
	}

	// ---------------------------------------------------------------- program facts

	private final Program program;
	private final Listing listing;
	private final TaskMonitor monitor;
	private final StreamWalker.Cpu cpu;
	private final List<StatedInterpreter> stated;

	private InterpreterDetector(Program program, TaskMonitor monitor) {
		this.program = program;
		this.monitor = monitor;
		listing = program.getListing();
		cpu = new StreamWalker.Cpu(program);
		stated = DescriptorHints.parseInterpreters(program, new ArrayList<>());
	}

	/**
	 * Every dispatch on a stream byte in the program that has enough handlers, whether or not it
	 * {@link Interpreter#isInterpreter qualifies}.
	 *
	 * @param program the program to read
	 * @param monitor checked between dispatches
	 * @return the dispatches, in address order of the computed jumps they were found from
	 * @throws CancelledException if the monitor is cancelled
	 */
	static List<Interpreter> find(Program program, TaskMonitor monitor)
			throws CancelledException {
		InterpreterDetector d = new InterpreterDetector(program, monitor);
		return d.cpu.usable() ? d.find() : List.of();
	}

	private List<Interpreter> find() throws CancelledException {
		Map<List<Object>, List<Found>> dispatches = new LinkedHashMap<>();
		Set<Address> tried = new HashSet<>();
		for (Address jump : computedJumps()) {
			for (Instruction load : loadsBefore(jump)) {
				monitor.checkCancelled();
				if (!tried.add(load.getMinAddress())) {
					continue;
				}
				Stream stream = streamOf(load);
				if (stream == null) {
					continue;
				}
				for (Hit hit : follow(stream)) {
					List<Object> key = List.of(hit.jump(), hit.lo().a(), hit.space().getName());
					dispatches.computeIfAbsent(key, k -> new ArrayList<>())
							.add(new Found(stream, hit));
				}
			}
		}
		List<Interpreter> out = new ArrayList<>();
		for (List<Found> found : dispatches.values()) {
			monitor.checkCancelled();
			Interpreter i = best(found);
			if (i != null) {
				Interpreter ahead = i.isInterpreter() ? LookAhead.find(cpu, i, monitor) : null;
				out.add(ahead == null ? i : i.with(ahead));
			}
		}
		return out;
	}

	/** A stream, and the jump a byte of it selects. */
	private record Found(Stream stream, Hit hit) {

		/** {@return where the byte is fetched: the call of a fetch routine, or the load} */
		Address site() {
			return hit.callSite() != null ? hit.callSite() : stream.fetch();
		}

		/** Whether the two read the same stream, one of them elsewhere in the code. */
		boolean sameStream(Found o) {
			return stream.cell() == o.stream.cell() && stream.homeLo() == o.stream.homeLo() &&
				stream.homeHi() == o.stream.homeHi() && stream.index() == o.stream.index() &&
				stream.start() == o.stream.start() &&
				(hit.callSite() == null) == (o.hit.callSite() == null);
		}
	}

	/** The interpreter one dispatch belongs to: the first of its fetches that makes one. */
	private Interpreter best(List<Found> found) {
		Interpreter first = null;
		Set<Address> tried = new HashSet<>();
		for (Found f : found) {
			if (!tried.add(f.site())) {
				continue;
			}
			Set<Address> sites = new HashSet<>();
			for (Found o : found) {
				if (f.sameStream(o)) {
					sites.add(o.site());
				}
			}
			Interpreter i = describe(f.stream, f.hit, sites);
			if (i != null && f.hit.callSite() == null && !i.advances()) {
				Set<Address> more = OtherFetches.find(cpu, f.stream, sites,
					i.opcodes()
							.stream()
							.collect(Collectors.toMap(BytecodeOpcode::handler,
								BytecodeOpcode::code, (x, y) -> x))
							.values());
				if (!more.isEmpty()) {
					sites.addAll(more);
					i = describe(f.stream, f.hit, sites);
				}
			}
			if (i != null && i.isInterpreter()) {
				return i;
			}
			first = first == null ? i : first;
		}
		return first;
	}

	private List<Address> computedJumps() throws CancelledException {
		List<Address> out = new ArrayList<>();
		for (Instruction instr : listing.getInstructions(true)) {
			monitor.checkCancelled();
			if (instr.getFlowType().isComputed() ||
				(instr.getFlowType().isTerminal() && instr.getReferencesFrom().length > 0) ||
				cpu.selects(instr)) {
				out.add(instr.getMinAddress());
			}
		}
		return out;
	}

	/** The instructions a fetch for the jump at {@code jump} can be: before it, or in a callee. */
	private Set<Instruction> loadsBefore(Address jump) {
		Set<Instruction> out = new LinkedHashSet<>();
		Map<Address, Integer> depth = new HashMap<>();
		Deque<Address> queue = new ArrayDeque<>();
		depth.put(jump, 0);
		queue.add(jump);
		while (!queue.isEmpty() && depth.size() < BACK_NODES) {
			Address at = queue.remove();
			Instruction instr = listing.getInstructionAt(at);
			int d = depth.get(at);
			if (instr == null) {
				continue;
			}
			out.add(instr);
			if (instr.getFlowType().isCall() && instr.getFlows().length == 1) {
				Function callee =
					program.getFunctionManager().getFunctionAt(instr.getFlows()[0]);
				if (callee != null && callee.getBody().getNumAddresses() <= 64) {
					for (Instruction i : listing.getInstructions(callee.getBody(), true)) {
						out.add(i);
					}
				}
			}
			if (d >= BACK_STEPS) {
				continue;
			}
			Instruction before = listing.getInstructionBefore(at);
			if (before != null && at.equals(before.getFallThrough()) &&
				depth.putIfAbsent(before.getMinAddress(), d + 1) == null) {
				queue.add(before.getMinAddress());
			}
			for (Reference r : program.getReferenceManager().getReferencesTo(at)) {
				if (r.getReferenceType().isFlow() &&
					depth.putIfAbsent(r.getFromAddress(), d + 1) == null) {
					queue.add(r.getFromAddress());
				}
			}
		}
		return out;
	}

	/** The stream {@code instr} loads a byte from, or null. */
	private Stream streamOf(Instruction instr) {
		if (!StreamWalker.loadsByte(cpu, instr) || instr.getFallThrough() == null ||
			!instr.getFlowType().isFallthrough()) {
			return null;
		}
		long cell = StreamWalker.pointerCell(cpu, instr);
		return cell < 0 ? null : StreamWalker.trace(cpu, instr, cell,
			StreamWalker.usesIndex(cpu, instr), PROLOGUE, false);
	}

	private List<Hit> follow(Stream stream) {
		StreamWalker walk = new StreamWalker(cpu, stream, false, null, Set.of());
		walk.go(walk.atFetch(), stream.fetch());
		List<Hit> hits = new ArrayList<>(walk.hits);
		Function routine =
			program.getFunctionManager().getFunctionContaining(stream.fetch());
		if (walk.returned.isEmpty() || routine == null) {
			return hits;
		}
		int callers = 0;
		for (Reference r : program.getReferenceManager()
				.getReferencesTo(routine.getEntryPoint())) {
			Instruction call = listing.getInstructionAt(r.getFromAddress());
			if (!r.getReferenceType().isCall() || call == null || call.getFallThrough() == null ||
				callers++ >= MAX_CALLERS) {
				continue;
			}
			for (State state : walk.returned) {
				StreamWalker after =
					new StreamWalker(cpu, stream, false, call.getMinAddress(), Set.of());
				after.go(state, call.getFallThrough());
				hits.addAll(after.hits);
			}
		}
		return hits;
	}

	private Interpreter describe(Stream stream, Hit hit, Set<Address> sites) {
		Address low = StreamWalker.in(hit.space(), hit.lo().a());
		Address high = StreamWalker.in(hit.space(), hit.hi().a());
		if (low == null || high == null || low.equals(high)) {
			return null;
		}
		long apart = Math.abs(high.getOffset() - low.getOffset());
		boolean down = hit.lo().c() < 0;
		boolean slots = hit.lo().lo() != null;
		int scale = (int) Math.abs(hit.lo().c());
		int stride = apart == 1 ? Math.max(2, scale) : scale;
		int limit = apart == 1 ? 256 / stride : (int) Math.min(256, apart);
		// ASL A / LDA table,X with no subtraction: the shift drops bit 7, which the guard proves,
		// and what is before the first entry is no part of the table
		boolean high7 = apart == 1 && stride == 2 && !slots && hit.lo().b() == 0 &&
			hit.least() >= 0x80;
		int first = high7 ? hit.least() & 0x7f : 0;
		Address table = StreamWalker.in(hit.space(), low.getOffset() + (long) first * stride);
		if (table == null) {
			return null;
		}
		StatedInterpreter hint = statedFor(table);
		Map<Address, Map<Object, StreamWalker>> walks = new HashMap<>();
		List<BytecodeOpcode> opcodes = new ArrayList<>();
		for (int slot = first; slot < limit; slot++) {
			Address target = target(hit, low, high, (long) slot * stride);
			if (target != null) {
				long index = down ? hit.lo().d() / scale - slot : slot;
				int opcode = slots ? slot
						: high7 ? slot | 0x80 : (int) (index - hit.lo().b() & 0xff);
				if (apart == 1 && !slots && hit.lo().b() != 0 && opcode < hit.least()) {
					break; // past ff: the guard keeps these out, and other data follows
				}
				State own = slots ? null
						: StreamWalker.entering(cpu, stream, hit.callSite(), opcode, target);
				State state = own == null ? hit.state() : own;
				StreamWalker walk =
					new StreamWalker(cpu, stream, true, hit.callSite(), sites).of(hit.jump());
				StreamWalker w = walks.computeIfAbsent(target, h -> new HashMap<>())
						.computeIfAbsent(walk.position(state), k -> {
							walk.go(state, target);
							return walk;
						});
				opcodes.add(new BytecodeOpcode(opcode, target, w.operands, w.effects, w.ends,
					w.isComplete(), w.code, hint == null ? null : hint.opcodes().get(opcode), 0));
			}
			else if (apart == 1 && !opcodes.isEmpty()) {
				break; // the end of a word table; a planar one may skip unused slots
			}
		}
		List<StreamWalker> all =
			walks.values().stream().flatMap(m -> m.values().stream()).toList();
		if (all.stream().anyMatch(StreamWalker::saves)) {
			all.forEach(StreamWalker::dropUnsaved);
		}
		return walks.size() < MIN_HANDLERS ? null
				: new Interpreter(stream, hit.jump(), table,
					table.add(high.subtract(low)), opcodes, slots, hit.advances(),
					hit.callSite(), sites, hint, null,
					hit.callSite() == null ? Set.of() : beforeTable(stream, hit, sites));
	}

	private Set<Effect> beforeTable(Stream stream, Hit hit, Set<Address> sites) {
		StreamWalker routine = new StreamWalker(cpu, stream, false, null, Set.of());
		routine.go(routine.atFetch(), stream.fetch());
		Address next = listing.getInstructionAt(hit.callSite()).getFallThrough();
		Set<Effect> out = EnumSet.noneOf(Effect.class);
		for (State state : routine.returned) {
			StreamWalker w =
				new StreamWalker(cpu, stream, true, hit.callSite(), sites).of(hit.jump());
			w.go(state, next);
			out.addAll(w.effects);
		}
		return out;
	}

	/** What the game descriptor says about the interpreter with this table, or null. */
	private StatedInterpreter statedFor(Address table) {
		for (StatedInterpreter s : stated) {
			MemoryBlock block =
				s.block() == null ? null : program.getMemory().getBlock(s.block());
			if (s.table() == table.getOffset() && (s.block() == null
					? !table.getAddressSpace().isOverlaySpace()
					: block != null && block.contains(table))) {
				return s;
			}
		}
		return null;
	}

	/** The code a table slot leads to, or null. */
	private Address target(Hit hit, Address low, Address high, long offset) {
		long word;
		try {
			int lo = program.getMemory().getByte(low.addNoWrap(offset)) & 0xff;
			int hi = program.getMemory().getByte(high.addNoWrap(offset)) & 0xff;
			word = (lo + (hi << 8) + hit.bias()) & 0xffff;
		}
		catch (MemoryAccessException | AddressOverflowException e) {
			return null;
		}
		// the references name the bank, when another analyzer has settled it
		for (Reference r : program.getReferenceManager().getReferencesFrom(hit.jump())) {
			if (r.getToAddress().getOffset() == word &&
				listing.getInstructionAt(r.getToAddress()) != null) {
				return r.getToAddress();
			}
		}
		Address to = StreamWalker.in(hit.space(), word);
		return to != null && listing.getInstructionAt(to) != null ? to : null;
	}
}
