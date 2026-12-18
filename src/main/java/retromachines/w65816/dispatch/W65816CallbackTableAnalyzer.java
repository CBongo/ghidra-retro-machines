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
package retromachines.w65816.dispatch;

import java.math.BigInteger;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.WeakHashMap;

import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

import retromachines.support.AnalyzerCommentRecord;
import retromachines.support.AnalyzerLog;
import retromachines.dataflow.CpuRegs;
import retromachines.dataflow.PcodeShapes;
import retromachines.w65816.W65816WidthEffects;
/**
 * Recognizes a RAM callback table, the 65816 task scheduler (grm-9nxj.65): code registers a
 * 16-bit code address into a slot of a RAM table, and a dispatcher later loads a slot into a RAM
 * pointer cell and jumps through it. Nothing in the ROM points at the callbacks, so without this
 * they are not even disassembled.
 * <p>
 * The FF3 menu task system (bank C3) is the worked example:
 * <pre>
 * registration: LDY #callback / JSR $1173      ; c31173 -> c3118b: TYA / STA $3249,X
 * dispatcher:   c311b0: LDA $3249,X / STA $2B / ... / JSR $1203 ; c31203: JMP ($002B)
 * </pre>
 * Three steps, all before the direct-page and data-bank analyzers so that they see the callbacks'
 * new way in:
 * <ol>
 * <li>a dispatcher is a {@code JMP (abs)} (v1 does not take {@code JML [abs]}) whose pointer
 * cell was filled by a 16-bit {@code LDA table,X|Y / STA cell} either just before it, or just
 * before a {@code JSR} to a stub whose first instruction it is. The table is identified by its
 * 16-bit operand, since the data bank is not known at this priority;</li>
 * <li>a registration is any {@code STA table,X|Y}; the stored register is traced backwards through
 * the control-flow graph to an immediate (the callback), through register transfers, and through a
 * function entry to the same register at each direct call site, to a bounded depth;</li>
 * <li>each callback in the dispatcher's program bank gets a {@link RefType#COMPUTED_JUMP}
 * reference from the dispatcher's jump, the jump's E/M/X/DF context, a disassembly and a
 * function. No switch override is written; the references alone make the dispatcher's state a way
 * in for the later analyzers.</li>
 * </ol>
 * Decoding the callbacks exposes more registrations, and Ghidra re-runs this analyzer on the new
 * code, so the recognition runs to a fixpoint. A table nobody stores to (a ROM jump table) and a
 * stored value that is not an immediate are not matched.
 */
public class W65816CallbackTableAnalyzer extends AbstractAnalyzer {

	private static final String NAME = "65816 Callback Tables";
	private static final String DESCRIPTION =
		"Finds RAM callback tables (task schedulers: a code address stored into a RAM table and " +
			"later jumped through by JMP (pointer)), references and decodes the registered " +
			"callbacks (grm-9nxj.65).";
	private static final String COMMENT_PREFIX = "65816 callback table ";

	/** Instructions searched back from a dispatch for the pointer store and its table load. */
	private static final int LOOKBACK = 24;
	/** Levels of function parameters a registration is followed through. */
	private static final int PARAMETER_DEPTH = 2;
	/**
	 * Distinct plausible callbacks a table needs before any is applied: one registered address is a
	 * data pointer as often as a callback (Chrono Trigger's $B504, see {@link #registrations}; its
	 * other stored immediates, 1 and 999, are not code).
	 */
	private static final int MIN_CALLBACKS = 2;
	/** Instructions examined by one registration trace. */
	private static final int TRACE_BUDGET = 4000;

	private static final int OP_STA_ABS_Y = 0x99;
	private static final int OP_STA_ABS_X = 0x9d;
	private static final int OP_STA_ABS = 0x8d;
	private static final int OP_STA_DP = 0x85;
	private static final int OP_LDA_ABS_Y = 0xb9;
	private static final int OP_LDA_ABS_X = 0xbd;
	private static final int OP_JMP_IND = 0x6c;

	/** What one program has told this analyzer so far. */
	private static final class State {
		/** Every {@code STA abs,X|Y} seen, by its 16-bit table operand. */
		final Map<Integer, Set<Address>> stores = new LinkedHashMap<>();
		/** Every {@code JMP (abs)} seen. */
		final Set<Address> jumps = new LinkedHashSet<>();
	}

	private static final Map<Program, State> STATES =
		Collections.synchronizedMap(new WeakHashMap<>());

	/** A dispatcher: its jump and the RAM tables its pointer is loaded from. */
	private record Dispatcher(Instruction jump, Set<Integer> tables) {}

	public W65816CallbackTableAnalyzer() {
		super(NAME, DESCRIPTION, AnalyzerType.INSTRUCTION_ANALYZER);
		setPriority(AnalysisPriority.BLOCK_ANALYSIS.after());
		setDefaultEnablement(true);
		setSupportsOneTimeAnalysis();
	}

	@Override
	public boolean canAnalyze(Program program) {
		return W65816WidthEffects.applies(program);
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
			throws CancelledException {
		State state = STATES.computeIfAbsent(program, p -> new State());
		Listing listing = program.getListing();
		for (Instruction in : listing.getInstructions(set, true)) {
			int op = opcode(in);
			if (op == OP_STA_ABS_X || op == OP_STA_ABS_Y) {
				state.stores.computeIfAbsent(operand16(in), k -> new LinkedHashSet<>())
						.add(in.getMinAddress());
			}
			else if (op == OP_JMP_IND) {
				state.jumps.add(in.getMinAddress());
			}
		}
		if (state.stores.isEmpty()) {
			return true;
		}
		int added = 0;
		for (Address at : new ArrayList<>(state.jumps)) {
			monitor.checkCancelled();
			Instruction jump = listing.getInstructionAt(at);
			Dispatcher d = jump == null ? null : dispatcherAt(program, jump, state);
			if (d != null) {
				added += apply(program, d, state, monitor);
			}
		}
		if (added > 0) {
			AnalyzerLog.info(this, "added " + added + " callback reference(s)");
		}
		return true;
	}

	// ------------------------------------------------------------------
	// A: dispatchers
	// ------------------------------------------------------------------

	/**
	 * The dispatcher {@code jump} is, or null: its pointer cell must be stored from a 16-bit
	 * {@code LDA table,X|Y} that someone also stores to ({@code state.stores}), which is what
	 * separates a RAM table from a ROM jump table.
	 */
	private Dispatcher dispatcherAt(Program program, Instruction jump, State state) {
		int ptr = operand16(jump);
		Set<Integer> tables = new LinkedHashSet<>();
		addTable(tables, tableLoadedInto(program, jump, ptr), state);
		for (Reference r : program.getReferenceManager().getReferencesTo(jump.getMinAddress())) {
			if (r.getReferenceType().isCall()) {
				Instruction caller = program.getListing().getInstructionAt(r.getFromAddress());
				if (caller != null) {
					addTable(tables, tableLoadedInto(program, caller, ptr), state);
				}
			}
		}
		return tables.isEmpty() ? null : new Dispatcher(jump, tables);
	}

	private static void addTable(Set<Integer> tables, Integer table, State state) {
		if (table != null && state.stores.containsKey(table)) {
			tables.add(table);
		}
	}

	/**
	 * The table of the 16-bit {@code LDA table,X|Y} whose value the straight-line code before
	 * {@code from} stored into pointer cell {@code ptr}, or null.
	 */
	private static Integer tableLoadedInto(Program program, Instruction from, int ptr) {
		CpuRegs regs = CpuRegs.of(program.getLanguage());
		Register wide = regs.accWide();
		Instruction store = null;
		Instruction cur = from;
		for (int i = 0; i < LOOKBACK && store == null; i++) {
			Instruction prev = fallsFrom(program, cur, cur.equals(from));
			if (prev == null) {
				return null;
			}
			cur = prev;
			if (!cur.getMnemonicString().toUpperCase(Locale.ROOT).startsWith("ST")) {
				continue;
			}
			int k = W65816JumpTableAnalyzer.pointerByte(cur, ptr, 2);
			if (k < 0) {
				continue;
			}
			int op = opcode(cur);
			if (k != 0 || (op != OP_STA_ABS && op != OP_STA_DP) ||
				!wide.equals(wideRegister(cur, PcodeShapes.storeSource(cur)))) {
				return null;
			}
			store = cur;
		}
		if (store == null) {
			return null;
		}
		cur = store;
		for (int i = 0; i < LOOKBACK; i++) {
			Instruction prev = fallsFrom(program, cur, cur.equals(store));
			if (prev == null) {
				return null;
			}
			cur = prev;
			if (PcodeShapes.writesRegister(cur, wide)) {
				int op = opcode(cur);
				boolean indexedLoad = (op == OP_LDA_ABS_X || op == OP_LDA_ABS_Y) &&
					wide.equals(wideRegister(cur, PcodeShapes.loadDestination(cur)));
				return indexedLoad ? operand16(cur) : null;
			}
		}
		return null;
	}

	/**
	 * The instruction falling straight into {@code in}, or null. Unless {@code start}, an
	 * instruction other code also branches to ends the straight line.
	 */
	private static Instruction fallsFrom(Program program, Instruction in, boolean start) {
		if (!start && hasBranchInto(program, in)) {
			return null;
		}
		Instruction p = program.getListing().getInstructionBefore(in.getMinAddress());
		return p != null && in.getMinAddress().equals(p.getFallThrough()) ? p : null;
	}

	private static boolean hasBranchInto(Program program, Instruction in) {
		for (Reference r : program.getReferenceManager().getReferencesTo(in.getMinAddress())) {
			if (r.getReferenceType().isFlow() && !r.getReferenceType().isCall()) {
				return true;
			}
		}
		return false;
	}

	// ------------------------------------------------------------------
	// B: registrations
	// ------------------------------------------------------------------

	/**
	 * Every callback offset registered into {@code table}. A store whose index register is a known
	 * constant on every path reaching it is a fixed-address store, not a table slot, and is
	 * ignored: Chrono Trigger's free-list initialiser {@code LDX #$B400 / LDA #$B504 / STA $0000,X}
	 * writes a RAM data pointer ($B504) into node $B400, through the same table operand {@code $0000}
	 * as its object scheduler's callback slots. An index that cannot be resolved keeps the store.
	 */
	private static Set<Integer> registrations(Program program, int table, State state) {
		CpuRegs regs = CpuRegs.of(program.getLanguage());
		Set<Register> wide = new HashSet<>();
		wide.add(regs.accWide());
		wide.add(regs.x());
		wide.add(regs.y());
		Set<Integer> out = new LinkedHashSet<>();
		for (Address at : state.stores.get(table)) {
			Instruction sta = program.getListing().getInstructionAt(at);
			Register stored =
				sta == null ? null : wideRegister(sta, PcodeShapes.storeSource(sta));
			if (stored == null || !wide.contains(stored)) {
				continue;
			}
			Register index = opcode(sta) == OP_STA_ABS_X ? regs.x() : regs.y();
			Set<Integer> indexValues = new LinkedHashSet<>();
			boolean[] open = { false };
			trace(program, sta, index, 0, wide, indexValues, open, new int[] { TRACE_BUDGET });
			if (!indexValues.isEmpty() && !open[0]) {
				continue;
			}
			trace(program, sta, stored, PARAMETER_DEPTH, wide, out, new boolean[1],
				new int[] { TRACE_BUDGET });
		}
		out.remove(0);
		return out;
	}

	/** A trace work item: an instruction to examine, and the parameter levels still to follow. */
	private record Item(Instruction in, int depth) {}

	/**
	 * Collects into {@code out} every 16-bit immediate that can be {@code reg}'s value at
	 * {@code start}, walking the control flow backwards; at a function entry, through each direct
	 * call site while {@code depth} lasts. Paths that cannot be resolved contribute nothing, and
	 * set {@code open[0]}.
	 */
	private static void trace(Program program, Instruction start, Register reg, int depth,
			Set<Register> wide, Set<Integer> out, boolean[] open, int[] budget) {
		ArrayDeque<Item> work = new ArrayDeque<>();
		Set<String> seen = new HashSet<>();
		work.add(new Item(start, depth));
		while (!work.isEmpty()) {
			if (budget[0]-- <= 0) {
				open[0] = true;
				return;
			}
			Item it = work.poll();
			if (!seen.add(it.in().getMinAddress() + "/" + it.depth())) {
				continue;
			}
			if (!PcodeShapes.writesRegister(it.in(), reg)) {
				if (!predecessors(program, it, work)) {
					open[0] = true;   // a function entry we may not follow
				}
				continue;
			}
			Long k = PcodeShapes.constantInto(it.in(), reg);
			if (k != null) {
				out.add((int) (k & 0xffff));
				continue;
			}
			Register src = wideRegister(it.in(), PcodeShapes.copySource(it.in(), reg));
			if (src != null && wide.contains(src)) {
				// the value before the copy, in the source register; unwritten by the copy itself
				ArrayDeque<Item> before = new ArrayDeque<>();
				open[0] |= !predecessors(program, it, before);
				for (Item b : before) {
					trace(program, b.in(), src, b.depth(), wide, out, open, budget);
				}
			}
			else {
				open[0] = true;
			}
		}
	}

	/**
	 * Queues what can run just before {@code it}: its fall-in, its branches, its callers. False
	 * when nothing was queued.
	 */
	private static boolean predecessors(Program program, Item it, ArrayDeque<Item> work) {
		int queued = work.size();
		Listing listing = program.getListing();
		Address at = it.in().getMinAddress();
		Instruction p = listing.getInstructionBefore(at);
		if (p != null && at.equals(p.getFallThrough())) {
			work.add(new Item(p, it.depth()));
		}
		for (Reference r : program.getReferenceManager().getReferencesTo(at)) {
			RefType rt = r.getReferenceType();
			Instruction from = rt.isFlow() ? listing.getInstructionAt(r.getFromAddress()) : null;
			if (from == null) {
				continue;
			}
			if (!rt.isCall()) {
				work.add(new Item(from, it.depth()));
			}
			else if (it.depth() > 0 && !rt.isComputed()) {
				work.add(new Item(from, it.depth() - 1));
			}
		}
		return work.size() > queued;
	}

	// ------------------------------------------------------------------
	// C: apply
	// ------------------------------------------------------------------

	/** Gives the dispatcher's jump a reference to each registered callback; returns the new ones. */
	private int apply(Program program, Dispatcher d, State state, TaskMonitor monitor)
			throws CancelledException {
		Listing listing = program.getListing();
		Instruction jump = d.jump();
		Address jumpAt = jump.getMinAddress();
		Map<Register, Integer> ctx = W65816JumpTableAnalyzer.context(program, jump);
		long bank = jumpAt.getOffset() & 0xff0000L;
		Set<Address> callbacks = new LinkedHashSet<>();
		List<Address> fresh = new ArrayList<>();
		int added = 0;
		for (int table : d.tables()) {
			List<Address> plausible = new ArrayList<>();
			for (int offset : registrations(program, table, state)) {
				monitor.checkCancelled();
				Address cb = jumpAt.getNewAddress(bank | offset);
				if (hasJumpRef(program, jumpAt, cb) ||
					W65816JumpTableAnalyzer.plausibleTarget(program, cb, ctx)) {
					plausible.add(cb);
				}
			}
			if (plausible.size() < MIN_CALLBACKS) {
				continue;
			}
			for (Address cb : plausible) {
				if (hasJumpRef(program, jumpAt, cb)) {
					callbacks.add(cb);
					continue;
				}
				program.getReferenceManager().addMemoryReference(jumpAt, cb,
					RefType.COMPUTED_JUMP, SourceType.ANALYSIS, CodeUnit.MNEMONIC);
				if (listing.getInstructionAt(cb) == null) {
					W65816JumpTableAnalyzer.stampAndDisassemble(this, program, cb, ctx, monitor);
				}
				if (listing.getInstructionAt(cb) != null &&
					program.getFunctionManager().getFunctionAt(cb) == null) {
					new CreateFunctionCmd(cb).applyTo(program, monitor);
				}
				callbacks.add(cb);
				fresh.add(cb);
				added++;
			}
		}
		if (added > 0) {
			StringBuilder tables = new StringBuilder();
			for (int t : d.tables()) {
				tables.append(tables.length() == 0 ? "" : ", ").append(String.format("$%04X", t));
			}
			AnalyzerLog.info(this, "dispatcher " + jumpAt + ": " + fresh.size() + " new callback(s) " + fresh);
			AnalyzerCommentRecord.replaceOwn(program, jumpAt, CommentType.EOL,
				COMMENT_PREFIX + tables + ": " + callbacks.size() + " callback(s) at " +
					W65816JumpTableAnalyzer.describe(ctx),
				COMMENT_PREFIX);
		}
		return added;
	}

	private static boolean hasJumpRef(Program program, Address from, Address to) {
		for (Reference r : program.getReferenceManager().getReferencesFrom(from)) {
			if (r.getToAddress().equals(to) && r.getReferenceType().isFlow()) {
				return true;
			}
		}
		return false;
	}

	/**
	 * The 16-bit register {@code r} names at {@code in}, or null when it is 8 bits wide there. The
	 * shapes report a 16-bit accumulator access as {@code A}; M says whether it is {@code C}.
	 */
	private static Register wideRegister(Instruction in, Register r) {
		if (r == null) {
			return null;
		}
		CpuRegs regs = CpuRegs.of(in.getProgram().getLanguage());
		if (r.equals(regs.accWide())) {
			return r;
		}
		if (!r.equals(regs.acc())) {
			return r.equals(regs.x()) || r.equals(regs.y()) ? r : null;
		}
		BigInteger m = in.getValue(in.getProgram().getRegister("ctx_MF"), false);
		return m != null && m.intValue() == 0 ? regs.accWide() : null;
	}

	private static int opcode(Instruction in) {
		try {
			return in.getByte(0) & 0xff;
		}
		catch (ghidra.program.model.mem.MemoryAccessException e) {
			return -1;
		}
	}

	/** The instruction's 16-bit operand word (its bytes 1 and 2). */
	private static int operand16(Instruction in) {
		try {
			return (in.getByte(1) & 0xff) | (in.getByte(2) & 0xff) << 8;
		}
		catch (ghidra.program.model.mem.MemoryAccessException e) {
			return -1;
		}
	}
}
