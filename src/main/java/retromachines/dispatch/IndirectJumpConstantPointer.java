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
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressFactory;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.symbol.FlowType;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.program.model.symbol.ReferenceManager;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

import retromachines.banking.BankContext;
import retromachines.dataflow.CpuRegs;
import retromachines.flow.FlowEdges;
import retromachines.flow.MosOperands;
import retromachines.dataflow.PcodeShapes;
/**
 * Pure(ish) logic for grm-v60.1: resolve a {@code JMP (P)} whose pointer cell {@code P} is
 * proven constant on a straight-line path from RESET (or any other reachable entry), by walking
 * forward as a static constant tracker -- not an emulator -- from every provable start.
 *
 * <p>See the bead and {@code JumpTableBoundAnalyzer} (the model this class's plumbing mirrors)
 * for the broader picture. This class does the analysis; {@link IndirectJumpConstantPointerAnalyzer}
 * is the thin {@code AbstractAnalyzer} wrapper that finds sites in a program and applies results.
 *
 * <p><b>Placement assumption.</b> A resolved target is always constructed in the {@code JMP}
 * instruction's OWN address space -- exactly what a direct {@code JMP $xxxx} at the same address
 * would get. Bank retargeting (moving that reference into the correct overlay) is deliberately
 * left to the existing machinery (grm-v60); this class does not attempt it.
 *
 * @see <a href="urn:bead:grm-v60.1">grm-v60.1</a>
 */
public final class IndirectJumpConstantPointer {

	/** Backward walk-start search cap ("about 12 instructions", per the design). */
	private static final int BACKWARD_STEP_CAP = 12;

	/** Forward walk instruction budget ("about 256 instructions"). */
	private static final int FORWARD_BUDGET = 256;

	/** Maximum inline JSR nesting depth. */
	private static final int MAX_CALL_DEPTH = 4;

	private IndirectJumpConstantPointer() {
	}

	/**
	 * Whether {@code instr} is a "site" this class cares about: {@code JMP} with the plain
	 * absolute-indirect operand ({@code JMP ($nnnn)}), i.e. exactly one operand object --
	 * excluding the 65C02 {@code JMP (abs,X)} form, which carries a {@link Register} operand
	 * object too (opcode {@code 0x7C}, not modeled here at all). Classified by raw opcode byte,
	 * not {@link Instruction#getOpObjects}, whose runtime object type for a 6502 operand
	 * (plain {@link Address} vs bare {@link ghidra.program.model.scalar.Scalar}) turns out to
	 * depend on the addressing mode in a way that is not a reliable signal on its own -- see
	 * {@link #classifyMode} and its javadoc.
	 */
	public static boolean isIndirectJumpSite(Instruction instr) {
		FlowType ft = instr.getFlowType();
		if (!ft.isJump() || !ft.isComputed()) {
			return false;
		}
		// 0x6c (JMP abs-indirect) is an addressing-mode decode of the raw byte: kept (R1)
		return opcodeByte(instr) == 0x6c;
	}

	/** The pointer cell address {@code P} a {@link #isIndirectJumpSite} instruction dereferences,
	 *  in the instruction's own address space -- the raw 16-bit absolute operand, same byte
	 *  layout as {@link #directAddress}. */
	public static Address pointerCell(Instruction instr) {
		return directAddress(instr);
	}

	/**
	 * Resolves every distinct target this indirect jump's pointer cell can be proven to hold,
	 * one per distinct straight-line walk-start that reaches {@code siteAddr} with both pointer
	 * bytes known. Returns an empty set if none resolve.
	 */
	static Set<Address> resolveTargets(Program program, Address siteAddr, Address pointerAddr,
			TaskMonitor monitor) throws CancelledException {
		AddressSpace space = siteAddr.getAddressSpace();
		Address pointerAddr1 = nextByte(pointerAddr);

		List<Address> starts = findWalkStarts(program, space, pointerAddr, pointerAddr1, monitor);
		Set<Address> targets = new LinkedHashSet<>();
		for (Address start : starts) {
			monitor.checkCancelled();
			Address target = walk(program, start, siteAddr, pointerAddr, pointerAddr1,
				new WalkState(), monitor);
			if (target != null) {
				targets.add(target);
			}
		}
		return targets;
	}

	// ---------------------------------------------------------------------
	// grm-gipk.3: task-table dispatch. The pointer cell is reloaded from an indexed RAM slot
	// table immediately before the jump, so no walk reaches the site with P known; the targets
	// are instead the constant pointer pairs some walk leaves INSTALLED in that table.
	// ---------------------------------------------------------------------

	/** The slot table a dispatcher reloads {@code P}/{@code P+1} from: the low byte from
	 *  {@code loBase+i}, the high byte from {@code hiBase+i}, for one shared index {@code i}. */
	record SlotTable(long loBase, long hiBase) {
	}

	/**
	 * The slot table feeding {@code siteAddr}'s pointer cell, when the site's own straight-line
	 * run loads BOTH pointer bytes as {@code LDA base,X} (or {@code ,Y}) then {@code STA P} /
	 * {@code STA P+1}, with the same index register unchanged between the two loads; null
	 * otherwise. megaman3's scheduler is the motivating shape: {@code fed7 LDA $82,X; STA $93;
	 * LDA $83,X; STA $94; JMP ($93)}.
	 */
	static SlotTable slotTableFeeding(Program program, Address siteAddr, Address p,
			TaskMonitor monitor) throws CancelledException {
		Address p1 = nextByte(p);
		Listing listing = program.getListing();
		Address pc = headOfRun(program, listing, siteAddr, monitor);
		// A symbolic A: {base offset, index register (0 = X, 1 = Y), that register's version}.
		long[] symA = null;
		long[] lo = null;
		long[] hi = null;
		int xVersion = 0;
		int yVersion = 0;
		for (int i = 0; i <= BACKWARD_STEP_CAP + 1 && !pc.equals(siteAddr); i++) {
			monitor.checkCancelled();
			Instruction instr = listing.getInstructionAt(pc);
			if (instr == null) {
				return null;
			}
			Mode mode = classifyMode(instr);
			Address operand = directAddress(instr);
			if (plainLoad(instr) == 'A') {
				symA = operand == null ? null : switch (mode) {
					case INDEXED_X -> new long[] { operand.getOffset(), 0, xVersion };
					case INDEXED_Y -> new long[] { operand.getOffset(), 1, yVersion };
					default -> null;
				};
			}
			else if (isStoreOf(instr, 'A') && mode == Mode.DIRECT && operand != null &&
				(operand.equals(p) || operand.equals(p1))) {
				if (operand.equals(p)) {
					lo = symA;
				}
				else {
					hi = symA;
				}
			}
			else {
				if (isDirectWriteTo(instr, p.getOffset())) {
					lo = null;
				}
				if (isDirectWriteTo(instr, p1.getOffset())) {
					hi = null;
				}
				for (String r : writtenRegisters(program, instr)) {
					switch (r) {
						case "A" -> symA = null;
						case "X" -> xVersion++;
						case "Y" -> yVersion++;
						default -> {
						}
					}
				}
			}
			pc = instr.getFallThrough();
			if (pc == null) {
				return null;
			}
		}
		if (!pc.equals(siteAddr) || lo == null || hi == null || lo[1] != hi[1] ||
			lo[2] != hi[2]) {
			return null;
		}
		return new SlotTable(lo[0], hi[0]);
	}

	/**
	 * Every target some straight-line walk leaves installed in {@code table}: walks start at the
	 * head of every run that stores to {@code P}/{@code P+1} directly (the create routine's
	 * staging cell -- megaman3's {@code fe99 ... STA $93 ... JSR $fef2}) or to the table itself
	 * through an index, and wherever each walk ends (a conditional branch, typically the
	 * scheduler loop), any slot whose low and high cells both hold known constants is a candidate.
	 * A candidate is kept only if it lands in initialized, non-writable memory (ROM): a slot
	 * also holds saved stack pointers and zeroes, and neither is a code pointer.
	 *
	 * <p>Unlike {@link #resolveTargets}, this does not prove the installed pointer is still in
	 * the slot when the dispatcher reads it -- the dispatcher's own state check (megaman3's
	 * {@code CPY #8}) is what guards that at run time. The claim is "this constant is installed
	 * as a code pointer for this dispatcher", which is the same evidence a human reads off the
	 * listing.
	 */
	static Set<Address> resolveTableTargets(Program program, Address siteAddr, Address p,
			SlotTable table, TaskMonitor monitor) throws CancelledException {
		AddressSpace space = siteAddr.getAddressSpace();
		Address p1 = nextByte(p);
		Set<Address> starts = new LinkedHashSet<>(findWalkStarts(program, space, p, p1, monitor));
		starts.addAll(findIndexedStoreStarts(program, space, table, monitor));
		long mask = space.getMaxAddress().getOffset();
		Set<Address> targets = new LinkedHashSet<>();
		for (Address start : starts) {
			monitor.checkCancelled();
			WalkState st = new WalkState();
			walk(program, start, siteAddr, p, p1, st, monitor);
			Map<Long, Integer> cells = new HashMap<>();
			for (Map.Entry<Address, Integer> e : st.ram.entrySet()) {
				cells.put(e.getKey().getOffset(), e.getValue());
			}
			for (int k = 0; k < 0x100; k++) {
				Integer lo = cells.get((table.loBase() + k) & mask);
				Integer hi = cells.get((table.hiBase() + k) & mask);
				if (lo == null || hi == null) {
					continue;
				}
				Address target = space.getAddress(((hi & 0xff) << 8 | (lo & 0xff)) & mask);
				if (isRom(program, target)) {
					targets.add(target);
				}
			}
		}
		return targets;
	}

	/** Whether {@code instr} could change {@code site}'s table-dispatch result: a direct write
	 *  to the pointer cell, or an indexed store into either half of the slot table. */
	static boolean feedsTable(Instruction instr, Address p, SlotTable table) {
		if (isDirectWriteTo(instr, p.getOffset()) || isDirectWriteTo(instr, nextByte(p).getOffset())) {
			return true;
		}
		return isIndexedStoreTo(instr, table);
	}

	private static List<Address> findIndexedStoreStarts(Program program, AddressSpace space,
			SlotTable table, TaskMonitor monitor) throws CancelledException {
		Listing listing = program.getListing();
		AddressSet spaceSet = new AddressSet(space.getMinAddress(), space.getMaxAddress());
		List<Address> starts = new ArrayList<>();
		InstructionIterator it = listing.getInstructions(spaceSet, true);
		while (it.hasNext()) {
			monitor.checkCancelled();
			Instruction instr = it.next();
			if (isIndexedStoreTo(instr, table)) {
				starts.add(headOfRun(program, listing, instr.getMinAddress(), monitor));
			}
		}
		return starts;
	}

	private static boolean isIndexedStoreTo(Instruction instr, SlotTable table) {
		if (MosOperands.storeRegister(instr) == null) {
			return false;
		}
		Mode mode = classifyMode(instr);
		if (mode != Mode.INDEXED_X && mode != Mode.INDEXED_Y) {
			return false;
		}
		Address base = directAddress(instr);
		return base != null &&
			(base.getOffset() == table.loBase() || base.getOffset() == table.hiBase());
	}

	private static boolean isRom(Program program, Address addr) {
		MemoryBlock block = program.getMemory().getBlock(addr);
		return block != null && block.isInitialized() && !block.isWrite();
	}

	/** The names (upper case) of the registers {@code instr}'s p-code writes; every register if
	 *  the p-code cannot be obtained. */
	public static Set<String> writtenRegisters(Program program, Instruction instr) {
		Set<String> written = new LinkedHashSet<>();
		PcodeOp[] ops;
		try {
			ops = instr.getPcode();
		}
		catch (RuntimeException e) {
			ops = null;
		}
		if (ops == null) {
			written.addAll(List.of("A", "X", "Y"));
			return written;
		}
		for (PcodeOp op : ops) {
			Varnode out = op.getOutput();
			Register r = out == null ? null : safeGetRegister(program, out);
			if (r != null) {
				written.add(r.getName().toUpperCase(Locale.ROOT));
			}
		}
		return written;
	}

	/** {@code addr + 1}, wrapping within {@code addr}'s own address space. */
	private static Address nextByte(Address addr) {
		AddressSpace space = addr.getAddressSpace();
		long mask = space.getMaxAddress().getOffset();
		long next = (addr.getOffset() + 1) & mask;
		return space.getAddress(next);
	}

	// ---------------------------------------------------------------------
	// Walk starts: every STA/STX/STY in the site's own address space whose direct (non-indexed)
	// operand is P or P+1, backed up to the head of its straight-line run.
	// ---------------------------------------------------------------------

	private static List<Address> findWalkStarts(Program program, AddressSpace space,
			Address p, Address p1, TaskMonitor monitor) throws CancelledException {
		Listing listing = program.getListing();
		AddressSet spaceSet = new AddressSet(space.getMinAddress(), space.getMaxAddress());
		List<Address> starts = new ArrayList<>();
		InstructionIterator it = listing.getInstructions(spaceSet, true);
		while (it.hasNext()) {
			monitor.checkCancelled();
			Instruction instr = it.next();
			if (isDirectStoreTo(instr, p, p1)) {
				starts.add(headOfRun(program, listing, instr.getMinAddress(), monitor));
			}
		}
		return starts;
	}

	private static boolean isDirectStoreTo(Instruction instr, Address p, Address p1) {
		if (MosOperands.storeRegister(instr) == null) {
			return false;
		}
		if (classifyMode(instr) != Mode.DIRECT) {
			return false; // indexed, or some other shape -- not a "direct" operand
		}
		Address addr = directAddress(instr);
		return addr != null && (addr.equals(p) || addr.equals(p1));
	}

	/**
	 * Backs {@code storeAddr} up to the head of its straight-line run: step to the immediately
	 * preceding instruction as long as it plainly falls through into the current position and is
	 * not itself a conditional branch, jump, call or return; stop (keep the current position)
	 * before any such instruction, and stop AT (but not past) a position something else flows
	 * into.
	 */
	private static Address headOfRun(Program program, Listing listing, Address storeAddr,
			TaskMonitor monitor) throws CancelledException {
		Address head = storeAddr;
		for (int i = 0; i < BACKWARD_STEP_CAP; i++) {
			monitor.checkCancelled();
			Instruction prev = listing.getInstructionBefore(head);
			if (prev == null) {
				break;
			}
			if (!FlowEdges.fallsInto(prev, head)) {
				break; // prev does not plainly fall through into head
			}
			FlowType prevFlow = prev.getFlowType();
			if (prevFlow.isJump() || prevFlow.isCall() || prevFlow.isTerminal()) {
				break; // stop BEFORE a conditional branch, jump, call or return
			}
			head = prev.getMinAddress();
			if (isReferencedLabel(program, head)) {
				break; // stop AT a position something else flows into
			}
		}
		return head;
	}

	private static boolean isReferencedLabel(Program program, Address addr) {
		ReferenceManager refMgr = program.getReferenceManager();
		ReferenceIterator refs = refMgr.getReferencesTo(addr);
		while (refs.hasNext()) {
			if (refs.next().getReferenceType().isFlow()) {
				return true;
			}
		}
		return false;
	}

	// ---------------------------------------------------------------------
	// Forward walk: a static constant tracker, not an emulator.
	// ---------------------------------------------------------------------

	/** Tracked state: exact-or-unknown A/X/Y, and exact byte values for written RAM addresses. */
	private static final class WalkState {
		Integer a;
		Integer x;
		Integer y;
		final Map<Address, Integer> ram = new HashMap<>();
		/** Set by any store to non-writable memory: on a mapper board that is a register write
		 *  that may have switched banks, so from here on the base-space listing is only trusted
		 *  where every bank holds the same bytes (see {@link #bankInvariant}). */
		boolean mayHaveSwitched;
	}

	private enum Reg {
		A, X, Y
	}

	/**
	 * A seedable forward constant tracker over straight-line code, for callers outside this class
	 * (grm-gipk.45: {@link BankContext#stateAfterHelper} reads the bytes a bank-switch helper
	 * stores). It is the same {@link #applyInstruction} walk {@link #walk} uses, so there is one
	 * 6502 interpreter, not two. Known RAM bytes are seeded by offset into {@code space}.
	 */
	public static final class Stepper {
		private final WalkState st = new WalkState();
		private final Program program;

		public Stepper(Program program, AddressSpace space, Map<Long, Integer> ramSeed) {
			this.program = program;
			for (Map.Entry<Long, Integer> e : ramSeed.entrySet()) {
				st.ram.put(space.getAddress(e.getKey()), e.getValue() & 0xff);
			}
		}

		/** Applies {@code instr}'s effect on A/X/Y and tracked RAM. */
		public void step(Instruction instr) {
			applyInstruction(program, instr, st);
		}

		/** The tracked byte of register {@code reg} ('A', 'X' or 'Y'), or null when unknown. */
		public Integer register(char reg) {
			return switch (reg) {
				case 'A' -> st.a;
				case 'X' -> st.x;
				case 'Y' -> st.y;
				default -> null;
			};
		}
	}

	/**
	 * Walks forward from {@code start} until it reaches {@code siteAddr} with both pointer bytes
	 * known (returns the resolved target address, in {@code siteAddr}'s own space), or until the
	 * path is proven not to resolve (returns null): budget exhausted, a conditional branch, an
	 * unresolvable indirect jump (including reaching {@code siteAddr} with an unknown byte, or
	 * any OTHER computed jump), a return with an empty inline-call stack, or a JSR nested past
	 * {@link #MAX_CALL_DEPTH}. {@code st} is left as the walk ended, whichever way it ended
	 * ({@link #resolveTableTargets} reads the RAM it leaves).
	 */
	private static Address walk(Program program, Address start, Address siteAddr,
			Address pointerAddr, Address pointerAddr1, WalkState st, TaskMonitor monitor)
			throws CancelledException {
		Listing listing = program.getListing();
		Deque<Address> callStack = new ArrayDeque<>();
		Address pc = start;

		for (int steps = 0; steps < FORWARD_BUDGET; steps++) {
			monitor.checkCancelled();
			Instruction instr = listing.getInstructionAt(pc);
			if (instr == null) {
				return null;
			}
			if (st.mayHaveSwitched && !bankInvariant(program, instr)) {
				return null; // after a possible bank switch this may not be the code that runs
			}
			FlowType ft = instr.getFlowType();
			boolean computedJump = ft.isJump() &&
				ft.isComputed();
			if (computedJump) {
				if (pc.equals(siteAddr)) {
					Integer lo = st.ram.get(pointerAddr);
					Integer hi = st.ram.get(pointerAddr1);
					if (lo == null || hi == null) {
						return null;
					}
					long target = (lo & 0xff) | ((hi & 0xff) << 8);
					AddressSpace space = siteAddr.getAddressSpace();
					long mask = space.getMaxAddress().getOffset();
					return space.getAddress(target & mask);
				}
				return null; // some other indirect jump -- decision point, walk stops either way
			}
			if (ft.isConditional()) {
				return null; // any conditional branch stops the walk
			}
			if (MosOperands.isJsr(instr)) {
				Address target = singleFlowTarget(instr);
				if (target == null || callStack.size() >= MAX_CALL_DEPTH) {
					return null;
				}
				Address ret = instr.getFallThrough();
				if (ret == null) {
					return null;
				}
				callStack.push(ret);
				pc = target;
				continue;
			}
			if (MosOperands.isRtsOrRti(instr)) {
				if (callStack.isEmpty()) {
					return null; // empty stack -- this path exits the walk's own frame
				}
				pc = callStack.pop();
				continue;
			}
			if (ft.isJump()) {
				// Unconditional JMP abs (a computed jump was already handled above).
				Address target = singleFlowTarget(instr);
				if (target == null) {
					return null;
				}
				pc = target;
				continue;
			}
			if (ft.isTerminal() || ft.isCall()) {
				return null; // any other call/terminal shape this walk does not model
			}

			applyInstruction(program, instr, st);

			Address fallThrough = instr.getFallThrough();
			if (fallThrough == null) {
				return null;
			}
			pc = fallThrough;
		}
		return null; // budget exhausted
	}

	// ---------------------------------------------------------------------
	// grm-v60: pieces the far-call trampoline pass (FarCallTrampoline) reuses.
	// ---------------------------------------------------------------------

	/** A, X and Y as a straight-line walk left them (null = unknown). */
	public record Regs(Integer a, Integer x, Integer y) {
	}

	/**
	 * Whether {@code instr} is a NON-INDEXED memory write whose operand is {@code offset} (the
	 * 16-bit operand, compared without regard to address space): a plain {@code STA/STX/STY}, or
	 * a memory read-modify-write ({@code INC/DEC/ASL/LSR/ROL/ROR}). Classified by opcode byte,
	 * like {@link #classifyMode}. Indexed and indirect forms are deliberately NOT writers here;
	 * that is the grm-v60 write-once rule's stated scope, which its corroboration step backstops.
	 */
	public static boolean isDirectWriteTo(Instruction instr, long offset) {
		// a fixed-address write is a ram-space output varnode in the p-code (indexed and
		// indirect forms are computed STOREs, so they are deliberately not writers here)
		for (Address a : PcodeShapes.memoryWrites(instr)) {
			if (a.getOffset() == offset) {
				return true;
			}
		}
		return false;
	}

	/**
	 * The constant a plain {@code STA/STX/STY} stores, when the store's own straight-line run
	 * (backed up to its head, walked forward as a constant tracker) pins the stored register;
	 * null otherwise (including when the store is not one of those three).
	 */
	public static Integer storedConstant(Program program, Instruction store, TaskMonitor monitor)
			throws CancelledException {
		Character stored = MosOperands.storeRegister(store);
		Reg reg = stored == null ? null : switch (stored) {
			case 'A' -> Reg.A;
			case 'X' -> Reg.X;
			case 'Y' -> Reg.Y;
			default -> null;
		};
		if (reg == null || classifyMode(store) != Mode.DIRECT) {
			return null;
		}
		Listing listing = program.getListing();
		Address pc = headOfRun(program, listing, store.getMinAddress(), monitor);
		WalkState st = new WalkState();
		for (int i = 0; i <= BACKWARD_STEP_CAP + 1; i++) {
			Instruction instr = listing.getInstructionAt(pc);
			if (instr == null) {
				return null;
			}
			if (instr.getMinAddress().equals(store.getMinAddress())) {
				return switch (reg) {
					case A -> st.a;
					case X -> st.x;
					case Y -> st.y;
				};
			}
			FlowType ft = instr.getFlowType();
			if (ft.isJump() || ft.isCall() || ft.isTerminal() || ft.isConditional()) {
				return null;
			}
			applyInstruction(program, instr, st);
			pc = instr.getFallThrough();
			if (pc == null) {
				return null;
			}
		}
		return null;
	}

	/**
	 * Walks forward from {@code start} as a static constant tracker (inline {@code JSR}s followed,
	 * unconditional {@code JMP}s followed, no conditional branch) until control reaches
	 * {@code goal}, and returns the registers there; null if the path does not provably reach
	 * it. The same walker as {@link #resolveTargets}', aimed at an address rather than a jump.
	 */
	public static Regs walkToAddress(Program program, Address start, Address goal, TaskMonitor monitor)
			throws CancelledException {
		Listing listing = program.getListing();
		WalkState st = new WalkState();
		Deque<Address> callStack = new ArrayDeque<>();
		Address pc = start;
		for (int steps = 0; steps < FORWARD_BUDGET; steps++) {
			monitor.checkCancelled();
			if (pc.equals(goal)) {
				return new Regs(st.a, st.x, st.y);
			}
			Instruction instr = listing.getInstructionAt(pc);
			if (instr == null) {
				instr = hiddenInstructionAt(program, pc);
			}
			if (instr == null) {
				return null;
			}
			if (st.mayHaveSwitched && !bankInvariant(program, instr)) {
				return null;
			}
			FlowType ft = instr.getFlowType();
			if (isDirectJump(instr)) {
				pc = singleFlowTarget(instr);
				if (pc == null) {
					return null;
				}
				continue;
			}
			if (ft.isConditional() || ft.isComputed()) {
				return null;
			}
			if (MosOperands.isJsr(instr)) {
				Address target = singleFlowTarget(instr);
				Address ret = instr.getFallThrough();
				if (target == null || ret == null || callStack.size() >= MAX_CALL_DEPTH) {
					return null;
				}
				callStack.push(ret);
				pc = target;
				continue;
			}
			if (MosOperands.isRtsOrRti(instr)) {
				if (callStack.isEmpty()) {
					return null;
				}
				pc = callStack.pop();
				continue;
			}
			if (ft.isJump()) {
				Address target = singleFlowTarget(instr);
				if (target == null) {
					return null;
				}
				pc = target;
				continue;
			}
			if (ft.isTerminal() || ft.isCall()) {
				return null;
			}
			applyInstruction(program, instr, st);
			pc = instr.getFallThrough();
			if (pc == null) {
				return null;
			}
		}
		return null;
	}

	/**
	 * Whether {@code instr} is a plain {@code JMP abs}, by opcode byte. Needed because the flow
	 * type is NOT a reliable signal: once Ghidra decides a {@code JMP} is a tail call (wizwarr's
	 * {@code bc0a JMP ff69}) it carries a CALL_RETURN override, so {@code getFlowType()} says
	 * call-terminator, not jump.
	 */
	public static boolean isDirectJump(Instruction instr) {
		return opcodeByte(instr) == 0x4c;
	}

	/**
	 * The instruction the CPU executes at {@code pc} when the listing has none there, decoded from
	 * the bytes alone (never written to the listing): either {@code pc} is inside another
	 * instruction (the skip idiom's hidden entry -- wizwarr's {@code bc08}, the {@code LDA #3}
	 * inside {@code bc07 BIT $03a9}) or its bytes are simply not disassembled yet (the
	 * {@code BIT} that {@code bc02}'s {@code LDA #1} falls into, which Ghidra cannot create
	 * because {@code bc05} is an instruction start). Null where the bytes are defined data.
	 */
	private static Instruction hiddenInstructionAt(Program program, Address pc) {
		Listing listing = program.getListing();
		if (listing.getDefinedDataContaining(pc) != null) {
			return null;
		}
		try {
			return new ghidra.app.util.PseudoDisassembler(program).disassemble(pc);
		}
		catch (Exception e) {
			return null;
		}
	}

	/** Package-visible {@link #headOfRun}. */
	public static Address runHead(Program program, Address addr, TaskMonitor monitor)
			throws CancelledException {
		return headOfRun(program, program.getListing(), addr, monitor);
	}

	private static Address singleFlowTarget(Instruction instr) {
		Address[] flows = instr.getFlows();
		return flows.length == 1 ? flows[0] : null;
	}

	// ---------------------------------------------------------------------
	// Instruction semantics.
	// ---------------------------------------------------------------------

	private static void applyInstruction(Program program, Instruction instr, WalkState st) {
		switch (plainLoad(instr)) {
			case 'A':
				st.a = loadValue(instr, st);
				return;
			case 'X':
				st.x = loadValue(instr, st);
				return;
			case 'Y':
				st.y = loadValue(instr, st);
				return;
			default:
				break;
		}
		Character stored = MosOperands.storeRegister(instr);
		if (stored != null) {
			switch (stored) {
				case 'A':
					applyStore(program, instr, st, Reg.A);
					return;
				case 'X':
					applyStore(program, instr, st, Reg.X);
					return;
				case 'Y':
					applyStore(program, instr, st, Reg.Y);
					return;
				default:
					break;
			}
		}
		if (isTransfer(instr, 'X', 'A')) {
			st.x = st.a;
			return;
		}
		if (isTransfer(instr, 'Y', 'A')) {
			st.y = st.a;
			return;
		}
		if (isTransfer(instr, 'A', 'X')) {
			st.a = st.x;
			return;
		}
		if (isTransfer(instr, 'A', 'Y')) {
			st.a = st.y;
			return;
		}
		if (MosOperands.incrementsBy(instr, 'X', 1)) {
			st.x = step(st.x, 1);
			return;
		}
		if (MosOperands.incrementsBy(instr, 'X', -1)) {
			st.x = step(st.x, -1);
			return;
		}
		if (MosOperands.incrementsBy(instr, 'Y', 1)) {
			st.y = step(st.y, 1);
			return;
		}
		if (MosOperands.incrementsBy(instr, 'Y', -1)) {
			st.y = step(st.y, -1);
			return;
		}
		if (classifyMode(instr) == Mode.ACCUMULATOR) {
			if (MosOperands.isAslAccumulator(instr)) {
				st.a = st.a == null ? null : ((st.a << 1) & 0xff);
			}
			else {
				st.a = st.a == null ? null : ((st.a >> 1) & 0xff);
			}
			return;
		}
		int logic = bitOp(instr);
		if (logic >= 0) {
			st.a = applyLogic(instr, st, logic);
			return;
		}
		// Everything else (ROL/ROR, memory-operand ASL/LSR, NOP, flag-only ops, TXS/TSX,
		// PHA/PHP/PLA/PLP, CMP/BIT/ADC/SBC, illegal opcodes, ...): conservatively, via p-code.
		applyGeneric(program, instr, st);
	}

	/** The register {@code instr} loads (and writes no other of A/X/Y), or 0. */
	private static char plainLoad(Instruction instr) {
		char r = MosOperands.loadedRegister(instr);
		if (r == 0) {
			return 0;
		}
		for (char c : new char[] { 'A', 'X', 'Y' }) {
			if (c != r && MosOperands.modifiesRegister(instr, c)) {
				return 0; // an undocumented LAX-style load that also writes another register
			}
		}
		return r;
	}

	private static boolean isStoreOf(Instruction instr, char reg) {
		Character c = MosOperands.storeRegister(instr);
		return c != null && c == reg;
	}

	/** Whether {@code instr} is a plain copy {@code dst := src} that writes no other of A/X/Y. */
	private static boolean isTransfer(Instruction instr, char dst, char src) {
		Character from = MosOperands.transferSource(instr, dst);
		return from != null && from == src;
	}

	/** 0 = AND, 1 = ORA, 2 = EOR on the accumulator, else -1. */
	private static int bitOp(Instruction instr) {
		int op = PcodeShapes.bitOpOn(instr,
			CpuRegs.of(instr.getProgram().getLanguage()).acc());
		return op == PcodeOp.INT_AND ? 0 : op == PcodeOp.INT_OR ? 1 : op == PcodeOp.INT_XOR ? 2 : -1;
	}

	private static Integer step(Integer v, int delta) {
		return v == null ? null : ((v + delta) & 0xff);
	}

	/**
	 * The addressing mode of an instruction's memory/immediate operand, classified from the raw
	 * opcode byte -- not {@link Instruction#getOpObjects}. The 6502 sleigh's runtime object type
	 * for operand 0 is not a reliable mode signal on its own: a NON-indexed direct load/store
	 * (e.g. {@code STA $17}) renders as a plain {@link Address}, while an IMMEDIATE value
	 * ({@code LDA #$08}), an indirect jump's pointer ({@code JMP ($0017)}), and an indexed
	 * operand's base ({@code STA $9600,Y}) all render as a bare
	 * {@link ghidra.program.model.scalar.Scalar} -- the same Java type for three semantically
	 * different things. Classifying by the instruction's own opcode byte, exactly as {@code
	 * MosConstantReferenceAnalyzer.classify} does for the same underlying reason, sidesteps that
	 * ambiguity entirely.
	 */
	private enum Mode {
		IMMEDIATE, DIRECT, INDEXED_X, INDEXED_Y, ACCUMULATOR, OTHER
	}

	private static int opcodeByte(Instruction instr) {
		try {
			return instr.getByte(0) & 0xff;
		}
		catch (MemoryAccessException e) {
			return -1;
		}
	}

	/** Classifies the small, fixed set of opcodes this class models precisely; every opcode not
	 *  listed here (including every (zp,X)/(zp),Y indirect form) is {@link Mode#OTHER}. */
	private static Mode classifyMode(Instruction instr) {
		int opcode = opcodeByte(instr);
		if (opcode < 0 || CpuRegs.of(instr.getProgram().getLanguage()).psw() != null) {
			return Mode.OTHER; // (the SPC700 opcode map is a different one)
		}
		// WHICH operation is read off the p-code; the addressing mode is the opcode column (R1)
		switch (plainLoad(instr)) {
			case 'A':
				return switch (opcode) {
					case 0xa9 -> Mode.IMMEDIATE;
					case 0xa5, 0xad -> Mode.DIRECT;
					case 0xb5, 0xbd -> Mode.INDEXED_X;
					case 0xb9 -> Mode.INDEXED_Y;
					default -> Mode.OTHER;
				};
			case 'X':
				return switch (opcode) {
					case 0xa2 -> Mode.IMMEDIATE;
					case 0xa6, 0xae -> Mode.DIRECT;
					case 0xb6, 0xbe -> Mode.INDEXED_Y;
					default -> Mode.OTHER;
				};
			case 'Y':
				return switch (opcode) {
					case 0xa0 -> Mode.IMMEDIATE;
					case 0xa4, 0xac -> Mode.DIRECT;
					case 0xb4, 0xbc -> Mode.INDEXED_X;
					default -> Mode.OTHER;
				};
			default:
				break;
		}
		Character stored = MosOperands.storeRegister(instr);
		if (stored != null) {
			switch (stored) {
				case 'A':
					return switch (opcode) {
						case 0x85, 0x8d -> Mode.DIRECT;
						case 0x95, 0x9d -> Mode.INDEXED_X;
						case 0x99 -> Mode.INDEXED_Y;
						default -> Mode.OTHER;
					};
				case 'X':
					return switch (opcode) {
						case 0x86, 0x8e -> Mode.DIRECT;
						case 0x96 -> Mode.INDEXED_Y;
						default -> Mode.OTHER;
					};
				case 'Y':
					return switch (opcode) {
						case 0x84, 0x8c -> Mode.DIRECT;
						case 0x94 -> Mode.INDEXED_X;
						default -> Mode.OTHER;
					};
				default:
					break;
			}
		}
		switch (bitOp(instr)) {
			case 0: // AND; indexed forms are not modeled precisely (imm/zp/abs only)
				return switch (opcode) {
					case 0x29 -> Mode.IMMEDIATE;
					case 0x25, 0x2d -> Mode.DIRECT;
					default -> Mode.OTHER;
				};
			case 1: // ORA
				return switch (opcode) {
					case 0x09 -> Mode.IMMEDIATE;
					case 0x05, 0x0d -> Mode.DIRECT;
					default -> Mode.OTHER;
				};
			case 2: // EOR
				return switch (opcode) {
					case 0x49 -> Mode.IMMEDIATE;
					case 0x45, 0x4d -> Mode.DIRECT;
					default -> Mode.OTHER;
				};
			default:
				break;
		}
		if (MosOperands.isAslAccumulator(instr) || MosOperands.isLsrAccumulator(instr)) {
			return Mode.ACCUMULATOR;
		}
		return Mode.OTHER;
	}

	/** The raw 16-bit-or-8-bit address operand a {@link Mode#DIRECT}, {@link Mode#INDEXED_X},
	 *  {@link Mode#INDEXED_Y} instruction (or an indirect {@code JMP}) encodes -- a zero-page
	 *  byte for a 2-byte instruction, an absolute little-endian word for a 3-byte one -- read
	 *  straight from the instruction's own bytes, in its own address space. Returns null if the
	 *  bytes cannot be read or the instruction is neither 2 nor 3 bytes long. */
	private static Address directAddress(Instruction instr) {
		try {
			int len = instr.getLength();
			AddressSpace space = instr.getMinAddress().getAddressSpace();
			if (len == 2) {
				return space.getAddress(instr.getByte(1) & 0xff);
			}
			if (len == 3) {
				int lo = instr.getByte(1) & 0xff;
				int hi = instr.getByte(2) & 0xff;
				return space.getAddress((hi << 8) | lo);
			}
		}
		catch (MemoryAccessException e) {
			// fall through
		}
		return null;
	}

	/** The immediate value an {@link Mode#IMMEDIATE} instruction encodes, or null if unreadable. */
	private static Integer immediateValue(Instruction instr) {
		try {
			return instr.getByte(1) & 0xff;
		}
		catch (MemoryAccessException e) {
			return null;
		}
	}

	/** {@link #directAddress}'s base, offset by a known index register, with 16-bit wrap. Returns
	 *  null if the index is unknown or the base is unreadable. */
	private static Address indexedAddress(Instruction instr, Integer index) {
		if (index == null) {
			return null;
		}
		Address base = directAddress(instr);
		if (base == null) {
			return null;
		}
		AddressSpace space = base.getAddressSpace();
		long mask = space.getMaxAddress().getOffset();
		long offset = (base.getOffset() + index) & mask;
		return space.getAddress(offset);
	}

	private static Integer loadValue(Instruction instr, WalkState st) {
		return switch (classifyMode(instr)) {
			case IMMEDIATE -> immediateValue(instr);
			case DIRECT -> {
				Address a = directAddress(instr);
				yield a == null ? null : st.ram.get(a);
			}
			default -> null; // indexed, or any other shape -- unknown
		};
	}

	/** {@code op}: 0 = AND, 1 = ORA, 2 = EOR. Immediate or direct (zp/abs) operand only. */
	private static Integer applyLogic(Instruction instr, WalkState st, int op) {
		Integer operand = switch (classifyMode(instr)) {
			case IMMEDIATE -> immediateValue(instr);
			case DIRECT -> {
				Address a = directAddress(instr);
				yield a == null ? null : st.ram.get(a);
			}
			default -> null;
		};
		Integer a = st.a;
		if (a == null || operand == null) {
			return null;
		}
		int result = switch (op) {
			case 0 -> a & operand;
			case 1 -> a | operand;
			default -> a ^ operand;
		};
		return result & 0xff;
	}

	private static void applyStore(Program program, Instruction instr, WalkState st, Reg reg) {
		Integer value = switch (reg) {
			case A -> st.a;
			case X -> st.x;
			case Y -> st.y;
		};
		Address addr = switch (classifyMode(instr)) {
			case DIRECT -> directAddress(instr);
			case INDEXED_X -> indexedAddress(instr, st.x);
			case INDEXED_Y -> indexedAddress(instr, st.y);
			default -> null; // (zp,X)/(zp),Y or unreadable -- not modeled; conservative below
		};
		if (addr == null) {
			st.ram.clear(); // unknown index, unresolvable, or an unmodeled shape -- clobbers anything
			st.mayHaveSwitched = true; // ...including, possibly, a mapper register
			return;
		}
		if (!isWritable(program, addr)) {
			// ROM, a mapper register, or unmapped: no RAM effect, but possibly a bank switch.
			st.mayHaveSwitched = true;
			return;
		}
		if (value == null) {
			st.ram.remove(addr);
		}
		else {
			st.ram.put(addr, value & 0xff);
		}
	}

	/**
	 * Whether every byte of {@code instr} is identical in its own block and in every overlay
	 * block covering the same offsets of the same base space -- i.e. whichever bank is mapped
	 * there, this is the instruction that executes. Refuses on any uninitialized or unreadable
	 * copy (a bank slot the image does not fill is unknown, not equal). Mirrors
	 * {@code MemoryLatchBankSwitchStrategy.contentInvariantByte} (grm-e7v), per instruction.
	 */
	private static boolean bankInvariant(Program program, Instruction instr) {
		Memory memory = program.getMemory();
		Address min = instr.getMinAddress();
		AddressSpace physical = min.getAddressSpace().getPhysicalSpace();
		byte[] bytes;
		try {
			bytes = instr.getBytes();
		}
		catch (MemoryAccessException e) {
			return false;
		}
		for (MemoryBlock b : memory.getBlocks()) {
			AddressSpace bs = b.getStart().getAddressSpace();
			if (bs.equals(min.getAddressSpace()) || !bs.getPhysicalSpace().equals(physical)) {
				continue; // the instruction's own copy, or a different base space entirely
			}
			long lo = b.getStart().getOffset();
			long hi = b.getEnd().getOffset();
			long first = min.getOffset();
			long last = first + bytes.length - 1;
			if (last < lo || first > hi) {
				continue;
			}
			if (!b.isInitialized() || first < lo || last > hi) {
				return false;
			}
			for (int i = 0; i < bytes.length; i++) {
				try {
					if (memory.getByte(bs.getAddress(first + i)) != bytes[i]) {
						return false;
					}
				}
				catch (MemoryAccessException | RuntimeException e) {
					return false;
				}
			}
		}
		return true;
	}

	private static boolean isWritable(Program program, Address addr) {
		MemoryBlock block = program.getMemory().getBlock(addr);
		return block != null && block.isWrite();
	}

	/**
	 * Conservative fallback for any instruction not precisely modeled above: any register (of
	 * A/X/Y) the instruction's p-code writes becomes unknown; a p-code {@code STORE} kills the
	 * exact tracked address when its address is a plain constant, else clears the whole map
	 * (mirrors an indexed store with an unknown index). If the instruction's p-code cannot be
	 * obtained at all, conservatively clears everything.
	 */
	private static void applyGeneric(Program program, Instruction instr, WalkState st) {
		PcodeOp[] ops;
		try {
			ops = instr.getPcode();
		}
		catch (RuntimeException e) {
			ops = null;
		}
		if (ops == null) {
			st.mayHaveSwitched = true;
			st.a = null;
			st.x = null;
			st.y = null;
			st.ram.clear();
			return;
		}
		for (PcodeOp op : ops) {
			Varnode out = op.getOutput();
			if (out != null) {
				Register r = safeGetRegister(program, out);
				if (r != null) {
					switch (r.getName().toUpperCase(Locale.ROOT)) {
						case "A":
							st.a = null;
							break;
						case "X":
							st.x = null;
							break;
						case "Y":
							st.y = null;
							break;
						default:
							break; // flags or anything else -- not tracked
					}
				}
			}
			if (op.getOpcode() == PcodeOp.STORE) {
				Address constAddr = constantStoreAddress(program, op.getInput(1));
				if (constAddr != null) {
					st.ram.remove(constAddr);
					if (!isWritable(program, constAddr)) {
						st.mayHaveSwitched = true;
					}
				}
				else {
					st.ram.clear();
					st.mayHaveSwitched = true; // an unknown address may be a mapper register
				}
			}
		}
	}

	private static Address constantStoreAddress(Program program, Varnode addrVn) {
		if (addrVn.isAddress()) {
			return addrVn.getAddress();
		}
		if (addrVn.isConstant()) {
			AddressFactory factory = program.getAddressFactory();
			AddressSpace defaultSpace = factory.getDefaultAddressSpace();
			try {
				return defaultSpace.getAddress(addrVn.getOffset());
			}
			catch (RuntimeException e) {
				return null;
			}
		}
		return null; // register/unique -- a computed address this fallback does not resolve
	}

	private static Register safeGetRegister(Program program, Varnode vn) {
		try {
			return program.getRegister(vn);
		}
		catch (RuntimeException e) {
			return null;
		}
	}
}
