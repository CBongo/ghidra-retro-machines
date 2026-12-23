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
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.IntUnaryOperator;

import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressIterator;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.Symbol;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

import retromachines.support.AnalyzerCommentRecord;
import retromachines.support.AnalyzerGates;
import retromachines.support.AnalyzerLog;
import retromachines.flow.FlowEdges;
import retromachines.dataflow.PartialInterpreter6502;
/**
 * Resolves a {@code JMP (P)} whose pointer {@code P} is filled by a CALLEE from ROM data selected
 * by constant register arguments (bead grm-gipk.42.2).
 *
 * <p><b>The shape</b>: metroid's sound engine (and kicarus's, the same code) dispatches a sound
 * slot like this, one entry per slot, many entries sharing the tail:
 * <pre>
 *   b31b: LDA $0680 / LDX #$89 / BNE b337       ; ... consts 89 8e 93 98 9d a2 a7 ac b6 ...
 *   b337: JSR $b4bd
 *   b33a: JMP ($00e2)
 *   b4bd: STA $064d / STX $e4 / LDY #$b2 / STY $e5      ; $e4/$e5 = $b200|X: a 5-byte record
 *         copy record[0..3] to $e0..$e3 ; find the first set bit of $064d (unknown RAM) ;
 *         if found, $e2/$e3 = the word at ($e0)+2*bit ; RTS
 * </pre>
 * The record's word 0 points to an 8-entry handler table and word 1 is the DEFAULT handler, left
 * in {@code $e2/$e3} when no flag bit is set. So the jump's targets, over every constant {@code X}
 * reaching the {@code JSR}, are the default plus the table's entries. No pattern of "table load
 * then store into P" exists anywhere: the load is inside the callee, behind a loop over RAM-driven
 * flags and a pointer into a 5-byte record.
 *
 * <p><b>The method</b> is generic: run the code. From every instruction of a bounded backward
 * walk over the reverse control-flow graph of the jump (so every {@code LDX #c / BNE} entry that
 * reaches the shared tail is a start, including entries only reached through a branch this code
 * cannot see taken), {@link PartialInterpreter6502} executes forward with every register and RAM
 * cell unknown (the most general state, so a start never invents a value), ROM concrete, forking on branches it cannot decide,
 * until it reaches the {@code JMP (P)}; the words it finds in {@code P}/{@code P+1} on every path
 * that has them known are the targets. A path that cannot be modelled contributes nothing; a run
 * that exceeds a cap declines the site. Running the code also proves the code between the setter
 * and the jump (kicarus's {@code JSR $ac0d / JSR $ac1d}) leaves {@code P} alone: a store that
 * could reach {@code P} makes it unknown.
 *
 * <p>Only a site whose backward neighbourhood contains a {@code JSR} is run: without a call, the
 * pointer is written in straight-line code ({@link IndirectJumpConstantPointerAnalyzer}) or
 * loaded from a table ({@link SplitDispatchTableAnalyzer}); a site either already resolved
 * (carries a computed reference, or a declared switch) is left alone.
 *
 * <p><b>What is added</b>, as for those two analyzers: a {@link RefType#COMPUTED_CALL} reference
 * from the {@code JMP (P)} to each distinct plausible target in the jump's own block (CALL because
 * the handler returns to the jump's caller, and it is what makes each handler a function; the
 * same choice and placement as the others), disassembly, a scheduled function, and an EOL comment.
 * A word outside the block the jump runs from is dropped: only that block's bytes are known to be
 * mapped (the SplitDispatch rule).
 *
 * <p><b>Later arrivals</b>: code can be disassembled after a site was resolved (kicarus's six
 * stubs into one {@code JMP ($00eb)} arrive in an order the analyzer does not control). When
 * newly added instructions fall in a resolved site's backward walk, the run is repeated over the
 * larger start set and the targets not yet referenced are added; nothing already added is
 * removed, so the under-approximation contract holds (every target still comes from a run).
 *
 * <p><b>Priority</b>: {@code CODE_ANALYSIS.after().after()}, after {@link
 * SplitDispatchTableAnalyzer} (which also skips a jump that already carries a computed
 * reference, so the order only matters for the sites each owns, never both).
 */
public class CalleeFilledJumpPointerAnalyzer extends AbstractAnalyzer {

	private static final String NAME = "Retro Callee-Filled Jump Pointer";
	private static final String DESCRIPTION =
		"Resolves a JMP (P) whose pointer a called routine fills from ROM data selected by " +
			"constant register arguments, by running the code with unknown RAM (grm-gipk.42.2).";

	/** Start of this analyzer's EOL comment on a site it resolved; also the revisit marker. */
	private static final String OWN_PREFIX = "callee-filled pointer";

	/** How many instructions back the reverse walk goes from the jump before a node is a start. */
	static final int BACK_DEPTH = 10;

	/** Most instructions one reverse walk visits; over it the site is declined. */
	static final int MAX_VISITED = 160;

	public CalleeFilledJumpPointerAnalyzer() {
		super(NAME, DESCRIPTION, AnalyzerType.INSTRUCTION_ANALYZER);
		setPriority(AnalysisPriority.CODE_ANALYSIS.after().after());
		setDefaultEnablement(true);
		setSupportsOneTimeAnalysis();
	}

	@Override
	public boolean canAnalyze(Program program) {
		return AnalyzerGates.is6502OrSpc700(program);
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
			throws CancelledException {
		Listing listing = program.getListing();
		int resolvedSites = 0;
		int resolvedTargets = 0;
		InstructionIterator it = listing.getInstructions(set, true);
		while (it.hasNext()) {
			monitor.checkCancelled();
			Instruction site = it.next();
			if (!IndirectJumpConstantPointer.isIndirectJumpSite(site) ||
				hasComputedReference(site) || isDeclaredSwitch(site)) {
				continue;
			}
			Set<Address> targets = resolve(program, site);
			if (targets.isEmpty()) {
				continue;
			}
			resolvedSites++;
			for (Address target : targets) {
				IndirectJumpConstantPointerAnalyzer.applyTarget(program, listing, site, target,
					monitor);
				resolvedTargets++;
			}
			AnalyzerCommentRecord.append(program, site.getMinAddress(), CommentType.EOL,
				"callee-filled pointer: " + targets.size() + " target(s) of " +
					IndirectJumpConstantPointer.pointerCell(site) + " (grm-gipk.42.2)",
				"callee-filled pointer");
		}
		int extended = extendResolvedSites(program, set, monitor);
		if (resolvedSites > 0) {
			AnalyzerLog.info(this, "resolved " + resolvedTargets + " target(s) at " +
				resolvedSites + " callee-filled indirect jump site(s)");
		}
		if (extended > 0) {
			AnalyzerLog.info(this, "added " + extended + " target(s) to previously resolved " +
				"callee-filled indirect jump site(s) reached by newly added code");
		}
		return true;
	}

	/**
	 * Re-resolves the sites THIS analyzer resolved earlier (their EOL comment carries
	 * {@link #OWN_PREFIX}) when {@code set} holds an instruction their backward walk now visits.
	 * A stub that reaches the shared tail (kicarus's {@code a210}) can be disassembled after the
	 * jump was first resolved from the stubs known then, and nothing else would ever look at the
	 * site again: {@code added} skips a jump that carries a computed reference. Only targets the
	 * site does not already reference are added, so an earlier answer is never lost, and a rerun
	 * that is declined or finds nothing leaves the site as it was. A site whose computed
	 * references came from another analyzer carries no such comment and is not touched.
	 *
	 * @return the number of references added
	 */
	private int extendResolvedSites(Program program, AddressSetView set, TaskMonitor monitor)
			throws CancelledException {
		Listing listing = program.getListing();
		List<Address> prior = new ArrayList<>();
		AddressIterator ci = listing.getCommentAddressIterator(CommentType.EOL, program.getMemory(),
			true);
		while (ci.hasNext()) {
			monitor.checkCancelled();
			Address a = ci.next();
			String eol = listing.getComment(CommentType.EOL, a);
			if (eol != null && eol.contains(OWN_PREFIX)) {
				prior.add(a);
			}
		}
		int added = 0;
		for (Address a : prior) {
			Instruction site = listing.getInstructionAt(a);
			if (site == null || !IndirectJumpConstantPointer.isIndirectJumpSite(site) ||
				!hasComputedReference(site)) {
				continue;
			}
			List<Integer> starts = backwardStarts(listing, site);
			if (starts == null || !anyIn(site.getMinAddress().getAddressSpace(), starts, set)) {
				continue;
			}
			Set<Address> have = new HashSet<>();
			for (Reference ref : site.getReferencesFrom()) {
				if (ref.getReferenceType().isComputed()) {
					have.add(ref.getToAddress());
				}
			}
			Set<Address> targets = resolve(program, site);
			int fresh = 0;
			for (Address target : targets) {
				if (!have.contains(target)) {
					IndirectJumpConstantPointerAnalyzer.applyTarget(program, listing, site, target,
						monitor);
					fresh++;
				}
			}
			if (fresh > 0) {
				added += fresh;
				AnalyzerCommentRecord.replaceOwn(program, a, CommentType.EOL,
					"callee-filled pointer: " + (have.size() + fresh) + " target(s) of " +
						IndirectJumpConstantPointer.pointerCell(site) + " (grm-gipk.42.2)",
					OWN_PREFIX);
			}
		}
		return added;
	}

	private static boolean anyIn(AddressSpace space, List<Integer> starts, AddressSetView set) {
		for (int start : starts) {
			if (set.contains(space.getAddress(start))) {
				return true;
			}
		}
		return false;
	}

	/** The targets {@code site}'s pointer can hold when it executes, plausible code in the jump's
	 *  own block, or empty (nothing proven, no call nearby, or a cap exceeded). */
	static Set<Address> resolve(Program program, Instruction site) {
		Set<Address> targets = new LinkedHashSet<>();
		long cell = IndirectJumpConstantPointer.pointerCell(site).getOffset();
		if (cell >= 0x8000) {
			return targets;
		}
		List<Integer> starts = backwardStarts(program.getListing(), site);
		if (starts == null || starts.isEmpty()) {
			return targets;
		}
		AddressSpace space = site.getMinAddress().getAddressSpace();
		Memory memory = program.getMemory();
		MemoryBlock home = memory.getBlock(site.getMinAddress());
		if (home == null) {
			return targets;
		}
		PartialInterpreter6502.Outcome out = PartialInterpreter6502.run(
			romOf(program, space, home), starts, (int) site.getMinAddress().getOffset(),
			(int) cell);
		if (out.declined()) {
			AnalyzerLog.info("CalleeFilledJumpPointerAnalyzer", "analysis",
				"declined JMP at " + site.getMinAddress() + ": a run cap was exceeded");
			return targets;
		}
		for (int word : out.words()) {
			Address target = space.getAddress(word);
			if (home.equals(memory.getBlock(target)) &&
				InlineJumpTableDispatch.plausibleTarget(program, target)) {
				targets.add(target);
			}
		}
		return targets;
	}

	/** The stable ROM byte at a 16-bit address, or -1: the site's own block (whose bytes are the
	 *  ones mapped while it runs), or an initialized non-volatile non-writable block in the
	 *  default space that no bank overlays. */
	public static IntUnaryOperator romOf(Program program, AddressSpace home, MemoryBlock homeBlock) {
		Memory memory = program.getMemory();
		AddressSpace dflt = program.getAddressFactory().getDefaultAddressSpace();
		return addr -> {
			int a = addr & 0xffff;
			try {
				MemoryBlock b = memory.getBlock(home.getAddress(a));
				if (b != null) {
					return stable(b) && b.equals(homeBlock)
							? memory.getByte(home.getAddress(a)) & 0xff
							: -1;
				}
				Address d = dflt.getAddress(a);
				b = memory.getBlock(d);
				if (b != null && stable(b) && !SplitDispatchTableAnalyzer.isBanked(program, b)) {
					return memory.getByte(d) & 0xff;
				}
			}
			catch (MemoryAccessException e) {
				return -1;
			}
			return -1;
		};
	}

	private static boolean stable(MemoryBlock b) {
		return b.isInitialized() && !b.isVolatile() && !b.isWrite();
	}

	/**
	 * The addresses (16-bit offsets) to start a run from: every instruction of a backward walk
	 * from {@code site}, {@link #BACK_DEPTH} deep, over fall-through and (non-call, non-computed)
	 * flow edges in the site's own space, the site excluded. Null when more than
	 * {@link #MAX_VISITED} instructions are visited, or the walk met no {@code JSR} (see the class
	 * javadoc), so there is no callee to run.
	 */
	static List<Integer> backwardStarts(Listing listing, Instruction site) {
		Program program = site.getProgram();
		AddressSpace space = site.getMinAddress().getAddressSpace();
		Map<Address, Integer> depth = new HashMap<>();
		ArrayDeque<Instruction> queue = new ArrayDeque<>();
		List<Integer> starts = new ArrayList<>();
		boolean sawCall = false;
		depth.put(site.getMinAddress(), 0);
		queue.add(site);
		while (!queue.isEmpty()) {
			Instruction cur = queue.poll();
			int d = depth.get(cur.getMinAddress());
			if (depth.size() > MAX_VISITED) {
				return null;
			}
			if (cur.getFlowType().isCall()) {
				sawCall = true;
			}
			Map<Address, Instruction> preds = new HashMap<>();
			Instruction ft = FlowEdges.fallThroughPredecessor(listing, cur);
			if (ft != null) {
				preds.put(ft.getMinAddress(), ft);
			}
			for (Reference ref : program.getReferenceManager()
					.getReferencesTo(cur.getMinAddress())) {
				RefType t = ref.getReferenceType();
				if (t.isFlow() && !t.isCall() && !t.isComputed() && !t.isFallthrough()) {
					Instruction from = listing.getInstructionAt(ref.getFromAddress());
					if (from != null && from.getMinAddress().getAddressSpace().equals(space)) {
						preds.put(from.getMinAddress(), from);
					}
				}
			}
			if (d > 0) {
				starts.add((int) cur.getMinAddress().getOffset());
			}
			if (d < BACK_DEPTH) {
				for (Instruction p : preds.values()) {
					if (depth.putIfAbsent(p.getMinAddress(), d + 1) == null) {
						queue.add(p);
					}
				}
			}
		}
		if (!sawCall) {
			return null;
		}
		return starts;
	}

	private static boolean hasComputedReference(Instruction instr) {
		for (Reference ref : instr.getReferencesFrom()) {
			if (ref.getReferenceType().isComputed()) {
				return true;
			}
		}
		return false;
	}

	/** Whether a {@code switch} label sits on {@code instr} (a declared switch has an owner). */
	private static boolean isDeclaredSwitch(Instruction instr) {
		for (Symbol sym : instr.getProgram().getSymbolTable().getSymbols(instr.getMinAddress())) {
			if ("switch".equals(sym.getName())) {
				return true;
			}
		}
		return false;
	}
}
