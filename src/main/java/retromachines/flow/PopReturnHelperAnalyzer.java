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
package retromachines.flow;

import java.math.BigInteger;
import java.util.ArrayDeque;
import java.util.Arrays;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.app.plugin.core.clear.ClearFlowAndRepairCmd;
import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressOutOfBoundsException;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.data.ArrayDataType;
import ghidra.program.model.data.ByteDataType;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataUtilities;
import ghidra.program.model.data.DataUtilities.ClearDataMode;
import ghidra.program.model.data.WordDataType;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.ContextChangeException;
import ghidra.program.model.listing.FlowOverride;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.program.model.util.CodeUnitInsertionException;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

import retromachines.support.AnalyzerGates;
import retromachines.support.AnalyzerLog;
import retromachines.support.FunctionCreator;
import retromachines.w65816.W65816ReturnProof;
import retromachines.w65816.W65816WidthEffects;
/**
 * Fixes the fall-through after each {@code JSR} to a 6502 subroutine that does not return to
 * {@code JSR+3}, as measured by {@link PopReturnHelper} (grm-ed6h, grm-0fzb, grm-tysk), WITHOUT
 * ever marking the subroutine no-return:
 * <ul>
 * <li>a subroutine that discards its caller's return address (unwind level 1+: pop-return
 * helper, inline-table JumpEngine, far-call trampoline) -- each {@code JSR} gets a
 * {@link FlowOverride#CALL_RETURN} override and the code decoded at its old fall-through is
 * cleared (unless something else flows into it);</li>
 * <li>a subroutine that reads n INLINE argument bytes and returns past them (level 0, skip n:
 * db3 {@code db4c}, drmario {@code b6c2}) -- each {@code JSR}'s fall-through is overridden to
 * {@code JSR+3+n} ({@link Instruction#setFallThrough}), the false decode over the inline bytes is
 * cleared, the bytes become data, and the code at the resume address is disassembled.</li>
 * </ul>
 *
 * <p><b>Why not no-return.</b> Ghidra's function-level no-return flag says "never comes back to
 * anyone", but these helpers come back to the caller's caller, or to the caller past its inline
 * bytes. The flag propagates: a far-call stub or a dispatch routine that starts with
 * {@code JSR helper} becomes a THUNK of the helper, a thunk shares the helper's flag, and every
 * caller of the stub loses its fall-through (zelda, smb2, tmnt, dbz2; dbz2 {@code ca9a} then
 * crashed the decompiler, grm-hf5h.13). Stock "calls only non-returning functions" does the same
 * to a routine that ends in such a call (Metroid {@code d4cb}).
 *
 * <p><b>Priority: before stock.</b> {@link AnalysisPriority#DISASSEMBLY}{@code .after()}, one
 * step ahead of stock {@code FindNoReturnFunctionsAnalyzer}. Stock counts evidence only at calls
 * that still fall through into something odd, so once every {@code JSR} to a helper is fixed it
 * has nothing to count and never flags the helper. Clearing stock's flag AFTER it ran instead fed
 * it the same evidence on the next pass, and an earlier attempt oscillated 583 times
 * (grm-hf5h.12).
 *
 * <p><b>Undoing a flag already set</b> (stock got there first, or an older analysis): a
 * recognized helper with the flag has it cleared, and so does every flagged function the
 * recognizer measures as returning to its caller that is a caller or a stub of a helper; each
 * such function's callers whose {@code JSR} was overridden to {@code CALL_RETURN} get their
 * fall-through back (to {@code JSR+3+skip}, disassembled). That repeats up the call graph for
 * callers that were flagged in turn.
 *
 * @see <a href="urn:bead:grm-ed6h">grm-ed6h</a>
 * @see <a href="urn:bead:grm-0fzb">grm-0fzb</a>
 * @see <a href="urn:bead:grm-tysk">grm-tysk</a>
 * @see PopReturnHelper
 */
public class PopReturnHelperAnalyzer extends AbstractAnalyzer {

	private static final String NAME = "Retro 6502 Pop-Return Helpers";
	private static final String DESCRIPTION =
		"Fixes the fall-through after each JSR to a 6502 subroutine that discards its caller's " +
			"return address (PLA/PLA/RTS, JumpEngine, far-call trampoline) or returns past " +
			"inline argument bytes, without marking the subroutine non-returning (grm-ed6h, " +
			"grm-0fzb, grm-tysk).";

	private PopReturnHelper.Levels levels;

	public PopReturnHelperAnalyzer() {
		super(NAME, DESCRIPTION, AnalyzerType.INSTRUCTION_ANALYZER);
		setPriority(AnalysisPriority.DISASSEMBLY.after());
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
		if (levels == null) {
			levels = new PopReturnHelper.Levels(program);
		}
		Set<Address> helpers = new LinkedHashSet<>();
		Map<Address, PopReturnHelper.Unwind> skippers = new LinkedHashMap<>();
		for (Instruction instr : program.getListing().getInstructions(set, true)) {
			monitor.checkCancelled();
			if (!MosOperands.isJsr(instr)) {
				continue;
			}
			Address[] flows = instr.getFlows();
			if (flows.length != 1) {
				continue;
			}
			PopReturnHelper.Unwind u = levels.of(flows[0]);
			if (u == null) {
				continue;
			}
			if (u.discards()) {
				helpers.add(flows[0]);
			}
			else if (u.returns() && u.skip() > 0) {
				skippers.put(flows[0], u);
			}
		}
		int sites = 0;
		int skipSites = 0;
		Set<Function> unflagged = new LinkedHashSet<>();
		for (Address helper : helpers) {
			monitor.checkCancelled();
			sites += applyHelper(program, helper, unflagged, monitor);
		}
		for (Map.Entry<Address, PopReturnHelper.Unwind> e : skippers.entrySet()) {
			monitor.checkCancelled();
			skipSites += applySkipper(program, e.getKey(), e.getValue(), unflagged, monitor);
			if (e.getValue().assumed()) {
				AnalyzerLog.info(this, "ASSUMED a stack-neutral tail jump in " + e.getKey() +
					" (returns past " + e.getValue().skip() + " inline byte(s)); add a " +
					"per-game hint if its callers' resume code is wrong (grm-tysk)");
			}
		}
		int restored =
			unflagged.isEmpty() ? 0 : restoreCallers(program, levels, unflagged, monitor);
		if (sites > 0 || skipSites > 0 || !unflagged.isEmpty()) {
			AnalyzerLog.info(this, "stopped fall-through at " + sites + " JSR site(s) to " +
				helpers.size() + " return-discarding helper(s) " + helpers + "; resumed " +
				skipSites + " JSR site(s) past inline bytes of " + skippers.keySet() +
				(unflagged.isEmpty() ? ""
						: "; cleared no-return on " + unflagged.size() + " function(s), " +
							"restored fall-through at " + restored + " call site(s)"));
		}
		return true;
	}

	/**
	 * Takes {@code entry} for a routine that discards its return address, on the word of another
	 * analyzer (bead grm-m36q.6: a bytecode interpreter reads the bytes after the call, and the
	 * bytecode's last opcode returns for the caller). Its calls are stopped now, and those found
	 * later as soon as they are disassembled.
	 *
	 * @param program the program
	 * @param entry the routine
	 * @param monitor the monitor
	 * @return the number of calls stopped now
	 * @throws CancelledException if the monitor is cancelled
	 */
	public static int stopCallsOf(Program program, Address entry, TaskMonitor monitor)
			throws CancelledException {
		if (!PopReturnHelper.rememberDiscarding(program, entry)) {
			return 0;
		}
		PopReturnHelperAnalyzer a = new PopReturnHelperAnalyzer();
		a.levels = new PopReturnHelper.Levels(program);
		Set<Function> unflagged = new LinkedHashSet<>();
		int sites = a.applyHelper(program, entry, unflagged, monitor);
		if (!unflagged.isEmpty()) {
			restoreCallers(program, a.levels, unflagged, monitor);
		}
		return sites;
	}

	private Function functionAt(Program program, Address entry, Set<Function> unflagged,
			TaskMonitor monitor) {
		Function function = program.getFunctionManager().getFunctionAt(entry);
		if (function == null) {
			FunctionCreator.create(program, entry, monitor);
			function = program.getFunctionManager().getFunctionAt(entry);
		}
		if (function != null && !function.isThunk() && function.hasNoReturn()) {
			function.setNoReturn(false);
			unflagged.add(function);
		}
		return function;
	}

	/** @return the number of call sites whose fall-through was newly stopped */
	private int applyHelper(Program program, Address entry, Set<Function> unflagged,
			TaskMonitor monitor) throws CancelledException {
		functionAt(program, entry, unflagged, monitor);

		AddressSet clear = new AddressSet();
		Set<Function> callers = new LinkedHashSet<>();
		int sites = 0;
		for (Instruction call : callsTo(program, entry)) {
			noteCaller(program, call, callers, unflagged);
			Address fallthrough = call.getFallThrough();
			if (fallthrough == null) {
				continue; // already stopped (by us earlier, by stock, or by the disassembler)
			}
			call.setFlowOverride(FlowOverride.CALL_RETURN);
			sites++;
			if (!fallthrough.equals(entry) && clearable(program, fallthrough)) {
				clear.add(fallthrough);
			}
		}

		fixBodies(program, callers, monitor);
		clearFlows(program, clear, monitor);
		return sites;
	}

	/** @return the number of call sites newly resumed past their inline bytes */
	private int applySkipper(Program program, Address entry, PopReturnHelper.Unwind u,
			Set<Function> unflagged, TaskMonitor monitor) throws CancelledException {
		functionAt(program, entry, unflagged, monitor);
		Set<Function> callers = new LinkedHashSet<>();
		Resume resume = new Resume();
		for (Instruction call : callsTo(program, entry)) {
			noteCaller(program, call, callers, unflagged);
			resume.plan(program, call, u.skip());
		}
		int sites = resume.apply(program, monitor);
		fixBodies(program, callers, monitor);
		return sites;
	}

	/**
	 * Re-points JSRs to {@code JSR+3+skip}: override the fall-through, clear the false decode
	 * over the inline bytes, lay the bytes as data, and disassemble the resume address.
	 */
	public static final class Resume {
		private final AddressSet clear = new AddressSet();
		private final AddressSet disassemble = new AddressSet();
		private final Map<Address, Integer> inline = new LinkedHashMap<>();
		/** Where the caller knows the inline bytes' layout (a descriptor fact), element by element. */
		private final Map<Address, List<DataType>> layouts = new LinkedHashMap<>();
		/** Inline bytes that are one (dynamic-length) string, typed whole (grm-1.10.34). */
		private final Map<Address, DataType> strings = new LinkedHashMap<>();
		/** 65816: the E/M/X each continuation inherits from its call, stamped before decode. */
		private final Map<Address, Map<Register, BigInteger>> context = new LinkedHashMap<>();
		private int sites;

		public void plan(Program program, Instruction call, int skip) {
			plan(program, call, skip, null);
		}

		/**
		 * As above, with {@code layout}: the data types of the consecutive inline fields (their
		 * sizes sum to {@code skip}), laid in place of the generic word/byte array. Null keeps the
		 * generic typing.
		 */
		public void plan(Program program, Instruction call, int skip, List<DataType> layout) {
			Address after = call.getMaxAddress().next();
			if (after == null) {
				return;
			}
			Address target = after.add(skip);
			if (W65816WidthEffects.applies(program)) {
				Map<Register, BigInteger> flags = new LinkedHashMap<>();
				for (String name : new String[] { "ctx_EF", "ctx_MF", "ctx_XF", "ctx_DF" }) {
					Register reg = program.getRegister(name);
					BigInteger v = call.getValue(reg, false);
					if (v != null) {
						flags.put(reg, v);
					}
				}
				context.put(target, flags);
			}
			if (call.getFlowOverride() == FlowOverride.CALL_RETURN) {
				call.setFlowOverride(FlowOverride.NONE);
				disassemble.add(target);
			}
			if (target.equals(call.getFallThrough())) {
				return;
			}
			if (skip > 0 && clearable(program, after)) {
				clear.add(after);
			}
			call.setFallThrough(target);
			sites++;
			if (skip > 0) {
				inline.put(after, skip);
				if (layout != null) {
					layouts.put(after, layout);
				}
			}
			disassemble.add(target);
		}

		/**
		 * As {@link #plan(Program, Instruction, int, List)} for a {@code call} that never comes back: its
		 * bytes are laid out, and nothing goes on after them.
		 */
		public void planStop(Program program, Instruction call, List<DataType> layout) {
			Address after = call.getMaxAddress().next();
			call.setFallThrough(null);
			sites++;
			if (after == null || layout.isEmpty()) {
				return;
			}
			if (clearable(program, after)) {
				clear.add(after);
			}
			inline.put(after, layout.size());
			layouts.put(after, layout);
		}

		/**
		 * As {@link #plan(Program, Instruction, int)}, with the {@code skip} inline bytes typed as
		 * one {@code string} (a string data type whose length is the byte count).
		 */
		void planString(Program program, Instruction call, int skip, DataType string) {
			plan(program, call, skip);
			Address after = call.getMaxAddress().next();
			if (after != null && inline.containsKey(after)) {
				strings.put(after, string);
			}
		}

		public int apply(Program program, TaskMonitor monitor) throws CancelledException {
			clearFlows(program, clear, monitor);
			for (Map.Entry<Address, Integer> e : inline.entrySet()) {
				int n = e.getValue();
				DataType string = strings.get(e.getKey());
				if (string != null) {
					try {
						DataUtilities.createData(program, e.getKey(), string, n,
							ClearDataMode.CLEAR_ALL_UNDEFINED_CONFLICT_DATA);
					}
					catch (CodeUnitInsertionException ex) {
						// something else flows into the bytes as code: leave it
					}
					continue;
				}
				List<DataType> layout = layouts.get(e.getKey());
				if (layout != null) {
					layInline(program, e.getKey(), layout);
					continue;
				}
				DataType type = n == 2 ? WordDataType.dataType
						: new ArrayDataType(ByteDataType.dataType, n, 1);
				try {
					DataUtilities.createData(program, e.getKey(), type, n,
						ClearDataMode.CLEAR_ALL_UNDEFINED_CONFLICT_DATA);
				}
				catch (CodeUnitInsertionException ex) {
					// an instruction something else flows into still covers the bytes: leave it
				}
			}
			AddressSet todo = new AddressSet();
			for (Address a : disassemble.getAddresses(true)) {
				if (program.getListing().getInstructionAt(a) == null &&
					program.getListing().getDefinedDataAt(a) == null) {
					todo.add(a);
					stamp(program, a);
				}
			}
			if (!todo.isEmpty()) {
				new DisassembleCommand(todo, null, true).applyTo(program, monitor);
			}
			return sites;
		}

		private static void layInline(Program program, Address start, List<DataType> layout) {
			Address at = start;
			for (DataType type : layout) {
				try {
					DataUtilities.createData(program, at, type, type.getLength(),
						ClearDataMode.CLEAR_ALL_UNDEFINED_CONFLICT_DATA);
				}
				catch (CodeUnitInsertionException ex) {
					return; // an instruction something else flows into still covers the bytes
				}
				try {
					at = at.add(type.getLength());
				}
				catch (AddressOutOfBoundsException ex) {
					return;
				}
			}
		}

		/**
		 * Writes the call's E/M/X at a 65816 continuation: the cleared bytes otherwise decode at
		 * the pspec default (emulation mode, 8-bit), as W65816WidthAnalyzer's reDecode found. A
		 * callee that leaves other widths is that analyzer's to repair afterwards.
		 */
		private void stamp(Program program, Address a) {
			Map<Register, BigInteger> flags = context.get(a);
			if (flags == null) {
				return;
			}
			for (Map.Entry<Register, BigInteger> f : flags.entrySet()) {
				try {
					program.getProgramContext().setValue(f.getKey(), a, a, f.getValue());
				}
				catch (ContextChangeException e) {
					return; // an instruction already covers it: nothing to decode there
				}
			}
		}
	}

	/**
	 * A memoizing test for "a {@code JSR} to this entry never falls through" (unwind level 1 or
	 * more), for analyzers outside this package (grm-m95.1's inline-argument far calls).
	 */
	public static java.util.function.Predicate<Address> discardsReturnAddress(Program program) {
		PopReturnHelper.Levels measure = new PopReturnHelper.Levels(program);
		return entry -> {
			PopReturnHelper.Unwind u = measure.of(entry);
			return u != null && u.discards();
		};
	}

	public static Iterable<Instruction> callsTo(Program program, Address entry) {
		Set<Instruction> calls = new LinkedHashSet<>();
		ReferenceIterator refs = program.getReferenceManager().getReferencesTo(entry);
		while (refs.hasNext()) {
			Reference ref = refs.next();
			if (!ref.getReferenceType().isCall()) {
				continue;
			}
			Instruction call = program.getListing().getInstructionAt(ref.getFromAddress());
			if (call != null) {
				calls.add(call);
			}
		}
		return calls;
	}

	private void noteCaller(Program program, Instruction call, Set<Function> callers,
			Set<Function> unflagged) {
		Function caller = program.getFunctionManager().getFunctionContaining(call.getAddress());
		if (caller != null) {
			callers.add(caller);
			unflagIfReturning(caller, unflagged);
		}
		Function stub = program.getFunctionManager().getFunctionAt(call.getAddress());
		if (stub != null) {
			unflagIfReturning(stub, unflagged);
		}
	}

	/** Code there that nothing else reaches: the false decode after a call. */
	public static boolean clearable(Program program, Address addr) {
		return !hasFlowRefInto(program, addr) &&
			!program.getSymbolTable().isExternalEntryPoint(addr) &&
			program.getListing().getInstructionAt(addr) != null;
	}

	public static void clearFlows(Program program, AddressSet clear, TaskMonitor monitor) {
		if (!clear.isEmpty()) {
			AddressSetView protectedSet =
				AutoAnalysisManager.getAnalysisManager(program).getProtectedLocations();
			new ClearFlowAndRepairCmd(clear, protectedSet, true, false, true)
					.applyTo(program, monitor);
		}
	}

	/**
	 * Clears a no-return flag the recognizer contradicts: {@code fn} provably returns to its
	 * caller. A thunk is skipped -- it shares its target's flag, cleared with the target.
	 */
	private void unflagIfReturning(Function fn, Set<Function> unflagged) {
		if (fn.isThunk() || !fn.hasNoReturn()) {
			return;
		}
		PopReturnHelper.Unwind u = levels.of(fn.getEntryPoint());
		if (u != null && u.returns()) {
			fn.setNoReturn(false);
			unflagged.add(fn);
		}
	}

	/**
	 * Gives back the fall-through at every {@code JSR} into a function whose no-return flag was
	 * just cleared, or into one of its thunks, when that callee measures as returning to its
	 * caller (a helper's own call sites stay stopped): to {@code JSR+3+skip}, disassembled. Then
	 * repeats for callers that were flagged only because of it.
	 *
	 * @return the number of call sites restored
	 */
	static int restoreCallers(Program program, PopReturnHelper.Levels levels,
			Set<Function> start, TaskMonitor monitor) throws CancelledException {
		return restoreCallers(program, levels, start, Set.of(), monitor);
	}

	/**
	 * As above, with {@code plain}: entries already proven to be plain returns by the caller (a
	 * local proof {@link PopReturnHelper.Levels} cannot make, e.g. in a banked block), taken as
	 * level 0, skip 0 without consulting {@code levels}.
	 */
	static int restoreCallers(Program program, PopReturnHelper.Levels levels,
			Set<Function> start, Set<Address> plain, TaskMonitor monitor)
			throws CancelledException {
		return restoreCallers(program,
			e -> plain.contains(e) ? PopReturnHelper.Unwind.NORMAL : levels.of(e), start, monitor);
	}

	/**
	 * As above, with {@code measure} judging how each entry returns (null: inconclusive). The
	 * 65816 passes {@link W65816ReturnProof}, since {@link PopReturnHelper} models the 6502
	 * stack. A {@code JSL} caller is restored like a {@code JSR}.
	 */
	static int restoreCallers(Program program,
			java.util.function.Function<Address, PopReturnHelper.Unwind> measure,
			Set<Function> start, TaskMonitor monitor) throws CancelledException {
		ArrayDeque<Function> work = new ArrayDeque<>(start);
		Set<Function> done = new HashSet<>();
		Set<Function> bodies = new LinkedHashSet<>();
		Resume resume = new Resume();
		int restored = 0;
		while (!work.isEmpty()) {
			monitor.checkCancelled();
			Function fn = work.poll();
			if (!done.add(fn)) {
				continue;
			}
			Set<Address> entries = new LinkedHashSet<>();
			entries.add(fn.getEntryPoint());
			Address[] thunks = fn.getFunctionThunkAddresses(true);
			if (thunks != null) {
				entries.addAll(Arrays.asList(thunks));
			}
			for (Address entry : entries) {
				PopReturnHelper.Unwind u = measure.apply(entry);
				if (u == null || !u.returns()) {
					continue; // a helper's own JSRs stay stopped; only returning callees resume
				}
				for (Instruction call : callsTo(program, entry)) {
					if (!call.getPrototype().getFlowType(call.getInstructionContext()).isCall() ||
						call.getFlowOverride() != FlowOverride.CALL_RETURN) {
						continue;
					}
					resume.plan(program, call, u.skip());
					restored++;
					Function caller =
						program.getFunctionManager().getFunctionContaining(call.getAddress());
					if (caller != null) {
						bodies.add(caller);
						if (!caller.isThunk() && caller.hasNoReturn()) {
							PopReturnHelper.Unwind cu = measure.apply(caller.getEntryPoint());
							if (cu != null && cu.returns()) {
								caller.setNoReturn(false);
								work.add(caller);
							}
						}
					}
				}
			}
		}
		resume.apply(program, monitor);
		fixBodies(program, bodies, monitor);
		return restored;
	}

	/**
	 * Recomputes the bodies of {@code functions}. They were collected before code was changed, and
	 * each repair can change others, so one that has been deleted since is skipped.
	 */
	public static void fixBodies(Program program, Set<Function> functions, TaskMonitor monitor)
			throws CancelledException {
		for (Function collected : functions) {
			monitor.checkCancelled();
			Function fn = program.getFunctionManager().getFunctionAt(collected.getEntryPoint());
			if (fn != null && !fn.getBody().equals(
				CreateFunctionCmd.getFunctionBody(program, fn.getEntryPoint()))) {
				CreateFunctionCmd.fixupFunctionBody(program, fn, monitor);
			}
		}
	}

	/** A flow (not data) reference into {@code addr}: someone else reaches it as code. */
	private static boolean hasFlowRefInto(Program program, Address addr) {
		ReferenceIterator refs = program.getReferenceManager().getReferencesTo(addr);
		while (refs.hasNext()) {
			Reference ref = refs.next();
			if (ref.getReferenceType().isFlow() && !ref.getReferenceType().isFallthrough()) {
				return true;
			}
		}
		return false;
	}
}
