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

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.BookmarkType;
import ghidra.program.model.listing.FlowOverride;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

import retromachines.support.AnalyzerLog;
import retromachines.flow.PopReturnHelperAnalyzer;
import retromachines.flow.ProvablyReturningFlagAnalyzer;
import retromachines.w65816.W65816ReturnProof;
import retromachines.w65816.W65816WidthEffects;
/**
 * Sets Ghidra's no-return flag on a 65816 function that provably never returns (bead
 * grm-hf5h.27), and ends flow after every call to it, as stock "Non-Returning Functions -
 * Discovered" does for the functions it flags. Stock is off for SNES programs since grm-9nxj.39
 * (all three flags it set on the snes-analysis rows were wrong), so this is the only analyzer
 * that sets the flag on the 65816; scope is 65816-only by owner ruling (2026-11-18), 6502 is
 * grm-hf5h.32. <b>Enabled by default</b> (owner ruling 2026-11-19: FF3 {@code ee0eab} is a cut
 * cutscene handler that never runs, so the flag is right in effect; see the constructor).
 * <p>
 * The test is {@link W65816NoReturnProof}'s structural scan, the one the DP summary already
 * trusts for tail jumps (grm-hf5h.26): every path from the entry is seen and none reaches
 * {@code RTS}/{@code RTL}/{@code RTI}. A path it cannot follow -- an unresolved computed jump,
 * which includes {@code BRK}/{@code COP}/{@code STP}, a missing instruction, the scan cap --
 * proves nothing, and nothing is flagged. Unlike stock, no "odd code after the call" evidence
 * is used: the decision is on the callee's own body. The worked example is FF3's boot routine
 * {@code FUN_c00019} and its endless main loop, reached from RESET and by the soft-reset
 * {@code JMP $C0FF00} thunk.
 * <p>
 * For each flagged function (and each of its thunks), every direct call to it that falls
 * through gets a {@code CALL_RETURN} flow override; the code after the call is cleared and
 * repaired when nothing else flows into it ({@link PopReturnHelperAnalyzer#clearable}, the same
 * guard and repair stock uses), and the callers' bodies are fixed. A call whose flows include a
 * target that returns (a computed call with several targets) is left alone. Flagging is
 * transitive: a caller whose only way out was such a call is proven on the next pass, which
 * now follows the overridden call into the callee instead of stepping over it.
 * <p>
 * It cannot flip-flop with the two analyzers that clear the flag:
 * {@link ProvablyReturningFlagAnalyzer} only clears a flag that carries stock's bookmark, and
 * {@link W65816ReturnProof} requires a reachable return, which a flagged body has none of;
 * {@link PopReturnHelperAnalyzer} does not run on the 65816. A function this analyzer flagged
 * once and that is no longer flagged (a user cleared it) is not flagged again.
 */
public class W65816NoReturnFlagAnalyzer extends AbstractAnalyzer {

	private static final String NAME = "Retro 65816 Non-Returning Functions";
	private static final String DESCRIPTION =
		"Flags a 65816 function no-return when no path through its body reaches a return " +
			"(an endless main loop), and ends flow after the calls to it (grm-hf5h.27).";

	static final String BOOKMARK_CATEGORY = "Non-Returning Function (proven)";
	/** Ghidra's heuristic no-return analyzer, by its enable-option name. */
	private static final String STOCK_NO_RETURN_DISCOVERY = "Non-Returning Functions - Discovered";

	public W65816NoReturnFlagAnalyzer() {
		super(NAME, DESCRIPTION, AnalyzerType.INSTRUCTION_ANALYZER);
		// Late: after jump-table recovery, so a computed jump has all of its targets (one with
		// only some resolved would hide a return from the scan).
		setPriority(AnalysisPriority.CODE_ANALYSIS.after().after());
		// ON (owner ruling 2026-11-19, grm-hf5h.27): on w_ff3 it flags ee0eab, a cut cutscene
		// handler that never runs; its caller ee7574 (PHP/PHB/JSR/PLB/PLP) expects a return, so
		// the dead fall-through is lost (docs/human-research-todo.md, Answered table). The
		// snes-analysis rows move only w_ff3 (-4
		// instrs, the ee7576 cut); w_ct's -14 (six dispatches stopped by stock
		// CallFixupChangeAnalyzer) is given back by W65816NoReturnDispatchRepairAnalyzer
		// (grm-hf5h.33).
		setDefaultEnablement(true);
		setSupportsOneTimeAnalysis();
	}

	/**
	 * Turns off Ghidra's "Non-Returning Functions - Discovered" for this program only (bead
	 * grm-9nxj.39, owner ruling 2026-11-18). It flags a callee no-return once three of its call
	 * sites run into a function entry right after the call, and 65816 game code is full of
	 * routines that call a helper and then fall into a second, separately-called entry. On the
	 * snes-analysis rows all three of its flags were wrong (w_ff2 01818a, w_ff3 c3072d and
	 * c381c7: each provably returns, by {@link W65816ReturnProof}), and each cut the code after
	 * every call and made a one-JSR thunk of each call site. They cannot be cleared after the
	 * fact: the indicator is real on the undamaged listing (6/15, 20/28, 6/6 sites), so stock
	 * flags again whenever it re-runs. The bodies' own RTS/RTL still ends flow; a routine that
	 * truly never returns is this analyzer's to flag. On the Apple IIgs it
	 * flagged the Toolbox dispatcher {@code $E10000} (grm-1.10.46). Set as a program option so a
	 * user can turn it back on, in which case {@link ProvablyReturningFlagAnalyzer} still unflags
	 * what it can.
	 */
	public static void disableStockDiscovery(Program program, String loader, MessageLog log) {
		program.getOptions(Program.ANALYSIS_PROPERTIES).setBoolean(STOCK_NO_RETURN_DISCOVERY,
			false);
		log.appendMsg(loader + ": " + STOCK_NO_RETURN_DISCOVERY + " off for this program (its " +
			"call-then-fall-into-an-entry evidence misfires on 65816 code; see grm-9nxj.39)");
	}

	@Override
	public boolean canAnalyze(Program program) {
		return W65816WidthEffects.applies(program);
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
			throws CancelledException {
		// Judge every function, not only those in `set`: new code elsewhere (a resolved jump
		// table, a cut call) is what settles a scan.
		run(this, program, monitor);
		int repaired = repairDispatchCalls(program, set, monitor);
		if (repaired > 0) {
			AnalyzerLog.info(this, "gave back the fall-through of " + repaired + " dispatch " +
				"call(s) Ghidra stopped because a table entry is a flagged function " +
				"(grm-hf5h.27, grm-hf5h.33)");
		}
		return true;
	}

	/**
	 * Gives back the fall-through of a dispatch call Ghidra stopped because ONE of its targets is
	 * a function this analyzer flagged (grm-hf5h.27, grm-hf5h.33). Two stock paths do it:
	 * <ul>
	 * <li>{@code CallFixupChangeAnalyzer.setNoFallThru}, on the flag change itself, puts
	 * {@code CALL_RETURN} on every instruction holding a CALL reference to the flagged function
	 * -- including a computed call for which it is one table entry among many. This is what cut
	 * w_ct's six {@code JSR ($xxxx,X)} dispatches ({@code c05ab1}: a loop and an {@code RTS});
	 * {@link W65816NoReturnDispatchRepairAnalyzer} runs this right after it.</li>
	 * <li>The Disassembler ({@code Disassembler.java:1331} at 12.2), decoding a call through an
	 * indirect operand, asks {@code getReferencedFunction} of the table address -- its FIRST
	 * slot only -- and stops the call if that function is no-return.</li>
	 * </ul>
	 * A computed call carrying {@code CALL_RETURN} gets its fall-through back, decoded at the
	 * call's E/M/X, when this analyzer's flag is the evidence (a flow target or the table's first
	 * slot carries its bookmark) and one of its resolved targets is not no-return. Another
	 * analyzer's override (no target of ours) is left alone.
	 */
	static int repairDispatchCalls(Program program, AddressSetView set, TaskMonitor monitor)
			throws CancelledException {
		FunctionManager fm = program.getFunctionManager();
		PopReturnHelperAnalyzer.Resume resume = new PopReturnHelperAnalyzer.Resume();
		int sites = 0;
		for (Instruction call : program.getListing().getInstructions(set, true)) {
			monitor.checkCancelled();
			var ft = call.getFlowType();
			if (!ft.isCall() || !ft.isComputed() ||
				call.getFlowOverride() != FlowOverride.CALL_RETURN) {
				continue;
			}
			boolean ours = flaggedHere(program, firstSlotFunction(program, call));
			boolean returning = false;
			for (Address t : call.getFlows()) {
				Function callee = fm.getFunctionAt(t);
				ours |= flaggedHere(program, callee);
				if (callee == null || !callee.hasNoReturn()) {
					returning = true;
				}
			}
			if (ours && returning) {
				resume.plan(program, call, 0);
				sites++;
			}
		}
		resume.apply(program, monitor);
		return sites;
	}

	/** The function the Disassembler's indirect-operand check sees: the table's first slot. */
	private static Function firstSlotFunction(Program program, Instruction call) {
		for (int op = 0; op < call.getNumOperands(); op++) {
			if (call.getOperandRefType(op).isIndirect()) {
				Address a = call.getAddress(op);
				if (a != null) {
					Function f = program.getFunctionManager().getReferencedFunction(a);
					if (f != null) {
						return f;
					}
				}
			}
		}
		return null;
	}

	/** Returns the functions flagged. */
	static Set<Function> run(AbstractAnalyzer analyzer, Program program, TaskMonitor monitor)
			throws CancelledException {
		FunctionManager fm = program.getFunctionManager();
		Set<Function> flagged = new LinkedHashSet<>();
		// Entries, re-looked-up each time: a clear-and-repair can delete a function.
		List<Address> candidates = new ArrayList<>();
		for (Function fn : fm.getFunctions(true)) {
			candidates.add(fn.getEntryPoint());
		}
		while (!candidates.isEmpty()) {
			List<Address> found = new ArrayList<>();
			for (Address entry : candidates) {
				monitor.checkCancelled();
				Function fn = fm.getFunctionAt(entry);
				if (fn == null || fn.isThunk() || fn.isExternal() || fn.hasNoReturn() ||
					hasOwnBookmark(program, entry)) {
					continue;
				}
				// grm-9nxj.71: a call into a pop-return is an exit when cutting callers.
				if (Boolean.TRUE.equals(W65816NoReturnProof.neverReturns(program, entry, true))) {
					found.add(entry);
				}
			}
			Set<Address> callers = new LinkedHashSet<>();
			for (Address entry : found) {
				monitor.checkCancelled();
				Function fn = fm.getFunctionAt(entry);
				if (fn != null && !fn.hasNoReturn()) {
					flag(analyzer, program, fn, callers, monitor);
					flagged.add(fn);
				}
			}
			Set<Function> bodies = new LinkedHashSet<>();
			for (Address c : callers) {
				Function fn = fm.getFunctionAt(c);
				if (fn != null) {
					bodies.add(fn);
				}
			}
			PopReturnHelperAnalyzer.fixBodies(program, bodies, monitor);
			// Only a function holding a call just cut can change its answer.
			candidates = new ArrayList<>(callers);
		}
		return flagged;
	}

	/** Whether {@code fn} (or the function a thunk reaches) carries this analyzer's flag. */
	static boolean flaggedHere(Program program, Function fn) {
		if (fn != null && fn.isThunk()) {
			fn = fn.getThunkedFunction(true);   // a thunk reports its target's flag
		}
		return fn != null && fn.hasNoReturn() && hasOwnBookmark(program, fn.getEntryPoint());
	}

	private static boolean hasOwnBookmark(Program program, Address entry) {
		return program.getBookmarkManager().getBookmark(entry, BookmarkType.ANALYSIS,
			BOOKMARK_CATEGORY) != null;
	}

	private static void flag(AbstractAnalyzer analyzer, Program program, Function fn,
			Set<Address> callers, TaskMonitor monitor) throws CancelledException {
		Address entry = fn.getEntryPoint();
		fn.setNoReturn(true);
		Set<Address> entries = new LinkedHashSet<>();
		entries.add(entry);
		Address[] thunks = fn.getFunctionThunkAddresses(true);
		if (thunks != null) {
			entries.addAll(List.of(thunks));
		}
		AddressSet clear = new AddressSet();
		int cut = 0;
		int calls = 0;
		for (Address e : entries) {
			for (Instruction call : PopReturnHelperAnalyzer.callsTo(program, e)) {
				calls++;
				if (!cuttable(program, call)) {
					continue;
				}
				Address after = call.getFallThrough();
				call.setFlowOverride(FlowOverride.CALL_RETURN);
				cut++;
				if (!entries.contains(after) && PopReturnHelperAnalyzer.clearable(program, after)) {
					clear.add(after);
				}
				Function caller =
					program.getFunctionManager().getFunctionContaining(call.getAddress());
				if (caller != null) {
					callers.add(caller.getEntryPoint());
				}
			}
		}
		PopReturnHelperAnalyzer.clearFlows(program, clear, monitor);
		program.getBookmarkManager().setBookmark(entry, BookmarkType.ANALYSIS, BOOKMARK_CATEGORY,
			"no path returns; cut " + cut + " of " + calls + " call(s)");
		AnalyzerLog.info(analyzer, "flagged " + entry + " no-return: no path reaches a return; " +
			"ended flow at " + cut + " of " + calls + " call site(s), cleared the code after " +
			clear.getNumAddressRanges() + " (grm-hf5h.27)");
	}

	/**
	 * A call that falls through, carries no flow override, and whose every target is flagged
	 * no-return (a computed call with a returning target keeps its fall-through).
	 */
	private static boolean cuttable(Program program, Instruction call) {
		if (!call.getFlowType().isCall() || call.getFallThrough() == null ||
			call.getFlowOverride() != FlowOverride.NONE) {
			return false;
		}
		Address[] flows = call.getFlows();
		if (flows.length == 0) {
			return false;
		}
		for (Address t : flows) {
			Function callee = program.getFunctionManager().getFunctionAt(t);
			if (callee == null || !callee.hasNoReturn()) {
				return false;
			}
		}
		return true;
	}
}
