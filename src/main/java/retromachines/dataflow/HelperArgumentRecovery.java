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
package retromachines.dataflow;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.function.Supplier;

import ghidra.program.model.address.Address;
import ghidra.program.model.symbol.FlowType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;

import static retromachines.banking.BankDataflowEngine.overwrite;

import retromachines.dataflow.HelperDiscovery.HelperModel;

import retromachines.banking.BankContext;
import retromachines.banking.BankDataflowEngine;
import retromachines.banking.BankMirrors;
import retromachines.banking.BankState;
import retromachines.banking.strategy.BankSwitchStrategy;
import retromachines.banking.BoardDescriptorModel;
import retromachines.flow.BranchAlwaysPairAnalyzer;
import retromachines.flow.DecidedBranchAnalyzer;
import retromachines.flow.FlowEdges;
import retromachines.banking.MechanismPlacement;
import retromachines.banking.MechanismState;
import retromachines.flow.MosOperands;
import retromachines.flow.PushedReturnCall;
import retromachines.banking.SaveRestoreTrampolines;
/**
 * Per-call-site helper <em>argument recovery</em>: what value a caller actually passed a
 * bank-switch helper, and the prologue/save-restore machinery that proves whether the caller's
 * register (or a memory cell it wrote) still holds that value by the time the helper's mechanism
 * reads it.
 *
 * <p>Extracted verbatim from {@code BoardBankAnalyzer}'s "Helper-call propagation" section (bead
 * grm-shnf, QR-12 increment 3b), one of three siblings split along the section's natural fault
 * lines -- see {@link HelperDiscovery}'s class javadoc for the shared move rationale (zero
 * {@code this.} references, zero non-static instance fields, every member already {@code static}
 * as of grm-shnf step 2, so the cut is compile-time verbatim rather than a behavior change).
 *
 * <p>This class holds {@link #recoverCallArgument}, {@link #valueSuppliedInsideHelper}, both
 * {@link #inboundArgumentCell} overloads, {@link #callSiteRegisters}, {@link #survivingScan} and
 * {@link #crossableWrapperJoin}; the prologue-preservation cluster (both
 * {@link #argumentSurvivesPrologue} overloads -- the {@link List}-of-{@link PrologueSegment} form
 * delegates to the three-address form, and the two were not split apart --
 * {@link #forgetCellsThePushMayHaveHit}, {@link #prologueSegments}, {@link #argumentReloadSource}
 * and {@link #writesStackPointer}); the shared {@link HelperModel} accessors
 * {@link #helperValueSite} and {@link #insideHelperEntry}; and {@link CallEffect}/{@code StoredValueScanner.Hooks.INERT}.
 * {@code BoardBankAnalyzer.added()} never reaches this class directly (it calls only
 * {@link HelperDiscovery}'s and {@link SaveRestoreTrampolines}' entry points), but
 * {@code CrossBlockStackPairing.findMatchingPush} reaches {@link #writesStackPointer} via a qualified
 * call, and {@link BankDataflowEngine} reaches {@link #recoverCallArgument} via
 * {@code import static} exactly as it did before this bead, since that method was already
 * {@code static} as of grm-shnf step 2.
 *
 * <p>Two residual cross-class edges, costing an import each and nothing more:
 * {@link HelperDiscovery#findCallEdgeWrappers} calls {@link #argumentSurvivesPrologue} and
 * {@link #prologueSegments} here, and {@link SaveRestoreTrampolines#restoresEntryBank} calls
 * {@link #insideHelperEntry} and {@link #argumentReloadSource} here -- both targets widened from
 * {@code private} to package-private {@code static} by this move (the same accepted category as
 * every prior QR-12 increment's visibility widenings), and {@link #writesStackPointer} was
 * already package-private since {@code StoredValueScanner} needed it.
 */
public final class HelperArgumentRecovery {

	private HelperArgumentRecovery() {
	}

	/**
	 * {@code GRM_HAR_CALL_TRACE=1}: log, to application.log, every place this class gives up
	 * because of a call (beads grm-mej.16, grm-mej.30, both deferred on these traces).
	 * {@code GRM_HAR_CALL} lines: a register walk stopped at a call while the argument was still
	 * live, with whether {@link CalleeRegisterSummary} proves the callee preserves that register
	 * ({@code preserves=true} is grm-mej.16's trigger). {@code GRM_HLW_CALL} lines: a last-writer
	 * fold over a body that makes calls, with the bits it claims and the bits it would claim if
	 * those calls wrote no mechanism bit (a difference is grm-mej.30's trigger).
	 */
	private static final boolean CALL_TRACE = System.getenv("GRM_HAR_CALL_TRACE") != null;

	/** One {@code GRM_HAR_CALL} line, when tracing and {@code call} really is a call. */
	private static void traceCallStop(Program program, String site, Address entry,
			Instruction call, char reg) {
		if (!CALL_TRACE || call == null || !call.getFlowType().isCall()) {
			return;
		}
		boolean preserves = StoredValueScanner.calleePreserves(program, call, reg);
		ghidra.util.Msg.info(HelperArgumentRecovery.class,
			String.format("GRM_HAR_CALL site=%s prog=%s entry=%s call=%s reg=%c preserves=%b",
				site, program.getName(), entry, call.getMinAddress(), reg, preserves));
	}

	/**
	 * Recovers the bank argument at a helper call site by running the shared backward scan
	 * for an immediate value in the register the helper actually reads ({@code LDA #bank /
	 * JSR SelectBank}, or the X/Y equivalent). The argument register is taken from the
	 * helper's own mechanism-write ({@link HelperDiscovery.HelperModel#argReg}) rather than guessed,
	 * so a caller that also loads an unrelated immediate into another register no longer misleads
	 * the scan. By the helper convention the register holds the <em>field value itself</em>,
	 * so no mechanism transform is applied beyond the field-local width mask -- the scan
	 * resolves in the helper's own mechanism's field-local {@code [0, width)} space (same
	 * convention as {@link BankSwitchStrategy#computeSwitch}). The recovered byte is then
	 * handed to the matched strategy's {@link BankSwitchStrategy#depositHelperArgument},
	 * which knows -- from the helper's own recognized {@link HelperDiscovery.HelperModel#switchSite}
	 * -- whether this mechanism's field-local space is one field (the recovered byte deposits
	 * verbatim, owning the whole field-local width, the historical behavior) or several
	 * disjoint sub-fields keyed by which switch site is in play (serial-shift) OR by the
	 * caller's own TRACKED STATE at the call site (select-data -- a bare data-write helper's
	 * routing depends on whichever register the caller's select last picked, which the
	 * switch site's address alone cannot tell us): only that call knows which sub-field the
	 * recovered value actually commits through, and therefore which bits this call site may
	 * claim ownership of ({@link CallEffect#ownedMask} -- see
	 * {@link BankSwitchStrategy.HelperDeposit}'s javadoc for why that is tracked separately
	 * from the value's own known bits). To support the state-routed case, {@code callSiteIn}
	 * (the caller's board-absolute state under which this call executes -- the same
	 * {@code outState} {@link BankDataflowEngine#runDataflow} folds the call's own effect into) is
	 * narrowed to this helper's mechanism's field-local space exactly like {@code argValue} before
	 * being handed to {@link BankSwitchStrategy#depositHelperArgument}; a strategy whose routing is
	 * address-keyed instead (serial-shift) simply ignores it. Both the value and the
	 * owned-bits mask are positioned back into the board's absolute state bits before
	 * returning, exactly as a direct dataflow switch's result is. Returns an unknown value
	 * owning the WHOLE mechanism when the argument register itself is unknown (the helper's
	 * sites disagreed on it) -- conservatively wiping everything this helper's mechanism
	 * could possibly touch, the historical behavior for that degrade case.
	 * <p>
	 * <b>The "register holds the field value" convention is a fallback, not the whole story</b>
	 * (grm-hum increment 2). It is blind in three ways: the argument may arrive in a register
	 * other than the one the helper's mechanism write stores (Contra's helper takes its bank in
	 * Y and stores A, and {@link HelperDiscovery#findHelpers} can only see the store); the value may
	 * need the mechanism's own {@code shift}/{@code mask} extraction; and on a bus-conflict board the
	 * driven value is not the latched one. So this also hands the strategy the CALL SITE'S WHOLE
	 * REGISTER ENVIRONMENT ({@link #callSiteRegisters}), letting a strategy that can do better --
	 * {@code memory-latch} does -- re-evaluate its own switch site under those registers instead.
	 * {@code argValue} keeps its exact prior meaning either way, because {@code select-data}
	 * decodes a byte field out of it.
	 * <p>
	 * <b>The convention also assumes the helper does not eat its own argument</b> (grm-mu7).
	 * {@code argReg} is whatever register the mechanism write STORES, which is the only
	 * evidence {@link HelperDiscovery#findHelpers} has -- but a helper whose prologue reloads the bank
	 * from RAM ({@code LDA $65 / STA $E000}) stores A without ever reading the caller's A, so the
	 * caller's value is not the argument and depositing it would ship a confident wrong bank.
	 * {@link #argumentSurvivesPrologue} tests that precondition over {@code entry..firstSite},
	 * and a failure falls through rather than short-circuiting, so the strategy still decides
	 * ownership and only the bits this call really writes are poisoned.
	 * <p>
	 * <b>That fallback has THREE outcomes, not two</b> (bead grm-67g), tried in this order once
	 * the caller's register is ruled out:
	 * <ol>
	 * <li>the caller's byte arriving through MEMORY -- {@link #inboundArgumentCell} proves the
	 * helper consumes a cell it never writes, and {@link LocalStoreForwarding#callerCellValue}
	 * reads what the caller stored there (smb3's {@code $0720});</li>
	 * <li>the helper's OWN value where its body supplies a constant --
	 * {@link #valueSuppliedInsideHelper} (grm-cxb), reading whichever site the strategy says
	 * consumes the byte ({@link #helperValueSite});</li>
	 * <li>unknown.</li>
	 * </ol>
	 * So a failed prologue test is not by itself a guarantee of silence. It is skipped for a strategy
	 * that re-derives the value inside the
	 * helper instead of consuming {@code argValue} -- see
	 * {@link BankSwitchStrategy#consumesHelperArgument}, and note that memory-latch's Contra
	 * helper is a prologue-clobber case that must keep resolving.
	 * <p>
	 * {@code envCache} memoizes that environment per call address for the duration of one
	 * {@link BankDataflowEngine#runDataflow}; see its declaration there for why it is not optional.
	 * <p>
	 * <b>The environment is PROLOGUE-FILTERED, per register</b> (bead grm-k90). What
	 * {@link #callSiteRegisters} scans is the caller's raw A/X/Y, and for a WRAPPER model the
	 * wrapper's body executes between the caller and the point the env claims to describe -- it
	 * may freely write X or Y, and {@link HelperDiscovery#isPassThroughInto} admits an
	 * {@code LDX #imm} without blinking. For a CALL-EDGE wrapper it is worse than theoretical: the
	 * scan stops at {@code relay.calleeEntry()} and never walks the wrapper's prefix at all, so an
	 * unfiltered env would hand a strategy a register value the wrapper had already overwritten. Each
	 * of A/X/Y is therefore passed through only where
	 * {@link #argumentSurvivesPrologue(Program, List, char)} holds for THAT register over
	 * {@link #prologueSegments}, and comes back {@link BankState#unknown()} otherwise. The test
	 * is per-register precisely because the answers differ: on Contra's {@code FUN_c139} wrapper
	 * ({@code LDA $8000 / STA $07ec}, falling into {@code FUN_c13f}) A does not survive and Y
	 * does, and it is Y the latch actually consumes.
	 * <p>
	 * This is uniform across ordinary helpers, pass-through wrappers and call-edge wrappers, and
	 * for an ordinary helper it is not a behavior change in any measured case -- the same
	 * predicate over the same span already gated {@code argValue} just above. Note the
	 * interaction with the crossable join below: for a PASS-THROUGH wrapper the scan now walks
	 * the wrapper's prefix itself, so a register the filter would have zeroed is one the scan
	 * clobbers on its own before ever reaching the stop. The filter is therefore
	 * redundant-but-harmless there, and load-bearing for the call-edge case where the prefix is
	 * never walked. It is kept for both because "the env describes the caller's registers as
	 * they are at the point the env stops" is the invariant, and an invariant that holds only on
	 * the paths that happen to re-derive it is not one.
	 * <p>
	 * <b>And it nominates the join the scan may cross</b> ({@link #crossableWrapperJoin}), which
	 * is what makes the stop reachable at all for a pass-through wrapper. The bead's own filed
	 * hypothesis -- that these call sites fail because {@code recoverCallArgument} gates the
	 * whole path on {@code argumentSurvivesPrologue} with {@code reg == argReg == 'A'} -- is
	 * WRONG for memory-latch, and worth recording so nobody re-derives it: that gate is skipped
	 * entirely, because {@link BankSwitchStrategy#consumesHelperArgument} is false for
	 * memory-latch. The real failure was the join refusal killing the walk two instructions
	 * short of the env's stop.
	 */
	public static CallEffect recoverCallArgument(Program program, Instruction callInstr,
			HelperModel helper, BankState callSiteIn, Map<CallSiteRegKey, RegisterEnv> envCache,
			Map<Function, Integer> restoringTrampolines) {
		return recoverCallArgument(program, callInstr, helper, callSiteIn, envCache,
			restoringTrampolines, RegisterEnv.NONE, null);
	}

	/**
	 * The tracked in-state at an arbitrary instruction, in WHOLE-STATE coordinates (the
	 * dataflow engine's own), or {@code null} when the address has no state yet (bead grm-mej.3
	 * increment 3). {@link #recoverCallArgument} narrows the answer to the helper's field-local
	 * space before handing it to the scanner as {@link StoredValueScanner.Hooks#stateAt}.
	 * <p>
	 * The engine's implementation RECORDS every address asked, because an answer from here
	 * creates two obligations the engine must discharge (see {@code Hooks.stateAt}'s javadoc):
	 * a fixpoint dependency edge from the asked address to the call being recovered, and a
	 * refusal to memoize anything computed through it on the call's in-state alone.
	 */
	public interface StateOracle {
		BankState stateAt(Address addr);
	}

	/**
	 * {@link StoredValueScanner.Hooks} that answer {@code stateAt} from a {@link StateOracle}
	 * and delegate everything else to the strategy's own caller-side hooks. Counts its
	 * consultations so {@link #recoverCallArgument} can tell whether a sub-computation used the
	 * oracle and must therefore not be memoized.
	 */
	static final class OracleHooks implements StoredValueScanner.Hooks {

		private final StoredValueScanner.Hooks base;
		private final StateOracle oracle;
		private final MechanismPlacement placement;
		/** The helper's strategy's mirror set, for the KIND query {@link #isLiveBankMirror}
		 *  (bead grm-yflf) -- see {@link BankSwitchStrategy#observedMirrors}. */
		private final BankMirrors mirrors;
		/** The per-run proof memo -- X1's cross-block pairings (bead grm-mej.3) and Z2's save-slot
		 *  proofs and callee censuses (bead grm-zsxz) -- or {@code null} when
		 *  the caller has none to offer -- {@link #crossBlockProofMemo} then answers {@code null}
		 *  too, and {@code CrossBlockStackPairing.crossBlockMatchingPush} computes fresh every time. */
		private final StoredValueScanner.ProofMemo crossBlockMemo;
		private int consultations;

		OracleHooks(StoredValueScanner.Hooks base, StateOracle oracle,
				MechanismPlacement placement, BankMirrors mirrors,
				StoredValueScanner.ProofMemo crossBlockMemo) {
			this.base = base;
			this.oracle = oracle;
			this.placement = placement;
			this.mirrors = mirrors == null ? BankMirrors.none() : mirrors;
			this.crossBlockMemo = crossBlockMemo;
		}

		@Override
		public boolean isMechanismWrite(Instruction instr) {
			return base.isMechanismWrite(instr);
		}

		@Override
		public PartialByte resolveLoad(Instruction loadInstr, Address resolvedTarget,
				MechanismState inStateAtStore) {
			return base.resolveLoad(loadInstr, resolvedTarget, inStateAtStore);
		}

		@Override
		public PartialByte resolveMirrorLoad(Instruction loadInstr, Address resolvedTarget,
				MechanismState inStateAtStore) {
			return base.resolveMirrorLoad(loadInstr, resolvedTarget, inStateAtStore);
		}

		@Override
		public MechanismState stateAt(Address addr) {
			consultations++;
			BankState whole = oracle.stateAt(addr);
			return whole == null ? null : placement.toLocal(whole);
		}

		/**
		 * The WHOLE state at {@code call} (not the helper's field-local view: the target's window
		 * may be driven by another field), resolved at {@code target} through the program's
		 * {@link BankContext}: true when it reaches the base-space home occupant (bead
		 * grm-mej.35). Counts as a consultation, like {@link #stateAt}.
		 */
		@Override
		public boolean baseImageRunsAt(Program program, Address call, Address target) {
			consultations++;
			BankState whole = oracle.stateAt(call);
			if (whole == null) {
				return false;
			}
			BankContext ctx = BankContext.forProgram(program);
			Address reached = ctx == null ? null : ctx.resolveUnder(whole, target);
			return reached != null && reached.getAddressSpace().equals(target.getAddressSpace());
		}

		/**
		 * A kind query over the strategy's own mirror set, answered here -- on the engine's
		 * call-site path only -- rather than by the strategy's hooks, so that direct-site scans
		 * (and every probe built on them) are classified exactly as before. Does not count as a
		 * consultation: the mirror set is fixed for the whole run, so an answer that depended on
		 * it is still a function of the call and its in-state alone and stays memoizable.
		 */
		@Override
		public boolean isLiveBankMirror(Address target) {
			return mirrors.isLiveBankMirror(target);
		}

		/** {@code true}: this is the ONLY {@code Hooks} implementation with a real
		 * {@link StateOracle} behind it (bead grm-mej.3 increment X1) -- see the interface
		 * javadoc for why every other hook must keep the default. */
		@Override
		public boolean hasStateOracle() {
			return true;
		}

		@Override
		public Map<Address, StoredValueScanner.CrossBlockProof> crossBlockProofMemo() {
			return crossBlockMemo == null ? null : crossBlockMemo.crossBlock;
		}

		/** The same per-run memo's save-slot half (bead grm-zsxz increment Z2). */
		@Override
		public StoredValueScanner.ProofMemo saveSlotMemo() {
			return crossBlockMemo;
		}
	}

	/**
	 * {@link #recoverCallArgument} with every CALLER-SIDE scan evaluated along {@code path}'s
	 * arms (bead grm-wul): the argument-register scan, the argument-cell forwarding and the
	 * A/X/Y the mini-inline env is built from all walk the arm {@code path} names at each join
	 * instead of refusing there. The scans that run INSIDE the helper (the mini-inline itself,
	 * {@link #valueSuppliedInsideHelper}) are unaffected -- the arms are joins in the caller, and
	 * those scans stop at the helper's entry before any caller join is reachable. With
	 * {@link RegisterEnv#NONE} and a {@code null} oracle this is the six-argument form exactly.
	 * <p>
	 * Also takes a {@link StateOracle} (bead grm-mej.3 increment 3): every
	 * caller-side scan may, when a PHA/PLA pairing crossed a call, resolve from the tracked state
	 * AT THE PUSH rather than at the call. {@code null} means no oracle -- the scanner's default
	 * {@code stateAt} answers {@code null} and a call-crossing pairing withdraws its in-state --
	 * which is what every pre-existing caller gets, byte-identical.
	 * <p>
	 * <b>The memo is bypassed for an oracle-dependent env.</b> {@code envCache} is keyed on
	 * (call address, {@code localIn}, arms) -- tripwire 2's re-keying from item 4 -- and that key
	 * is complete only while the scans it memoizes depend on the call's in-state alone. A scan
	 * that consulted the oracle depends on the state at another address too, so its result is
	 * computed and used but never stored: the narrowest sound rule, chosen over widening the key
	 * (which would have to name every consulted address and its state) until a measured customer
	 * needs the memo there.
	 */
	public static CallEffect recoverCallArgument(Program program, Instruction callInstr,
			HelperModel helper, BankState callSiteIn, Map<CallSiteRegKey, RegisterEnv> envCache,
			Map<Function, Integer> restoringTrampolines, RegisterEnv path, StateOracle oracle) {
		return recoverCallArgument(program, callInstr, helper, callSiteIn, envCache,
			restoringTrampolines, path, oracle, null);
	}

	/**
	 * {@link #recoverCallArgument} with the engine's per-run cross-block proof memo (bead
	 * grm-mej.3 increment X1), handed to {@code OracleHooks} so
	 * {@code CrossBlockStackPairing.crossBlockMatchingPush}'s state-free proof is computed once per
	 * {@code PLA} for the whole run rather than once per call site that happens to walk through
	 * it. {@code null} -- every caller but {@code BankDataflowEngine} -- computes fresh each time,
	 * which is the 8-argument form exactly.
	 */
	public static CallEffect recoverCallArgument(Program program, Instruction callInstr,
			HelperModel helper, BankState callSiteIn, Map<CallSiteRegKey, RegisterEnv> envCache,
			Map<Function, Integer> restoringTrampolines, RegisterEnv path, StateOracle oracle,
			StoredValueScanner.ProofMemo crossBlockMemo) {
		Integer restoredField = restoringTrampolines.get(helper.function());
		if (restoredField != null) {
			// A VERIFIED no-op (grm-mej.3): this helper puts the entry bank back before returning,
			// so the call owns nothing. Answered before argReg is even consulted, because the
			// argument is genuinely irrelevant here -- it selects the bank the INNER call runs in,
			// and that is over by the time the caller resumes. See
			// SaveRestoreTrampolines.restoresEntryBank.
			int fieldOnly = restoredField;
			if (fieldOnly == SaveRestoreTrampolines.ALL_FIELDS) {
				return new CallEffect(BankState.unknown(), 0);
			}
			// grm-mej.9: this helper restores ONE field (the biased-byte save/restore) but still
			// writes the register-select/mode fields, so the call keeps its ordinary per-site
			// effect on everything else and merely does not own the restored field. The
			// argument is irrelevant to the restored field, so the call counts as resolved.
			if (!helper.recoversPerSiteWithoutArgReg()) {
				return new CallEffect(BankState.unknown(), helper.effectMask() & ~fieldOnly);
			}
			CallEffect full = recoverPerSiteWithoutArgReg(program, callInstr, helper, callSiteIn,
				envCache, path, oracle, crossBlockMemo);
			// recoverPerSiteWithoutArgReg builds `full` with no restoreCell and no readBack, so
			// keeping them is the same as the null this used to pass.
			return full.withOwnedMask(full.ownedMask() & ~fieldOnly).withResolved(true);
		}
		if (helper.slot() != null) {
			return SlotHelpers.callEffect(program, callInstr, helper, callSiteIn, path, oracle,
				crossBlockMemo);
		}
		Character reg = helper.argReg();
		if (helper.recoversPerSiteWithoutArgReg()) {
			return recoverPerSiteWithoutArgReg(program, callInstr, helper, callSiteIn, envCache,
				path, oracle, crossBlockMemo);
		}
		if (reg == null) {
			// grm-5l14: a null argReg means HelperDiscovery.findHelpers found no plain
			// STA/STX/STY to attribute the argument to -- historically read as "no derivable
			// effect" and poisoned outright. That is right for an ordinary caller-dependent
			// write this analyzer simply cannot resolve, but wrong for a switch site whose
			// effect does not depend on any caller argument at all (MMC1's self-modifying
			// RMW reset idiom is exactly this: an INC/DEC read-modify-write, which
			// MosOperands.storeRegister never recognizes as a store register, yet the
			// reset it performs is the same regardless of what any caller passed in). Ask the
			// strategy before giving up -- see BankSwitchStrategy.callerIndependentDeposit's
			// javadoc for why this is a genuinely different case from "unknown".
			Instruction site = helper.switchSite() == null ? null
					: program.getListing().getInstructionAt(helper.switchSite());
			if (helper.strategy() != null && site != null) {
				BankSwitchStrategy.HelperDeposit indep =
					helper.strategy().callerIndependentDeposit(program, site);
				if (indep != null) {
					MechanismPlacement placement = helper.placement();
					return new CallEffect(placement.position(indep.value()),
						placement.positionMask(indep.ownedMask()),
						indep.value().knownMask() != 0, true);
				}
				CallEffect last = lastWriteFromHelperBody(program, helper);
				if (last != null) {
					return last;
				}
			}
			return new CallEffect(BankState.unknown(), helper.effectMask());
		}
		MechanismPlacement placement = helper.placement();
		int stateMask = placement.widthMask();
		// The scanner takes a BYTE mask (bead grm-ze06.1): which bits of the stored byte this
		// helper's mechanism consumes. stateMask stays the mechanism's field-local width, which
		// is what foldDeposits/depositHelperArgument speak.
		Instruction switchSite = helper.switchSite() == null ? null
				: program.getListing().getInstructionAt(helper.switchSite());
		int byteMask = argumentByteMask(program, helper, switchSite, stateMask);
		// The call's tracked in-state, narrowed to THIS helper's mechanism's field-local
		// [0, width) space -- computed once, up front, rather than where the pre-grm-mej.3 code
		// first needed it (just before the depositHelperArgument call below). Every caller-side
		// scan in this method now needs it too (grm-mej.3 item 4): a mirror-aware Hooks answers
		// hooks.resolveMirrorLoad from exactly this state, in exactly this coordinate space -- see
		// MemoryLatchBankSwitchStrategy.mirroredByte's "COORDINATE CONVERSION" javadoc for why
		// getting that space wrong is the easiest way to ship a wrong bank here.
		MechanismState localIn = placement.toLocal(callSiteIn);
		// The Hooks a scan running at THIS call site (i.e. outside helper's own instructions) may
		// use (bead grm-mej.3 item 4). NOT StoredValueScanner.Hooks.INERT any more for a strategy that overrides
		// BankSwitchStrategy.callerSideHooks() (MemoryLatchBankSwitchStrategy does, for contra's
		// c0d3 LDA $8000 at a call site) -- but StoredValueScanner.Hooks.INERT remains exactly right for
		// valueSuppliedInsideHelper and inboundArgumentCell's effectiveOperandTarget call below,
		// which run INSIDE the helper / do address computation rather than caller-side value
		// recovery, and are deliberately NOT converted.
		// Wrapped with the engine's StateOracle when one is supplied (grm-mej.3 increment 3) --
		// see the eight-argument overload's javadoc. OracleHooks is used directly (not through
		// the interface) below, where the memo needs its consultation count.
		OracleHooks oracleHooks = oracle == null ? null
				: new OracleHooks(callerHooksFor(helper), oracle, placement,
					helper.strategy() == null ? null : helper.strategy().observedMirrors(),
					crossBlockMemo);
		StoredValueScanner.Hooks callerHooks =
			oracleHooks == null ? callerHooksFor(helper) : oracleHooks;
		StoredValueScanner.Scan registerScan = StoredValueScanner.resolveStoredValueScan(program,
			callInstr, reg, localIn, byteMask, callerHooks, path);
		PartialByte local = registerScan.value();
		// bead grm-yflf: the register scan ended on a plain read-back of a live-bank mirror --
		// the caller-side restore shape (megaman2 ca12/cb60/d0c3). Kept only while the register
		// answer is the one that counts: the memory-argument fallbacks below replace the value
		// wholesale when the argument does not survive the prologue, and then the read-back
		// described nothing the helper consumed.
		StoredValueScanner.ReadBack readBack =
			registerScan.stop() == BankSwitchStrategy.ValueStop.RESTORED_BANK
					? registerScan.readBack() : null;
		// grm-mu7: what the caller left in argReg is this helper's argument only if the helper
		// still has it when the first switch site reads it. Withholding the value (rather than
		// short-circuiting the whole call) is deliberate -- it routes the call down the exact
		// path an unresolvable caller-side scan already takes, so the strategy still decides
		// which bits this site owns and poisons only those. Strategies that re-derive the value
		// inside the helper are exempt; see BankSwitchStrategy.consumesHelperArgument.
		//
		// grm-67g: the caller's byte may still reach the site THROUGH MEMORY even when it does not
		// reach it in the register -- smb3's `LDA #$1b / STA $0720 / JSR $ffc2` against a helper
		// that reloads A from $0720. So this branch makes two attempts before giving up, in the
		// order caller's-cell then helper's-own-constant, and both are strictly additive: it only
		// ever runs where the register answer was already discarded.
		// grm-jqt0: computed alongside the existing survival test, on the same register, rather
		// than as a separate pass -- see PrologueOutcome's javadoc for why "does not survive" and
		// "provably clobbered" are different questions with the same evidence. Zero cost when the
		// argument DOES survive (short-circuits before the second call), and answers a question
		// BoardBankAnalyzer needs regardless of which of the three fallback attempts below (if
		// any) goes on to recover a value anyway -- this describes the REGISTER at the call site,
		// not whether some other channel happened to compensate.
		//
		// NOTE THE DIFFERENT SPANS, which is load-bearing and was a bug in this bead's second
		// increment (rcransom FUN_fed1/FUN_fe56 asserted "no inbound argument" about helpers that
		// demonstrably take one). The survival test keeps prologueSegments, ending at firstSite,
		// because that is the span its own callers' value recovery is defined over and widening it
		// would change RECOVERED VALUES. The clobber PROOF uses clobberSegments, ending at
		// helperValueSite -- the site where the value is actually CONSUMED, which for a
		// select-data helper is switchSite and not firstSite (grm-67g). rcransom's FUN_fed1 is
		// why: its firstSite is the MMC3 SELECT write STA $8000 at $fed8, while the caller's
		// argument is read back stack-relative at $fedc (TSX / LDA $0102,X) and committed at
		// $fee2. A span ending at firstSite stops BEFORE the reload and concludes, wrongly, that
		// the register was clobbered for good.
		//
		// Widening only the PROOF's span is sound in one direction and that is the direction that
		// matters: more walked instructions can only reveal a restore, clear straightLine, or trip
		// the stack-page tripwire -- every one of which turns DEFINITELY_CLOBBERED into
		// INDETERMINATE. It cannot manufacture a clobber proof that the shorter span did not
		// already support, because this expression is guarded by the survival test above and so is
		// only ever evaluated where the argument was already known not to survive to firstSite.
		boolean argumentSurvives =
			argumentSurvivesPrologue(program, prologueSegments(helper), reg);
		// grm-oj20: a read-back left in a register the helper clobbers before its first switch site
		// describes nothing the mechanism commits, whether or not the strategy consumes the
		// recovered argument. The discard below sits under consumesHelperArgument(), which
		// MemoryLatchBankSwitchStrategy answers false (it re-derives the value inside the helper),
		// so on a memory-latch helper the A read-back used to survive while the latch committed Y
		// -- contra c0d3's LDA $FFD0,Y / STA $FFD0,Y. Right there only because the caller did TAY;
		// carrying the read-back through the index register is grm-ld68's.
		//
		// grm-mej.7: ONE exception, decided in two halves. A helper that saves the caller's
		// argument with an entry PHA, reuses the register as scratch, and reads the argument back
		// stack-relative (TSX / LDA $01nn,X) DOES commit the caller's byte -- rcransom's FUN_fed1,
		// whose every call site used to lose a correctly proven read-back here. Survival to
		// firstSite is genuinely false there (A holds the select constant at the select write),
		// and stays false: argumentSurvives feeds value recovery below, and making it true would
		// offer the caller's raw byte to the strategy as the face-value deposit. So the exception
		// lives only on the read-back: argumentReloadTransform proves the value the mechanism
		// consumes is a fixed affine function of the reloaded argument, and
		// readBackMatchesReload (after the deposit is known) proves that function is exactly the
		// read-back cell's own bank encoding, on exactly the field that cell identifies.
		ReloadTransform reloadTransform = null;
		if (!argumentSurvives && readBack != null && helper.strategy() != null) {
			reloadTransform = argumentReloadTransform(program, helper, reg);
		}
		if (!argumentSurvives && reloadTransform == null) {
			readBack = null;
		}
		// The caller's A/X/Y at the helper's entry, built at most once per call (bead grm-hsv.15
		// hoisted this from below so the inbound-register scan can share it). See the memo's
		// rules at the use below.
		Address scanStop = insideHelperEntry(helper);
		CallSiteRegKey key =
			new CallSiteRegKey(callInstr.getMinAddress(), localIn, path.armPredecessors(),
				path.callerCellLoads());
		Supplier<RegisterEnv> callerRegsOf = new Supplier<>() {
			private RegisterEnv memo;

			@Override
			public RegisterEnv get() {
				if (memo != null) {
					return memo;
				}
				RegisterEnv cached = envCache.get(key);
				if (cached == null) {
					int before = oracleHooks == null ? 0 : oracleHooks.consultations;
					cached = callSiteRegisters(program, callInstr, scanStop,
						crossableWrapperJoin(program, helper.firstSite(), scanStop), helper,
						localIn, path, callerHooks);
					if (oracleHooks == null || oracleHooks.consultations == before) {
						envCache.put(key, cached);
					}
				}
				memo = cached;
				return cached;
			}
		};
		boolean definitelyNoInboundArgument =
			(helper.strategy() == null || helper.strategy().consumesHelperArgument()) &&
				!argumentSurvives &&
				argumentDefinitelyClobbered(program, clobberSegments(helper), reg);
		// bead grm-hsv.15: argReg's own redefinition proves only that the CALLER'S argReg value is
		// gone -- the argument may have arrived in ANOTHER register and reached argReg through a
		// transfer (TYA) or a scratch-cell spill (STA $00 ... ORA $00). Metroid's c4ef takes its
		// bank in Y. Such a helper does take an inbound argument, so the "takes NO INBOUND
		// ARGUMENT" claim is withdrawn. A false veto costs only wording; see
		// inboundRegisterReaches for what it does and does not see.
		if (definitelyNoInboundArgument && helper.relay() == null &&
			inboundRegisterReaches(program, helper.entry(), helperValueSite(helper), reg)) {
			definitelyNoInboundArgument = false;
		}
		// bead grm-yflf: only meaningful once definitelyNoInboundArgument already holds -- see
		// restoreSourceCell's javadoc for why it re-derives nothing and only narrows further.
		Address restoreCell =
			definitelyNoInboundArgument ? restoreSourceCell(program, helper, reg) : null;
		if ((helper.strategy() == null || helper.strategy().consumesHelperArgument()) &&
			!argumentSurvives) {
			Address inbound = inboundArgumentCell(program, helper, reg);
			PartialByte viaCell = inbound == null ? PartialByte.unknown()
					: LocalStoreForwarding.callerCellValue(program, callInstr, inbound, localIn,
						byteMask, callerHooks, path);
			// Partial knowledge counts, matching how combine() and BitField.deposit already treat
			// a per-bit answer. Mirror-aware as of grm-mej.3 item 4 for the same reason the
			// caller-side register scan above is: this scan runs in the CALLER, outside any
			// mechanism's interpretation, and callerHooks' isMechanismWrite (when the strategy
			// overrides it) is what keeps that sound -- see BankSwitchStrategy.callerSideHooks()'s
			// javadoc. A store to the mechanism is still stepped over on the strength of being a
			// provably different cell than `inbound`; what changed is only that a LOAD of a mirror
			// encountered on the way there can now resolve instead of declining outright.
			if (viaCell.knownMask() != 0) {
				local = viaCell;
			}
			else {
				local = valueSuppliedInsideHelper(program, helper, reg, byteMask);
				if ((local.knownMask() & byteMask) != byteMask && helper.strategy() != null &&
					switchSite != null) {
					// bead grm-hsv.15: the byte may be derived from the caller's OTHER registers
					// by a transfer or a scratch-cell spill inside the helper (TYA / STA $00 /
					// ... ORA $00) -- scan the value site again with the caller's A/X/Y adopted
					// at the entry, the same mini-inline the memory-latch and select-data
					// strategies run. Only ever ADDS knowledge.
					// bead grm-hsv.14: asked whenever the helper's own answer is incomplete, not
					// only when it is empty, and the two are unioned per bit -- both are true of
					// this call. Metroid's c4b2 is the case: shadow_bits fix $25's bits 1-7 inside
					// the helper, but bit 0 comes from ORA $00, which only the caller-register
					// scan resolves; asking it only on an empty answer lost that bit.
					local = ShadowBits.unionKnown(local, valueFromCallerRegisters(program, helper,
						reg, byteMask, callerRegsOf.get()));
				}
			}
		}
		if (helper.strategy() == null || switchSite == null) {
			// grm-mej.7: no deposit here to check a reload-kept read-back against -- drop it.
			return new CallEffect(placement.position(fieldFromArgumentByte(local, stateMask)),
				helper.effectMask(), local.knownMask() != 0, definitelyNoInboundArgument, false,
				restoreCell, reloadTransform != null ||
					(readBack != null && encodedIdentifyingCell(helper, readBack.cell()))
						? null : readBack);
		}
		// helper.entry(), not function().getEntryPoint(): the mini-inline scan must stop where
		// control actually arrived. For a mid-body entry those differ, and stopping at the
		// function entry would walk the scan back through the very prologue this call skipped.
		// For a CALL-EDGE wrapper it is the relay's callee entry instead: the scan runs inside
		// the WRAPPED helper, so stopping at the wrapper's entry would let it run off the
		// helper's own entry and back into the wrapper's tail (grm-2dr increment 2).
		// (scanStop, the memo key and the lazily built callerRegs are declared above, beside the
		// inbound-register fallback that shares them -- bead grm-hsv.15.)
		RegisterEnv callerRegs = callerRegsOf.get();
		// The argument-bearing deposit, computed exactly as it was before grm-4bgh.5 -- this
		// is both the answer for a single-site helper and, for a folded one, the deposit whose
		// emptiness decides whether this CALL SITE gets a warning. See foldDeposits.
		Fold fold = foldDeposits(program, helper, switchSite, local, localIn, stateMask,
			callerRegs, (cell, mask) -> LocalStoreForwarding.callerCellValue(program, callInstr,
				cell, localIn, mask, callerHooks, path));
		if (!fold.primaryIsSwitchSite()) {
			// grm-mej.27: the last-writer fold found switchSite is NOT what is live at the return,
			// so every switchSite-derived claim above -- the read-back, the restore cell, the
			// no-inbound-argument proof -- describes a deposit the caller never sees. Drop them.
			readBack = null;
			reloadTransform = null;
			restoreCell = null;
			// The no-inbound-argument proof is re-asked of the site that IS live: whether the
			// caller's register is redefined on the linear run from the entry to it.
			Instruction live = fold.primarySite() == null ? null
					: program.getListing().getInstructionAt(fold.primarySite());
			definitelyNoInboundArgument = live != null && helper.relay() == null &&
				helper.strategy().consumesHelperArgument() &&
				Character.valueOf(reg).equals(MosOperands.storeRegister(live)) &&
				argumentDefinitelyClobbered(program,
					List.of(new PrologueSegment(helper.entry(), fold.primarySite())), reg) &&
				!inboundRegisterReaches(program, helper.entry(), fold.primarySite(), reg);
		}
		BankSwitchStrategy.HelperDeposit primary = fold.primary();
		BankSwitchStrategy.HelperDeposit deposit = fold.deposit();
		BankState positionedValue = placement.position(deposit.value());
		int positionedOwnedMask = placement.positionMask(deposit.ownedMask());
		boolean argumentResolved = argumentResolved(fold);
		// grm-mej.7, the second half: a read-back kept only on the strength of a stack-relative
		// reload survives only if the reload's transform IS the cell's encoding on the field the
		// consuming deposit owns. See readBackMatchesReload.
		if (reloadTransform != null && readBack != null &&
			!readBackMatchesReload(readBack, reloadTransform, helper, primary,
				readBack.statesAtEveryRead(addr -> statesAt(oracle, addr)))) {
			readBack = null;
		}
		StoredValueScanner.ReadBack reloadVerified = reloadTransform == null ? null : readBack;
		// bead grm-ld68: the caller-side register scan above (readBack) found no read-back of
		// its own -- it is tracking argReg, and Contra-shaped helpers clobber argReg in their
		// prologue, so grm-oj20 already discarded it -- but the STRATEGY re-evaluating its own
		// switch semantics under callerRegs (the mini-inline, depositHelperArgument's whole
		// point) may have found one on the register its mechanism ACTUALLY consumes (the index
		// register, via RegisterEnv.readBack -- see MemoryLatchBankSwitchStrategy's identity-
		// table rule). Promoted only when the argument still did not resolve: a deposit that DID
		// resolve needs no read-back explanation at all.
		if (readBack == null && primary.readBack() != null && !argumentResolved) {
			readBack = primary.readBack();
		}
		// grm-mej.7: a read-back of a NON-identity encoded cell describes what the helper commits
		// only when the helper was proved to apply that same encoding -- the reload path above,
		// whose readBackMatchesReload checked it. Every other path (argument surviving to the
		// site unchanged, the grm-ld68 index-register promotion) commits the byte some other
		// way, so "re-commits the bank READ BACK" would not be literally true there.
		@SuppressWarnings("ReferenceEquality") // the very ReadBack the reload path verified
		boolean notReloadVerified = readBack != reloadVerified;
		if (readBack != null && notReloadVerified &&
			encodedIdentifyingCell(helper, readBack.cell())) {
			readBack = null;
		}
		return new CallEffect(positionedValue, positionedOwnedMask,
			argumentResolved, definitelyNoInboundArgument, false, restoreCell,
			readBack);
	}

	/**
	 * What the RAM {@code cell} holds when {@code callInstr} executes, scanned in the CALLER under
	 * the same hooks and tracked-state narrowing {@link #recoverCallArgument} gives its own
	 * caller-side cell scan (bead grm-hb6.26, {@code banking.shadow_commits}). {@code byteMask}
	 * is the bits of the cell's byte the caller wants.
	 */
	public static PartialByte callerCellAtCall(Program program, Instruction callInstr, HelperModel helper,
			BankState callSiteIn, Address cell, int byteMask, StateOracle oracle,
			StoredValueScanner.ProofMemo crossBlockMemo) {
		MechanismPlacement placement = helper.placement();
		MechanismState localIn = placement.toLocal(callSiteIn);
		StoredValueScanner.Hooks hooks = oracle == null ? callerHooksFor(helper)
				: new OracleHooks(callerHooksFor(helper), oracle, placement,
					helper.strategy() == null ? null : helper.strategy().observedMirrors(),
					crossBlockMemo);
		return LocalStoreForwarding.callerCellValue(program, callInstr, cell, localIn, byteMask,
			hooks, RegisterEnv.NONE);
	}

	/**
	 * {@link #recoverCallArgument} for a model with no argument register whose strategy deposits
	 * per site (bead grm-fekc; see {@link HelperModel#recoversPerSiteWithoutArgReg}).
	 * <p>
	 * <b>No face-value argument is offered to any site</b>, the switch site included. With no
	 * {@code argReg} there is no register whose caller-side value could honestly be called the
	 * argument, and guessing one is exactly the stale-argument hazard grm-mu7 guards: tmnt3's
	 * {@code FUN_8705} stores {@code A} at {@code $870C} and {@code A+1} at {@code $8718}, so the
	 * caller's raw {@code A} offered to the max-address site would deposit the wrong R6. Every
	 * site instead re-derives its stored byte under {@code callerRegs} -- the
	 * {@code SelectDataBankSwitchStrategy} mini-inline (grm-4bgh.4), which already walks
	 * {@code CLC / ADC #$01} -- and {@link #foldDeposits} combines them under its usual
	 * unconditional-sites guard.
	 * <p>
	 * The read-back, reload and inbound-cell refinements of the register path are not attempted:
	 * each is defined over a named argument register. {@code argumentResolved} is decided by
	 * {@link #argumentResolved(Fold)} exactly as on that path, so a call whose switch site owns
	 * bits it still resolves nothing for keeps its warning.
	 */
	private static CallEffect recoverPerSiteWithoutArgReg(Program program, Instruction callInstr,
			HelperModel helper, BankState callSiteIn, Map<CallSiteRegKey, RegisterEnv> envCache,
			RegisterEnv path, StateOracle oracle,
			StoredValueScanner.ProofMemo crossBlockMemo) {
		Instruction switchSite = program.getListing().getInstructionAt(helper.switchSite());
		if (switchSite == null) {
			return new CallEffect(BankState.unknown(), helper.effectMask());
		}
		MechanismPlacement placement = helper.placement();
		int stateMask = placement.widthMask();
		MechanismState localIn = placement.toLocal(callSiteIn);
		OracleHooks oracleHooks = oracle == null ? null
				: new OracleHooks(callerHooksFor(helper), oracle, placement,
					helper.strategy().observedMirrors(), crossBlockMemo);
		StoredValueScanner.Hooks callerHooks =
			oracleHooks == null ? callerHooksFor(helper) : oracleHooks;
		Address scanStop = insideHelperEntry(helper);
		CallSiteRegKey key =
			new CallSiteRegKey(callInstr.getMinAddress(), localIn, path.armPredecessors(),
				path.callerCellLoads());
		RegisterEnv callerRegs = envCache.get(key);
		if (callerRegs == null) {
			int before = oracleHooks == null ? 0 : oracleHooks.consultations;
			callerRegs = callSiteRegisters(program, callInstr, scanStop,
				crossableWrapperJoin(program, helper.firstSite(), scanStop), helper, localIn,
				path, callerHooks);
			if (oracleHooks == null || oracleHooks.consultations == before) {
				envCache.put(key, callerRegs);
			}
		}
		Fold fold = foldDeposits(program, helper, switchSite, PartialByte.unknown(), localIn,
			stateMask, callerRegs, (cell, mask) -> LocalStoreForwarding.callerCellValue(program,
				callInstr, cell, localIn, mask, callerHooks, path));
		BankSwitchStrategy.HelperDeposit deposit = fold.deposit();
		return new CallEffect(placement.position(deposit.value()),
			placement.positionMask(deposit.ownedMask()), argumentResolved(fold), false);
	}

	/**
	 * Whether {@code fold}'s call site lost no bank information -- the warning's question (see
	 * {@link #foldDeposits}' "primary decides the WARNING" paragraph). Normally that is whether
	 * {@code primary} resolved anything. The one exception (bead grm-lwvc) is a primary that OWNS
	 * nothing: a select-data write to an untracked register, a verified no-op. It consumed no
	 * argument, so "the argument was not recovered" describes nothing; the call is resolved
	 * exactly when the fold knows every bit the helper's other sites own. tmnt3's {@code FUN_f5a6}
	 * is the shape: six CHR select/data pairs, whose only owned bits are the select and mode
	 * fields its own constants supply. A primary that owns any bit -- rcransom's
	 * {@code FUN_fed1} R7 write, the 43-warning census grm-4bgh.5 guards -- is unaffected.
	 */
	private static boolean argumentResolved(Fold fold) {
		BankSwitchStrategy.HelperDeposit primary = fold.primary();
		if (primary.value().knownMask() != 0 || primary.ownedMask() != 0) {
			return primary.value().knownMask() != 0;
		}
		BankSwitchStrategy.HelperDeposit deposit = fold.deposit();
		return (deposit.ownedMask() & ~deposit.value().knownMask()) == 0;
	}

	/** Whether {@code cell} is a ROM-identifying byte with a NON-identity encoding in
	 *  {@code helper}'s strategy's observed mirrors (grm-km4f's shift form). */
	private static boolean encodedIdentifyingCell(HelperModel helper, Address cell) {
		if (helper.strategy() == null || cell == null) {
			return false;
		}
		BankMirrors mirrors = helper.strategy().observedMirrors();
		BankMirrors.IdentifyingEncoding encoding =
			mirrors == null ? null : mirrors.identifyingEncoding(cell);
		if (encoding != null && encoding.isAlias()) {
			// grm-mej.18: an ALIAS byte is committed as read -- no encoding to re-apply -- so it
			// describes what the helper commits exactly when the helper commits the field the
			// cell's window belongs to. Membership is still checked where the note is worded.
			BoardDescriptorModel.FieldSpec field = mirrors.identifyingField(cell);
			return field == null ||
				(helper.effectMask() & field.positionedMask()) != field.positionedMask();
		}
		return encoding != null && !encoding.isIdentity();
	}

	/**
	 * The helper's deposit: one per RECOGNIZED SITE for a strategy that says its sites are
	 * independent, folded in address order; otherwise the single {@code switchSite} deposit this
	 * method has always produced (bead grm-4bgh.5).
	 * <p>
	 * <b>Why one site is not always enough.</b> {@code HelperModel.switchSite} is the
	 * max-address site, a PROXY for "the last recognized write on the path to the return", and
	 * that is exactly right for a serial-shift chain whose five writes commit one value. It has
	 * no correct answer for a helper that deposits into SEVERAL fields from one argument:
	 * rcransom's {@code FUN_fed1} sets R6 = A*2 at {@code $FEE2} and R7 = A*2+1 at {@code $FEF5},
	 * and the proxy picks {@code $FEF5}, so the R6 deposit -- the one that actually resolves --
	 * is never consulted. There is no single site that could be picked instead: both deposits
	 * are real and neither summarizes the other. Which shape a mechanism has is
	 * {@link BankSwitchStrategy#depositsPerSite}'s question, not something this method guesses
	 * from the site count.
	 * <p>
	 * <b>The fold's semantics are execution semantics.</b> Sites are visited in ascending
	 * address order and a later site OVERWRITES an earlier one on the bits it owns
	 * ({@link BankDataflowEngine#overwrite}, the same per-bit replace the engine already uses to
	 * fold a mechanism's effect into a state), while {@code ownedMask} accumulates as a union.
	 * fed1 relies on both halves of that: its two select writes deposit the same field with
	 * different values ({@code $06} then {@code $07}) and the later one must win, while its two
	 * data writes own disjoint fields and must both survive.
	 * <p>
	 * <b>EVERY FOLDED SITE OWNS WHAT IT WRITES, RESOLVED OR NOT -- unresolved ownership is
	 * HONEST POISON and is kept.</b> This was measured both ways, and the losing variant is
	 * instructive. Restricting a folded-in site to the bits it actually RESOLVED
	 * ({@code ownedMask & value.knownMask()}) preserves more prior knowledge and reads as the
	 * conservative choice, but it makes the annotation LIE: at rcransom's {@code $C08E} the
	 * comment then renders {@code r6=0} as known, echoing the dataflow's prior belief, at a
	 * call to {@code FUN_fed1} -- a helper that demonstrably WRITES r6 (as {@code A*2}) with a
	 * value this site could not recover. A bit a helper writes is not a bit the caller still
	 * knows. The apparent cost of poisoning -- rcransom's {@code $B80B} losing {@code select}
	 * and {@code r6}, both previously "known" -- is on inspection not a cost at all: an
	 * intervening {@code fed1} call really does clobber those fields with an unrecoverable
	 * value, so the knowledge being lost was already wrong. Precision that survives only
	 * because a write went unmodeled is not precision.
	 * <p>
	 * <b>{@code primary} decides the WARNING, not the folded result.</b> A call whose helper
	 * writes a select register from its own constant now KNOWS something even when the caller's
	 * argument was not recovered at all -- and {@code BankAnnotationAdapter.annotateOrWarn}
	 * warns on "nothing is known", which that would silently satisfy. Measured on rcransom, the
	 * first version of this bead dropped its warning count from 43 to 5 while every one of those
	 * sites' actual bank fields stayed unresolved, quietly shrinking the very census grm-nqxt is
	 * adjudicating. So {@link CallEffect#argumentResolved} reports whether {@code primary} --
	 * the deposit at the site that consumes the caller's argument -- resolved anything, and
	 * {@code BoardBankAnalyzer} warns off that. The comment still renders from the richer folded
	 * state, so such a site now carries BOTH a warning and a partial annotation: the warning
	 * says the argument was not recovered, and the comment says what the helper's own body
	 * established regardless.
	 * <p>
	 * <b>The fold requires the sites to RUN UNCONDITIONALLY, and that is a soundness condition
	 * rather than a tidiness one</b> -- see {@link #sitesRunUnconditionally}. Folding asserts
	 * that every site executed on this call; two mechanism writes on opposite arms of a branch
	 * would have exactly one of them execute, and depositing both would ship a value from a path
	 * that did not run. When the guard declines, this falls back to the single-site deposit,
	 * which is no worse than the behaviour before this bead.
	 * <p>
	 * <b>THE FACE-VALUE ARGUMENT IS OFFERED TO AT MOST ONE SITE, and this is a soundness rule,
	 * not a refinement.</b> {@code argValue} is a claim about ONE deposit: a
	 * {@code HelperModel} carries one {@code argReg} and the convention that the register holds
	 * the field value itself. Handing the same byte to several independent deposits asserts
	 * that every field this helper writes receives that same value, which is exactly the
	 * assumption bead grm-4bgh was filed to say is wrong. The amplification is real and was
	 * measured while writing this bead's tests: {@link #valueSuppliedInsideHelper} scans back
	 * from the helper's value site with {@link StoredValueScanner.Hooks#INERT}, which steps straight over an earlier
	 * mechanism write (a plain {@code STA} does not touch the register being resolved), so it
	 * can return a constant that belongs to a DIFFERENT site -- an earlier select write's own
	 * {@code LDA #imm}, say. Under an unrestricted fold that stray constant would be deposited
	 * verbatim into every field at once.
	 * <p>
	 * So only {@code switchSite} -- the site this model already summarized before grm-4bgh.5,
	 * and the only one with any prior claim to the recovered byte -- is offered {@code local},
	 * as {@code primary}, computed by {@link #recoverCallArgument} before this method is even
	 * called. Every other site is passed {@link BankState#unknown()} and must earn its value
	 * from its own body under the caller's registers, which is precisely what
	 * {@code SelectDataBankSwitchStrategy}'s {@code callerRegs} mini-inline (grm-4bgh.4) does
	 * and what makes rcransom's {@code $FEE2} resolve to {@code A*2} rather than to {@code A}.
	 * The rule also makes the fold a strict superset of the old behaviour at {@code switchSite}
	 * itself: that site's deposit is byte-identical to what it was.
	 * <p>
	 * <b>Each site's {@code inState} is THREADED: the call's {@code localIn} overwritten by
	 * every earlier site's deposit</b> (bead grm-fekc). This was once left out on the grounds
	 * that the one thing it buys -- a data write routed by a select the same helper set -- is
	 * already answered by {@code selectSuppliedInsideHelper}. It buys a second thing that is not:
	 * a site whose VALUE reads a bank mirror. nesmmc3mirrortest's CrossCopy sets r7 = 4 and then
	 * commits {@code LDA $A100} (R7's identifying byte) into r6; evaluated against the call's
	 * in-state, that read answers whatever r7 was at the CALL (3), not the 4 the helper itself
	 * latched two writes earlier. An unresolved earlier deposit threads as unknown on the bits it
	 * owns, so threading never manufactures knowledge the unthreaded state lacked on those bits.
	 * {@code primary} is re-evaluated under the threaded state too, still the only site offered
	 * {@code argValue}; the unthreaded deposit is used only when nothing precedes it.
	 */
	private static Fold foldDeposits(Program program, HelperModel helper, Instruction switchSite,
			PartialByte argValue, MechanismState localIn, int stateMask, RegisterEnv callerRegs,
			CallerCell callerCell) {
		BankSwitchStrategy strategy = helper.strategy();
		BankSwitchStrategy.HelperDeposit primary = strategy.depositHelperArgument(program,
			switchSite, argValue, localIn, stateMask, callerRegs);
		List<Address> sites = helper.sites();
		if (!strategy.depositsPerSite() || sites.size() < 2) {
			return new Fold(primary, primary, true, null);
		}
		if (!sitesRunUnconditionally(program, sites)) {
			// grm-mej.27: the straight-line fold is unavailable, so ask which sites are actually
			// live at the returns rather than trusting the max-address proxy. A decline there
			// keeps the single-site answer this branch has always given.
			Fold lastWriters = lastWriterFold(program, helper, argValue, localIn, stateMask,
				callerRegs, callerCell);
			return lastWriters != null ? lastWriters : new Fold(primary, primary, true, null);
		}
		Listing listing = program.getListing();
		MechanismState value = MechanismState.unknown();
		int owned = 0;
		// primary is folded in at ITS OWN position in address order, not used as the base the
		// other sites are laid over (grm-fekc). switchSite is the max-address site, so seeding
		// with it let every EARLIER site overwrite it -- invisible on rcransom's fed1, whose
		// sites write disjoint fields, but wrong on tmnt3's FUN_919e: R7 = #$3a at $91b7, then
		// R7 = the saved $a000 byte at $91c7, and the stale $3a won.
		for (Address siteAddr : sites) {
			MechanismState threadedIn = MechanismState.overwrite(localIn, value, owned);
			BankSwitchStrategy.HelperDeposit deposit;
			if (siteAddr.equals(helper.switchSite())) {
				// the only site offered argValue
				if (owned != 0) {
					primary = strategy.depositHelperArgument(program, switchSite, argValue,
						threadedIn, stateMask, callerRegs);
				}
				deposit = primary;
			}
			else {
				Instruction site = listing.getInstructionAt(siteAddr);
				if (site == null) {
					// No instruction to interpret. Cannot happen for a site findHelpers
					// recorded, but claiming a field on the strength of an address alone is
					// exactly the kind of guess this engine refuses: skip it, owning nothing.
					continue;
				}
				deposit = strategy.depositHelperArgument(program, site, PartialByte.unknown(),
					threadedIn, stateMask, callerRegs);
			}
			int siteOwned = deposit.ownedMask();
			MechanismState scoped = new MechanismState(deposit.value().knownMask() & siteOwned,
				deposit.value().bits() & siteOwned);
			value = MechanismState.overwrite(value, scoped, siteOwned);
			owned |= siteOwned;
		}
		return new Fold(new BankSwitchStrategy.HelperDeposit(owned, value), primary, true, null);
	}

	/**
	 * {@link #foldDeposits}' result: the folded deposit, and the deposit that decides the warning.
	 * {@code primaryIsSwitchSite} is {@code false} only when {@link #lastWriterFold} found that
	 * {@code switchSite} is not live at the helper's returns, so {@code primary} is a different
	 * site's deposit (or an empty one) and nothing derived from {@code switchSite} applies.
	 * {@code primarySite} is then that other site's address, or {@code null} when no winner
	 * commits a bank value.
	 */
	record Fold(BankSwitchStrategy.HelperDeposit deposit, BankSwitchStrategy.HelperDeposit primary,
			boolean primaryIsSwitchSite, Address primarySite) {}

	/**
	 * The effect of a helper that leaves its field at a value from its own body, whatever it wrote
	 * before (bead grm-s91l), or null when that is not proved. For a model with no argument
	 * register: its writes store different registers, so there is no one argument to look for, but
	 * only the last write matters after the call. Wizards &amp; Warriors' {@code FUN_032d} stores
	 * A, copies X bytes from that bank, then stores X, which its loop left at 0.
	 * <p>
	 * Needs a mechanism where each write commits the whole field, and a body that
	 * {@link HelperLastWriters} can follow to its returns with no call, no way out that is not a
	 * return, and a write on every path. Where several writes can be the last one, only the bits
	 * they agree on are known.
	 */
	private static CallEffect lastWriteFromHelperBody(Program program, HelperModel helper) {
		BankSwitchStrategy strategy = helper.strategy();
		List<Address> sites = helper.sites();
		if (!strategy.eachWriteCommitsWholeField() || helper.relay() != null ||
			sites.size() > HelperLastWriters.MAX_SITES) {
			return null;
		}
		HelperLastWriters.Cfg cfg = HelperLastWriters.build(program, helper.entry());
		if (cfg == null || cfg.exits().isEmpty() || !cfg.calls().isEmpty() ||
			!cfg.leaves().isEmpty()) {
			return null;
		}
		int[] masks = new int[sites.size()];
		boolean[] exact = new boolean[sites.size()];
		java.util.Arrays.fill(masks, 1);
		java.util.Arrays.fill(exact, true);
		// Every write commits the whole field, so one bit stands for all of them.
		long writers = HelperLastWriters.writersAtExits(cfg, sites, masks, exact, 1)[0];
		if ((writers & (HelperLastWriters.ENTRY | HelperLastWriters.CALL)) != 0) {
			return null;
		}
		MechanismPlacement placement = helper.placement();
		int stateMask = placement.widthMask();
		RegisterEnv insideOnly = RegisterEnv.entryStopOnly(helper.entry());
		int known = stateMask;
		Integer bits = null;
		for (int i = 0; i < sites.size(); i++) {
			if ((writers & (1L << (2 + i))) == 0) {
				continue;
			}
			Instruction site = program.getListing().getInstructionAt(sites.get(i));
			Character reg = site == null ? null : MosOperands.storeRegister(site);
			if (reg == null) {
				return null;
			}
			PartialByte stored = StoredValueScanner.resolveStoredValue(program, site, reg,
				MechanismState.unknown(), argumentByteMask(program, helper, site, stateMask),
				StoredValueScanner.Hooks.INERT, insideOnly);
			MechanismState value = strategy.depositHelperArgument(program, site, stored,
				MechanismState.unknown(), stateMask, insideOnly).value();
			known &= value.knownMask();
			if (bits != null) {
				known &= ~(bits ^ value.bits());
			}
			bits = value.bits();
		}
		if (bits == null || known == 0) {
			return null;
		}
		return new CallEffect(placement.position(new MechanismState(known, bits & known)),
			placement.positionMask(stateMask), true, true);
	}

	/**
	 * The caller-side half of a per-site cell recovery (bead grm-mej.27): the byte the CALLER
	 * left in {@code cell}, at the bits {@code byteMask} names, read from the call site exactly as
	 * {@link #recoverCallArgument}'s single-site inbound-cell path reads it.
	 */
	@FunctionalInterface
	interface CallerCell {
		PartialByte valueAt(Address cell, int byteMask);
	}

	/**
	 * The deposit for a per-site helper whose sites do NOT run straight-line, built from the sites
	 * that are LAST WRITER on every path to a return (bead grm-mej.27; see
	 * {@link HelperLastWriters} for the analysis and why the max-address proxy failed). {@code null}
	 * when the analysis declines, and the caller keeps the single-site deposit.
	 * <p>
	 * <b>Ownership covers every bit any reachable site may write, resolved or not.</b> A bit whose
	 * exit writer set is one exact site takes that site's deposit; a bit written on some paths but
	 * not others, by different sites on different paths, or possibly by a call, is OWNED with an
	 * unknown value. That is this file's standing rule ("a bit a helper writes is not a bit the
	 * caller still knows"), and it is what stops the caller's stale select and R6 surviving a call
	 * that demonstrably rewrites both. A bit no site writes on any path stays the caller's.
	 * <p>
	 * <b>Winners are evaluated against a POISONED base, not threaded.</b> Each winning site's
	 * in-state is the call's {@code localIn} with every bit any reachable site may write made
	 * unknown -- or wholly unknown when the body makes a call this walk does not follow. On a
	 * branching body there is no single order to thread deposits in, and the poisoned base is
	 * what every path agrees on. The cost is only the mirror-read refinement threading buys
	 * straight-line folds (see {@link #foldDeposits}); nothing it gives up was sound here.
	 * <p>
	 * <b>The face-value rule is unchanged.</b> {@code argValue} is still offered to
	 * {@code switchSite} and to no other site -- and only when {@code switchSite} wins. Every other
	 * winner gets {@link PartialByte#unknown()}, or a value from its OWN straight-line load of a
	 * caller-written cell ({@link #cellSourcedSiteValue}). That second channel does not break the
	 * rule, because the rule exists to stop ONE register's byte being claimed by several deposits;
	 * a cell value is per-site evidence -- this site's own instructions name the cell its stored
	 * byte was loaded from, and nothing else is claimed for any other site.
	 * <p>
	 * {@code primary} -- the deposit that decides the call site's warning -- is {@code switchSite}'s
	 * when it wins, as before. Otherwise it is the highest-addressed winner that commits a BANK
	 * value ({@link BankSwitchStrategy#bankFieldCommittedBySite} {@code > 0}), never a select or
	 * mode write: the helper's own constant there must not suppress the warning that says the bank
	 * itself was not recovered. With no such winner it is empty, and the call warns.
	 */
	private static Fold lastWriterFold(Program program, HelperModel helper, PartialByte argValue,
			MechanismState localIn, int stateMask, RegisterEnv callerRegs, CallerCell callerCell) {
		BankSwitchStrategy strategy = helper.strategy();
		List<Address> sites = helper.sites();
		if (sites.size() > HelperLastWriters.MAX_SITES) {
			return null;
		}
		HelperLastWriters.Cfg cfg = HelperLastWriters.build(program, insideHelperEntry(helper));
		// A body whose every path LEAVES it (no plain return of its own -- a far-jump trampoline,
		// say) is not a commit routine this summary describes: keep the single-site answer.
		if (cfg == null || cfg.exits().isEmpty()) {
			return null;
		}
		Listing listing = program.getListing();
		int n = sites.size();
		Instruction[] siteInstrs = new Instruction[n];
		int[] masks = new int[n];
		boolean[] exact = new boolean[n];
		int mayWritten = 0;
		for (int i = 0; i < n; i++) {
			siteInstrs[i] = listing.getInstructionAt(sites.get(i));
			if (siteInstrs[i] == null) {
				return null;
			}
			// Ownership only: which bits this site writes does not depend on the byte it stores.
			masks[i] = strategy.depositHelperArgument(program, siteInstrs[i], PartialByte.unknown(),
				MechanismState.unknown(), stateMask).ownedMask() & stateMask;
			exact[i] = strategy.bankFieldCommittedBySite(program, siteInstrs[i]) != -1;
			if (cfg.succs().containsKey(sites.get(i))) {
				mayWritten |= masks[i];
			}
		}
		long[] writers = HelperLastWriters.writersAtExits(cfg, sites, masks, exact, stateMask);
		if (CALL_TRACE && !cfg.calls().isEmpty()) { // GRM_HLW_CALL, see CALL_TRACE
			HelperLastWriters.Cfg noCalls = new HelperLastWriters.Cfg(cfg.entry(), cfg.succs(),
				cfg.preds(), cfg.exits(), Set.of(), cfg.leaves());
			long[] alt = HelperLastWriters.writersAtExits(noCalls, sites, masks, exact, stateMask);
			int now = 0;
			int could = 0;
			for (int b = 0; b < 32; b++) {
				if (Long.bitCount(writers[b]) == 1 && (writers[b] & 3L) == 0 &&
					exact[Long.numberOfTrailingZeros(writers[b]) - 2]) {
					now |= 1 << b;
				}
				if (Long.bitCount(alt[b]) == 1 && (alt[b] & 3L) == 0 &&
					exact[Long.numberOfTrailingZeros(alt[b]) - 2]) {
					could |= 1 << b;
				}
			}
			ghidra.util.Msg.info(HelperArgumentRecovery.class, String.format(
				"GRM_HLW_CALL prog=%s helper=%s calls=%s claimedNow=%x claimedIfCallsClean=%x",
				program.getName(), cfg.entry(), cfg.calls(), now, could));
		}
		int owned = 0;
		int[] claimed = new int[n];
		for (int b = 0; b < 32; b++) {
			long set = writers[b];
			if (set == 0 || set == HelperLastWriters.ENTRY) {
				continue; // outside the mechanism, or never written: the caller's value survives
			}
			owned |= 1 << b;
			if (Long.bitCount(set) == 1 && (set & (HelperLastWriters.ENTRY |
				HelperLastWriters.CALL)) == 0) {
				int i = Long.numberOfTrailingZeros(set) - 2;
				if (exact[i]) {
					claimed[i] |= 1 << b;
				}
			}
		}
		MechanismState base = cfg.calls().isEmpty()
				? MechanismState.overwrite(localIn, MechanismState.unknown(), mayWritten)
				: MechanismState.unknown();
		int knownMask = 0;
		int bits = 0;
		BankSwitchStrategy.HelperDeposit primary = null;
		boolean primaryIsSwitchSite = false;
		Address primarySite = null;
		for (int i = 0; i < n; i++) {
			if (claimed[i] == 0) {
				continue;
			}
			boolean isSwitchSite = sites.get(i).equals(helper.switchSite());
			PartialByte arg = isSwitchSite && argValue.knownMask() != 0 ? argValue
					: cellSourcedSiteValue(program, helper, cfg, siteInstrs[i], stateMask,
						callerCell);
			BankSwitchStrategy.HelperDeposit deposit = strategy.depositHelperArgument(program,
				siteInstrs[i], arg, base, stateMask, callerRegs);
			int keep = claimed[i] & deposit.ownedMask() & deposit.value().knownMask();
			knownMask = (knownMask & ~claimed[i]) | keep;
			bits = (bits & ~claimed[i]) | (deposit.value().bits() & keep);
			if (isSwitchSite) {
				primary = deposit;
				primaryIsSwitchSite = true;
			}
			else if (!primaryIsSwitchSite &&
				strategy.bankFieldCommittedBySite(program, siteInstrs[i]) > 0) {
				primary = deposit; // ascending order: the last one assigned is the highest
				primarySite = sites.get(i);
			}
		}
		if (primary == null) {
			primary = new BankSwitchStrategy.HelperDeposit(0, MechanismState.unknown());
		}
		return new Fold(new BankSwitchStrategy.HelperDeposit(owned,
			new MechanismState(knownMask, bits)), primary, primaryIsSwitchSite,
			primaryIsSwitchSite ? null : primarySite);
	}

	/**
	 * The byte {@code site} stores, when its own straight-line load from the helper's entry names a
	 * RAM cell the CALLER filled -- {@code LDA $f4 / STA $f2 / STA $8001} after a caller's
	 * {@code STX $f4} (bead grm-mej.27). {@link PartialByte#unknown()} otherwise.
	 * <p>
	 * The cell comes from {@link #inboundArgumentCell} run to THIS site rather than to the model's
	 * value site: a linear run from the entry, the register last plainly loaded from that cell, no
	 * write the walk can see landing on it, no call, no branch, nothing at or above the stack
	 * floor. On top of that, no instruction after the entry on that run may be a join -- control
	 * arriving mid-run from elsewhere in the helper would have skipped the load.
	 * <p>
	 * <b>When the helper's entry is itself a join</b> (a back-edge re-enters it, so the run may be
	 * executed again after other helper code), the caller's byte must still be in the cell on that
	 * second pass. A placeable store to the cell anywhere in the helper's body declines. Calls the
	 * body makes and stores this scanner cannot place are ASSUMED not to write the cell: an
	 * OWNER-ACCEPTED PREMISE for the deferred-work path of a commit-from-shadow helper (grm-mej.27,
	 * 2026-10-18), whose motivating case re-enters its own entry only after running a sound driver
	 * in another bank -- code this analyzer cannot follow -- and re-commits from the same shadows.
	 * It is not proved. If a shipped helper's back-edge path does rewrite its shadow cell through a
	 * call or an indexed store, this channel reports the caller's value where the truth is the
	 * rewritten one, and this is where to look.
	 */
	private static PartialByte cellSourcedSiteValue(Program program, HelperModel helper,
			HelperLastWriters.Cfg cfg, Instruction site, int stateMask, CallerCell callerCell) {
		if (callerCell == null || helper.relay() != null) {
			return PartialByte.unknown();
		}
		Character reg = MosOperands.storeRegister(site);
		Address entry = cfg.entry();
		Address cell = reg == null ? null
				: inboundArgumentCell(program, entry, site.getMinAddress(), reg);
		if (cell == null) {
			return PartialByte.unknown();
		}
		// inboundArgumentCell proved the run is linear by address; check nothing joins it.
		Listing listing = program.getListing();
		Instruction cur = listing.getInstructionAt(entry);
		while (cur != null && !cur.getMinAddress().equals(site.getMinAddress())) {
			Address next = cur.getFallThrough();
			List<Address> preds = next == null ? null : cfg.preds().get(next);
			if (preds == null || preds.size() != 1 || !preds.get(0).equals(cur.getMinAddress())) {
				return PartialByte.unknown();
			}
			cur = listing.getInstructionAt(next);
		}
		if (cur == null) {
			return PartialByte.unknown();
		}
		if (cfg.hasInternalPredecessor(entry)) {
			// The owner-accepted premise above covers calls and unplaceable stores only.
			for (Address a : cfg.succs().keySet()) {
				Instruction instr = listing.getInstructionAt(a);
				if (instr != null && LocalStoreForwarding.writesMemory(instr) &&
					cell.equals(StoredValueScanner.effectiveOperandTarget(program, instr, StoredValueScanner.Hooks.INERT,
						RegisterEnv.NONE))) {
					return PartialByte.unknown();
				}
			}
		}
		return callerCell.valueAt(cell, argumentByteMask(program, helper, site, stateMask));
	}

	/**
	 * Whether every one of {@code sites} runs on every call that reaches the first of them --
	 * the precondition {@link #foldDeposits} needs before it may attribute all their deposits to
	 * one call.
	 * <p>
	 * The test is deliberately blunt: walk the instructions from the lowest site to the highest
	 * and require a contiguous FALL-THROUGH chain containing no jump of any kind. A conditional
	 * branch in the span could skip a later site; an unconditional one could skip it or leave
	 * the body entirely; a gap in the disassembly is bytes whose control flow is unknown, which
	 * is not the same as harmless. A CALL is permitted -- it returns to the next instruction, so
	 * the later sites still run, and whatever it does to the registers is the per-site scan's
	 * problem, which that scan already declines on.
	 * <p>
	 * An incoming branch INTO the span (a control-flow join) is deliberately NOT disqualifying.
	 * It means some other path reaches the middle of this body, but it does not remove any site
	 * from the path THIS call takes, which is the only claim the fold makes. A call that enters
	 * mid-body is a different model entirely -- see {@code HelperDiscovery.midBodyEntryHelper},
	 * whose own admission test asks the corresponding question for that case.
	 * <p>
	 * Any missing instruction, any address-space mismatch, or any site outside the walked span
	 * declines, in keeping with this file's standing rule that a false decline costs one
	 * annotation while a false accept ships a wrong bank.
	 */
	private static boolean sitesRunUnconditionally(Program program, List<Address> sites) {
		Address first = sites.get(0);
		Address last = sites.get(sites.size() - 1);
		if (first == null || last == null
				|| !first.getAddressSpace().equals(last.getAddressSpace())) {
			return false;
		}
		Listing listing = program.getListing();
		Instruction instr = listing.getInstructionAt(first);
		if (instr == null) {
			return false;
		}
		Set<Address> wanted = new LinkedHashSet<>(sites);
		wanted.remove(first);
		while (!instr.getMinAddress().equals(last)) {
			if (instr.getFlowType().isJump()) {
				return false; // a branch could route around a later site
			}
			Address fallThrough = instr.getFallThrough();
			if (fallThrough == null) {
				return false; // no straight-line successor: the walk cannot continue
			}
			Instruction next = listing.getInstructionAt(fallThrough);
			if (next == null) {
				return false; // undisassembled bytes: unknown control flow, not harmless
			}
			wanted.remove(next.getMinAddress());
			instr = next;
		}
		return wanted.isEmpty();
	}

	/*
	 * Whether a value the CALLER left in {@code reg} is still there when the helper's first
	 * recognized switch site reads it -- the soundness precondition for
	 * {@link #recoverCallArgument} handing that value to a strategy that takes it at face
	 * value (grm-mu7).
	 * <p>
	 * <b>The bound is {@code firstSite}, emphatically not {@code switchSite}.</b> The argument
	 * has to survive as far as the FIRST site because that is where the mechanism consumes it;
	 * what happens after is the mechanism's own business, and a serial-shift chain's
	 * {@code STA/LSR A/STA/...} clobbers A four times between its first write and its last by
	 * design. Walking to {@code switchSite} would therefore decline every serial-shift helper
	 * on the planet -- it would "fix" this bug by disabling the feature.
	 * <p>
	 * <b>{@code entry}, not the function's entry point.</b> The prologue this must inspect is
	 * the part of it a given call actually runs. Bionic Commando's {@code FUN_dca8} is exactly
	 * why: entering at {@code $DCA8} runs {@code LDA $65} and the caller's A is irrelevant,
	 * while entering at {@code $DCAA} -- the mid-body entry its jump table really uses -- skips
	 * that load and takes the bank in A. One function, two answers, told apart by nothing but
	 * this address; a mid-body entry equal to {@code firstSite} walks an empty range and
	 * correctly keeps its argument.
	 * <p>
	 * Declining conditions, all conservative -- a false decline costs one annotation, a false
	 * accept ships a wrong bank:
	 * <ul>
	 * <li><b>Anything that writes {@code reg}</b>, asked of the language rather than a mnemonic
	 * list so an undocumented or synthetic opcode cannot slip past.</li>
	 * <li><b>Any call</b>: the callee's register effects are not modeled here at all.</li>
	 * <li><b>A gap in the disassembly</b>, i.e. the walk cannot reach {@code firstSite} through
	 * contiguous instructions. Undisassembled bytes in the middle of a helper body are bytes
	 * whose register effects are unknown, which is not the same as harmless.</li>
	 * <li><b>A missing {@code firstSite}</b> -- {@code HelperDiscovery.findHelpers}' multi-mechanism
	 * degrade case, where the model no longer describes one coherent mechanism and there is nothing
	 * meaningful to walk to.</li>
	 * </ul>
	 * <b>A CLOBBER IS NOT A LOSS WHEN THE PROLOGUE SAVED THE ARGUMENT FIRST.</b> This is not a
	 * refinement, it is the difference between working and not working, and it was measured the
	 * expensive way: the first version of this method tested only "does anything write
	 * {@code reg}", and that silently destroyed three real ROMs. Castlevania 2's {@code FUN_c187},
	 * byte-exact:
	 * <pre>
	 *   c187  PHA            ; save the caller's bank argument
	 *   c188  LDA #$01       ; the naive test declines HERE
	 *   c18a  STA $0103
	 *   c18d  PLA            ; ...but this puts the argument back
	 *   c18e  STA $FFFF      ; firstSite: the chain consumes A, correctly
	 * </pre>
	 * The argument survives perfectly well -- across the stack. Declining cost Kid Icarus all 215
	 * of its overlay instructions, Dodgeball all 10692 of its, and Castlevania 2 both of its bank
	 * comments; the synthetic goldens all passed, because none of them saves and restores.
	 * <p>
	 * So the walk carries an abstract state instead of a single flag: whether {@code reg} still
	 * holds the caller's value, a shadow stack of which pushed bytes ARE that value, and the set
	 * of memory cells it was stored to and not yet overwritten. {@code PHA} pushes the current
	 * answer, {@code PLA} pops it back, and {@code PHP}/{@code PLP} are modelled purely to keep
	 * the depth honest so an interleaved status push cannot make a later {@code PLA} pop the
	 * wrong byte. Anything else that moves the stack pointer abandons the model rather than guess
	 * at the new depth.
	 * <p>
	 * <b>The memory half is not optional either</b> -- the same three ROMs need both. Double
	 * Dribble's {@code FUN_ff08} restores from the stack and then immediately parks the argument
	 * in RAM, because it needs A again for an unrelated shadow:
	 * <pre>
	 *   ff11  PLA            ; the argument is back...
	 *   ff12  STA $0103      ; ...and immediately parked in memory
	 *   ff15  LDA $ff        ; A reused for the mirroring shadow
	 *   ff1a  STA $ff
	 *   ff1c  LDA $0103      ; the argument is reloaded HERE
	 *   ff1f  STA $FFFF      ; firstSite
	 * </pre>
	 * A load counts as a restore only when it reads a cell this walk watched the argument being
	 * written to and nothing has written since; every other write to {@code reg} loses it. An
	 * indexed store forgets every tracked cell, since its target is runtime-dependent and could
	 * have landed on any of them.
	 * <p>
	 * <b>This is a PRESERVATION model, not a value model.</b> It answers only "does the caller's
	 * byte still reach the first site", never "what is it" -- the value still comes from the
	 * caller-side scan. Teaching {@link StoredValueScanner} to carry values through the stack and
	 * across blocks is a different and much larger capability, tracked by {@code grm-mej.3} and
	 * blocked on {@code grm-mej.2}; nothing here anticipates it.
	 * <p>
	 * <b>Soundness of the save/restore half.</b> The clobber half of this walk is linear in
	 * address order, which is a proxy for execution order in the same way
	 * {@code HelperDiscovery.HelperModel.switchSite}'s max-address rule is, and it errs SAFE: a
	 * prologue that branches around a clobber is declined even though the argument survives the taken
	 * path. The save/restore half does not get that for free -- a branch that skipped a {@code PLA}
	 * would make "restored" a claim about a path that never runs, and that error points the
	 * unsafe way. It is therefore trusted only over genuinely straight-line code: any
	 * non-fall-through flow in the range abandons the shadow stack, after which a {@code PLA} is
	 * an ordinary clobber again. Clobber detection itself is unaffected and stays conservative.
	 * <p>
	 * <b>Where the memory half and the stack half collide</b>: a push writes memory too, at
	 * {@code $0100 + S}, so a tracked cell in the stack page could be clobbered by the very
	 * {@code PHA} this walk models as a pure save. {@link StackFloor} draws that line, applied
	 * by {@link #forgetCellsThePushMayHaveHit}; the same floor governs
	 * {@code LocalStoreForwarding.forwardedStoreValue} and {@link #inboundArgumentCell}, so all
	 * three walks now make one assumption instead of three tacit ones.
	 */
	/**
	 * Drops every tracked cell a {@code PHA}/{@code PHP} could have landed on, per
	 * {@link StackFloor}. The pushes are otherwise {@code modelled = true} and so skip the
	 * generic {@code argumentCells.removeIf} below -- which is right for the register half (a
	 * push does not clobber {@code reg}) and wrong for the memory half, since a push does write
	 * memory, at an address no detector in {@link StoredValueScanner} can name because it is
	 * {@code $0100 + S}. Below the floor this removes nothing, which is the whole point: the
	 * measured cell in Double Dribble and Castlevania 2 is {@code $0103}.
	 */
	private static void forgetCellsThePushMayHaveHit(Program program, Set<Address> argumentCells) {
		argumentCells.removeIf(cell -> StackFloor.mayAliasStack(program, cell));
	}

	/**
	 * The three-way outcome of the prologue walk {@link #argumentSurvivesPrologue} performs,
	 * exposing WHY a "does not survive" answer was reached (bead grm-jqt0). The plain boolean
	 * collapses {@code DEFINITELY_CLOBBERED} and {@code INDETERMINATE} into the same "false",
	 * which is exactly right for {@link #recoverCallArgument}'s own gating (either way, do not
	 * trust the caller's register) but wrong for {@code BoardBankAnalyzer}'s warning text: a
	 * call site whose helper genuinely never receives an argument in that register is not a gap
	 * in this analyzer, and must not be reported as one.
	 * <ul>
	 * <li>{@code SURVIVES} -- unchanged meaning, the caller's byte reaches {@code firstSite}.</li>
	 * <li>{@code DEFINITELY_CLOBBERED} -- the walk ran the WHOLE way to {@code firstSite} with
	 * {@code straightLine} true throughout (no branch, no unmodelled stack-pointer write, no
	 * unpaired {@code PLA}/{@code PLP} -- see below for why that flag is exactly the needed
	 * witness) and still ended with {@code holdsArgument} false. Every write to {@code reg} this
	 * walk saw was therefore evaluated under fully trustworthy save/restore accounting, so a
	 * "does not survive" here is a PROOF, not a guess: {@code reg} is provably redefined from
	 * something other than the caller's value on every path this prologue can take. <b>Or</b>
	 * (bead grm-lb54) {@code straightLine} went false only AFTER {@code reg} had already lost the
	 * caller's byte on a straight-line prefix with no copy anywhere -- nothing pushed, nothing in
	 * a tracked cell, nothing read out of {@code reg} by any other instruction -- and no later
	 * flow could leave the walked span. A byte with no surviving copy cannot be restored by any
	 * path, so a branch past that point cannot reopen the question; the stack-page tripwire
	 * still covers the whole span. rcransom's {@code FUN_ff07} ({@code LDA #$06} at entry, then a
	 * {@code BNE}-split tail of select restores) is the case.</li>
	 * <li>{@code INDETERMINATE} -- everything else: a disassembly gap, a call, running off the
	 * end of the space, an unaskable register, a malformed span, OR a completed walk whose
	 * {@code straightLine} went false somewhere along the way. That last case matters: once
	 * {@code straightLine} is false, {@code holdsArgument}'s own formula
	 * ({@code straightLine && from != null && argumentCells.contains(from)}) forces every
	 * SUBSEQUENT write to read as a loss regardless of what it actually reloads, which is the
	 * correct SAFE answer for "does it survive" but would be a FALSE claim of "provably
	 * clobbered" -- the truth after a desync is "unknown", not "definitely something else".</li>
	 * </ul>
	 * <b>Why {@code straightLine}'s final value is exactly the needed witness, with no separate
	 * tracking added.</b> The field is monotonic in this method -- every assignment in the walk
	 * sets it to {@code false}; nothing ever sets it back to {@code true}. So "true at the end"
	 * already means "never went false", which is precisely "every write-detection this walk made
	 * ran under conditions the save/restore model fully trusted". Reusing it rather than adding a
	 * parallel {@code sawBranch}-style flag is deliberate: two variables tracking the same
	 * question could drift, and this bead's own instruction was to reuse the EXISTING
	 * distinction rather than invent a parallel one.
	 * <p>
	 * <b>Verified against this bead's three named cases.</b> zelda2's {@code FUN_ffc9}
	 * ({@code LDA $0769} as the very first instruction, reg {@code 'A'}): the load is a plain,
	 * unconditional write with an {@code argumentReloadSource} of {@code $0769}, a cell nothing
	 * upstream of this walk ever stored to, so {@code holdsArgument} goes false right there,
	 * {@code straightLine} never moves, and the walk (a short, branch-free LDA/STA chain) reaches
	 * {@code firstSite} cleanly -- {@code DEFINITELY_CLOBBERED}. Contra's {@code FUN_c139}
	 * (falls into {@code FUN_c13f}, which takes its argument in {@code Y}) touches only {@code A};
	 * asked with {@code reg == 'Y'}, {@code writesRegister(instr, Y)} is never true, so
	 * {@code holdsArgument} for Y stays true the entire way -- {@code SURVIVES}, unaffected by
	 * this refinement. Castlevania 2's {@code FUN_c183}/{@code c185}/{@code c187} chain
	 * ({@code STA $1C} then {@code LDA $1C}, evaluated together over the FULL composed prologue,
	 * exactly as {@link #recoverCallArgument} already does via {@link #prologueSegments}): the
	 * store records {@code $1C} in {@code argumentCells} and the later load recognizes it as a
	 * restore, so {@code holdsArgument} stays true and the outcome is {@code SURVIVES} -- never
	 * {@code DEFINITELY_CLOBBERED}, which is exactly why this predicate must be evaluated on the
	 * helper's OWN fully-resolved model (as {@link #recoverCallArgument} does) and never on one
	 * wrapper layer's isolated body in isolation from the layers around it.
	 */
	enum PrologueOutcome {
		SURVIVES, DEFINITELY_CLOBBERED, INDETERMINATE
	}

	/** Whether {@code call}'s callee closure provably writes none of {@code cells}. */
	private static boolean argumentCellsSurviveCall(Program program, Listing listing,
			Instruction call, Set<Address> cells) {
		for (Address cell : cells) {
			if (!SaveSlotForwarding.callCensus(program, listing, null, call, cell).clean()) {
				return false;
			}
		}
		return true;
	}

	static boolean argumentSurvivesPrologue(Program program, Address entry, Address firstSite,
			char reg) {
		return prologueOutcome(program, entry, firstSite, reg) == PrologueOutcome.SURVIVES;
	}

	/**
	 * Whether {@code reg}'s value at {@code firstSite} is PROVABLY not the caller's, over the
	 * single span {@code [entry, firstSite)} -- see {@link PrologueOutcome#DEFINITELY_CLOBBERED}
	 * for exactly what that proof requires.
	 */
	public static boolean argumentDefinitelyClobbered(Program program, Address entry, Address firstSite,
			char reg) {
		return prologueOutcome(program, entry, firstSite, reg) == PrologueOutcome.DEFINITELY_CLOBBERED;
	}

	private static PrologueOutcome prologueOutcome(Program program, Address entry,
			Address firstSite, char reg) {
		if (entry == null || firstSite == null || entry.compareTo(firstSite) > 0) {
			return PrologueOutcome.INDETERMINATE;
		}
		Register register = program.getLanguage().getRegister(String.valueOf(reg));
		if (register == null) {
			return PrologueOutcome.INDETERMINATE; // cannot ask the question -> not a proof either way
		}
		Register stackPointer = program.getCompilerSpec().getStackPointer();
		Listing listing = program.getListing();
		// Does argReg still hold what the CALLER left in it?
		boolean holdsArgument = true;
		// The saved-value stack: one entry per byte this walk watched being pushed, true when
		// that byte IS the caller's argument. Only consulted while straightLine holds.
		Deque<Boolean> saved = new ArrayDeque<>();
		// The memory half of the same idea: cells this walk watched the argument being stored to
		// and which nothing has overwritten since, so a load from one is a restore.
		//
		// Note the DUAL of this set, inboundArgumentCell (grm-67g): a cell enters here only when
		// the HELPER stores argReg into it, and enters there only when the helper never does. A
		// helper cannot satisfy both, which is what lets recoverCallArgument try them in sequence
		// without the order mattering.
		Set<Address> argumentCells = new LinkedHashSet<>();
		// Whether the save/restore model is still trustworthy. Cleared by anything that moves
		// the stack pointer in a way this does not model, and by any non-fall-through flow --
		// see the javadoc's soundness note.
		boolean straightLine = true;
		// Whether this walk saw an absolute-indexed access whose base lies in the stack page
		// (bead grm-jqt0, third increment -- the M15/grm-mu7 hazard in a THIRD form, found on
		// rcransom's FUN_fed1/FUN_fe56). TSX + LDA $0100+n,X is a stack-relative reload: it reads
		// the caller's argument back off the stack WITHOUT a PLA, which is exactly the shape this
		// walk's save/restore model (PHA/PLA/PHP/PLP only) does not recognize. Left unguarded,
		// {@code holdsArgument} goes false at the {@code LDA} (a plain write to {@code reg} whose
		// {@code argumentReloadSource} is not a cell this walk tracked) with {@code straightLine}
		// still true -- exactly {@link PrologueOutcome#DEFINITELY_CLOBBERED}'s signature, and
		// WRONG: {@code FUN_fed1} demonstrably does take the argument, at {@code $fee2}
		// ({@code r6 = A*2}) and {@code $fef5} ({@code r7 = A*2+1}), both already documented at
		// {@link BankSwitchStrategy}'s {@code foldDeposits} javadoc.
		// <p>
		// Deliberately NOT an attempt to identify the matching {@code TSX} and recover the actual
		// value the way {@code StoredValueScanner.stackRelativePush} does for value recovery --
		// that is grm-mej.3/grm-4bgh's job. This is a much blunter, purely syntactic tripwire:
		// ANY absolute-indexed access (load or store, either register the walk is asked about or
		// not) whose base falls in {@code $0100-$01FF} anywhere in the walked span downgrades a
		// would-be {@code DEFINITELY_CLOBBERED} to {@code INDETERMINATE} -- costing only the OLD
		// wording ("could not be recovered"), never a wrong claim. Blunt is correct here: a false
		// trigger is free, a missed one ships a false "no argument" statement.
		boolean sawStackRelativeAccess = false;
		// bead grm-lb54: the LATCH that lets a later branch leave a clobber proof standing.
		// argumentCopied: an instruction READ reg while it still held the caller's byte, in a way
		// this walk does not track (TAX, ASL A, an indexed store...) -- a copy may live on, so
		// nothing below may call the byte gone. lostForGood: reg lost the caller's byte on a
		// straight-line prefix with no copy anywhere this walk could know of (none pushed, none
		// in a tracked cell, none transferred), so no later instruction can bring it back,
		// whatever the control flow. leftSpan: after the latch, a flow could reach code outside
		// [entry, firstSite], which this walk never scanned for the stack-relative tripwire.
		boolean argumentCopied = false;
		boolean lostForGood = false;
		boolean leftSpan = false;
		Address cursor = entry;
		while (cursor.compareTo(firstSite) < 0) {
			Instruction instr = listing.getInstructionAt(cursor);
			if (instr == null) {
				return PrologueOutcome.INDETERMINATE;
			}
			if (instr.getFlowType().isCall()) {
				// bead grm-hsv.9: a call is crossable only when the caller's byte lives ONLY in
				// tracked RAM cells (register already lost, no copy on the saved stack) and the
				// callee closure provably writes none of them -- dodge's FUN_fe96 parks A at $69,
				// calls FUN_fe8a and reloads $69. The register is clobbered by the call, which
				// costs nothing here: it no longer held the argument. Anything else, or any dirty
				// census, is INDETERMINATE exactly as before.
				if (holdsArgument || !straightLine || argumentCells.isEmpty() ||
					saved.contains(Boolean.TRUE) ||
					!argumentCellsSurviveCall(program, listing, instr, argumentCells)) {
					if (holdsArgument) {
						traceCallStop(program, "prologue", entry, instr, reg);
					}
					return PrologueOutcome.INDETERMINATE;
				}
				cursor = instr.getMaxAddress().next();
				if (cursor == null) {
					return PrologueOutcome.INDETERMINATE;
				}
				continue;
			}
			if (isStackPageIndexedAccess(instr)) {
				sawStackRelativeAccess = true;
			}
			if (holdsArgument && copiesArgument(instr, register, reg)) {
				argumentCopied = true;
			}
			boolean modelled = false;
			if (reg == 'A') {
				switch (MosOperands.stackOp(instr)) {
					case PUSH_A -> {
						if (straightLine) {
							saved.push(holdsArgument);
						}
						forgetCellsThePushMayHaveHit(program, argumentCells);
						modelled = true;
					}
					case PULL_A -> {
						if (straightLine && !saved.isEmpty()) {
							holdsArgument = saved.pop();
						}
						else {
							// Popping a byte this walk never watched being pushed: it belongs to
							// the caller's frame or to code we did not model, and the depth is out
							// of step from here on either way.
							holdsArgument = false;
							straightLine = false;
						}
						modelled = true;
					}
					case PUSH_STATUS -> {
						// Modelled only to keep the DEPTH right, so an interleaved status push
						// cannot make a later PLA pop the wrong byte. A status byte is never the
						// argument.
						if (straightLine) {
							saved.push(Boolean.FALSE);
						}
						forgetCellsThePushMayHaveHit(program, argumentCells);
						modelled = true;
					}
					case PULL_STATUS -> {
						if (straightLine && !saved.isEmpty()) {
							saved.pop();
						}
						else {
							straightLine = false;
						}
						modelled = true;
					}
					default -> {
						// fall through to the generic tests below
					}
				}
			}
			if (!modelled) {
				// Any write to a cell we were relying on ends that reliance, whatever wrote it
				// (a plain store, or an INC/ASL-style read-modify-write).
				argumentCells.removeIf(cell -> MosOperands.writesAddress(instr, cell));
				Character stored = MosOperands.storeRegister(instr);
				if (stored != null && stored.charValue() == reg && holdsArgument && straightLine) {
					Address cell = MosOperands.plainAbsoluteTarget(instr);
					if (cell != null) {
						argumentCells.add(cell);
					}
					else {
						// An indexed store's target is runtime-dependent, so it may have landed on
						// any tracked cell. Forget all of them rather than pick.
						argumentCells.clear();
					}
				}
				if (MosOperands.writesRegister(instr, register)) {
					// A load is a RESTORE when it reads back a cell this walk watched the argument
					// being written to; every other write to argReg loses it.
					Address from = argumentReloadSource(instr, reg);
					holdsArgument = straightLine && from != null && argumentCells.contains(from);
				}
				// Anything else that touches the stack pointer (TXS, or a PHX/PLX-style push on a
				// variant that has one) desynchronises the depth, so stop believing the model
				// rather than let a later PLA pop the wrong entry.
				if (stackPointer == null || writesStackPointer(instr, stackPointer)) {
					straightLine = false;
				}
			}
			if (!holdsArgument && straightLine && !argumentCopied && argumentCells.isEmpty() &&
				!saved.contains(Boolean.TRUE)) {
				lostForGood = true;
			}
			if (lostForGood && leavesSpan(instr, entry, firstSite)) {
				leftSpan = true;
			}
			// A branch or jump means the walk's straight line is not necessarily a real path, so
			// a PLA after it cannot be trusted to pair with a PHA before it. Plain clobber
			// detection is unaffected and stays conservative.
			if (instr.getFlows().length > 0) {
				straightLine = false;
				argumentCells.clear();
			}
			cursor = decidedBranchTarget(instr, firstSite);
			if (cursor == null) {
				cursor = instr.getMaxAddress().next();
			}
			if (cursor == null) {
				return PrologueOutcome.INDETERMINATE; // ran off the end before reaching firstSite
			}
		}
		if (!cursor.equals(firstSite)) {
			return PrologueOutcome.INDETERMINATE; // defensive; the loop bound should prevent this
		}
		if (holdsArgument) {
			return PrologueOutcome.SURVIVES;
		}
		// holdsArgument is false. That is a PROOF of clobber only if straightLine held for the
		// WHOLE walk AND no stack-relative reload was seen anywhere in it -- see
		// PrologueOutcome's javadoc for the straightLine argument and sawStackRelativeAccess's
		// declaration above for the third hazard (rcransom's FUN_fed1/FUN_fe56). OR if the byte
		// was lost for good before any flow broke the line and no flow after that left the
		// scanned span (grm-lb54: rcransom FUN_ff07's LDA #$06 entry, then a BNE-split tail of
		// two $8000 select restores before its switchSite). Either way, never once a copy of the
		// byte escaped somewhere this walk does not track (grm-txzf: TAX / LDA #$06 / STA $8000 /
		// TXA / STA $8001 hands the argument back through X, so it was never lost).
		boolean proven = (straightLine && !argumentCopied) || (lostForGood && !leftSpan);
		return proven && !sawStackRelativeAccess ? PrologueOutcome.DEFINITELY_CLOBBERED
				: PrologueOutcome.INDETERMINATE;
	}

	/**
	 * Whether {@code instr} reads {@code register} in a way {@link #prologueOutcome}'s
	 * save/restore model does not track, so the caller's byte may survive somewhere the walk
	 * cannot see (bead grm-lb54). {@code PHA} and a plain absolute store of {@code reg} are
	 * tracked (the saved stack, {@code argumentCells}) and so are not copies here. Errs towards
	 * {@code true}: a read that only feeds the flags (a {@code CMP}) still counts, costing only
	 * the latch, never a false proof.
	 */
	private static boolean copiesArgument(Instruction instr, Register register, char reg) {
		if (MosOperands.pushesByte(instr) &&
			PcodeShapes.pushedRegister(instr) != null &&
			PcodeShapes.pushedRegister(instr).equals(register)) {
			return false;
		}
		Character stored = MosOperands.storeRegister(instr);
		if (stored != null && stored.charValue() == reg &&
			MosOperands.plainAbsoluteTarget(instr) != null) {
			return false;
		}
		for (Object in : instr.getInputObjects()) {
			if (in instanceof Register r && r.contains(register)) {
				return true;
			}
		}
		return false;
	}

	/*
	 * Whether control can leave {@code [entry, end]} at {@code instr}: a flow target outside
	 * it, or a computed jump whose target is not known (bead grm-lb54). A plain terminator
	 * ({@code RTS}) has no flows and leaves to the caller, which is not helper code.
	 */
	/**
	 * Where {@link #prologueOutcome}'s address-order walk resumes after a conditional branch whose
	 * fall-through was overridden away as impossible ({@link DecidedBranchAnalyzer},
	 * {@link BranchAlwaysPairAnalyzer}): its one remaining flow, when that lands forward and
	 * inside the span; else {@code null}, and the walk steps to the next address as usual. The
	 * bytes skipped are not on the path, and may hold no instruction at all once the dead
	 * fall-through is cleared -- ultimaav's multi-entry {@code FUN_f34b}: {@code LDA #$0E / BNE
	 * $f351 / (f34f LDA #$0F, cleared) / f351 LDX #$05 ...} (grm-kdgv).
	 */
	private static Address decidedBranchTarget(Instruction instr, Address firstSite) {
		if (!instr.getFlowType().isConditional() || !instr.isFallThroughOverridden() ||
			instr.getFallThrough() != null) {
			return null;
		}
		Address[] flows = instr.getFlows();
		if (flows.length != 1 || flows[0].compareTo(instr.getMaxAddress()) <= 0 ||
			flows[0].compareTo(firstSite) > 0) {
			return null;
		}
		return flows[0];
	}

	private static boolean leavesSpan(Instruction instr, Address entry, Address end) {
		if (instr.getFlowType().isComputed()) {
			return true;
		}
		for (Address target : instr.getFlows()) {
			if (target.compareTo(entry) < 0 || target.compareTo(end) > 0) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Whether {@code instr} is an absolute-indexed access (load or store, any register) whose
	 * base address lies in the stack page {@code $0100-$01FF} -- the syntactic shape of a
	 * {@code TSX} / {@code LDA $0100+n,X} stack-relative reload, without attempting to confirm
	 * the {@code TSX} or recover the value (that is {@code StoredValueScanner.stackRelativePush}
	 * and {@code findMatchingPush}'s job, deliberately not reused here -- see
	 * {@code sawStackRelativeAccess}'s declaration in {@link #prologueOutcome} for why blunt is
	 * the correct choice for THIS caller).
	 * <p>
	 * Reuses {@link LoopIdioms#indexedBase}, which already returns {@code null} for anything not
	 * indexed (a plain absolute operand, an accumulator-form instruction, immediate, etc.) --
	 * this method adds only the page-range test, the same {@code $0100-$01FF} bound
	 * {@code StoredValueScanner.stackRelativePush} and {@link StackFloor} use elsewhere in this
	 * area, so the "what counts as the stack page" answer is asked of one place, not three.
	 * Deliberately not narrowed to loads, or to X-indexing, or to {@code reg}: any indexed touch
	 * of that page is reason enough to distrust a clobber conclusion for this call, since the
	 * value question this exists to protect is "could the argument be reachable via the stack
	 * at all", not "is THIS particular instruction the reload".
	 */
	private static boolean isStackPageIndexedAccess(Instruction instr) {
		Address base = LoopIdioms.indexedBase(instr);
		if (base == null) {
			return false;
		}
		long offset = base.getOffset();
		return offset >= StackFloor.STACK_PAGE && offset <= StackFloor.STACK_PAGE + 0xFF;
	}

	/**
	 * The byte the helper puts into {@code reg} itself, for the case where
	 * {@link #argumentSurvivesPrologue} has just proved the CALLER's byte does not reach the
	 * first switch site (grm-cxb).
	 * <p>
	 * <b>Declining is not the only honest answer there.</b> Something reaches that site, and once
	 * the caller's value is ruled out it can only have come from inside the helper. Kid Icarus's
	 * {@code FUN_eb07} is the shape that makes this worth doing:
	 * <pre>
	 *   eb07  LDA #$0F       ; the helper supplies its OWN value
	 *   eb09  STA $9FFF      ; firstSite -- $9FFF decodes to MMC1 target 0, Control
	 *   eb0c  LSR A / STA $9FFF / ...
	 * </pre>
	 * It takes no argument at all, and {@code 0x0F} commits {@code mirroring=3, prg_mode=3}. But a
	 * chain helper never has a {@code constState} -- writes 1-4 of a chain echo the in-state and
	 * write 5 commits, so {@link HelperDiscovery#findHelpers}' multi-site disagreement rule nulls it,
	 * by design -- so every one of them is routed through per-call recovery, where the prologue guard
	 * sees that {@code LDA #$0F} clobber and declines. Scanning here recovers the answer the helper's
	 * own body already knows: {@code SerialShiftBankSwitchStrategy.computeSwitch} resolves exactly
	 * this byte, from exactly this instruction, when it evaluates the chain's commit.
	 * <p>
	 * <b>The caller's registers are passed as explicitly UNKNOWN</b>, not omitted. The scan must
	 * stop at {@code entry} -- otherwise it walks back into whatever code physically precedes the
	 * helper and reads it as a prologue -- but it must also not adopt the caller's values there,
	 * because the whole reason we are here is that those values provably do not survive.
	 * {@link RegisterEnv} carries both halves of that: the stop address, and what to believe at
	 * it.
	 * <p>
	 * Bionic Commando's {@code FUN_dca8} ({@code LDA $65}) still declines, on its own merits: the
	 * scan reaches a RAM load it cannot resolve and returns unknown. That is the difference this
	 * whole area turns on -- a helper that supplies a CONSTANT is knowable, one that supplies a
	 * RAM read is not, and neither has anything to do with the caller.
	 * <p>
	 * <b>This is now the LAST resort, not the only one</b> (bead grm-67g):
	 * {@link #recoverCallArgument} tries {@link #inboundArgumentCell} first, so a RAM load whose
	 * cell the CALLER wrote is answered there. The {@code FUN_dca8} decline therefore stands only
	 * where no caller stored to {@code $65} in the same basic block -- which is the honest
	 * refinement, since "the helper reads RAM" was never the real question. "Whose byte is in that
	 * RAM" is.
	 */
	private static PartialByte valueSuppliedInsideHelper(Program program, HelperModel helper,
			char reg, int byteMask) {
		Address readAt = helperValueSite(helper);
		Instruction site = readAt == null ? null : program.getListing().getInstructionAt(readAt);
		if (site == null) {
			return PartialByte.unknown();
		}
		RegisterEnv insideOnly = new RegisterEnv(insideHelperEntry(helper), PartialByte.unknown(),
			PartialByte.unknown(), PartialByte.unknown());
		return StoredValueScanner.resolveStoredValue(program, site, reg, MechanismState.unknown(),
			byteMask, StoredValueScanner.Hooks.INERT, insideOnly);
	}

	/**
	 * What the helper's value site stores in {@code reg}, derived from the CALLER's registers
	 * (bead grm-hsv.15): the same backward scan {@link #valueSuppliedInsideHelper} runs, but
	 * with {@code callerRegs} -- the caller's A/X/Y at the helper's entry -- adopted at the entry
	 * stop instead of "unknown".
	 * <p>
	 * This is what lets an argument arrive in one register and reach the mechanism through
	 * another. Metroid's PRG helper takes the bank in Y: {@code TYA / STA $00 / LDA $28 / AND #$18
	 * / ORA $00 / STA $E000}. The scan renames A to Y at the {@code TYA} (grm-mej.33), resolves
	 * {@code ORA $00} by forwarding the {@code STA $00} spill, and composes the mask algebra, so
	 * with {@code LDY #n} at the call the result is exactly the bits the OR leaves determined
	 * (bits 0-2 of the field; bits 3-4 come from the {@code $28} shadow and stay unknown). A
	 * second entry that steps the register first ({@code DEY}, falling into the first entry)
	 * is covered by the same walk: the exact-value evaluator applies the step to the caller's
	 * known register.
	 * <p>
	 * <b>Soundness is the mini-inline's, unchanged</b> (see {@link RegisterEnv}): the scan walks
	 * only straight-line code back to the entry, refuses joins, calls and clobbers it cannot
	 * evaluate, and the result is used for THIS call site only. It never overrides a value
	 * the helper's own body already pins ({@code local.knownMask() != 0} is checked by the
	 * caller) -- it only turns an unknown answer into a partial or known one.
	 */
	private static PartialByte valueFromCallerRegisters(Program program, HelperModel helper,
			char reg, int byteMask, RegisterEnv callerRegs) {
		Address readAt = helperValueSite(helper);
		Instruction site = readAt == null ? null : program.getListing().getInstructionAt(readAt);
		if (site == null || callerRegs == null) {
			return PartialByte.unknown();
		}
		return StoredValueScanner.resolveStoredValue(program, site, reg, MechanismState.unknown(),
			byteMask, StoredValueScanner.Hooks.INERT, callerRegs);
	}

	/**
	 * Whether the CALLER's value of any of A/X/Y may reach {@code reg} at {@code valueSite}
	 * through the helper's straight-line body from {@code entry} (bead grm-hsv.15): a forward
	 * taint walk. It answers the question {@link #argumentDefinitelyClobbered} cannot -- that
	 * predicate proves {@code reg}'s OWN inbound byte is gone, not that the mechanism's byte
	 * is independent of every other inbound register.
	 * <p>
	 * Initially all three registers are tainted. A load or ALU op taints its destination when
	 * any tainted register or tainted cell is an input (an immediate load, or a load of a clean
	 * cell, cleans it); transfers and {@code DEY}-style steps follow the same rule; a plain
	 * store of a tainted register taints its cell, of a clean one cleans it (zero-page and
	 * absolute cells only). The walk is OVER-approximate in the taint direction, which is the
	 * safe one for its only use, vetoing a "takes no inbound argument" claim.
	 * <p>
	 * <b>It declines (returns {@code false}, leaving the existing proof untouched) at anything
	 * it does not model</b>: a call, any flow, a stack operation, a store to an indexed or
	 * indirect target, a disassembly gap, or a span over {@link #MAX_RELOAD_WALK} instructions.
	 * That keeps every pre-existing no-argument verdict byte-identical outside the new shape.
	 */
	static boolean inboundRegisterReaches(Program program, Address entry, Address valueSite,
			char reg) {
		if (entry == null || valueSite == null || entry.compareTo(valueSite) >= 0) {
			return false;
		}
		Listing listing = program.getListing();
		Set<Character> tainted = new HashSet<>(List.of('A', 'X', 'Y'));
		Set<Address> cells = new HashSet<>();
		Address cursor = entry;
		int steps = 0;
		while (cursor.compareTo(valueSite) < 0) {
			if (++steps > MAX_RELOAD_WALK) {
				return false;
			}
			Instruction instr = listing.getInstructionAt(cursor);
			if (instr == null || instr.getFlowType().isCall() || instr.getFlowType().isTerminal() ||
				instr.getFlows().length > 0 || MosOperands.touchesStack(instr)) {
				if (instr != null && tainted.contains(Character.toUpperCase(reg))) {
					traceCallStop(program, "inboundReaches", entry, instr, reg);
				}
				return false;
			}
			Address target = MosOperands.plainAbsoluteTarget(instr);
			boolean hasMemoryOperand = instr.getNumOperands() > 0 && !MosOperands.isImmediate(instr);
			Character stored = MosOperands.storeRegister(instr);
			if (stored != null) {
				if (target == null) {
					return false; // an indexed/indirect store may land on a tracked cell
				}
				if (tainted.contains(stored)) {
					cells.add(target);
				}
				else {
					cells.remove(target);
				}
			}
			else {
				if (target == null && hasMemoryOperand && MosOperands.writesMemory(instr)) {
					return false;
				}
				boolean inputTainted = target == null
						? hasMemoryOperand && !cells.isEmpty() && !MosOperands.writesMemory(instr)
						: cells.contains(target);
				for (char c : tainted) {
					Register r = program.getLanguage().getRegister(String.valueOf(c));
					if (r != null && MosOperands.readsRegister(instr, r)) {
						inputTainted = true;
					}
				}
				for (char c : new char[] { 'A', 'X', 'Y' }) {
					if (MosOperands.modifiesRegister(instr, c)) {
						if (inputTainted) {
							tainted.add(c);
						}
						else {
							tainted.remove(c);
						}
					}
				}
			}
			cursor = instr.getMaxAddress().next();
			if (cursor == null) {
				return false;
			}
		}
		return cursor.equals(valueSite) && tainted.contains(reg);
	}

	/**
	 * The BYTE mask the caller-side scans of {@code helper}'s argument run at (bead grm-ze06.1):
	 * which bits of the argument byte its mechanism consumes, as the helper's strategy answers
	 * ({@link BankSwitchStrategy#argumentByteMask}), or the strategy-less default
	 * ({@link BankSwitchStrategy#defaultArgumentByteMask}) for a model with none.
	 */
	private static int argumentByteMask(Program program, HelperModel helper,
			Instruction switchSite, int stateMask) {
		return helper.strategy() == null
				? BankSwitchStrategy.defaultArgumentByteMask(stateMask)
				: helper.strategy().argumentByteMask(program, switchSite, stateMask);
	}

	/**
	 * The BYTE-to-FIELD conversion for a helper that has no strategy to interpret its argument
	 * (the no-strategy fallback of {@link #recoverCallArgument}, bead grm-ze06.1): the caller's
	 * argument byte IS the mechanism's field value, verbatim, reduced to the field's width. This
	 * was the unnamed {@code position(local, ...)} over a byte-typed {@code BankState}; it is the
	 * same conversion {@link BankSwitchStrategy#depositHelperArgument}'s default makes.
	 */
	private static MechanismState fieldFromArgumentByte(PartialByte argument, int stateMask) {
		return BankSwitchStrategy.verbatimFieldFromByte(argument, stateMask);
	}

	/**
	 * The site at which this helper's mechanism CONSUMES the byte in {@code argReg} -- which of a
	 * multi-write helper's sites is the one whose value ends up in the tracked field (bead
	 * grm-67g).
	 * <p>
	 * WHICH site that is, is the strategy's call and not a constant. For every single-site
	 * mechanism {@code firstSite} and {@code switchSite} are the same instruction and the question
	 * does not arise; the two multi-site shapes want opposite answers, and select-data reading
	 * {@code firstSite} is what shipped smb3's confident wrong {@code r7=7} -- {@code firstSite}
	 * there holds the {@code $8000} register-SELECT byte, not the bank. See
	 * {@link BankSwitchStrategy#suppliesHelperValueAtFirstSite}.
	 * <p>
	 * <b>This is NOT the same bound as {@link #argumentSurvivesPrologue}'s</b>, which is
	 * emphatically {@code firstSite} for every strategy -- and the two are consistent rather than
	 * in tension. That predicate asks whether the CALLER's byte is still in the register when the
	 * mechanism starts, and a serial-shift chain clobbers A four times between its first write and
	 * its last BY DESIGN, so walking to {@code switchSite} there would decline every serial-shift
	 * helper on the planet. The clobbers that make that true all fall AFTER {@code firstSite}, so
	 * for serial-shift this method answers {@code firstSite} too and both walks stop short of
	 * them. One selector therefore serves both multi-site shapes without a special case.
	 * <p>
	 * Two consumers: {@link #valueSuppliedInsideHelper} (what the helper's own body puts in the
	 * register) and {@link #inboundArgumentCell} (what cell the caller's byte arrives in). Same
	 * question, different storage class.
	 */
	private static Address helperValueSite(HelperModel helper) {
		return helper.strategy() == null || helper.strategy().suppliesHelperValueAtFirstSite()
				? helper.firstSite()
				: helper.switchSite();
	}

	/**
	 * Where a backward scan that runs INSIDE the helper must stop -- the address control
	 * arrived at in the body that actually contains {@code firstSite}.
	 * <p>
	 * For every ordinary helper, and for a pass-through wrapper, that is {@code entry}: the
	 * wrapper is address-contiguous with the helper, so one body's worth of addresses runs from
	 * {@code entry} to {@code firstSite} and stopping at {@code entry} is right. For a CALL-EDGE
	 * wrapper it is emphatically not: {@code entry} is the WRAPPER's, while {@code firstSite}
	 * lives in the wrapped helper, and the addresses between them are the wrapper's own tail.
	 * A scan bounded by the wrapper's entry would run off the helper's entry, walk backwards
	 * through that tail, and read instructions the call never executed as the helper's prologue
	 * -- the precise hazard {@link #valueSuppliedInsideHelper}'s javadoc already warns about for
	 * the unbounded case.
	 * <p>
	 * Two consumers: {@link #valueSuppliedInsideHelper}'s {@link RegisterEnv} stop address, and
	 * the one {@link #recoverCallArgument} hands {@link #callSiteRegisters} for
	 * {@link BankSwitchStrategy#depositHelperArgument}'s mini-inlining.
	 * <p>
	 * <b>For a pass-through wrapper, contiguity makes the walk POSSIBLE but does not make this
	 * stop REACHABLE</b> (bead grm-k90) -- the gap in the paragraph above, and the whole of
	 * Contra's defect. The addresses do run linearly from {@code entry} to {@code firstSite}, so
	 * the answer here is right; what the argument omits is that the WRAPPED helper's own entry
	 * sits on that line and is a control-flow join, because the callers who bypass the wrapper
	 * jump straight to it. {@code StoredValueScanner}'s join refusal fires there and the scan
	 * returns unknown two instructions short of this stop. That is repaired by licensing exactly
	 * that one join rather than by moving the stop -- see {@link #crossableWrapperJoin}, which
	 * also records why moving it would have been the worse fix.
	 */
	// Package-private (not private): SaveRestoreTrampolines.restoresEntryBank also needs
	// this stop address (grm-shnf step 3).
	public static Address insideHelperEntry(HelperModel helper) {
		return helper.relay() == null ? helper.entry() : helper.relay().calleeEntry();
	}

	/**
	 * One half-open, linear-by-address stretch {@code [from, to)} of the prologue a call runs
	 * before the helper's mechanism reads its argument (bead grm-2dr increment 2).
	 * <p>
	 * Package-private so a Tier 2 test can construct one; {@code HelperArgumentRecovery}'s own
	 * records are private, which is what kept increment 1's wrapper tests at the predicate
	 * level.
	 */
	record PrologueSegment(Address from, Address to) {}

	/**
	 * {@link #argumentSurvivesPrologue} over a prologue that is more than one contiguous span:
	 * a literal AND, evaluating each segment independently (bead grm-2dr increment 2).
	 * <p>
	 * <b>The single-segment case is byte-for-byte unchanged</b> -- same method, same body, same
	 * answer -- because a one-element list delegates once and returns exactly what the three-
	 * address form returns. Only a call-edge wrapper ever supplies two.
	 * <p>
	 * <b>Resetting the save/restore model between segments is deliberate, and it errs in the
	 * safe direction.</b> Each delegated call starts with fresh {@code holdsArgument},
	 * {@code saved}, {@code argumentCells} and {@code straightLine}, so a {@code PHA} in
	 * segment 1 cannot pair with a {@code PLA} in segment 2, and a cell the argument was stored
	 * to in segment 1 cannot make a segment-2 load read as a restore. Both refusals
	 * UNDER-approximate survival, so the cost is at most a missing annotation -- never a
	 * confidently wrong bank, which this engine treats as strictly worse. blmaster is
	 * unaffected either way: its {@code STA $DB} and {@code LDA $DB} both live in segment 1.
	 * <p>
	 * An EMPTY segment ({@code from.equals(to)}) is trivially true, and that is load-bearing
	 * rather than incidental: the loop's bound test is {@code cursor < to}, so it never
	 * executes and the method returns {@code cursor.equals(to) && holdsArgument}. That is
	 * exactly blmaster's second segment, since {@code FUN_e63c}'s {@code STA $FFFF} IS its entry
	 * instruction and so its {@code entry} and {@code firstSite} coincide.
	 * <p>
	 * An EMPTY LIST is false, not vacuously true -- there is no prologue to have proved
	 * anything about, and returning true there would hand a strategy a caller's byte on no
	 * evidence at all.
	 */
	static boolean argumentSurvivesPrologue(Program program, List<PrologueSegment> segments,
			char reg) {
		if (segments.isEmpty()) {
			return false;
		}
		for (PrologueSegment segment : segments) {
			if (!argumentSurvivesPrologue(program, segment.from(), segment.to(), reg)) {
				return false;
			}
		}
		return true;
	}

	/**
	 * Whether {@code reg}'s value is PROVABLY not the caller's by the end of ANY segment of
	 * {@code helper}'s prologue (bead grm-jqt0). Unlike {@link #argumentSurvivesPrologue(Program,
	 * List, char)}'s AND-of-segments, one segment reporting
	 * {@link PrologueOutcome#DEFINITELY_CLOBBERED} settles the WHOLE list on its own: each
	 * segment's walk starts by ASSUMING {@code holdsArgument} true at its own {@code from} (see
	 * {@link #prologueOutcome}), which is exactly "if the caller's value were still present
	 * entering this segment, does this segment's own code preserve it" -- an unconditional
	 * overwrite proven within one segment erases whatever was there before REGARDLESS of what an
	 * earlier or later segment's own answer is, so it needs no help from its neighbours to be a
	 * sound proof. An empty list, like the boolean form, proves nothing either way.
	 */
	public static boolean argumentDefinitelyClobbered(Program program, List<PrologueSegment> segments,
			char reg) {
		for (PrologueSegment segment : segments) {
			if (argumentDefinitelyClobbered(program, segment.from(), segment.to(), reg)) {
				return true;
			}
		}
		return false;
	}

	/**
	 * The stretches of code a call into {@code helper} runs before its mechanism reads the
	 * argument: one span for an ordinary helper, two for a call-edge wrapper.
	 * <p>
	 * DERIVED, not stored on {@link HelperDiscovery.HelperModel}. It is a pure function of
	 * {@code entry}, {@code firstSite} and {@code relay}, all already on the record; storing it would
	 * duplicate state that {@link HelperDiscovery.HelperModel#atMidBodyEntry} and
	 * {@link HelperDiscovery.HelperModel#atFallThroughWrapper} re-key underneath, and would drag a
	 * list into the record's equality.
	 * <p>
	 * <b>Why passing the relay's call site as segment 1's END bound does not trip
	 * {@link #argumentSurvivesPrologue}'s own {@code isCall()} rejection.</b> That loop's bound
	 * test is {@code cursor.compareTo(to) < 0}, so it STOPS BEFORE INSPECTING the instruction at
	 * {@code to} -- the relay {@code JSR} is the boundary, never a walked instruction. This
	 * looks like an accident and is not: it is the whole reason segmenting works without
	 * touching the predicate.
	 */
	// Package-private (not private): HelperDiscovery.findCallEdgeWrappers also calls this
	// (grm-shnf step 3).
	static List<PrologueSegment> prologueSegments(HelperModel helper) {
		if (helper.relay() == null) {
			return List.of(new PrologueSegment(helper.entry(), helper.firstSite()));
		}
		return List.of(new PrologueSegment(helper.entry(), helper.relay().callSite()),
			new PrologueSegment(helper.relay().calleeEntry(), helper.firstSite()));
	}

	/**
	 * {@link #prologueSegments}, but bounded by {@link #helperValueSite} instead of
	 * {@code firstSite} -- the span a CLOBBER PROOF must cover, as opposed to the span value
	 * recovery is defined over (bead grm-jqt0, third increment).
	 * <p>
	 * <b>Why the two spans differ.</b> {@code firstSite} is where this helper's mechanism first
	 * WRITES; {@link #helperValueSite} is where it READS the value it commits, and for a
	 * select-data helper those are different instructions -- MMC3's {@code $8000} register-select
	 * write and its {@code $8001} bank write, the same distinction
	 * {@link BankSwitchStrategy#suppliesHelperValueAtFirstSite} exists to express (grm-67g). To
	 * prove the caller's byte never reaches the mechanism, the walk has to cover everything that
	 * runs before the mechanism READS -- otherwise a reload sitting between the two writes is
	 * invisible to it.
	 * <p>
	 * <b>The case that forced this.</b> rcransom's {@code FUN_fed1} pushes the caller's A, reuses
	 * the register as scratch for the select write at {@code $fed8} (its {@code firstSite}), then
	 * reads the argument back off the stack at {@code $fedc} ({@code TSX} / {@code LDA $0102,X})
	 * and commits it at {@code $fee2}. Bounded by {@code firstSite} the walk stops at {@code $fed8}
	 * and reports a clobber; bounded by {@code helperValueSite} it reaches {@code $fedc}, trips the
	 * stack-page tripwire, and correctly declines to claim there is no argument. {@code FUN_fe56}
	 * is the same shape for two stack-passed arguments. {@code BankSwitchStrategy}'s
	 * {@code foldDeposits} javadoc already documented that {@code FUN_fed1} takes an argument.
	 * <p>
	 * <b>Deliberately NOT used by {@link #argumentSurvivesPrologue}.</b> That predicate's span is
	 * part of the contract its callers' value recovery is built on, and
	 * {@link HelperDiscovery#findCallEdgeWrappers} admits wrappers with it; widening it would
	 * change recovered VALUES and counts, which this bead must not do. This span feeds only the
	 * clobber proof, whose sole consumer is the WORDING {@code BoardBankAnalyzer} selects.
	 * <p>
	 * Falls back to {@code firstSite} when {@link #helperValueSite} has nothing better to offer,
	 * so a helper whose model carries no {@code switchSite} behaves exactly as before.
	 */
	private static List<PrologueSegment> clobberSegments(HelperModel helper) {
		Address valueSite = helperValueSite(helper);
		if (valueSite == null || helper.firstSite() == null ||
			valueSite.compareTo(helper.firstSite()) < 0) {
			return prologueSegments(helper);
		}
		if (helper.relay() == null) {
			return List.of(new PrologueSegment(helper.entry(), valueSite));
		}
		return List.of(new PrologueSegment(helper.entry(), helper.relay().callSite()),
			new PrologueSegment(helper.relay().calleeEntry(), valueSite));
	}

	/**
	 * The value a helper's mechanism consumes, as a function of the caller's argument that the
	 * helper saved with a {@code PHA} and read back stack-relative: {@code ((arg << shift) + add)
	 * & 0xFF} (bead grm-mej.7). Identity is {@code shift == 0, add == 0}.
	 */
	record ReloadTransform(int shift, int add) {
		static final ReloadTransform IDENTITY = new ReloadTransform(0, 0);

		boolean isIdentity() {
			return shift == 0 && add == 0;
		}
	}

	/** {@link #argumentReloadTransform}'s instruction budget: a pathological-body sentinel, far
	 *  above the 24 instructions {@code FUN_fed1}'s entry-to-value-site span measures. */
	private static final int MAX_RELOAD_WALK = 64;

	/**
	 * {@link #argumentReloadTransform(Program, Address, Address, char)} over this helper's own
	 * body, from its entry to the site whose value it commits ({@link #helperValueSite}). A
	 * CALL-EDGE wrapper (a {@code relay}) declines: its prologue is two separate spans, and the
	 * stack depth across the relay {@code JSR} is not something this walk models.
	 */
	static ReloadTransform argumentReloadTransform(Program program, HelperModel helper, char reg) {
		if (helper.relay() != null) {
			return null;
		}
		return argumentReloadTransform(program, helper.entry(), helperValueSite(helper), reg);
	}

	/**
	 * Whether the value {@code reg} holds when the mechanism consumes it at {@code valueSite} is
	 * the CALLER's argument -- saved by a {@code PHA} inside this helper and read back by a
	 * {@code TSX} / {@code LDA $01nn,X} of THAT SAME slot -- passed through a fixed affine
	 * transform, and if so which one (bead grm-mej.7). {@code null} for every other shape.
	 * <p>
	 * <b>The shape</b>, rcransom's {@code FUN_fed1}:
	 * <pre>
	 *   FED1  PHA            ; saves the caller's A
	 *   FED2  TXA / PHA      ; A is scratch from here
	 *   FED4  LDA #$06 / STA $FB / STA $8000   ; select R6 (firstSite)
	 *   FEDB  TSX
	 *   FEDC  LDA $0102,X    ; the FED1 byte, read back without popping
	 *   ...
	 *   FEEC  LDA $0102,X / ASL A / CLC / ADC #$01 / STA $FD
	 *   FEF5  STA $8001      ; R7 = 2*arg + 1  -- the value site
	 * </pre>
	 * {@link #argumentSurvivesPrologue} is FALSE here and stays false -- A is not the argument
	 * at {@code firstSite}, and that predicate's answer feeds value recovery. This predicate is
	 * consulted only for the read-back {@link #recoverCallArgument} would otherwise discard.
	 * <p>
	 * <b>Which push the reload reads</b> is {@code StoredValueScanner.stackRelativePush}'s
	 * answer, reused via {@link StoredValueScanner#stackRelativeReloadPush} -- not re-derived --
	 * so value recovery and this proof agree by construction. That walk already refuses any
	 * {@code PHA}/{@code PHP}/{@code PLA}/{@code PLP} or X write between the {@code TSX} and the
	 * load, and pairs the push by stack DEPTH, so an interleaved pop/push pair lands on a
	 * different {@code PHA} than the entry one and fails the check below. This walk then
	 * requires the push it found to be one made while {@code reg} still held the caller's value
	 * (no write to it between the helper's entry and the push).
	 * <p>
	 * <b>Strict refusals</b>, over the WHOLE span {@code [entry, valueSite)}, each returning
	 * {@code null}:
	 * <ul>
	 * <li>{@code reg} is not {@code A} -- only a {@code PHA} saves a value byte;</li>
	 * <li>any branch, jump or call, or a disassembly gap -- straight-line only, so the depth
	 * accounting is about the path that actually runs;</li>
	 * <li>any write to the stack pointer other than the modelled push/pull mnemonics
	 * ({@code TXS});</li>
	 * <li>any instruction other than {@code PHA}/{@code PHP} that may write the stack page: a
	 * plain store into {@code $0100-$01FF}, or ANY indexed or indirect write (its target is
	 * runtime-dependent, so it may land on the saved slot) -- this is stricter than
	 * {@code stackRelativePush} itself, which does not ask;</li>
	 * <li>the value site does not store {@code reg} itself.</li>
	 * </ul>
	 * <b>The transform</b> is tracked from the most recent qualifying reload: {@code ASL A}
	 * doubles it, {@code ADC #imm} adds {@code imm + C} only while the carry is KNOWN (set by a
	 * {@code CLC}/{@code SEC} with nothing that writes C since), and {@code ORA #imm} adds
	 * {@code imm} only when it provably lands in the zero low bits a shift left. Any other write
	 * to {@code reg} -- a load, a transfer, a pop, an unmodelled ALU op -- ends the derivation, so
	 * the value site's {@code reg} must come from a reload by an unbroken chain of those.
	 */
	static ReloadTransform argumentReloadTransform(Program program, Address entry,
			Address valueSite, char reg) {
		if (reg != 'A' || entry == null || valueSite == null || entry.compareTo(valueSite) >= 0) {
			return null;
		}
		Register a = program.getLanguage().getRegister("A");
		Register carryFlag = program.getLanguage().getRegister("C");
		Register stackPointer = program.getCompilerSpec().getStackPointer();
		if (a == null || stackPointer == null) {
			return null;
		}
		Listing listing = program.getListing();
		boolean aIsArgument = true;
		Set<Address> argumentPushes = new LinkedHashSet<>();
		ReloadTransform current = null;
		Integer carry = null; // null: not known
		Address cursor = entry;
		int steps = 0;
		while (cursor.compareTo(valueSite) < 0) {
			if (++steps > MAX_RELOAD_WALK) {
				return null;
			}
			Instruction instr = listing.getInstructionAt(cursor);
			if (instr == null || instr.getFlowType().isCall() || instr.getFlows().length > 0) {
				if (aIsArgument) {
					traceCallStop(program, "reload", entry, instr, 'A');
				}
				return null;
			}
			MosOperands.StackOp stackOp = MosOperands.stackOp(instr);
			boolean push = stackOp == MosOperands.StackOp.PUSH_A ||
				stackOp == MosOperands.StackOp.PUSH_STATUS;
			boolean pull = stackOp == MosOperands.StackOp.PULL_A ||
				stackOp == MosOperands.StackOp.PULL_STATUS;
			if (!push && mayWriteStackPage(instr)) {
				return null;
			}
			if (!push && !pull && writesStackPointer(instr, stackPointer)) {
				return null;
			}
			if (stackOp == MosOperands.StackOp.PUSH_A && aIsArgument) {
				argumentPushes.add(instr.getMinAddress());
			}
			if (MosOperands.writesRegister(instr, a)) {
				aIsArgument = false;
				Instruction pha = MosOperands.loadsInto(instr, 'A') && isStackPageIndexedAccess(instr)
						? StoredValueScanner.stackRelativeReloadPush(program, instr, StoredValueScanner.Hooks.INERT,
							entry, MAX_RELOAD_WALK)
						: null;
				if (pha != null && argumentPushes.contains(pha.getMinAddress())) {
					current = ReloadTransform.IDENTITY;
				}
				else {
					current = current == null ? null : applyToReloaded(current, instr, carry);
				}
			}
			Integer constantCarry = MosOperands.constantCarry(instr);
			if (constantCarry != null && constantCarry == 0) {
				carry = 0;
			}
			else if (constantCarry != null && constantCarry == 1) {
				carry = 1;
			}
			else if (carryFlag == null || MosOperands.writesRegister(instr, carryFlag)) {
				carry = null;
			}
			cursor = instr.getMaxAddress().next();
			if (cursor == null) {
				return null;
			}
		}
		if (!cursor.equals(valueSite)) {
			return null;
		}
		Instruction site = listing.getInstructionAt(valueSite);
		Character stored = site == null ? null : MosOperands.storeRegister(site);
		if (stored == null || stored.charValue() != reg) {
			return null;
		}
		return current;
	}

	/** One step of {@link #argumentReloadTransform}'s affine tracking, or {@code null} when
	 *  {@code instr} is not one of the modelled accumulator transforms. */
	private static ReloadTransform applyToReloaded(ReloadTransform t, Instruction instr,
			Integer carry) {
		// ADC stays a mnemonic test: its p-code branches on the decimal flag (and the stock NES
		// language has carry-in bugs, grm-o9k/grm-ef46), so no single INT_ADD shape exists.
		boolean adc = "ADC".equalsIgnoreCase(instr.getMnemonicString());
		switch (adc ? 1 : MosOperands.isAslAccumulator(instr) ? 2
			: MosOperands.isOrOnAccumulator(instr) ? 3 : 0) {
			case 2 -> {
				if (t.shift() < 7) {
					return new ReloadTransform(t.shift() + 1, (t.add() << 1) & 0xFF);
				}
				return null;
			}
			case 1 -> {
				Integer imm = MosOperands.isImmediate(instr)
						? MosOperands.immediateOperandValue(instr) : null;
				if (imm == null || carry == null) {
					return null;
				}
				return new ReloadTransform(t.shift(), (t.add() + imm + carry) & 0xFF);
			}
			case 3 -> {
				Integer imm = MosOperands.isImmediate(instr)
						? MosOperands.immediateOperandValue(instr) : null;
				int lowBits = (1 << t.shift()) - 1;
				if (imm == null || (imm & ~lowBits) != 0 || t.add() > lowBits ||
					(t.add() & imm) != 0) {
					return null;
				}
				return new ReloadTransform(t.shift(), t.add() | imm);
			}
			default -> {
				return null;
			}
		}
	}

	/** The oracle's state at {@code addr} as a list (empty when there is no oracle or no state)
	 *  -- the shape {@link BankMirrors#restoreMembership} takes. */
	private static List<BankState> statesAt(StateOracle oracle, Address addr) {
		BankState st = oracle == null || addr == null ? null : oracle.stateAt(addr);
		return st == null ? List.of() : List.of(st);
	}

	/**
	 * Whether {@code instr} may write the 6502 stack page {@code $0100-$01FF}, for
	 * {@link #argumentReloadTransform}'s slot-integrity refusal: a memory write whose target is
	 * a constant in that page, or any memory write whose target is NOT a constant (indexed or
	 * indirect -- it may land anywhere, the saved slot included). Asked of the p-code rather than
	 * a mnemonic list, so read-modify-write instructions ({@code INC}, {@code ASL abs,X}) count
	 * exactly like stores.
	 */
	private static boolean mayWriteStackPage(Instruction instr) {
		for (PcodeOp op : instr.getPcode()) {
			if (op.getOpcode() == PcodeOp.STORE) {
				Varnode target = op.getInput(1);
				if (!target.isConstant()) {
					return true;
				}
				long offset = target.getOffset();
				if (offset >= StackFloor.STACK_PAGE && offset <= StackFloor.STACK_PAGE + 0xFF) {
					return true;
				}
			}
			Varnode out = op.getOutput();
			if (out != null && out.getAddress().isMemoryAddress()) {
				long offset = out.getOffset();
				if (offset >= StackFloor.STACK_PAGE && offset <= StackFloor.STACK_PAGE + 0xFF) {
					return true;
				}
			}
		}
		return false;
	}

	/**
	 * The second half of grm-mej.7's read-back exception: a read-back {@link #recoverCallArgument}
	 * kept only because the helper reloads its argument stack-relative ({@code t}) describes what
	 * the mechanism commits only when the helper's transform of the byte IS the read-back cell's
	 * own byte-to-bank encoding, on the field that cell identifies. Otherwise "re-commits the
	 * bank READ BACK" would be false: a helper that commits {@code 2*A+1} from a write-through
	 * shadow holding the raw register value commits a different bank than the one read.
	 * <ul>
	 * <li>{@link BankMirrors.Kind#ROM_IDENTIFYING}: the recorded {@link
	 * BankMirrors.IdentifyingEncoding} ({@code bank == (byte << shift) + low}) must equal
	 * {@code t} exactly, the cell must name its window's field, and the consuming deposit must
	 * own EXACTLY that field -- and, for now, the encoding must be the identity (see below):
	 * rcransom's {@code $BFFF} is {@code shift 1, low 1} on R7 and {@code FUN_fed1}'s value
	 * site commits exactly {@code 2*A+1} into R7 (grm-km4f), a match this method computes but
	 * does not yet accept;</li>
	 * <li>{@link BankMirrors.Kind#WRITE_THROUGH}: only the identity transform -- the cell holds
	 * the raw committed value, so anything else commits a different number;</li>
	 * <li>anything else: refused.</li>
	 * </ul>
	 * <b>A NON-IDENTITY encoding additionally needs the live bank's MEMBERSHIP established</b>
	 * (owner ruling 2026-10-03, grm-mej.7). A shift-form encoding is proved only on the
	 * CONGRUENT, VERIFIED banks, so the byte read identifies a bank only if the live bank at the
	 * read is one of those: {@link BankMirrors#restoreMembership} must answer PROVEN (the
	 * tracked state at the read pins the field into the verified set) or HINTED (a verified
	 * game-descriptor fact states it). "Not contradicted" is not enough. nesmmc3idtest pins the
	 * counter-examples this refuses: {@code e28d} (R7 = 4, even), {@code e2cd} (R7 = 15, exempt
	 * and unverified), {@code e310} (R7 unknown).
	 *
	 * @param statesAtRead the tracked state at the read (empty when no oracle is available)
	 */
	private static boolean readBackMatchesReload(StoredValueScanner.ReadBack readBack,
			ReloadTransform t, HelperModel helper, BankSwitchStrategy.HelperDeposit primary,
			List<BankState> statesAtRead) {
		BankMirrors mirrors = helper.strategy() == null ? BankMirrors.none()
				: helper.strategy().observedMirrors();
		Address cell = readBack.cell();
		if (mirrors == null || cell == null) {
			return false;
		}
		if (mirrors.is(cell, BankMirrors.Kind.ROM_IDENTIFYING)) {
			BankMirrors.IdentifyingEncoding encoding = mirrors.identifyingEncoding(cell);
			BoardDescriptorModel.FieldSpec field = mirrors.identifyingField(cell);
			if (encoding == null || field == null || encoding.isBiased() ||
				encoding.shift() != t.shift() ||
				encoding.low() != t.add()) {
				return false;
			}
			if (mirrors.restoreMembership(cell, statesAtRead) ==
				BankMirrors.Membership.UNPROVEN) {
				return false;
			}
			int owned = helper.placement().positionMask(primary.ownedMask());
			return owned != 0 && owned == field.positionedMask();
		}
		return mirrors.is(cell, BankMirrors.Kind.WRITE_THROUGH) && t.isIdentity();
	}

	/**
	 * The memory cell this call's helper RESTORES the bank from, when the caller's argument
	 * definitely does not survive the prologue AND the reason is specifically a bare reload from
	 * a writable RAM cell with nothing else in play -- or {@code null} otherwise (bead grm-yflf,
	 * the classification half of grm-jqt0's fix (B)).
	 * <p>
	 * <b>The claim, stated precisely, and why it must be this narrow.</b> This is deliberately a
	 * MUCH stricter test than {@link #argumentDefinitelyClobbered}: that predicate only needs to
	 * prove the caller's byte is gone by {@code helperValueSite}, over however many instructions
	 * the clobbering span happens to contain, and CANNOT distinguish "redefined from a constant"
	 * (smb3's {@code LDA #imm}, no cell to name) from "redefined by reading something the game
	 * saved" (zelda2's {@code LDA $0769}, a genuine restore). Answering that question honestly --
	 * "true by construction", per the bead -- requires the ENTIRE clobbering span to be exactly
	 * one instruction, and that instruction to be a plain, non-indexed load from a statically
	 * certain, WRITABLE address: no immediate (that is a constant, not a cell), no indexed access
	 * (its target is runtime-dependent, so there is no fixed cell to name), and nothing else
	 * between the load and the point the mechanism consumes the register (a second instruction in
	 * the span would mean this load is not what directly reaches the switch, and the relational
	 * claim "unchanged from what was saved there" would no longer be provably true).
	 * <p>
	 * <b>"ABSOLUTE" means a fixed, statically-certain address -- not indexed, not indirect -- not
	 * a claim about the 3-byte-vs-2-byte 6502 ENCODING.</b> An earlier increment of this method
	 * read the bead's design brief ("a load from writable memory address, ABSOLUTE, non-indexed")
	 * as requiring the address to be OUTSIDE the zero page, on the theory that a 3-byte
	 * {@code LDA $0769} is a stronger statement of save-slot intent than a 2-byte {@code LDA $65}.
	 * That reading was WRONG and was corrected after review: a zero-page cell is a perfectly good
	 * save slot -- megaman2's {@code $29} write-through shadow (this bead's own motivating case,
	 * grm-yflf's description) is zero page, and Bionic Commando's {@code FUN_dca8}
	 * ({@code LDA $65 / STA $E000}) genuinely IS a no-argument restore-from-shadow entry, exactly
	 * like zelda2's {@code FUN_ffc9}. "ABSOLUTE" in the brief was contrasting a FIXED address
	 * against an INDEXED/INDIRECT one (the very next clause, "non-indexed", is the same contrast
	 * restated), not contrasting encoding lengths. There is therefore no zero-page exclusion here:
	 * {@link #argumentReloadSource} (itself keyed on {@link MosOperands#plainAbsoluteTarget},
	 * which already refuses anything indexed) is the whole addressing-mode test.
	 * <p>
	 * <b>Re-verified against all six grm-jqt0 titles with the corrected criterion.</b> zelda2's
	 * {@code FUN_ffc9} ({@code LDA $0769}) and bionic's {@code FUN_dca8} ({@code LDA $65}) both
	 * pass -- bionic is the second real customer of this classification, not an exclusion. cv2's
	 * {@code FUN_c185} ({@code LDA $1C}) does not reach this method at all: its load SURVIVES to
	 * {@code firstSite} ({@code argumentSurvivesPrologue} is true there, a restore-then-use pattern
	 * inside the SAME prologue, not a clobber), so {@code definitelyNoInboundArgument} is false.
	 * smb2 and smb3's helpers redefine the register from an IMMEDIATE ({@code argumentReloadSource}
	 * returns null -- a constant, not a cell). rcransom's helpers are excluded upstream by
	 * grm-jqt0's own stack-page-indexed-access guard inside {@link #argumentDefinitelyClobbered}
	 * (their reload is stack-relative, {@code TSX / LDA $0102,X}), so
	 * {@code definitelyNoInboundArgument} is false for them too and this method is never reached.
	 * Every exclusion is a distinct, pre-existing syntactic fact about each title's own bytes --
	 * nothing here is gated on a title name.
	 * <p>
	 * <b>M13/M14/{@code nesmmc1test} and W5/{@code neswrappertest} were updated, not left as a
	 * boundary this method must avoid crossing</b> (see {@code VerifyBankTest.java}): those
	 * criteria always pinned "declines honestly -- no fabricated bank claim", and a WARNING was
	 * simply the only honest form available when they were written, before this {@code ValueStop}
	 * existed. They now accept either the old warning or a {@code RESTORED_BANK} note naming the
	 * cell, and still forbid a fabricated {@code bank ->}/{@code prg_bank} claim either way.
	 * <p>
	 * <b>A call-edge wrapper (two clobber segments) is refused outright</b>, not merely by the
	 * single-instruction test: a load in segment 1 does not directly reach the switch at all,
	 * since segment 2 runs across an intervening {@code JSR} first, so "nothing between it and
	 * the switch" is false on its face for any two-segment span.
	 * <p>
	 * <b>The stack page ($0100-$01FF) is refused</b> ({@link StackFloor#mayAliasStack}), for the
	 * same reason {@link #inboundArgumentCell} refuses it: a cell there is not a stable, named
	 * save slot the way a fixed RAM address is, and the caller's own {@code JSR} return address
	 * sits on exactly that page. This is the ONLY address-range exclusion this method makes --
	 * every other RAM address, zero page included, is eligible.
	 * <p>
	 * Only ever meaningful when {@link #argumentDefinitelyClobbered} already holds for this
	 * helper/register -- {@link #recoverCallArgument} is the sole caller and gates it exactly
	 * that way, so this method does not re-derive that proof itself.
	 */
	public static Address restoreSourceCell(Program program, HelperModel helper, char reg) {
		List<PrologueSegment> segments = clobberSegments(helper);
		if (segments.size() != 1) {
			return null; // a call-edge wrapper crosses a JSR -- the load cannot directly reach the
							// switch, so there is nothing to name
		}
		PrologueSegment segment = segments.get(0);
		Instruction instr = program.getListing().getInstructionAt(segment.from());
		if (instr == null) {
			return null;
		}
		Address reload = argumentReloadSource(instr, reg);
		if (reload == null) {
			return null; // not a plain absolute load: an immediate (a constant, not a cell) or an
							// indexed access (no fixed cell to name)
		}
		Address afterInstr = instr.getMaxAddress().next();
		if (afterInstr == null || !loadedValueReaches(program, afterInstr, segment.to(), reload,
			reg)) {
			return null; // something else runs between the load and the switch -- this load is not
							// what directly reaches the mechanism, so the restore claim is not sound
		}
		if (StackFloor.mayAliasStack(program, reload)) {
			return null; // not a stable, named save slot
		}
		MemoryBlock block = program.getMemory().getBlock(reload);
		return block != null && block.isWrite() ? reload : null;
	}

	/**
	 * Whether {@code reg} still holds the value just loaded from {@code cell} when control reaches
	 * {@code to}, over the straight line {@code [from, to)} (bead grm-hsv.9). Empty (from == to) is
	 * the original one-instruction case. Otherwise the span may hold only straight-line code that
	 * keeps the loaded byte: a push/pull pair around anything (cv2's {@code FUN_c185} loads
	 * {@code $1C}, pushes it, stores a constant to {@code $0103} and pulls it back), stores to
	 * cells other than {@code cell}, and writes to other registers. A flow, a call, a write to
	 * {@code cell}, a stack-pointer move, an unbalanced pull, or a redefinition of {@code reg}
	 * that is not undone by a pull ends it with {@code false}.
	 */
	private static boolean loadedValueReaches(Program program, Address from, Address to,
			Address cell, char reg) {
		Register register = program.getLanguage().getRegister(String.valueOf(reg));
		Register stackPointer = program.getCompilerSpec().getStackPointer();
		if (register == null || stackPointer == null) {
			return false;
		}
		Listing listing = program.getListing();
		boolean holds = true;
		Deque<Boolean> saved = new ArrayDeque<>();
		Address cursor = from;
		while (!cursor.equals(to)) {
			if (cursor.compareTo(to) > 0) {
				return false;
			}
			Instruction instr = listing.getInstructionAt(cursor);
			if (instr == null || instr.getFlows().length > 0 || instr.getFlowType().isCall() ||
				!instr.getFlowType().isFallthrough()) {
				if (holds) {
					traceCallStop(program, "loadedReaches", from, instr, reg);
				}
				return false;
			}
			if (StoredValueScanner.classifySlotWrite(program, instr, cell) !=
				SaveSlotForwarding.SlotWrite.NONE) {
				return false;
			}
			MosOperands.StackOp stackOp = MosOperands.stackOp(instr);
			if (reg == 'A' && stackOp == MosOperands.StackOp.PUSH_A) {
				saved.push(holds);
			}
			else if (reg == 'A' && stackOp == MosOperands.StackOp.PULL_A) {
				if (saved.isEmpty()) {
					return false;
				}
				holds = saved.pop();
			}
			else if (stackOp == MosOperands.StackOp.PUSH_STATUS) {
				saved.push(Boolean.FALSE);
			}
			else if (stackOp == MosOperands.StackOp.PULL_STATUS) {
				if (saved.isEmpty()) {
					return false;
				}
				saved.pop();
			}
			else {
				if (writesStackPointer(instr, stackPointer)) {
					return false;
				}
				if (MosOperands.writesRegister(instr, register)) {
					holds = false;
				}
			}
			cursor = instr.getMaxAddress().next();
			if (cursor == null) {
				return false;
			}
		}
		return holds && saved.isEmpty();
	}

	/**
	 * The address {@code instr} reloads {@code reg} from, when it is a plain load whose target is
	 * statically certain -- the memory half of {@link #argumentSurvivesPrologue}'s save/restore
	 * model, and the load-side predicate of {@link #inboundArgumentCell}. Null for anything else,
	 * including an immediate load (no address operand at all) and an indexed one
	 * ({@link MosOperands#plainAbsoluteTarget} refuses those, since their target is
	 * runtime-dependent).
	 */
	// Package-private (not private): SaveRestoreTrampolines.restoresEntryBank also calls
	// this (grm-shnf step 3).
	public static Address argumentReloadSource(Instruction instr, char reg) {
		if (!MosOperands.loadsInto(instr, reg)) {
			return null;
		}

		return MosOperands.plainAbsoluteTarget(instr);
	}

	/**
	 * The memory cell a helper takes its argument IN, when the caller passes the bank through RAM
	 * rather than in a register (bead grm-67g) -- or null when no such cell is provable.
	 * <p>
	 * <b>The claim.</b> If the helper's LAST write to {@code reg} before its value-consuming site
	 * is a plain load from cell C, and nothing between the entry and that site could have written
	 * C, then C still holds what the CALLER put there. C is therefore an inbound argument, and its
	 * value must be resolved at the CALL SITE ({@link LocalStoreForwarding#callerCellValue}) rather
	 * than by scanning for {@code reg} there.
	 * <p>
	 * <b>This is the exact dual of {@link #argumentSurvivesPrologue}'s {@code argumentCells}
	 * set</b>, and the two are MUTUALLY EXCLUSIVE by construction. That set admits C only when the
	 * HELPER stores {@code reg} into it (a save/restore across the prologue); this admits C only
	 * when the helper NEVER stores to it. So a helper cannot satisfy both, which is why the order
	 * in which {@link #recoverCallArgument} tries them is not a judgement call -- hoisting this
	 * above the survives-prologue test could not change an answer, only cost a walk.
	 * <p>
	 * <b>Worked example</b>, smb3's {@code FUN_ffc2} with {@code reg == 'A'} and the value site at
	 * {@code $FFC7} (select-data consumes at {@code switchSite}, not {@code firstSite}):
	 * <pre>
	 *   ffc2  LDA #$47      ; clears cell -- an immediate is not a reload
	 *   ffc4  STA $0721     ; lands in `written`, and PROVES a different cell than $0720
	 *   ffc6  STA $8000     ; firstSite, walked THROUGH: the select byte is not the bank
	 *   ffc7  LDA $0720     ; sets cell = $0720   &lt;- the answer
	 *   ffc9  STA $8001     ; the value site; walk stops here
	 * </pre>
	 * The caller side then finishes it: {@code ca23 LDA #$1b / STA $0720 / JSR $ffc2} resolves
	 * {@code $0720} to {@code $1b = 27}. And the counter-example {@code written} exists for is one
	 * instruction away -- a helper whose {@code $FFC4} were {@code STA $0720} would be supplying
	 * its OWN byte, and without that set this would confidently ship {@code $47} as the bank,
	 * which is the very number the regression this bead tracks shipped.
	 * <p>
	 * <b>Not a restoration of anything.</b> smb3's correct {@code r7=27/26} predates the prologue
	 * guard, but it was never sourced from the shadow: {@code local} was simply the caller-side
	 * REGISTER scan, and {@code LDA #$1b / STA $0720 / JSR} happens to leave {@code $1b} still in
	 * A. That is luck the idiom happens to grant, not a mechanism. This rule reaches the same
	 * number for a sound reason, and keeps reaching it when the caller's A is clobbered.
	 * <p>
	 * <b>The bound is {@link #helperValueSite}, not {@code firstSite}</b> -- see that method for
	 * why the two predicates want opposite-looking bounds for the same underlying reason.
	 * <p>
	 * <b>{@link #insideHelperEntry}, not the function's entry point.</b> Bionic Commando's
	 * {@code FUN_dca8} ({@code LDA $65 / STA $E000}) is a real inbound-cell helper when entered at
	 * {@code $DCA8}; entered mid-body at {@code $DCAA} the walk starts past the load, finds no
	 * reload, and correctly returns null -- one function, two answers, exactly as
	 * {@link #argumentSurvivesPrologue} documents for its own walk. It also means a FALL-THROUGH
	 * wrapper's prefix IS walked, which matters more than it looks:
	 * {@code HelperDiscovery.isPassThroughInto} forbids a wrapper from writing the MECHANISM but not
	 * from writing ordinary RAM, so a wrapper containing {@code STA $0720} is admissible and only the
	 * walk starting at the wrapper's entry catches it.
	 * <p>
	 * <b>A CALL-EDGE wrapper declines outright.</b> There {@link #insideHelperEntry} is the
	 * relay's callee entry, so the walk would cover only the second prologue segment and never see
	 * the wrapper's own prefix. blmaster's shape is the counterexample: a wrapper doing
	 * {@code STA $22 / LDA $22 / JSR helper} in front of a helper whose body begins {@code LDA $22}
	 * would look like an inbound cell, and the value would be resolved at the JSR INTO THE WRAPPER
	 * -- i.e. the byte the wrapper was about to overwrite. Stale, confident, wrong. Today the
	 * branch that calls this is unreachable for a relay model at all ({@code
	 * HelperDiscovery.findCallEdgeWrappers} uses {@link #argumentSurvivesPrologue} as its ADMISSION
	 * gate, so every relay helper in the map already answers true there), so this guard is defensive
	 * -- but the invariant is one refactor away from moving. A generalization over
	 * {@link #prologueSegments} must NOT reset {@code written} per segment the way
	 * {@link #argumentSurvivesPrologue} resets its shadow stack: that reset under-approximates and
	 * errs safe, while forgetting the wrapper's {@code STA $22} errs the unsafe way. Same segment
	 * list, opposite discipline.
	 * <p>
	 * <b>Every flow declines here</b>, where {@link #argumentSurvivesPrologue} merely stops
	 * trusting its save/restore model. A branch costs that predicate a fold; here it would let a
	 * linear-by-address walk skip a write to C, or count one that never executes, and both point
	 * the unsafe way.
	 * <p>
	 * <b>{@link LocalStoreForwarding#writesMemory}, not {@code writesAddress}.</b> The reference-only
	 * test under-reports (an indirect store has no concrete result address, refless stores exist,
	 * and the read-modify-write mnemonics are invisible to {@code storeRegister}). In the
	 * save/restore model a missed write is bounded by {@code holdsArgument}; here it is directly a
	 * confident wrong bank.
	 *
	 * <b>A cell in the live part of the stack page is refused</b> ({@link StackFloor}). This walk
	 * is the one place where the hazard is not hypothetical: the caller reached {@code entry}
	 * through a {@code JSR}, which pushed two bytes, and neither that nor a {@code PHA} inside
	 * the range is visible to {@link LocalStoreForwarding#writesMemory}. Unlike the other two
	 * consumers of the floor, a wrong answer here is a confident wrong bank rather than a
	 * forfeited forward, so the guard matters most here even though the code is smallest.
	 *
	 * @param entry     where control actually arrives -- {@link #insideHelperEntry}
	 * @param valueSite where the mechanism consumes the byte -- {@link #helperValueSite}
	 */
	static Address inboundArgumentCell(Program program, Address entry, Address valueSite, char reg) {
		InboundLoad load = inboundArgumentLoad(program, entry, valueSite, reg);
		return load == null ? null : load.cell();
	}

	/**
	 * The RAM cell {@link #inboundArgumentCell} proved, together with the address of the helper
	 * instruction that loads it (bead grm-m95.5). The load address is what lets a caller-side
	 * value be attached to exactly that load ({@link RegisterEnv#callerCellLoad}) rather than to
	 * every read of the cell.
	 */
	record InboundLoad(Address cell, Address loadAt) {
	}

	/** {@link #inboundArgumentCell}'s proof, naming the load it rests on; null when unproved. */
	static InboundLoad inboundArgumentLoad(Program program, Address entry, Address valueSite,
			char reg) {
		if (entry == null || valueSite == null || entry.compareTo(valueSite) > 0) {
			return null;
		}
		Register register = program.getLanguage().getRegister(String.valueOf(reg));
		if (register == null) {
			return null; // cannot ask the question -> do not assume the favorable answer
		}
		Listing listing = program.getListing();
		// The cell reg was LAST plainly loaded from, or null when reg's current value came from
		// anywhere else. Set and cleared by the same statement, which is the whole trick.
		Address cell = null;
		Address cellLoadAt = null;
		// Every address this walk saw written, accumulated over the WHOLE range rather than tested
		// as we go: in FUN_ffc2 the STA $0721 precedes the LDA $0720 that names the cell, so a
		// check applied only after the load would miss a store in the same position.
		Set<Address> written = new LinkedHashSet<>();
		Address cursor = entry;
		while (cursor.compareTo(valueSite) < 0) {
			Instruction instr = listing.getInstructionAt(cursor);
			if (instr == null || instr.getFlowType().isCall() || instr.getFlowType().isTerminal() ||
				instr.getFlows().length > 0) {
				if (cell != null) {
					traceCallStop(program, "inboundCell", entry, instr, reg);
				}
				return null;
			}
			Address fallThrough = instr.getFallThrough();
			Address next = instr.getMaxAddress().next();
			if (next == null || fallThrough == null || !fallThrough.equals(next)) {
				return null; // a gap, an override, or the end of the space -- not one linear path
			}
			if (LocalStoreForwarding.writesMemory(instr)) {
				Address target = StoredValueScanner.effectiveOperandTarget(program, instr, StoredValueScanner.Hooks.INERT,
					RegisterEnv.NONE);
				if (target == null) {
					return null; // a write this scanner cannot place may have landed on the cell
				}
				written.add(target);
			}
			if (MosOperands.writesRegister(instr, register)) {
				cell = argumentReloadSource(instr, reg);
				cellLoadAt = cell == null ? null : instr.getMinAddress();
			}
			cursor = next;
		}
		// StackFloor: the caller's own JSR pushed a return address, and any PHA in the range was
		// stepped over as inert, both at addresses writesMemory cannot name. A cell at or above
		// the floor may therefore have been clobbered between the caller's store and this load.
		// (The null-cell case reaches mayAliasStack's "unplaceable reads as unsafe" answer and
		// would be rejected by the cell != null test below regardless -- same verdict either way.)
		return cursor.equals(valueSite) && cell != null && !written.contains(cell) &&
			!StackFloor.mayAliasStack(program, cell) ? new InboundLoad(cell, cellLoadAt) : null;
	}

	/**
	 * Whether {@code cell} still holds what the CALLER left in it when control reaches the load at
	 * {@code loadAt}, entered at {@code entry} (bead grm-m95.7): the straight fall-through line
	 * {@code [entry, loadAt)} has no call, no flow instruction, no terminal, and no write that
	 * could land on {@code cell} -- an unplaceable write counts as one, exactly as in
	 * {@link #inboundArgumentLoad} -- and {@code cell} is below the stack floor. Same discipline
	 * as that proof, over an arbitrary load instead of the helper's last definition of its
	 * argument register.
	 */
	public static boolean cellUntouchedFromEntry(Program program, Address entry, Address loadAt,
			Address cell) {
		if (entry == null || loadAt == null || cell == null || entry.compareTo(loadAt) > 0 ||
			StackFloor.mayAliasStack(program, cell)) {
			return false;
		}
		Listing listing = program.getListing();
		Address cursor = entry;
		while (cursor.compareTo(loadAt) < 0) {
			Instruction instr = listing.getInstructionAt(cursor);
			if (instr == null || instr.getFlowType().isCall() || instr.getFlowType().isTerminal() ||
				instr.getFlows().length > 0) {
				return false;
			}
			Address next = instr.getMaxAddress().next();
			Address fallThrough = instr.getFallThrough();
			if (next == null || fallThrough == null || !fallThrough.equals(next)) {
				return false;
			}
			if (LocalStoreForwarding.writesMemory(instr)) {
				Address target = StoredValueScanner.effectiveOperandTarget(program, instr,
					StoredValueScanner.Hooks.INERT, RegisterEnv.NONE);
				if (target == null || target.equals(cell)) {
					return false;
				}
			}
			cursor = next;
		}
		return cursor.equals(loadAt);
	}

	/** {@link #inboundArgumentCell} asked of a helper model; null for a call-edge wrapper. */
	private static Address inboundArgumentCell(Program program, HelperModel helper, char reg) {
		if (helper.relay() != null) {
			return null;
		}
		return inboundArgumentCell(program, insideHelperEntry(helper), helperValueSite(helper), reg);
	}

	/**
	 * Whether {@code instr} moves the stack pointer, for {@link #argumentSurvivesPrologue}'s
	 * shadow stack.
	 * <p>
	 * <b>Compared by BASE register, not by identity.</b> The 6502 declares the stack pointer
	 * twice over the same bytes -- a two-byte {@code SP} and a one-byte {@code S} -- and
	 * {@code CompilerSpec.getStackPointer()} answers one while {@code TXS}'s p-code writes the
	 * other. An {@code equals} test (which is what {@link MosOperands#writesRegister}
	 * deliberately does, and must keep doing for A/X/Y) therefore reports that {@code TXS} does
	 * not touch the stack, and the shadow stack would go on trusting a depth that had just moved
	 * underneath it. Measured, not theorised: the {@code TXS} case was the one unit test that
	 * failed on the identity comparison.
	 * <p>
	 * Package-private for a second consumer (grm-mej.3 increment 2):
	 * {@code CrossBlockStackPairing.findMatchingPush} needs the identical base-register-aware test
	 * for its own PHA/PLA depth pairing, over a BACKWARD walk rather than this method's forward
	 * one. Reused verbatim rather than reimplemented so the two walks cannot silently drift apart
	 * on what "moves the stack pointer" means.
	 */
	public static boolean writesStackPointer(Instruction instr, Register stackPointer) {
		Register wanted = stackPointer.getBaseRegister();
		for (Object o : instr.getResultObjects()) {
			if (o instanceof Register r && wanted.equals(r.getBaseRegister())) {
				return !PushedReturnCall.isReturnPush(instr); // a part of a balanced call
			}
		}
		return false;
	}

	/**
	 * What A, X and Y hold at {@code callInstr}, packaged with {@code entryAddr} (the called
	 * helper's entry) as the address a backward scan started inside that helper must stop at.
	 * This is what makes {@link BankSwitchStrategy#depositHelperArgument}'s mini-inlining
	 * possible without any input-register discovery: the scan inside the helper is
	 * demand-driven, so supplying all three registers and letting it pull whichever it actually
	 * reads is both simpler and strictly more capable than deducing an argument convention
	 * (grm-hum increment 2 -- Contra's helper takes its bank in Y while
	 * {@link HelperDiscovery#findHelpers} can only see the {@code STA}'s A).
	 * <p>
	 * <b>Masked to {@code 0xFF}, deliberately not to the mechanism's {@code stateMask}.</b> An
	 * index register is not the mechanism's field: Contra's UxROM latch has {@code mask: 0x0F},
	 * and narrowing Y to four bits would truncate the very index used to read the bank table.
	 * {@code argValue}'s {@code stateMask} narrowing in {@link #recoverCallArgument} is a
	 * different question (the field value itself) and keeps it.
	 * <p>
	 * {@link StoredValueScanner.Hooks#INERT} is used because the scan runs in the CALLER, outside any mechanism's
	 * interpretation: the caller's mechanism writes are not this helper's, and no strategy's
	 * load resolution applies to a register the caller is merely setting up. A register the
	 * scan cannot pin down comes back {@link BankState#unknown()}, which is what keeps a
	 * RAM-sourced argument honestly unresolved instead of guessed.
	 * <p>
	 * <b>Each register is then filtered by whether it SURVIVES the UNWALKED part of the
	 * prologue</b> (bead grm-k90, narrowed by grm-4bgh increment 3). The three scans above run in
	 * the caller and answer "what did the caller leave here"; the env claims something stronger
	 * -- "what holds at {@code entryAddr}" -- and for a WRAPPER model those differ, because the
	 * wrapper's own body runs in between and nothing forbids it writing X or Y
	 * ({@link HelperDiscovery#isPassThroughInto} admits an {@code LDX #imm} without blinking).
	 * {@link #unwalkedPrologueSegments} answers exactly that question restricted to the segments
	 * {@link #recoverCallArgument}'s own mini-inline scan does not itself traverse (see its
	 * javadoc for why the traversed segments need no second check), and
	 * {@link #argumentSurvivesPrologue(Program, List, char)} is asked over that narrowed list
	 * ONCE PER REGISTER rather than once for {@link HelperDiscovery.HelperModel#argReg}, with a
	 * register that does not survive handed back as {@link BankState#unknown()} instead of the
	 * caller's stale value. Per-register is the whole point: on Contra's {@code FUN_c139} A does
	 * not survive ({@code LDA $8000}) while Y does, and Y is the one the latch consumes -- running
	 * the test on {@code argReg} alone would let a clobber of a register nobody reads suppress a
	 * correct recovery.
	 * <p>
	 * For an ordinary helper this filter is now a no-op by construction, not merely
	 * "redundant-but-harmless": its one prologue segment is entirely WALKED by the mini-inline
	 * scan, so {@link #unwalkedPrologueSegments} hands back an empty list and {@link #survivingScan}
	 * adopts the caller-side scan unfiltered. The scan meets any clobber of {@code reg} itself
	 * before it reaches {@code entryAddr}, so the env value is trusted only when the scan
	 * traversed the ENTIRE unwalked span without finding a definition of the register -- which is
	 * also the soundness argument for the wrapper case below. It remains LOAD-BEARING for a
	 * CALL-EDGE wrapper's PREFIX segment ({@code [entry, relay.callSite()]}), which lies strictly
	 * before the scan's stop ({@code relay.calleeEntry()}, per {@link #insideHelperEntry}) and so
	 * is never walked at all -- that is the soundness hole this bead was originally filed on, and
	 * it is closed here rather than by forcing X/Y to unknown for wrapper models wholesale
	 * (considered and rejected in grm-2dr increment 2 as strictly less precise).
	 * <p>
	 * {@code crossableJoin} is passed through untouched; see {@link #crossableWrapperJoin} for
	 * where it comes from and {@link RegisterEnv} for why crossing it is sound.
	 * <p>
	 * {@code localIn} (bead grm-mej.3 item 4) is {@code recoverCallArgument}'s own
	 * {@code localIn} -- the call's tracked in-state, already narrowed to {@code helper}'s
	 * mechanism's field-local space -- threaded down to {@link #survivingScan} so a mirror-aware
	 * {@link BankSwitchStrategy#callerSideHooks} can answer from real state instead of the
	 * historical {@link BankState#unknown()}. It is what makes {@code CallSiteRegKey} need the
	 * in-state in its key: this method's result can now differ across two calls at the same
	 * address under different {@code localIn}.
	 */
	private static RegisterEnv callSiteRegisters(Program program, Instruction callInstr,
			Address entryAddr, Address crossableJoin, HelperModel helper, MechanismState localIn,
			RegisterEnv path, StoredValueScanner.Hooks callerHooks) {
		List<PrologueSegment> unwalked = unwalkedPrologueSegments(entryAddr, helper);
		// The env this builds describes the helper's ENTRY and is consumed by scans inside the
		// helper; it deliberately carries no arms of its own (see the eight-argument
		// recoverCallArgument). The caller-side scans that populate it do walk the arms.
		StoredValueScanner.Scan aScan = survivingScan(program, callInstr, 'A', unwalked, localIn,
			path, callerHooks, PartialByte.BYTE_MASK);
		StoredValueScanner.Scan xScan = survivingScan(program, callInstr, 'X', unwalked, localIn,
			path, callerHooks, PartialByte.BYTE_MASK);
		StoredValueScanner.Scan yScan = survivingScan(program, callInstr, 'Y', unwalked, localIn,
			path, callerHooks, PartialByte.BYTE_MASK);
		Map<Character, StoredValueScanner.ReadBack> readBacks = new HashMap<>();
		// bead grm-ld68: classification at the byte bits the MECHANISM consumes (grm-hp9s:
		// argumentByteMask, no longer its field-local width), separately from the 0xFF-masked
		// scans above -- see readBackFor's javadoc for why the wider scan alone
		// cannot be trusted here.
		Instruction switchSite = helper.switchSite() == null ? null
				: program.getListing().getInstructionAt(helper.switchSite());
		int byteMask = argumentByteMask(program, helper, switchSite,
			helper.placement().widthMask());
		readBackFor(readBacks, 'A', aScan, program, callInstr, unwalked, localIn, path,
			callerHooks, byteMask);
		readBackFor(readBacks, 'X', xScan, program, callInstr, unwalked, localIn, path,
			callerHooks, byteMask);
		readBackFor(readBacks, 'Y', yScan, program, callInstr, unwalked, localIn, path,
			callerHooks, byteMask);
		return new RegisterEnv(entryAddr, crossableJoin, aScan.value(), xScan.value(),
			yScan.value()).withReadBacks(readBacks)
				.withEntryPathJoins(entryPathJoins(program, entryAddr, helper.sites()))
				.withCallerCellLoads(callerCellLoads(program, callInstr, helper, localIn, path,
					callerHooks, byteMask));
	}

	/**
	 * The ZERO-PAGE-CELL ARGUMENT channel (bead grm-m95.5): for a helper whose bank arrives in a
	 * RAM cell rather than a register ({@code LDA $59 / STA $8008 / RTS}), what the CALL SITE's own
	 * straight-line code left in that cell, keyed by the helper's load of it.
	 * <p>
	 * It exists because a strategy that re-derives the latch value INSIDE the helper
	 * ({@link BankSwitchStrategy#consumesHelperArgument} false: memory-latch) never takes the
	 * {@link #inboundArgumentCell} branch of {@link #recoverCallArgument}, and its mini-inline scan
	 * reaches the helper's {@code LDA $59} and stops at an opaque RAM read. This hands that scan the
	 * caller's value for exactly that load, the way {@link #callSiteRegisters} hands it the caller's
	 * A/X/Y at the entry -- the same context-sensitive argument, extended from registers to the one
	 * cell the helper provably reads untouched.
	 * <p>
	 * <b>Soundness</b> is the conjunction of two proofs. Inside the helper,
	 * {@link #inboundArgumentLoad}: the helper's last definition of its argument register before
	 * the value site is a plain load of the cell, on one straight line from the entry, with no
	 * write to that cell (nor any unplaceable write) anywhere on it. In the caller,
	 * {@link LocalStoreForwarding#callerCellScan}: the last store to the cell is in the call's own
	 * basic block, with no join, no unplaceable write and no call that may write it between that
	 * store and the call. A store to the cell between the setup and the call therefore hides the
	 * setup (the walk meets the later store first and resolves THAT), and an incoming edge or an
	 * opaque write ends the walk unresolved -- never a stale earlier value. The result is an
	 * unresolved {@code RESTORED_BANK}/{@code ANALYZER_LIMIT} scan in every case but a proven one.
	 * The helper's argument register is the one its mechanism write stores
	 * ({@link HelperModel#argReg}); a call-edge wrapper declines, as {@link #inboundArgumentCell}
	 * does.
	 */
	private static Map<Address, StoredValueScanner.Scan> callerCellLoads(Program program,
			Instruction callInstr, HelperModel helper, MechanismState localIn, RegisterEnv path,
			StoredValueScanner.Hooks callerHooks, int byteMask) {
		Character reg = helper.argReg();
		if (reg == null || helper.relay() != null || helper.strategy() == null ||
			helper.strategy().consumesHelperArgument()) {
			return Map.of();
		}
		InboundLoad load = inboundArgumentLoad(program, insideHelperEntry(helper),
			helperValueSite(helper), reg);
		if (load == null) {
			return Map.of();
		}
		StoredValueScanner.Scan scan = LocalStoreForwarding.callerCellScan(program, callInstr,
			load.cell(), localIn, byteMask, callerHooks, path);
		scan = new StoredValueScanner.Scan(scan.value().restrict(byteMask), scan.stop(),
			scan.readBack());
		boolean resolved = scan.value().knownMask() != 0;
		boolean restored = scan.stop() == BankSwitchStrategy.ValueStop.RESTORED_BANK &&
			scan.readBack() != null;
		return resolved || restored ? Map.of(load.loadAt(), scan) : Map.of();
	}

	/**
	 * Records a {@link StoredValueScanner.ReadBack} into {@code readBacks} under {@code reg},
	 * when one applies (bead grm-ld68).
	 * <p>
	 * <b>Why {@code wideScan} (masked to 0xFF) alone is not enough.</b> {@code stopped()}'s
	 * demotion rule -- "a read-back that resolved is just a resolved value", i.e. any KNOWN bit
	 * in the combined value discards the {@code RESTORED_BANK} classification and the
	 * {@link StoredValueScanner.ReadBack} with it -- is right when the scan's own mask matches
	 * the mechanism's field width, but not here: {@code BankMirrors.IdentifyingEncoding#byteFor}
	 * marks every bit OUTSIDE the mechanism's {@code mask} known-zero on a
	 * {@code ROM_IDENTIFYING} mirror (a true, proven fact about the byte -- see that method's
	 * javadoc), and at {@code wideScan}'s 0xFF mask those bits are NOT masked away, so
	 * {@code combine()} reports {@code knownMask != 0} and demotes even though the FIELD itself
	 * -- the only part the identity-table rule needs -- never resolved. The register's real
	 * caller-side scan (the {@code argReg} scan in {@link #recoverCallArgument}, masked to
	 * the strategy's {@code argumentByteMask}) never hits this: its own mask already excludes
	 * exactly those bits (grm-hp9s: the consumed bits at their BYTE position, which for a
	 * shifted latch such as GxROM's {@code mask 3, shift 4} is not the field-local width) -- so
	 * {@code knownMask} comes back zero there and the classification survives -- which is why
	 * contra's A-channel restore worked before this bead touched anything. A second scan,
	 * {@code narrowScan}, run at that same byte mask purely to recover the classification the wide
	 * scan lost, reproduces that same alignment for X/Y. Its OWN value is never used -- only its
	 * {@code stop()}/{@code readBack()} -- so the register's tracked {@code BankState} keeps
	 * coming from {@code wideScan} exactly as {@code surviving}'s original 0xFF convention
	 * requires (narrowing the VALUE would truncate an index genuinely wider than the field).
	 * {@code wideScan}'s own {@code readBack()} is consulted too, as a fallback, for a kind
	 * (e.g. {@code WRITE_THROUGH}) whose {@code mirroredByte} answer carries no such artifact and
	 * so never needed the narrow rescan to begin with.
	 */
	private static void readBackFor(Map<Character, StoredValueScanner.ReadBack> readBacks,
			char reg, StoredValueScanner.Scan wideScan, Program program, Instruction callInstr,
			List<PrologueSegment> unwalked, MechanismState localIn, RegisterEnv path,
			StoredValueScanner.Hooks callerHooks, int byteMask) {
		if (wideScan.stop() == BankSwitchStrategy.ValueStop.RESTORED_BANK
				&& wideScan.readBack() != null) {
			readBacks.put(reg, wideScan.readBack());
			return;
		}
		StoredValueScanner.Scan narrowScan = survivingScan(program, callInstr, reg, unwalked,
			localIn, path, callerHooks, byteMask);
		if (narrowScan.stop() == BankSwitchStrategy.ValueStop.RESTORED_BANK
				&& narrowScan.readBack() != null) {
			readBacks.put(reg, narrowScan.readBack());
		}
	}

	/**
	 * The subset of {@link #prologueSegments} the mini-inline scan at
	 * {@link #recoverCallArgument} does NOT itself walk, i.e. the only segments over which
	 * {@link #callSiteRegisters}' grm-k90 filter is still doing real work (bead grm-4bgh
	 * increment 3).
	 * <p>
	 * <b>Why this narrowing is sound, not just an optimization.</b> The mini-inline scan runs
	 * backward from {@code helper.switchSite()} and stops at {@code entryAddr} (the same
	 * {@code scanStop} the caller of {@link #callSiteRegisters} already computed as
	 * {@link #insideHelperEntry}), so it walks exactly {@code [entryAddr, switchSite]}. Any
	 * clobber of a register inside that span is a clobber the scan meets and reports on its own;
	 * the env's answer for that register is adopted by a strategy ONLY when the scan traverses
	 * the whole span without finding a definition of the register, at which point the two
	 * questions -- "what does the scan see" and "what does the env claim" -- agree by
	 * construction. Filtering a WALKED segment through {@link #argumentSurvivesPrologue} a
	 * second time is therefore redundant-but-harmless, exactly as grm-k90's own javadoc concedes
	 * for the ordinary-helper case.
	 * <p>
	 * The filter stays LOAD-BEARING only for the call-edge wrapper's PREFIX segment
	 * ({@code [entry, relay.callSite()]}): that span lies strictly before {@code scanStop} (which
	 * is {@code relay.calleeEntry()} for a wrapper, per {@link #insideHelperEntry}), so the
	 * mini-inline scan never walks it at all, and a clobber inside it would otherwise slip
	 * through unseen.
	 * <p>
	 * An ORDINARY helper has one segment, {@code [entry, firstSite]}, which is entirely
	 * contained in {@code [entryAddr, switchSite]} because {@code entryAddr == entry} and
	 * {@code firstSite} precedes or equals {@code switchSite} (both are addresses within the
	 * same recognized body). It is therefore always WALKED and never appears in the result.
	 * <p>
	 * <b>Containment is tested conservatively.</b> A segment is WALKED iff {@code entryAddr},
	 * {@code helper.switchSite()}, and the segment's own bounds are all non-null, all share one
	 * address space, and the segment lies within {@code [entryAddr, switchSite]}. Any null, or
	 * any address-space mismatch, is treated as NOT walked -- kept in the filtered list -- rather
	 * than assumed favorable, matching this engine's standing rule that a false decline (one
	 * missing annotation) is acceptable where a false accept (a wrong bank) is not.
	 */
	private static List<PrologueSegment> unwalkedPrologueSegments(Address entryAddr,
			HelperModel helper) {
		Address switchSite = helper.switchSite();
		List<PrologueSegment> segments = prologueSegments(helper);
		List<PrologueSegment> unwalked = new ArrayList<>(segments.size());
		for (PrologueSegment segment : segments) {
			if (!isWalkedByMiniInlineScan(entryAddr, switchSite, segment)) {
				unwalked.add(segment);
			}
		}
		return unwalked;
	}

	/**
	 * Whether the mini-inline scan's span {@code [entryAddr, switchSite]} already covers
	 * {@code segment}, per {@link #unwalkedPrologueSegments}. Never assumes the favorable answer
	 * on missing or mismatched data -- see that method's javadoc.
	 */
	private static boolean isWalkedByMiniInlineScan(Address entryAddr, Address switchSite,
			PrologueSegment segment) {
		Address from = segment.from();
		Address to = segment.to();
		if (entryAddr == null || switchSite == null || from == null || to == null) {
			return false;
		}
		if (!entryAddr.getAddressSpace().equals(switchSite.getAddressSpace())
				|| !entryAddr.getAddressSpace().equals(from.getAddressSpace())
				|| !entryAddr.getAddressSpace().equals(to.getAddressSpace())) {
			return false;
		}
		return from.compareTo(entryAddr) >= 0 && to.compareTo(switchSite) <= 0;
	}

	/**
	 * What the caller left in {@code reg}, or {@link BankState#unknown()} when an UNWALKED
	 * segment of the helper's prologue (see {@link #unwalkedPrologueSegments}) does not preserve
	 * it as far as the site that reads it -- one register's worth of {@link #callSiteRegisters}'
	 * filter (bead grm-k90, narrowed by grm-4bgh increment 3).
	 * <p>
	 * The survival test is evaluated FIRST and the scan skipped when it fails, which is a small
	 * efficiency win but mostly a statement of intent: a value that cannot be attributed is not
	 * merely discarded afterwards, it is never derived.
	 * <p>
	 * <b>An empty {@code unwalked} list means there is nothing left to filter on</b> -- every
	 * segment of the prologue is already covered by the mini-inline scan -- so this returns the
	 * caller-side scan unfiltered rather than calling {@link #argumentSurvivesPrologue(Program,
	 * List, char)}, which treats an empty list as an unproven decline (see its own javadoc) and
	 * would wrongly force every ordinary helper's env to {@link BankState#unknown()}.
	 * <p>
	 * <b>Mirror-aware as of bead grm-mej.3 item 4.</b> {@code localIn} -- {@code helper}'s
	 * mechanism's field-local tracked state at the call, threaded down from
	 * {@link #callSiteRegisters} -- replaces the historical hardcoded
	 * {@link BankState#unknown()}, and {@link #callerHooksFor} replaces the historical
	 * {@code StoredValueScanner.Hooks.INERT}. This is masked to {@code 0xFF} rather than the mechanism's own
	 * {@code stateMask} exactly as before (an index register is not the mechanism's field, see
	 * this method's original javadoc on {@link #callSiteRegisters}); the mask narrowing and the
	 * in-state's coordinate space are independent questions, and only the mask stayed {@code 0xFF}
	 * here. A strategy that does not override {@link BankSwitchStrategy#callerSideHooks} answers
	 * identically to before, since its hooks never consult {@code localIn} at all.
	 * <p>
	 * {@code callerHooks} is {@code recoverCallArgument}'s own -- {@link #callerHooksFor}'s
	 * answer, wrapped with the engine's {@link StateOracle} when one was supplied (grm-mej.3
	 * increment 3) -- passed down rather than re-derived so that the oracle's consultation count
	 * sees these three scans too; the memo decision depends on it.
	 */
	private static StoredValueScanner.Scan survivingScan(Program program, Instruction callInstr,
			char reg, List<PrologueSegment> unwalked, MechanismState localIn, RegisterEnv path,
			StoredValueScanner.Hooks callerHooks, int mask) {
		if (!unwalked.isEmpty() && !argumentSurvivesPrologue(program, unwalked, reg)) {
			return new StoredValueScanner.Scan(PartialByte.unknown(),
				BankSwitchStrategy.ValueStop.ANALYZER_LIMIT);
		}
		// bead grm-ld68: keep the Scan (not just its value) so a RESTORED_BANK stop's ReadBack
		// survives into callSiteRegisters' env -- see readBackFor. mask is a parameter as of
		// grm-ld68 (was hardcoded 0xFF): callSiteRegisters calls this once per register at 0xFF
		// for the tracked VALUE (unchanged convention) and again at the mechanism's own
		// stateMask, value discarded, purely to recover a classification the wider mask's
		// mirror-derived known-zero bits would otherwise demote away.
		return StoredValueScanner.resolveStoredValueScan(program, callInstr, reg, localIn, mask,
			callerHooks, path);
	}

	/**
	 * The one control-flow join a mini-inline scan for {@code helper} may walk through, or
	 * {@code null} for the overwhelmingly common "none" (bead grm-k90).
	 * <p>
	 * <b>The problem it solves.</b> For a PASS-THROUGH WRAPPER, {@link #insideHelperEntry}
	 * correctly reports the WRAPPER's entry as where control arrived -- but that stop is not
	 * REACHABLE. The scan starts at the switch site, inside the wrapped helper, and the wrapped
	 * helper's own entry lies between it and the stop. That entry is a genuine control-flow join,
	 * because the direct callers who bypass the wrapper jump straight to it, so
	 * {@code StoredValueScanner}'s join refusal fires and the walk dies short of the env. On
	 * Contra this is the entire defect: {@code c0cb LDY #1 / JSR $c13f} resolves because its stop
	 * IS the join and {@code stopsAt} is tested first, while the identical {@code c094 LDY #1 /
	 * JSR $c139} warns because its stop is two instructions further back and the join wins the
	 * race.
	 * <p>
	 * <b>What is nominated.</b> "The entry of the body that actually contains {@code firstSite}"
	 * -- which is what {@link #insideHelperEntry}'s javadoc already claims to compute and, for a
	 * pass-through wrapper, does not. It is taken from the function containing {@code firstSite}
	 * rather than stored on {@link HelperDiscovery.HelperModel} deliberately:
	 * {@link HelperDiscovery.HelperModel#atFallThroughWrapper} overwrites {@code entry} with the
	 * wrapper's, so recording the wrapped entry would mean a new field on a ten-field record, and one
	 * that would have to be threaded correctly through a CHAIN of wrappers. Deriving it gets the
	 * chained case right for free -- every outer wrapper is contiguous with the next and contributes
	 * no join of its own, so the function containing {@code firstSite} is the innermost helper however
	 * many wrappers are stacked on it.
	 * <p>
	 * <b>The window test is what keeps it honest</b>, and it is not a formality -- it is the only
	 * thing standing between this and licensing a join nobody proved anything about. The nominee
	 * must lie STRICTLY after {@code scanStop} and at or before {@code firstSite}. Walk the four
	 * model shapes:
	 * <ul>
	 * <li>ORDINARY HELPER: the nominee IS {@code scanStop}, not strictly after it, so
	 * {@code null}. Byte-for-byte no change, which is what lets this land without re-blessing
	 * every golden.</li>
	 * <li>MID-BODY ENTRY (Bionic Commando's {@code $DCAA} inside {@code FUN_dca8}): the nominee is
	 * {@code dca8}, BEFORE the stop, so {@code null}. That case must not regress and structurally
	 * cannot -- the whole point of a mid-body entry is that the prologue was skipped, and
	 * licensing a join behind the stop would walk the scan into exactly the code the call
	 * avoided.</li>
	 * <li>PASS-THROUGH WRAPPER (Contra): {@code c139 < c13f <= c142}. Nominated. This is the
	 * fix.</li>
	 * <li>CALL-EDGE WRAPPER: {@code scanStop} is {@code relay.calleeEntry()}. If the wrapped model
	 * is itself a pass-through wrapper the nominee is after it and crossing is licensed by THAT
	 * wrapper's own {@link HelperDiscovery#isPassThroughInto} proof; otherwise the nominee is the stop
	 * and this returns {@code null}.</li>
	 * </ul>
	 * In every nominated case the span between stop and nominee is a pass-through wrapper's body,
	 * which {@link HelperDiscovery#isPassThroughInto} has already proved is straight-line, fully
	 * disassembled, mechanism-inert and reached only by unconditional fallthrough. That proof is the
	 * licence; see {@link RegisterEnv}'s class javadoc for why it is sufficient.
	 * <p>
	 * <b>Why the join is crossed rather than the stop simply MOVED to the nominee.</b> Moving it
	 * would have been a smaller change and it is the wrong one. The scan would then stop at the
	 * wrapped helper's entry and adopt {@link #callSiteRegisters}' prologue-FILTERED values,
	 * throwing away whatever the wrapper's own body supplies -- a wrapper of the shape
	 * {@code LDY #3} / fall-through-into-helper would report Y unknown (the filter correctly says
	 * Y does not survive a prologue that writes it) where today's scan reads the {@code LDY #3}
	 * directly. Crossing keeps the walk going through the wrapper's prefix, so its writes and
	 * loads are read natively by the machinery that already knows how, and the filter is left to
	 * do its work only at the true outer stop.
	 * <p>
	 * Takes {@code firstSite} and {@code scanStop} loose rather than a
	 * {@link HelperDiscovery.HelperModel}, and is package-private static, for one reason:
	 * {@code HelperDiscovery.HelperModel} is private, so a test that wanted a model could not build
	 * one -- the constraint that kept grm-2dr increment 1's wrapper tests at the predicate level. Same
	 * precedent as {@link #argumentSurvivesPrologue} and {@link HelperDiscovery#isPassThroughInto},
	 * and the two parameters are the only two the window test reads anyway.
	 */
	static Address crossableWrapperJoin(Program program, Address firstSite, Address scanStop) {
		if (firstSite == null || scanStop == null) {
			return null;
		}
		Function body = program.getFunctionManager().getFunctionContaining(firstSite);
		if (body == null) {
			return null;
		}
		Address nominee = body.getEntryPoint();
		if (nominee.compareTo(scanStop) <= 0 || nominee.compareTo(firstSite) > 0) {
			return null;
		}
		return nominee;
	}

	/** How far {@link #entryPathJoins} walks before giving up; a helper whose store sits further
	 * than this from its entry gets no licence, which only forfeits a fold. */
	private static final int ENTRY_PATH_MAX_STEPS = 32;

	/**
	 * The control-flow joins a call entering at {@code entryAddr} passes through by plain
	 * fall-through on its way to the helper's sites (bead grm-dos9.2) -- the licence
	 * {@link RegisterEnv#mayCrossJoinAt} spends for {@link RegisterEnv#entryPathJoins}.
	 * <p>
	 * <b>The shape.</b> A helper with several entries that converge on one store: every later
	 * entry is a join (its own callers' JSRs, a JMP, a BNE), so the in-helper backward scan
	 * refuses it and the call resolves nothing, although on THIS call's path the predecessor is
	 * certain. cv3, byte-exact:
	 * <pre>
	 *   e2d6  LDA #$87 / e2d8 BNE e2dc     ; second entry, always taken
	 *   e2da  LDA #$9e                     ; FUN_e2da's entry
	 *   e2dc  STA $5116 / RTS              ; join: the BNE and the fall-through
	 *
	 *   e2e0  PHA / LDA $21 / STA $22 / PLA ; FUN_e2e0: save the old shadow, keep A
	 *   e2e6  STA $21                       ; FUN_e2e6: a join (JSRs, JMP e2e6 from e9b0/ff3d)
	 *   e2e8  STA $5115 / RTS               ; FUN_e2e8: a join (JSRs)
	 * </pre>
	 * <p>
	 * <b>The proof.</b> Walk FORWARD from {@code entryAddr}, one instruction at a time, while each
	 * instruction is disassembled and has no flow of its own (no branch, jump, call or terminator)
	 * and falls through to the next. Every instruction reached that way is reached on this call's
	 * path from its fall-through predecessor and from nothing else, so a join among them may be
	 * crossed along that one edge -- the entry stop's context-sensitive argument
	 * ({@link RegisterEnv}'s class javadoc), applied once per join instead of once. The walk stops
	 * at the first instruction that is not straight-line, at the last of {@code sites}, or after
	 * {@link #ENTRY_PATH_MAX_STEPS}; joins collected before a stop stay valid, because the prefix
	 * before it is still the only path. The entry itself is never included: crossing it would walk
	 * behind the stop into code this call skipped (bionic's mid-body {@code $DCAA}).
	 * <p>
	 * <b>A join this call can RE-ENTER is excluded</b> -- the half of the proof the first cut of
	 * this bead missed, caught on smb3's {@code FUN_ffad}, a six-iteration select loop whose
	 * {@code BPL} targets an instruction on the straight-line prefix. "Reached by fall-through" is
	 * true of that join's FIRST execution only; the site's last execution comes round the back-edge
	 * with a different Y, and licensing the crossing rendered {@code select=5} as known where the
	 * loop ends on 0. So every other incoming flow must come from code this call cannot execute --
	 * other callers, a sibling entry above this one (cv3's {@code BNE e2dc} at {@code e2d8}), an
	 * outside {@code JMP} -- checked against {@link #reachableFromEntry}, and when that set cannot
	 * be bounded nothing is licensed at all.
	 * <p>
	 * <b>What it does NOT license.</b> A join entered by a JMP or a taken branch on this path
	 * (bionic's {@code dcbe STA $65 / JMP dcaa}) -- that edge is not the fall-through one
	 * {@link StoredValueScanner#pathPredecessor} steps along, and would need an arm map instead.
	 * Same structural guarantee as the single crossable join: the env carrying this set is used for
	 * one call site's {@code CallEffect} only, never cached as a switch result.
	 *
	 * @param program the program
	 * @param entryAddr where the call enters the helper (the scan's stop)
	 * @param sites the helper's mechanism-write sites; the walk ends at the last of them
	 * @return the joins on the straight-line path, in path order; empty when there are none
	 */
	public static Set<Address> entryPathJoins(Program program, Address entryAddr, List<Address> sites) {
		if (entryAddr == null || sites == null || sites.isEmpty()) {
			return Set.of();
		}
		Address last = sites.stream().max(Address::compareTo).get();
		if (last.compareTo(entryAddr) <= 0) {
			return Set.of();
		}
		Listing listing = program.getListing();
		Set<Address> reachable = reachableFromEntry(listing, entryAddr);
		if (reachable == null) {
			return Set.of();
		}
		Instruction prev = listing.getInstructionAt(entryAddr);
		Set<Address> joins = new LinkedHashSet<>();
		for (int steps = 0; prev != null && steps < ENTRY_PATH_MAX_STEPS; steps++) {
			FlowType flow = prev.getFlowType();
			Address next = prev.getFallThrough();
			if (flow.isJump() || flow.isCall() || flow.isTerminal() || next == null) {
				break;
			}
			Instruction cur = listing.getInstructionAt(next);
			if (cur == null || cur.getMinAddress().compareTo(last) > 0) {
				break;
			}
			if (FlowEdges.isControlFlowJoin(program, cur, prev) &&
				!reentered(program, cur.getMinAddress(), reachable)) {
				joins.add(cur.getMinAddress());
			}
			prev = cur;
		}
		return joins;
	}

	/** How many instructions {@link #reachableFromEntry} visits before declining. */
	private static final int ENTRY_REACH_MAX_INSTRS = 256;

	/**
	 * Every instruction a call entering at {@code entryAddr} can execute before it returns, as far
	 * as the listing's own flows say: branch and jump targets, and the fall-through of everything
	 * that has one -- a {@code JSR}'s included, its callee not. {@code null} when that cannot be
	 * bounded honestly: an undisassembled successor, a computed jump with no resolved target, or
	 * more than {@link #ENTRY_REACH_MAX_INSTRS} instructions.
	 */
	private static Set<Address> reachableFromEntry(Listing listing, Address entryAddr) {
		Set<Address> seen = new LinkedHashSet<>();
		Deque<Address> work = new ArrayDeque<>();
		work.add(entryAddr);
		while (!work.isEmpty()) {
			Address a = work.poll();
			if (!seen.add(a)) {
				continue;
			}
			if (seen.size() > ENTRY_REACH_MAX_INSTRS) {
				return null;
			}
			Instruction instr = listing.getInstructionAt(a);
			if (instr == null) {
				return null;
			}
			FlowType flow = instr.getFlowType();
			if (flow.isJump()) {
				Address[] targets = instr.getFlows();
				if (targets.length == 0) {
					return null; // computed jump with no resolved target
				}
				work.addAll(List.of(targets));
			}
			Address fall = instr.getFallThrough();
			if (fall != null && !flow.isTerminal()) {
				work.add(fall);
			}
		}
		return seen;
	}

	/**
	 * Whether {@code join} has an incoming flow from an instruction this same call can execute --
	 * a loop's back-edge (smb3 {@code FUN_ffad}: {@code LDY #5 / ffaf TYA ... DEY / BPL ffaf}). Its
	 * fall-through predecessor carries no reference, so every flow reference counted here is
	 * another edge; one from inside {@code reachable} means the join is entered on this call's path
	 * by more than the straight-line prefix, and the last execution of the site may not be the
	 * first.
	 */
	private static boolean reentered(Program program, Address join, Set<Address> reachable) {
		for (Reference ref : program.getReferenceManager().getReferencesTo(join)) {
			if (ref.getReferenceType().isFlow() && !ref.getReferenceType().isCall() &&
				reachable.contains(ref.getFromAddress())) {
				return true;
			}
		}
		return false;
	}

	/**
	 * A helper call site's positioned effect: {@code state} is the recovered value in the
	 * board's absolute state bits (like {@link SwitchResult#effect}); {@code ownedMask} is
	 * which of those absolute bits this call site is authoritative over -- the mask
	 * {@link BankDataflowEngine#runDataflow} folds {@code state} into via
	 * {@link BankDataflowEngine#overwrite}, distinct from {@code state.knownMask()} for exactly the
	 * reason {@link BankSwitchStrategy.HelperDeposit} documents (a touched-but-unresolved bit is owned
	 * and poisoned; an untouched bit is neither).
	 * <p>
	 * {@code noInboundArgument} (bead grm-jqt0) is true when {@link #recoverCallArgument} proved
	 * -- via {@link #argumentDefinitelyClobbered}, not merely a failed
	 * {@link #argumentSurvivesPrologue} -- that the register this helper reads is REDEFINED by
	 * the helper's own prologue on every path, independent of whatever the caller passed. It says
	 * nothing about whether {@code argumentResolved} ended up true anyway through one of the
	 * other two recovery channels (a caller-side memory cell, or a constant the helper's own body
	 * supplies): those are orthogonal questions, and a consumer of this field cares about it only
	 * when {@code argumentResolved} is false, which is exactly {@code BoardBankAnalyzer}'s use.
	 * <p>
	 * {@code secondTierRelay} (bead grm-ylm6) is set -- always by the CALLER of
	 * {@link #recoverCallArgument}, never by this method itself -- when this call site's own
	 * address is a known SECOND-TIER HELPER's relay call: a wrapper function that forwards a
	 * register argument, taken from ITS OWN caller, into this real helper. It is meaningful only
	 * when {@code argumentResolved} is false; a consumer that finds it true there should classify
	 * the gap as {@link BankSwitchStrategy.ValueStop#SECOND_TIER_ARGUMENT} rather than
	 * {@link BankSwitchStrategy.ValueStop#ANALYZER_LIMIT} -- an honest gap recoverable one frame
	 * out, at the wrapper's own call sites, not our limitation at this one. See
	 * {@link HelperDiscovery#findSecondTierHelpers} for how a relay call site earns this flag.
	 * <p>
	 * {@code restoreCell} (bead grm-yflf) is non-null only when {@link #restoreSourceCell} proved
	 * this call's helper is a no-argument RESTORE entry, naming the memory cell it restores the
	 * bank from. Always {@code null} when {@code noInboundArgument} is false -- it is computed
	 * only after that proof already holds, never independently -- and, like
	 * {@code secondTierRelay}, meaningful only when {@code argumentResolved} is false. A consumer
	 * that finds it non-null there should classify the gap as
	 * {@link BankSwitchStrategy.ValueStop#RESTORED_BANK} rather than
	 * {@link BankSwitchStrategy.ValueStop#ANALYZER_LIMIT} -- an honest, RELATIONAL fact ("bank
	 * unchanged from what was saved at this cell"), not our limitation.
	 * <p>
	 * {@code readBack} (bead grm-yflf, the caller-side half) is the OTHER way a call is a
	 * restore: the CALLER's own register scan ended on a plain, unmodified read of a live-bank
	 * mirror -- {@code LDA $29 / PHA / JSR work / PLA / JSR switch} (megaman2 ca12/cb60), or a
	 * bare {@code LDA $29 / JSR switch} in an interrupt tail (d0c3) -- so what the helper commits
	 * is whatever the bank WAS at that read. Independent of {@code noInboundArgument} (the
	 * argument register survives the helper's prologue in this shape; that is what makes the
	 * caller's value the one committed) and of {@code restoreCell}, which names a cell the
	 * HELPER reloads from. Meaningful only when {@code argumentResolved} is false: a read-back
	 * whose value the strategy could pin down is just a resolved argument. Classify as
	 * {@code RESTORED_BANK} exactly as for {@code restoreCell}; {@link #restoredFrom} answers
	 * "which cell" for either kind.
	 */
	public record CallEffect(BankState state, int ownedMask, boolean argumentResolved,
			boolean noInboundArgument, boolean secondTierRelay, Address restoreCell,
			StoredValueScanner.ReadBack readBack) {

		/** The pre-{@code readBack} 6-argument form. */
		public CallEffect(BankState state, int ownedMask, boolean argumentResolved,
				boolean noInboundArgument, boolean secondTierRelay, Address restoreCell) {
			this(state, ownedMask, argumentResolved, noInboundArgument, secondTierRelay,
				restoreCell, null);
		}

		/**
		 * As the 6-argument form above, with {@code secondTierRelay} defaulted false -- every
		 * caller of THIS form already knows {@code restoreCell} (it is computed alongside
		 * {@code noInboundArgument} in {@link #recoverCallArgument}, never guessed), so unlike the
		 * 4-argument form there is nothing this constructor needs to default on its behalf.
		 */
		public CallEffect(BankState state, int ownedMask, boolean argumentResolved,
				boolean noInboundArgument, Address restoreCell) {
			this(state, ownedMask, argumentResolved, noInboundArgument, false, restoreCell, null);
		}

		/**
		 * The cell this call restores the bank from, whichever kind of restore it is (bead
		 * grm-yflf): the mirror named by {@link #readBack} for a caller-side read-back, or
		 * {@link #restoreCell} for a helper-prologue reload; {@code null} when it is neither.
		 * The one accessor a consumer that only asks "is this a restore" needs.
		 */
		public Address restoredFrom() {
			return readBack != null ? readBack.cell() : restoreCell;
		}

		/**
		 * A call effect whose {@code argumentResolved} follows from {@code state} alone -- the
		 * pre-grm-4bgh.5 equivalence, for every path that produces a single undifferentiated
		 * deposit. Only {@link #foldDeposits}' multi-site path needs to say something different,
		 * because only there can a call know something (a helper-body constant) while still
		 * having failed to recover the caller's argument. {@code noInboundArgument} defaults
		 * false here: every caller of this short form is either a verified no-op
		 * ({@link #recoverCallArgument}'s {@code restoringTrampolines} branch), the
		 * multi-mechanism-disagreement degrade ({@code helper.argReg() == null}, which has no
		 * register to have proved a clobber of), or a direct dataflow switch that never runs the
		 * helper-argument machinery at all ({@code BankDataflowEngine}'s {@code constState}
		 * branch) -- none of which this bead's proof applies to. {@code restoreCell} defaults null
		 * for the identical reason: none of those callers ran {@link #restoreSourceCell} either.
		 */
		public CallEffect(BankState state, int ownedMask, boolean argumentResolved,
				boolean noInboundArgument) {
			this(state, ownedMask, argumentResolved, noInboundArgument, false, null);
		}

		/** As the 2-argument form, with {@code secondTierRelay} and {@code restoreCell} likewise defaulted. */
		public CallEffect(BankState state, int ownedMask) {
			this(state, ownedMask, state.knownMask() != 0, false, false, null);
		}

		/**
		 * This effect, reclassified as a second-tier helper's relay call (bead grm-ylm6) --
		 * applied by {@link BankDataflowEngine#runDataflow} to the result of
		 * {@link #recoverCallArgument}, never computed inside it, since the relay-site set is a
		 * whole-program fact {@link HelperDiscovery} derives and {@code recoverCallArgument} has
		 * no reason to depend on.
		 */
		public CallEffect asSecondTierRelay() {
			return new CallEffect(state, ownedMask, argumentResolved, noInboundArgument, true,
				restoreCell, readBack);
		}

		// The withers below are the one place a copy-with-one-change lists every component, so a
		// component added later (readBack was) is dropped here or nowhere.

		/** This effect with {@code state} replaced and every other component kept. */
		public CallEffect withState(BankState newState) {
			return new CallEffect(newState, ownedMask, argumentResolved, noInboundArgument,
				secondTierRelay, restoreCell, readBack);
		}

		/** This effect with {@code ownedMask} replaced and every other component kept. */
		public CallEffect withOwnedMask(int newOwnedMask) {
			return new CallEffect(state, newOwnedMask, argumentResolved, noInboundArgument,
				secondTierRelay, restoreCell, readBack);
		}

		/** This effect with {@code argumentResolved} replaced and every other component kept. */
		public CallEffect withResolved(boolean resolved) {
			return new CallEffect(state, ownedMask, resolved, noInboundArgument, secondTierRelay,
				restoreCell, readBack);
		}

		/** This effect with {@code restoreCell} replaced and every other component kept. */
		public CallEffect withRestoreCell(Address cell) {
			return new CallEffect(state, ownedMask, argumentResolved, noInboundArgument,
				secondTierRelay, cell, readBack);
		}
	}

	/**
	 * The {@link StoredValueScanner.Hooks} a caller-side scan for {@code helper} should use
	 * (bead grm-mej.3 item 4): the helper's own strategy's {@link BankSwitchStrategy#callerSideHooks},
	 * or plain {@link StoredValueScanner.Hooks#INERT} when the helper has no strategy at all (the same
	 * multi-mechanism-disagreement degrade {@link #recoverCallArgument} and
	 * {@link #foldDeposits} already handle by testing {@code helper.strategy() == null}
	 * elsewhere). One place for this so {@code recoverCallArgument} and
	 * {@link #callSiteRegisters} cannot answer the question differently for the same helper.
	 */
	private static StoredValueScanner.Hooks callerHooksFor(HelperModel helper) {
		return helper.strategy() == null ? StoredValueScanner.Hooks.INERT : helper.strategy().callerSideHooks();
	}

	/**
	 * Memo key for {@code envCache} (a.k.a. {@code BankDataflowEngine.runDataflow}'s
	 * {@code callSiteRegCache}): a call address PLUS the tracked in-state flowing into it, in
	 * this helper's mechanism's field-local coordinates (bead grm-mej.3 item 4, tripwire 2).
	 * <p>
	 * Before this bead the memo was keyed on {@code address} alone, and
	 * {@code BankDataflowEngine.runDataflow}'s declaration comment argued that was sound because
	 * {@link #callSiteRegisters}' three backward scans "use StoredValueScanner.Hooks.INERT and never consult tracked
	 * state". This bead makes that argument false for a strategy that overrides
	 * {@link BankSwitchStrategy#callerSideHooks()}: {@link #survivingScan} now threads a real
	 * {@code localIn} into those scans, so two dequeues of the same call address under different
	 * in-states can answer differently and a memo keyed on the address alone would silently
	 * serve one call site's answer to another. {@link BankState} is a {@code record}, so this
	 * gets value equality on {@code localIn} for free -- two keys with the same address and the
	 * same known/bits pair collide exactly when they should. {@code pinnedLoads} separates the
	 * entries of a table read ({@link RegisterEnv#onTableEntry}, grm-ntid).
	 */
	public record CallSiteRegKey(Address address, MechanismState localIn, Map<Address, Address> arms,
			Map<Address, StoredValueScanner.Scan> pinnedLoads) {
	}
}
