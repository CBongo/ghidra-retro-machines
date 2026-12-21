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

import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.Reference;

import retromachines.dataflow.StoredValueScanner.Budget;
import retromachines.dataflow.StoredValueScanner.Hooks;
import retromachines.dataflow.StoredValueScanner.Scan;

import static retromachines.dataflow.StoredValueScanner.MAX_BACKWARD_SCAN;
import static retromachines.dataflow.StoredValueScanner.MAX_RESOLVE_DEPTH;
import static retromachines.dataflow.StoredValueScanner.MAX_RESOLVE_STEPS;

import static retromachines.dataflow.StoredValueScanner.effectiveOperandTarget;
import static retromachines.dataflow.StoredValueScanner.effectiveTarget;
import static retromachines.dataflow.StoredValueScanner.pathPredecessor;
import static retromachines.dataflow.StoredValueScanner.resolveStoredValue;

import retromachines.banking.strategy.BankSwitchStrategy;
import retromachines.flow.FlowEdges;
import retromachines.banking.MechanismState;
import retromachines.flow.MosOperands;
/**
 * Local store-to-load forwarding within one basic block (bead grm-mej.1): operand bytes, caller
 * cell values, and the memory-write detector the forwarding walks stop on. Moved out of
 * {@link StoredValueScanner} (bead grm-rx1i.9); behaviour unchanged.
 */
public final class LocalStoreForwarding {

	private LocalStoreForwarding() {
	}

	// ------------------------------------------------------------------
	// Local store-to-load forwarding (grm-mej.1)
	// ------------------------------------------------------------------

	/**
	 * The byte an {@code AND}/{@code ORA} operand contributes, PARTLY known where that is all
	 * that can be said (bead grm-hsv.14): its immediate value, or -- when the operand names memory
	 * whose address is statically certain -- the value forwarded from a store to that cell earlier
	 * in the same basic block; failing that, {@link Hooks#resolveMirrorLoad}'s answer and the
	 * cell's fixed bits ({@link ShadowBits}), their known bits unioned. {@code null} only for an
	 * immediate whose scalar cannot be read; {@link PartialByte#unknown()} when nothing is known.
	 * <p>
	 * <b>Partial answers are now used.</b> Until grm-hsv.14 this returned a fully known byte or
	 * nothing, because the mask algebra composed an operand into {@code (aAcc, oAcc)} as if it
	 * were an immediate and could not say "this bit of the operand was unknown". The scanner now
	 * can: a partially known operand's unknown bits are dropped from the walk's wanted mask
	 * ({@link StoredValueScanner#resolveStoredValue}'s AND/ORA branches), and its known bits
	 * compose exactly as an immediate's do. Metroid's {@code c4b6} helper is the case:
	 * {@code ORA $00}, where {@code $00 = (arg >> 3) & 1}, knows seven bits of eight. A fully
	 * known answer takes the old immediate path unchanged, and a wholly unknown one still ends
	 * the walk, so {@code BitAlgebraEquivalenceTest}'s algebra is untouched.
	 * <p>
	 * <b>{@link Hooks#resolveMirrorLoad} is consulted below forwarding</b> (grm-mej.2), in the
	 * same order and for the same reason as the {@code LD<reg>} branch of
	 * {@link StoredValueScanner#resolveStoredValue}: a bank spliced into an {@code ORA} operand is
	 * the same claim about the same cell, and letting the two branches disagree about precedence
	 * would be a bug waiting to be found by whichever board splices rather than loads.
	 * <p>
	 * <b>{@link Hooks#resolveLoad} is still deliberately NOT consulted here</b>, only forwarding,
	 * mirrors and fixed bits. A strategy resolving an {@code ORA} operand to a bank-invariant ROM
	 * byte is a separate further capability with its own blast radius across every pinned title,
	 * and unlike the mirror path it is not needed by anything measured.
	 */
	static PartialByte operandPartial(Program program, Instruction instr,
			MechanismState inStateAtStore, Hooks hooks, RegisterEnv env, Budget budget, int depth) {
		if (MosOperands.isImmediate(instr)) {
			Integer imm = MosOperands.immediateOperandValue(instr);
			return imm == null ? null : PartialByte.fullyKnown(imm);
		}
		Address target = effectiveOperandTarget(program, instr, hooks, env);
		PartialByte forwarded =
			forwardedStoreValue(program, instr, target, inStateAtStore, hooks, env, budget, depth);
		if (forwarded.knownMask() != 0) {
			return forwarded;
		}
		PartialByte mirrored = hooks.resolveMirrorLoad(instr, target, inStateAtStore);
		PartialByte value = ShadowBits.unionKnown(mirrored,
			ShadowBits.fixedBitsFor(program, target, hooks));
		return value == null ? PartialByte.unknown() : value;
	}

	/**
	 * The value {@code cell} holds when {@code useInstr} executes, reduced to {@code mask} -- the
	 * MEMORY dual of {@link StoredValueScanner#resolveStoredValue}'s register query, asked at the same instruction
	 * (bead grm-67g).
	 * <p>
	 * A bank-switch helper does not always take its argument in a register. smb3's {@code FUN_ffc2}
	 * is handed the bank through RAM shadow {@code $0720}:
	 * <pre>
	 *   ca23  LDA #$1b / STA $0720 / JSR $ffc2     &lt;- useInstr is the JSR, cell is $0720
	 *   ffc2  ... LDA $0720 / STA $8001            &lt;- the helper consumes it here
	 * </pre>
	 * Once {@code HelperArgumentRecovery.inboundArgumentCell} has proved the helper reaches its switch
	 * site holding {@code $0720}'s value unmodified, this answers the other half: what the CALLER
	 * put there. Every guard that makes the answer trustworthy already exists in
	 * {@link #forwardedStoreValue} -- block linkage, {@link FlowEdges#isControlFlowJoin}, the
	 * {@link Hooks#isMechanismWrite} abort, and the unplaceable-store and call aborts -- so this
	 * is an entry point onto it, not a second scanner.
	 * <p>
	 * <b>A fresh {@link Budget}</b>, like every other public entry point: only the internal
	 * forwarding chain shares one (see {@link StoredValueScanner#resolveStoredValue}'s private overload). A caller's
	 * cell query must not be weakened by whatever some earlier query spent.
	 * <p>
	 * <b>{@link RegisterEnv#NONE} deliberately.</b> This scan runs in the CALLER, where there is no
	 * entry to stop at and nothing to adopt -- the mirror of the reason
	 * {@code valueSuppliedInsideHelper} needs an env and this does not.
	 * <p>
	 * <b>{@code inStateAtStore} is the CALLER's tracked in-state at {@code useInstr}, not
	 * {@link MechanismState#unknown()}</b> (bead grm-mej.3 item 4 -- this was {@code unknown()}
	 * hardcoded before, back when the sole production caller passed {@code NO_HOOKS} and no hook
	 * ever consulted it). It is consulted only through {@code hooks.resolveMirrorLoad} /
	 * {@code hooks.resolveLoad}, and {@link #forwardedStoreValue} WITHDRAWS it to
	 * {@link MechanismState#unknown()} the moment it crosses a {@link Hooks#isMechanismWrite} on the
	 * walk from {@code useInstr} back to the store that fills {@code cell} -- the identical
	 * grm-4bgh.7 machinery {@link StoredValueScanner#resolveStoredValue} itself relies on. That withdrawal is what
	 * makes passing the CALL's state here sound rather than "a state that is off by the
	 * intervening instructions": the state offered to a hook is never further from the truth than
	 * the nearest mechanism write between it and {@code useInstr}, and past that write it is
	 * honestly unknown instead of stale. A caller that still wants the pre-mirror behaviour (no
	 * hook ever sees a non-{@code unknown()} state) passes {@link MechanismState#unknown()} explicitly.
	 */
	static PartialByte callerCellValue(Program program, Instruction useInstr, Address cell,
			MechanismState inStateAtStore, int mask, Hooks hooks) {
		return callerCellValue(program, useInstr, cell, inStateAtStore, mask, hooks,
			RegisterEnv.NONE);
	}

	/** {@link #callerCellValue} along {@code env}'s arms (bead grm-wul); {@code NONE} crosses nothing. */
	static PartialByte callerCellValue(Program program, Instruction useInstr, Address cell,
			MechanismState inStateAtStore, int mask, Hooks hooks, RegisterEnv env) {
		PartialByte value = forwardedStoreValue(program, useInstr, cell, inStateAtStore, hooks,
			env, new Budget(MAX_RESOLVE_STEPS), 0);
		// Equivalent to combine(0xFF, 0x00, mask, value), spelled out because there is no
		// accumulated AND/ORA transform to fold here -- the cell's byte arrives verbatim.
		return value.restrict(mask);
	}

	/**
	 * The value {@code target} holds when {@code useInstr} reads it, forwarded from the nearest
	 * preceding store to that same cell <em>within {@code useInstr}'s own basic block</em>, by
	 * recursing into {@link StoredValueScanner#resolveStoredValue} on that store. {@link MechanismState#unknown()} when
	 * no such store is provably reached.
	 * <p>
	 * This is the piece grm-hum could only work around. Ironsword's {@code FUN_ffc0} launders the
	 * caller's bank argument through {@code $C3} ({@code STA $C3 ... ORA $C3 / STA $8000}), so the
	 * whole of AxROM's tracked field is derivable only if the scan can follow a value through a
	 * memory cell. A local forward within one block is much cheaper than general memory dataflow
	 * and covers the idiom, because a helper that stashes an argument and splices it back in does
	 * both in straight-line code.
	 * <p>
	 * <b>Not restricted to the zero page.</b> See the class javadoc: the measured cells happen to
	 * be zero-page, but Contra's save slots are {@code $07EC}/{@code $07ED}, and the scanner has
	 * no zero-page-specific path to restrict in the first place.
	 * <p>
	 * <b>Soundness.</b> Every guard {@link StoredValueScanner#resolveStoredValue} applies is reused verbatim rather
	 * than reimplemented -- block linkage, {@link FlowEdges#isControlFlowJoin}, the
	 * {@link Hooks#isMechanismWrite} in-state withdrawal, {@link StoredValueScanner#MAX_BACKWARD_SCAN} -- and on
	 * top of
	 * them this walk declines on <em>any</em> intervening instruction that might write
	 * {@code target} without being a store this scanner can place: an indexed or indirect store,
	 * a read-modify-write, or a call. A store the walk can prove targets a <em>different</em>
	 * cell is stepped over; anything it cannot place at all ends the walk. Declining
	 * under-reports, which is this scanner's failure mode everywhere else.
	 * <p>
	 * The {@code env} entry stop ends the walk with {@link MechanismState#unknown()} rather than
	 * adopting anything: {@link RegisterEnv} describes a call site's <em>registers</em>, and says
	 * nothing whatever about memory. A caller's zero page is not modeled and must not be guessed.
	 * <p>
	 * <b>Stack-page cells BELOW the assumed stack floor ARE forwarded through, deliberately</b>
	 * ({@link StackFloor}; grm-mej.3 increment 2, narrowed by the floor afterwards -- the ruling
	 * below is the project owner's, recorded here for the implementation
	 * that carries it out). Before this increment the whole page was refused outright: a blanket
	 * guard existed because {@code PHA}/{@code PHP} write the stack without naming an address any
	 * of {@link #writesMemory}'s detectors can see, so a push between a store and a load of the
	 * same stack cell would be stepped over and a stale value attributed forward -- and because
	 * treating {@code PHA}/{@code PHP} as memory writes to reject that case would have ended the
	 * walk for <em>every</em> target, Ironsword's {@code FUN_ffc0} has a {@code PHA} sitting
	 * between the {@code STA $C3} this forwards from and the {@code ORA $C3} that consumes it.
	 * <p>
	 * The guard is now accepted to be over-conservative for a low-in-the-page cell: dodge's
	 * {@code FUN_ff08} parks its argument at {@code $0103} and reloads it several instructions
	 * later, stepping over an intervening {@code PHA} that is unrelated to {@code $0103}
	 * entirely. Refusing the whole page declines that case even though nothing pushed onto the
	 * stack could plausibly alias {@code $0103} -- doing so would need the stack to run ~253
	 * bytes deep at the moment of the push, which does not happen in practice; games park scratch
	 * cells low in the stack page precisely because the stack never reaches them. This is the
	 * identical aliasing assumption {@code HelperArgumentRecovery.argumentSurvivesPrologue} already
	 * makes over this same dodge routine, so refusing here was internally inconsistent rather
	 * than conservative -- one code path trusted the low stack page and the other did not, over
	 * the same bytes of the same ROM.
	 * <p>
	 * <b>The residual risk</b> is exactly that deep-stack scenario: a push that genuinely does
	 * reach a cell this walk is willing to forward through would alias a value that was never
	 * really stored there, and nothing here detects it. It is now <em>bounded</em> rather than
	 * merely accepted: {@link StackFloor#mayAliasStack} refuses any cell at or above the assumed
	 * floor, so the risk is confined to a title whose stack runs deeper than that floor, and the
	 * remedy for such a title is to move the floor rather than to re-litigate this method.
	 * {@code argumentSurvivesPrologue} and {@code inboundArgumentCell} consult the same floor,
	 * which is what keeps the three walks agreeing about the same bytes of the same ROM -- the
	 * inconsistency that motivated increment 2 in the first place.
	 * <p>
	 * The motivating reason the guard had to key on the CELL being read rather than on the
	 * instructions passed over remains true and still shapes this method even though the refusal
	 * itself is gone: {@code PHA}/{@code PHP} are still invisible to {@link #writesMemory}, so a
	 * push that genuinely does write the forwarded cell (the accepted residual risk above) is
	 * still stepped over rather than caught -- there is no cheaper per-instruction detector for
	 * it, only the low-probability argument above.
	 */
	static PartialByte forwardedStoreValue(Program program, Instruction useInstr,
			Address target, MechanismState inStateAtStore, Hooks hooks, RegisterEnv env, Budget budget,
			int depth) {
		return forwardedStoreScan(program, useInstr, target, inStateAtStore, hooks, env, budget,
			depth).value();
	}

	/** An unresolved forward: unknown, and no claim about WHY (bead grm-hsv.9). */
	private static final Scan NO_FORWARD =
		new Scan(PartialByte.unknown(), BankSwitchStrategy.ValueStop.ANALYZER_LIMIT);

	/**
	 * {@link #forwardedStoreValue} with the stop reason of the store's own resolution kept
	 * (bead grm-hsv.9): a cell filled from the helper's INBOUND register -- dodge's
	 * {@code FUN_ff08} ({@code PLA / STA $0103 ... LDA $0103}) and {@code FUN_fe96}
	 * ({@code STA $69 ... JSR $FE8A ... LDA $69}) -- is the helper's argument all the same, and
	 * the caller needs to be able to say so ({@code HELPER_ARGUMENT}) rather than report a
	 * value it merely failed to pin down. Every other reason collapses to the bare unknown
	 * the value-only form always returned.
	 */
	static Scan forwardedStoreScan(Program program, Instruction useInstr,
			Address target, MechanismState inStateAtStore, Hooks hooks, RegisterEnv env, Budget budget,
			int depth) {
		return forwardedStoreScan(program, useInstr, target, inStateAtStore, hooks, env, budget,
			depth, PartialByte.BYTE_MASK, false);
	}

	/**
	 * The value of the ZERO-PAGE (or any RAM) cell {@code cell} at the call {@code callInstr},
	 * for a helper that reads that cell as its argument (bead grm-m95.5): {@link
	 * #forwardedStoreScan} at {@code mask} that ALSO keeps a {@code RESTORED_BANK} stop and its
	 * read-back, which the value-only forwarding discards. The caller-side dual of
	 * {@code HelperArgumentRecovery.inboundArgumentLoad}'s proof that the helper reaches its load
	 * of {@code cell} with the caller's byte untouched.
	 * <p>
	 * Same walk, same guards (the store must be in the call's own basic block with no join, no
	 * unplaceable write and no clobbering call between it and the call), so a store to the cell
	 * between the setup and the call, or an incoming flow edge, ends the walk unresolved.
	 *
	 * @param mask the bits of the stored byte the consumer reads; narrowing here (rather than at
	 *             0xFF) is what lets a bank read back from a ROM-identifying mirror classify as
	 *             {@code RESTORED_BANK} instead of being demoted by the mirror's known-zero high
	 *             bits (see {@code HelperArgumentRecovery.readBackFor})
	 */
	static Scan callerCellScan(Program program, Instruction callInstr, Address cell,
			MechanismState inStateAtStore, int mask, Hooks hooks, RegisterEnv env) {
		return forwardedStoreScan(program, callInstr, cell, inStateAtStore, hooks, env,
			new Budget(MAX_RESOLVE_STEPS), 0, mask, true);
	}

	private static Scan forwardedStoreScan(Program program, Instruction useInstr,
			Address target, MechanismState inStateAtStore, Hooks hooks, RegisterEnv env, Budget budget,
			int depth, int storeMask, boolean keepRestored) {
		if (target == null || depth >= MAX_RESOLVE_DEPTH) {
			return NO_FORWARD;
		}
		if (StackFloor.mayAliasStack(program, target)) {
			// A push between the store and the use would be stepped over silently -- see javadoc.
			return NO_FORWARD;
		}
		Listing listing = program.getListing();
		// Withdrawn rather than aborted on, exactly as in resolveStoredValue -- see grm-4bgh.7.
		MechanismState inState = inStateAtStore;
		boolean crossedCall = false;
		Instruction cur = useInstr;
		for (int i = 0; i < MAX_BACKWARD_SCAN; i++) {
			if (env.stopsAt(cur.getMinAddress())) {
				return NO_FORWARD; // the caller's memory is not modeled -- see javadoc
			}
			if (!budget.spend()) {
				return NO_FORWARD;
			}
			// Block start, left the basic block, or another path reaches cur with a different
			// cell value -- unless the env licenses this exact join (grm-k90) or names the arm
			// (grm-wul), in which case prev is the real predecessor on the path asked about and
			// a store in that prefix genuinely did execute. Honored here as well as in the
			// register walks deliberately: the licence describes the EDGE, not the kind of value
			// being carried across it, and a forwarding walk that refused where a register walk
			// crossed would make the two disagree about what the same instruction stream did.
			Instruction prev = pathPredecessor(program, listing, cur, env);
			if (prev == null) {
				return NO_FORWARD;
			}
			if (hooks.isMechanismWrite(prev)) {
				// Same rule as the register scan's, and now the same REMEDY (grm-4bgh.7): the
				// in-state is withdrawn for everything read past this point, and the walk goes
				// on. Note the ordering matters and is favorable -- the writesMemory test below
				// still runs on this very instruction, so a mechanism write that IS a store to
				// the cell being forwarded is forwarded from rather than skipped, which is the
				// right answer and was previously unreachable.
				inState = MechanismState.unknown();
			}

			if (prev.getFlowType().isCall()) {
				// bead grm-hsv.9: a call is stepped over when its callee closure PROVABLY never
				// writes the cell (the same writer census a save-slot proof crosses a call on).
				// dodge's FUN_fe96 parks its argument at $69, calls FUN_fe8a (a PPU-control mask,
				// which touches only $FF and $2000) and reloads $69. Reaching the fall-through is
				// the witness that the call returned (as in the pairing walks); a callee that
				// reaches a computed jump, an unresolved or undisassembled target, or any writer of
				// the cell makes the census DIRTY and the walk ends exactly as before.
				StoredValueScanner.CensusResult census = SaveSlotForwarding.callCensus(program,
					listing, hooks.saveSlotMemo(), prev, target);
				if (!census.clean()) {
					return NO_FORWARD; // a subroutine may write anywhere
				}
				if (census.indirectStoresAssumed()) {
					SaveSlotForwarding.traceLocalCrossing(useInstr, prev, target);
				}
				// The callee may have switched banks, so the in-state at the use no longer
				// describes the instructions before the call. Only the oracle can say what the
				// state was at the store this walk is heading for; without one, withdraw (never
				// guess), as the mechanism-write branch below does.
				crossedCall = true;
				cur = prev;
				continue;
			}
			if (writesMemory(prev)) {
				Character storeReg = MosOperands.storeRegister(prev);
				// The store's own target shares this query tree's budget, unlike the LD<reg>
				// branch's -- see resolveStoredValue's private overload for why only the
				// forwarding lookups do.
				Address storeTarget = storeReg == null ? null
						: effectiveTarget(program, prev, hooks, env, budget, depth + 1);
				if (storeTarget == null) {
					return NO_FORWARD; // a memory write this scanner cannot place
				}
				if (storeTarget.equals(target)) {
					if (crossedCall) {
						inState = hooks.hasStateOracle() ? hooks.stateAt(prev.getMinAddress())
								: MechanismState.unknown();
						if (inState == null) {
							return NO_FORWARD; // no state at the store: abandon
						}
					}
					Scan stored = resolveStoredValue(program, prev, storeReg, inState,
						storeMask, hooks, env, budget, depth + 1);
					if (keepRestored && stored.stop() == BankSwitchStrategy.ValueStop.RESTORED_BANK
							&& stored.readBack() != null) {
						return stored;
					}
					return stored.stop() == BankSwitchStrategy.ValueStop.HELPER_ARGUMENT
							|| stored.value().knownMask() != 0 ? stored : NO_FORWARD;
				}
				// provably a different cell -- harmless, keep walking
			}
			cur = prev;
		}
		return NO_FORWARD;
	}

	/**
	 * Whether {@code instr} may write memory -- the predicate {@link #forwardedStoreValue} uses to
	 * decide that a cell's value can no longer be attributed past this instruction.
	 * <p>
	 * Three independent detectors, deliberately unioned rather than ranked, because each one
	 * alone has a blind spot: {@link Instruction#getResultObjects} reports a concrete destination
	 * address for {@code STA $C3} but not for a computed one like {@code STA ($10),Y}; a write
	 * reference exists only where something laid one down (the same refless-store gap
	 * {@code MemoryLatchBankSwitchStrategy.writesInRange} needs two tiers for); and the mnemonic
	 * p-code test ({@link PcodeShapes#writesMemory}) covers the read-modify-write stores, which
	 * {@link MosOperands#storeRegister} deliberately does not recognize. Over-reporting
 merely forfeits a forward; under-reporting would be unsound.
	 * <p>
	 * <b>Package-private for a second consumer</b> (bead grm-67g):
	 * {@code HelperArgumentRecovery.inboundArgumentCell} asks the identical question -- "may this
	 * instruction have written the cell I am attributing a value to?" -- over a FORWARD walk
	 * through a helper body rather than this backward one, and the three-detector union is
	 * load-bearing for both. The reference-only {@link MosOperands#writesAddress} is the tempting shortcut
	 * there and is not sound for it: a missed write costs that predicate a confident wrong bank,
	 * not merely a forfeited forward.
	 */
	public static boolean writesMemory(Instruction instr) {
		for (Object o : instr.getResultObjects()) {
			if (!(o instanceof Register)) {
				return true;
			}
		}
		for (Reference ref : instr.getReferencesFrom()) {
			if (ref.getReferenceType().isWrite()) {
				return true;
			}
		}
		return MosOperands.writesMemory(instr);
	}
}
