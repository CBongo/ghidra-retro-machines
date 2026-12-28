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
package retromachines.banking.strategy;

import java.util.Map;

import com.google.gson.JsonObject;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.util.classfinder.ExtensionPoint;

import retromachines.banking.BankMirrors;
import retromachines.banking.BoardBankAnalyzer;
import retromachines.dataflow.HelperArgumentRecovery;
import retromachines.dataflow.HelperDiscovery;
import retromachines.banking.MechanismState;
import retromachines.flow.MosOperands;
import retromachines.dataflow.PartialByte;
import retromachines.dataflow.RegisterEnv;
import retromachines.dataflow.StoredValueScanner;
/**
 * One bank-switch <em>mechanism class</em> (vision doc §5.2): the L2 code that knows how
 * to recognize this mechanism's switch instructions and recover the written bank-state
 * value, parameterized entirely by a descriptor {@code banking.mechanisms[]} entry.
 * Implementations are discovered via ClassSearcher (class name must end in
 * {@code BankSwitchStrategy} -- see {@code data/ExtensionPoint.manifest}) and matched to
 * mechanism entries by {@link #strategyName()}; {@link BoardBankAnalyzer} instantiates a
 * fresh instance per configured mechanism.
 * <p>
 * The planned vocabulary is small and closed: {@code register-write} (implemented),
 * {@code memory-latch}, {@code select-data}, {@code serial-shift}, {@code io-port},
 * {@code mode-register}. A strategy owns candidate-write recognition and value recovery
 * (with per-bit confidence, {@link MechanismState}); the engine owns dataflow, merging,
 * annotation, and application.
 */
public interface BankSwitchStrategy extends ExtensionPoint {

	/**
	 * Identifies the descriptor strategy implemented by this class.
	 *
	 * @return the {@code banking.mechanisms[].strategy} value this class implements
	 */
	String strategyName();

	/**
	 * Configures this instance from one descriptor mechanism entry.
	 *
	 * @param program   the program under analysis (for address-space resolution)
	 * @param params    the mechanism's strategy-specific {@code params} object
	 * @param stateMask the field-local width mask of this mechanism's own {@code sets}
	 *                  fields (bits {@code [0, width)}) -- <em>not</em> the whole board
	 *                  mask, unless this mechanism's fields happen to be the whole board
	 *                  mask (every shipped, single-mechanism board today). Every
	 *                  {@code computeSwitch} result is likewise expected in this same
	 *                  field-local space; {@link BoardBankAnalyzer} positions it into the
	 *                  board's absolute state bits afterward.
	 */
	void configure(Program program, JsonObject params, int stateMask);

	/**
	 * Why a recognized switch's value could not be recovered (bead {@code grm-3ou} part 1).
	 * <p>
	 * <b>This is deliberately NOT {@code EmulationRecovery}'s {@code StopReason}</b>, which
	 * describes why an interpreted RUN halted and belongs to a different subsystem entirely.
	 * The two must not be merged: this one classifies a static value-recovery gap.
	 * <p>
	 * The distinction that matters is HONEST vs OUR LIMITATION. A site whose value is genuinely
	 * determined at runtime is not a defect and should not read as one; a site the scanner
	 * simply gave up on is a real gap worth fixing. Before this existed both produced the same
	 * WARNING, which made the warning count useless as a progress metric -- every measurement
	 * of banking recovery was read through an instrument that could not tell "impossible" from
	 * "not done yet".
	 */
	enum ValueStop {
		/** The value WAS recovered (wholly or partly). No gap to classify. */
		RESOLVED,
		/**
		 * The value is genuinely not static: recovery terminated on a load from a WRITABLE
		 * block, or on a register-clobbering call. Honest -- report as a NOTE, not a warning.
		 */
		RUNTIME_SOURCE,
		/**
		 * The site is inside a recognized bank-switch helper and the unresolved input is a
		 * register live at the helper's ENTRY, i.e. the value is the caller's argument and can
		 * never be resolved from inside the helper body. Honest -- report as a NOTE.
		 * <p>
		 * Note this is the site INSIDE the helper. A failure to recover the argument AT A CALL
		 * SITE is the opposite case: there the value plausibly is static and we simply did not
		 * get it, so that stays {@link #ANALYZER_LIMIT}.
		 */
		HELPER_ARGUMENT,
		/**
		 * As {@link #HELPER_ARGUMENT}, for a helper that takes its argument in a RAM CELL rather
		 * than a register (bead grm-m95.7): the scan inside the helper reached a plain load of a
		 * cell that nothing between the helper's entry and that load writes, so the cell still
		 * holds what the CALLER left there and the bank cannot be known from inside the body.
		 * Dragon Power's {@code LDA $F2 / ASL / ASL / ORA $F9 / TAY / LDA $FFCC,Y / STA $FFCC,Y}
		 * (through the composite identity-table rule) is the shape. A PLAIN
		 * {@code LDA cell / STA latch} is deliberately NOT this: it stays an
		 * {@link #ANALYZER_LIMIT} warning, visible as work (grm-rr5p). Honest -- a NOTE -- and not a layout-mode
		 * census vote, for {@code HELPER_ARGUMENT}'s reason: the census judges each CALL SITE
		 * (which reads the cell at the call, {@code HelperArgumentRecovery.callerCellLoads}).
		 * <p>
		 * Its own member because the {@code HELPER_ARGUMENT} sentence says "the register holds
		 * whatever the caller supplied", which is not what was established here.
		 */
		HELPER_CELL_ARGUMENT,
		/**
		 * A CALL SITE whose helper takes {@code table[index]} as its bank (the helper's body is
		 * {@link #HELPER_ARGUMENT}) and whose table is the BANK TABLE of a dispatch
		 * {@code SplitDispatchTableAnalyzer} resolved, read with the dispatch's own index (bead
		 * grm-x2mu: rygar's {@code LDY $12 / LDX $C193,Y / JSR $C0EC}). Honest -- a NOTE: the bank
		 * is one of the table's live entries, named at the site. Its own member because it says
		 * what is KNOWN (a set), which none of the argument stops does, and because it is a
		 * membership claim only: the bank state stays unknown (a fork over the set would resolve
		 * the next handler's window references in the wrong bank). Never a layout-mode census
		 * vote, for {@link #HELPER_ARGUMENT}'s reason.
		 */
		DISPATCH_BANK_TABLE,
		/**
		 * The site is inside a recognized helper, and its register scan stops at a JOIN of several
		 * helper ENTRIES, each of whose values is judged at that entry's own call sites (bead
		 * grm-dos9.14). Honest -- report as a NOTE -- and, like {@link #HELPER_ARGUMENT}, not a
		 * layout-mode census vote, since the census already judges each call site.
		 * <p>
		 * Its own member because {@code HELPER_ARGUMENT}'s claim -- "the register holds whatever the
		 * caller supplied" -- is false on one kind of arm this admits. Bionic Commando's
		 * {@code dcaa STA $E000} is reached from {@code FUN_dca8}'s {@code LDA $65} (a proven
		 * no-argument restore, so that arm's value is the RAM shadow) as well as from a wrapper
		 * and a thunk that pass the caller's bank in A. See
		 * {@code BankDataflowEngine.everyArmJudgedElsewhere} for the per-arm rules; an arm whose
		 * own code sets the register is judged nowhere, and keeps the site {@link #ANALYZER_LIMIT}.
		 */
		ENTRY_SUPPLIED,
		/**
		 * The site is a CALL SITE that is itself a SECOND-TIER helper's own RELAY call (bead
		 * grm-ylm6): a function that writes no mechanism of its own, forwards a register argument
		 * -- taken from ITS OWN caller, one frame further out -- into a real bank-switch helper,
		 * and then makes a FURTHER call to that same helper before returning to restore a fixed
		 * bank. The relayed value genuinely is not our limitation: the register this call reads is
		 * live at the wrapper function's own ENTRY, so the code that could supply it is the
		 * wrapper's OWN caller, not anything standing here.
		 * <p>
		 * <b>This does NOT mean the relayed value is resolved anywhere else, and the wording must
		 * not imply that it is.</b> A caller of the wrapper never observes the relayed bank at
		 * all -- it is live only transiently, INSIDE the wrapper, between this relay and the
		 * wrapper's own restore -- so there is no call site whose annotation shows THIS value.
		 * What the wrapper's own call sites resolve instead is the wrapper's NET EFFECT: the
		 * constant the restore call re-establishes before returning, which is what is actually
		 * live once the wrapper's caller resumes. That is a genuinely useful, genuinely honest
		 * fact, and it is why this call site is reclassified rather than left {@code
		 * ANALYZER_LIMIT} -- but it answers "what does calling this wrapper leave live", not
		 * "what was relayed here". See {@link HelperDiscovery#findSecondTierHelpers} for exactly
		 * what is and is not carried to the wrapper's own call sites, and why an earlier version
		 * of this mechanism shipped the WRONG bank there by conflating the two.
		 * <p>
		 * Distinct from {@link #HELPER_ARGUMENT}: that one is the direct MECHANISM WRITE site
		 * inside a helper's own body, unresolvable from any call site because the value is a
		 * genuinely live register at that helper's entry with no further caller to chase. This
		 * one is itself a CALL, and it is reclassified only when {@link HelperDiscovery#findSecondTierHelpers}
		 * has ALSO independently established the wrapper's net effect -- an honest NOTE needs a
		 * concrete fact to point the reader at, not merely the absence of a warning-worthy defect.
		 */
		SECOND_TIER_ARGUMENT,
		/**
		 * The site is a CALL SITE whose helper is a proven NO-ARGUMENT RESTORE ENTRY (bead
		 * grm-yflf, the classification half of grm-jqt0's fix (B)): the helper's own prologue
		 * provably redefines its mechanism's register on every path
		 * ({@link HelperArgumentRecovery#argumentDefinitelyClobbered}), AND the single instruction
		 * that does so is a plain, non-indexed load from a WRITABLE memory cell that reaches the
		 * mechanism unmodified -- see {@link HelperArgumentRecovery#restoreSourceCell} for the
		 * exact, true-by-construction shape. zelda2's {@code FUN_ffc9} ({@code LDA $0769}, falling
		 * straight through into the real setter) is the worked case: the call site never had an
		 * argument to recover, and what the helper actually does is put back whatever the game
		 * itself saved at {@code $0769} earlier -- a RELATIONAL fact ("unchanged from what was
		 * saved there"), not a value this analyzer failed to pin down.
		 * <p>
		 * <b>This is deliberately its own member, not a reuse of {@link #RUNTIME_SOURCE}.</b> Both
		 * are honest NOTEs and both terminate on a load from writable memory, but they say
		 * different things: {@code RUNTIME_SOURCE} declines with no further claim ("determined at
		 * runtime, nothing more to say"), while this member is affirmative -- it names the save
		 * cell and asserts the bank is UNCHANGED from what was last written there, which is exactly
		 * the information {@code grm-mej.4}'s labelling work (and any future shadow-value work) can
		 * consume. Collapsing the two would throw that relation away.
		 * <p>
		 * <b>Why the recognizer must NOT fire on every {@code noInboundArgument} call site.</b>
		 * {@code grm-jqt0}'s fix (A) already proved "no inbound argument" at ~31 sites across six
		 * titles (zelda2, bionic, cv2, smb2, smb3, rcransom), and it is tempting to read all of them
		 * as restores. Two ARE -- zelda2 and bionic, below -- and the other four are not, for
		 * distinct syntactic reasons, none of them a title name:
		 * <ul>
		 * <li>smb3's and smb2's helpers redefine the register from an IMMEDIATE
		 * ({@code LDA #imm} / {@code LDY #imm}) -- a CONSTANT the helper supplies, not a value read
		 * back from anywhere the game wrote, so there is no cell to name.
		 * {@link HelperArgumentRecovery#argumentReloadSource} already returns null for these.</li>
		 * <li>rcransom's helpers reload the argument STACK-RELATIVELY ({@code TSX} /
		 * {@code LDA $0102,X}), which fix (A)'s own stack-page-indexed-access guard inside
		 * {@link HelperArgumentRecovery#argumentDefinitelyClobbered} already downgrades to
		 * INDETERMINATE -- {@code noInboundArgument} is false for these sites, so this
		 * classification is never even consulted.</li>
		 * <li>cv2's helper ({@code FUN_c185}, {@code STA $1C} then later {@code LDA $1C}) is a
		 * SAVE/RESTORE inside its own prologue, not a clobber -- {@code argumentSurvivesPrologue}
		 * is TRUE there, so {@code noInboundArgument} is false and this classification is never
		 * consulted either.</li>
		 * </ul>
		 * <b>bionic's {@code FUN_dca8} ({@code LDA $65 / STA $E000}) DOES qualify, and is the
		 * second real customer of this classification, not an exclusion.</b> Its shape is
		 * syntactically identical to zelda2's {@code FUN_ffc9} in every way that matters -- a bare,
		 * single-instruction, unconditional, non-indexed reload from writable memory, immediately
		 * feeding the mechanism -- and that identity is correct, not a near-miss to be patched
		 * around: {@code $65} is exactly as valid a save slot as {@code $0769}, the same way
		 * megaman2's own motivating {@code $29} write-through shadow (grm-yflf's description) is
		 * zero page too. An earlier increment of this feature read the design brief's "ABSOLUTE" as
		 * excluding zero-page addresses and shipped that exclusion; it was reviewed and reverted
		 * (caught by {@code nesmmc1test}'s M13/M14 and {@code neswrappertest}'s W5, which had to be
		 * updated in the other direction -- to accept this NOTE as the new honest form -- rather
		 * than treated as a boundary to avoid crossing). See
		 * {@link HelperArgumentRecovery#restoreSourceCell} for the corrected implementation and the
		 * full reasoning for why "ABSOLUTE" means a fixed, statically-certain address (the contrast
		 * with "non-indexed" restated), not a claim about instruction encoding length.
		 * <p>
		 * zelda2 and bionic are, for now, the two titles in the corpus whose no-argument restore is
		 * an entire one-instruction-prologue named function reloading from a fixed RAM cell; the
		 * other four titles above are excluded by distinct syntactic facts, not by a title list.
		 * <p>
		 * <b>The SECOND kind of restore this member covers is the CALLER-SIDE read-back</b> (the
		 * propagation half of grm-yflf, 2026-09-21): the helper takes a real argument, and the
		 * caller's own value scan for it ends on a plain, unmodified load of a LIVE-BANK MIRROR
		 * -- a {@link BankMirrors.Kind#WRITE_THROUGH} shadow or a
		 * {@link BankMirrors.Kind#ROM_IDENTIFYING} byte -- whose value the strategy could not
		 * pin down. Mega Man 2's {@code FUN_ca0b} is the textbook shape ({@code LDA $29 / PHA /
		 * JSR c96b / PLA / JSR c000}: save the shadow, work, put it back) and its NMI tail the
		 * bare one ({@code LDA $29 / JSR c000}). Recognized by {@code StoredValueScanner}'s
		 * {@code LD<reg>} branch on the read's SHAPE alone (fixed address, identity accumulators,
		 * {@link StoredValueScanner.Hooks#isLiveBankMirror}), reported through
		 * {@link StoredValueScanner.ReadBack} onto {@code CallEffect.readBack}, and rendered by
		 * {@code BoardBankAnalyzer.callerRestoreDetail}. The relational claim is the same as the
		 * first kind's -- "the bank after this call is whatever that cell held at that read" --
		 * with the cell's kind saying what that is (a shadow: the last bank committed through its
		 * maintainer; an identifying byte: the bank live at the read), and the listing adding
		 * "which is the bank on entry to the enclosing function" when the read is straight-line
		 * from that entry with no switch between. It says nothing about the VALUE: a strategy
		 * that refuses to resolve the kind (serial-shift, for every write-through shadow) or
		 * finds the shadow stale (memory-latch's coherence walk, in an interrupt tail) still
		 * leaves the deposit unknown, exactly as before -- only the reason changes.
		 */
		RESTORED_BANK,
		/**
		 * We gave up: scan budget exhausted, basic-block boundary, control-flow join,
		 * mid-scan mechanism-write abort, or an unmodeled modifier. A real gap -- stays a
		 * WARNING, and is the population worth working on.
		 */
		ANALYZER_LIMIT,
		/**
		 * The value at this site is one of N constants selected by a branch above -- every arm
		 * of the control-flow join heading this site's block resolved, to at least two distinct
		 * values -- but the PATH-FORK BUDGET was exhausted, so the arms could not be carried
		 * forward separately and the merge is reported unknown (bead grm-wul, option (c) at the
		 * budget boundary). The shape is honest (a two-armed select is ordinary code); giving up
		 * on it is OURS, so this stays a WARNING -- one that names the count and the constants,
		 * so it is countable and diagnosable rather than lost inside {@link #ANALYZER_LIMIT}.
		 * <p>
		 * Two caps produce it, both constants on {@code BankDataflowEngine}: the number of live
		 * forks one address may hold, and the number of forks one function may create in total.
		 * The engine records which. A site that forks WITHIN budget never carries this stop --
		 * it is {@link #RESOLVED}, with one effect per arm.
		 */
		MULTI_VALUED_AT_MERGE,
		/**
		 * <b>No deposit was attempted here at all.</b> The instruction IS a recognized mechanism
		 * write, but this mechanism's own contract says the write changes nothing: a serial-shift
		 * chain's positions 1-4 (the commit happens at position 5), a counted-loop body write
		 * (the loop's own commit is attached to its closing branch), or a write to a target this
		 * board deliberately does not track (MMC1 CHR0/CHR1, MMC3's untracked CHR registers).
		 * Those sites echo the in-state verbatim -- the "no-poison contract" both
		 * {@code SerialShiftBankSwitchStrategy} and {@code SelectDataBankSwitchStrategy} document.
		 * <p>
		 * It is NOT a gap of any kind, honest or otherwise, and that is what distinguishes it
		 * from the three members above: they all describe an attempted recovery, and the WARNING
		 * text the analyzer pairs with them ("value recovery could not pin down even one tracked
		 * bank bit") is simply false here. Bead grm-pdd6: megaman2's warnings at c024/c028/c02c/
		 * c030 are the first four links of the chain that RESOLVES {@code prg_bank=12} at c034.
		 * <p>
		 * <b>This member is not subject to {@link SwitchOutcome#of(MechanismState, ValueStop)}'s
		 * knownMask promotion</b> -- see {@link SwitchOutcome#noDeposit}. An echo of a partly
		 * known in-state is still not a deposit, and rendering a bank comment from it would
		 * attribute the previous site's knowledge to this one (which is what happened before
		 * grm-913 removed the descriptor's initial_state seed: the same sites rendered
		 * confident-looking comments, wrong in the flattering direction).
		 */
		NO_DEPOSIT
	}

	/**
	 * A recognized switch's effect plus, when the value did not fully resolve, WHY -- and, for a
	 * {@link ValueStop#RESTORED_BANK} DIRECT site (bead grm-rd6h), WHERE the bank was read back
	 * from ({@link StoredValueScanner.ReadBack}), so {@code BankAnnotationAdapter} can render the
	 * same per-site detail a call-site restore gets ({@code BoardBankAnalyzer.callerRestoreDetail})
	 * instead of the generic, cell-free {@code honestGapMessage} text.
	 * <p>
	 * {@code stop} is only meaningful when the site recovered nothing: {@code value.knownMask()
	 * == 0}, or, for a {@link #deposit} outcome, no known bit inside its deposit (the rest of
	 * {@code value} is then an in-state echo, grm-dos9.10). A partially or
	 * wholly recovered value carries {@link ValueStop#RESOLVED}, and {@code readBack} is dropped
	 * along with the reason in that case -- same rationale as {@link StoredValueScanner#stopped}.
	 * Use {@link #of} rather than the canonical constructor unless a strategy genuinely knows the
	 * reason -- it derives the conservative answer, which is what every strategy reported before
	 * the reasons were threaded through.
	 *
	 * @param value the switch's field-local bank-state effect
	 * @param stop why an entirely unknown value could not be recovered
	 * @param readBack where a {@code RESTORED_BANK} stop read the bank back from, or {@code null}
	 * @param depositMask the field-local bits this write actually deposits into (bead grm-hb6.22),
	 *        every other bit of {@code value} being an in-state echo; {@link #WHOLE_MECHANISM}
	 *        when the strategy does not say, which reads as every bit the mechanism owns
	 */
	record SwitchOutcome(MechanismState value, ValueStop stop, StoredValueScanner.ReadBack readBack,
			boolean implicit, int depositMask) {

		/**
		 * The {@code depositMask} of a write that deposits into the mechanism's whole width (or
		 * whose strategy does not narrow it): the only shape a single-field mechanism has.
		 */
		public static final int WHOLE_MECHANISM = -1;

		/** The pre-grm-hb6.22 form: the deposit is not narrowed below the whole mechanism. */
		public SwitchOutcome(MechanismState value, ValueStop stop, StoredValueScanner.ReadBack readBack,
				boolean implicit) {
			this(value, stop, readBack, implicit, WHOLE_MECHANISM);
		}

		/** The pre-grm-dos9.9 form: a value the game wrote, not a hardware side effect. */
		public SwitchOutcome(MechanismState value, ValueStop stop, StoredValueScanner.ReadBack readBack) {
			this(value, stop, readBack, false);
		}

		/**
		 * This outcome with its deposit narrowed to {@code mask}'s field-local bits (bead
		 * grm-hb6.22): what lets a {@code bank:} value hint at a direct store on a multi-field
		 * mechanism (MMC3's select+R6+R7, MMC1's serial shift) name the one field the store
		 * commits instead of being rejected as ambiguous. Carries nothing else; the engine's fold
		 * still overwrites the mechanism's whole {@code effectMask} from {@code value}.
		 */
		SwitchOutcome withDepositMask(int mask) {
			return new SwitchOutcome(value, stop, readBack, implicit, mask);
		}

		/** The pre-grm-rd6h form: no read-back. */
		public SwitchOutcome(MechanismState value, ValueStop stop) {
			this(value, stop, null);
		}

		/** The conservative outcome: resolved if any bit is known, else an analyzer limit. */
		public static SwitchOutcome of(MechanismState value) {
			return new SwitchOutcome(value,
				value.knownMask() != 0 ? ValueStop.RESOLVED : ValueStop.ANALYZER_LIMIT);
		}

		/** As {@link #of(MechanismState)} but with a known reason for an unrecovered value. */
		public static SwitchOutcome of(MechanismState value, ValueStop stop) {
			return new SwitchOutcome(value, value.knownMask() != 0 ? ValueStop.RESOLVED : stop);
		}

		/**
		 * As {@link #of(MechanismState, ValueStop)}, threading a {@link StoredValueScanner.Scan}'s
		 * {@code readBack} through when the value stayed unresolved (bead grm-rd6h) -- dropped
		 * the same way the reason itself is when {@code value} turns out to know something.
		 */
		public static SwitchOutcome of(MechanismState value, ValueStop stop,
				StoredValueScanner.ReadBack readBack) {
			return value.knownMask() != 0 ? new SwitchOutcome(value, ValueStop.RESOLVED)
					: new SwitchOutcome(value, stop, readBack);
		}

		/**
		 * A deposit into {@code depositMask}'s bits only, where every OTHER bit of {@code value}
		 * is an echo of the in-state (bead grm-dos9.10): MMC1's write-5 commit to the PRG
		 * register owns {@code prg_bank} and passes {@code prg_mode} and {@code mirroring}
		 * through. Resolved iff the site recovered a bit of its OWN deposit. Judged on the whole
		 * value instead, an unrecovered deposit read as {@link ValueStop#RESOLVED} whenever the
		 * in-state knew another field -- a mode lock, or an overlay's residence clamp
		 * ({@code nesmmc1test}'s {@code WC000_M2_B7::c210}) -- and rendered as a partly-known
		 * bank comment, its honest note or warning lost.
		 * <p>
		 * {@code value} itself is kept whole: the echoed bits are correct out-state, and
		 * {@code stop} is what says that none of them were recovered here.
		 */
		static SwitchOutcome deposit(MechanismState value, int depositMask) {
			return new SwitchOutcome(value, (value.knownMask() & depositMask) != 0
					? ValueStop.RESOLVED : ValueStop.ANALYZER_LIMIT, null, false, depositMask);
		}

		/**
		 * A site that deposits nothing by design, echoing {@code inState} unchanged (bead
		 * grm-pdd6). Deliberately NOT routed through {@link #of(MechanismState, ValueStop)}: that
		 * method promotes any state with a known bit to {@link ValueStop#RESOLVED}, which is
		 * exactly wrong here -- the known bits belong to the state flowing IN, not to a recovery
		 * performed at this site, and calling them RESOLVED would render a bank comment claiming
		 * this write set them.
		 */
		static SwitchOutcome noDeposit(MechanismState echoed) {
			return new SwitchOutcome(echoed, ValueStop.NO_DEPOSIT, null, false, 0);
		}

		/**
		 * A deposit the HARDWARE makes as a side effect of the write, not a value the game chose
		 * to put in the field (bead grm-dos9.9): MMC1's shifter reset forces prg_mode 3 whatever
		 * the game meant by the write. The deposit is real and the dataflow applies it like any
		 * other; only the layout-mode lock census treats it differently -- an implicit mode set
		 * does not vote against the game's explicit ones (see
		 * {@code BankDataflowEngine.censusModeLock}).
		 */
		static SwitchOutcome implicitDeposit(MechanismState value) {
			return new SwitchOutcome(value,
				value.knownMask() != 0 ? ValueStop.RESOLVED : ValueStop.ANALYZER_LIMIT, null, true);
		}
	}

	/**
	 * Examines one instruction under the tracked in-state. <b>This is the method a strategy
	 * implements</b>; {@link #computeSwitch} is a convenience view of its value.
	 *
	 * @param program the program containing the instruction
	 * @param instr the instruction to examine
	 * @param inState the field-local state flowing into the instruction
	 * @return the effect of this instruction if it is a switch this mechanism recognizes
	 *         (carrying {@link MechanismState#unknown()} plus a {@link ValueStop} for a recognized
	 *         switch whose value could not be recovered), or {@code null} if the instruction
	 *         is not a mechanism write at all and the state flows through unchanged
	 */
	SwitchOutcome computeSwitchOutcome(Program program, Instruction instr, MechanismState inState);

	/**
	 * {@link #computeSwitchOutcome(Program, Instruction, MechanismState)} evaluated along ONE ARM of a
	 * control-flow join (bead grm-wul): {@code path} names, per join, the predecessor the value
	 * recovery walks to instead of refusing -- see {@link RegisterEnv#armPredecessorAt}. The
	 * engine asks this once per incoming arm of the join heading an unresolved site's block, and
	 * either forks the state on every arm's answer or uses none of them; a single arm's answer is
	 * never attributed to the site on its own.
	 * <p>
	 * The default IGNORES {@code path} and answers the plain question, which is exactly right for
	 * a strategy whose value recovery does not thread a {@link RegisterEnv} through its walks:
	 * every arm then answers what the site already answered (unresolved), the engine sees no arm
	 * resolve, and no fork is created -- conservative by construction. A strategy that does
	 * thread an env overrides this to pass {@code path} through; that is the whole opt-in.
	 */
	default SwitchOutcome computeSwitchOutcome(Program program, Instruction instr,
			MechanismState inState, RegisterEnv path) {
		return computeSwitchOutcome(program, instr, inState);
	}

	/**
	 * The bank state after this instruction, or {@code null} if it is not a mechanism write --
	 * {@link #computeSwitchOutcome}'s answer with the stop reason dropped. Retained because
	 * most callers, and nearly every test, care only about the value.
	 *
	 * @param program the program containing the instruction
	 * @param instr the instruction to examine
	 * @param inState the field-local state flowing into the instruction
	 * @return the recognized switch's state effect, or {@code null} for a non-switch
	 */
	default MechanismState computeSwitch(Program program, Instruction instr, MechanismState inState) {
		SwitchOutcome outcome = computeSwitchOutcome(program, instr, inState);
		return outcome == null ? null : outcome.value();
	}

	/**
	 * Whether an unresolved value at {@code switchSite} is unresolved because the site sits
	 * inside a bank-switch HELPER entered at {@code helperEntry} and the value is that helper's
	 * ARGUMENT -- {@link ValueStop#HELPER_ARGUMENT}, honest -- or whether it is our own limitation
	 * ({@link ValueStop#ANALYZER_LIMIT}, the conservative default and the only thing this ever
	 * answers for a strategy that does not override it).
	 * <p>
	 * <b>This is asked ONLY after {@link #computeSwitchOutcome} has already returned an unresolved
	 * value with {@code ANALYZER_LIMIT}, and it may only ever change the CLASSIFICATION -- never
	 * the value.</b> That two-phase shape is deliberate and is what makes the question safe to ask
	 * at all. The natural implementation is to re-run the same backward scan under a
	 * {@link RegisterEnv} whose {@code entryAddr} is {@code helperEntry} and whose registers are
	 * all {@link MechanismState#unknown()}; that env's entry stop fires iff the walk actually reached
	 * the entry with the register still unresolved, which is precisely a proof that the register
	 * is LIVE at the helper's entry -- nothing between entry and the store defined it, or the scan
	 * would have stopped on that definition first. An entry stop can only TRUNCATE a walk, so it
	 * can never manufacture knowledge; and because the caller keeps phase one's value regardless,
	 * a truncation cannot withdraw knowledge either.
	 * <p>
	 * <b>Do not answer {@code HELPER_ARGUMENT} for a failed recovery at a CALL SITE.</b> That is
	 * the opposite case: there the argument plausibly IS statically determinable and we simply did
	 * not get it, which is the single largest known gap (grm-hum, grm-8iy) and must stay a
	 * WARNING. This method is only ever asked about a site inside the helper BODY, where the
	 * value genuinely cannot be known without a caller -- {@code BankDataflowEngine} enforces
	 * that by only asking for a switch site whose containing function is a recognized helper.
	 *
	 * @param program the program containing the helper
	 * @param switchSite the recognized mechanism write inside the helper
	 * @param inState the field-local state flowing into {@code switchSite}
	 * @param helperEntry the address callers enter this helper at -- {@code HelperModel.entry()},
	 *                    which for a mid-body or pass-through-wrapper model is NOT the containing
	 *                    function's own entry point
	 * @return the more specific stop reason for the unresolved helper-body value
	 */
	default ValueStop classifyHelperBodyGap(Program program, Instruction switchSite,
			MechanismState inState, Address helperEntry) {
		return ValueStop.ANALYZER_LIMIT;
	}

	/**
	 * The RAW stop of the same register scan {@link #classifyHelperBodyGap} runs, walked along
	 * ONE ARM of the join that ended it ({@code arms}) and stopping at {@code entry} (bead
	 * grm-dos9.14). Unlike {@code classifyHelperBodyGap} it does not collapse an honest
	 * non-argument stop ({@code RESTORED_BANK}, {@code RUNTIME_SOURCE}) to
	 * {@code ANALYZER_LIMIT}: the engine decides per arm which stops it accepts, because only it
	 * knows whose entry each arm reaches. Asked only for a site already classified
	 * {@code ANALYZER_LIMIT}; like its sibling it may only change the classification, never the
	 * value. The default answers {@code ANALYZER_LIMIT}, which no arm accepts.
	 *
	 * @param program the program containing the helper
	 * @param switchSite the recognized mechanism write inside the helper
	 * @param inState the field-local state flowing into {@code switchSite}
	 * @param entry the entry whose caller supplies the register on this arm
	 * @param arms the {@code join -> predecessor} choice naming this arm
	 * @return the scan's stop along the arm
	 */
	default ValueStop classifyHelperBodyArm(Program program, Instruction switchSite,
			MechanismState inState, Address entry, Map<Address, Address> arms) {
		return ValueStop.ANALYZER_LIMIT;
	}

	/**
	 * The field-local result of {@link #depositHelperArgument}: {@code ownedMask} marks
	 * which bits of this mechanism's field-local space THIS call site is authoritative over
	 * -- i.e. the set of bits {@link BoardBankAnalyzer} should fold the recovered
	 * {@code value} into, replacing whatever those bits' prior knowledge was, while leaving
	 * every bit outside {@code ownedMask} completely untouched (not even poisoned). This is
	 * deliberately a SEPARATE concept from {@code value.knownMask()}: an owned bit whose
	 * value could not be resolved is still owned (honest poison -- the bit becomes unknown,
	 * because the call really did write it, just not to a value this scanner could pin
	 * down), whereas an unowned bit is not touched at all, known or not (e.g. a serial-shift
	 * helper site targeting a DIFFERENT field, or a CHR target this mechanism deliberately
	 * tracks nothing for) -- a single {@link MechanismState} cannot represent that
	 * touched-but-unresolved / untouched distinction, which is why this is a two-part
	 * result rather than a bare {@code MechanismState}. {@code value.knownMask()} is always a
	 * subset of {@code ownedMask} by construction.
	 *
	 * @param ownedMask bits this call site authoritatively replaces
	 * @param value the field-local values deposited into the owned bits
	 * @param readBack where the caller's index-register argument was read back from, when
	 *                 {@code value} stayed unknown ONLY because the mechanism re-commits a bank
	 *                 the caller provably already read (bead grm-ld68's identity-table rule) --
	 *                 {@code null} (the default, via the two-argument constructor below, which
	 *                 keeps every pre-grm-ld68 call site unchanged) for every deposit that is
	 *                 not this specific case. See {@link HelperArgumentRecovery#recoverCallArgument}'s
	 *                 use, which promotes this to {@code CallEffect.readBack} only when the
	 *                 caller-side scan itself found none and the argument did not resolve.
	 */
	record HelperDeposit(int ownedMask, MechanismState value, StoredValueScanner.ReadBack readBack) {

		/** The pre-grm-ld68 form: no read-back. */
		public HelperDeposit(int ownedMask, MechanismState value) {
			this(ownedMask, value, null);
		}
	}

	/**
	 * Converts a helper call site's recovered argument byte into this mechanism's
	 * field-local state deposit, given the switch site inside the helper that the call
	 * ultimately reaches ({@link HelperDiscovery}'s {@code HelperModel} carries this --
	 * the instruction whose recognized-switch identity classified the containing function
	 * as a helper in the first place). {@code argValue} is the register value recovered at
	 * the call site (same convention as a mechanism write's own stored byte -- masked to
	 * {@code stateMask}, this mechanism's field-local width), and {@code stateMask} is that
	 * same field-local width mask passed to {@link #configure}.
	 * <p>
	 * The default reproduces the historical, pre-multi-target behavior byte-for-byte: the
	 * recovered byte IS the field-local deposit, verbatim, and {@code ownedMask} is the
	 * WHOLE {@code stateMask} (correct for any mechanism whose one switch site commits
	 * exactly one field spanning the whole {@code stateMask}, i.e. every single-target
	 * strategy: {@code register-write}, {@code memory-latch} -- calling such a helper always
	 * replaces the mechanism's entire tracked state, known or not, exactly as before this
	 * method existed). A mechanism whose single switch instruction shape can commit to
	 * different DISJOINT sub-fields depending on the site itself (the {@code serial-shift}
	 * mechanism's per-target write, keyed by the write's own address) must override this to
	 * decode which sub-field {@code switchSite} commits to, return an {@code ownedMask}
	 * covering ONLY that sub-field (so sibling fields this call site never touches are left
	 * exactly as they were, not wiped to unknown -- there is no in-state to echo at a helper
	 * call site the way {@link #computeSwitch} can), and deposit only that sub-field's bits
	 * into {@code value} (0/unknown elsewhere). A target with no tracked fields at all (e.g.
	 * serial-shift's CHR targets) should return {@code ownedMask = 0}: this call site is a
	 * verified no-op on every tracked field, a stronger and more honest result than a
	 * conservative poison.
	 * <p>
	 * {@code value} is FIELD-LOCAL, exactly like a {@link #computeSwitch} result --
	 * {@link BoardBankAnalyzer} positions both it and {@code ownedMask} into the board's
	 * absolute state bits the same way afterward.
	 * <p>
	 * {@code inState} is the caller's tracked mechanism state AT THE CALL SITE (the state
	 * the call executes under, i.e. after any direct switch at the call instruction itself),
	 * already narrowed to this mechanism's FIELD-LOCAL {@code [0, width)} space -- the same
	 * coordinate space as {@code argValue} and the returned {@code value} -- by
	 * {@link HelperArgumentRecovery#recoverCallArgument}. It exists for mechanisms whose routing
	 * (which sub-field a call's argument ultimately commits to) is decided by tracked STATE
	 * rather than by the switch site's own address (contrast {@code serial-shift}, whose
	 * routing is address-keyed and therefore ignores this parameter -- see
	 * {@code SerialShiftBankSwitchStrategy}'s override). The default ignores it, since the
	 * default's single-field-spans-the-whole-mask behavior needs no routing decision at all.
	 *
	 * @param program the program containing the helper
	 * @param switchSite the recognized mechanism write inside the helper
	 * @param argValue the caller-supplied argument value
	 * @param inState the caller's field-local state at the call site
	 * @param stateMask this mechanism's field-local width mask
	 * @return the field-local deposit made by this call
	 */
	default HelperDeposit depositHelperArgument(Program program, Instruction switchSite,
			PartialByte argValue, MechanismState inState, int stateMask) {
		return new HelperDeposit(stateMask, verbatimFieldFromByte(argValue, stateMask));
	}

	/**
	 * The BYTE-to-FIELD conversion the default {@link #depositHelperArgument} makes (bead
	 * grm-ze06.1): the recovered argument byte IS the mechanism's field value, verbatim, reduced
	 * to {@code stateMask}. Named so the byte {@code PartialByte} -> field-local {@code MechanismState}
	 * step is visible rather than an implicit reinterpretation of one record; a strategy that
	 * decodes its field some other way ({@code SelectDataBankSwitchStrategy},
	 * {@code SerialShiftBankSwitchStrategy}) has its own named conversion instead.
	 *
	 * @param argument the argument byte
	 * @param stateMask the mechanism's field-local width mask
	 * @return the field-local state the byte deposits verbatim
	 */
	static MechanismState verbatimFieldFromByte(PartialByte argument, int stateMask) {
		return new MechanismState(argument.knownMask() & stateMask, argument.bits() & stateMask);
	}

	/**
	 * Which bits of the written BYTE this mechanism's argument deposit consumes -- the mask the
	 * caller-side scans of a helper's argument register run at (bead grm-ze06.1). It replaces
	 * {@code HelperArgumentRecovery} passing {@code effectMask >>> lsb}, a MECHANISM-width mask,
	 * straight into a byte scan: MMC3's select-data field is {@code 0xFFFF} wide and MMC1's
	 * serial-shift field {@code 0x1FF}, and the only thing that made those work as byte masks
	 * was an incidental clip to eight bits inside the scanner.
	 * <p>
	 * <b>The bits the deposit READS, not the mechanism's field width</b> (bead grm-hp9s). A wider
	 * mask makes the scans demand bits nothing consumes: {@code restoredKeepingValue} then calls a
	 * byte whose consumed bits are all known "partly known", and {@code stopped()} keeps a
	 * read-back alive on bits nobody reads. A mask at the wrong POSITION is worse -- GxROM's field
	 * sits at bits [4,6) of the written byte, and the old {@code stateMask} answer of {@code 0x3}
	 * resolved and classified the scan on bits [0,2), which the latch never reads. Strategies whose consumed bits depend on WHICH
	 * write the helper commits (select-data's select vs data, serial-shift's target register)
	 * answer from {@code switchSite}; it is {@code null} when the helper model has none.
	 * <p>
	 * The default, {@link #defaultArgumentByteMask}, is right for a mechanism whose field IS the
	 * byte from bit 0 (register-write: C64 {@code 0x7}, C128 {@code 0xFF}) and for a helper with
	 * no strategy.
	 *
	 * @param program the program, for strategies that inspect {@code switchSite}
	 * @param switchSite the helper's switch-site instruction, or {@code null} if unknown
	 * @param stateMask this mechanism's field-local width mask
	 * @return the byte bits of the written argument this mechanism consumes
	 */
	default int argumentByteMask(Program program, Instruction switchSite, int stateMask) {
		return defaultArgumentByteMask(stateMask);
	}

	/**
	 * {@link #argumentByteMask}'s default, also used for a helper model that has no strategy:
	 * the mechanism's field-local width mask, clipped to the one byte a register holds.
	 *
	 * @param stateMask the mechanism's field-local width mask
	 * @return {@code stateMask} reduced to a byte mask
	 */
	static int defaultArgumentByteMask(int stateMask) {
		return stateMask & PartialByte.BYTE_MASK;
	}

	/**
	 * {@link #depositHelperArgument} with the call site's whole register environment available,
	 * for a strategy that would rather <em>re-evaluate its own switch semantics</em> at
	 * {@code switchSite} under those registers than trust the "the argument register holds the
	 * field value verbatim" convention {@code argValue} encodes (grm-hum increment 2's
	 * mini-inlining). This is the form {@link BoardBankAnalyzer} actually calls; the default
	 * delegates to the 5-argument form above, so a strategy that has no use for the registers
	 * overrides that one and is unaffected.
	 * <p>
	 * <b>{@code argValue} keeps its exact meaning</b> in both forms -- the value recovered in
	 * the helper's {@link BoardBankAnalyzer}-chosen argument register at the call site, already
	 * masked to {@code stateMask}. It is emphatically <em>not</em> redefined as "the evaluated
	 * switch effect": {@code SelectDataBankSwitchStrategy} decodes a byte <em>field</em> out of
	 * it, and a strategy that wants the evaluated form must compute it itself here (as
	 * {@code MemoryLatchBankSwitchStrategy} does) rather than have it substituted underneath
	 * every existing override.
	 * <p>
	 * {@code callerRegs} carries the helper function's entry point as its stop address, so a
	 * backward scan started inside the helper adopts the caller's A/X/Y at the entry instead of
	 * walking into the unrelated code that physically precedes it. Any register the call site
	 * could not pin down arrives {@link MechanismState#unknown()}, so an unresolvable call site
	 * degrades to an unresolved deposit rather than to a guess.
	 * <p>
	 * <b>Soundness.</b> A result derived from {@code callerRegs} is valid for THIS call site
	 * only and must never be cached per switch-site address or attributed to the switch site --
	 * see {@link RegisterEnv}'s class javadoc.
	 *
	 * @param program the program containing the helper
	 * @param switchSite the recognized mechanism write inside the helper
	 * @param argValue the caller-supplied argument value
	 * @param inState the caller's field-local state at the call site
	 * @param stateMask this mechanism's field-local width mask
	 * @param callerRegs register values recovered at the helper entry for this call site
	 * @return the field-local deposit made by this call
	 */
	default HelperDeposit depositHelperArgument(Program program, Instruction switchSite,
			PartialByte argValue, MechanismState inState, int stateMask, RegisterEnv callerRegs) {
		return depositHelperArgument(program, switchSite, argValue, inState, stateMask);
	}

	/**
	 * A helper call site's deposit for a switch site whose effect does not depend on any
	 * caller-supplied argument at all -- so {@link HelperArgumentRecovery#recoverCallArgument}
	 * may use it even when {@code HelperModel.argReg()} is {@code null} (bead {@code grm-5l14}).
	 * <p>
	 * {@code argReg} comes from {@link MosOperands#storeRegister}, which only recognizes
	 * a plain {@code STA}/{@code STX}/{@code STY}; a read-modify-write switch site ({@code INC},
	 * {@code ASL}, ...) always reports {@code null}, and the pre-{@code grm-5l14} code took that
	 * as "no argument register, therefore no derivable effect" and poisoned the whole call.
	 * That conflates two different reasons a store might have no argument register: an ordinary
	 * RMW whose committed value genuinely depends on a byte this analyzer cannot pin down, and
	 * MMC1's self-modifying reset idiom ({@code SerialShiftBankSwitchStrategy
	 * .rmwResetsShifter}), whose effect is determinable from the instruction's own
	 * bytes and is the SAME regardless of what any caller ever passed in A/X/Y -- there is no
	 * argument to recover because the mechanism does not read one. Recognizing that second case
	 * is what retires the "call to bank-switch helper RESET whose bank argument could not be
	 * recovered" warning at megaman/megaman2's RESET vectors (8 of bead {@code grm-nqxt}'s 98
	 * argument-recovery sites) -- they were never value-recovery failures, just a helper model
	 * that only had a slot for "argument register" and nothing for "no argument needed".
	 * <p>
	 * Returns {@code null} (the default, for every mechanism) when {@code switchSite} is not
	 * this shape -- including when it IS this strategy's mechanism but the specific write is an
	 * ordinary caller-dependent one, or an RMW this strategy cannot resolve at all -- so the
	 * caller falls through to the historical "argument register unknown" degrade. Never called
	 * for a switch site whose direct-dataflow {@link #computeSwitchOutcome} already resolves
	 * cleanly (that path needs no help); only reached from the call-site argument-recovery gap
	 * this method exists to close.
	 * <p>
	 * The returned {@link HelperDeposit} follows the same field-local convention as
	 * {@link #depositHelperArgument}: {@code value} and {@code ownedMask} are in this
	 * mechanism's field-local {@code [0, width)} space, positioned into the board's absolute
	 * state by the caller. Unlike {@code depositHelperArgument}'s default (which owns the WHOLE
	 * {@code stateMask}), a caller-independent deposit typically owns only the bits its
	 * mechanism actually touches -- MMC1's reset commits {@code prg_mode} and leaves
	 * {@code mirroring}/{@code prg_bank} alone, exactly as the direct-dataflow reset does -- so
	 * sibling fields a caller never wrote are left exactly as they were, not wiped to unknown.
	 *
	 * @param program the program containing the helper
	 * @param switchSite the recognized mechanism write inside the helper
	 * @return a caller-independent deposit, or {@code null} when argument recovery is required
	 */
	default HelperDeposit callerIndependentDeposit(Program program, Instruction switchSite) {
		return null;
	}

	/**
	 * Whether this strategy's {@link #depositHelperArgument} actually READS {@code argValue}
	 * -- i.e. whether a helper call site's answer depends on the caller's argument register
	 * still holding the bank when control reaches the helper's first switch site (grm-mu7).
	 * <p>
	 * <b>What this gates.</b> {@code HelperDiscovery.findHelpers} necessarily takes a
	 * helper's argument register from the register its mechanism write STORES -- the
	 * {@code STA}/{@code STX}/{@code STY} at the switch site is the only evidence available
	 * there -- and {@code recoverCallArgument} then scans the CALLER for that register. That
	 * chain silently assumes the helper's own prologue leaves the register alone. A helper
	 * that reloads the bank from a RAM shadow breaks the assumption:
	 * <pre>
	 *   $DCA8  LDA $65      ; the bank really comes from RAM
	 *   $DCAA  STA $E000    ; ...but this is where argReg='A' is recorded
	 * </pre>
	 * Called as {@code LDA #$09 / JSR $DCA8}, the caller's 9 is not this helper's argument at
	 * all, and depositing it verbatim ships a confident WRONG bank -- strictly worse, in this
	 * engine, than shipping none. So {@code recoverCallArgument} walks entry..firstSite and
	 * withholds the recovered value when anything there clobbers the register.
	 * <p>
	 * <b>Why it is a per-strategy question rather than a blanket rule.</b> A blanket "decline
	 * when the prologue writes argReg" would break the very case grm-hum increment 2 was
	 * built for. Contra's helper is {@code LDA $FFD0,Y / STA $FFD0,Y} -- its prologue writes
	 * A, and {@code MemoryLatchBankSwitchStrategy} nonetheless answers it correctly, because
	 * it ignores {@code argValue} entirely and re-evaluates its own switch site under the
	 * caller's {@link RegisterEnv}: that mini-inline SEES the prologue, so a clobber there is
	 * not a hazard but an input. Declining for such a strategy would forfeit real answers to
	 * protect against a wrong one it cannot produce.
	 * <p>
	 * {@code true} (the default) is the SAFE answer and is correct for every strategy that
	 * takes {@code argValue} at face value -- the default deposit, {@code serial-shift}, and
	 * {@code select-data} (which decodes a byte field out of it). Only override to
	 * {@code false} when {@code depositHelperArgument} genuinely never consults
	 * {@code argValue}, and re-check this method when changing that override's body: the two
	 * must agree, or the guard protects the wrong strategy.
	 * <p>
	 * <b>This gate now also governs the INBOUND-CELL path</b> (bead grm-67g), which recovers the
	 * caller's byte when it is passed through RAM rather than a register. That is the same
	 * question in a different storage class, so it belongs behind the same answer: a strategy that
	 * never reads {@code argValue} has no use for the cell either, and keeping memory-latch
	 * outside makes its blast radius from that rule provably zero.
	 *
	 * @return whether helper deposits consume the caller's recovered argument
	 */
	default boolean consumesHelperArgument() {
		return true;
	}

	/**
	 * Whether a helper containing SEVERAL recognized sites of this mechanism performs several
	 * INDEPENDENT deposits -- one per site -- rather than one deposit that the sites jointly
	 * build up (bead grm-4bgh.5).
	 * <p>
	 * <b>This is the difference between a serial-shift chain and an MMC3 select/data pair, and
	 * it cannot be read off the site count.</b> {@link SerialShiftBankSwitchStrategy}'s five
	 * {@code STA}s are five instalments of ONE value: only the last commits, which is exactly
	 * what {@code HelperDiscovery.HelperModel}'s max-address {@code switchSite} proxy selects,
	 * and folding a deposit per site there would deposit four partial chains that never
	 * happened. {@link SelectDataBankSwitchStrategy}'s writes are the opposite: rcransom's
	 * {@code FUN_fed1} sets R6 = A*2 at {@code $FEE2} and R7 = A*2+1 at {@code $FEF5} from one
	 * argument, two real deposits into two distinct fields, neither of which summarizes the
	 * other. A model naming one commit site can express the first shape and not the second.
	 * <p>
	 * Returning {@code true} asks {@code HelperArgumentRecovery.recoverCallArgument} to fold a
	 * deposit per recognized site in ADDRESS ORDER, unioning {@code ownedMask} and letting a
	 * later site overwrite an earlier one on the bits it owns (program order is execution
	 * order for the straight-line runs this is allowed on -- see that method). It changes
	 * nothing for a helper with a single recognized site, which is every register-write and
	 * memory-latch helper by construction.
	 * <p>
	 * <b>The default is {@code false}, and that is the safe answer</b>: a strategy that has not
	 * thought about the question keeps today's single-deposit behaviour exactly.
	 *
	 * @return whether each recognized helper site produces an independent deposit
	 */
	default boolean depositsPerSite() {
		return false;
	}

	/**
	 * What a write of {@code written} to the register at {@code offset} does to this mechanism's
	 * field, or null when that write does not switch it or its effect depends on more than the byte
	 * and the address (bead grm-4u74). Asked for a store whose address its caller chooses.
	 */
	default MechanismState depositWrittenByte(long offset, PartialByte written) {
		return null;
	}

	/**
	 * Whether ONE recognized write always replaces the whole field of this mechanism (bead
	 * grm-s91l), so that the last write before a return decides the bank after the call. False,
	 * the default, for a mechanism that takes several writes to commit a value (serial-shift) or
	 * has several fields (select-data).
	 *
	 * @return whether each write commits the whole field by itself
	 */
	default boolean eachWriteCommitsWholeField() {
		return false;
	}

	/**
	 * The positioned mask of the tracked bank field that a mechanism write at {@code site}
	 * commits a BANK VALUE into, decided from what the helper's own body establishes (never the
	 * caller's state) -- bead grm-mej.9's per-site field check for a save/restore helper that is
	 * a no-op on ONE field. {@code 0} when the write commits no bank value to a tracked field (a
	 * register-select or mode write, or a write to an untracked register); {@code -1}, the
	 * default, when that cannot be said, which a consumer must treat as "refuse".
	 */
	default int bankFieldCommittedBySite(Program program, Instruction site) {
		return -1;
	}

	/**
	 * Where inside a multi-site helper the HELPER'S OWN supplied value lives, when the caller's
	 * argument has been ruled out and {@code HelperArgumentRecovery.valueSuppliedInsideHelper} goes
	 * looking for what the body itself puts there: {@code true} (the default) reads the argument
	 * register at the helper's {@code firstSite}, {@code false} reads it at {@code switchSite}.
	 * <p>
	 * <b>For every single-site mechanism the two are the same instruction</b> (register-write and
	 * memory-latch record exactly one site per helper), so this question only has teeth for the
	 * two multi-site shapes -- and they want OPPOSITE answers, which is why it cannot be a
	 * constant:
	 * <ul>
	 * <li>{@code serial-shift} wants {@code firstSite} (the default). Kid Icarus's
	 * {@code FUN_eb07} is the motivating case: {@code LDA #$0F / STA $9FFF / LSR A / STA $9FFF /
	 * ...} re-derives each successive write from the first by shifting, so the committed byte is
	 * the one live at the FIRST write. Reading the last write's register would see {@code $0F}
	 * already shifted away and report a wrong bank.</li>
	 * <li>{@code select-data} wants {@code switchSite} (bead grm-67g). It is the first shape
	 * where one helper carries two mechanism writes holding DIFFERENT values -- MMC3's
	 * {@code $8000} register-select byte and its {@code $8001} bank byte. smb3's {@code FUN_ffc2}
	 * is {@code LDA #$47 / STA $0721 / STA $8000 / LDA $0720 / STA $8001}: {@code firstSite}
	 * holds {@code $47}, the SELECT byte, which is not this deposit's operand at all. Depositing
	 * it truncated it into the 6-bit {@code r7} field and shipped a confident {@code r7=7} where
	 * the answer is {@code $1B}.</li>
	 * </ul>
	 * <p>
	 * The invariant to reason from: {@code depositHelperArgument} mini-inlines
	 * {@code switchSite}, so {@code switchSite} is where the value is CONSUMED. Returning
	 * {@code true} therefore asserts something extra about the body -- that the value at
	 * {@code firstSite} is the same one {@code switchSite} commits -- which is true of a
	 * re-derived chain and false in general. It stays the default only because it is what every
	 * shipped strategy but this one needs.
	 *
	 * @return whether helper-local value recovery should start at the first recognized site
	 */
	default boolean suppliesHelperValueAtFirstSite() {
		return true;
	}

	/**
	 * Delivers the addresses that MIRROR THE LIVE BANK on this program (bead grm-mej.2) --
	 * a bank-identifying ROM offset, a write-through RAM shadow -- so a strategy's value
	 * recovery can answer a load of one from tracked bank state instead of declining.
	 * <p>
	 * <b>Why this is a lifecycle method rather than a {@link #configure} parameter.</b>
	 * Strategies are constructed and configured once per mechanism, before any dataflow has
	 * run; mirror discovery needs pass 1's recognized switch sites, so it necessarily happens
	 * afterwards. {@code BoardBankAnalyzer} calls this once per configured mechanism between
	 * its two dataflow passes -- the same slot {@code findHelpers} occupies, for the same
	 * reason -- and re-runs pass 2 when the set is non-empty, so a strategy that consumes
	 * mirrors sees them at every site.
	 * <p>
	 * The default ignores them, which is what every strategy did before the set existed.
	 * A strategy that overrides this and lets a mirror change {@link #computeSwitch}'s answer
	 * becomes state-dependent and must revisit {@link #cacheable()}.
	 *
	 * @param mirrors the bank mirrors discovered after the first dataflow pass
	 */
	default void observeMirrors(BankMirrors mirrors) {
		// no-op: this strategy recovers nothing from a bank mirror
	}

	/**
	 * The mirror set {@link #observeMirrors} last delivered, or {@link BankMirrors#none()} for a
	 * strategy that keeps none (bead grm-yflf, the caller-side restore classification).
	 * <p>
	 * <b>This is a KIND query, not a value channel.</b> Value recovery from a mirror stays
	 * entirely inside {@link StoredValueScanner.Hooks#resolveMirrorLoad}, which each strategy
	 * gates on its own rules ({@code MemoryLatchBankSwitchStrategy}'s coherence walk,
	 * {@code SerialShiftBankSwitchStrategy}'s refusal of {@code WRITE_THROUGH} outright). What
	 * this exposes is only whether an address IS a live-bank mirror, so that
	 * {@code HelperArgumentRecovery} can tell a caller-side scan that terminated on a plain
	 * read-back of one -- {@code LDA $29 / PHA / JSR work / PLA / JSR switch} -- that it is
	 * looking at a RESTORE of the bank live at that read, an honest relational fact, rather than
	 * at an argument it merely failed to pin down. A strategy that refuses to resolve a kind
	 * still answers the kind question truthfully here: the classification claims nothing about
	 * the value.
	 */
	default BankMirrors observedMirrors() {
		return BankMirrors.none();
	}

	/**
	 * Whether {@link #computeSwitch}'s result at a given {@code (program, instr)} pair is
	 * independent of {@code inState} -- i.e. a pure function of the program and instruction
	 * alone, safe for the dataflow engine to memoize per-address across worklist dequeues
	 * (grm-5tl.13.2). {@code false} (the default) is always safe; only override to
	 * {@code true} when {@code computeSwitch} genuinely never consults {@code inState} (or
	 * anything derived from it) to decide its return value.
	 *
	 * @return whether switch results may be memoized per instruction
	 */
	default boolean cacheable() {
		return false;
	}

	/**
	 * Whether this mechanism's switch RESULT can depend on the tracked bank state that flowed
	 * into the site -- i.e. whether an unknown outcome at the site is evidence the dispatch
	 * NEEDED a state bit it did not have on entry. {@code BoardBankAnalyzer
	 * .annotateBankRequirementViolations} gates its {@code ownRequires} contribution on this
	 * predicate, so it decides whether "the site's effect came out unknown" is allowed to be
	 * blamed on missing bank state.
	 * <p>
	 * {@code true} is the SAFE answer and is what a masked read-modify-write mechanism needs,
	 * since an RMW genuinely consumes its prior value to compute the new one. The default
	 * derives from {@link #cacheable()} so behavior is unchanged for every existing strategy
	 * except where explicitly overridden: a cacheable strategy is by definition a pure function
	 * of program and instruction alone and so cannot depend on prior state, while a
	 * non-cacheable one is assumed to depend on it until it says otherwise.
	 * <p>
	 * Merely ECHOING {@code inState} -- returning it unchanged for a no-op, a deferred-commit
	 * branch, or a poison branch -- is NOT a dependence; that is why this is a separate question
	 * from {@link #cacheable()} rather than a synonym for it. Only override to {@code false}
	 * when the mechanism's registers are genuinely write-only and never resolved back to tracked
	 * state, so an unknown outcome there reflects something else (an unresolved DATA value, for
	 * instance) rather than a missing state bit.
	 *
	 * @return whether this mechanism can consume the state flowing into a switch
	 */
	default boolean effectDependsOnPriorState() {
		return !cacheable();
	}

	/**
	 * The same question asked about ONE SITE rather than about the mechanism as a whole (bead
	 * grm-mej.2 §2d) -- and the one {@code BoardBankAnalyzer
	 * .annotateBankRequirementViolations} actually calls. The default defers to the
	 * strategy-wide {@link #effectDependsOnPriorState()} above, so every strategy that does not
	 * override this behaves exactly as it did before the overload existed.
	 * <p>
	 * <b>Why a site-level question exists at all.</b> The strategy-wide answer is the right
	 * granularity for a mechanism that consumes its prior value structurally -- a masked
	 * read-modify-write does it at every site by construction. It is the wrong granularity for a
	 * mechanism that consumes prior state only at the sites that happen to READ THE BANK BACK,
	 * which is what a bank mirror is: on a real cartridge those are a handful of sites among
	 * hundreds, and answering {@code true} for all of them turns "this site came out unknown"
	 * into a bank-known-on-entry claim at every site that came out unknown for any other reason
	 * whatsoever. {@link MemoryLatchBankSwitchStrategy} is the shipped case.
	 * <p>
	 * <b>{@code siteInState} is not optional and must not be stubbed with
	 * {@link MechanismState#unknown()}.</b> The sites this predicate exists to FIND are precisely those
	 * that wanted a state bit and did not get it, so an implementation that re-derives its effect
	 * to answer has to re-derive it under the state the real evaluation saw. It arrives in the
	 * mechanism's own field-local {@code [0, width)} coordinates, like every other in-state a
	 * strategy is handed.
	 *
	 * @param program     the program
	 * @param site        the recognized switch site; may be {@code null} if the listing no longer
	 *                    has an instruction there, in which case implementations must fall back
	 * @param siteInState the field-local tracked state flowing into {@code site}
	 * @return whether this site can consume the state flowing into it
	 */
	default boolean effectDependsOnPriorState(Program program, Instruction site,
			MechanismState siteInState) {
		return effectDependsOnPriorState();
	}

	/**
	 * A {@link StoredValueScanner.Hooks} for a scan that runs at a bank-switch helper's CALL
	 * SITE -- outside this mechanism's own instructions entirely -- resolving what the caller
	 * left in a register or memory cell (bead grm-mej.3 item 4). This is what
	 * {@code HelperArgumentRecovery} threads into its three caller-side
	 * {@code StoredValueScanner} entry points ({@code recoverCallArgument}'s register scan,
	 * {@code callerCellValue}'s memory-cell scan, and {@code callSiteRegisters}' A/X/Y env
	 * scan via {@code surviving}), replacing the historical {@code NO_HOOKS} constant that
	 * declined every mirror there because no strategy had a way to answer state-dependent
	 * questions at a site it does not itself recognize.
	 * <p>
	 * <b>Scope discipline: mirrors and mechanism-write detection only, never
	 * {@link StoredValueScanner.Hooks#resolveLoad}.</b> Answering {@code resolveLoad} at a
	 * caller-side site -- letting a bank-invariant ROM byte resolve there too -- would be safe
	 * in principle, but it is a SEPARATE, separately-measurable widening from mirror
	 * resolution and stays out of scope for this increment. The default below, and every
	 * override, must keep returning {@code null} from {@code resolveLoad}.
	 * <p>
	 * <b>{@code isMechanismWrite} is NOT optional to get right here, even though the default
	 * below answers {@code false} unconditionally.</b> A caller-side scan given this method's
	 * result is handed the REAL tracked in-state at the call, unlike the historical
	 * {@code NO_HOOKS} sites, which hardcoded {@link MechanismState#unknown()} and so never
	 * consulted it regardless of what {@code isMechanismWrite} said. The moment
	 * {@link StoredValueScanner.Hooks#resolveMirrorLoad} can answer from that real state, an
	 * {@code isMechanismWrite} that always answers {@code false} becomes a live soundness bug:
	 * a mirror load that executes BEFORE an intervening mechanism write would be answered with
	 * the state AFTER it -- a confidently wrong bank, which this engine treats as strictly
	 * worse than no bank at all. Any override that also answers
	 * {@link StoredValueScanner.Hooks#resolveMirrorLoad} from real state MUST make its
	 * {@code isMechanismWrite} here delegate to the same mechanism-write detector its direct-path
	 * hooks use ({@link MemoryLatchBankSwitchStrategy}'s {@code writesInRange}, via its own
	 * {@code hooks} field, is the worked example). {@link StoredValueScanner}'s existing
	 * withdraw-on-mechanism-write machinery (grm-4bgh.7) then does the rest with no further
	 * change: a mechanism write mid-scan withdraws the in-state from that point back, so a
	 * mirror load before it never sees the post-write state.
	 * <p>
	 * The default is behaviourally identical to the retired {@code NO_HOOKS} -- no mirror
	 * resolution, no ROM-byte resolution, {@code isMechanismWrite} always {@code false} -- so a
	 * strategy that does not override this method sees no change at all from a caller-side scan
	 * being converted to use it, regardless of what real in-state that scan is now handed.
	 *
	 * @return hooks for value scans that run at helper call sites
	 */
	default StoredValueScanner.Hooks callerSideHooks() {
		return StoredValueScanner.Hooks.INERT;
	}
}
