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

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;

import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;

import retromachines.banking.BankMirrors;
import retromachines.dataflow.BitField;
import retromachines.dataflow.CpuRegs;
import retromachines.flow.FlowEdges;
import retromachines.dataflow.HelperArgumentRecovery;
import retromachines.banking.MechanismState;
import retromachines.flow.MosOperands;
import retromachines.dataflow.PartialByte;
import retromachines.dataflow.PcodeShapes;
import retromachines.dataflow.RegisterEnv;
import retromachines.dataflow.StoredValueScanner;
/**
 * The {@code serial-shift} mechanism class (bead {@code grm-hsv.1}): MMC1's 5-write
 * bit-serial shift register (iNES mapper 1) -- any write to the register range with bit 7
 * set resets the shifter and forces {@code prg_mode} to fix-last; five consecutive writes
 * with bit 7 clear each contribute one low bit (LSB first), and the 5th write's ADDRESS
 * (bits 14:13 within the range, not a fixed constant -- games write non-canonical
 * addresses inside each register's 8K window) selects which physical register the
 * reassembled 5-bit value commits to.
 * <p>
 * <b>Ground truth, not nesdev-wiki idealization</b> (see the bead's survey of verified
 * mapper-1 disassemblies -- Zelda 1, Final Fantasy, Metroid): every surveyed commercial
 * game emits the commit sequence as a fully UNROLLED, straight-line
 * {@code STA/LSR A/STA/LSR A/STA/LSR A/STA/LSR A/STA} chain (5 stores, 4 shifts) -- never
 * the counted {@code STA/LSR/DEY/BNE} loop the wiki presents as canonical. This strategy's
 * primary recognizer is therefore a STATIC backward-and-forward walk over that unrolled
 * shape; the counted-loop idiom is a deliberately separate, SECONDARY recognizer
 * ({@link #matchCountedLoopBranch}) that shares nothing with the primary path except the
 * field-deposit helpers.
 * <p>
 * <b>Counted-loop idiom -- no engine hook needed.</b> The bead sketched an optional
 * {@code findIdioms(Program, Function)} engine hook for the loop form, on the theory that
 * a loop's commit belongs to its EXIT EDGE, which a per-write {@code computeSwitch} can't
 * express. Prototyping showed the hook is unnecessary: {@code BoardBankAnalyzer}'s
 * dataflow probes {@code computeSwitch} on EVERY instruction (not just mechanism writes),
 * so this strategy simply claims the loop's closing {@code BNE} as a switch site -- the
 * committed state then flows out of the branch's fall-through (the exit edge) exactly like
 * any other switch result, through the same {@code switchResults} fold, merge, annotation,
 * retargeting, and helper machinery, with ZERO engine changes (perfect containment). The
 * committed state also flows around the back edge into the final loop iteration, which is
 * harmless: the body's only effect is the suppressed STA (below), and by the last
 * iteration the hardware really has committed. The in-loop STA itself is recognized by
 * {@link #isCountedLoopBody} -- which DELEGATES to the same branch matcher, so the two
 * recognizers cannot disagree -- and echoes {@code inState} (no poison, no early commit);
 * an STA whose surrounding loop the branch matcher rejects falls through to the primary
 * chain walk and poisons, so a malformed loop can never be silently ignored.
 * <p>
 * Params:
 * <ul>
 * <li>{@code start}/{@code end} -- the register range ($8000-$FFFF on real MMC1).</li>
 * <li>{@code targets} -- a map from write-5's address bits 14:13 (0-3: Control/CHR0/CHR1/
 * PRG) to {@code {fields: [{name, shift, bits}, ...]}}: a MULTI-field deposit from the
 * ONE reassembled 5-bit commit value (e.g. target 0 splits into {@code mirroring} at
 * shift 0 width 2 and {@code prg_mode} at shift 2 width 2; target 3 is {@code prg_bank}
 * at shift 0 width 5). A target index with no {@code targets} entry (MMC1's CHR0/CHR1)
 * is recognized but deliberately left a no-op on every tracked field -- same no-poison
 * contract as {@link SelectDataBankSwitchStrategy}'s untracked-select case.</li>
 * <li>{@code reset} -- field name -> literal value deposited when a bit-7-set write is
 * seen (MMC1: {@code {prg_mode: 3}} -- mirroring and prg_bank are UNTOUCHED by a
 * reset, only prg_mode is forced to fix-last).</li>
 * </ul>
 * Field-local sub-offsets for every field name referenced above come from
 * {@code params._field_layout}, the same {@code sets:}-derived injection
 * {@link BankStrategyRegistry#configureStrategies} performs for every multi-field mechanism
 * (see {@link SelectDataBankSwitchStrategy}'s class javadoc).
 * <p>
 * <b>Chain-walk algorithm.</b> For a write {@code W} in range with a recognized store
 * register:
 * <ol>
 * <li>Resolve {@code W}'s stored byte via {@link StoredValueScanner} (mask 0xFF). Bit 7
 * UNKNOWN -> honest degrade: poison every field any target or the reset could touch (the
 * "partially-known must not silently assume reset" case -- never guess). One exception,
 * recognizer A2 ({@link #repeatRunUnknownBit7}, grm-hsv.7): a five-store repeated-value run
 * when a reset would change no tracked field, where all-reset and none-reset are both
 * modelled exactly.</li>
 * <li>Bit 7 known SET -> reset: only the {@code reset} deposits are applied; every other
 * field (including mirroring) passes {@code inState} through unchanged. Because this
 * check runs independently for every write the dataflow visits, four consecutive bit-7-set
 * writes (Zelda's/Metroid's belt-and-suspenders quad reset to all four register
 * addresses) are four independent resets, never mistaken for shift-chain links -- the
 * chain walk below only ever chains bit-7-CLEAR stores.</li>
 * <li>Bit 7 known clear, store register not {@code 'A'} (LSR only shifts A or memory, and
 * every surveyed game shifts A) -> not a recognized shift op -> poison.</li>
 * <li>Otherwise, statically walk BOTH directions from {@code W} through the same basic
 * block: backward while the immediately preceding pair is ({@code LSR A}, another
 * STA-to-range with the same register), forward while the immediately following pair is
 * the same shape -- each step requires an unbroken straight-line fall-through predecessor/
 * successor with no incoming control-flow edge from elsewhere (a branch into the middle of
 * what looks like a chain cannot be soundly attributed). This determines {@code W}'s
 * 1-based position and the chain's total length WITHOUT inspecting any value (purely
 * instruction shape) -- value inspection only happens per-instruction, independently, when
 * the dataflow engine visits each individual write's own bit 7. A total length other than
 * exactly 5 (an isolated write, or one a control-flow edge/other instruction breaks out of
 * a would-be chain) -> poison: it DID hit the mapper register, so conservatism wins.
 * Positions 1-4 of a valid 5-chain: {@code inState} echoed unchanged (no-change contract,
 * same as {@link SelectDataBankSwitchStrategy}'s CHR case) -- the actual commit is deferred
 * to position 5. Position 5: the target is decoded from {@code W}'s OWN address (bits
 * 14:13, not a fixed constant -- covers FF1's non-canonical $9FFF/$BFFF/$DFFF/$FFF9), and
 * the reassembled value comes from a SINGLE backward value-scan of the CHAIN START
 * instruction (the original pre-shift accumulator load): committed bit {@code i} equals
 * that pre-chain byte's bit {@code i}, because each store contributes its current bit 0
 * before the next LSR shifts the next bit into position. An unresolvable pre-chain value
 * degrades to unknown deposited into just that target's fields (the target itself is
 * still certain from the address) -- never a guess, and never poisons unrelated
 * targets.</li>
 * </ol>
 * <p>
 * <b>Strategy-match cache compatibility.</b> Per {@code BankDataflowEngine#runDataflow}'s
 * memoization invariant, a non-cacheable strategy's MATCH/no-match decision (is this
 * instruction this mechanism's write at all) must be an instruction-only predicate,
 * independent of {@code inState} -- only the resulting VALUE may vary. That holds here:
 * {@link #computeSwitch} returns non-null for exactly (a) every instruction that writes
 * anywhere in the configured range, unconditionally (reset, echo, commit, and poison are
 * all non-null results), and (b) the closing BNE of a counted loop the shape matcher
 * accepts; only which branch fires -- never whether a result exists --
 * depends on state-independent, purely-instruction-shape analysis (bit 7's resolution
 * itself never consults {@code inState} either, since this mechanism's
 * {@link StoredValueScanner.Hooks}
 * implementation below never resolves a load back to the tracked state -- MMC1's shift
 * register is write-only). {@link #cacheable()} nonetheless stays {@code false} (the
 * default): the RESULT for positions 1-4 and for poison both echo/modify {@code inState}
 * itself, so the value genuinely depends on it even though the match decision does not.
 * {@link #effectDependsOnPriorState()} asks a related but distinct question -- not whether
 * the result VARIES with {@code inState}, but whether an unknown result is EVIDENCE of a
 * missing state bit -- and is answered {@code false} here: echoing {@code inState}
 * unchanged is not a dependence, and nothing in this mechanism ever reads tracked state to
 * decide a value, so this class overrides that method explicitly rather than inheriting its
 * {@link #cacheable()}-derived default.
 */
public class SerialShiftBankSwitchStrategy extends AbstractRangeBankSwitchStrategy {
	/** Creates an unconfigured serial-shift strategy. */
	public SerialShiftBankSwitchStrategy() {
	}

	/** One field deposit out of the reassembled 5-bit commit value: bits
	 *  {@code [shift, shift+bits)} of that value land at {@code pos}. */
	private record TargetField(BitField pos, int shift, int bits) {
	}

	/** One field deposit applied unconditionally on a bit-7 reset. */
	private record ResetField(BitField pos, int value) {
	}

	/** The result of statically walking the unrolled STA/LSR chain containing one write. */
	private record ChainInfo(int index, int total, Instruction chainStart) {
	}


	private Map<Integer, List<TargetField>> targets;
	private List<ResetField> resetFields;
	private final Set<BitField> allPoisonFields = new LinkedHashSet<>();

	/** Returns the descriptor strategy identifier. */
	@Override
	public String strategyName() {
		return "serial-shift";
	}

	/** Configures serial-shift range, targets, and reset deposits. */
	@Override
	public void configure(Program program, JsonObject params, int stateMask) {
		configureRange(program, params);

		JsonObject fieldLayout =
			params.has("_field_layout") ? params.getAsJsonObject("_field_layout") : new JsonObject();

		targets = new java.util.HashMap<>();
		if (params.has("targets")) {
			for (Map.Entry<String, JsonElement> e : params.getAsJsonObject("targets").entrySet()) {
				int idx = Integer.parseInt(e.getKey());
				List<TargetField> fields = new ArrayList<>();
				for (JsonElement fe : e.getValue().getAsJsonObject().getAsJsonArray("fields")) {
					JsonObject fo = fe.getAsJsonObject();
					BitField pos = fieldPos(fieldLayout, fo.get("name").getAsString());
					int shift = fo.get("shift").getAsInt();
					int bits = fo.get("bits").getAsInt();
					fields.add(new TargetField(pos, shift, bits));
					allPoisonFields.add(pos);
				}
				targets.put(idx, fields);
			}
		}

		resetFields = new ArrayList<>();
		if (params.has("reset")) {
			for (Map.Entry<String, JsonElement> e : params.getAsJsonObject("reset").entrySet()) {
				BitField pos = fieldPos(fieldLayout, e.getKey());
				resetFields.add(new ResetField(pos, e.getValue().getAsInt()));
				allPoisonFields.add(pos);
			}
		}
	}

	private final StoredValueScanner.Hooks hooks = new StoredValueScanner.Hooks() {
		@Override
		public boolean isMechanismWrite(Instruction instr) {
			return registerOffsetWritten(instr) != null;
		}

		@Override
		public PartialByte resolveLoad(Instruction loadInstr, Address resolvedTarget,
				MechanismState inStateAtStore) {
			// MMC1's shift register is write-only -- nothing reads it back, at any
			// resolvedTarget.
			return null;
		}

		/*
		 * Answered from {@link #mirrors} by the same kind test
		 * {@code HelperArgumentRecovery.OracleHooks} uses (bead grm-rd6h): a DIRECT-site
		 * read-back of a write-through shadow or ROM-identifying offset is a live-bank mirror
		 * whether or not {@link #mirroredByte} would resolve its VALUE -- see
		 * {@code StoredValueScanner.Hooks#isLiveBankMirror}'s javadoc for why the kind query is
		 * deliberately answered independently of the value channel.
		 */
		@Override
		public boolean isLiveBankMirror(Address target) {
			return mirrors.isLiveBankMirror(target);
		}
	};

	/**
	 * {@link #hooks} plus mirror consumption for ONE target's field layout (grm-mej.2
	 * increment 3). The target has to be baked in because {@link StoredValueScanner.Hooks} is
	 * handed a load, not a destination, while the byte being reassembled means nothing until you
	 * know WHICH mapper register it is bound for -- so every scan site decodes its own target
	 * (which it already must, from the write's address) and asks with that.
	 * <p>
	 * {@code fields} may be {@code null} (an unconfigured target, i.e. CHR), in which case no
	 * mirror is consulted and this degrades to {@link #hooks} exactly.
	 */
	private StoredValueScanner.Hooks hooksFor(List<TargetField> fields) {
		if (fields == null || mirrors.isEmpty()) {
			return hooks;
		}
		return new StoredValueScanner.Hooks() {
			@Override
			public boolean isMechanismWrite(Instruction instr) {
				return hooks.isMechanismWrite(instr);
			}

			@Override
			public PartialByte resolveLoad(Instruction loadInstr, Address resolvedTarget,
					MechanismState inStateAtStore) {
				return hooks.resolveLoad(loadInstr, resolvedTarget, inStateAtStore);
			}

			@Override
			public PartialByte resolveMirrorLoad(Instruction loadInstr, Address resolvedTarget,
					MechanismState inStateAtStore) {
				return mirroredByte(resolvedTarget, inStateAtStore, fields);
			}

			@Override
			public boolean isLiveBankMirror(Address target) {
				return hooks.isLiveBankMirror(target);
			}
		};
	}

	/**
	 * The RAW PRE-CHAIN BYTE a load of {@code target} yields when {@code target} mirrors the live
	 * bank, or {@code null} when it mirrors nothing this strategy may answer from tracked state.
	 * The inverse of {@link #depositFields}, plus the one thing the inverse alone cannot give.
	 * <p>
	 * <b>ONLY {@link BankMirrors.Kind#ROM_IDENTIFYING} ANSWERS HERE, and the restriction is not
	 * the same one memory-latch applies.</b> There, {@link BankMirrors.Kind#WRITE_THROUGH} answers
	 * too, because a partial byte is enough: the extraction keeps the field bits and throws the
	 * rest away. Here it is worth nothing, and the reason is MMC1's own wire protocol -- bit 7 of
	 * a written byte is an out-of-band RESET signal, so {@link #computeSwitch} refuses to believe
	 * ANY of a byte whose bit 7 it cannot resolve and poisons every tracked field instead
	 * (see the {@code bit7Known} gate). A shadow reconstructed from tracked state knows the field
	 * bits and nothing else, so it would arrive at that gate with bit 7 still unknown, poison
	 * exactly as before, and -- because the poison lands on write 1 and the commit reads state at
	 * write 5 -- destroy the very state a later mirror read would have been answered from. Two
	 * symptoms, one cause; supplying bit 7 dissolves both.
	 * <p>
	 * {@code ROM_IDENTIFYING} supplies it and a shadow cannot. {@code BankMirrors
	 * .romIdentifyingOffsets} admitted the offset only after PROVING some {@link
	 * BankMirrors.IdentifyingEncoding} against the realized banks it covers (bead grm-km4f;
	 * ordinarily {@code byte == bank}, but not always -- see that type's javadoc), so the whole
	 * byte the encoding answers is determined by the bank number: every bit above the
	 * reconstructed field range is a PROVED zero, bit 7 among them, for any bank the encoding
	 * actually verified. That is why
	 * grm-mej.2's "serial-shift consumption is nearly free, its resolveLoad is orthogonal to a RAM
	 * shadow" premise holds only for the identifying half. Admitting {@code WRITE_THROUGH} would
	 * need a further ruling -- that a value currently live in these fields must have been
	 * committed, and a committed byte had bit 7 clear -- which is a real inference and is
	 * deliberately not made here.
	 * <p>
	 * <b>A single field at byte shift 0, or decline.</b> The identifying byte is a BANK NUMBER,
	 * right-justified. A target whose layout is anything else is not a register that takes a bank:
	 * MMC1's Control ({@code mirroring} at shift 0 plus {@code prg_mode} at shift 2) would happily
	 * accept a reconstruction and produce confident nonsense, because a bank number committed to
	 * Control is not a coherent program. This is the same refusal, for the same reason, that
	 * {@code MemoryLatchBankSwitchStrategy.mirroredByte} makes when its {@code shift != 0}.
	 */
	private PartialByte mirroredByte(Address target, MechanismState inState, List<TargetField> fields) {
		if (target == null || !mirrors.is(target, BankMirrors.Kind.ROM_IDENTIFYING)) {
			return null;
		}
		if (fields.size() != 1 || fields.get(0).shift() != 0) {
			return null; // not a "takes a bank number" register -- see above
		}
		BankMirrors.IdentifyingEncoding encoding = mirrors.identifyingEncoding(target);
		if (encoding == null) {
			return null; // defensive: a ROM_IDENTIFYING offset always carries one once derived
		}
		TargetField tf = fields.get(0);
		// Undo the BitField.deposit: lift the tracked field back down to bit 0 of the byte. Both
		// widths are applied -- the board field's and the byte field's -- because a descriptor may
		// legitimately declare a byte field wider than the state field behind it (MMC1's prg_bank
		// takes 5 bits on the wire for a 4-bit bank universe).
		int byteMask = ((1 << tf.bits()) - 1) & tf.pos().widthMask();
		int known = tf.pos().extract(inState.knownMask()) & byteMask;
		int bits = tf.pos().extract(inState.bits()) & byteMask;
		// The encoding's proved formula, not necessarily byte == bank -- see the class javadoc
		// above and BankMirrors.IdentifyingEncoding#byteFor for what "proved" refuses.
		return encoding.byteFor(known, bits, byteMask);
	}

	/** Computes the state effect of a serial-shift write or commit branch. */
	@Override
	public SwitchOutcome computeSwitchOutcome(Program program, Instruction instr,
			MechanismState inState) {
		// The recovery body classifies its own outcome: SwitchOutcome.of derives the
		// conservative stop reason from the recovered value, except at the three sites that
		// deposit nothing by design, which say so (NO_DEPOSIT, bead grm-pdd6).
		return computeSwitchOutcomeValue(program, instr, inState);
	}

	/**
	 * Classifies an unresolved serial-shift operation in a helper body.
	 * <p>
	 * Increment 3 (bead {@code grm-3ou} part 1): whether an unresolved value here is this
	 * helper's ARGUMENT. This strategy has TWO register scans, at opposite ends of a chain, and
	 * they fail for different reasons -- so this walks the same forks
	 * {@link #computeSwitchOutcomeValue}
	 * does rather than re-running one canonical scan.
	 * <ul>
	 * <li><b>The bit-7 gate</b>, at a write NOT preceded by {@code LSR A}. A caller-supplied bank
	 * in A is exactly the shape that lands here: write 1 of a helper's chain scans A, finds the
	 * argument, cannot know bit 7, and {@code poisonAll}s before the chain is ever walked. So on
	 * an MMC1 helper this gate, not the commit, is usually where the value is lost.</li>
	 * <li><b>The write-5 commit</b>, which scans the PRE-CHAIN accumulator load at
	 * {@code chain.chainStart()} -- a different instruction from the switch site, and the one to
	 * re-scan when the chain did survive to position 5.</li>
	 * </ul>
	 * Every OTHER poison branch answers {@code ANALYZER_LIMIT}, and each for a reason that is not
	 * a register scan at all: a read-modify-write store never scanned a register; {@code reg != 'A'}
	 * is a shape this mechanism does not model; a broken or short chain is a failed structural
	 * match. None of those can be resolved by knowing the caller, so none is honest.
	 */
	@Override
	public ValueStop classifyHelperBodyGap(Program program, Instruction switchSite,
			MechanismState inState, Address helperEntry) {
		GapScan gap = gapScan(program, switchSite);
		if (gap == null) {
			return ValueStop.ANALYZER_LIMIT;
		}
		return gapStop(program, gap, inState, RegisterEnv.entryStopOnly(helperEntry)) ==
			ValueStop.HELPER_ARGUMENT ? ValueStop.HELPER_ARGUMENT : ValueStop.ANALYZER_LIMIT;
	}

	/** {@link #classifyHelperBodyGap}'s scan along one arm, its stop uncollapsed (grm-dos9.14). */
	@Override
	public ValueStop classifyHelperBodyArm(Program program, Instruction switchSite,
			MechanismState inState, Address entry, Map<Address, Address> arms) {
		GapScan gap = gapScan(program, switchSite);
		if (gap == null) {
			return ValueStop.ANALYZER_LIMIT;
		}
		return gapStop(program, gap, inState, RegisterEnv.entryStopOnArms(entry, arms));
	}

	/** Where a helper-body gap's register scan starts, which register, and under which hooks. */
	private record GapScan(Instruction from, char reg, StoredValueScanner.Hooks hooks) {}

	/**
	 * The register scan behind an unresolved value here, or null when the gap is not a register
	 * scan at all (see {@link #classifyHelperBodyGap}'s javadoc for the two forks and why every
	 * other poison branch has none).
	 */
	private GapScan gapScan(Program program, Instruction switchSite) {
		Long offset = registerOffsetWritten(switchSite);
		if (offset == null) {
			// The counted-loop BNE: a structural commit, with no per-site register scan.
			return null;
		}
		Character reg = MosOperands.storeRegister(switchSite);
		if (reg == null || isCountedLoopBody(program, switchSite)) {
			return null;
		}

		if (!precededByLsrA(program, switchSite)) {
			return new GapScan(switchSite, reg, hooksFor(targets.get(targetIndex(offset))));
		}
		if (reg != 'A') {
			return null;
		}
		ChainInfo chain = analyzeChain(program, switchSite);
		if (chain == null || chain.total() != 5 || chain.index() < 5) {
			return null;
		}
		List<TargetField> fields = targets.get(targetIndex(offset));
		if (fields == null) {
			return null;
		}
		return new GapScan(chain.chainStart(), 'A', hooksFor(fields));
	}

	/**
	 * The stop of {@code gap}'s backward scan under {@code env}, an entry-stop env:
	 * {@code HELPER_ARGUMENT} iff it reaches the entry without finding a definition. The scanned
	 * VALUE is discarded, so this can only reclassify; see
	 * {@link BankSwitchStrategy#classifyHelperBodyGap} for why that makes the extra scan safe.
	 */
	private static ValueStop gapStop(Program program, GapScan gap, MechanismState inState,
			RegisterEnv env) {
		return StoredValueScanner.resolveStoredValueScan(program, gap.from(), gap.reg(), inState,
			PartialByte.BYTE_MASK, gap.hooks(), env).stop();
	}

	private SwitchOutcome computeSwitchOutcomeValue(Program program, Instruction instr,
			MechanismState inState) {
		Long offset = registerOffsetWritten(instr);
		if (offset == null) {
			// Not a mechanism write. The ONLY non-write instruction this strategy claims is
			// the closing BNE of a counted serial-shift loop (the SECONDARY recognizer --
			// see the "counted-loop idiom" section of the class javadoc): the commit state
			// attaches to the branch, so the loop's exit edge (and, harmlessly, its back
			// edge) carries the committed value. Match decision (matchCountedLoopBranch) is
			// instruction-shape-only, per the engine's strategy-match-cache invariant.
			CountedLoop loop = matchCountedLoopBranch(program, instr);
			if (loop == null) {
				return null;
			}
			MechanismState committed = commitCountedLoop(program, loop, inState);
			List<TargetField> loopFields = targets.get(targetIndex(loop.staOffset()));
			return loopFields == null ? SwitchOutcome.of(committed)
					: SwitchOutcome.deposit(committed, depositMask(loopFields));
		}

		Character reg = MosOperands.storeRegister(instr);
		if (reg == null) {
			// A read-modify-write store (INC/ASL/... to the range) isn't a plain byte commit
			// this scanner can attribute a value to; it DID hit the register. It poisons --
			// UNLESS it is the self-modifying reset idiom, which is exactly determinable.
			if (rmwResetsShifter(instr, offset)) {
				return SwitchOutcome.implicitDeposit(applyReset(inState));
			}
			return SwitchOutcome.of(poisonAll(inState));
		}

		// Counted-loop body suppression: the STA inside a recognized counted loop is
		// covered by the loop's own commit (attached to the BNE above); treating it as an
		// isolated unchained write would poison the very fields the loop is committing.
		// The check DELEGATES to matchCountedLoopBranch so the two recognizers can never
		// disagree: a loop the BNE matcher rejects (wrong trip count, join into the body,
		// unresolvable shape) leaves its STA to fall through to the chain walk below,
		// which poisons -- unsound silence is impossible. Must run before the bit-7
		// resolution: the loop-head STA is a branch target (the BNE's back edge), so the
		// backward value scan aborts at the join and would misreport bit 7 unknown.
		if (isCountedLoopBody(program, instr)) {
			return SwitchOutcome.noDeposit(inState);
		}

		// Structural shortcut, NOT a StoredValueScanner call: LSR unconditionally shifts a
		// 0 into bit 7, so any store whose immediately preceding instruction (straight-line,
		// no incoming control-flow edge) is "LSR A" has a bit 7 that is KNOWN CLEAR by
		// construction -- true regardless of whatever value was shifted in earlier, and
		// therefore true for every write 2-5 of a real chain. This matters because
		// StoredValueScanner deliberately does NOT model LSR bit-wise (its javadoc: shifts
		// leave the value wholly unknown from that point backward) -- calling it directly on
		// writes 2-5 would always report bit 7 unknown and poison every chain before the
		// chain walk ever ran. Only a write NOT immediately preceded by "LSR A" (a chain's
		// write 1, a reset, or an isolated write) needs the general backward value scan.
		boolean bit7Known;
		boolean bit7Set;
		PartialByte storedByte = null; // null when the LSR shortcut decided bit 7
		if (precededByLsrA(program, instr)) {
			bit7Known = true;
			bit7Set = false;
		}
		else {
			// The write's OWN address decodes the target, which is what lets a mirror read be
			// interpreted at all (grm-mej.2 increment 3) -- and it must be available HERE, not
			// only at the write-5 commit below, because this gate runs first and a poison here
			// wipes the state the commit would have read.
			storedByte = StoredValueScanner.resolveStoredValue(program, instr, reg,
				inState, PartialByte.BYTE_MASK, hooksFor(targets.get(targetIndex(offset))));
			bit7Known = storedByte.isKnown(7);
			bit7Set = bit7Known && storedByte.bit(7) != 0;
		}
		if (!bit7Known) {
			SwitchOutcome echoed = repeatRunUnknownBit7(program, instr, reg, offset, storedByte, inState);
			return echoed != null ? echoed : SwitchOutcome.of(poisonAll(inState));
		}
		if (bit7Set) {
			return SwitchOutcome.implicitDeposit(applyReset(inState));
		}

		// Repeated-value run (recognizer A1): five plain stores of one unshifted register. Only
		// reachable when bit 7 was resolved by the value scan above (storedByte != null), i.e.
		// the write is not preceded by LSR A.
		if (storedByte != null) {
			RepeatRun run = analyzeRepeatRun(program, instr, reg);
			if (run != null && run.fiveAligned()) {
				if (!run.commits()) {
					return SwitchOutcome.noDeposit(inState);
				}
				List<TargetField> runFields = targets.get(targetIndex(offset));
				if (runFields == null) {
					return SwitchOutcome.noDeposit(inState); // CHR: recognized, discarded
				}
				// Each store contributes the register's bit 0 and nothing shifts it, so all five
				// serial bits equal bit 0: the commit is 0x00 or 0x1F. Bit 0 unknown -> the five
				// low bits are unknown (bit 7 is known clear here).
				PartialByte committed = storedByte.isKnown(0)
						? PartialByte.of(0x1F, storedByte.bit(0) != 0 ? 0x1F : 0)
						: PartialByte.unknown();
				return SwitchOutcome.deposit(depositFields(inState, runFields, committed),
					depositMask(runFields));
			}
		}

		if (reg != 'A') {
			// LSR only shifts the accumulator (or memory, never modeled as the chain
			// register); every surveyed game's commit chain shifts A.
			return SwitchOutcome.of(poisonAll(inState));
		}

		ChainInfo chain = analyzeChain(program, instr);
		if (chain == null || chain.total() != 5) {
			return SwitchOutcome.of(poisonAll(inState));
		}
		if (chain.index() < 5) {
			// Writes 1-4 of a valid 5-chain: no-change echo: the actual commit happens
			// once the 5th write is examined. NO_DEPOSIT, not a failed recovery: no value
			// scan ran here at all (bead grm-pdd6).
			return SwitchOutcome.noDeposit(inState);
		}

		int targetIdx = targetIndex(offset);
		List<TargetField> fields = targets.get(targetIdx);
		if (fields == null) {
			// CHR0/CHR1 (or any un-configured target): recognized, deliberately discarded
			// -- see class javadoc's no-poison contract. Discarded is not un-recovered.
			return SwitchOutcome.noDeposit(inState);
		}

		PartialByte preChainByte = StoredValueScanner.resolveStoredValue(program, chain.chainStart(),
			reg, inState, PartialByte.BYTE_MASK, hooksFor(fields));
		// Judged on the target's own fields, not the echoed rest of the in-state (grm-dos9.10).
		return SwitchOutcome.deposit(depositFields(inState, fields, preChainByte),
			depositMask(fields));
	}

	/**
	 * Recognizer A2 (bead grm-hsv.7, owner ruling 2026-11-06): a write whose bit 7 is UNKNOWN
	 * inside a repeated-value run of five stores, or several fives back to back (recognizer
	 * A1's shape, see {@link RepeatRun}), when a reset would change
	 * no tracked field -- on MMC1, when {@code prg_mode} is already known to be 3.
	 * <p>
	 * Why that is sound. All five stores write the same unshifted register, so they share bit 7:
	 * either every one resets the shifter or none does. All-reset leaves the shifter empty and,
	 * by the precondition, every tracked field as it was. None-reset is A1's ordinary commit.
	 * Neither leaves a partial shifter behind, which is the hazard that keeps STA/LSR chains out
	 * of this rule (there write 1 alone carries an unknown bit 7, and a reset there would leave
	 * writes 2-5 at shifter position 4, so the next mapper write anywhere would commit).
	 * <p>
	 * Result: positions 1-4 echo {@code inState}; position 5 to an untracked target (CHR) echoes;
	 * position 5 to a tracked target deposits, into that target's fields only, the bits on which
	 * the two outcomes agree. {@code null} -- the caller poisons -- for anything else.
	 * <p>
	 * Instruction-shape match plus a per-state precondition: the match DECISION (non-null
	 * result) is unchanged by this, since the caller returns non-null either way.
	 */
	private SwitchOutcome repeatRunUnknownBit7(Program program, Instruction instr, char reg,
			long offset, PartialByte storedByte, MechanismState inState) {
		if (storedByte == null || !sameKnowledge(applyReset(inState), inState)) {
			return null;
		}
		RepeatRun run = analyzeRepeatRun(program, instr, reg);
		if (run == null || !run.fiveAligned()) {
			return null;
		}
		if (!run.commits()) {
			return SwitchOutcome.noDeposit(inState);
		}
		List<TargetField> runFields = targets.get(targetIndex(offset));
		if (runFields == null) {
			return SwitchOutcome.noDeposit(inState); // CHR: recognized, discarded
		}
		PartialByte committed = storedByte.isKnown(0)
				? PartialByte.of(0x1F, storedByte.bit(0) != 0 ? 0x1F : 0)
				: PartialByte.unknown();
		MechanismState noReset = depositFields(inState, runFields, committed);
		return SwitchOutcome.deposit(agreement(inState, noReset), depositMask(runFields));
	}

	/** Whether two states know the same bits with the same values. */
	private static boolean sameKnowledge(MechanismState a, MechanismState b) {
		return a.knownMask() == b.knownMask() &&
			(a.bits() & a.knownMask()) == (b.bits() & b.knownMask());
	}

	/** The bits both states know with equal values: the join of two possible outcomes. */
	private static MechanismState agreement(MechanismState a, MechanismState b) {
		int known = a.knownMask() & b.knownMask() & ~(a.bits() ^ b.bits());
		return new MechanismState(known, a.bits() & known);
	}

	/** The local bits a commit to a target with these fields deposits into. */
	private static int depositMask(List<TargetField> fields) {
		int mask = 0;
		for (TargetField tf : fields) {
			mask |= tf.pos().positionedMask();
		}
		return mask;
	}

	/**
	 * Returns whether the strategy's effect depends on prior state in general.
	 * <p>
	 * {@code false}: none of the four branches above decide a VALUE by consulting
	 * {@code inState}. The position-5 COMMIT comes from a backward value-scan of the
	 * pre-chain accumulator load ({@code chain.chainStart()}), never from tracked state; the
	 * bit-7-set RESET deposits fixed literals from {@code resetFields}; positions 1-4 and the
	 * bit-7-unknown POISON branch merely pass {@code inState} through unchanged. That last
	 * pair is exactly why {@link #cacheable()} stays {@code false} (see the class javadoc's
	 * "Strategy-match cache compatibility" paragraph) -- an echo makes the RESULT vary with
	 * {@code inState} without making it a genuine dependence, which is precisely the
	 * distinction this method exists to draw.
	 * <p>
	 * <b>The last clause of this javadoc used to be "and this strategy's {@link
	 * StoredValueScanner.Hooks} never resolves a load back to tracked state, so there is no
	 * mechanism by which an unknown outcome here could reflect a missing bank-state bit". That
	 * stopped being true in grm-mej.2 increment 3</b>, which lets a load of a bank-identifying ROM
	 * offset resolve from tracked state. A site that reads one and comes up empty DID need a state
	 * bit it did not have. So the strategy-wide answer stays {@code false} -- it is still right for
	 * every site that does not read a mirror, which on a real cartridge is nearly all of them --
	 * and the per-site overload below answers the sites where it is not.
	 */
	@Override
	public boolean effectDependsOnPriorState() {
		return false;
	}

	/**
	 * Returns whether this site actually consulted prior bank state.
	 * <p>
	 * The per-site question (grm-mej.2 §2d), answered by re-running this site's own value scan
	 * under an instrumented hook and reporting whether a MIRROR load was actually resolved.
	 * <p>
	 * Same shape and same reason as {@code MemoryLatchBankSwitchStrategy}'s override, but arrived
	 * at from the opposite direction. There the strategy-wide default flipped to {@code true} when
	 * {@code cacheable()} went {@code false}, and the override exists to stop it over-reporting.
	 * Here the strategy-wide answer is an explicit {@code false} that would now UNDER-report: a
	 * chain whose pre-chain byte came from an identifying read-back genuinely does depend on the
	 * bank being known on entry, and silently dropping that is how a real bank-requirement
	 * violation goes unreported.
	 * <p>
	 * Cheap by construction: the mirror set is empty on every board that has none, and the whole
	 * probe short-circuits there. Called once per site in the analyzer's phase 3, never inside the
	 * fixpoint.
	 */
	@Override
	public boolean effectDependsOnPriorState(Program program, Instruction site,
			MechanismState siteInState) {
		if (mirrors.isEmpty() || site == null) {
			return false;
		}
		Integer targetIdx = targetIndexOf(program, site);
		if (targetIdx == null) {
			return false;
		}
		List<TargetField> fields = targets.get(targetIdx);
		if (fields == null) {
			return false;
		}
		boolean[] consulted = new boolean[1];
		StoredValueScanner.Hooks probe = new StoredValueScanner.Hooks() {
			@Override
			public boolean isMechanismWrite(Instruction instr) {
				return hooks.isMechanismWrite(instr);
			}

			@Override
			public PartialByte resolveLoad(Instruction loadInstr, Address resolvedTarget,
					MechanismState inStateAtStore) {
				return hooks.resolveLoad(loadInstr, resolvedTarget, inStateAtStore);
			}

			@Override
			public PartialByte resolveMirrorLoad(Instruction loadInstr, Address resolvedTarget,
					MechanismState inStateAtStore) {
				PartialByte mirrored = mirroredByte(resolvedTarget, inStateAtStore, fields);
				if (mirrored != null) {
					consulted[0] = true;
				}
				return mirrored;
			}
		};
		Instruction scanFrom = scanOriginFor(program, site);
		if (scanFrom == null) {
			return false;
		}
		StoredValueScanner.resolveStoredValue(program, scanFrom, 'A', siteInState, PartialByte.BYTE_MASK, probe);
		return consulted[0];
	}

	/**
	 * Where this site's value scan starts: an unrolled chain's own pre-chain load position (the
	 * chain start, so a write-5 commit is probed at the instruction whose value it actually
	 * reassembles, not at write 5 itself), or a counted loop's counter init. {@code null} when
	 * {@code site} is neither shape.
	 */
	private Instruction scanOriginFor(Program program, Instruction site) {
		if (registerOffsetWritten(site) != null) {
			ChainInfo chain = analyzeChain(program, site);
			return chain == null ? site : chain.chainStart();
		}
		CountedLoop loop = matchCountedLoopBranch(program, site);
		return loop == null ? null : loop.counterInit();
	}

	/*
	 * Converts a helper call site's recovered argument byte into this mechanism's
	 * field-local deposit: serial-shift is the one shipped mechanism whose single switch
	 * instruction shape (the unrolled chain's write-5 STA, or a counted loop's closing BNE)
	 * can commit to different DISJOINT target field lists depending on the site's OWN
	 * address -- so unlike the interface default (which owns and deposits across the WHOLE
	 * field-local width, correct only for a single-field mechanism), this decodes
	 * {@code switchSite}'s target exactly as {@link #computeSwitch}/{@link #commitCountedLoop}
	 * do and returns an {@code ownedMask} covering ONLY that target's own fields: a helper
	 * call through the PRG target must not claim ownership of (and thereby wipe)
	 * {@code mirroring}/{@code prg_mode}'s already-known bits, which it never touches --
	 * there is no in-state to echo at a helper call site the way a direct dataflow switch
	 * has, so "don't own it" (leave the caller's fold alone) is the only honest way to avoid
	 * poisoning sibling fields. A target with no configured fields (CHR) owns nothing at all
	 * ({@code ownedMask = 0}) -- the same no-poison-by-omission contract as
	 * {@link #computeSwitch}'s CHR echo, expressed as "touches nothing" instead of "echoes
	 * inState" since there is no inState to echo here.
	 * <p>
	 * {@code inState} (the caller's field-local mechanism state at the call site, per the
	 * interface javadoc) is deliberately IGNORED here: serial-shift's routing is decided
	 * entirely by {@code switchSite}'s own address (which physical register write-5/the
	 * loop's closing BNE targets), never by tracked state -- unlike
	 * {@link SelectDataBankSwitchStrategy}, which has no address-based routing signal and
	 * must consult {@code inState}'s tracked select value instead.
	 */
	/**
	 * The argument byte bits {@link #depositHelperArgument} reads (bead grm-hp9s): the union of
	 * the committed target register's fields, each {@code bits} wide at its own {@code shift}
	 * (MMC1 PRG: {@code 0x1F}). A site this strategy does not recognize, or a CHR target that
	 * deposits nothing, keeps the default rather than a zero mask -- zero is the scanner's
	 * {@code CLASSIFY_ONLY} mode, a different question.
	 */
	@Override
	public int argumentByteMask(Program program, Instruction switchSite, int stateMask) {
		Integer targetIdx = switchSite == null ? null : targetIndexOf(program, switchSite);
		List<TargetField> fields = targetIdx == null ? null : targets.get(targetIdx);
		int consumed = 0;
		if (fields != null) {
			for (TargetField tf : fields) {
				consumed |= ((1 << tf.bits()) - 1) << tf.shift();
			}
		}
		return consumed == 0 ? BankSwitchStrategy.defaultArgumentByteMask(stateMask)
				: consumed & PartialByte.BYTE_MASK;
	}

	/** Recovers a helper argument for a serial-shift operation. */
	@Override
	public HelperDeposit depositHelperArgument(Program program, Instruction switchSite,
			PartialByte argValue, MechanismState inState, int stateMask) {
		Integer targetIdx = targetIndexOf(program, switchSite);
		if (targetIdx == null) {
			// switchSite isn't a shape this strategy itself recognizes as a commit -- can't
			// happen for a genuine HelperModel.switchSite (it was recorded because THIS
			// strategy matched it), but stay conservative: own nothing rather than guess.
			return new HelperDeposit(0, new MechanismState(0, 0));
		}
		List<TargetField> fields = targets.get(targetIdx);
		if (fields == null) {
			// CHR target: owns nothing -- see method javadoc.
			return new HelperDeposit(0, new MechanismState(0, 0));
		}
		int owned = 0;
		for (TargetField tf : fields) {
			owned |= tf.pos().positionedMask();
		}
		return new HelperDeposit(owned, depositFields(new MechanismState(0, 0), fields, argValue));
	}

	/** The reassembled commit value's target register index (write-5's/the loop STA's
	 *  address bits 14:13 -- Control/CHR0/CHR1/PRG). */
	private static int targetIndex(long offset) {
		return (int) ((offset >>> 13) & 0x3);
	}

	/** {@code targetIndex}, but starting from a switch-site INSTRUCTION rather than a known
	 *  write offset: recognizes either shape this strategy claims as a switch site (an
	 *  in-range write -- any position of a chain, though only write-5's address is
	 *  meaningful when several share one target as they do on every shipped chain -- or a
	 *  counted loop's closing BNE), or {@code null} if {@code instr} is neither. */
	private Integer targetIndexOf(Program program, Instruction instr) {
		Long offset = registerOffsetWritten(instr);
		if (offset != null) {
			return targetIndex(offset);
		}
		CountedLoop loop = matchCountedLoopBranch(program, instr);
		return loop == null ? null : targetIndex(loop.staOffset());
	}

	/** Deposits each of {@code fields}' bits (sliced out of {@code byteValue} at its own
	 *  {@code shift}/{@code bits}) into {@code base} at the field's own position -- the
	 *  shared core of a chain commit, a counted-loop commit, and a helper call-site
	 *  deposit; only what {@code base} is (the current in-state, or "nothing known" when
	 *  there is none) differs between callers. */
	private static MechanismState depositFields(MechanismState base, List<TargetField> fields,
			PartialByte byteValue) {
		MechanismState result = base;
		for (TargetField tf : fields) {
			MechanismState fieldValue = extractByteField(byteValue, tf.bits(), tf.shift());
			result = tf.pos().deposit(result, fieldValue);
		}
		return result;
	}

	/**
	 * Whether a read-modify-write into the register range is certainly the self-modifying
	 * shifter-reset idiom (bead grm-4kc). False means "not derivable", and the caller keeps
	 * poisoning -- this only ever converts a poison into a reset, never the reverse.
	 * <p>
	 * <b>The idiom.</b> Bionic Commando's RESET is {@code $FFE1: EE E1 FF  INC $FFE1} -- an
	 * {@code INC} whose operand is its OWN opcode byte. Any write to {@code $8000-$FFFF}
	 * with bit 7 set resets the shifter and forces {@code prg_mode = 3}, and {@code $EE} has
	 * bit 7 set, so this is the most determinable write in the program -- yet
	 * {@link MosOperands#storeRegister} knows only {@code STA}/{@code STX}/{@code STY}
	 * and the whole mechanism was being poisoned at the program's reset vector, which is the
	 * seed every later inference hangs off.
	 * <p>
	 * <b>Why the byte is knowable without any memory-map reasoning.</b> The instruction reads
	 * the address it occupies, so the byte it reads is the byte the CPU just fetched as this
	 * instruction's own opcode. That holds whichever bank is mapped -- invariance comes from
	 * self-reference, not from the block being fixed. It is worth being explicit that the
	 * obvious alternative does NOT work here:
	 * {@link MemoryLatchBankSwitchStrategy}-style "read a bank-invariant ROM byte" refuses any
	 * address an overlay shadows, and {@code nes-mmc1.map} emits 32K-mode overlays
	 * ({@code W8000_M0_B*}) spanning {@code $8000-$FFFF}, so on an MMC1 board it can only ever
	 * answer no.
	 * <p>
	 * <b>The same-bank tier (grm-dos9.8).</b> Self-reference is the narrow case of a wider fact:
	 * every MMC1 PRG window is 16K or 32K and 16K-aligned, so in EVERY mode an address in the same
	 * 16K-aligned region as the executing instruction is mapped from the same bank as the
	 * instruction's own bytes. The byte is then read from the instruction's own address space
	 * (base or overlay -- whichever bank the listing has it in). Dr. Mario's RESET is the case:
	 * {@code ff16: INC $FF00}, and {@code $FF00} holds {@code $D8} (RESET's own {@code CLD}), so
	 * the dummy write has bit 7 set. A target in another region is still "not derivable".
	 * <p>
	 * <b>A 6502 RMW puts TWO writes on the bus</b> -- the unmodified byte, then the modified
	 * one on the next cycle. {@code INC $FFE1} presents {@code $EE}, then {@code $EF}. Per the
	 * nesdev wiki the MMC1's response to that is asymmetric, and the asymmetry is what decides
	 * this method's rule:
	 * <blockquote>
	 * When the serial port is written to on consecutive cycles, it ignores every write after
	 * the first. In practice, this only happens when the CPU executes read-modify-write
	 * instructions, which first write the original value before writing the modified one on
	 * the next cycle. <b>This restriction only applies to the data being written on bit 0; the
	 * bit 7 reset is never ignored.</b> Bill &amp; Ted's Excellent Adventure does a reset by
	 * using INC on a ROM location containing {@code $FF} and requires that the {@code $00}
	 * write on the next cycle is ignored. Shinsenden, however, uses illegal instruction
	 * {@code $7F} (RRA abs,X) to set bit 7 on the second write and will crash [...] if this
	 * reset is ignored.
	 * </blockquote>
	 * So the test is an <b>OR, not an AND</b>: bit 7 set in EITHER write is a reset. Each half
	 * has a game behind it -- Bill &amp; Ted ({@code $FF -> $00}, set then clear) proves an AND
	 * would decline a real reset; Shinsenden (clear then set) proves the second write counts.
	 * <p>
	 * <b>Two tiers, and the first needs no mnemonic table.</b> The first write is always the
	 * unmodified byte, so bit 7 of that byte means "reset" whatever the instruction is --
	 * which is why {@code ASL}/{@code LSR}/{@code ROL}/{@code ROR}, and even an illegal RMW
	 * opcode this sleigh may not decode, are handled correctly without being enumerated. Only
	 * the clear-then-set direction needs to know the operation, and only {@code INC}/
	 * {@code DEC} are modeled there: {@code LSR} can never set bit 7 (so returning false is
	 * exhaustive, not a gap), {@code ASL}/{@code ROL} would be bit 6 of the byte but no
	 * surveyed game spells the reset that way, and {@code ROR}/{@code RRA} put the CARRY in
	 * bit 7, which is genuinely underivable here. An unmodeled spelling falls through to
	 * {@code poisonAll}, which raises a WARNING bookmark at the instruction -- so it surfaces
	 * as a diagnosable warning rather than as silence.
	 */
	private boolean rmwResetsShifter(Instruction instr, long offset) {
		Integer read = rmwOriginalByte(instr, offset);
		if (read == null) {
			return false;
		}
		int original = read;
		if ((original & 0x80) != 0) {
			return true; // tier A: the first write is the unmodified byte, op-independent
		}
		Integer step = PcodeShapes.rmwIncrement(instr);
		int modified;
		if (step != null && step == 1) {
			modified = (original + 1) & 0xFF;
		}
		else if (step != null && step == -1) {
			modified = (original - 1) & 0xFF;
		}
		else {
			return false;
		}
		return (modified & 0x80) != 0; // tier B: the second write sets bit 7
	}

	/** Every MMC1 PRG window is a multiple of this size and aligned to it. */
	private static final long PRG_WINDOW_GRANULE = 0x4000;

	/**
	 * The byte an RMW at {@code instr} reads from {@code offset}, when the bank it comes from is
	 * provably the instruction's own: the instruction's own bytes (grm-4kc), or anywhere in the
	 * same 16K-aligned region (grm-dos9.8). Comparing raw offsets is right even across spaces --
	 * writesInRange already pinned the target to the base space, and an overlay shares the base
	 * offset, which is the point: the instruction may well be executing out of one. Null when
	 * the bank is not provable or the byte is not initialized.
	 */
	private static Integer rmwOriginalByte(Instruction instr, long offset) {
		long at = instr.getMinAddress().getOffset();
		long idx = offset - at;
		try {
			if (idx >= 0 && idx < instr.getLength()) {
				return instr.getByte((int) idx) & 0xFF;
			}
			if (offset / PRG_WINDOW_GRANULE != at / PRG_WINDOW_GRANULE) {
				return null;
			}
			Address target = instr.getMinAddress().getNewAddress(offset);
			return instr.getProgram().getMemory().getByte(target) & 0xFF;
		}
		catch (Exception e) {
			return null; // uninitialized, or no such address in this space
		}
	}

	/**
	 * Computes a caller-independent helper deposit when the chain permits one.
	 * <p>
	 * The caller-independent half of {@code grm-5l14}: a self-modifying RMW reset write has no
	 * argument register ({@link MosOperands#storeRegister} never recognizes an
	 * {@code INC}/{@code DEC} as a store), which -- before this override existed -- sent every
	 * call reaching such a site through {@link HelperArgumentRecovery#recoverCallArgument}'s
	 * {@code argReg == null} degrade and poisoned the whole mechanism at the call site, exactly
	 * as if the value were genuinely unrecoverable. It is not: {@link #rmwResetsShifter}
	 * already proves the reset is determinable from the instruction's own bytes alone, with no
	 * dependence on any caller-supplied value, at the DIRECT-dataflow site
	 * ({@link #computeSwitchOutcomeValue}) -- this method gives call-site recovery the same
	 * answer instead of asking it to re-derive determinism it cannot see (a call site only ever
	 * gets a switch-site {@link Instruction} and this mechanism's descriptor, and
	 * {@code rmwResetsShifter} needs exactly those, so no extra plumbing is needed).
	 * <p>
	 * Megaman's and megaman2's {@code RESET} vectors ({@code SEI / INC $FFE1 / JMP ...}) are the
	 * motivating case (grm-5l14, grm-78b): {@code RESET} is discovered as a one-site helper whose
	 * only site is this self-modifying {@code INC}, other code reaches it as a call target
	 * (belt-and-suspenders re-resets from elsewhere in each ROM), and every one of those calls
	 * used to warn "bank argument could not be recovered" -- 8 of bead {@code grm-nqxt}'s 98
	 * argument-recovery sites, none of them a real gap.
	 * <p>
	 * Deposits ONLY {@code resetFields} (MMC1: {@code prg_mode}), exactly like
	 * {@link #applyReset} -- {@code mirroring}/{@code prg_bank} are untouched by a hardware
	 * reset and this call site must not claim ownership of them (own-nothing, not
	 * echo-inState, since there is no caller in-state to echo at a helper call site -- see
	 * {@link BankSwitchStrategy.HelperDeposit}'s javadoc). Returns {@code null} -- not this
	 * shape, or an RMW this strategy cannot resolve -- for every other write, which leaves the
	 * caller on the historical degrade path unchanged.
	 */
	@Override
	public BankSwitchStrategy.HelperDeposit callerIndependentDeposit(Program program,
			Instruction switchSite) {
		Long offset = registerOffsetWritten(switchSite);
		if (offset == null || MosOperands.storeRegister(switchSite) != null) {
			return null; // not a mechanism write, or an ordinary STA/STX/STY -- has a real argument
		}
		if (!rmwResetsShifter(switchSite, offset)) {
			return null; // an unresolved RMW -- stays a poison, not a guess
		}
		int owned = 0;
		MechanismState value = new MechanismState(0, 0);
		for (ResetField rf : resetFields) {
			owned |= rf.pos().positionedMask();
			int widthMask = rf.pos().widthMask();
			value = rf.pos().deposit(value, MechanismState.fullyKnown(widthMask, rf.value()));
		}
		return new BankSwitchStrategy.HelperDeposit(owned, value);
	}

	private MechanismState applyReset(MechanismState inState) {
		MechanismState result = inState;
		for (ResetField rf : resetFields) {
			int widthMask = rf.pos().widthMask();
			result = rf.pos().deposit(result, MechanismState.fullyKnown(widthMask, rf.value()));
		}
		return result;
	}

	private MechanismState poisonAll(MechanismState inState) {
		MechanismState result = inState;
		for (BitField fp : allPoisonFields) {
			result = fp.forget(result);
		}
		return result;
	}

	// ------------------------------------------------------------------
	// Counted-loop idiom (SECONDARY recognizer -- see class javadoc)
	// ------------------------------------------------------------------

	/** Most inert instructions allowed between a counted loop's counter init and its head. */
	private static final int MAX_INTERVENING = 3;

	/**
	 * Whether {@code instr} may sit between a counted loop's counter init and its head without
	 * disturbing the loop: it falls through, writes no register (A/X/Y/S) and no memory in the
	 * register range. Whitelist: flag set/clear, NOP, and INC/DEC of one plain absolute or
	 * zero-page byte outside the range (the loop body reads no memory, so which byte is
	 * irrelevant; the N/Z it sets are redefined by the DEX before the BNE).
	 */
	private boolean isInertFiller(Instruction instr) {
		if (!instr.getFlowType().isFallthrough() || PcodeShapes.hasFlowOp(instr) ||
			MosOperands.touchesStack(instr) || PcodeShapes.hasComputedStore(instr) ||
			registerOffsetWritten(instr) != null) {
			return false;
		}
		CpuRegs regs = CpuRegs.of(instr.getProgram().getLanguage());
		for (Register r : new Register[] { regs.acc(), regs.x(), regs.y() }) {
			if (PcodeShapes.writesRegister(instr, r)) {
				return false;
			}
		}
		for (Address w : PcodeShapes.memoryWrites(instr)) {
			if (inRange(w)) {
				return false;
			}
		}
		return true;
	}

	/** A matched counted serial-shift loop: {@code head} is the in-loop STA (also the
	 *  BNE's target), {@code counterInit} the {@code LDX/LDY #5} immediately before it
	 *  (the anchor for the pre-loop A-value scan), {@code staOffset} the STA's target
	 *  address (target register = its bits 14:13). */
	private record CountedLoop(Instruction head, Instruction counterInit, long staOffset) {
	}

	/**
	 * Matches the counted serial-shift loop's closing branch -- the NESdev-wiki-canonical
	 * (though never commercially surveyed) form:
	 * <pre>
	 *   LDA #value        ; or any A provenance further back (one backward scan)
	 *   LDY #5            ; or LDX #5 -- must match the loop's own DEC register
	 * loop:
	 *   STA <range>       ; the ONLY mechanism write in the body
	 *   LSR A
	 *   DEY               ; or DEX
	 *   BNE loop          ; <- the instruction this matcher accepts
	 * </pre>
	 * Guards: the four body instructions must be exactly this shape and order (each
	 * linked by fall-through); no control-flow edge may enter the body anywhere except
	 * the BNE's own back edge into the head; the counter init must immediately precede
	 * the head, target the same register the body decrements, and load exactly 5 (the
	 * trip count that makes the shift register commit precisely on the last iteration --
	 * any other count either under-fills the shifter or spills into a second sequence,
	 * neither of which this recognizer can attribute). The trip-count-4-with-pre-loop-STA
	 * variant the bead mentions is NOT recognized (the pre-loop STA would be poisoned by
	 * the primary path as an isolated write) -- acceptable for a secondary recognizer of
	 * an idiom no surveyed commercial game uses; extend if a real title ever needs it.
	 * Everything checked here is instruction shape only -- no value inspection -- which
	 * is what keeps the match/no-match decision compatible with the engine's per-address
	 * strategy-match cache.
	 */
	private CountedLoop matchCountedLoopBranch(Program program, Instruction instr) {
		if (!MosOperands.isBne(instr)) {
			return null;
		}
		Address[] flows = instr.getFlows();
		if (flows.length != 1) {
			return null;
		}
		Listing listing = program.getListing();
		Instruction head = listing.getInstructionAt(flows[0]);
		if (head == null || !isChainStore(head)) {
			return null;
		}
		Long staOffset = registerOffsetWritten(head);
		Instruction lsr = FlowEdges.nextFallThrough(listing, head);
		if (lsr == null || !isLsrAccumulator(lsr)) {
			return null;
		}
		Instruction dec = FlowEdges.nextFallThrough(listing, lsr);
		if (dec == null) {
			return null;
		}
		char counterReg = MosOperands.incrementsBy(dec, 'X', -1) ? 'X'
			: MosOperands.incrementsBy(dec, 'Y', -1) ? 'Y' : 0; // DEX | DEY
		if (counterReg == 0) {
			return null;
		}
		Instruction bne = FlowEdges.nextFallThrough(listing, dec);
		if (bne == null || !bne.getMinAddress().equals(instr.getMinAddress())) {
			return null;
		}

		// No stray control flow into the body: the head's only incoming flow ref must be
		// this BNE's back edge, and nothing may branch into the middle instructions.
		// The loop head's one permitted extra entry is the loop's own back edge (instr); any other
		// flow reference into it is a join. (Formerly spelled !onlyFlowRefFrom(head, instr).)
		if (FlowEdges.isControlFlowJoin(program, head, instr) ||
			FlowEdges.isControlFlowJoin(program, lsr, head) ||
			FlowEdges.isControlFlowJoin(program, dec, lsr) ||
			FlowEdges.isControlFlowJoin(program, instr, dec)) {
			return null;
		}


		// The counter init may sit up to MAX_INTERVENING inert straight-line instructions before the
		// head (grm-hsv.6: ultimaav f355 has INC $FD between LDX #5 and the loop). Only instructions
		// that touch neither A, X, Y nor any register-range memory are skipped (isInertFiller).
		Instruction counterInit = null;
		Instruction next = head;
		for (int skipped = 0; skipped <= MAX_INTERVENING; skipped++) {
			Instruction prev = listing.getInstructionBefore(next.getMinAddress());
			if (prev == null || !FlowEdges.fallsInto(prev, next) ||
				(skipped > 0 && FlowEdges.isControlFlowJoin(program, next, prev))) {
				return null;
			}
			if (MosOperands.loadsInto(prev, counterReg)) {
				counterInit = prev;
				break;
			}
			if (!isInertFiller(prev)) {
				return null;
			}
			next = prev;
		}
		if (counterInit == null || !MosOperands.isImmediate(counterInit)) {
			return null;
		}
		Integer tripCount = MosOperands.immediateOperandValue(counterInit);
		if (tripCount == null || tripCount != 5) {
			return null;
		}
		return new CountedLoop(head, counterInit, staOffset);
	}

	/**
	 * The counted loop's commit, attached to its closing BNE: reassembles the 5-bit value
	 * from ONE backward scan of the pre-loop A value (anchored at the counter init, i.e.
	 * scanning the straight-line code before the loop -- the head itself is a branch
	 * target, so scanning from it would abort at its own back-edge join). Same LSB-first
	 * semantics as the unrolled chain: each iteration stores bit 0 then shifts, so the
	 * committed value is the seed's low 5 bits. A seed whose bit 7 is not known-clear
	 * poisons instead of committing -- with bit 7 possibly set, iteration 1 would have
	 * been a hardware RESET (and the remaining four writes an uncommitted partial
	 * sequence), so nothing about the loop's effect can be trusted.
	 */
	private MechanismState commitCountedLoop(Program program, CountedLoop loop, MechanismState inState) {
		// Target decoded BEFORE the seed scan (grm-mej.2 increment 3): a mirror read inside that
		// scan can only be interpreted against the register the loop is committing to, and the
		// bit-7 gate below is exactly what a mirror answer exists to get past.
		int targetIdx = targetIndex(loop.staOffset());
		List<TargetField> fields = targets.get(targetIdx);

		PartialByte seed = StoredValueScanner.resolveStoredValue(program, loop.counterInit(), 'A',
			inState, PartialByte.BYTE_MASK, hooksFor(fields));
		boolean bit7KnownClear = seed.isKnown(7) && seed.bit(7) == 0;
		if (!bit7KnownClear) {
			return poisonAll(inState);
		}

		if (fields == null) {
			// CHR target: recognized, deliberately discarded -- same no-poison contract
			// as the unrolled path.
			return inState;
		}
		return depositFields(inState, fields, seed);
	}

	/** Whether {@code staInstr} is the body store of a counted loop the branch matcher
	 *  accepts -- found by locating the BNE three instructions ahead and DELEGATING to
	 *  {@link #matchCountedLoopBranch}, so suppression and commit can never disagree. */
	private boolean isCountedLoopBody(Program program, Instruction staInstr) {
		Listing listing = program.getListing();
		Instruction lsr = FlowEdges.nextFallThrough(listing, staInstr);
		if (lsr == null || !isLsrAccumulator(lsr)) {
			return false;
		}
		Instruction dec = FlowEdges.nextFallThrough(listing, lsr);
		if (dec == null) {
			return false;
		}
		Instruction bne = FlowEdges.nextFallThrough(listing, dec);
		if (bne == null) {
			return false;
		}
		CountedLoop loop = matchCountedLoopBranch(program, bne);
		return loop != null && loop.head().getMinAddress().equals(staInstr.getMinAddress());
	}

	// ------------------------------------------------------------------
	// Static unrolled-chain walk
	// ------------------------------------------------------------------

	/**
	 * Determines {@code sta}'s 1-based position and total length within the maximal
	 * alternating {@code STA-to-range/LSR A} chain containing it, walking backward and
	 * forward from {@code sta} through its basic block (see class javadoc's algorithm
	 * section). Purely a static instruction-shape walk -- no value inspection.
	 */
	private ChainInfo analyzeChain(Program program, Instruction sta) {
		Listing listing = program.getListing();

		int backCount = 0;
		Instruction chainStart = sta;
		Instruction cur = sta;
		while (true) {
			Instruction prevLsr = listing.getInstructionBefore(cur.getMinAddress());
			if (prevLsr == null || !FlowEdges.fallsInto(prevLsr, cur) ||
				FlowEdges.isControlFlowJoin(program, cur, prevLsr) || !isLsrAccumulator(prevLsr)) {
				break;
			}
			Instruction prevSta = listing.getInstructionBefore(prevLsr.getMinAddress());
			if (prevSta == null || !FlowEdges.fallsInto(prevSta, prevLsr) ||
				FlowEdges.isControlFlowJoin(program, prevLsr, prevSta) || !isChainStore(prevSta)) {
				break;
			}
			backCount++;
			chainStart = prevSta;
			cur = prevSta;
		}

		int forwardCount = 0;
		cur = sta;
		while (true) {
			Address ft1 = cur.getFallThrough();
			if (ft1 == null) {
				break;
			}
			Instruction nextLsr = listing.getInstructionAt(ft1);
			if (nextLsr == null || !isLsrAccumulator(nextLsr) ||
				FlowEdges.isControlFlowJoin(program, nextLsr, cur)) {
				break;
			}
			Address ft2 = nextLsr.getFallThrough();
			if (ft2 == null) {
				break;
			}
			Instruction nextSta = listing.getInstructionAt(ft2);
			if (nextSta == null || !isChainStore(nextSta) ||
				FlowEdges.isControlFlowJoin(program, nextSta, nextLsr)) {
				break;
			}
			forwardCount++;
			cur = nextSta;
		}

		return new ChainInfo(backCount + 1, backCount + 1 + forwardCount, chainStart);
	}

	/**
	 * A maximal run of adjacent plain stores of one register to the range (recognizer A1).
	 * <p>
	 * A run may be several back-to-back five-write commits (ff1 fe5b-fe76: five stores to
	 * {@code $BFFF}, then five to {@code $DFFF}, all of one A), so the run is cut into fives
	 * from its start and every fifth store commits to its OWN address's target.
	 */
	private record RepeatRun(int index, int total) {
		/** Whether the run is a whole number of five-write commits. */
		boolean fiveAligned() {
			return total > 0 && total % 5 == 0;
		}

		/** Whether this store is the fifth of its group, so it commits. */
		boolean commits() {
			return index % 5 == 0;
		}
	}

	/**
	 * Recognizer A1: the position and length of the maximal run of directly adjacent stores of
	 * {@code reg} to the register range containing {@code sta}, with no instruction between
	 * them (so nothing shifts or rewrites {@code reg}) and no control-flow join into any store
	 * after the first. A run whose first store is preceded by, or whose last store is followed
	 * by, {@code LSR A} belongs to the shift-chain shape and is declined. Instruction shape
	 * only, like the chain walk.
	 */
	private RepeatRun analyzeRepeatRun(Program program, Instruction sta, char reg) {
		Listing listing = program.getListing();
		int back = 0;
		Instruction cur = sta;
		while (true) {
			Instruction prev = listing.getInstructionBefore(cur.getMinAddress());
			if (prev == null || !FlowEdges.fallsInto(prev, cur) ||
				FlowEdges.isControlFlowJoin(program, cur, prev) || !isRepeatStore(prev, reg)) {
				break;
			}
			back++;
			cur = prev;
		}
		Instruction before = listing.getInstructionBefore(cur.getMinAddress());
		if (reg == 'A' && before != null && FlowEdges.fallsInto(before, cur) &&
			isLsrAccumulator(before)) {
			return null;
		}
		int forward = 0;
		cur = sta;
		while (true) {
			Address ft = cur.getFallThrough();
			Instruction next = ft == null ? null : listing.getInstructionAt(ft);
			if (next == null || !isRepeatStore(next, reg) ||
				FlowEdges.isControlFlowJoin(program, next, cur)) {
				if (reg == 'A' && next != null && isLsrAccumulator(next)) {
					return null;
				}
				break;
			}
			forward++;
			cur = next;
		}
		return new RepeatRun(back + 1, back + 1 + forward);
	}

	private boolean isRepeatStore(Instruction instr, char reg) {
		return Character.valueOf(reg).equals(MosOperands.storeRegister(instr)) &&
			registerOffsetWritten(instr) != null;
	}

	/** Whether {@code instr} is a same-shape chain link: a store of register A to the
	 *  configured range (value/bit-7 is deliberately NOT inspected here -- see class
	 *  javadoc; each such write gets its own independent bit-7 classification when the
	 *  dataflow engine visits it directly). */
	private boolean isChainStore(Instruction instr) {
		return Character.valueOf('A').equals(MosOperands.storeRegister(instr)) &&
			registerOffsetWritten(instr) != null;
	}

	/** Whether {@code instr}'s straight-line, non-join predecessor is {@code LSR A} -- see
	 *  the bit-7-known-clear shortcut in {@link #computeSwitch}. */
	private boolean precededByLsrA(Program program, Instruction instr) {
		Listing listing = program.getListing();
		Instruction prev = listing.getInstructionBefore(instr.getMinAddress());
		return prev != null && FlowEdges.fallsInto(prev, instr) &&
			!FlowEdges.isControlFlowJoin(program, instr, prev) && isLsrAccumulator(prev);
	}

	/** {@code LSR} in accumulator (implied) addressing -- zero operands, or a bare "A"
	 *  operand representation, as opposed to {@code LSR <addr>} (memory RMW). */
	private static boolean isLsrAccumulator(Instruction instr) {
		return MosOperands.isLsrAccumulator(instr);
	}


	// ------------------------------------------------------------------
	// Field/byte helpers (same conventions as SelectDataBankSwitchStrategy)
	// ------------------------------------------------------------------

	private static MechanismState extractByteField(PartialByte byteState, int bits, int shift) {
		int widthMask = (1 << bits) - 1;
		return new MechanismState((byteState.knownMask() >>> shift) & widthMask,
			(byteState.bits() >>> shift) & widthMask);
	}
}
