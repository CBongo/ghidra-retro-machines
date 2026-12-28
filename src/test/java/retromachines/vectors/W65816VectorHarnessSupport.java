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
package retromachines.vectors;

import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.math.BigInteger;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeSet;

import ghidra.program.database.ProgramBuilder;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.lang.Language;
import ghidra.program.model.lang.Register;
import ghidra.program.model.lang.RegisterValue;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.ProgramContext;

import retromachines.vectors.VectorRunner.CaseResult;

/**
 * Shared plumbing for the two W65816 vector JUnit tests (bead grm-9nxj.3):
 * {@code W65816VectorSampleTest} (the vendored 8-cases-per-file sample, {@code unit}
 * chunk) and {@code W65816VectorExhaustiveTest} (the full 5.12M-case suite against
 * {@code GRM_W65816_VECTORS}, {@code w65816-vectors} chunk). Mirrors
 * {@code Spc700VectorHarnessSupport}'s shape and role; see that class for the general design
 * this one specializes.
 *
 * <p>Language id and register names: {@code 65816:LE:24:retro} (bead grm-9nxj.1's vendored
 * decode table). Corpus field -> Ghidra register, VERIFIED against {@code 658xx.sinc}'s
 * {@code define register} lines (bead grm-9nxj.3's point 4 -- every name below was read out of
 * the language, not assumed): {@code pc->PC} (16-bit; the low half of {@code PC_FULL}),
 * {@code s->SP}, {@code a->C} (the corpus's "accumulator" field is the FULL 16-bit register --
 * {@code A}/{@code B} are only its low/high 8-bit halves, so mapping to {@code A} would silently
 * drop the top byte), {@code x->X}, {@code y->Y}, {@code dbr->DBR}, {@code d->DP},
 * {@code pbr->PBR}. All eight names exist in the language; none needed substituting.
 *
 * <h2>1. CONTEXT: {@code p}'s M/X bits and the case's {@code e} scalar, per case</h2>
 * {@code 658xx.sinc} decodes on {@code ctx_MF}/{@code ctx_XF}/{@code ctx_EF} context fields, not
 * program registers -- see {@code w65816.pspec}. Bead grm-wrmf's {@link VectorRunner
 * #withContextProvider} is what makes feeding a per-case context possible at all;
 * {@link #newRunner} wires one up here. Per case: {@code mf = (p>>5)&1}, {@code xf = (p>>4)&1}
 * when {@code e == 0} (native mode, where the corpus's own bits govern). <b>When {@code e == 1}
 * (emulation mode), this harness FORCES {@code mf = xf = 1} rather than trusting {@code p}'s
 * bits 5/4</b> -- decision, and reasoning: on real hardware, emulation mode architecturally
 * forces an 8-bit accumulator and 8-bit index registers (there is no way to be in emulation mode
 * with a 16-bit A or X on a real 65816), so a genuine corpus case should already carry
 * {@code p} bits 5/4 = 1 whenever {@code e = 1} -- forcing merely defends against ever asking the
 * decoder for a combination ({@code e=1} with {@code mf=0} or {@code xf=0}) that no real 65816
 * state machine can produce and the corpus is not expected to generate, rather than trusting an
 * assumption about upstream's exact byte packing under {@code e=1}.
 *
 * <h2>2. THE PROGRAM COUNTER IS BANKED</h2>
 * Confirmed directly against the real corpus (fetched a sample {@code a9.n.json} case): a
 * case's {@code initial.ram} entries are keyed at the FULL 24-bit address
 * {@code (pbr<<16)|pc} -- e.g. {@code pc=64793 (0xFD19), pbr=98 (0x62)} has its opcode byte at
 * ram address {@code 6487321 = 0x62FD19}, not at {@code 0xFD19} alone. {@link VectorRunner#seed}
 * (pre-grm-9nxj.3) builds the starting counter address from {@code pcField} alone, which is
 * correct for SPC700/6502 (whose one field IS the whole address) and silently wrong here: it
 * would fetch from bank 0 every time regardless of {@code pbr}, corrupting the executed bytes
 * for nearly every case (the corpus randomizes {@code pbr} across its full range). Bead
 * grm-9nxj.3 added {@link VectorRunner#withCounterAddressProvider} as the sibling of
 * {@link VectorRunner#withContextProvider} to fix this; {@link #newRunner} supplies
 * {@code (pbr<<16)|pc} via it.
 *
 * <h2>3. THE {@code p} REGISTER CANNOT BE COMPARED WHOLESALE</h2>
 * {@code 658xx.sinc} models N/V/D/I/Z/C as separate one-byte registers ({@code NF VF DF IF ZF
 * CF}) -- there is no packed status register in the language at all, unlike SPC700's single
 * {@code PSW} byte, so {@link FlagLayout}'s usual role (decomposing ONE register's raw diff into
 * named-bit mismatches) does not apply directly. Instead, {@link #P_FLAGS} documents the full
 * 8-bit layout of the corpus's {@code p} field (reusing {@link FlagLayout.FlagBit#valueIn} to
 * extract bits), and {@link #adapt} splits each case's {@code p} value into six synthetic
 * per-case fields ({@code p_n/p_v/p_d/p_i/p_z/p_c}) that DO map onto real registers
 * ({@code NF/VF/DF/IF/ZF/CF}), before handing the case to {@link VectorRunner}, whose generic
 * per-field register comparison then verifies them exactly like any other register.
 *
 * <p><b>Bits 5 (M) and 4 (X in native mode / B in emulation mode) of {@code p} are NEVER
 * compared, in either mode -- this is a permanent, documented gap, not an oversight:</b>
 * <ul>
 * <li>Bit 5 (M) has NO corresponding program register in this language at all -- it lives only
 *     in {@code ctx_MF}, which this harness feeds IN (as decode context) but Ghidra's
 *     interpreted {@code PcodeEmulator} has no register read-back for a context field, so there
 *     is nothing to compare it against post-step even in principle.</li>
 * <li>Bit 4 is mode-dependent in hardware itself (X in native mode, B -- the break flag -- in
 *     emulation mode) and the language reflects that split: {@code BF} is a real register, but
 *     it is only meaningfully written by emulation-mode code paths ({@code PHP}/{@code BRK}
 *     with {@code ctx_EF=1}); the native-mode X flag is context-only, exactly like M. A single
 *     static field-name mapping cannot switch which register (if any) bit 4 means per case, so
 *     this harness excludes it uniformly rather than adding mode-conditional comparison
 *     machinery for one bit.</li>
 * </ul>
 * An unverified bit that looks verified is worse than a stated gap (project convention) -- this
 * gap is also called out in {@code docs/testing.md}.
 *
 * <p>The corpus's {@code e} scalar is likewise never compared as a final-state register: it has
 * no register either, and (unlike M/X) this harness does not even attempt to track it forward
 * across the one instruction being stepped -- a case whose instruction is {@code XCE} genuinely
 * changes {@code e}, but single-instruction stepping has no next-instruction decode to prove that
 * change actually took hold, so verifying it is out of scope for this harness by construction.
 *
 * <h2>4. PROGRAM-BANK WRAP IS CLASSIFIED, NOT SCORED (bead grm-9nxj.11)</h2>
 * The 65816's program counter wraps inside its 64 KiB program bank; {@code 658xx.sinc} models it
 * as a flat 24-bit {@code PC_FULL} and says so in its own header ("UNSUPPORTED: correct behaviour
 * when an instruction and its operand(s) wrap at the end of the program bank"). A case whose
 * instruction runs to the end of a bank therefore cannot be answered correctly by this language,
 * and before this bead each such case counted as an ordinary failure -- which is why the
 * exhaustive baseline read 142 FAIL rows while 138 of them passed 99.9%+ of their cases and most
 * named {@code PBR} as their only mismatch. That is ONE structural limitation seen 138 times, and
 * counting it 138 times buried the genuine residue.
 *
 * <p>{@link #newRunner} therefore opts into {@link VectorRunner#withBankWrapDetection} at
 * {@link #BANK_SIZE_BYTES}, and {@link #runOpcodeFile} counts those cases into the baseline's own
 * {@code (N bank-wrap)} column instead of the pass/fail ratio.
 *
 * <p><b>THE TEST IS NARROW ON PURPOSE AND MUST STAY THAT WAY.</b> It is
 * "{@code (start mod bankSize) + instructionLength >= bankSize}" -- the instruction's own bytes
 * include or run past the bank's last byte -- evaluated from the length of the instruction the
 * emulator actually decoded, and applied whether the case passed or failed. It is NOT "the case
 * failed and {@code PBR} was its only mismatch", which is the cheap version and would hide any
 * genuine {@code PBR} defect in the language forever. Two guards exist so a future widening shows
 * up rather than being absorbed: {@link VectorRunner#isBankWrapCase}'s doc states the rule and its
 * boundary cases in full, and {@link #assertBankWrapCapNotExceeded} fails the run if the total
 * ever exceeds {@link #BANK_WRAP_CAP}. Do not raise that cap to make a run go green; find out what
 * widened the classification.
 */
final class W65816VectorHarnessSupport {

	static final String LANGUAGE_ID = "65816:LE:24:retro";

	/**
	 * Corpus register field name -&gt; Ghidra register name. See the class doc's opening
	 * paragraph for why each mapping is what it is (particularly {@code a->C}, not {@code A}).
	 * The {@code p_*} entries are synthetic fields {@link #adapt} manufactures from the corpus's
	 * packed {@code p} -- see the class doc's CONTEXT/point-3 sections.
	 */
	private static final Map<String, String> REGISTER_NAMES = new LinkedHashMap<>();
	static {
		REGISTER_NAMES.put("pc", "PC");
		// grm-9nxj.44: the corpus's 16-bit S maps to S16, the low two bytes of the 3-byte SP
		// (so the bank byte, SP's top byte, is 0 and is not compared); see unmodelledReason.
		REGISTER_NAMES.put("s", "S16");
		REGISTER_NAMES.put("a", "C");
		REGISTER_NAMES.put("x", "X");
		REGISTER_NAMES.put("y", "Y");
		REGISTER_NAMES.put("dbr", "DBR");
		REGISTER_NAMES.put("d", "DP");
		REGISTER_NAMES.put("pbr", "PBR");
		REGISTER_NAMES.put("p_n", "NF");
		REGISTER_NAMES.put("p_v", "VF");
		REGISTER_NAMES.put("p_d", "DF");
		REGISTER_NAMES.put("p_i", "IF");
		REGISTER_NAMES.put("p_z", "ZF");
		REGISTER_NAMES.put("p_c", "CF");
		// Emulation-mode only, and emitted per case by adaptRegs() rather than always: p's bit 4
		// is the break flag there, and BF is a real register in this language.
		REGISTER_NAMES.put("p_b", "BF");
	}

	/**
	 * The full 8-bit layout of the corpus's {@code p} field, for documentation and bit
	 * extraction (via {@link FlagLayout.FlagBit#valueIn}) -- see the class doc, point 3.
	 * {@code M} and {@code X} are listed here for completeness but are NEVER compared; only the
	 * names in {@link #VERIFIED_P_FLAG_NAMES} are turned into synthetic comparable fields by
	 * {@link #adapt}.
	 */
	static final FlagLayout P_FLAGS = new FlagLayout(List.of(
		new FlagLayout.FlagBit("N", 7, 1),
		new FlagLayout.FlagBit("V", 6, 1),
		new FlagLayout.FlagBit("M", 5, 1), // UNVERIFIED -- no program register; see class doc
		new FlagLayout.FlagBit("X", 4, 1), // UNVERIFIED -- mode-dependent (X native / B emulation)
		new FlagLayout.FlagBit("D", 3, 1),
		new FlagLayout.FlagBit("I", 2, 1),
		new FlagLayout.FlagBit("Z", 1, 1),
		new FlagLayout.FlagBit("C", 0, 1)));

	private static final List<String> VERIFIED_P_FLAG_NAMES = List.of("N", "V", "D", "I", "Z", "C");

	private static final List<FlagLayout.FlagBit> VERIFIED_P_BITS = P_FLAGS.fields().stream()
			.filter(b -> VERIFIED_P_FLAG_NAMES.contains(b.name()))
			.toList();

	private W65816VectorHarnessSupport() {
	}

	/** Resolves the 65816 language via a {@link ProgramBuilder}, throwing if unavailable. */
	static Language resolveLanguage() throws Exception {
		return VectorHarnessCommon.resolveLanguage(LANGUAGE_ID);
	}

	/** Builds the vector-field -> {@link Register} map for {@link #LANGUAGE_ID}. */
	static Map<String, Register> registerMap(Language language) {
		Map<String, Register> map = new LinkedHashMap<>();
		for (Map.Entry<String, String> e : REGISTER_NAMES.entrySet()) {
			Register reg = language.getRegister(e.getValue());
			if (reg == null) {
				throw new IllegalStateException("language " + language.getLanguageID() +
					" has no register named '" + e.getValue() + "' (expected for vector field '" +
					e.getKey() + "')");
			}
			map.put(e.getKey(), reg);
		}
		return map;
	}

	/**
	 * Top-of-address-space window (bytes) within which a {@code DecodePcodeExecutionException} is
	 * classified as a decode-boundary harness artifact -- see
	 * {@link VectorRunner#isDecodeBoundaryCase}. Same 8-byte value as SPC700's (a decoder
	 * lookahead concern, not something specific to either language's encoding).
	 */
	private static final int DECODE_BOUNDARY_WINDOW_BYTES = 8;

	/**
	 * Hard cap on the TOTAL number of decode-boundary cases across a whole run. UNLIKE SPC700's
	 * {@code DECODE_BOUNDARY_CAP} (measured directly against a real 256,000-case run), this value
	 * is an ESTIMATE: no full {@code SingleStepTests/65816} clone was available while writing this
	 * harness (bead grm-9nxj.3), so the true count has never been measured. The estimate: the
	 * address space is 24-bit (16,777,216 bytes) vs. SPC700's 16-bit, so for the same 8-byte
	 * window the per-case probability of landing there is ~256x smaller; scaled up to the full
	 * suite's 5.12M cases (20x SPC700's case count), the expected count is on the order of
	 * 5,120,000 * 8 / 16,777,216 =~ 2.4 -- i.e. a small number, similarly to SPC700's measured 30.
	 * 200 is generous headroom over that estimate. <b>Revisit this comment with a measured value
	 * once a real exhaustive run has actually been executed</b> -- see
	 * {@code W65816VectorExhaustiveTest}.
	 */
	static final int DECODE_BOUNDARY_CAP = 200;

	/**
	 * The 65816's program bank size. Its program counter wraps WITHIN this window while
	 * {@code 658xx.sinc} models the counter as a flat 24-bit {@code PC_FULL}, which is the
	 * limitation {@link VectorRunner#isBankWrapCase} classifies -- see that method's doc for the
	 * exact test, the worked example, and why it is not fixable in the language.
	 */
	private static final int BANK_SIZE_BYTES = 0x10000;

	/**
	 * Hard cap on the TOTAL number of bank-wrap cases across a whole run, enforced by
	 * {@link #assertBankWrapCapNotExceeded} -- the bank-wrap sibling of
	 * {@link #DECODE_BOUNDARY_CAP}, and for the identical reason: a classification that silently
	 * absorbs an unbounded number of cases would eventually absorb a real regression too.
	 *
	 * <p>MEASURED, unlike {@code DECODE_BOUNDARY_CAP}: a full 5,120,000-case exhaustive run
	 * (2026-09-06, the run that produced the committed exhaustive baseline) classified exactly
	 * <b>171</b> cases across 142 of the 512 rows -- 116 rows with one, 23 with two, 3 with three.
	 * This cap is 400, a little over twice that, which is enough headroom for the corpus's own
	 * randomness without being wide enough to swallow a systematic change.
	 *
	 * <p>The magnitude also checks out from first principles, which is why 171 is believable
	 * rather than merely observed: the corpus places each case's {@code pc} uniformly across the
	 * 16-bit bank, so a case wraps iff the instruction's length reaches the bank's last byte --
	 * probability {@code len/65536} per case, i.e. 1-4 expected per 10,000-case file for a 1-4
	 * byte instruction, and only on rows the wrap can actually reach. That is exactly the "138
	 * rows each failing one or two cases" shape bead grm-9nxj.11 set out to explain.
	 */
	static final int BANK_WRAP_CAP = 400;

	/**
	 * Bead grm-fl65: the FC.E ({@code JSR (a,x)}, emulation) cases whose initial S is $0100.
	 * Exactly these 43 (every fc.e.json case with S low byte $00) are the ones upstream
	 * SingleStepTests/65816 PR #7 edits, and the 43 the row failed on before they were listed.
	 */
	private static final String[] FC_E_PAGE1_WRAP_CASES = {
		"fc e 458", "fc e 811", "fc e 831", "fc e 1155", "fc e 1322", "fc e 1600", "fc e 1727",
		"fc e 1755", "fc e 1964", "fc e 2289", "fc e 2589", "fc e 2857", "fc e 2923", "fc e 3001",
		"fc e 3191", "fc e 3213", "fc e 3466", "fc e 4265", "fc e 4346", "fc e 4648", "fc e 4773",
		"fc e 4904", "fc e 6055", "fc e 6139", "fc e 6201", "fc e 6351", "fc e 6799", "fc e 7003",
		"fc e 7054", "fc e 7122", "fc e 7155", "fc e 7314", "fc e 8224", "fc e 8255", "fc e 8303",
		"fc e 8371", "fc e 8428", "fc e 8926", "fc e 8947", "fc e 9030", "fc e 9088", "fc e 9145",
		"fc e 9282" };

	private static final String FC_E_PAGE1_WRAP_REASON =
		"JSR (a,x), emulation mode, initial S=$0100: the corpus pushes PCH to $0100 and PCL to " +
			"$01FF (wrapping within page 1), the language to $0100 and $00FF. JSR (a,x) is a " +
			"65816-new opcode, and new opcodes do not wrap the stack in emulation mode -- only " +
			"SH is forced back to 1 afterwards (bsnes agrees). Upstream SingleStepTests/65816 " +
			"issue #6 / PR #7 make the same correction to exactly these cases. See push16_native " +
			"in the JSR emulation constructor in 658xx.sinc.";

	/**
	 * Bead grm-9nxj.20: individual corpus cases shown to be WRONG, case name -&gt; the evidence.
	 * Excluded from their row's ratio and counted in the baseline's {@code (N corpus-defect)}
	 * token. Keep this narrow: one entry per case, each with the reason the oracle (not the
	 * language) is at fault, never a pattern.
	 *
	 * <p>Two tripwires keep an entry honest. {@link #runOpcodeFile} fails if a listed case ever
	 * PASSES -- either upstream fixed the corpus, or someone changed the language to match the
	 * defect. {@link #assertCorpusDefectsAccountedFor} fails the exhaustive run if a listed case
	 * was not found at all, i.e. the corpus was regenerated or renamed under it.
	 *
	 * <p>Why exclude rather than leave the row {@code FAIL}: {@link OpcodeBaseline#compare} only
	 * catches {@code PASS -> FAIL}. A row pinned at {@code FAIL 9999/10000} could drop to 0
	 * without the gate noticing, so one bad oracle case would leave all 9,999 good ones unguarded.
	 */
	static final Map<String, String> CORPUS_DEFECT_CASES = corpusDefectCases();

	private static Map<String, String> corpusDefectCases() {
		Map<String, String> cases = new LinkedHashMap<>();
		for (String name : FC_E_PAGE1_WRAP_CASES) {
			cases.put(name, FC_E_PAGE1_WRAP_REASON);
		}
		return Map.copyOf(cases);
	}

	/**
	 * Fails if the exhaustive run did not meet every {@link #CORPUS_DEFECT_CASES} entry exactly
	 * once. Exhaustive tier only: the vendored 8-case sample need not contain any of them.
	 */
	static void assertCorpusDefectsAccountedFor(List<OpcodeBaseline> rows) {
		int seen = rows.stream().mapToInt(OpcodeBaseline::corpusDefectCount).sum();
		if (seen != CORPUS_DEFECT_CASES.size()) {
			throw new AssertionError("expected to meet each of the " + CORPUS_DEFECT_CASES.size() +
				" CORPUS_DEFECT_CASES exactly once, met " + seen + " -- the corpus changed under " +
				"the list; re-verify each entry against it: " + CORPUS_DEFECT_CASES.keySet());
		}
	}

	static VectorRunner newRunner(Language language) {
		Register ctxMf = language.getRegister("ctx_MF");
		Register ctxXf = language.getRegister("ctx_XF");
		Register ctxEf = language.getRegister("ctx_EF");
		if (ctxMf == null || ctxXf == null || ctxEf == null ||
			language.getRegister("ctx_DF") == null) {
			throw new IllegalStateException("language " + language.getLanguageID() +
				" is missing one of ctx_MF/ctx_XF/ctx_EF/ctx_DF");
		}
		AddressSpace space = language.getAddressFactory().getDefaultAddressSpace();

		VectorRunner runner = new VectorRunner(language, registerMap(language), "pc", Map.of(),
			VectorRunner.DEFAULT_REBUILD_INTERVAL, DECODE_BOUNDARY_WINDOW_BYTES);
		runner.withBankWrapDetection(BANK_SIZE_BYTES);

		// The context provider is (re)installed PER CASE by runOpcodeFile(), because the ADAPTED
		// VectorCase passed to run() has had 'p'/'e' stripped out (they are not registers -- see
		// the class doc, point 3), so the provider cannot recover them from its own argument the
		// way the counter provider below recovers 'pbr'/'pc' (which DO survive adaptation). A
		// lambda capturing that case's raw p/e keeps the per-case state on the stack instead of
		// in static fields; see installContextFor().
		runner.withCounterAddressProvider(c -> {
			int pc = requireInt(c, "pc");
			int pbr = requireInt(c, "pbr");
			return space.getAddress((((long) pbr) << 16) | (pc & 0xFFFFL));
		});
		installContextFor(runner, language, 0, 0);
		return runner;
	}

	/**
	 * Installs a context provider carrying THIS case's mode bits. Called once per case rather
	 * than once per runner: the alternative is static per-case fields, which is state shared
	 * between the loop and the lambda for no benefit -- a captured argument says the same thing
	 * and cannot be read stale or out of order.
	 */
	private static void installContextFor(VectorRunner runner, Language language, int p, int e) {
		Register ctxMf = language.getRegister("ctx_MF");
		Register ctxXf = language.getRegister("ctx_XF");
		Register ctxEf = language.getRegister("ctx_EF");
		Register ctxDf = language.getRegister("ctx_DF");
		runner.withContextProvider(c -> contextFor(ctxMf, ctxXf, ctxEf, ctxDf, p, e));
	}

	/** Derives the per-case decode context from {@code currentCaseP}/{@code currentCaseE} --
	 *  see the class doc's CONTEXT section for the emulation-mode forcing decision. */
	private static RegisterValue contextFor(Register ctxMf, Register ctxXf, Register ctxEf,
			Register ctxDf, int p, int e) {
		int mf;
		int xf;
		if (e != 0) {
			mf = 1;
			xf = 1;
		}
		else {
			mf = (p >> 5) & 1;
			xf = (p >> 4) & 1;
		}
		RegisterValue rv = new RegisterValue(ctxMf, BigInteger.valueOf(mf));
		rv = rv.combineValues(new RegisterValue(ctxXf, BigInteger.valueOf(xf)));
		rv = rv.combineValues(new RegisterValue(ctxEf, BigInteger.valueOf(e)));
		// grm-hf5h.31: ADC/SBC decode their decimal arm only under ctx_DF=1, so the case's D bit
		// (P bit 3, live in emulation mode too) selects the body the oracle's decimal cases need.
		rv = rv.combineValues(new RegisterValue(ctxDf, BigInteger.valueOf((p >> 3) & 1)));
		return rv;
	}

	private static int requireInt(VectorCase c, String field) {
		Integer v = c.initialRegs().get(field);
		if (v == null) {
			throw new IllegalArgumentException(
				"case '" + c.name() + "' initial state has no '" + field + "' field");
		}
		return v;
	}

	/**
	 * Fails loudly (not a quiet skip) if the total decode-boundary case count across every row in
	 * {@code rows} exceeds {@link #DECODE_BOUNDARY_CAP}. See
	 * {@code Spc700VectorHarnessSupport#assertDecodeBoundaryCapNotExceeded} for the identical
	 * rationale.
	 */
	static void assertDecodeBoundaryCapNotExceeded(List<OpcodeBaseline> rows) {
		VectorHarnessCommon.assertEstimatedDecodeBoundaryCapNotExceeded(rows, DECODE_BOUNDARY_CAP);
	}

	/**
	 * Fails loudly (not a quiet skip) if the total bank-wrap case count across every row in
	 * {@code rows} exceeds {@link #BANK_WRAP_CAP}. This is the guard that keeps grm-9nxj.11's
	 * classification honest: the test in {@link VectorRunner#isBankWrapCase} is narrow by
	 * construction, and this makes a future widening of it -- deliberate or accidental -- show up
	 * as a failure rather than as a quietly shrinking denominator.
	 */
	static void assertBankWrapCapNotExceeded(List<OpcodeBaseline> rows) {
		int total = rows.stream().mapToInt(OpcodeBaseline::bankWrapCount).sum();
		if (total > BANK_WRAP_CAP) {
			throw new AssertionError("bank-wrap case count (" + total + ") exceeds the measured " +
				"cap (" + BANK_WRAP_CAP + ", see that constant's doc) -- the classification in " +
				"VectorRunner.isBankWrapCase is meant to cover a small, structural set of cases; " +
				"find out what widened it before raising this cap");
		}
	}

	/**
	 * Opcodes with NO correct single-step post-state to check against, because the instruction
	 * legitimately halts the processor pending an interrupt or reset -- the 65816 analogue of
	 * SPC700's {@code SLEEP}/{@code STOP} (see {@code Spc700VectorHarnessSupport}'s identical
	 * allowlist and its class doc for why this must stay narrow and named, never a blanket
	 * "exceptions don't count"). Opcode bytes confirmed by reading {@code 658xx.sinc}: {@code WAI}
	 * is {@code op=0xcb}, {@code STP} (the 65816's mnemonic for this opcode; upstream's own
	 * comment spells it "STP", not "STOP") is {@code op=0xdb}.
	 *
	 * <p>MVN ({@code 0x54}) and MVP ({@code 0x44}) used to be here too: the old corpus capped
	 * their cases at 100 cycles, so the 'final' state was a partial transfer that a whole-transfer
	 * single step cannot match. Upstream PR #12 (2026-10) replaced those files with 100 cases each
	 * that run to completion (initial A capped at 999), so they are checked like any other opcode.
	 * Their cycle-level bus activity cannot match a one-step block move by construction; the harness
	 * compares registers and memory only.
	 */
	private static final Map<String, String> NOT_APPLICABLE_OPCODES = Map.of(
		"CB", "WAI halts the processor pending an interrupt; no post-single-step state exists",
		"DB", "STP halts the processor pending a hardware reset; no post-single-step state exists");


	/**
	 * Runs every case in one upstream-shaped opcode+mode file ({@code <hex>.<n|e>.json}) and
	 * summarizes the result as one {@link OpcodeBaseline} row keyed {@code <HEX>.<N|E>} -- ONE
	 * ROW PER (OPCODE, MODE), not one row per opcode, since the corpus partitions native and
	 * emulation mode into separate files with genuinely different case populations (grm-wrmf's
	 * point 2, left to this bead). E.g. {@code a9.n.json} and {@code a9.e.json} both produce rows
	 * for opcode {@code A9}, named {@code A9.N} and {@code A9.E} respectively.
	 */
	static OpcodeBaseline runOpcodeFile(VectorRunner runner, File jsonFile) throws IOException {
		String base = jsonFile.getName().replaceFirst("\\.json$", "");
		String[] parts = base.split("\\.");
		String opcodeHex = parts[0].toUpperCase(Locale.ROOT);
		String modeLabel = parts.length > 1 && parts[1].equalsIgnoreCase("e") ? "E" : "N";
		String rowKey = opcodeHex + "." + modeLabel;

		List<VectorCase> rawCases;
		try (FileInputStream in = new FileInputStream(jsonFile)) {
			rawCases = VectorParser.parse(in);
		}
		String mnemonic = rawCases.isEmpty() ? "-" : mnemonicOf(rawCases.get(0));

		String naReason = NOT_APPLICABLE_OPCODES.get(opcodeHex);
		if (naReason != null) {
			return new OpcodeBaseline(rowKey, mnemonic, OpcodeBaseline.Status.NOT_APPLICABLE, 0,
				rawCases.size(), List.of(naReason), 0);
		}

		int passed = 0;
		int decodeBoundary = 0;
		int bankWrap = 0;
		int corpusDefect = 0;
		int unmodelled = 0;
		TreeSet<String> mismatchedFields = new TreeSet<>();
		for (VectorCase raw : rawCases) {
			// grm-9nxj.44: decided from the raw case alone, counted in the open, never scored.
			if (unmodelledReason(opcodeHex, raw) != null) {
				unmodelled++;
				continue;
			}
			installContextFor(runner, runner.language(),
				raw.initialRegs().getOrDefault("p", 0), raw.initialRegs().getOrDefault("e", 0));
			VectorCase adapted = adapt(seedRealizableEmulationStack(raw));
			CaseResult result = runner.run(adapted);
			if (CORPUS_DEFECT_CASES.containsKey(raw.name())) {
				if (result.pass()) {
					throw new AssertionError("CORPUS_DEFECT_CASES entry '" + raw.name() +
						"' now PASSES. Either the corpus was fixed (drop the entry) or the " +
						"language was changed to match a known-wrong oracle (revert that). " +
						"Recorded reason: " + CORPUS_DEFECT_CASES.get(raw.name()));
				}
				corpusDefect++;
				continue;
			}
			if (result.decodeBoundary()) {
				decodeBoundary++;
				continue;
			}
			// grm-9nxj.11: excluded from the ratio in BOTH directions, whether the case would
			// have passed or failed, because the classification is structural (the language
			// cannot represent the case) rather than a verdict about the case's outcome. Scoring
			// only the failing ones would make the denominator depend on the very thing under
			// test. See VectorRunner#isBankWrapCase.
			if (result.bankWrap()) {
				bankWrap++;
				continue;
			}
			if (result.pass()) {
				passed++;
			}
			else {
				VectorHarnessCommon.traceFailure(rowKey, adapted, result);
				for (String mismatch : result.mismatches()) {
					mismatchedFields.add(VectorHarnessCommon.fieldNameOf(mismatch));
				}
			}
		}
		int total = rawCases.size() - decodeBoundary - bankWrap - corpusDefect - unmodelled;
		OpcodeBaseline.Status status =
			passed == total ? OpcodeBaseline.Status.PASS : OpcodeBaseline.Status.FAIL;
		return new OpcodeBaseline(rowKey, mnemonic, status, passed, total,
			List.copyOf(mismatchedFields), decodeBoundary, bankWrap, corpusDefect, unmodelled);
	}

	/**
	 * Bead grm-9nxj.44: names the one case class the oracle gets right but this language
	 * deliberately does not model, or returns null for a case that is compared. In NATIVE mode
	 * hardware wraps S inside bank 0 (a push at $0000 continues at $FFFF, a pull past $FFFF
	 * continues at $0000), while {@code SP} is a 3-byte register so the stock decompiler sees
	 * {@code SP + c} as a stack reference; its arithmetic runs on to $FFFFFF / $010000 instead.
	 * Exact wrap is bead grm-0mrf. Decided from the case alone: initial {@code e == 0} and
	 * either the signed 16-bit change in S leaves [0, $FFFF] (push/pull; a lower bound, a
	 * push-then-pull across the boundary is not caught) or, for the stack-relative opcodes
	 * ({@code xx3}), {@code S + d (+1)} passes $FFFF. TCS/TXS/XCE load S outright and are skipped,
	 * since a delta test misreads them. {@code tools/recon/snes/w65816_stack_wrap_census.py} computes
	 * the same count from the raw corpus (315 of 2,540,200 native cases, 21 opcodes).
	 */
	static String unmodelledReason(String opcodeHex, VectorCase c) {
		Integer e = c.initialRegs().get("e");
		Integer s0 = c.initialRegs().get("s");
		Integer s1 = c.finalRegs().get("s");
		if (e == null || e != 0 || s0 == null || s1 == null) {
			return null;
		}
		int op = Integer.parseInt(opcodeHex, 16);
		if (op == 0x1B || op == 0x9A || op == 0xFB) {
			return null;
		}
		int delta = (short) ((s1 - s0) & 0xFFFF);
		int moved = s0 + delta;
		boolean wrap = moved < 0 || moved > 0xFFFF;
		if (!wrap && (op & 0x0F) == 0x03) {
			int pc = c.initialRegs().getOrDefault("pbr", 0) << 16 | c.initialRegs().get("pc");
			int operandAddr = (pc & 0xFF0000) | ((pc + 1) & 0xFFFF);
			for (VectorCase.RamByte b : c.initialRam()) {
				if (b.address() == operandAddr) {
					wrap = s0 + b.value() + 1 > 0xFFFF;
					break;
				}
			}
		}
		return wrap ? "native-mode stack access crosses the 16-bit S boundary; SP is linear" : null;
	}

	/**
	 * Bead grm-9nxj.4, item 1: makes an emulation-mode ({@code e=1}) case's INITIAL {@code s}
	 * physically realizable before it is fed to the emulator, by forcing its high byte to
	 * {@code 0x01} and leaving the low byte alone. No-op for {@code e=0} (native) cases.
	 *
	 * <p><b>Why this is a harness fix, not (only) a language fix.</b> On real hardware, in
	 * emulation mode the stack pointer's high byte is hardwired to {@code $01} -- continuous
	 * wiring, not something any instruction does. The corpus's random initial states do not
	 * honor that wiring (e.g. a hand-traced case starts {@code s=0xA8B9}), so a case where the
	 * instruction never touches the stack at all (a bare {@code LDA #imm}) still shows {@code s}
	 * "changing" from {@code 0xA8B9} to {@code 0x01B9} between initial and final: nothing in the
	 * instruction did that, the initial state was simply never a state a real 65816 could be in,
	 * and the final state is what the physical clamp forces on readback. Confirmed directly
	 * against {@code a9.e.json}: every one of the first 8 cases keeps the low byte of {@code s}
	 * identical between initial and final while the high byte moves to {@code 01} regardless of
	 * what it started as. Language-side fixes (the SPHigh clamp already present on every real
	 * SP-modifying construct, plus this bead's TXS-emulation fix) only fire when an instruction
	 * actually writes S -- they cannot make a non-stack opcode's untouched, unrealizable initial
	 * S read back correct, because nothing in such an opcode's p-code ever runs SPHigh logic.
	 *
	 * <p><b>Why force the seed rather than mask the comparison.</b> The alternative raised
	 * alongside this one was comparing only S's low byte in emulation mode and leaving the seed
	 * alone. Rejected: that would permanently hide any REAL bug in how a stack-modifying
	 * emulation-mode construct handles the high byte -- e.g. if a future edit accidentally
	 * dropped one of the existing {@code SPHigh = 1} clamps, a low-byte-only comparison would
	 * never notice, on physically reachable states or not. Forcing the seed instead makes the
	 * per-case starting state something a real 65816 could actually be in, after which the FULL
	 * 16-bit S is compared exactly like any other register -- a stack opcode that mishandles
	 * SPHigh from a realizable start is still caught, and a non-stack opcode's S trivially
	 * agrees because there is nothing left for the corpus's artifact to disagree about.
	 *
	 * <p><b>What this would hide if the reasoning above is wrong.</b> If real emulation-mode
	 * 65816 hardware can somehow reach a state with {@code S} high byte != {@code $01}
	 * mid-execution (e.g. the JSL/JSR($fc)/RTL "does not limit the top byte until the end of the
	 * instruction" errata already modelled in {@code 658xx.sinc} turning out to leak past a
	 * single instruction boundary, not just within one), forcing the seed would erase every case
	 * that could have exercised that state, and a genuine defect in the language's page-1
	 * wrapping would read as a clean PASS. That is a real, stated risk of this choice -- it is
	 * accepted here because "S high byte survives between instructions in emulation mode" is not
	 * how the errata is documented (it is explicitly WITHIN one instruction's own push/pull
	 * sequence, and every such construct already re-clamps to {@code $01} before returning), and
	 * because the corpus data itself (every sampled case, non-stack and stack alike) is
	 * consistent with the hard clamp holding at instruction boundaries.
	 */
	private static VectorCase seedRealizableEmulationStack(VectorCase c) {
		Integer e = c.initialRegs().get("e");
		if (e == null || e == 0) {
			return c;
		}
		Integer s = c.initialRegs().get("s");
		if (s == null) {
			return c;
		}
		Map<String, Integer> initial = new LinkedHashMap<>(c.initialRegs());
		initial.put("s", (s & 0xFF) | 0x0100);
		return new VectorCase(c.name(), initial, c.initialRam(), c.finalRegs(), c.finalRam());
	}

	/**
	 * Adapts one raw corpus {@link VectorCase} into the shape {@link VectorRunner} can compare
	 * generically: {@code p}/{@code e} (which have no corresponding {@link Register}) are
	 * dropped and replaced with the six synthetic, register-backed fields
	 * {@code p_n/p_v/p_d/p_i/p_z/p_c} -- see the class doc, point 3. Every other field
	 * ({@code pc/s/a/x/y/dbr/d/pbr}) passes through unchanged.
	 */
	private static VectorCase adapt(VectorCase c) {
		return new VectorCase(c.name(), adaptRegs(c.initialRegs(), true), c.initialRam(),
			adaptRegs(c.finalRegs(), false), c.finalRam());
	}

	/**
	 * @param initialState whether this is the case's INITIAL map. Only the initial map carries
	 *        the emulation-mode break flag: see the {@code p_b} block below.
	 */
	private static Map<String, Integer> adaptRegs(Map<String, Integer> raw, boolean initialState) {
		Map<String, Integer> out = new LinkedHashMap<>();
		for (Map.Entry<String, Integer> e : raw.entrySet()) {
			String key = e.getKey();
			if (key.equals("p") || key.equals("e")) {
				continue; // no Register backs either field -- see class doc, point 3
			}
			out.put(key, e.getValue());
		}
		Integer p = raw.get("p");
		if (p != null) {
			for (FlagLayout.FlagBit bit : VERIFIED_P_BITS) {
				out.put("p_" + bit.name().toLowerCase(Locale.ROOT), bit.valueIn(p));
			}
			// grm-9nxj.4: in EMULATION mode, p's bit 4 is the break flag, and the language does
			// back it with a real register (BF) -- unlike bit 5 (M) and native-mode bit 4 (X),
			// which are context-only and stay unverifiable. Seeding it matters because PHP and
			// BRK push it into memory, where the corpus DOES compare it: without this, every
			// emulation-mode status push differed from the oracle in that one bit.
			//
			// SEEDED ONLY, NEVER COMPARED, and the asymmetry is deliberate -- comparing it was
			// tried and produced false failures on exactly the cases that CHANGE mode. XCE in
			// native mode ends emulated, so a final map carrying p_b would demand a break flag
			// the initial map never seeded (FB.N fell from 32/32 to 19/32), and PLP pulls a
			// flag this harness has no independent way to verify (28.E fell to 15/32). Which
			// bits are verifiable is mode-dependent per STATE, not per case, and one static
			// field map cannot express that.
			if (initialState && isEmulation(raw)) {
				out.put("p_b", (p >> 4) & 1);
			}
		}
		return out;
	}

	/** Whether this case's raw register map says emulation mode. */
	private static boolean isEmulation(Map<String, Integer> raw) {
		Integer e = raw.get("e");
		return e != null && e != 0;
	}

	// ------------------------------------------------------------------
	// Mnemonic-column disassembly (readability only; never allowed to fail a run)
	// ------------------------------------------------------------------

	// Lazily built, reused across every opcode file in one test run -- see
	// Spc700VectorHarnessSupport's identical fields for the rationale.
	private static ProgramBuilder mnemonicBuilder;
	private static ProgramDB mnemonicProgram;
	private static Language mnemonicLanguage;
	// Each opcode+mode file gets its own scratch address, well clear of any previous
	// instruction's bytes -- 512 files x 16 bytes is 8 KiB, trivial against the 64 KiB scratch
	// block.
	private static long nextMnemonicAddr = 0x0200;

	/**
	 * The mnemonic + full operand text for {@code c}'s own instruction encoding, decoded under
	 * {@code c}'s OWN M/X/E context (not the language's static default) so that, e.g., a 16-bit
	 * {@code LDA #imm} case renders as a 3-byte instruction rather than misleadingly as an 8-bit
	 * 2-byte one. Falls back to {@code "-"} on any failure -- see
	 * {@code Spc700VectorHarnessSupport#mnemonicOf}'s identical contract and rationale.
	 */
	private static synchronized String mnemonicOf(VectorCase c) {
		try {
			byte[] bytes = instructionBytes(c);
			if (bytes.length == 0) {
				return "-";
			}
			if (mnemonicBuilder == null) {
				mnemonicBuilder = new ProgramBuilder("W65816MnemonicScratch", LANGUAGE_ID);
				mnemonicBuilder.createMemory(".ram", "0x0", 0x10000);
				mnemonicProgram = mnemonicBuilder.getProgram();
				mnemonicLanguage = mnemonicProgram.getLanguage();
			}
			long addr = nextMnemonicAddr;
			nextMnemonicAddr += 16;
			if (addr + 16 > 0x10000) {
				return "-"; // ran out of scratch space; should not happen for this sample's size
			}
			String addrStr = "0x" + Long.toHexString(addr);
			Address scratchAddr = mnemonicBuilder.addr(addrStr);
			Integer p = c.initialRegs().get("p");
			Integer e = c.initialRegs().get("e");
			if (p != null && e != null) {
				setMnemonicContext(scratchAddr, bytes.length, p, e);
			}
			mnemonicBuilder.setBytes(addrStr, VectorHarnessCommon.toHexString(bytes), true);
			Instruction instr = mnemonicProgram.getListing().getInstructionAt(scratchAddr);
			return instr != null ? instr.toString() : "-";
		}
		catch (Exception e) {
			return "-";
		}
	}

	/** Stamps {@code addr}..{@code addr+lengthBytes-1} with the ctx_MF/ctx_XF/ctx_EF that
	 *  {@code p}/{@code e} imply, using the same forcing rule as {@link #contextFor}. */
	private static void setMnemonicContext(Address addr, int lengthBytes, int p, int e) {
		int mf;
		int xf;
		if (e != 0) {
			mf = 1;
			xf = 1;
		}
		else {
			mf = (p >> 5) & 1;
			xf = (p >> 4) & 1;
		}
		Register ctxMf = mnemonicLanguage.getRegister("ctx_MF");
		Register ctxXf = mnemonicLanguage.getRegister("ctx_XF");
		Register ctxEf = mnemonicLanguage.getRegister("ctx_EF");
		Register ctxDf = mnemonicLanguage.getRegister("ctx_DF");
		Address end = addr.add(Math.max(lengthBytes, 1) - 1);
		ProgramContext ctx = mnemonicProgram.getProgramContext();
		int tx = mnemonicProgram.startTransaction("set 65816 mnemonic context");
		boolean commit = false;
		try {
			ctx.setValue(ctxMf, addr, end, BigInteger.valueOf(mf));
			ctx.setValue(ctxXf, addr, end, BigInteger.valueOf(xf));
			ctx.setValue(ctxEf, addr, end, BigInteger.valueOf(e));
			ctx.setValue(ctxDf, addr, end, BigInteger.valueOf((p >> 3) & 1));
			commit = true;
		}
		catch (Exception ex) {
			// Never let a context-stamping hiccup take down the run -- mnemonicOf() falls back to
			// decoding under whatever context is already there (likely the language default).
		}
		finally {
			mnemonicProgram.endTransaction(tx, commit);
		}
	}

	/**
	 * The contiguous run of bytes in {@code c.initialRam()} starting at {@code c}'s initial
	 * counter address ({@code (pbr<<16)|pc} -- see the class doc, point 2; NOT {@code pc} alone),
	 * up to the longest possible 65816 encoding (4 bytes: opcode + up to 3 operand bytes, e.g.
	 * {@code JSL long} or {@code LDA long}). Stops at the first gap.
	 */
	private static byte[] instructionBytes(VectorCase c) {
		Integer pc = c.initialRegs().get("pc");
		Integer pbr = c.initialRegs().get("pbr");
		if (pc == null || pbr == null) {
			return new byte[0];
		}
		long start = (((long) pbr) << 16) | (pc & 0xFFFFL);
		// 4: the 65816's longest encoding (opcode + 3 operand bytes)
		return VectorHarnessCommon.contiguousBytes(c, start, 4);
	}

	/** Every {@code <hex>.<n|e>.json} file directly under {@code dir}, sorted by name. */
	static List<File> opcodeFilesIn(File dir) {
		return VectorHarnessCommon.opcodeFilesIn(dir);
	}
}
