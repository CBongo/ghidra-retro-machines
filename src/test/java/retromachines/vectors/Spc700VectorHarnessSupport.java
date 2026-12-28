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
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeSet;

import ghidra.program.database.ProgramBuilder;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.lang.Language;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Instruction;

import retromachines.vectors.VectorRunner.CaseResult;

/**
 * Shared plumbing for the two SPC700 vector JUnit tests (bead grm-c9d.2):
 * {@code Spc700VectorSampleTest} (the vendored 8192-case sample, `unit` chunk) and
 * {@code Spc700VectorExhaustiveTest} (the full 256,000-case suite against
 * {@code GRM_SPC700_VECTORS}, `spc700-vectors` chunk). Neither test class depends on this
 * repository actually shipping the SPC700 language yet (bead grm-c9d.1, landing in parallel) --
 * both resolve it defensively and let the caller decide how to react when it is absent.
 *
 * <p>Language id and register names: {@code SPC700:LE:16:retro} (bead grm-c9d.1's vendored
 * SPCdra decode table -- deliberately not upstream SPCdra's own {@code spc700:LE:16:default}
 * id, so both can be installed side by side; see {@code Spc700LanguageTest}), registers
 * {@code PC/A/X/Y/SP}.
 *
 * <p><b>The vectors' packed {@code psw} byte</b> has no live register in the language since
 * grm-c9d.10: the flags are eight separate 0/1 registers {@code CF ZF IF HF BF PF VF NF}, and
 * {@code PSW} is only the packed form built/split at PUSH/POP PSW, BRK and RETI. Like the 6502
 * and 65816 harnesses, {@link #adapt} replaces {@code psw} in both the initial and final maps
 * with one synthetic field per flag, named {@code psw.c}, {@code psw.z}, ... so a mismatch still
 * reads {@code "PSW.C 1 != 0"} and {@link VectorHarnessCommon#fieldNameOf} still reduces it to
 * {@code PSW}. Comparing the final flags covers POP PSW/RETI's unpack; PUSH PSW/BRK's pack is
 * covered by the stack-RAM comparison.
 */
final class Spc700VectorHarnessSupport {

	static final String LANGUAGE_ID = "SPC700:LE:16:retro";

	/** Vector JSON field name -> Ghidra register name; the {@code psw.*} entries are synthetic
	 *  fields {@link #adapt} manufactures from {@code psw} -- see class doc. */
	private static final Map<String, String> REGISTER_NAMES = new LinkedHashMap<>();
	static {
		REGISTER_NAMES.put("pc", "PC");
		REGISTER_NAMES.put("a", "A");
		REGISTER_NAMES.put("x", "X");
		REGISTER_NAMES.put("y", "Y");
		REGISTER_NAMES.put("sp", "SP");
		for (FlagLayout.FlagBit bit : FlagLayout.SPC700_PSW.fields()) {
			REGISTER_NAMES.put(pswField(bit), bit.name() + "F");
		}
	}

	private static String pswField(FlagLayout.FlagBit bit) {
		return "psw." + bit.name().toLowerCase(Locale.ROOT);
	}

	/**
	 * Replaces the packed {@code psw} field of both maps with one synthetic 0/1 field per flag
	 * (see class doc). Every other field passes through unchanged.
	 */
	static VectorCase adapt(VectorCase c) {
		return new VectorCase(c.name(), adaptRegs(c.initialRegs()), c.initialRam(),
			adaptRegs(c.finalRegs()), c.finalRam());
	}

	private static Map<String, Integer> adaptRegs(Map<String, Integer> raw) {
		Map<String, Integer> out = new LinkedHashMap<>();
		for (Map.Entry<String, Integer> e : raw.entrySet()) {
			if (!e.getKey().equals("psw")) {
				out.put(e.getKey(), e.getValue());
			}
		}
		Integer psw = raw.get("psw");
		if (psw != null) {
			for (FlagLayout.FlagBit bit : FlagLayout.SPC700_PSW.fields()) {
				out.put(pswField(bit), bit.valueIn(psw));
			}
		}
		return out;
	}

	private Spc700VectorHarnessSupport() {
	}

	/** Resolves the SPC700 language via a {@link ProgramBuilder}, throwing if unavailable. */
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
	 * classified as a decode-boundary harness artifact rather than a semantic failure -- see
	 * {@link VectorRunner#isDecodeBoundaryCase}. 8 comfortably covers the measured
	 * {@code $FFF9}-{@code $FFFF} range (grm-c9d.3 increment 12) with margin.
	 */
	private static final int DECODE_BOUNDARY_WINDOW_BYTES = 8;

	/**
	 * Hard cap on the TOTAL number of decode-boundary cases across a whole run (all 256 opcodes
	 * combined), enforced by {@link #assertDecodeBoundaryCapNotExceeded}. Measured directly: the
	 * full 256,000-case exhaustive suite has exactly 30. 100 is generous headroom for that count
	 * while still catching a future change that starts throwing decode exceptions broadly --
	 * exceeding the cap fails the run loudly instead of quietly absorbing a real regression into
	 * this exemption (see {@link OpcodeBaseline}'s class doc on why this classification must never
	 * become a blanket "exceptions don't count").
	 */
	static final int DECODE_BOUNDARY_CAP = 100;

	static VectorRunner newRunner(Language language) {
		return new VectorRunner(language, registerMap(language), "pc",
			Map.of(), VectorRunner.DEFAULT_REBUILD_INTERVAL,
			DECODE_BOUNDARY_WINDOW_BYTES);
	}

	/**
	 * Fails loudly (not a quiet skip) if the total decode-boundary case count across every row in
	 * {@code rows} exceeds {@link #DECODE_BOUNDARY_CAP}. Call this after building the full
	 * per-opcode result list and before comparing against (or regenerating) a baseline, so a
	 * future change that starts throwing {@code DecodePcodeExecutionException} broadly turns the
	 * gate red instead of silently growing this exemption.
	 */
	static void assertDecodeBoundaryCapNotExceeded(List<OpcodeBaseline> rows) {
		int total = rows.stream().mapToInt(OpcodeBaseline::decodeBoundaryCount).sum();
		if (total > DECODE_BOUNDARY_CAP) {
			throw new AssertionError("decode-boundary case count (" + total + ") exceeds the cap (" +
				DECODE_BOUNDARY_CAP + ") -- this classification is meant for a small, measured " +
				"number of top-of-address-space harness artifacts (30 measured at grm-c9d.3 " +
				"increment 12), not a growing blanket exemption; investigate what started " +
				"throwing DecodePcodeExecutionException before raising this cap");
		}
	}

	/**
	 * Opcodes with NO correct single-step post-state to check against, because the instruction
	 * legitimately halts the processor pending an interrupt or reset (grm-c9d.3 increment 9).
	 * Every vector case for these throws {@code execution failed} from the emulator, forever --
	 * not a semantic bug, and not something to contort {@code spc700ops.sinc} to work around
	 * (there is no correct p-code for "wait for an interrupt"). Kept deliberately narrow and
	 * explicit, one opcode at a time with its own stated reason -- see {@link OpcodeBaseline}'s
	 * class doc for why this must never become a blanket "exceptions don't count".
	 */
	private static final Map<String, String> NOT_APPLICABLE_OPCODES = Map.of(
		"EF", "SLEEP halts the processor pending an interrupt; no post-single-step state exists",
		"FF", "STOP halts the processor pending a hardware reset; no post-single-step state exists");

	/**
	 * Runs every case in one upstream-shaped opcode file ({@code <hex>.json}) and summarizes the
	 * result as one {@link OpcodeBaseline} row. The mnemonic column comes from disassembling the
	 * FIRST case's own instruction bytes (see {@link #mnemonicOf}) -- deliberately NOT pushed
	 * into {@link VectorRunner} itself, which stays language-agnostic and has no decoded-
	 * instruction access by design (bead grm-o9k depends on that staying true); this class is
	 * already the SPC700-specific layer, so the disassembly lives here instead.
	 */
	static OpcodeBaseline runOpcodeFile(VectorRunner runner, File jsonFile) throws IOException {
		String opcodeHex = jsonFile.getName().replaceFirst("\\.json$", "").toUpperCase(Locale.ROOT);
		List<VectorCase> cases;
		try (FileInputStream in = new FileInputStream(jsonFile)) {
			cases = VectorParser.parse(in);
		}
		String mnemonic = cases.isEmpty() ? "-" : mnemonicOf(cases.get(0));

		String naReason = NOT_APPLICABLE_OPCODES.get(opcodeHex);
		if (naReason != null) {
			// Do not even attempt to step these -- every case would throw, and running them
			// anyway would add nothing but noise (and cost) to what's already a known, named
			// exemption.
			return new OpcodeBaseline(opcodeHex, mnemonic, OpcodeBaseline.Status.NOT_APPLICABLE,
				0, cases.size(), List.of(naReason), 0);
		}

		int passed = 0;
		int decodeBoundary = 0;
		TreeSet<String> mismatchedFields = new TreeSet<>();
		for (VectorCase raw : cases) {
			VectorCase adapted = adapt(raw);
			CaseResult result = runner.run(adapted);
			if (result.decodeBoundary()) {
				// A harness artifact (see VectorRunner#isDecodeBoundaryCase), not a semantic
				// verdict -- excluded from both the numerator and denominator below, and counted
				// separately so the row's ratio always means "of the cases that actually ran".
				decodeBoundary++;
				continue;
			}
			if (result.pass()) {
				passed++;
			}
			else {
				VectorHarnessCommon.traceFailure(opcodeHex, adapted, result);
				for (String mismatch : result.mismatches()) {
					mismatchedFields.add(VectorHarnessCommon.fieldNameOf(mismatch));
				}
			}
		}
		int total = cases.size() - decodeBoundary;
		OpcodeBaseline.Status status =
			passed == total ? OpcodeBaseline.Status.PASS : OpcodeBaseline.Status.FAIL;
		return new OpcodeBaseline(opcodeHex, mnemonic, status, passed, total,
			List.copyOf(mismatchedFields), decodeBoundary);
	}

	// ------------------------------------------------------------------
	// Mnemonic-column disassembly (readability only; never allowed to fail a run)
	// ------------------------------------------------------------------

	// Lazily built, reused across every opcode file in one test run: constructing a
	// ProgramBuilder/Program is not free, and this class already reuses one Language-derived
	// VectorRunner the same way for the actual semantic measurement.
	private static ProgramBuilder mnemonicBuilder;
	private static ProgramDB mnemonicProgram;
	// Each opcode gets its own address, well clear of any previous instruction's bytes/operands,
	// so the Listing never needs undefining between opcodes. 256 opcodes x 16 bytes is 4 KiB --
	// trivial against the 64K scratch block.
	private static long nextMnemonicAddr = 0x0200;

	/**
	 * The mnemonic + full operand text (via {@code Instruction.toString()}) for {@code c}'s own
	 * instruction encoding, or {@code "-"} if that cannot be produced for any reason. Bytes come
	 * from {@code c.initialRam()} at {@code c.initialRegs().get("pc")} -- the contiguous run
	 * starting there, which is guaranteed to be a valid encoding of the opcode this case tests
	 * (unlike synthesizing operand bytes by hand, which would need to know each opcode's operand
	 * shape up front).
	 *
	 * <p><b>Never lets disassembly take down the run</b>: any exception, or a null/failed decode,
	 * falls back to {@code "-"} for just this row. The mnemonic is a readability aid; a decode
	 * hiccup on one opcode must not cost the 256-opcode semantic measurement.
	 */
	private static synchronized String mnemonicOf(VectorCase c) {
		try {
			byte[] bytes = instructionBytes(c);
			if (bytes.length == 0) {
				return "-";
			}
			if (mnemonicBuilder == null) {
				mnemonicBuilder = new ProgramBuilder("Spc700MnemonicScratch", LANGUAGE_ID);
				mnemonicBuilder.createMemory(".ram", "0x0", 0x10000);
				mnemonicProgram = mnemonicBuilder.getProgram();
			}
			long addr = nextMnemonicAddr;
			nextMnemonicAddr += 16;
			if (addr + 16 > 0x10000) {
				return "-"; // ran out of scratch space; should not happen for 256 opcodes
			}
			String addrStr = "0x" + Long.toHexString(addr);
			mnemonicBuilder.setBytes(addrStr, VectorHarnessCommon.toHexString(bytes), true);
			Instruction instr =
				mnemonicProgram.getListing().getInstructionAt(mnemonicBuilder.addr(addrStr));
			return instr != null ? instr.toString() : "-";
		}
		catch (Exception e) {
			return "-";
		}
	}

	/**
	 * The contiguous run of bytes in {@code c.initialRam()} starting at {@code c}'s initial
	 * {@code pc}, up to a generous safety cap -- i.e. just the instruction's own encoding, not
	 * any unrelated address {@code initial.ram} happens to also carry (e.g. an indirect
	 * addressing mode's target byte, which need not be adjacent to {@code pc} at all). Stops at
	 * the first gap. Empty if {@code c} has no {@code pc} field or nothing at it.
	 */
	private static byte[] instructionBytes(VectorCase c) {
		Integer pc = c.initialRegs().get("pc");
		if (pc == null) {
			return new byte[0];
		}
		// 8: generously above any real SPC700 encoding
		return VectorHarnessCommon.contiguousBytes(c, pc, 8);
	}

	/** Every {@code <hex>.json} file directly under {@code dir}, sorted by name. */
	static List<File> opcodeFilesIn(File dir) {
		return VectorHarnessCommon.opcodeFilesIn(dir);
	}
}
