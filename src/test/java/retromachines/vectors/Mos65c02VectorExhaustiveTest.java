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

import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import org.junit.Test;

import ghidra.program.model.lang.Language;

import retromachines.support.AbstractBundledLanguageTest;

/**
 * The exhaustive, opt-in 65C02 vector regression (bead grm-1.10.2): every opcode x its full
 * upstream case count (10,000 cases/opcode, 2,560,000 cases) against the {@code synertek65c02/}
 * directory of a full local clone of {@code https://github.com/SingleStepTests/65x02}, named by
 * {@code GRM_6502_VECTORS} -- the SAME env var as {@link Mos6502VectorExhaustiveTest}, because
 * it is the same clone. Rides in its own {@code 65c02-vectors} chunk, the 65C02 sibling of
 * {@code 6502-vectors}, and shares that class's harness ({@link Mos6502VectorHarnessSupport},
 * parametrized by a {@link Mos6502VectorHarnessSupport.Profile}).
 *
 * <h2>Why the Synertek set</h2>
 * Language {@code 6502:LE:16:65c02} models the Apple IIc / enhanced IIe parts (NCR/GTE/Synertek
 * 65C02/65SC02): the CMOS additions {@code PHX/PHY/PLX/PLY, STZ, TRB, TSB, BRA, INC A/DEC A,
 * BIT #/zp,X/abs,X, (zp), JMP (abs,X)} and NOTHING else. The clone's own READMEs say the
 * {@code synertek65c02/} set "adds the P[H/L][X/Y], STZ, TRB, TSB instructions and the (zp)
 * addressing mode to the 6502" -- exactly that, with no Rockwell bit ops. {@code rockwell65c02/}
 * adds RMB/SMB/BBR/BBS and {@code wdc65c02/} adds those plus WAI/STP (its README: STP/WAI are
 * "omitted ... as they are incompatible with this style of testing"); both would make this
 * language "fail" on opcodes the Apple parts do not have.
 *
 * <h2>Undecoded opcodes</h2>
 * The Synertek set's undefined opcodes execute as NOPs of 1-3 bytes. The language gives them NO
 * constructor on purpose (a disassembler must stop on data, bead grm-1.10.2), so each is an
 * {@code N/A} baseline row with a stated reason, and the harness additionally PROVES the language
 * does not decode it ({@link Mos6502VectorHarnessSupport.Profile#notApplicableMustNotDecode()}).
 *
 * <p><b>When {@code GRM_6502_VECTORS} is unset, this refuses loudly and fails (not skips)</b>,
 * like its siblings.
 *
 * <p><b>Regenerating the baseline:</b> {@code -Dgrm.mos65c02.regenerateExhaustiveBaseline=true}
 * against the {@code mos65c02VectorTest} Gradle task, with {@code GRM_6502_VECTORS} set.
 */
public class Mos65c02VectorExhaustiveTest extends AbstractBundledLanguageTest {

	static final String VECTORS_DIR_ENV = "GRM_6502_VECTORS";
	private static final String REGENERATE_PROPERTY =
		"grm.mos65c02.regenerateExhaustiveBaseline";
	private static final String BASELINE_FILENAME = "mos65c02-vector-baseline-exhaustive.txt";

	private static final Mos6502VectorHarnessSupport.Profile PROFILE =
		new Mos6502VectorHarnessSupport.Profile("6502:LE:16:65c02", undecodedOpcodes(),
			Map.ofEntries(Map.entry("00", -3), Map.entry("08", -1), Map.entry("20", -2),
				Map.entry("48", -1), Map.entry("5A", -1), Map.entry("DA", -1),
				Map.entry("28", 1), Map.entry("68", 1), Map.entry("60", 2),
				Map.entry("40", 3), Map.entry("7A", 1), Map.entry("FA", 1)),
			true);

	/**
	 * Every opcode the Synertek oracle executes as a NOP and this language deliberately does not
	 * decode, each with its own reason. Built from the 65C02 opcode map, not from the vectors.
	 */
	private static Map<String, String> undecodedOpcodes() {
		Map<String, String> m = new LinkedHashMap<>();
		for (int op = 0; op < 256; op++) {
			String reason = undecodedReason(op);
			if (reason != null) {
				m.put(String.format(Locale.ROOT, "%02X", op), reason);
			}
		}
		return m;
	}

	private static String undecodedReason(int op) {
		int lo = op & 0x0f;
		int hi = op >> 4;
		switch (op) {
			case 0x02: case 0x22: case 0x42: case 0x62: case 0x82: case 0xC2: case 0xE2:
				return "undefined on the 65SC02 (2-byte NOP on silicon); no constructor";
			case 0x44: case 0x54: case 0xD4: case 0xF4:
				return "undefined on the 65SC02 (2-byte NOP on silicon); no constructor";
			case 0x5C: case 0xDC: case 0xFC:
				return "undefined on the 65SC02 (3-byte NOP on silicon); no constructor";
			default:
				break;
		}
		switch (lo) {
			case 0x03:
				return "undefined on the 65SC02 (1-byte NOP on silicon); no constructor";
			case 0x07: case 0x0F:
				return "Rockwell/WDC bit op (" + (lo == 7 ? (hi < 8 ? "RMB" : "SMB") :
					(hi < 8 ? "BBR" : "BBS")) + "); not on the Apple parts, no constructor";
			case 0x0B:
				return op == 0xCB ? "WAI (WDC only); not on the Apple parts, no constructor"
						: op == 0xDB ? "STP (WDC only); not on the Apple parts, no constructor"
						: "undefined on the 65SC02 (1-byte NOP on silicon); no constructor";
			default:
				return null;
		}
	}

	@Test
	public void exhaustiveRunAgainstFullVectorClone() throws Exception {
		String dir = System.getenv(VECTORS_DIR_ENV);
		if (dir == null || dir.isBlank()) {
			fail("65C02VECTORS: SKIPPED -- " + VECTORS_DIR_ENV + " is unset. This tier was NOT " +
				"run; nothing about the full 2,560,000-case 65C02 suite was checked. Set " +
				VECTORS_DIR_ENV + " to a full clone of " +
				"https://github.com/SingleStepTests/65x02 (git clone --depth 1 " +
				"https://github.com/SingleStepTests/65x02 <dir>) and rerun: " +
				"GRM_6502_VECTORS=<dir> bash tools/banktest/build-and-test.sh check " +
				"65c02-vectors");
		}
		File v1Dir = new File(new File(dir, "synertek65c02"), "v1");
		assertTrue(VECTORS_DIR_ENV + "=" + dir + " does not look like a 65x02 clone (no " +
			"synertek65c02/v1/ directory)", v1Dir.isDirectory());

		Language language = Mos6502VectorHarnessSupport.resolveLanguage(PROFILE);
		List<File> opcodeFiles = Mos6502VectorHarnessSupport.opcodeFilesIn(v1Dir);
		assertTrue("expected 256 opcode files under " + v1Dir + ", found " + opcodeFiles.size(),
			opcodeFiles.size() == 256);

		VectorRunner runner = Mos6502VectorHarnessSupport.newRunner(language);
		List<OpcodeBaseline> actual = new ArrayList<>();
		for (File f : opcodeFiles) {
			actual.add(Mos6502VectorHarnessSupport.runOpcodeFile(PROFILE, runner, f));
		}
		Mos6502VectorHarnessSupport.assertDecodeBoundaryCapNotExceeded(actual);

		File moduleRoot = new File(System.getProperty(MODULE_DIR_PROPERTY));
		File baselineFile = new File(moduleRoot, "src/test/resources/" + BASELINE_FILENAME);

		if (Boolean.getBoolean(REGENERATE_PROPERTY)) {
			writeBaseline(baselineFile, actual);
			System.out.println("regenerated " + baselineFile + " (" + actual.size() +
				" opcodes) -- review the diff and commit deliberately");
			return;
		}

		assertTrue("no committed baseline at " + baselineFile + " -- run with -D" +
			REGENERATE_PROPERTY + "=true against the mos65c02VectorTest task first",
			baselineFile.isFile());
		List<String> lines = Files.readAllLines(baselineFile.toPath(), StandardCharsets.UTF_8);
		List<OpcodeBaseline> baseline = OpcodeBaseline.parse(lines);

		List<String> problems = OpcodeBaseline.compare(baseline, actual);
		assertTrue("baseline mismatch:\n" + String.join("\n", problems), problems.isEmpty());
	}

	private static void writeBaseline(File file, List<OpcodeBaseline> rows) throws IOException {
		List<String> lines = new ArrayList<>();
		lines.add("# " + BASELINE_FILENAME + " -- generated by Mos65c02VectorExhaustiveTest with");
		lines.add("# -D" + REGENERATE_PROPERTY + "=true against the mos65c02VectorTest Gradle task");
		lines.add("# (GRM_6502_VECTORS set). Review the diff, do not hand-edit casually. See");
		lines.add("# retromachines.vectors.OpcodeBaseline for the file format and");
		lines.add("# retromachines.vectors.Mos6502VectorHarnessSupport (Profile) for the harness.");
		lines.add("# Oracle: the clone's synertek65c02/ set (65C02 without the Rockwell bit ops");
		lines.add("# and WDC WAI/STP; 10,000 cases/opcode). N/A rows are opcodes the language");
		lines.add("# deliberately does not decode; the harness proves each is undecoded.");
		lines.add("#");
		lines.add("# Mnemonic column: disassembly of the FIRST vector case's own instruction");
		lines.add("# bytes for that opcode. Operand VALUES are therefore whatever that first");
		lines.add("# case happened to hold -- expected, not a semantic change.");
		lines.addAll(OpcodeBaseline.formatAll(rows));
		Files.write(file.toPath(), lines, StandardCharsets.UTF_8);
	}
}
