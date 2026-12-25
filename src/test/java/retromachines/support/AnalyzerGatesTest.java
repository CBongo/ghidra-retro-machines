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
package retromachines.support;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import java.lang.reflect.Modifier;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import java.util.stream.Stream;

import org.junit.Test;

import ghidra.app.services.Analyzer;
import ghidra.program.model.listing.Program;

import retromachines.dispatch.JumpTableBoundAnalyzer;

/** Which programs the 6502-family analyzers accept (bead grm-1.12.22). */
public class AnalyzerGatesTest extends AbstractBundledLanguageTest {

	private Program program(String languageId) throws Exception {
		var builder = newBuilder("T", languageId);
		builder.createMemory("ram", "0x0", 0x1000);
		return builder.getProgram();
	}

	/**
	 * Every analyzer class of this extension that accepts {@code program}. Read from the compiled
	 * classes, because Ghidra's class search does not see this module in a unit test.
	 */
	private static Set<String> accepting(Program program) throws Exception {
		Path root = Path.of(AnalyzerGates.class.getProtectionDomain().getCodeSource()
				.getLocation().toURI());
		List<String> classes;
		try (Stream<Path> files = Files.walk(root.resolve("retromachines"))) {
			classes = files.map(f -> root.relativize(f).toString().replace('\\', '/'))
					.filter(f -> f.endsWith("Analyzer.class") && !f.contains("$"))
					.map(f -> f.substring(0, f.length() - ".class".length()).replace('/', '.'))
					.toList();
		}
		Set<String> names = new TreeSet<>();
		for (String name : classes) {
			Class<?> c = Class.forName(name);
			if (Analyzer.class.isAssignableFrom(c) && !Modifier.isAbstract(c.getModifiers()) &&
				((Analyzer) c.getDeclaredConstructor().newInstance()).canAnalyze(program)) {
				names.add(c.getSimpleName());
			}
		}
		return names;
	}

	@Test
	public void theGateNamesProcessors() throws Exception {
		for (String id : new String[] { "6502:LE:16:default", "65C02:LE:16:default",
			"6502:LE:16:nmos", "6502:LE:16:2a03", "6502:LE:16:2a03undoc", "6502:LE:16:undoc",
			"6502:LE:16:65c02", "6510:LE:16:default", "6510:LE:16:undoc", "SPC700:LE:16:retro" }) {
			Program p = program(id);
			assertTrue(id, AnalyzerGates.is6502OrSpc700(p));
			assertTrue(id, new JumpTableBoundAnalyzer().canAnalyze(p));
		}
		for (String id : new String[] { "TMS9900:BE:16:retro", "6809:BE:16:default",
			"z80:LE:16:default", "65816:LE:24:retro" }) {
			assertFalse(id, AnalyzerGates.is6502OrSpc700(program(id)));
		}
	}

	/** The analyzers for the TMS9900, and the scan that replaces a stock one (grm-1.12.37). No other may run on it. */
	@Test
	public void onlyItsOwnAnalyzersRunOnAPlainTms9900Program() throws Exception {
		assertTrue("the search finds this extension's analyzers",
			accepting(program("6502:LE:16:nmos")).size() > 10);
		assertEquals(Set.of("ContiguousFunctionJumpAnalyzer",
			"ContiguousFunctionJumpInstructionAnalyzer", "TiPabAnalyzer", "TiStaleErrorsAnalyzer", "TiStringAnalyzer", "TmsFunctionBodiesAnalyzer",
			"TmsInlineWordsAnalyzer", "TmsJumpTableAnalyzer",
			"TmsJumpTableOverrideAnalyzer", "TmsLinkedCallsAnalyzer", "TmsPortsAnalyzer",
			"TmsWorkspaceAnalyzer"),
			accepting(program("TMS9900:BE:16:retro")));
	}

	/** The same for GPL, the TI-99/4A's byte code. */
	@Test
	public void onlyItsOwnAnalyzerRunsOnAPlainGplProgram() throws Exception {
		assertEquals(Set.of("GplArgumentDataAnalyzer", "GplCaseAnalyzer", "GplInlineBytesAnalyzer",
			"GplXmlAnalyzer", "TiPabAnalyzer", "TiStaleErrorsAnalyzer", "TiStringAnalyzer"), accepting(program("GPL:BE:16:retro")));
	}
}
