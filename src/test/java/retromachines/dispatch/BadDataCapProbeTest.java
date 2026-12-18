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
package retromachines.dispatch;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotEquals;

import org.junit.Test;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.program.database.ProgramBuilder;
import ghidra.program.model.lang.Language;
import ghidra.program.model.lang.LanguageID;
import ghidra.program.util.DefaultLanguageService;
import ghidra.util.task.TaskMonitor;

import retromachines.support.AbstractBundledLanguageTest;
/**
 * {@link BadDataCapProbe}'s canary tells a capped decompile from an uncapped one (grm-949h.9).
 *
 * <p>The cap is set explicitly on each side rather than left at the stock default: the reference
 * machine's decompile.exe lifts only the DEFAULT (grm-6m24), and an explicit
 * {@code setMaxBadData} is honoured by every build, so both outcomes are tested on any machine.
 */
public class BadDataCapProbeTest extends AbstractBundledLanguageTest {

	private static Language language(String id) throws Exception {
		return DefaultLanguageService.getLanguageService().getLanguage(new LanguageID(id));
	}

	private static BadDataCapProbe.Cap probe(Language lang, int maxBadData) {
		return BadDataCapProbe.probe(lang, lang.getDefaultCompilerSpec(), (DecompInterface ifc) -> {
			DecompileOptions opts = new DecompileOptions();
			opts.setMaxBadData(maxBadData);
			ifc.setOptions(opts);
			// As SwitchAnalysisDecompileConfigurer does: the probe must cope with C output off.
			ifc.toggleCCode(false);
			ifc.toggleJumpLoads(true);
			ifc.setSimplificationStyle("decompile");
		}, TaskMonitor.DUMMY);
	}

	@Test
	public void capBelowTheCanarysBadDataIsEnforced() throws Exception {
		assertEquals(BadDataCapProbe.Cap.ENFORCED,
			probe(language("6502:LE:16:default"), BadDataCapProbe.UNITS - 1));
	}

	@Test
	public void unlimitedCapIsLifted() throws Exception {
		assertEquals(BadDataCapProbe.Cap.LIFTED,
			probe(language("6502:LE:16:default"), Integer.MAX_VALUE));
	}

	/** The language every NES board loads as (grm-yvmw), where the canary must be buildable. */
	@Test
	public void nesLanguageBuildsTheCanary() throws Exception {
		Language lang = language("6502:LE:16:2a03");
		assertEquals(BadDataCapProbe.Cap.ENFORCED, probe(lang, BadDataCapProbe.UNITS - 1));
		assertEquals(BadDataCapProbe.Cap.LIFTED, probe(lang, Integer.MAX_VALUE));
	}

	/**
	 * The production entry point, on a real program: stock switch settings (C output off) and a
	 * program's own compiler spec, both of which once made the canary inconclusive. Which of the two
	 * answers it gives depends on the installed decompile.exe, so only "conclusive" is asserted.
	 */
	@Test
	public void stockSettingsOnARealProgramAreConclusive() throws Exception {
		ProgramBuilder builder = newBuilder("bad-data cap host", "6502:LE:16:2a03");
		builder.createMemory("PRG", "0x8000", 0x100);
		assertNotEquals(BadDataCapProbe.Cap.UNKNOWN,
			BadDataCapProbe.stockCap(builder.getProgram(), TaskMonitor.DUMMY));
	}

	/** SPC700 decodes every opcode byte, so no canary can be built: callers keep probing. */
	@Test
	public void languageWithoutAnUndecodableByteIsUnknown() throws Exception {
		assertEquals(BadDataCapProbe.Cap.UNKNOWN,
			probe(language("SPC700:LE:16:retro"), Integer.MAX_VALUE));
	}
}
