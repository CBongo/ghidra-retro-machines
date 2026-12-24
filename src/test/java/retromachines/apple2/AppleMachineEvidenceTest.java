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
package retromachines.apple2;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import java.util.ArrayList;
import java.util.List;

import javax.swing.JComboBox;

import org.junit.Test;

import ghidra.app.util.Option;
import ghidra.app.util.bin.ByteArrayProvider;
import ghidra.app.util.bin.ByteProvider;
import ghidra.app.util.opinion.LoadSpec;
import ghidra.formats.gfilesystem.FSRL;
import retromachines.apple2.AppleProgramLoader.Machine;

import retromachines.support.AbstractBundledLanguageTest;
import retromachines.support.ChoiceOption;
/** The evidence-based Apple machine default (bead grm-1.10.24). */
public class AppleMachineEvidenceTest extends AbstractBundledLanguageTest {

	private static final int BASE = 0x0800;
	private static final String NMOS = "6502:LE:16:nmos";
	private static final String CMOS = "6502:LE:16:65c02";
	private static final String W65816 = "65816:LE:24:retro";

	private static byte[] code(int... values) {
		byte[] b = new byte[values.length];
		for (int i = 0; i < b.length; i++) {
			b[i] = (byte) values[i];
		}
		return b;
	}

	private static Machine machineOf(byte[] code, long container) {
		return AppleMachineEvidence.classify(code, BASE, BASE, container).machine();
	}

	/** LDA #1; STA $10; RTS, then 65C02 bytes after the RTS, which are never reached. */
	@Test
	public void nmosProgramIsTheUnenhancedIIe() {
		byte[] code = code(0xA9, 0x01, 0x85, 0x10, 0x60, 0xDA, 0xFA, 0x80, 0x00);
		AppleMachineEvidence.Result r = AppleMachineEvidence.classify(code, BASE, BASE, -1);
		assertEquals(Machine.IIE, r.machine());
		assertTrue(r.rule(), r.rule().contains("no evidence"));
	}

	@Test
	public void reached65c02OpcodesGiveTheEnhancedIIe() {
		// LDA #1; PHX; STZ $10; BRA +0; RTS
		byte[] code = code(0xA9, 0x01, 0xDA, 0x64, 0x10, 0x80, 0x00, 0x60);
		AppleMachineEvidence.Result r = AppleMachineEvidence.classify(code, BASE, BASE, -1);
		assertEquals(Machine.IIE_ENHANCED, r.machine());
		assertTrue(r.rule(), r.rule().contains("3 reached"));
		assertEquals(3, AppleMachineEvidence.scan(code, BASE, BASE).hits());
	}

	@Test
	public void the65c02ModesAreEvidence() {
		// INC A; DEC A (two hits)
		assertEquals(Machine.IIE_ENHANCED, machineOf(code(0x1A, 0x3A, 0x60), -1));
		// LDA ($10); BIT #1
		assertEquals(Machine.IIE_ENHANCED, machineOf(code(0xB2, 0x10, 0x89, 0x01, 0x60), -1));
		// TSB $10; TRB $10
		assertEquals(Machine.IIE_ENHANCED, machineOf(code(0x04, 0x10, 0x14, 0x10, 0x60), -1));
		// JMP ($1234,X) ends the path but is itself evidence; with STZ abs it makes two
		assertEquals(Machine.IIE_ENHANCED, machineOf(code(0x9C, 0x00, 0x30, 0x7C, 0x00, 0x09), -1));
	}

	@Test
	public void oneHitIsNotEnough() {
		AppleMachineEvidence.Result r = AppleMachineEvidence.classify(
			code(0xDA, 0x60), BASE, BASE, -1);
		assertEquals(Machine.IIE, r.machine());
		assertTrue(r.rule(), r.rule().contains("only one"));
	}

	@Test
	public void unreachedCmosBytesAreIgnored() {
		// JMP past the data; PHX PHX PHX live between, never executed
		byte[] code = code(0x4C, 0x06, 0x08, 0xDA, 0xDA, 0xDA, 0x60);
		assertEquals(Machine.IIE, machineOf(code, -1));
		// RTS then data, and a path ended by an NMOS-illegal opcode ($02 is a JAM)
		assertEquals(Machine.IIE, machineOf(code(0x02, 0xDA, 0xDA, 0xDA), -1));
	}

	@Test
	public void flowFollowsBranchesAndCalls() {
		// JSR $0809; RTS; (pad); at $0809: PHX PLX RTS -- reached only through the call
		byte[] code = code(0x20, 0x09, 0x08, 0x60, 0, 0, 0, 0, 0, 0xDA, 0xFA, 0x60);
		assertEquals(Machine.IIE_ENHANCED, machineOf(code, -1));
		// BNE over data to the code that holds the evidence; the fall-through is data
		byte[] branch = code(0xD0, 0x02, 0x00, 0x00, 0x5A, 0x7A, 0x60);
		assertEquals(Machine.IIE_ENHANCED, machineOf(branch, -1));
	}

	@Test
	public void mliCallSkipsItsInlineParameters() {
		// JSR $BF00; cmd $DA; params $DA $DA; RTS. Without the skip the three data bytes are PHX x3.
		byte[] code = code(0x20, 0x00, 0xBF, 0xDA, 0xDA, 0xDA, 0x60);
		assertEquals(Machine.IIE, machineOf(code, -1));
	}

	@Test
	public void callToUnknownCodeDoesNotFallThroughIntoInlineArguments() {
		// Ultima V STARTUP's shape: JSR $D006 (a loader outside the image) then the ASCII filename
		// "ZRZR" and a terminator: Z = $5A PHY, R = $52 EOR (zp). Fall-through would count them.
		byte[] code = code(0x20, 0x06, 0xD0, 0x5A, 0x52, 0x5A, 0x52, 0x00);
		assertEquals(Machine.IIE, machineOf(code, -1));
		// A Monitor ROM call returns normally, so the code after it is still scanned.
		byte[] monitor = code(0x20, 0xED, 0xFD, 0xDA, 0xFA, 0x60);
		assertEquals(Machine.IIE_ENHANCED, machineOf(monitor, -1));
	}

	@Test
	public void noEntryMeansNoScan() {
		byte[] code = code(0xDA, 0xFA, 0x60);
		assertEquals(Machine.IIE, AppleMachineEvidence.classify(code, BASE, -1, -1).machine());
		assertEquals(Machine.IIE, AppleMachineEvidence.classify(null, 0, -1, -1).machine());
	}

	@Test
	public void an800kContainerIsTheIIc() {
		byte[] nmos = code(0x60);
		AppleMachineEvidence.Result r = AppleMachineEvidence.classify(nmos, BASE, BASE,
			AppleMachineEvidence.DISK_800K);
		assertEquals(Machine.IIC, r.machine());
		assertTrue(r.rule(), r.rule().contains("800K"));
		// A .2mg image is the same disk behind a 64-byte header.
		assertEquals(Machine.IIC, machineOf(nmos, AppleMachineEvidence.DISK_800K_2MG));
		// A 140K container is not evidence.
		assertEquals(Machine.IIE, machineOf(nmos, 143360));
		// The container beats 65C02 evidence: both are 65C02, and the IIc is the 800K machine.
		assertEquals(Machine.IIC, machineOf(code(0xDA, 0xFA, 0x60), AppleMachineEvidence.DISK_800K));
	}

	@Test
	public void the800kRuleWalksTheFsrlChain() throws Exception {
		FSRL inPo = FSRL.fromString("file:///c:/disks/a.zip|zip://GAME.PO|prodos://HELLO");
		List<String> asked = new ArrayList<>();
		long found = AppleMachineEvidence.find800kContainer(inPo, c -> {
			asked.add(c.toString());
			return c.getName().equals("GAME.PO") ? AppleMachineEvidence.DISK_800K : 1234;
		});
		assertEquals(AppleMachineEvidence.DISK_800K, found);
		assertEquals(1, asked.size());
		// Two levels up: a zip holding an image of a 800K disk that itself holds the file.
		assertEquals(AppleMachineEvidence.DISK_800K, AppleMachineEvidence.find800kContainer(
			FSRL.fromString("file:///x.zip|zip://GAME.PO|prodos://DIR|dos://F"),
			c -> c.getName().equals("GAME.PO") ? AppleMachineEvidence.DISK_800K : 1));
		assertEquals(-1, AppleMachineEvidence.find800kContainer(inPo, c -> 143360));
		// A top-level file has no container; an unknown length (negative) skips the rule.
		assertEquals(-1, AppleMachineEvidence.find800kContainer(
			FSRL.fromString("file:///c:/a.bin"), c -> AppleMachineEvidence.DISK_800K));
		assertEquals(-1, AppleMachineEvidence.find800kContainer(inPo, c -> -1));
		assertEquals(-1, AppleMachineEvidence.containerLength(new ByteArrayProvider("x", new byte[1])));
	}

	// ---- loader wiring ----

	private static ByteProvider provider(String name, byte[] bytes) {
		return new ByteArrayProvider(name, bytes);
	}

	private static LoadSpec specFor(ByteProvider p, String language) throws Exception {
		for (LoadSpec s : new AppleProgramLoader().findSupportedLoadSpecs(p)) {
			if (s.getLanguageCompilerSpec().languageID.getIdAsString().equals(language)) {
				return s;
			}
		}
		throw new AssertionError("no spec for " + language);
	}

	private static void setMachine(List<Option> options, String value) {
		for (Option o : options) {
			if (o.getName().equals(AppleProgramLoader.MACHINE_OPTION_NAME)) {
				o.setValue(value);
			}
		}
	}

	@Test
	public void preferredSpecFollowsTheEvidence() throws Exception {
		ByteProvider nmos = provider("A#060800", code(0xA9, 0x01, 0x60));
		assertTrue(specFor(nmos, NMOS).isPreferred());
		assertTrue(!specFor(nmos, CMOS).isPreferred());
		ByteProvider cmos = provider("A#060800", code(0xDA, 0xFA, 0x60));
		assertTrue(!specFor(cmos, NMOS).isPreferred());
		assertTrue(specFor(cmos, CMOS).isPreferred());
	}

	@Test
	public void explicitMachineMustMatchTheLanguage() throws Exception {
		AppleProgramLoader loader = new AppleProgramLoader();
		ByteProvider p = provider("A#060800", code(0xA9, 0x01, 0x60));
		LoadSpec nmos = specFor(p, NMOS);
		LoadSpec cmos = specFor(p, CMOS);
		List<Option> options = loader.getDefaultOptions(p, nmos, null, true, false);
		// auto never conflicts with the language
		assertNull(loader.validateOptions(p, nmos, options, null));
		assertNull(loader.validateOptions(p, cmos, options, null));
		setMachine(options, "iic");
		String error = loader.validateOptions(p, nmos, options, null);
		assertNotNull(error);
		assertTrue(error, error.contains("65C02"));
		assertNull(loader.validateOptions(p, cmos, options, null));
		// the explicit option overrides evidence: an NMOS program may still be built as a IIc
		setMachine(options, "iie");
		assertNull(loader.validateOptions(p, nmos, options, null));
		error = loader.validateOptions(p, cmos, options, null);
		assertNotNull(error);
		assertTrue(error, error.contains("NMOS"));
		setMachine(options, "iigs");
		error = loader.validateOptions(p, nmos, options, null);
		assertNotNull(error);
		assertTrue(error, error.contains("65816"));
		assertNull(loader.validateOptions(p, specFor(p, W65816), options, null));
		setMachine(options, "bogus");
		assertTrue(loader.validateOptions(p, nmos, options, null).contains("expected"));
	}

	// ---- the IIgs rule (grm-1.10.13) ----

	/** CLC; XCE; REP #$30; RTS: the opening of a native-mode 65816 program. */
	@Test
	public void clcXceAtTheEntryIsIIgsEvidence() {
		byte[] gs = code(0x18, 0xFB, 0xC2, 0x30, 0x60);
		AppleMachineEvidence.Result r = AppleMachineEvidence.classify(gs, BASE, BASE, -1);
		assertEquals(Machine.IIGS, r.machine());
		assertTrue(r.rule(), r.rule().contains("$FB"));
		// SEC; XCE also counts (back to emulation), as does a lone REP #$30 / SEP #$20.
		assertEquals(Machine.IIGS, machineOf(code(0x38, 0xFB, 0x60), -1));
		assertEquals(Machine.IIGS, machineOf(code(0xC2, 0x30, 0x60), -1));
		assertEquals(Machine.IIGS, machineOf(code(0xE2, 0x20, 0x60), -1));
		assertEquals(Machine.IIGS, machineOf(code(0xA9, 0x01, 0xE2, 0x10, 0x60), -1));
		// An 800K disk image no longer wins over the evidence.
		assertEquals(Machine.IIGS, machineOf(gs, AppleMachineEvidence.DISK_800K));
	}

	/** The rule is deliberately narrow: stray bytes must not move the machine. */
	@Test
	public void strayBytesAreNotIIgsEvidence() {
		// XCE with no CLC/SEC before it; REP/SEP with an unusual operand; $FB / $C2 after an RTS.
		assertEquals(Machine.IIE, machineOf(code(0xA9, 0x01, 0xFB, 0x60), -1));
		assertEquals(Machine.IIE, machineOf(code(0xC2, 0x07, 0x60), -1));
		assertEquals(Machine.IIE, machineOf(code(0xE2, 0x00, 0x60), -1));
		assertEquals(Machine.IIE, machineOf(code(0x60, 0x18, 0xFB, 0xC2, 0x30), -1));
		// Operand missing at the end of the image.
		assertEquals(Machine.IIE, machineOf(code(0xEA, 0xC2), -1));
		// The 800K rule still gives the IIc without evidence.
		assertEquals(Machine.IIC, machineOf(code(0xA9, 0x01, 0x60), AppleMachineEvidence.DISK_800K));
	}

	@Test
	public void s16AndExeFileTypesAreIIgsEvidenceWithoutAScan() {
		for (int type : new int[] { 0xB3, 0xB5 }) {
			AppleMachineEvidence.Result r =
				AppleMachineEvidence.classify(null, 0, -1, -1, type);
			assertEquals(Machine.IIGS, r.machine());
			assertTrue(r.rule(), r.rule().contains("OMF"));
		}
		// Other types are no evidence; the file type outranks the 800K container.
		assertEquals(Machine.IIE, AppleMachineEvidence.classify(null, 0, -1, -1, 0xFF).machine());
		assertEquals(Machine.IIC, AppleMachineEvidence.classify(null, 0, -1,
			AppleMachineEvidence.DISK_800K, 0xFF).machine());
		assertEquals(Machine.IIGS, AppleMachineEvidence.classify(null, 0, -1,
			AppleMachineEvidence.DISK_800K, 0xB3).machine());
	}

	@Test
	public void anS16NamedFileOffersAPreferredIIgsSpec() throws Exception {
		ByteProvider s16 = provider("GAME#B30000", new byte[64]);
		assertEquals(-1, AppleProgramFile.declaredType(provider("plain.bin", new byte[4])));
		assertEquals(0xB3, AppleProgramFile.declaredType(s16));
		// The loader does not claim S16 yet (grm-1.10.14), so the spec is not claimed either; but
		// the IIgs spec is the preferred one, and Machine=auto resolves to the IIgs.
		assertTrue(specFor(s16, W65816).isPreferred());
		assertTrue(!specFor(s16, NMOS).isPreferred());
		assertEquals(Machine.IIGS, AppleProgramLoader.evidenceFor(s16).machine());
	}

	@Test
	public void bareLoadAndBinFilesWithIIgsEntryCodeDefaultToTheIIgs() throws Exception {
		ByteProvider gs = provider("A#060800", code(0x18, 0xFB, 0xC2, 0x30, 0x60));
		assertTrue(specFor(gs, W65816).isPreferred());
		assertEquals(Machine.IIGS, AppleProgramLoader.evidenceFor(gs).machine());
	}

	/** grm-m8cc: every machine is in the list, and each value passes under its own CPU's language. */
	@Test
	public void theMachineIsChosenFromAList() throws Exception {
		AppleProgramLoader loader = new AppleProgramLoader();
		ByteProvider p = provider("A#060800", code(0xA9, 0x01, 0x60));
		JComboBox<?> list = (JComboBox<?>) loader
				.getDefaultOptions(p, specFor(p, NMOS), null, true, false)
				.stream()
				.filter(o -> o.getName().equals(AppleProgramLoader.MACHINE_OPTION_NAME))
				.findFirst().orElseThrow().copy().getCustomEditorComponent(null);
		List<String> labels = new ArrayList<>();
		String[] languages = { NMOS, NMOS, CMOS, CMOS, W65816 };
		for (int i = 0; i < list.getItemCount(); i++) {
			ChoiceOption.Choice choice = (ChoiceOption.Choice) list.getItemAt(i);
			labels.add(choice.label());
			LoadSpec spec = specFor(p, languages[i]);
			List<Option> options = loader.getDefaultOptions(p, spec, null, true, false);
			setMachine(options, choice.value());
			assertNull(choice.label(), loader.validateOptions(p, spec, options, null));
		}
		assertEquals(List.of("Auto-detect", "Apple IIe", "Apple IIe (enhanced)", "Apple IIc",
			"Apple IIgs"), labels);
	}

	@Test
	public void tooltipNamesWhatAutoPicked() throws Exception {
		AppleProgramLoader loader = new AppleProgramLoader();
		ByteProvider p = provider("A#060800", code(0xDA, 0xFA, 0x60));
		List<Option> options = loader.getDefaultOptions(p, specFor(p, CMOS), null, true, false);
		String text = options.stream()
				.filter(o -> o.getName().equals(AppleProgramLoader.MACHINE_OPTION_NAME))
				.findFirst().orElseThrow().getDescription();
		assertTrue(text, text.contains("enhanced"));
		assertTrue(text, text.contains("2 reached"));
	}
}
