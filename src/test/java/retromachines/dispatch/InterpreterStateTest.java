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

import static org.junit.Assert.*;

import org.junit.Before;
import org.junit.Test;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.database.ProgramBuilder;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.data.ByteDataType;
import ghidra.program.model.data.DWordDataType;
import ghidra.program.model.data.DataTypeComponent;
import ghidra.program.model.data.Structure;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.NumericUtilities;
import ghidra.util.task.TaskMonitor;

import retromachines.descriptor.DescriptorHints;
import retromachines.nes.NesRomLoader;
import retromachines.support.AbstractBundledLanguageTest;

/**
 * grm-m36q.5: the state of the voices of a music driver in the shape of Mega Man 2's. Three blocks
 * of $10 bytes at $0500, the current one through $EC, and the stream position at its start.
 */
public class InterpreterStateTest extends AbstractBundledLanguageTest {

	private static final String TYPE = "/Bytecode state/music_voice";

	private Program program;

	@Before
	public void build() throws Exception {
		ProgramBuilder builder = newBuilder("Test", "6502:LE:16:nmos");
		uninitializedRam(builder, ".ram", "0x0", 0x800);
		builder.createMemory(".text", "0x8000", 0x1000);
		// $ec = $0500, $ee = 3; for each voice: JSR $8100, and add $10 to $ec
		builder.setBytes("0x8000", "a2 00 a0 05 86 ec 84 ed a9 03 85 ee 20 00 81 c6 ee f0 10 18" +
			" a9 10 65 ec 85 ec a9 00 65 ed 85 ed 4c 0c 80 60", true);
		builder.setBytes("0x8100",
			"20 00 82 aa bd 00 83 85 00 bd 05 83 85 01 6c 00 00", true);
		// the next byte of the stream
		builder.setBytes("0x8200", "a0 00 b1 ec 85 f0 c8 b1 ec 85 f1 88 b1 f0 aa a9 01 18 65 f0" +
			" 91 ec a9 00 65 f1 c8 91 ec 8a 60", true);
		builder.setBytes("0x8300", "00 20 40 60 80 84 84 84 84 84", false);
		builder.setBytes("0x8400", "20 00 82 a0 04 91 ec 4c 00 81", true);
		builder.setBytes("0x8420", "20 00 82 a0 06 91 ec 4c 00 81", true);
		builder.setBytes("0x8440", "60", true);
		builder.setBytes("0x8460", "a0 04 b1 ec a0 07 91 ec 4c 00 81", true);
		// a goto: the operand word becomes the position
		builder.setBytes("0x8480", "20 00 82 85 f4 20 00 82 a0 01 91 ec 88 a5 f4 91 ec 4c 00 81",
			true);
		for (String at : new String[] { "0x8000", "0x8100", "0x8200", "0x8400" }) {
			builder.createFunction(at);
		}
		program = builder.getProgram();
	}

	private void analyze(String voice) throws Exception {
		inTx(program, "hint", () -> program.getOptions(Program.PROGRAM_INFO)
				.setString(DescriptorHints.INTERPRETERS_PROPERTY, """
						{ "interpreters": [ { "table": 33536, "name": "music", "opcodes": [
						  { "opcode": 0, "name": "tempo",
						    "operands": [ { "offset": 1, "name": "tempo" } ] } ],
						  %s "provenance": "p" } ] }""".formatted(voice)));
		inTx(program, "analyze", () -> new BytecodeInterpreterAnalyzer().added(program,
			new AddressSet(program.getMemory()), TaskMonitor.DUMMY, new MessageLog()));
	}

	private Address at(long offset) {
		return program.getAddressFactory().getDefaultAddressSpace().getAddress(offset);
	}

	private String typeAt(long offset) {
		Data d = program.getListing().getDefinedDataAt(at(offset));
		return d == null ? null : d.getDataType().getName();
	}

	private Structure voice() {
		return (Structure) program.getDataTypeManager().getDataType(TYPE);
	}

	private String field(int offset) {
		DataTypeComponent c = voice().getComponentAt(offset);
		return c.getFieldName() + " " + c.getLength();
	}

	@Test
	public void eachVoiceHasABlock() throws Exception {
		analyze("");
		assertEquals("music_voice[3]", typeAt(0x500));
		assertEquals("music_voice *16", typeAt(0xec));
		assertEquals("music_voice_ptr",
			program.getSymbolTable().getPrimarySymbol(at(0xec)).getName());
		assertEquals(0x10, voice().getLength());
		assertEquals("stream 2", field(0));
		assertEquals("tempo 1", field(4)); // the name of the operand it is set to
		assertEquals("field_06 1", field(6));
		assertEquals("field_07 1", field(7));
		assertEquals("written by opcode 00 tempo; read by opcode 03",
			voice().getComponentAt(4).getComment());
	}

	@Test
	public void theDescriptorWins() throws Exception {
		analyze("""
				"voice": { "count": 2, "fields": [ { "offset": 6, "name": "pitch", "size": 2 } ] },""");
		assertEquals("music_voice[2]", typeAt(0x500));
		assertEquals("pitch 2", field(6));
		assertEquals("tempo 1", field(4));
	}

	@Test
	public void theTypesOfTheUserStay() throws Exception {
		inTx(program, "user", () -> {
			program.getListing().createData(at(0x512), DWordDataType.dataType);
			program.getSymbolTable().createLabel(at(0xec), "mine", SourceType.USER_DEFINED);
		});
		analyze("");
		assertNull(typeAt(0x500));
		assertEquals("dword", typeAt(0x512));
		assertEquals("mine", program.getSymbolTable().getPrimarySymbol(at(0xec)).getName());
	}

	@Test
	public void anEditedStructureStaysAndAnOldOneIsReplaced() throws Exception {
		analyze("");
		analyze("""
				"voice": { "fields": [ { "offset": 6, "name": "pitch" } ] },""");
		assertEquals("pitch 1", field(6));
		assertEquals("music_voice[3]", typeAt(0x500));
		inTx(program, "user", () -> voice().replaceAtOffset(8, ByteDataType.dataType, 1, "mine", ""));
		analyze("");
		assertEquals("mine 1", field(8));
		assertEquals("pitch 1", field(6));
	}

	/** grm-m36q.2: the document says what is known, and leaves a blank for the rest. */
	@Test
	public void theDocumentSaysWhatIsKnown() throws Exception {
		analyze("");
		String text = InterpreterDocument.of(program, null, false, TaskMonitor.DUMMY);
		assertContains(text, "\n## music\n");
		assertContains(text, "- **What it is for**: _(not known: fill in)_.");
		assertContains(text, "| `00` | tempo | 2 |  | `8400` | `voice.tempo = tempo` |");
		assertContains(text, "| `03` | (store) | 1 |  | `8460` | `byte[$ec + 7] = voice.tempo` |");
		assertContains(text, "There are 3 voices. Each has a block of `0x10` bytes");
		assertContains(text, "| `04` | 1 | `tempo` | opcode 00 tempo | opcode 03 |  |");
		assertFalse(text.contains("```c"));
	}

	@Test
	public void theDocumentCanBeOfOneAddress() throws Exception {
		assertNull(InterpreterDocument.of(program, at(0x8000), false, TaskMonitor.DUMMY));
		String text = InterpreterDocument.of(program, at(0x8100), true, TaskMonitor.DUMMY);
		assertContains(text, "## Interpreter with table 8300");
		assertContains(text, "```c");
	}

	/** An interpreter without a goto is not reported, but it is documented when asked for. */
	@Test
	public void aDoubtfulInterpreterIsDocumentedOnRequest() throws Exception {
		inTx(program, "no goto", () -> {
			program.getListing().clearCodeUnits(at(0x8480), at(0x8495), false);
			program.getMemory().setByte(at(0x8480), (byte) 0x60);
			new DisassembleCommand(at(0x8480), null, false)
					.applyTo(program);
		});
		assertNull(InterpreterDocument.of(program, null, false, TaskMonitor.DUMMY));
		assertContains(InterpreterDocument.of(program, at(0x810e), false, TaskMonitor.DUMMY),
			"does not take this for an interpreter");
	}

	/** What the interpreter is for when the handler of opcode 2 is {@code code}. */
	private String purposeWith(String code) throws Exception {
		inTx(program, "handler", () -> {
			program.setExecutableFormat(NesRomLoader.NAME);
			program.getListing().clearCodeUnits(at(0x8440), at(0x844f), false);
			program.getMemory().setBytes(at(0x8440), NumericUtilities
					.convertStringToBytes(code.replace(" ", "")));
			new DisassembleCommand(at(0x8440), null, true).applyTo(program);
		});
		return InterpreterPurpose.of(program,
			InterpreterDetector.find(program, TaskMonitor.DUMMY).get(0), false, false,
			TaskMonitor.DUMMY);
	}

	/** grm-m36q.24: the registers that the handlers write tell what it is for. */
	@Test
	public void aSoundDriverWritesTheChannels() throws Exception {
		assertEquals("sound: writes $4000, $4015", purposeWith("8d 00 40 8d 15 40 60"));
	}

	/** grm-m36q.24, Dragon Ball Z II: a script that switches the sound off is no sound driver. */
	@Test
	public void theChannelSwitchAloneSaysNothing() throws Exception {
		assertNull(purposeWith("8d 15 40 60"));
	}

	/** grm-m36q.24, River City Ransom c854. */
	@Test
	public void aPictureScriptWritesThePictureChip() throws Exception {
		assertEquals("picture: writes $2006, $2007", purposeWith("8d 06 20 8d 07 20 60"));
	}

	/** grm-m36q.24: turning the picture off, or reading a register, says nothing. */
	@Test
	public void theControlRegistersAndReadsSayNothing() throws Exception {
		assertNull(purposeWith("8d 01 20 ad 00 40 60"));
	}

	/** grm-m36q.24: names say what it is for; one made before that was known changes. */
	@Test
	public void aNameFollowsThePurpose() throws Exception {
		assertEquals("bytecode_", InterpreterPurpose.prefix(null));
		assertEquals("sound_", InterpreterPurpose.prefix(purposeWith("8d 00 40 60")));
		assertEquals("script_", InterpreterPurpose.prefix("general script: has a stack"));
		inTx(program, "label", () -> {
			InterpreterPurpose.label(program, at(0x8500), "bytecode_8500");
			InterpreterPurpose.label(program, at(0x8500), "sound_8500");
			program.getSymbolTable().createLabel(at(0x8501), "bytecode_8501",
				SourceType.USER_DEFINED);
			InterpreterPurpose.label(program, at(0x8501), "sound_8501");
		});
		assertEquals(1, program.getSymbolTable().getSymbols(at(0x8500)).length);
		assertEquals("sound_8500",
			program.getSymbolTable().getPrimarySymbol(at(0x8500)).getName());
		assertEquals("bytecode_8501",
			program.getSymbolTable().getPrimarySymbol(at(0x8501)).getName());
	}

	private static void assertContains(String text, String part) {
		assertTrue(text, text.contains(part));
	}
}
