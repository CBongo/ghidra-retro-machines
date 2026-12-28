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
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import java.util.List;
import java.util.Set;

import org.junit.Test;

import ghidra.app.util.importer.MessageLog;
import ghidra.program.database.ProgramBuilder;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.task.TaskMonitor;

import retromachines.dispatch.InterpreterDetector.Effect;
import retromachines.dispatch.InterpreterDetector.Interpreter;
import retromachines.support.AbstractBundledLanguageTest;

/** grm-ljnv: {@link InterpreterDetector} over small synthetic 6502 programs. */
public class InterpreterDetectorTest extends AbstractBundledLanguageTest {

	private ProgramBuilder builder;

	private void create() throws Exception {
		builder = newBuilder("Test", "6502:LE:16:nmos");
		uninitializedRam(builder, ".ram", "0x0", 0x800);
		builder.createMemory(".text", "0x8000", 0x8000);
	}

	private void code(long at, String bytes) throws Exception {
		builder.setBytes(hex(at), bytes, true);
	}

	private Address addr(long offset) {
		return builder.addr(hex(offset));
	}

	private Interpreter only() throws Exception {
		List<Interpreter> found =
			InterpreterDetector.find(builder.getProgram(), TaskMonitor.DUMMY);
		assertEquals(found.toString(), 1, found.size());
		return found.get(0);
	}

	/** Romance of the Three Kingdoms II, E517: split tables, one program counter in $06. */
	private void virtualMachine() throws Exception {
		create();
		code(0x8000, "a0 00 b1 06 e6 06 d0 02 e6 07 aa bd 00 82 85 00 bd 00 83 85 01 6c 00 00");
		builder.setBytes("0x8200", "40 00 20 60", false);
		builder.setBytes("0x8300", "84 84 84 84", false);
		// 1: LDA ($06),Y / STA $10 / INY / LDA ($06),Y / STA $11 / JSR $8410 -> JMP ($0010)
		code(0x8400, "b1 06 85 10 c8 b1 06 85 11 20 10 84 4c 00 80");
		code(0x8410, "6c 10 00");
		// 2: load $06/$07 from the stream
		code(0x8420, "b1 06 aa c8 b1 06 86 06 85 07 4c 00 80");
		code(0x8440, "e6 08 4c 00 80");
		code(0x8460, "60");
	}

	@Test
	public void aVirtualMachineNamesItsNativeCallAndGoto() throws Exception {
		virtualMachine();
		Interpreter i = only();
		assertTrue(i.isInterpreter());
		assertEquals(addr(0x8002), i.fetch());
		assertEquals(addr(0x8015), i.jump());
		assertEquals(0x06, i.cell());
		assertEquals(addr(0x8200), i.table());
		assertEquals(addr(0x8300), i.highTable());
		assertEquals(Set.of(0, 1, 2, 3), i.handlers().keySet());
		assertEquals(Set.of(1), i.opcodes(Effect.NATIVE));
		assertEquals(Set.of(2), i.opcodes(Effect.GOTO));
	}

	@Test
	public void theAnalyzerCommentsTheJumpOnce() throws Exception {
		virtualMachine();
		Program program = builder.getProgram();
		for (int run = 0; run < 2; run++) {
			inTx(program, "analyze", () -> new BytecodeInterpreterAnalyzer().added(program,
				new AddressSet(program.getMemory()), TaskMonitor.DUMMY, new MessageLog()));
		}
		assertEquals("bytecode interpreter: table 8200 (high bytes at 8300), stream pointer $06, " +
			"4 opcodes; native call: 01; goto: 02 (grm-ljnv)",
			program.getListing().getComment(CommentType.PRE, addr(0x8015)));
	}

	/** Mega Man 2, 8592: a fetch routine, then a table inline after JSR to a jump engine. */
	@Test
	public void aFetchRoutineAndAnInlineTable() throws Exception {
		create();
		code(0x8100, "a0 00 b1 f0 aa a9 01 18 65 f0 85 f0 a9 00 65 f1 85 f1 8a 60");
		builder.createFunction("0x8100");
		// TXA / ASL A / TAY / INY / PLA / STA $f4 / PLA / STA $f5 / LDA ($f4),Y ... JMP ($00f4)
		code(0x8150, "8a 0a a8 c8 68 85 f4 68 85 f5 b1 f4 aa c8 b1 f4 85 f5 86 f4 6c f4 00");
		// 0: the pointer is loaded with two more bytes from the fetch routine
		code(0x8400, "20 00 81 85 10 20 00 81 85 f1 a5 10 85 f0 4c 00 80");
		code(0x8420, "20 00 81 85 11 4c 00 80");
		code(0x8440, "60");
		builder.setBytes("0x8006", "00 84 20 84 40 84", false);
		code(0x8000, "20 00 81 20 50 81");
		Interpreter i = only();
		assertTrue(i.isInterpreter());
		assertEquals(0xf0, i.cell());
		assertEquals(addr(0x8006), i.table());
		assertEquals(Set.of(0, 1, 2), i.handlers().keySet());
		assertEquals(Set.of(0), i.opcodes(Effect.GOTO));
	}

	/** An object's state byte also selects a handler, but nothing reads on through the pointer. */
	@Test
	public void anObjectStateMachineIsNotAnInterpreter() throws Exception {
		create();
		code(0x8000, "a0 00 b1 06 0a aa bd 00 82 85 00 bd 01 82 85 01 6c 00 00");
		builder.setBytes("0x8200", "00 84 20 84 40 84", false);
		code(0x8400, "a9 01 a0 00 91 06 60"); // next state
		code(0x8420, "a0 03 b1 06 85 10 60"); // read a field
		code(0x8440, "a5 20 85 06 a5 21 85 07 60"); // next object
		Interpreter i = only();
		assertEquals(3, i.handlers().size());
		assertFalse(i.isInterpreter());
	}

	/** Adventure Island, C94D: LDA #$ff / SBC byte / ASL A / TAY, so slot 0 is opcode ff. */
	@Test
	public void aComplementedIndexCountsDown() throws Exception {
		create();
		code(0x8000, "a0 00 b1 06 85 fc c8 38 a9 ff e5 fc 0a a8 b9 01 82 48 b9 00 82 48 60");
		builder.setBytes("0x8200", "ff 83 1f 84 3f 84", false);
		builder.createMemoryReference("0x8016", "0x8400", RefType.COMPUTED_JUMP,
			SourceType.ANALYSIS);
		code(0x8400, "b1 06 aa c8 b1 06 86 06 85 07 60");
		code(0x8420, "60");
		code(0x8440, "60");
		Interpreter i = only();
		assertEquals(Set.of(0xff, 0xfe, 0xfd), i.handlers().keySet());
		assertEquals(Set.of(0xff), i.opcodes(Effect.GOTO));
	}

	/** Contra, 826E: the two bits that select the handler are not the whole opcode. */
	@Test
	public void aMaskedByteGivesSlots() throws Exception {
		create();
		code(0x8000, "a0 00 b1 06 c8 29 30 4a 4a 4a aa bd 00 82 85 00 bd 01 82 85 01 6c 00 00");
		builder.setBytes("0x8200", "00 84 20 84 40 84", false);
		code(0x8400, "b1 06 aa c8 b1 06 86 06 85 07 60");
		code(0x8420, "60");
		code(0x8440, "60");
		Interpreter i = only();
		assertTrue(i.slots());
		assertTrue(BytecodeInterpreterAnalyzer.describe(i),
			BytecodeInterpreterAnalyzer.describe(i).contains("3 slots; goto: 00"));
	}

	/** SEC / SBC #$e0 before the table: slot 0 is opcode e0. */
	@Test
	public void aBiasedIndexGivesTheOpcodeAsWritten() throws Exception {
		create();
		code(0x8000, "a0 00 b1 06 c8 38 e9 e0 0a aa bd 00 82 85 00 bd 01 82 85 01 6c 00 00");
		builder.setBytes("0x8200", "00 84 20 84 40 84", false);
		code(0x8400, "b1 06 aa c8 b1 06 86 06 85 07 60");
		code(0x8420, "60");
		code(0x8440, "60");
		Interpreter i = only();
		assertEquals(Set.of(0xe0, 0xe1, 0xe2), i.handlers().keySet());
		assertEquals(Set.of(0xe0), i.opcodes(Effect.GOTO));
		assertTrue(i.isInterpreter());
	}
}
