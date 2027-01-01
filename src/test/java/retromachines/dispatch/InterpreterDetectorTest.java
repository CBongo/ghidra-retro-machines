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
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

import org.junit.Test;

import ghidra.app.util.importer.MessageLog;
import ghidra.program.database.ProgramBuilder;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.FlowOverride;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.task.TaskMonitor;

import retromachines.descriptor.DescriptorHints;
import retromachines.dispatch.BytecodeOpcode.Effect;
import retromachines.dispatch.BytecodeOpcode.LengthKind;
import retromachines.dispatch.BytecodeOpcode.Operand;
import retromachines.dispatch.InterpreterDetector.Interpreter;
import retromachines.flow.PopReturnHelperAnalyzer;
import retromachines.support.AbstractBundledLanguageTest;

/** grm-ljnv: {@link InterpreterDetector} over small synthetic 6502 programs. */
public class InterpreterDetectorTest extends AbstractBundledLanguageTest {

	private ProgramBuilder builder;
	private int textSize = 0x8000;

	private void create() throws Exception {
		builder = newBuilder("Test", "6502:LE:16:nmos");
		uninitializedRam(builder, ".ram", "0x0", 0x800);
		builder.createMemory(".text", "0x8000", textSize);
	}

	private void code(long at, String bytes) throws Exception {
		builder.setBytes(hex(at), bytes, true);
	}

	private Address addr(long offset) {
		return builder.addr(hex(offset));
	}

	private static Set<Integer> numbers(Interpreter i) {
		return i.opcodes().stream().map(BytecodeOpcode::opcode).collect(Collectors.toSet());
	}

	private Interpreter only() throws Exception {
		List<Interpreter> found =
			InterpreterDetector.find(builder.getProgram(), TaskMonitor.DUMMY);
		assertEquals(found.toString(), 1, found.size());
		return found.get(0);
	}

	/** Romance of the Three Kingdoms II, E517: split tables, one program counter in $06. */
	private void virtualMachine(String handler3) throws Exception {
		create();
		code(0x8000, "a0 00 b1 06 e6 06 d0 02 e6 07 aa bd 00 82 85 00 bd 00 83 85 01 6c 00 00");
		builder.setBytes("0x8200", "40 00 20 60", false);
		builder.setBytes("0x8300", "84 84 84 84", false);
		// 1: LDA ($06),Y / STA $10 / INY / LDA ($06),Y / STA $11 / JSR $8490 -> JMP ($0010), and
		// step over 2
		code(0x8400, "b1 06 85 10 c8 b1 06 85 11 20 90 84" +
			" 18 a5 06 69 02 85 06 90 02 e6 07 4c 00 80");
		code(0x8490, "6c 10 00");
		// 2: load $06/$07 from the stream
		code(0x8420, "b1 06 aa c8 b1 06 86 06 85 07 4c 00 80");
		code(0x8440, "e6 08 4c 00 80");
		code(0x8460, handler3);
	}

	@Test
	public void aVirtualMachineNamesItsNativeCallAndGoto() throws Exception {
		virtualMachine("60");
		Interpreter i = only();
		assertTrue(i.isInterpreter());
		assertEquals(addr(0x8002), i.stream().fetch());
		assertEquals(addr(0x8015), i.jump());
		assertEquals(0x06, i.stream().homeLo());
		assertEquals(addr(0x8200), i.table());
		assertEquals(addr(0x8300), i.highTable());
		assertEquals(Set.of(0, 1, 2, 3), numbers(i));
		assertEquals(Set.of(1), i.opcodes(Effect.NATIVE));
		assertEquals(Set.of(2), i.opcodes(Effect.GOTO));
	}

	@Test
	public void theAnalyzerCommentsTheJumpOnce() throws Exception {
		virtualMachine("60");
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
		assertEquals(0xf0, i.stream().homeLo());
		assertEquals(addr(0x8006), i.table());
		assertEquals(Set.of(0, 1, 2), numbers(i));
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
		assertEquals(3, i.opcodes().size());
		assertFalse(i.isInterpreter());
	}

	private static BytecodeOpcode opcode(Interpreter i, int number) {
		return i.opcodes().stream().filter(o -> o.opcode() == number).findFirst().orElseThrow();
	}

	private static void assertOpcode(Interpreter i, int number, LengthKind kind, int length,
			Set<Integer> operands) {
		BytecodeOpcode o = opcode(i, number);
		assertEquals(o.describe() + o.ends(), kind, o.lengthKind());
		assertEquals(o.describe(), length, o.length());
		assertEquals(o.describe(), operands, o.operands().keySet());
	}

	@Test
	public void lengthsCountTheDispatchesOwnAdvance() throws Exception {
		// 3: read one byte, and step over it with an ADC
		virtualMachine("b1 06 85 12 18 a5 06 69 01 85 06 90 02 e6 07 4c 00 80");
		Interpreter i = only();
		assertOpcode(i, 0, LengthKind.PROVEN, 1, Set.of());
		assertOpcode(i, 2, LengthKind.READ, 3, Set.of(1, 2));
		assertOpcode(i, 3, LengthKind.PROVEN, 2, Set.of(1));
		assertEquals(Operand.STREAM, opcode(i, 2).operands().get(1));
		assertEquals(Operand.NATIVE, opcode(i, 1).operands().get(2));
	}

	/**
	 * Mega Man 2, 8935: the position is a field of the voice's block, reached through $ec, and $f4
	 * is a scratch copy that the handlers use for other things.
	 */
	@Test
	public void aPositionKeptInAVoiceBlock() throws Exception {
		create();
		code(0x8000, "20 00 81 20 50 81"); // the table follows
		builder.setBytes("0x8006", "00 84 20 84 60 84", false);
		// fetch: LDY #0 / LDA ($ec),Y / STA $f4 / INY / LDA ($ec),Y / STA $f5 / DEY / LDA ($f4),Y
		code(0x8100, "a0 00 b1 ec 85 f4 c8 b1 ec 85 f5 88 b1 f4 aa" +
			" a9 01 18 65 f4 91 ec a9 00 65 f5 c8 91 ec 8a 60");
		builder.createFunction("0x8100");
		code(0x8150, "8a 0a a8 c8 68 85 f4 68 85 f5 b1 f4 aa c8 b1 f4 85 f5 86 f4 6c f4 00");
		// 0: one operand, stored in the block, and $f4 used as scratch
		code(0x8400, "20 00 81 85 f4 a0 09 91 ec 4c 00 80");
		// 1: goto
		code(0x8420, "20 00 81 48 20 00 81 68 a0 00 91 ec c8 8a 91 ec 4c 00 80");
		// 2: four operands, counted by a loop
		code(0x8460, "a9 14 85 f6 20 00 81 a4 f6 91 ec e6 f6 a4 f6 c0 18 d0 f1 4c 00 80");
		Interpreter i = only();
		assertTrue(i.isInterpreter());
		assertEquals("($ec)+0 (copied to $f4)", i.stream().describe());
		assertOpcode(i, 0, LengthKind.PROVEN, 2, Set.of(1));
		assertEquals(Set.of(1), i.opcodes(Effect.GOTO));
		assertOpcode(i, 2, LengthKind.PROVEN, 5, Set.of(1, 2, 3, 4));
	}

	/**
	 * Wizards and Warriors, EE41 and EE6C: base and index are saved per voice, and a second loop
	 * fetches for the same dispatch.
	 */
	@Test
	public void aPositionInTwoPartsAndTwoFetches() throws Exception {
		create();
		String load = "bd 82 07 85 c1 bd 83 07 85 c2 bc a3 07 b1 c1 ";
		code(0x8000, load + "4c 00 81");
		// a loop over the voices, which starts at voice 0: LDX #0 before the entry of the loop
		code(0x803e, "a2 00 " + load + "c9 10 b0 03 4c 00 81 8a 18 69 04 aa d0 e2 60");
		code(0x8100, "0a 84 c5 a8 b9 00 82 85 c7 b9 01 82 85 c8 a4 c5 6c c7 00");
		builder.setBytes("0x8200", "00 83 20 83 40 83", false);
		// 0: on to the next opcode in the second loop, whose fetch is not an operand
		code(0x8300, "c8 98 9d a3 07 4c 40 80");
		// 1: goto
		code(0x8320, "c8 b1 c1 9d 82 07 c8 b1 c1 9d 83 07 a9 00 9d a3 07 4c 00 80");
		// 2: one operand, then return: the index is saved past it
		code(0x8340, "c8 b1 c1 9d e1 07 c8 98 9d a3 07 60");
		Interpreter i = only();
		assertTrue(i.isInterpreter());
		assertEquals("$782 indexed (copied to $c1) plus $7a3 indexed", i.stream().describe());
		assertOpcode(i, 0, LengthKind.PROVEN, 1, Set.of());
		assertEquals(Set.of(1), i.opcodes(Effect.GOTO));
		assertOpcode(i, 2, LengthKind.PROVEN, 2, Set.of(1));
	}

	/** What the descriptor states wins, and a stated length that is proven wrong is noticed. */
	@Test
	public void theDescriptorNamesOpcodes() throws Exception {
		virtualMachine("60");
		Program program = builder.getProgram();
		inTx(program, "hint", () -> program.getOptions(Program.PROGRAM_INFO)
				.setString(DescriptorHints.INTERPRETERS_PROPERTY, """
						{ "interpreters": [ { "table": 33280, "name": "vm", "opcodes": [
						  { "opcode": 1, "name": "call",
						    "operands": [ { "offset": 1, "name": "routine" } ] },
						  { "opcode": 0, "length": 2 } ], "provenance": "p" } ] }"""));
		Interpreter i = only();
		assertEquals("vm", i.name());
		assertOpcode(i, 0, LengthKind.STATED, 2, Set.of());
		assertTrue(opcode(i, 0).contradicted());
		inTx(program, "analyze", () -> new BytecodeInterpreterAnalyzer().added(program,
			new AddressSet(program.getMemory()), TaskMonitor.DUMMY, new MessageLog()));
		String comment = program.getListing().getComment(CommentType.PRE, addr(0x8400));
		assertTrue(comment, comment.startsWith("opcode 01 call of vm: "));
		assertTrue(comment, comment.contains("+1 routine (native address)"));
	}

	private void analyze(Program program) throws Exception {
		inTx(program, "analyze", () -> new BytecodeInterpreterAnalyzer().added(program,
			new AddressSet(program.getMemory()), TaskMonitor.DUMMY, new MessageLog()));
	}

	private String command(long at) {
		Listing listing = builder.getProgram().getListing();
		Data d = listing.getDefinedDataAt(addr(at));
		return d == null ? null : d.getDataType().getName() + " " + d.getLength() + ": " +
			listing.getComment(CommentType.EOL, addr(at));
	}

	/** Romance of the Three Kingdoms II, E4D1: a call of the interpreter, then its bytecode. */
	private void inlineStream(String bytes) throws Exception {
		virtualMachine("6c 06 00"); // 3: native code goes on after the stream
		// PLA / STA $06 / PLA / STA $07 / INC $06 / BNE +2 / INC $07 / JMP $8000
		code(0x8700, "68 85 06 68 85 07 e6 06 d0 02 e6 07 4c 00 80");
		builder.createFunction("0x8700");
		code(0x9000, "20 00 87");
		builder.setBytes("0x9003", bytes, false);
	}

	@Test
	public void aStreamAfterTheCallIsLaidOut() throws Exception {
		inlineStream("00 01 40 84 02 0c 90 00 00 00 03 ea");
		Program program = builder.getProgram();
		analyze(program);
		analyze(program); // and again changes nothing
		assertEquals("add_00 1: add_00; $08 += 1", command(0x9003));
		assertEquals("call_native_01 3: call_native_01 8440; native call", command(0x9004));
		assertEquals("goto_02 3: goto_02 900c", command(0x9007));
		assertNull(command(0x900a)); // jumped over
		assertEquals("add_00 1: add_00; $08 += 1", command(0x900c));
		assertEquals("jump_native_03 1: jump_native_03; end; jump to native code at here + 1",
			command(0x900d));
		assertNull(command(0x900e));
		assertEquals(addr(0x8440), program.getReferenceManager()
				.getReferencesFrom(addr(0x9005))[0].getToAddress());
		assertEquals("bytecode_9003",
			program.getSymbolTable().getPrimarySymbol(addr(0x9003)).getName());
	}

	/** grm-m36q.26: a stream that another one calls is a routine. */
	@Test
	public void aStreamThatIsCalledIsARoutineInTheDocument() throws Exception {
		inlineStream("01 00 91 01 00 91 03 60");
		builder.setBytes("0x9100", "20 00 87 00 00 03 60", false);
		Program program = builder.getProgram();
		settle(program);
		String text = InterpreterDocument.of(program, null, false, TaskMonitor.DUMMY);
		assertTrue(text, text.contains("### Routines in bytecode"));
		assertTrue(text, text.contains(
			"| `9100` |  | 3 | 2 |  | `$08 += 1; $08 += 1` |"));
		assertTrue(text, text.contains("| `9003` |  | 3 | "));
		assertFalse("not a native one", text.contains("### Native routines"));
	}

	/** Has the analysis disassemble, stop calls and interpret in turn, as it does by itself. */
	private void settle(Program program) throws Exception {
		for (int round = 0; round < 3; round++) {
			inTx(program, "stop calls", () -> new PopReturnHelperAnalyzer().added(program,
				new AddressSet(program.getMemory()), TaskMonitor.DUMMY, new MessageLog()));
			analyze(program);
		}
	}

	/** A stream whose interpreter is entered at 8700 and never goes on in native code. */
	private void callingStream(String bytes) throws Exception {
		inlineStream(bytes);
		builder.clearCodeUnits("0x8460", "0x8462", false);
		code(0x8460, "60");
	}

	/** Romance of the Three Kingdoms II: E9 E6 EE calls EEE6; most routines are bytecode too. */
	@Test
	public void nativeRoutinesThatBytecodeCallsBecomeFunctions() throws Exception {
		callingStream("01 00 91 03");
		builder.setBytes("0x9100", "20 00 87 01 20 91 03", false); // its stream decodes as code
		builder.setBytes("0x9120", "a9 01 60", false);
		Program program = builder.getProgram();
		settle(program);
		assertNotNull(program.getFunctionManager().getFunctionAt(addr(0x9100)));
		assertNotNull(program.getFunctionManager().getFunctionAt(addr(0x9120)));
		assertEquals(FlowOverride.CALL_RETURN,
			program.getListing().getInstructionAt(addr(0x9100)).getFlowOverride());
		assertNull(program.getListing().getInstructionAt(addr(0x9103)));
		assertEquals("call_native_01 3: call_native_01 9120; native call", command(0x9103));
	}

	@Test
	public void aNativeCallIntoAnUnknownBankIsLeftAlone() throws Exception {
		textSize = 0x4000;
		callingStream("01 00 c0 01 00 91 03");
		builder.createMemory(".c000", "0xc000", 0x4000);
		builder.createOverlayMemory("bank1", "0xc000", 0x4000);
		builder.setBytes("0xc000", "a9 01 60", false);
		builder.setBytes("0x9100", "02 a9 01 60", false); // 02 is no instruction
		Program program = builder.getProgram();
		settle(program);
		assertEquals("call_native_01 3: call_native_01 c000; native call", command(0x9003));
		assertEquals(0, program.getReferenceManager().getReferencesFrom(addr(0x9004)).length);
		assertNull(program.getFunctionManager().getFunctionAt(addr(0xc000)));
		assertNull(program.getFunctionManager().getFunctionAt(addr(0x9100)));
	}

	/** A stream whose first opcode, 3, has {@code handler}, and which ends in a loop at 9060. */
	private void switching(String handler, String table) throws Exception {
		inlineStream("03 " + table);
		builder.setBytes("0x8203", "00", false);
		builder.setBytes("0x8303", "85", false);
		code(0x8500, handler);
		builder.setBytes("0x9060", "00 02 60 90", false);
		builder.setBytes("0x9070", "02 60 90", false);
		analyze(builder.getProgram());
	}

	/** Romance of the Three Kingdoms II, D5: base, count, default, and one address per case. */
	@Test
	public void aSwitchIsFollowedToEveryCase() throws Exception {
		switching("18 b1 06 65 20 85 20 c8 b1 06 65 21 85 21 c8 a5 20 d1 06 c8 a5 21 f1 06 c8" +
			" b0 11 a5 20 0a 26 21 65 06 85 06 a5 21 65 07 85 07 a0 06" +
			" b1 06 aa c8 b1 06 85 07 86 06 4c 00 80",
			"fe ff 14 00 60 90" + " 60 90".repeat(19) + " 70 90 00");
		String text = command(0x9003);
		assertTrue(text, text.startsWith("switch_03 47: switch_03 fe ff 14 00 9060 "));
		assertTrue(text, text.endsWith(" 9060 9070; switch on $20"));
		assertEquals("add_00 1: add_00; $08 += 1", command(0x9060));
		assertEquals("goto_02 3: goto_02 9060", command(0x9070));
		assertNull(command(0x9032)); // after the table
	}

	@Test
	public void aTableWithNoEndIsNotFollowed() throws Exception {
		switching("a5 20 0a 65 06 85 06 90 02 e6 07 b1 06 aa c8 b1 06 85 07 86 06 4c 00 80",
			"60 90 70 90");
		assertNull(command(0x9003));
		String stop = builder.getProgram().getListing()
				.getComment(CommentType.PRE, addr(0x9003));
		assertTrue(stop, stop.contains("no proven length"));
	}

	@Test
	public void aStreamStopsAtCodeAndAtAnUnprovenLength() throws Exception {
		inlineStream("00 01 40 84 60");
		code(0x9004, "a9 40"); // somebody has disassembled this
		Program program = builder.getProgram();
		analyze(program);
		assertEquals("add_00 1: add_00; $08 += 1", command(0x9003));
		assertNull(command(0x9004));
		assertTrue(program.getListing().getComment(CommentType.PRE, addr(0x9004))
				.contains("already code or data"));
	}

	/** Mega Man 2, 8A50: a table of songs, each a flag and the addresses of its voices' streams. */
	@Test
	public void statedStreamsComeFromATableOfRecords() throws Exception {
		virtualMachine("60");
		Program program = builder.getProgram();
		builder.setBytes("0x9100", "10 91", false);
		builder.setBytes("0x9110", "0f 20 91 00 00", false);
		builder.setBytes("0x9120", "00 02 20 91", false);
		inTx(program, "hint", () -> program.getOptions(Program.PROGRAM_INFO)
				.setString(DescriptorHints.INTERPRETERS_PROPERTY, """
						{ "interpreters": [ { "table": 33280, "name": "vm", "opcodes": [
						  { "opcode": 2, "name": "goto",
						    "operands": [ { "offset": 1, "name": "to" } ] } ],
						  "streams": [ { "table": 37120, "count": 1, "name": "song", "fields": [
						    { "offset": 1, "name": "sq1" }, { "offset": 3, "name": "sq2" } ] } ],
						  "provenance": "p" } ] }"""));
		analyze(program);
		assertEquals("vm_song_00_sq1",
			program.getSymbolTable().getPrimarySymbol(addr(0x9120)).getName());
		assertEquals("add_00 1: add_00; $08 += 1", command(0x9120));
		assertEquals("goto 3: goto to=9120", command(0x9121));
		assertEquals(addr(0x9120), program.getReferenceManager()
				.getReferencesFrom(addr(0x9111))[0].getToAddress());
	}

	/** A skip on a condition: two distances, and neither is claimed. */
	@Test
	public void aLengthThatDependsOnThePathIsVariable() throws Exception {
		virtualMachine("a5 20 f0 06 e6 06 d0 02 e6 07 4c 00 80");
		assertOpcode(only(), 3, LengthKind.VARIABLE, -1, Set.of());
	}

	/**
	 * Romance of the Three Kingdoms II, E6DD: the operand reader always returns with carry clear,
	 * so the BCC after it is a jump, and the call behind it is not on any path.
	 */
	@Test
	public void aBranchOnAKnownFlagIsNotAFork() throws Exception {
		virtualMachine("20 a0 84 90 03 20 a0 84 4c 00 80");
		// CLC / LDA $06 / ADC #1 / STA $06 / BCC +3 / INC $07 / CLC / RTS
		code(0x84a0, "18 a5 06 69 01 85 06 90 03 e6 07 18 60");
		assertOpcode(only(), 3, LengthKind.PROVEN, 2, Set.of());
	}

	/**
	 * Dragon Ball Z (Famicom), bank 4 859A: the fetch routine steps the saved index before it
	 * reads, so the position is already past the opcode at the load.
	 */
	@Test
	public void aPositionSteppedBeforeTheRead() throws Exception {
		create();
		// JSR fetch / ASL A / TAY / copy the table entry / JMP ($0002)
		code(0x8000, "20 00 81 0a a8 b9 00 82 85 02 b9 01 82 85 03 6c 02 00");
		builder.setBytes("0x8200", "00 84 20 84 40 84", false);
		// LDY $0322,X / INC $0322,X / LDA ($00),Y / RTS
		code(0x8100, "bc 22 03 fe 22 03 b1 00 60");
		builder.createFunction("0x8100");
		code(0x8400, "20 00 81 85 10 4c 00 80"); // one operand
		code(0x8420, "20 00 81 85 10 20 00 81 85 11 60"); // two, and leaves
		code(0x8440, "20 00 81 9d 22 03 4c 00 80"); // the operand is the new index
		Interpreter i = only();
		assertOpcode(i, 0, LengthKind.PROVEN, 2, Set.of(1));
		assertOpcode(i, 1, LengthKind.PROVEN, 3, Set.of(1, 2));
	}

	/** One handler in every slot selects nothing. */
	@Test
	public void aTableOfOneHandlerIsNotReported() throws Exception {
		create();
		code(0x8000, "a0 00 b1 06 e6 06 0a aa bd 00 82 85 00 bd 01 82 85 01 6c 00 00");
		builder.setBytes("0x8200", "00 84 00 84 00 84 00 84", false);
		code(0x8400, "b1 06 85 10 c8 b1 06 85 07 a5 10 85 06 4c 00 80");
		assertEquals(List.of(),
			InterpreterDetector.find(builder.getProgram(), TaskMonitor.DUMMY));
	}

	/** Carry not known at the ADC: the step is 1 or 2, so it must not be called proven. */
	@Test
	public void anUnknownCarryIsNotALength() throws Exception {
		virtualMachine("a5 06 69 01 85 06 4c 00 80");
		assertOpcode(only(), 3, LengthKind.UNKNOWN, -1, Set.of());
	}

	/** Code that is not there may change anything: one followed path is not a proof. */
	@Test
	public void aCallThatIsNotFollowedMakesTheLengthLikely() throws Exception {
		virtualMachine("20 00 f0 e6 06 d0 02 e6 07 4c 00 80");
		assertOpcode(only(), 3, LengthKind.LIKELY, 2, Set.of());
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
		assertEquals(Set.of(0xff, 0xfe, 0xfd), numbers(i));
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

	/**
	 * grm-m36q.8, Konami's music driver (Contra, 825C): a flag chooses between two fetches, and
	 * only one leads to the table. The position is saved per voice, at $0166 and $016c.
	 */
	@Test
	public void aDriverThatFetchesInTwoPlaces() throws Exception {
		create();
		code(0x8000, "a5 20 d0 2c b1 e0 29 30 4a 4a 4a aa bd 00 82 85 00 bd 01 82 85 01" +
			" a6 25 b1 e0 29 0f 6c 00 00"); // X is the voice again
		code(0x8030, "b1 e0 85 12 c8 60");
		builder.setBytes("0x8200", "00 84 20 84 40 84 60 84", false);
		// 0: a note, which saves the position and returns
		code(0x8400, "c8 98 18 65 e0 9d 66 01 a9 00 65 e1 9d 6c 01 60");
		// 1: an operand if $21 says so: that is no fetch of an opcode
		code(0x8420, "c8 a5 21 f0 05 b1 e0 85 11 c8 4c 00 80");
		// 2: save the position, its high byte only on a carry, and load it again
		code(0x8440, "c8 98 18 65 e0 9d 66 01 90 07 a5 e1 69 00 9d 6c 01" +
			" 20 c0 84 4c 00 80");
		code(0x84c0, "bd 66 01 85 e0 bd 6c 01 85 e1 a0 00 60");
		builder.createFunction("0x84c0");
		// 3: on, or stop the voice: that returns and saves nothing
		code(0x8460, "a5 22 f0 04 c8 4c 00 80 c8 c8 60");
		builder.createMemoryReference("0x84c3", "0xe0", RefType.WRITE, SourceType.ANALYSIS);
		builder.createMemoryReference("0x84c8", "0xe1", RefType.WRITE, SourceType.ANALYSIS);
		Program program = builder.getProgram();
		// a jump to a function, as the Shared Return Calls analyzer marks it
		inTx(program, "override", () -> program.getListing()
				.getInstructionAt(addr(0x842a))
				.setFlowOverride(FlowOverride.CALL_RETURN));
		Interpreter i = only();
		assertEquals(Set.of(addr(0x8004), addr(0x8030)), i.sites());
		assertOpcode(i, 0, LengthKind.PROVEN, 1, Set.of());
		assertEquals(LengthKind.VARIABLE, opcode(i, 1).lengthKind());
		assertEquals(Set.of(1, 2), opcode(i, 1).distances());
		assertOpcode(i, 2, LengthKind.PROVEN, 1, Set.of());
		assertOpcode(i, 3, LengthKind.PROVEN, 1, Set.of());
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
		assertEquals(Set.of(0xe0, 0xe1, 0xe2), numbers(i));
		assertEquals(Set.of(0xe0), i.opcodes(Effect.GOTO));
		assertTrue(i.isInterpreter());
	}

	private void sound() throws Exception {
		builder = newBuilder("Test", "SPC700:LE:16:retro");
		builder.createMemory("RAM", "0x0", 0x4000);
	}

	private void pushTargets(long push, long... targets) throws Exception {
		for (long t : targets) {
			builder.createMemoryReference(hex(push), hex(t), RefType.COMPUTED_JUMP,
				SourceType.ANALYSIS);
		}
	}

	/** Final Fantasy III's sound driver, 05b5: the dispatch fetches the first operand, if any. */
	@Test
	public void aMusicDriverThatFetchesTheFirstOperandBeforeTheHandler() throws Exception {
		sound();
		code(0x500, "3f 30 05 68 fc 90 f9 3f 0c 05 2f f4");
		// SBC A,#$fc / ASL A / MOV Y,A / push [$1001+Y],[$1000+Y] / MOV A,Y / LSR A / MOV Y,A
		// / MOV A,$1008+Y / BEQ -> RET, else on to the fetch routine
		code(0x50c, "a8 fc 1c fd f6 01 10 2d f6 00 10 2d dd 5c fd f6 08 10 f0 03 5f 30 05 6f");
		// MOV A,[$02+X] / MOV $a2,A / INC $02+X / BNE / INC $03+X / RET
		code(0x530, "e7 02 c4 a2 bb 02 d0 02 bb 03 6f");
		builder.setBytes("0x1000", "00 06 10 06 20 06 30 06 00 01 02 02", false);
		// Chrono Trigger: the lengths behind the table look like the address of code
		code(0x100, "6f");
		code(0x600, "ab 50 6f");
		code(0x610, "c4 50 6f");
		code(0x620, "d5 00 03 3f 30 05 d5 10 03 6f");
		// a goto: the two operands plus the word at $00, where the song is
		code(0x630, "fd 3f 30 05 dd eb a2 7a 00 d4 02 db 03 6f");
		builder.createFunction("0x530");
		builder.createFunction("0x50c");
		pushTargets(0x517, 0x600, 0x610, 0x620, 0x630);
		Interpreter i = only();
		assertTrue(i.isInterpreter());
		assertEquals(addr(0x517), i.jump());
		assertEquals(Set.of(0xfc, 0xfd, 0xfe, 0xff), numbers(i));
		assertEquals(List.of(1, 2, 3, 3),
			i.opcodes().stream().map(BytecodeOpcode::length).collect(Collectors.toList()));
		assertEquals(Set.of(0xff), i.opcodes(Effect.GOTO));
	}

	/** Nintendo's driver: the table's base is 2 * $e0 before its first entry. */
	@Test
	public void aTableThatBeginsAtTheGuardsOpcode() throws Exception {
		sound();
		// CALL fetch / CMP A,#$e0 / BCC / CALL dispatch / BRA
		code(0x500, "3f 30 05 68 e0 90 f9 3f 0c 05 2f f4");
		// ASL A / MOV Y,A / push [$0f41+Y],[$0f40+Y] / MOV A,Y / LSR A / MOV Y,A / MOV A,$0fa6+Y
		code(0x50c, "1c fd f6 41 0f 2d f6 40 0f 2d dd 5c fd f6 a6 0f f0 03 5f 30 05 6f");
		code(0x530, "e7 30 bb 30 d0 02 bb 31 fd 6f");
		builder.setBytes("0x1000", "00 06 10 06 20 06 00 01 02", false);
		code(0x600, "ab 50 6f");
		code(0x610, "c4 50 6f");
		code(0x620, "d4 20 3f 30 05 d4 21 6f");
		builder.createFunction("0x530");
		builder.createFunction("0x50c");
		pushTargets(0x515, 0x600, 0x610, 0x620);
		Interpreter i = only();
		assertEquals(addr(0x1000), i.table());
		assertEquals(Set.of(0xe0, 0xe1, 0xe2), numbers(i));
		assertEquals(List.of(1, 2, 3),
			i.opcodes().stream().map(BytecodeOpcode::length).collect(Collectors.toList()));
	}
}
