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

import java.util.ArrayList;
import java.util.List;
import java.util.SortedMap;

import org.junit.BeforeClass;
import org.junit.Test;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import ghidra.app.util.importer.MessageLog;
import ghidra.program.database.ProgramBuilder;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.task.TaskMonitor;

import retromachines.dispatch.InterpreterDetector.Interpreter;
import retromachines.support.AbstractBundledLanguageTest;

/** grm-m36q.4: {@link OpcodeMeanings} over a made-up interpreter with one opcode of each shape. */
public class OpcodeMeaningsTest extends AbstractBundledLanguageTest {

	private static final String LOOP = " 4c 00 80";
	/** Steps the stream pointer in $06 over one operand. */
	private static final String STEP = " e6 06 d0 02 e6 07" + LOOP;

	private static final int ADD = 0;
	private static final int GOTO = 1;
	private static final int REPEAT = 2;
	private static final int START = 3;
	private static final int END = 4;
	private static final int CALL = 5;
	private static final int RETURN = 6;
	private static final int LEAVE = 7;
	private static final int MIXED = 8;
	private static final int SPECIAL = 9;

	private static OpcodeMeanings.Result result;
	private static CellNames names;

	private Program machine() throws Exception {
		ProgramBuilder builder = newBuilder("Test", "6502:LE:16:nmos");
		uninitializedRam(builder, ".ram", "0x0", 0x800);
		builder.createMemory(".text", "0x8000", 0x1000);
		builder.setBytes("0x8000",
			"a0 00 b1 06 e6 06 d0 02 e6 07 aa bd 00 82 85 00 bd 00 83 85 01 6c 00 00", true);
		builder.setBytes("0x8200", "00 20 40 80 c0 00 40 60 80 a0", false);
		builder.setBytes("0x8300", "84 84 84 84 84 85 85 85 85 85", false);
		String[] handlers = {
			"8400", "18 b1 06 65 10 85 10" + STEP,
			"8420", "b1 06 aa c8 b1 06 86 06 85 07" + LOOP,
			// a counter in $20 that ends at the count; 0 always goes back
			"8440", "b1 06 f0 06 c5 20 f0 10 e6 20 c8 b1 06 aa c8 b1 06 86 06 85 07" + LOOP +
				" a9 00 85 20 18 a5 06 69 03 85 06 90 02 e6 07" + LOOP,
			// four slots: the count at $40, the position at $48 and $50, the next slot in $30
			"8480", "a6 30 b1 06 95 40 e6 06 d0 02 e6 07 a5 06 95 48 a5 07 95 50 e8 8a 29 03" +
				" 85 30" + LOOP,
			"84c0", "a5 30 38 e9 01 29 03 aa d6 40 f0 0b b5 48 85 06 b5 50 85 07" + LOOP +
				" 86 30" + LOOP,
			"8500", "b1 06 48 c8 b1 06 48 18 a5 06 69 02 85 58 a5 07 69 00 85 59 68 85 07 68" +
				" 85 06" + LOOP,
			"8540", "a5 58 85 06 a5 59 85 07" + LOOP,
			"8560", "60",
			"8580", "a5 11 49 5a 0a 65 11 2a 85 11" + LOOP,
			"85a0", "b1 06 49 37 d0 02 85 12" + STEP };
		for (int k = 0; k < handlers.length; k += 2) {
			builder.setBytes("0x" + handlers[k], handlers[k + 1], true);
		}
		return builder.getProgram();
	}

	private OpcodeMeaning meaning(int opcode) throws Exception {
		if (result == null) {
			Program program = machine();
			List<Interpreter> found = InterpreterDetector.find(program, TaskMonitor.DUMMY);
			assertEquals(1, found.size());
			result = OpcodeMeanings.of(program, found.get(0), TaskMonitor.DUMMY);
			names = new CellNames(program, result);
		}
		return result.opcodes().get(opcode);
	}

	private void assertDoes(int opcode, String verb, String text) throws Exception {
		OpcodeMeaning m = meaning(opcode);
		assertEquals(text, m.text(names));
		assertEquals(verb, m.verb());
		assertEquals("", m.gapText());
	}

	private static final String TWO_OPERANDS = "5d d8 50 f8 44 3f 30 05 d5 10 03 6f";

	/**
	 * A sound driver on the SPC700: the state of a channel is at an index, which the interpreter
	 * keeps in $44 while a handler uses X for something else.
	 */
	private ProgramBuilder soundDriver(String handlerOfFd, String handlerOfFe)
			throws Exception {
		ProgramBuilder builder = newBuilder("Test", "SPC700:LE:16:retro");
		builder.createMemory("RAM", "0x0", 0x10000);
		// MOV $44,X / CALL fetch / CMP A,#$fc / BCC / CALL dispatch / BRA
		builder.setBytes("0x500", "d8 44 3f 30 05 68 fc 90 f9 3f 10 05 2f f4", true);
		builder.setBytes("0x510",
			"a8 fc 1c fd f6 01 10 2d f6 00 10 2d dd 5c fd f6 08 10 f0 03 5f 30 05 6f", true);
		builder.setBytes("0x530", "e7 02 c4 26 bb 02 d0 02 bb 03 6f", true);
		builder.setBytes("0x1000", "00 06 10 06 20 06 30 06 01 01 00 02", false);
		builder.setBytes("0x600", "60 95 00 03 d5 00 03 6f", true); // CLRC / ADC / MOV $0300+X,A
		builder.setBytes("0x610", handlerOfFd, true);
		builder.setBytes("0x620", handlerOfFe, true);
		builder.setBytes("0x630", "fd 3f 30 05 dd eb 26 7a 00 d4 02 db 03 6f", true);
		builder.createFunction("0x530");
		builder.createFunction("0x510");
		for (String to : List.of("0x600", "0x610", "0x620", "0x630")) {
			builder.createMemoryReference("0x51b", to, RefType.COMPUTED_JUMP,
				SourceType.ANALYSIS);
		}
		for (String from : List.of("0x601", "0x604")) { // as analysis makes them, load or store
			builder.createMemoryReference(from, "0x300", RefType.DATA, SourceType.ANALYSIS);
		}
		return builder;
	}

	/**
	 * grm-m36q.17: the loop that looks ahead to the next note, in the shape of Final Fantasy III's.
	 * It clears $a0 for fe, stops at ff, and skips the others by the lengths at $1010.
	 */
	private static void addLookAhead(ProgramBuilder builder) throws Exception {
		// 540 MOV A,$02+X / MOV Y,$03+X / MOVW $90,YA / 546 MOV Y,#0 / 548 MOV A,[$90]+Y /
		// CMP A,#$fc / BCC ret / INCW $90 / CMP A,#$fe / BNE / MOV $a0,#0 / BRA 546 /
		// 559 CMP A,#$ff / BEQ ret / SETC / SBC A,#$fc / MOV Y,A / MOV A,!$1010+Y / BEQ 546 /
		// MOV Y,A / 567 INCW $90 / DBNZ Y / BRA 548 / 56d RET
		builder.setBytes("0x540", "f4 02 fb 03 da 90 8d 00 f7 90 68 fc 90 1f 3a 90 68 fe d0 05 " +
			"8f 00 a0 2f ed 68 ff f0 10 80 a8 fc fd f6 10 10 f0 e0 fd 3a 90 fe fc 2f db 6f", true);
		builder.setBytes("0x1010", "01 02 00 02", false);
		builder.createFunction("0x540");
		builder.createMemoryReference("0x561", "0x1010", RefType.DATA, SourceType.ANALYSIS);
	}

	@Test
	public void anOpcodeThatOnlyTheLookAheadHandlesIsNoNop() throws Exception {
		ProgramBuilder builder = soundDriver(TWO_OPERANDS, "6f");
		addLookAhead(builder);
		Program program = builder.getProgram();
		List<Interpreter> found = InterpreterDetector.find(program, TaskMonitor.DUMMY);
		assertEquals(1, found.size());
		assertEquals("0548", found.get(0).ahead().stream().fetch().toString());
		OpcodeMeanings.Result r =
			OpcodeMeanings.of(program, found.get(0), TaskMonitor.DUMMY);
		CellNames cells = new CellNames(program, r);
		OpcodeMeaning fe = r.opcodes().get(0xfe);
		assertEquals("set", fe.verb());
		assertEquals("in the look-ahead: $a0 = 0", fe.fullText(cells));
		assertEquals("in the look-ahead: $a0 = 0", fe.text(cells, new int[] { 0xfe }));
		assertEquals("goto $00 + arg1_2; in the look-ahead: stop",
			r.opcodes().get(0xff).fullText(cells));
		assertNull("only skipped", r.opcodes().get(0xfc).ahead());
	}

	/**
	 * grm-m36q.20: Nintendo's driver leaves the copied position alone and moves on with Y. It
	 * follows a jump, here ff, by copying the new position and going back to the start.
	 */
	@Test
	public void aLookAheadCanMoveOnWithTheIndexRegister() throws Exception {
		ProgramBuilder builder = soundDriver(TWO_OPERANDS, "6f");
		// 540 MOV A,$02+X / MOV Y,$03+X / 544 MOVW $90,YA / MOV Y,#0 / 548 MOV A,[$90]+Y /
		// CMP A,#$ff / BEQ 55f / CMP A,#$fe / BEQ ret / CMP A,#$fc / BCC ret /
		// PUSH Y / MOV Y,A / POP A / ADC A,!$0f14+Y / MOV Y,A / BRA 548 /
		// 55f INC Y / MOV A,[$90]+Y / PUSH A / INC Y / MOV A,[$90]+Y / MOV Y,A / POP A / BRA 544 /
		// 56a RET
		builder.setBytes("0x540", "f4 02 fb 03 da 90 8d 00 f7 90 68 ff f0 11 68 fe f0 18 " +
			"68 fc 90 14 6d fd ae 96 14 0f fd 2f e9 fc f7 90 2d fc f7 90 fd ae 2f da 6f", true);
		builder.setBytes("0x1010", "01 02 00 02", false);
		builder.createFunction("0x540");
		Program program = builder.getProgram();
		Interpreter found = InterpreterDetector.find(program, TaskMonitor.DUMMY).get(0);
		assertNotNull(found.ahead());
		assertEquals("0548", found.ahead().stream().fetch().toString());
		OpcodeMeanings.Result r = OpcodeMeanings.of(program, found, TaskMonitor.DUMMY);
		CellNames cells = new CellNames(program, r);
		assertEquals("goto $00 + arg1_2; in the look-ahead: goto arg1_2",
			r.opcodes().get(0xff).fullText(cells));
		assertNull("only skipped", r.opcodes().get(0xfd).ahead());
	}

	@Test
	public void theLookAheadSaysHowLongAnOpcodeIs() throws Exception {
		ProgramBuilder builder = soundDriver("5f 00 20", "5f 00 20"); // JMP to no code
		List<BytecodeOpcode> before = InterpreterDetector
				.find(builder.getProgram(), TaskMonitor.DUMMY).get(0).opcodes();
		assertEquals(-1, before.get(1).length());
		addLookAhead(builder);
		List<BytecodeOpcode> after = InterpreterDetector
				.find(builder.getProgram(), TaskMonitor.DUMMY).get(0).opcodes();
		assertEquals(3, after.get(1).length());
		assertTrue(after.get(1).isSure());
		assertFalse("the look-ahead deals with fe itself", after.get(2).isSure());
	}

	@Test
	public void aSoundDriver() throws Exception {
		// MOV A,$8d / TCLR1 $005b
		Program program = soundDriver(TWO_OPERANDS, "e4 8d 4e 5b 00 6f").getProgram();
		List<Interpreter> found = InterpreterDetector.find(program, TaskMonitor.DUMMY);
		assertEquals(1, found.size());
		assertNull(found.get(0).ahead());
		OpcodeMeanings.Result r =
			OpcodeMeanings.of(program, found.get(0), TaskMonitor.DUMMY);
		CellNames cells = new CellNames(program, r);
		List<String> does = new ArrayList<>();
		r.opcodes().values().forEach(m -> does.add(m.text(cells) + m.gapText()));
		assertEquals(List.of("byte[X + 0x300] += arg1",
			"byte[X + 0x310] = arg2; $50 = arg1", "$5b &= ~$8d", "goto $00 + arg1_2"), does);
	}

	/** grm-m36q.5: each field of a channel is an array, and all are equally far apart. */
	@Test
	public void theStateOfASoundDriverIsArrays() throws Exception {
		// MOV $0320+X,A / MOV $0330+X,A / RET
		ProgramBuilder builder = soundDriver(TWO_OPERANDS, "d5 20 03 d5 30 03 6f");
		Program program = builder.getProgram();
		builder.setWrite(program.getMemory().getBlock(builder.addr("0x0")), true);
		inTx(program, "analyze", () -> new BytecodeInterpreterAnalyzer().added(program,
			new AddressSet(program.getMemory()), TaskMonitor.DUMMY, new MessageLog()));
		for (String at : List.of("0x02", "0x300", "0x310", "0x320", "0x330")) {
			Data d = program.getListing().getDefinedDataAt(builder.addr(at));
			assertNotNull(at, d);
			assertEquals(at, 8, d.getNumComponents());
			assertEquals(at, 16, d.getLength());
		}
	}

	@BeforeClass
	public static void forget() {
		result = null;
	}

	@Test
	public void arithmeticOnACell() throws Exception {
		assertDoes(ADD, "add", "$10 += arg1");
	}

	@Test
	public void aGotoNamesItsOperandWord() throws Exception {
		assertDoes(GOTO, "goto", "goto arg1_2");
	}

	@Test
	public void aRepeatSaysCountZeroAndNesting() throws Exception {
		OpcodeMeaning m = meaning(REPEAT);
		assertEquals("repeat", m.verb());
		assertTrue(m.text(names), m.text(names).startsWith("repeat from arg2_3, arg1 + 1 times " +
			"(for ever when arg1 is 0), cannot be nested; "));
	}

	@Test
	public void aCommandHasItsOwnNumbersFilledIn() throws Exception {
		OpcodeMeaning m = meaning(REPEAT);
		assertEquals("repeat, 4 times", m.text(names, new int[] { REPEAT, 3, 0, 0x90 }));
		assertEquals("repeat, for ever", m.text(names, new int[] { REPEAT, 0, 0, 0x90 }));
		assertEquals("$10 += 5", meaning(ADD).text(names, new int[] { ADD, 5 }));
		assertEquals("", meaning(GOTO).text(names, new int[] { GOTO, 0, 0x90 }));
	}

	@Test
	public void aStartAndAnEndMakeARepeatWithSlots() throws Exception {
		OpcodeMeaning m = meaning(START);
		assertEquals("repeat", m.verb());
		assertTrue(m.text(names), m.text(names).startsWith(
			"repeat, arg1 times (256 times when arg1 is 0), can be nested 4 deep"));
		assertEquals("repeat_end", meaning(END).verb());
	}

	@Test
	public void aCallAndItsReturn() throws Exception {
		OpcodeMeaning m = meaning(CALL);
		assertEquals("call", m.verb());
		assertTrue(m.text(names),
			m.text(names).startsWith("call the stream at arg1_2, cannot be nested"));
		assertEquals("return", meaning(RETURN).verb());
	}

	@Test
	public void leavingTheInterpreter() throws Exception {
		assertDoes(LEAVE, "yield", "return to the interpreter's caller");
	}

	/** Only one value of the operand does anything, and no comparison gives it away. */
	@Test
	public void oneSpecialValueIsFound() throws Exception {
		OpcodeMeaning m = meaning(SPECIAL);
		assertEquals(m.gapText(), "$12 = 0 if arg1 == 0x37", m.text(names));
	}

	@Test
	public void whatHasNoFormulaIsSaidToBeMissing() throws Exception {
		OpcodeMeaning m = meaning(MIXED);
		assertNull(m.verb());
		assertEquals("changes $11 in a way not worked out", m.gapText());
		assertEquals("", m.text(names));
	}

	/** An interpreter at 8000 with handlers at 8400, 8420 and 8440, on the 6502. */
	private SortedMap<Integer, OpcodeMeaning> small(String fetch, String... handlers)
			throws Exception {
		ProgramBuilder builder = newBuilder("Test", "6502:LE:16:nmos");
		uninitializedRam(builder, ".ram", "0x0", 0x800);
		builder.createMemory(".text", "0x8000", 0x1000);
		// fetch / ASL A / TAX / copy the table entry / JMP ($0000)
		builder.setBytes("0x8000", fetch + " 0a aa bd 00 82 85 00 bd 01 82 85 01 6c 00 00", true);
		builder.setBytes("0x8200", "00 84 20 84 40 84", false);
		for (int k = 0; k < handlers.length; k++) {
			builder.setBytes("0x84" + 2 * k + "0", handlers[k], true);
		}
		builder.setBytes("0x8100", "a5 fa 0a aa a1 40 f6 40 d0 02 f6 41 60", true);
		builder.createFunction("0x8100");
		return meaningsOf(builder.getProgram());
	}

	private static SortedMap<Integer, OpcodeMeaning> meaningsOf(Program program)
			throws Exception {
		List<Interpreter> found = InterpreterDetector.find(program, TaskMonitor.DUMMY);
		assertEquals(1, found.size());
		return OpcodeMeanings.of(program, found.get(0), TaskMonitor.DUMMY).opcodes();
	}

	private static void assertSays(String text, OpcodeMeaning m) {
		assertEquals("", m.gapText());
		assertEquals(text, m.text(Formula.PLAIN));
	}

	/** grm-m36q.14, Wizards and Warriors ef8c: an offset of 0 is the start of the block. */
	@Test
	public void aPositionInABlock() throws Exception {
		// LDY $20 / LDA ($06),Y / INC $20
		SortedMap<Integer, OpcodeMeaning> does = small("a4 20 b1 06 e6 20",
			"a9 00 85 20" + LOOP, // LDA #0 / STA $20
			"a4 20 b1 06 85 10 e6 20" + LOOP, // an operand
			"a5 20 85 30" + LOOP); // keeps the offset
		assertSays("goto base", does.get(0));
		assertSays("$10 = arg1", does.get(1));
		assertSays("$30 = (here - base) + 1", does.get(2));
	}

	/** grm-m36q.14, Adventure Island cb8c: the fetch loads X, which chooses the pointer. */
	@Test
	public void aFetchThatLoadsTheIndexItself() throws Exception {
		// JSR $8100: LDA $fa / ASL A / TAX / LDA ($40,X) / INC $40,X / BNE +2 / INC $41,X / RTS
		SortedMap<Integer, OpcodeMeaning> does = small("20 00 81",
			"a6 fa a9 01 95 50" + LOOP, // LDX $fa / LDA #1 / STA $50,X
			"a6 fa b5 50 95 58" + LOOP,
			"a9 07 85 60" + LOOP);
		assertSays("byte[$fa + 0x50] = 1", does.get(0));
		assertSays("byte[$fa + 0x58] = byte[$fa + 0x50]", does.get(1));
		assertSays("$60 = 7", does.get(2));
	}

	/** grm-m36q.2, Final Fantasy VI 1568: a field of a register, unless the voice is taken. */
	@Test
	public void aFieldIsMovedIntoPlace() throws Exception {
		// AND A,#7 / XCN A / MOV $52,A / MOV A,!$0320+X / AND A,#$0f / OR A,$52 / OR A,#$80 /
		// MOV !$0320+X,A / MOV A,$60 / OR A,$61 / AND A,$62 / BEQ +1 / RET /
		// MOV $f2,#$0c / MOV A,!$0320+X / MOV $f3,A / RET
		ProgramBuilder builder = soundDriver("5f 00 07", "6f"); // JMP $0700
		builder.setBytes("0700", "28 07 9f c4 52 f5 20 03 28 0f 04 52 08 80 d5 20 03 " +
			"e4 60 04 61 24 62 f0 01 6f 8f 0c f2 f5 20 03 c4 f3 6f", true);
		for (String from : List.of("0x705", "0x70e", "0x71d")) { // as analysis makes them
			builder.createMemoryReference(from, "0x320", RefType.DATA, SourceType.ANALYSIS);
		}
		OpcodeMeaning m = meaningsOf(builder.getProgram()).get(0xfd);
		assertEquals(m.text(Formula.PLAIN), "", m.gapText());
		List<String> lines = m.lines(Formula.PLAIN);
		assertTrue(lines.toString(), lines.contains(
			"bits 4-6 of byte[X + 0x320] = bits 0-2 of arg1, and set bit 7"));
		assertTrue(lines.toString(), lines.contains(
			"DSP MVOLL = the new value of byte[X + 0x320] if (($60 | $61) & $62) == 0"));
	}

	/** grm-m36q.14: a register of the sound chip is one place, however it is reached. */
	@Test
	public void aRegisterOfTheSoundChip() throws Exception {
		// PUSH A / MOV A,X / ASL A x3 / AND A,#$70 / OR A,#5 / MOV $f2,A / POP A / MOV $f3,A / RET
		String voice = "2d 7d 1c 1c 1c 28 7f 08 05 c4 f2 ae c4 f3 6f";
		// MOV $50,A / CALL fetch / MOV $f2,#$2c / MOV $f3,A / RET
		String echo = "c4 50 3f 30 05 8f 2c f2 c4 f3 6f";
		SortedMap<Integer, OpcodeMeaning> does =
			meaningsOf(soundDriver(voice, "6f").getProgram());
		assertSays("DSP ADSR1[(X << 3) & 0x7f] = arg1", does.get(0xfd));
		does = meaningsOf(soundDriver(echo, "6f").getProgram());
		assertSays("$50 = arg1; DSP EVOLL = arg2", does.get(0xfd));
	}

	/**
	 * grm-m36q.14, Nintendo's driver: a fade adds the distance over the number of steps. $7e holds
	 * 0 for ever, and the step is subtracted from it to change its sign.
	 */
	@Test
	public void theStepOfAFade() throws Exception {
		// MOV $50,A / CALL fetch / SETC / SBC A,!$0300+X / PUSH PSW / BCS +3 / EOR A,#$ff / INC A /
		// MOV X,$50 / MOV Y,#0 / DIV YA,X / MOV $53,A / MOV A,#0 / DIV YA,X / MOV $52,A /
		// POP PSW / BCS +6 / MOVW YA,$7e / SUBW YA,$52 / BRA +2 / MOVW YA,$52 / MOV X,$44 /
		// MOV !$0310+X,A / MOV A,Y / MOV !$0311+X,A / RET
		String fade = "c4 50 3f 30 05 80 b5 00 03 0d b0 03 48 ff bc f8 50 8d 00 9e c4 53 e8 00" +
			" 9e c4 52 8e b0 06 ba 7e 9a 52 2f 02 ba 52 f8 44 d5 10 03 dd d5 11 03 6f";
		ProgramBuilder builder = soundDriver("5f 00 07", "6f"); // JMP $0700
		builder.setBytes("0x700", fade, true);
		OpcodeMeaning m = meaningsOf(builder.getProgram()).get(0xfd);
		assertTrue(m.text(Formula.PLAIN) + " / " + m.gapText(), m.text(Formula.PLAIN)
				.contains("word[X + 0x310] = (arg2 - byte[X + 0x300]) * 0x100 /s arg1"));
	}

	/** DEC A / MOV !$0320+X,A / CLRC / add the word at $0310+X to the one at $0300+X / RET */
	private static final String MOVE = "9c d5 20 03 60 f5 00 03 95 10 03 d5 00 03 f5 01 03 " +
		"95 11 03 d5 01 03 6f";
	/** MOV A,!$0320+X: the counter. */
	private static final String COUNTER = "f5 20 03 ";

	private OpcodeMeaning fading(String handler, String tick) throws Exception {
		return meaningsOf(fadingDriver(handler, tick).getProgram()).get(0xfd);
	}

	private ProgramBuilder fadingDriver(String handler, String tick) throws Exception {
		ProgramBuilder builder = soundDriver("5f 00 07", "6f"); // JMP $0700
		builder.setBytes("0x700", handler, true);
		builder.setBytes("0x560", tick, true);
		builder.createFunction("0x560");
		Program program = builder.getProgram();
		builder.setWrite(program.getMemory().getBlock(builder.addr("0x0")), true);
		return builder;
	}

	/** As in theStepOfAFade, from $0301+X, and with MOV A,$50 / MOV !$0320+X,A before the RET. */
	private static final String FADE = "c4 50 3f 30 05 80 b5 01 03 0d b0 03 48 ff bc f8 50 8d 00" +
		" 9e c4 53 e8 00 9e c4 52 8e b0 06 ba 7e 9a 52 2f 02 ba 52 f8 44 d5 10 03 dd d5 11 03" +
		" e4 50 d5 20 03 6f";

	/** grm-m36q.32: the code of every tick says what the stored step and counter are for. */
	@Test
	public void aFadeSaysWhereItGoes() throws Exception {
		OpcodeMeaning m = fading(FADE, COUNTER + "f0 17 " + MOVE); // BEQ to the RET
		String all = m.text(Formula.PLAIN);
		assertTrue(all, all.startsWith("byte[X + 0x301] goes to arg2 in arg1 ticks"));
		assertFalse("the counter is a part of it: " + all, all.contains("0x320"));
		assertFalse("and so is the step: " + all, all.contains("0x310"));
		assertTrue("but the state still has it", m.statements().stream()
				.anyMatch(s -> s.place() != null && s.place().toString().contains("n=800")));
		String one = m.text(Formula.PLAIN, new int[] { 0xfd, 16, 200 });
		assertTrue(one, one.startsWith("byte[X + 0x301] goes to 0xc8 in 0x10 ticks"));
		String none = m.text(Formula.PLAIN, new int[] { 0xfd, 0, 200 });
		assertFalse(none, none.contains("goes to"));
	}

	/** grm-m36q.33: the same as JSON, with the timer whose setting depends on the path. */
	@Test
	public void theProfileOfADriver() throws Exception {
		ProgramBuilder builder = fadingDriver(FADE, COUNTER + "f0 17 " + MOVE);
		// BCS +4 / MOV A,#$2a / BRA +2 / MOV A,#1 / MOV $fa,A / MOV $f1,#1 / MOV Y,$fd / RET
		builder.setBytes("0x5c0", "b0 04 e8 2a 2f 02 e8 01 c4 fa 8f 01 f1 eb fd 6f", true);
		builder.createFunction("0x5c0");
		String text = DriverProfile.of(builder.getProgram(), TaskMonitor.DUMMY);
		assertEquals("the same every time", text,
			DriverProfile.of(builder.getProgram(), TaskMonitor.DUMMY));

		JsonObject root = JsonParser.parseString(text).getAsJsonObject();
		assertEquals(DriverProfile.VERSION, root.get("schema_version").getAsString());
		JsonObject driver = root.getAsJsonArray("interpreters").get(0).getAsJsonObject();
		JsonObject timer = driver.getAsJsonObject("timing").getAsJsonArray("timers").get(0)
				.getAsJsonObject();
		assertEquals("[{\"target\":1,\"period_us\":125.0,\"set_at\":[\"05c8\"]}," +
			"{\"target\":42,\"period_us\":5250.0,\"set_at\":[\"05c8\"]}]",
			timer.get("targets").toString());
		assertEquals("[\"05cd\"]", timer.get("read_at").toString());

		JsonObject opcode = null;
		for (JsonElement o : driver.getAsJsonArray("opcodes")) {
			if (o.getAsJsonObject().get("opcode").getAsInt() == 0xfd) {
				opcode = o.getAsJsonObject();
			}
		}
		JsonObject fade = opcode.getAsJsonArray("fades").get(0).getAsJsonObject();
		assertEquals("{\"op\":\"operand\",\"offset\":2,\"size\":1}",
			fade.get("target").toString());
		assertEquals("{\"op\":\"operand\",\"offset\":1,\"size\":1}",
			fade.get("ticks").toString());
		assertTrue("says what it does not know", driver.getAsJsonArray("gaps").size() > 0);
	}

	/** A counter that does not stop what goes on is that of something else. */
	@Test
	public void whatNeverEndsIsNoFade() throws Exception {
		OpcodeMeaning m = fading(FADE, COUNTER + "00 00 " + MOVE); // NOP / NOP
		assertEquals(List.of(), m.fades());
		assertTrue(m.text(Formula.PLAIN), m.text(Formula.PLAIN).contains("byte[X + 0x320] = arg1"));
	}

	/** grm-m36q.32, Nintendo's f9: it waits first, and something else sets the step. */
	@Test
	public void aSlideAfterADelay() throws Exception {
		// MOV !$0330+X,A / CALL fetch / MOV !$0320+X,A / RET
		OpcodeMeaning m = fading("d5 30 03 3f 30 05 d5 20 03 6f",
			// MOV A,!$0330+X / BEQ +5 / DEC A / MOV !$0330+X,A / RET
			"f5 30 03 f0 05 9c d5 30 03 6f " + COUNTER + "f0 17 " + MOVE);
		assertSays("word[X + 0x300] += word[X + 0x310] at each tick, for arg2 ticks, " +
			"after arg1 ticks", m);
		assertEquals("slide", m.verb());
	}
}
