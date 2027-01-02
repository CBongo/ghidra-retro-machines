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

import java.util.List;

import org.junit.Test;

import ghidra.program.database.ProgramBuilder;
import ghidra.program.model.listing.Program;
import ghidra.util.task.TaskMonitor;

import retromachines.dispatch.InterpreterDetector.Interpreter;
import retromachines.dispatch.NoteBytes.Kind;
import retromachines.support.AbstractBundledLanguageTest;

/**
 * grm-m36q.13: {@link NoteBytes} over made-up music drivers. Each has 16 opcodes, and a byte from
 * 10 up goes to code of its own.
 */
public class NoteBytesTest extends AbstractBundledLanguageTest {

	private static final String STEP = " e6 06 d0 02 e6 07 4c 00 80";
	/** Reads the frequency for the pitch in A, and stores it in $11. */
	private static final String FREQUENCY = " 0a aa bd a0 82 85 11 bd a1 82 85 12 60";

	/** As in Capcom's: the duration in the high 3 bits, and pitch 0 is a rest. */
	private static final String BITS =
		"48 4a 4a 4a 4a 4a a8 b9 80 82 85 10 68 29 1f f0 0d" + FREQUENCY + " 85 11 85 12 60";
	/** As in Square's: the pitch is the quotient by 14, 12 is a tie, and above it is nothing. */
	private static final String QUOTIENT = "a2 00 c9 0e 90 05 e9 0e e8 d0 f7 a8 b9 80 82 85 10" +
		" e0 0c 90 08 f0 01 60 a5 13 29 07 aa 8a" + FREQUENCY;
	/** All of the byte is the pitch. */
	private static final String WHOLE = "c9 50 b0 0d" + FREQUENCY + " 60";

	private NoteBytes notes(String code) throws Exception {
		ProgramBuilder builder = newBuilder("Test", "6502:LE:16:nmos");
		uninitializedRam(builder, ".ram", "0x0", 0x800);
		builder.createMemory(".text", "0x8000", 0x1000);
		builder.setBytes("0x8000", "a0 00 b1 06 e6 06 d0 02 e6 07 c9 10 b0 0e aa bd 00 82 85 00" +
			" bd 00 83 85 01 6c 00 00", true);
		builder.setBytes("0x801c", code, true);
		StringBuilder low = new StringBuilder();
		StringBuilder high = new StringBuilder();
		for (int n = 0; n < 16; n++) {
			low.append(List.of("00 ", "20 ", "40 ", "60 ").get(n % 4));
			high.append("84 ");
		}
		builder.setBytes("0x8200", low.toString(), false);
		builder.setBytes("0x8300", high.toString(), false);
		StringBuilder durations = new StringBuilder();
		for (int n = 0; n < 16; n++) {
			durations.append(String.format("%02x ", 3 * n + 1));
		}
		builder.setBytes("0x8280", durations.toString(), false);
		StringBuilder frequencies = new StringBuilder();
		for (int n = 0; n < 0x80; n++) {
			int f = (int) Math.round(0xfff0 / Math.pow(2, n / 12.0));
			frequencies.append(String.format("%02x %02x ", f & 0xff, f >> 8));
		}
		// the tables of handlers and frequencies must not meet
		builder.setBytes("0x82a0", frequencies.substring(0, 3 * 0x60), false);
		builder.setBytes("0x8400", "b1 06 85 20" + STEP, true);
		builder.setBytes("0x8420", "b1 06 85 21" + STEP, true);
		builder.setBytes("0x8440", "b1 06 18 65 22 85 22" + STEP, true);
		builder.setBytes("0x8460", "a9 00 85 23 4c 00 80", true);
		Program program = builder.getProgram();
		List<Interpreter> found = InterpreterDetector.find(program, TaskMonitor.DUMMY);
		assertEquals(1, found.size());
		return OpcodeMeanings.of(program, found.get(0), TaskMonitor.DUMMY).notes();
	}

	@Test
	public void testBitsHoldTheParts() throws Exception {
		NoteBytes notes = notes(BITS);
		assertNotNull(notes);
		assertEquals("20 40 60 80 a0 c0 e0", notes.ranges(Kind.REST));
		assertEquals("pitch = byte & 1f, duration = byte[8280 + (byte >> 5)]", notes.coding());
		assertEquals(0x82a2, notes.pitchTable());
		assertEquals("pitch 0e, duration 10", notes.notes().get(0xae).text());
		assertEquals("rest, duration 10", notes.notes().get(0xa0).text());
		assertNull(notes.notes().get(0x0f));
	}

	@Test
	public void testQuotientIsThePitch() throws Exception {
		NoteBytes notes = notes(QUOTIENT);
		assertNotNull(notes);
		assertEquals("note 10-a7; tie a8-b5; rest_or_tie b6-ff; pitch = byte / 14, " +
			"duration = byte[8280 + (byte % 14)]; frequencies at 82a0", notes.describe());
		assertEquals("pitch 02, duration 0a", notes.notes().get(0x1f).text());
		assertEquals("tie, duration 01", notes.notes().get(0xa8).text());
		assertEquals("no pitch, duration 01", notes.notes().get(0xb6).text());
	}

	@Test
	public void testWholeByteIsThePitch() throws Exception {
		NoteBytes notes = notes(WHOLE);
		assertNotNull(notes);
		assertEquals("note 10-4f; rest_or_tie 50-ff; pitch = byte - 10; frequencies at 82c0",
			notes.describe());
		assertEquals("pitch 05", notes.notes().get(0x15).text());
	}

	@Test
	public void testBytesThatAreOnlyStoredAreNoNotes() throws Exception {
		assertNull(notes("85 10 60"));
	}
}
