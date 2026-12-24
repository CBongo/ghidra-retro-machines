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
package retromachines.ti99;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;
import java.util.Map;

import org.junit.Test;

/** {@link TiBasicProgram} (bead grm-1.12.17). Pure logic. */
public class TiBasicProgramTest {

	private static final int TOP = 0x37D7;

	/** Tokens as numbers; a String is its characters, a String[] is a quoted text, or unquoted with two entries. */
	private static byte[] tokens(Object... parts) {
		ByteArrayOutputStream out = new ByteArrayOutputStream();
		for (Object p : parts) {
			if (p instanceof Integer i) {
				out.write(i);
			}
			else {
				String s = p instanceof String[] a ? a[0] : (String) p;
				if (p instanceof String[] a) {
					out.write(a.length == 1 ? 0xC7 : 0xC8);
					out.write(s.length());
				}
				out.writeBytes(s.getBytes(StandardCharsets.ISO_8859_1));
			}
		}
		out.write(0);
		return out.toByteArray();
	}

	private static String[] quoted(String s) {
		return new String[] { s };
	}

	private static String[] plain(Object s) {
		return new String[] { s.toString(), "" };
	}

	/** A PROGRAM file: lines 10, 20 and so on, then {@code hidden} at the top. */
	private static byte[] file(byte[] hidden, byte[]... lines) {
		ByteArrayOutputStream body = new ByteArrayOutputStream();
		int size = 4 * lines.length + hidden.length + Arrays.stream(lines).mapToInt(l -> l.length + 1).sum();
		int start = TOP + 1 - size;
		int end = start + 4 * lines.length - 1;
		byte[] out = new byte[8 + size];
		int at = end + 1;
		for (int i = 0; i < lines.length; i++) {
			int entry = 8 + 4 * (lines.length - 1 - i);
			put(out, entry, 10 * (i + 1));
			put(out, entry + 2, at + 1);
			body.write(lines[i].length);
			body.writeBytes(lines[i]);
			at += lines[i].length + 1;
		}
		body.writeBytes(hidden);
		put(out, 0, end ^ start);
		put(out, 2, end);
		put(out, 4, start);
		put(out, 6, TOP);
		System.arraycopy(body.toByteArray(), 0, out, 8 + 4 * lines.length, body.size());
		return out;
	}

	private static void put(byte[] b, int at, int word) {
		b[at] = (byte) (word >> 8);
		b[at + 1] = (byte) word;
	}

	private static TiBasicProgram parse(byte[] file) {
		return TiBasicProgram.parse(TiFile.parse(file));
	}

	private static String list(Object... parts) {
		return parse(file(new byte[0], tokens(parts))).lines().get(0).listing();
	}

	@Test
	public void lists() {
		assertEquals("10 CALL CLEAR", list(0x9D, plain("CLEAR")));
		assertEquals("10 FOR I=1 TO 10 STEP -2",
			list(0x8C, "I", 0xBE, plain(1), 0xB1, plain(10), 0xB2, 0xC2, plain(2)));
		assertEquals("10 IF A$=\"SAY \"\"HI\"\"\" THEN 300 ELSE 20",
			list(0x84, "A$", 0xBE, quoted("SAY \"HI\""), 0xB0, 0xC9, 1, 0x2C, 0x81, 0xC9, 0, 20));
		assertEquals("10 PRINT TAB(5);CHR$(X):{80}",
			list(0x9C, 0xFC, 0xB7, plain(5), 0xB6, 0xB4, 0xD6, 0xB7, "X", 0xB6, 0xB5, 0x80));
		assertEquals("10 X=1 :: DISPLAY AT(2,3) BEEP :A OR B",
			list("X", 0xBE, plain(1), 0x82, 0xA2, 0xF0, 0xB7, plain(2), 0xB3, plain(3), 0xB6, 0xEE, 0xB5, "A", 0xBA,
				"B"));
		assertEquals("10 REM  {9D} C{00}D", list(0x9A, " ", 0x9D, " C", 0, "D"));
	}

	@Test
	public void movesTheProgramToTheTopOfTheExpansion() {
		TiBasicProgram p = parse(file(new byte[20], tokens(0x8B), tokens(0x98)));
		assertEquals(TiBasicProgram.TOP, p.last());
		assertEquals(List.of(10, 20), p.lines().stream().map(TiBasicProgram.Line::number).toList());
		assertEquals(p.start() + 4, p.lines().get(0).entry()); // the highest line is first
		assertEquals(List.of(new TiBasicProgram.Span(0xFFD4, 20)), p.unused(7));
		assertEquals(List.of(), p.unused(20));
	}

	/** SYSTEX and the like: the name's entry is written with CALL LOAD. */
	@Test
	public void findsTheAddressOfALink() {
		byte[] name = tokens(0x9D, plain("LOAD"), 0xB7, plain(16376), 0xB3, plain(71), 0xB3, plain(79), 0xB3,
			plain(32), 0xB3, plain(32), 0xB3, plain(32), 0xB3, plain(32), 0xB3, plain(255), 0xB3, plain(48), 0xB6);
		byte[] hook = tokens(0x9D, plain("LOAD"), 0xB7, quoted("DSK1.X"), 0xB3, 0xC2, plain(31804), 0xB3, plain(37),
			0xB3, plain(0), 0xB3, quoted(""), 0xB3, plain(9460), 0xB3, plain(4), 0xB3, "A", 0xB3, plain(300), 0xB6);
		TiBasicProgram p = parse(file(new byte[0], name, hook,
			tokens(0x9D, plain("LINK"), 0xB7, quoted("GO"), 0xB3, "A", 0xB7, plain(1), 0xB3, plain(2), 0xB6, 0xB6),
			tokens(0x9D, plain("LINK"), 0xB7, quoted("OTHER"), 0xB6), tokens(0x9D, plain("LINK"), 0xB7, "A$", 0xB6)));
		assertEquals(List.of(new TiBasicProgram.Link("GO", 30, 0xFF30), new TiBasicProgram.Link("OTHER", 40, -1),
			new TiBasicProgram.Link(null, 0, 0x2500)), p.links());
		Map<Integer, Integer> ram = p.lowRam();
		assertEquals(10, ram.size());
		assertEquals(Integer.valueOf(4), ram.get(9460));
		assertNull(ram.get(9461)); // A is not known
		assertEquals(Integer.valueOf(44), ram.get(9462)); // 300, one byte of it
	}

	/** The routine that most programs with hidden code start first. */
	@Test
	public void unpacksHiddenCode() {
		int[] words = { 0x0200, 0xFFC0, 0x0201, 0x2000, 0x0202, 4, 0x06A0, 0xFFB8, 0x0201, 0x24F4, 0x045B, 0, // >FFA0
			0, 0, 0, 0, // >FFB8
			0x205A, 0x24F8, 0x3FF0, 0xAA55, 8, 0xFFD0, 2, 0xFFE0, // >FFC0
			0x544F, 0x4E20, 0x2020, 0x24F4, 0x544F, 0x4646, 0x2020, 0x24F6, // >FFD0 TON, TOFF
			0x04C1, 0x045B, 0, 0 }; // >FFE0
		byte[] hidden = new byte[2 * words.length];
		for (int i = 0; i < words.length; i++) {
			put(hidden, 2 * i, words[i]);
		}
		byte[] line = tokens(0x9D, plain("LINK"), 0xB7, quoted("TON"), 0xB6);
		TiBasicProgram p = parse(file(hidden, line));
		assertEquals(List.of(new TiBasicProgram.Link("TON", 10, 0x24F4), new TiBasicProgram.Link("TOFF", 0, 0x24F6)),
			p.links());
		assertEquals(8 + 4 + 16, p.lowRam().size());
		assertEquals(Integer.valueOf(0x5B), p.lowRam().get(0x24F7));
		put(hidden, 2 * 17, 0x24FA); // the code does not end where it says
		assertEquals(0, parse(file(hidden, line)).lowRam().size());
	}

	@Test
	public void aBadLineDoesNotStopTheOthers() {
		byte[] f = file(new byte[0], tokens(0x8B), tokens(0x98), tokens(0x9C));
		put(f, 8 + 4 + 2, 0x1234); // line 20
		TiBasicProgram p = parse(f);
		assertEquals(List.of(10, 30), p.lines().stream().map(TiBasicProgram.Line::number).toList());
		assertEquals(1, p.problems().size());
	}

	@Test
	public void theBigFormat() {
		byte[] program = file(new byte[0], tokens(0x8B));
		ByteArrayOutputStream out = new ByteArrayOutputStream();
		out.writeBytes(new byte[] { 7 });
		out.writeBytes("TIFILES".getBytes(StandardCharsets.US_ASCII));
		out.writeBytes(new byte[] { 0, 1, (byte) 0x82, 1, 0, (byte) 254, 1, 0 });
		out.writeBytes(new byte[128 - out.size()]);
		out.write(10);
		out.writeBytes(new byte[] { (byte) 0xAB, (byte) 0xCD, program[4], program[5], program[2], program[3], program[0],
			program[1], program[6], program[7] });
		out.write(program.length - 8);
		out.write(program, 8, program.length - 8);
		out.write(0xFF);
		out.writeBytes(new byte[128 + 256 - out.size()]);
		TiBasicProgram p = parse(out.toByteArray());
		assertEquals("10 END", p.lines().get(0).listing());
	}

	@Test
	public void refuses() {
		byte[] f = file(new byte[0], tokens(0x8B));
		assertNotNull(parse(f));
		byte[] guarded = f.clone();
		put(guarded, 0, -TiFile.word(f, 0));
		assertNotNull(parse(guarded));
		byte[] check = f.clone();
		check[0] ^= 1;
		assertNull(parse(check));
		assertNull(parse(new byte[300])); // the check of zeros is right
		assertNull(parse(Arrays.copyOf(f, f.length - 1)));
	}
}
