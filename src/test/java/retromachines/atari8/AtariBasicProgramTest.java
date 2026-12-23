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
package retromachines.atari8;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;

import java.io.ByteArrayOutputStream;
import java.util.HexFormat;

import org.junit.Test;

/** {@link AtariBasicProgram} (bead grm-1.11.9). The whole format, from hand-made SAVE files. */
public class AtariBasicProgramTest {

	/** Variables A, X, E$ and N(. */
	private static final String NAMES = "c1 d8 45a4 4ea8 00";

	/** A line from its number and its statements, each in hex from its token on. */
	private static String line(int number, String... statements) {
		StringBuilder body = new StringBuilder();
		int at = 3;
		for (String s : statements) {
			String hex = s.replace(" ", "");
			at += 1 + hex.length() / 2;
			body.append(String.format("%02x", at)).append(hex);
		}
		return String.format("%02x%02x%02x", number & 0xFF, number >> 8, at) + body;
	}

	private static byte[] file(String... lines) {
		byte[] names = HexFormat.of().parseHex(NAMES.replace(" ", ""));
		byte[] program = HexFormat.of().parseHex(String.join("", lines));
		int values = 0x100 + names.length;
		int statements = values + 32;
		int end = statements + program.length;
		ByteArrayOutputStream out = new ByteArrayOutputStream();
		for (int p : new int[] { 0, 0x100, values - 1, values, statements, statements, end }) {
			out.write(p);
			out.write(p >> 8);
		}
		out.writeBytes(names);
		out.writeBytes(new byte[32]);
		out.writeBytes(program);
		return out.toByteArray();
	}

	private static String list(String... lines) {
		AtariBasicProgram p = AtariBasicProgram.parse(file(lines));
		assertNotNull(p);
		assertNull(p.problem());
		return String.join("\n", p.lines().stream().map(l -> l.listing()).toList());
	}

	@Test
	public void statementsVariablesAndStrings() {
		assertEquals("10 REM HI\n20 DIM E$(20),N(5)\n30 A=1:PRINT \"HI\";A\n(direct) SAVE \"D:X\"",
			list(line(10, "00 48499b"),
				line(20, "14 82 3b 0e402000000000 2c 12 83 39 0e400500000000 2c 16"),
				line(30, "36 80 2d 0e400100000000 14", "20 0f024849 15 80 16"),
				line(0x8000, "19 0f03443a58 16")));
	}

	@Test
	public void thenRunsIntoTheNextStatement() {
		assertEquals("10 IF A<>0 THEN PRINT A",
			list(line(10, "07 80 1e 0e000000000000 1b", "20 80 16")));
	}

	@Test
	public void numbers() {
		assertEquals("1 A=1536", list(line(1, "36 80 2d 0e411536000000 16")));
		assertEquals("1 A=1.5", list(line(1, "36 80 2d 0e400150000000 16")));
		assertEquals("1 A=0.05", list(line(1, "36 80 2d 0e3f0500000000 16")));
		assertEquals("1 A=-12.25", list(line(1, "36 80 2d 0ec01225000000 16")));
		assertEquals("1 A=1E+20", list(line(1, "36 80 2d 0e4a0100000000 16")));
		assertEquals("1 A=1E-10", list(line(1, "36 80 2d 0e3b0100000000 16")));
	}

	@Test
	public void machineCode() {
		AtariBasicProgram p = AtariBasicProgram.parse(file(
			line(10, "36 81 2d 3f 3a 0e411536000000 12 80 2c 16"),
			line(20, "36 81 2d 3f 3a 43 3a 0f026860 2c 2c 16"),
			line(30, "36 82 2e 0f03686860 16"),
			line(40, "36 81 2d 3f 3a 43 3a 82 2c 2c 16"),
			line(50, "36 81 2d 3f 3a 0e411536000000 25 80 2c 16")));
		assertEquals("10 X=USR(1536,A)", p.lines().get(0).listing());
		assertEquals("40 X=USR(ADR(E$))", p.lines().get(3).listing());
		assertEquals(4, p.usrs().size());
		assertEquals(1536, p.usrs().get(0).address());
		assertEquals(2, p.usrs().get(1).code().length());
		assertEquals("the literal E$ was given", p.lines().get(2).text().get(0),
			p.usrs().get(2).code());
		assertEquals("worked out", -1, p.usrs().get(3).address());
		assertNull(p.usrs().get(3).code());
	}

	@Test
	public void aStringSetTwiceIsNotKnown() {
		AtariBasicProgram p = AtariBasicProgram.parse(file(line(30, "36 82 2e 0f03686860 16"),
			line(31, "36 82 2e 0f03686860 16"), line(40, "36 81 2d 3f 3a 43 3a 82 2c 2c 16")));
		assertNull(p.usrs().get(0).code());
	}

	@Test
	public void addressesCountFromLomem() {
		AtariBasicProgram p = AtariBasicProgram.parse(file(line(10, "00 9b")));
		assertEquals(0x1DFC, p.address(AtariBasicProgram.HEADER, 0x1CFC));
	}

	@Test
	public void aBadLineEndsTheListing() {
		AtariBasicProgram p = AtariBasicProgram.parse(file(line(10, "00 9b"), "140000"));
		assertEquals(1, p.lines().size());
		assertNotNull(p.problem());
	}

	@Test
	public void otherFilesAreNotPrograms() {
		assertNull(AtariBasicProgram.parse(new byte[200]));
		assertNull(AtariBasicProgram.parse(HexFormat.of().parseHex("ffff00200220a90060")));
		byte[] cut = file(line(10, "00 48499b"));
		assertNull(AtariBasicProgram.parse(java.util.Arrays.copyOf(cut, cut.length - 1)));
	}
}
