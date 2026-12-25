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

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;

import org.junit.Test;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Instruction;

import retromachines.support.AbstractProgramTest;

/**
 * Every GPL opcode with every operand form (bead grm-1.12.28). The cases are written by
 * tools/recon/ti99/gpl_cases.py, which also compares them with the xdt99 tools.
 */
public class GplDecodeCasesTest extends AbstractProgramTest {

	private static final Path CASES = Path.of("src/test/resources/gpl-decode-cases.txt");
	private static final int SLOT = 16;

	private record Case(long start, String hex, String text) {

		int length() {
			return hex.length() / 2;
		}
	}

	private static List<Case> read() throws Exception {
		List<Case> cases = new ArrayList<>();
		for (String line : Files.readAllLines(CASES, StandardCharsets.UTF_8)) {
			if (!line.startsWith("#")) {
				int bar = line.indexOf('|');
				cases.add(new Case((long) cases.size() * SLOT, line.substring(0, bar),
					line.substring(bar + 1)));
			}
		}
		return cases;
	}

	/** The instructions of a case, and a note when they do not end where its bytes do. */
	private String decoded(Case c) {
		Address start = addr(c.start());
		Address end = start.add(c.length());
		List<String> found = new ArrayList<>();
		Address next = start;
		for (Instruction ins : program.getListing().getInstructions(start, true)) {
			if (ins.getMinAddress().compareTo(end) >= 0) {
				break;
			}
			found.add(ins.toString());
			next = ins.getMinAddress().add(ins.getLength());
		}
		String text = String.join("; ", found);
		return found.isEmpty() || next.equals(end) ? text : text + " (ends at " + next + ")";
	}

	@Test
	public void everyCaseDecodesAsWritten() throws Exception {
		List<Case> cases = read();
		builder = newBuilder("Cases", GplLanguageTest.LANGUAGE_ID);
		builder.createMemory("grom", "0x0", 0x10000);
		program = builder.getProgram();
		inTx(program, "cases", () -> {
			for (Case c : cases) {
				program.getMemory().setBytes(addr(c.start()),
					HexFormat.of().parseHex(c.hex()));
				// Only the case: a branch or a CALL must not start another one.
				Address start = addr(c.start());
				new DisassembleCommand(start,
					new AddressSet(start, start.add(c.length() - 1)), true).applyTo(program);
			}
		});
		StringBuilder expected = new StringBuilder();
		StringBuilder actual = new StringBuilder();
		for (Case c : cases) {
			String head = c.hex() + "|";
			expected.append(head).append(c.text()).append('\n');
			actual.append(head).append(decoded(c)).append('\n');
		}
		assertEquals(1062, cases.size());
		assertEquals(expected.toString(), actual.toString());
	}
}
