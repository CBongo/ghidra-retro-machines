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
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertTrue;

import java.util.HexFormat;
import java.util.List;

import org.junit.Test;

/** Pure-JUnit coverage of {@link AtariBootRun} (bead grm-1.11.21): boot disks written in hex. */
public class AtariBootRunTest {

	private static final String READ_5_TO_2000 = "a9058d0a03a9008d0403a9208d05032053e4";

	/** One boot sector at $0700 that runs {@code code} at $0706, then sectors 5 and 6. */
	private static byte[] disk(String code, String five, String six) {
		byte[] b = new byte[16 + 720 * 128];
		put(b, 0, "96020016" + "8000");
		put(b, 16, "00010007" + "0607" + code);
		put(b, 16 + 4 * 128, five);
		put(b, 16 + 5 * 128, six);
		return b;
	}

	private static void put(byte[] b, int at, String hex) {
		byte[] data = HexFormat.of().parseHex(hex);
		System.arraycopy(data, 0, b, at, data.length);
	}

	private static AtariBootRun run(String code, String five, String six) {
		AtrImage image = AtrImage.of(disk(code, five, six));
		return AtariBootRun.run(image, AtariBootSectors.recover(image));
	}

	@Test
	public void theLastProgramStartedCounts() {
		AtariBootRun run = run(READ_5_TO_2000 + "4c0020",
			"a9068d0a03a9308d05032053e44c0030", "4c0030");
		assertEquals(0x3000, run.stage().entry());
		AtariBinaryFile file = AtariBinaryFile.parse(AtariBootRun.toLoadFile(run.stage()));
		assertNull(file.problem());
		assertEquals("[700-77f, 2000-207f, 3000-307f, 2e0-2e1]", file.segments()
				.stream()
				.map(s -> Integer.toHexString(s.start()) + "-" + Integer.toHexString(s.end()))
				.toList()
				.toString());
	}

	@Test
	public void dataReadAfterwardsIsNotAStage() {
		AtariBootRun run = run(READ_5_TO_2000 + "4c0020",
			"a9068d0a03a9308d05032053e44c0d20", "4c0030");
		assertEquals(0x2000, run.stage().entry());
		assertEquals(0, run.stage().memory()[0x3000]);
	}

	@Test
	public void aPartTheProgramCallsKeepsTheProgramsEntry() {
		AtariBootRun run = run(READ_5_TO_2000 + "4c0020",
			"a9068d0a03a9308d05032053e42000304c1020", "a95560");
		assertEquals(0x2000, run.stage().entry());
		assertEquals("but its bytes are there", 0x55, run.stage().memory()[0x3001]);
		assertEquals("a first stage may be called", 0x2000,
			run(READ_5_TO_2000 + "200020" + "4c1b07", "60", "").stage().entry());
	}

	@Test
	public void codeCopiedToAnotherPlaceIsAStage() {
		String copy = "a200" + "bd0020" + "9d0040" + "e8" + "10f7" + "4c0040"; // 128 bytes
		assertEquals(0x4000, run(READ_5_TO_2000 + copy, "4c0040", "").stage().entry());
	}

	@Test
	public void inputIsEventuallyGiven() {
		for (String wait : List.of("ad8402d0fb", "ad10d0d0fb", "ad1fd0c907f0f9", "adfc02c9fff0f9")) {
			AtariBootRun run = run(wait + READ_5_TO_2000 + "4c0020", "4c0020", "");
			assertEquals(wait, 0x2000, run.stage().entry());
		}
	}

	/** Ballblazer waits for a counter that its vertical blank handler changes (grm-1.11.26). */
	@Test
	public void theVerticalBlankHandlerRuns() {
		String wait = "a580d0fc"; // LDA $80 / BNE *-2
		String two = "a9028580";
		for (int vector : new int[] { 0x22, 0x24 }) {
			String end = vector == 0x22 ? "4c5fe4" : "4c62e4"; // SYSVBV or XITVBV
			// Set the handler at $0740 through the vector itself, high byte last.
			String set = String.format("a9408d%02x02a9078d%02x02", vector, vector + 1);
			String code = two + set + "a255a066" + wait + "e055d0fec066d0fe" + READ_5_TO_2000 + "4c0020";
			String handler = "a200a000c680" + end;
			byte[] b = disk(code, "4c0020", "");
			put(b, 16 + 0x40, handler);
			AtrImage image = AtrImage.of(b);
			AtariBootRun run = AtariBootRun.run(image, AtariBootSectors.recover(image));
			assertEquals("vector " + vector + ": X and Y are kept", 0x2000, run.stage().entry());
			// With the interrupt turned off the loop never ends.
			put(b, 16 + 6, "a9008d0ed4" + code);
			assertNull(AtariBootRun.run(image, AtariBootSectors.recover(image)).stage());
		}
	}

	@Test
	public void aSuccessfulBootGoesThroughDosvec() {
		String code = "a900850aa920850b" + READ_5_TO_2000 + "a9608d0607" + "1860";
		assertEquals(0x2000, run(code, "4c0020", "").stage().entry());
	}

	@Test
	public void aRunThatReadsNothingSaysWhy() {
		assertNull(run("4c0607", "", "").stage());
		assertEquals("OS routine $F000", run("4c00f0", "", "").stop());
		assertEquals("opcode $02 at $0706", run("02", "", "").stop());
		assertEquals("the boot code reported an error", run("3860", "", "").stop());
		assertEquals("the boot code returned and DOSVEC was not set",
			run("a9608d0607" + "1860", "", "").stop());
	}

	@Test
	public void aMissingSectorIsAnError() {
		// Sector $FF05: the loader sees N set and Y = 144, and stops on its own terms.
		AtariBootRun run = run("a9ff8d0b03" + READ_5_TO_2000 + "3003" + "4c0020" + "c090f0fe", "4c0020", "");
		assertNull(run.stage());
		assertTrue(run.trace().toString(), run.trace().get(0).endsWith(": 144"));
	}

	@Test
	public void theMemberIsAddedOnlyWhenThereIsOne() {
		AtariDiskContents found =
			AtariDiskContents.read(disk(READ_5_TO_2000 + "4c0020", "4c0020", ""), "x.atr");
		assertEquals("[BOOTSECTORS.boot, BOOTSTAGE.xex]", found.withLaterStage()
				.members().stream().map(AtariDosImage.Member::name).toList().toString());
		AtariDiskContents none = AtariDiskContents.read(disk("4c0607", "", ""), "x.atr");
		assertSame(none.members(), none.withLaterStage().members());
		assertTrue(none.withLaterStage().problems().get(1).startsWith("no later boot stage found"));
	}
}
