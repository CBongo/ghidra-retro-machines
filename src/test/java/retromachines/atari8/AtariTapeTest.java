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
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import java.io.ByteArrayOutputStream;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;

import org.junit.Test;

/** Pure-JUnit coverage of {@link AtariTape} and of booting one (bead grm-1.11.16). */
public class AtariTapeTest {

	/** $0606: opens C: and reads $C0 bytes to $2000; $0640: goes there; $0650: the name. */
	private static final String BOOT = "000100064006" +
		"a210a9039d4203a9509d4403a9069d4503a9049d4a032056e4" +
		"a9079d4203a9009d4403a9209d4503a9c09d4803a9009d49032056e41860";

	private static byte[] boot() {
		byte[] b = new byte[128];
		byte[] code = HexFormat.of().parseHex(BOOT);
		System.arraycopy(code, 0, b, 0, code.length);
		System.arraycopy(HexFormat.of().parseHex("4c0020"), 0, b, 0x40, 3);
		System.arraycopy(HexFormat.of().parseHex("433a9b"), 0, b, 0x50, 3);
		return b;
	}

	private static void chunk(ByteArrayOutputStream out, String type, int word, byte[] data) {
		out.writeBytes(type.getBytes(java.nio.charset.StandardCharsets.ISO_8859_1));
		for (int v : new int[] { data.length, word }) {
			out.write(v);
			out.write(v >> 8);
		}
		out.writeBytes(data);
	}

	private static void record(ByteArrayOutputStream out, int gap, int control, byte[] data) {
		byte[] r = new byte[132];
		r[0] = r[1] = 0x55;
		r[2] = (byte) control;
		System.arraycopy(data, 0, r, 3, data.length);
		int sum = 0;
		for (byte b : r) {
			sum += b & 0xFF;
			sum = (sum & 0xFF) + (sum >> 8);
		}
		r[131] = (byte) sum;
		chunk(out, "data", gap, r);
	}

	/** A boot file, and a file of 192 bytes whose second record is partly filled. */
	private static ByteArrayOutputStream tape() {
		ByteArrayOutputStream out = new ByteArrayOutputStream();
		chunk(out, "FUJI", 0, new byte[0]);
		chunk(out, "baud", 600, new byte[0]);
		record(out, 20000, 0xFC, boot());
		record(out, 250, 0xFE, new byte[0]);
		byte[] first = new byte[128];
		first[0] = 0x4C; // JMP $2000
		first[2] = 0x20;
		record(out, 20000, 0xFC, first);
		byte[] second = new byte[128];
		Arrays.fill(second, 0, 64, (byte) 0x11);
		second[127] = 64;
		record(out, 250, 0xFA, second);
		record(out, 250, 0xFE, new byte[0]);
		return out;
	}

	private static List<String> names(AtariDiskContents c) {
		return c.members().stream().map(m -> m.name() + " " + m.data().length).toList();
	}

	@Test
	public void theFilesAndTheBootRecordsAreMembers() {
		AtariDiskContents c = AtariDiskContents.read(tape().toByteArray(), "x.cas");
		assertEquals(List.of("FILE01 128", "FILE02 192", "BOOTSECTORS.boot 128"), names(c));
		assertEquals(List.of(), c.problems());
		assertEquals("BOOTSTAGE.xex", c.withLaterStage().members().get(3).name());
	}

	/** Opening C: passes the end of the boot file, which nothing has read. */
	@Test
	public void theBootLoaderReadsTheNextFile() {
		AtariBootRun run =
			AtariDiskContents.read(tape().toByteArray(), "x.cas").boot(Integer.MAX_VALUE, null);
		assertEquals("open C: at record 3", run.trace().get(0));
		assertEquals("R tape from record 3: $C0 bytes -> $2000: 1", run.trace().get(1));
		assertEquals(0x2000, run.stage().entry());
		assertEquals(0x11, run.stage().memory()[0x20BF]);
		assertEquals("stage 1: code read from the tape, at $2000 (2 records read so far)",
			run.begun().get(0).text());
	}

	@Test
	public void readingPastTheEndSaysSo() {
		byte[] image = tape().toByteArray();
		// The length in the boot record, 0xC0 -> 0xD0; checksums only make a note.
		int at = 8 + 8 + 8 + 3 + 6 + 25 + 16;
		assertEquals((byte) 0xC0, image[at]);
		image[at] = (byte) 0xD0;
		AtariDiskContents c = AtariDiskContents.read(image, "x.cas");
		assertEquals(List.of("wrong checksum in record 1"), c.problems());
		assertEquals("R tape from record 3: $C0 bytes -> $2000: 136", c.boot(1, null).trace().get(1));
	}

	@Test
	public void otherSignalsAreNoted() {
		ByteArrayOutputStream out = tape();
		chunk(out, "fsk ", 100, new byte[4]);
		chunk(out, "data", 100, new byte[1000]);
		assertEquals(List.of("2 part(s) of the tape are not standard records and were left out"),
			AtariTape.of(out.toByteArray()).problems());
	}

	@Test
	public void damagedImagesDoNotThrow() {
		byte[] image = tape().toByteArray();
		for (int n = 0; n < image.length; n++) {
			byte[] cut = Arrays.copyOf(image, n);
			assertEquals(n >= 8, AtariTape.matches(cut));
			AtariDiskContents.read(cut, "x.cas");
		}
		assertNull(AtariTape.of(new byte[200]));
	}

	@Test
	public void aTapeWithoutABootFileStillShowsItsFiles() {
		ByteArrayOutputStream out = new ByteArrayOutputStream();
		chunk(out, "FUJI", 0, new byte[0]);
		record(out, 20000, 0xFC, new byte[128]);
		AtariDiskContents c = AtariDiskContents.read(out.toByteArray(), "x.cas");
		assertEquals(List.of("FILE01 128"), names(c));
		assertNull(c.bootSectors());
		assertFalse(AtariTape.of(out.toByteArray()).records().isEmpty());
		assertTrue(c.withLaterStage().problems().isEmpty());
	}
}
