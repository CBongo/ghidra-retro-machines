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

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import java.io.ByteArrayOutputStream;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.Random;

import org.junit.Test;

/** Pure-JUnit coverage of {@link AtxImage} and of protected disks in the boot run (grm-1.11.23). */
public class AtxImageTest {

	@SuppressWarnings("ArrayRecordComponent") // never compared
	private record Entry(int number, int status, byte[] data) {
	}

	private static Entry sector(int number, int status, String hex) {
		return new Entry(number, status,
			Arrays.copyOf(HexFormat.of().parseHex(hex), 128));
	}

	private static void le(ByteArrayOutputStream out, long value, int bytes) {
		for (int i = 0; i < bytes; i++) {
			out.write((int) (value >> (8 * i)));
		}
	}

	/** One track record: sector list, data, and a weak-bits chunk for entry {@code weak} if not -1. */
	private static byte[] track(int number, List<Entry> entries, int weak) {
		int list = 8 + 8 * entries.size();
		int data = 32 + list + 8;
		int size = data + 128 * entries.size() + (weak >= 0 ? 8 : 0);
		ByteArrayOutputStream out = new ByteArrayOutputStream();
		le(out, size, 4);
		le(out, 0, 4);
		out.write(number);
		out.write(0);
		le(out, entries.size(), 2);
		le(out, 0, 8);
		le(out, 32, 4);
		le(out, 0, 8);
		le(out, list, 4);
		le(out, 1, 4);
		for (int i = 0; i < entries.size(); i++) {
			out.write(entries.get(i).number);
			out.write(entries.get(i).status);
			le(out, 1000L * i, 2);
			le(out, data + 128L * i, 4);
		}
		le(out, 8 + 128L * entries.size(), 4);
		le(out, 0, 4);
		entries.forEach(e -> out.writeBytes(e.data));
		if (weak >= 0) {
			le(out, 8, 4);
			out.write(0x10);
			out.write(weak);
			le(out, 64, 2);
		}
		return out.toByteArray();
	}

	private static byte[] atx(byte[]... tracks) {
		ByteArrayOutputStream out = new ByteArrayOutputStream();
		out.writeBytes(Arrays.copyOf(new byte[] { 'A', 'T', '8', 'X', 1, 0, 1, 0 }, 28));
		le(out, 48, 4);
		le(out, 0, 16);
		for (byte[] t : tracks) {
			out.writeBytes(t);
		}
		return out.toByteArray();
	}

	@Test
	public void aGoodCopyIsPreferredAndCopiesTakeTurns() {
		AtrImage disk = AtrImage.of(atx(track(1, List.of(sector(3, 0x08, "11"), sector(3, 0, "22"),
			sector(18, 0x08, "33")), 2)));
		assertEquals(720, disk.sectorCount());
		assertEquals(0x22, disk.sector(21)[0]);
		assertEquals("a bad sector still has data", 0x33, disk.sector(36)[0]);
		assertNull(disk.sector(1));
		assertEquals(0x08, disk.read(21, 0).status());
		assertEquals(0, disk.read(21, 1).status());
		assertEquals(0x11, disk.read(21, 2).data()[0]);
		assertEquals(AtxImage.MISSING, disk.read(1, 0).status());
		String problems = disk.problems().toString();
		assertTrue(problems, problems.contains("sector(s) 21, 36: read with an error") &&
			problems.contains("sector(s) 21: on the disk more than once") &&
			problems.contains("sector(s) 36: with bits that read differently") &&
			problems.contains("718 of 720 sectors are not on the disk"));
	}

	@Test
	public void damagedFilesAreReadAsFarAsTheyGo() {
		byte[] whole = atx(track(0, List.of(sector(1, 0, "44"), sector(2, 0, "55")), -1),
			track(50, List.of(sector(1, 0, "66")), -1));
		assertTrue(AtrImage.of(whole).problems().toString().contains("track 50 is past the end"));
		for (int length = 48; length < whole.length; length++) {
			assertNotNull(AtrImage.of(Arrays.copyOf(whole, length)));
		}
		Random r = new Random(3);
		for (int i = 0; i < 20000; i++) {
			byte[] b = whole.clone();
			for (int k = 0; k < 4; k++) {
				b[28 + r.nextInt(120)] = (byte) r.nextInt(256);
			}
			AtrImage.of(b).sector(1);
		}
		whole[18] = 2;
		assertNull("double density is not read", AtrImage.of(whole));
	}

	/** The usual check: the loader goes on only if a sector reads with an error. */
	@Test
	public void aLoaderThatWantsABadSectorGetsOne() {
		String read4 = "a9048d0a03a9008d0403a9408d05032053e4"; // to $4000
		String read5 = "a9058d0a03a9008d0403a9208d05032053e4"; // to $2000
		String boot = "000100070607" + read4 + "10fe" + read5 + "4c0020"; // BPL * after the first
		for (int status : new int[] { 0x08, 0 }) {
			List<Entry> entries = new ArrayList<>(List.of(sector(1, 0, boot), sector(2, 0, ""),
				sector(3, 0, ""), sector(4, status, "77"), sector(5, 0, "4c0020")));
			byte[] file = atx(track(0, entries, -1));
			AtariDiskContents disk = AtariDiskContents.read(file, "game.atx").withLaterStage();
			assertEquals(status != 0,
				disk.members().stream().anyMatch(m -> m.name().equals(AtariBootRun.MEMBER_NAME)));
			AtrImage image = AtrImage.of(file);
			AtariBootRun run = AtariBootRun.run(image, AtariBootSectors.recover(image));
			if (status != 0) {
				assertEquals(0x2000, run.stage().entry());
				assertEquals("the bad sector's data arrives", 0x77, run.stage().memory()[0x4000]);
			}
		}
	}

	/** The OS asks again after an error, and finds the good copy: Archon II makes its key from both reads. */
	@Test
	public void theOsRetriesABadRead() {
		String read = "a9048d0a03a9008d0403a9%s8d05032053e4"; // sector 4
		String boot = "000100070607" + String.format(read, "40") + "30fe" + String.format(read, "20") +
			"30fe" + "4c0020";
		AtrImage image = AtrImage.of(atx(track(0, List.of(sector(1, 0, boot), sector(4, 0, "4c0020"),
			sector(4, 0x08, "77")), -1)));
		AtariBootRun run = AtariBootRun.run(image, AtariBootSectors.recover(image));
		assertEquals(0x2000, run.stage().entry());
		assertEquals("not the bad copy's $77", 0x4C, run.stage().memory()[0x2000]);
	}

	@Test
	public void theBestCopyIsNotShared() {
		AtrImage disk = AtrImage.of(atx(track(0, List.of(sector(1, 0, "0102")), -1)));
		disk.sector(1)[0] = 9;
		assertArrayEquals(new byte[] { 1, 2 }, Arrays.copyOf(disk.sector(1), 2));
	}
}
