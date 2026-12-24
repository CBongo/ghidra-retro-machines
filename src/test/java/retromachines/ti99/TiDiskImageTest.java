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

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;

import org.junit.Test;

/** {@link TiDiskImage} (bead grm-1.12.9) on made-up disks. Pure logic. */
public class TiDiskImageTest {

	private static void text(byte[] disk, int at, String s, int length) {
		System.arraycopy(String.format("%-" + length + "s", s).getBytes(StandardCharsets.US_ASCII), 0, disk,
			at, length);
	}

	private static void word(byte[] disk, int at, int value) {
		disk[at] = (byte) (value >> 8);
		disk[at + 1] = (byte) value;
	}

	/** An empty disk; every sector from 32 on is filled with its number. */
	private static byte[] disk(int sectors) {
		byte[] d = new byte[sectors * 256];
		text(d, 0, "TESTDISK", 10);
		word(d, 10, sectors);
		d[12] = 9;
		text(d, 13, "DSK", 3);
		for (int s = 32; s < sectors; s++) {
			Arrays.fill(d, s * 256, s * 256 + 256, (byte) s);
		}
		return d;
	}

	/** Adds a file with its descriptor in sector 2 + {@code n}; {@code pieces}: first sector, length. */
	private static void file(byte[] d, int n, String name, int flags, int end, int recordLength, int... pieces) {
		int at = (2 + n) * 256;
		word(d, 256 + 2 * n, 2 + n);
		text(d, at, name, 10);
		d[at + 12] = (byte) flags;
		int last = -1;
		for (int i = 0; i < pieces.length; i += 2) {
			last += pieces[i + 1];
			int o = at + 28 + 3 * (i / 2);
			d[o] = (byte) pieces[i];
			d[o + 1] = (byte) ((pieces[i] >> 8 & 0x0F) | (last << 4));
			d[o + 2] = (byte) (last >> 4);
		}
		word(d, at + 14, last + 1);
		d[at + 16] = (byte) end;
		d[at + 17] = (byte) recordLength;
	}

	@Test
	public void filesKeepTheirType() {
		byte[] d = disk(360);
		file(d, 0, "GAME/O", 0, 0, 80, 40, 1);
		file(d, 1, "GAME", TiFile.PROGRAM | 8, 16, 0, 350, 2);
		TiDiskImage image = TiDiskImage.read(d);
		assertEquals("TESTDISK", image.name());
		assertTrue(image.problems().toString(), image.problems().isEmpty());
		TiDiskImage.Member object = image.members().get(0);
		assertEquals("GAME_O", object.name());
		assertEquals("GAME/O", object.title());
		assertTrue(object.file().isFixed80());
		assertEquals("GAME/O", object.file().name());
		TiDiskImage.Member game = image.members().get(1);
		assertTrue(game.locked());
		assertTrue(game.file().isProgram());
		assertEquals(256 + 16, game.file().data().length);
		assertEquals((byte) 351, game.file().data()[256]);
	}

	/** Twenty sectors in three pieces on a double-density disk, so that both 12-bit numbers need all bits. */
	@Test
	public void aFileInPieces() {
		byte[] d = disk(1440);
		file(d, 0, "BIG", 0x80, 0, 254, 1000, 17, 40, 1, 700, 2);
		byte[] data = TiDiskImage.read(d).members().get(0).file().data();
		assertEquals(20 * 256, data.length);
		assertEquals((byte) 1000, data[0]);
		assertEquals((byte) 1016, data[16 * 256]);
		assertEquals((byte) 40, data[17 * 256]);
		assertEquals((byte) 701, data[19 * 256]);
	}

	@Test
	public void badPiecesLeaveTheFileOut() {
		byte[] d = disk(360);
		file(d, 0, "OUTSIDE", 0, 0, 80, 359, 2);
		file(d, 1, "SHORT", 0, 0, 80, 40, 1);
		word(d, 3 * 256 + 14, 5);
		file(d, 2, "BACK", 0, 0, 80, 40, 4, 50, 1);
		d[4 * 256 + 28 + 5] = 0;
		d[4 * 256 + 28 + 4] = 0; // the second piece ends before the first
		file(d, 3, "HUGE", 0, 0, 80, 40, 1);
		word(d, 5 * 256 + 14, 0xFFFF);
		file(d, 4, "GOOD", 0, 0, 80, 40, 1);
		word(d, 256 + 10, 4000); // a descriptor outside the image
		TiDiskImage image = TiDiskImage.read(d);
		assertEquals(1, image.members().size());
		assertEquals("GOOD", image.members().get(0).name());
		assertEquals(5, image.problems().size());
	}

	@Test
	public void equalMemberNamesAreTold() {
		byte[] d = disk(360);
		file(d, 0, "A/B", 0, 0, 80, 40, 1);
		file(d, 1, "A:B", 0, 0, 80, 41, 1);
		assertEquals("A_B~2", TiDiskImage.read(d).members().get(1).name());
	}

	@Test
	public void whatIsADisk() {
		byte[] d = disk(360);
		assertTrue(TiDiskImage.read(Arrays.copyOf(d, d.length + 768)).problems().isEmpty()); // bad-sector map
		assertFalse(TiDiskImage.read(Arrays.copyOf(d, 300 * 256)).problems().isEmpty()); // cut
		assertNull(TiDiskImage.read(Arrays.copyOf(d, d.length + 4096)));
		assertNull(TiDiskImage.read(new byte[92160]));
		assertArrayEquals(new byte[] { 7, 'T', 'I' }, Arrays.copyOf(withFile(), 3));
	}

	private static byte[] withFile() {
		byte[] d = disk(360);
		file(d, 0, "X", 0, 0, 80, 40, 1);
		return TiDiskImage.read(d).members().get(0).container();
	}
}
