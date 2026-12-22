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

import java.util.Arrays;

import org.junit.Test;

/** Pure-JUnit coverage of {@link AtariBootSectors} and {@link AtariDiskContents} (bead grm-1.11.5). */
public class AtariBootSectorsTest {

	/** An image with a boot header in sector 1; every other boot byte is its sector number. */
	private static byte[] disk(int sectorSize, int count, int load, int init) {
		int body = 384 + 717 * sectorSize;
		byte[] b = new byte[16 + body];
		b[0] = (byte) 0x96;
		b[1] = 2;
		b[2] = (byte) (body / 16);
		b[3] = (byte) ((body / 16) >> 8);
		b[4] = (byte) sectorSize;
		b[5] = (byte) (sectorSize >> 8);
		for (int n = 1; n <= 3; n++) {
			Arrays.fill(b, 16 + (n - 1) * 128, 16 + n * 128, (byte) n);
		}
		b[16] = 0;
		b[17] = (byte) count;
		b[18] = (byte) load;
		b[19] = (byte) (load >> 8);
		b[20] = (byte) init;
		b[21] = (byte) (init >> 8);
		return b;
	}

	private static byte[] recover(byte[] disk) {
		return AtariBootSectors.recover(AtrImage.of(disk));
	}

	@Test
	public void bootSectorsComeOutWithTheirAddresses() {
		for (int size : new int[] { 128, 256 }) {
			byte[] disk = disk(size, 3, 0x0700, 0x1540);
			byte[] boot = recover(disk);
			assertArrayEquals(Arrays.copyOfRange(disk, 16, 16 + 384), boot);
			assertEquals(new AtariBootSectors(0x0700, 0x1540, 384), AtariBootSectors.parse(boot));
			assertEquals(0x0706, AtariBootSectors.parse(boot).entry());
		}
		assertEquals("0 means 256", 0x8000, recover(disk(128, 0, 0x2000, 0x2006)).length);
	}

	@Test
	public void aDiskThatCannotBootHasNone() {
		assertNull("under the OS variables", recover(disk(128, 3, 0x0100, 0x0106)));
		assertNull("runs into the OS ROM", recover(disk(128, 3, 0xBF00, 0xBF06)));
		assertNull("sector 4 has 256 bytes", recover(disk(256, 4, 0x0700, 0x0706)));
		assertNull("blank", recover(new byte[720 * 128]));
		byte[] nothingToRun = disk(128, 3, 0x0700, 0x0706);
		nothingToRun[16 + 6] = 0;
		assertNull("BRK at load + 6", recover(nothingToRun));
		byte[] shortImage = Arrays.copyOf(disk(128, 100, 0x0700, 0x0706), 16 + 50 * 128);
		assertNull("sectors missing", recover(shortImage));
	}

	@Test
	public void aBootMemberMustBeExactlyTheSectorsItCounts() {
		byte[] boot = recover(disk(128, 3, 0x0700, 0x0706));
		assertNull(AtariBootSectors.parse(Arrays.copyOf(boot, 256)));
		assertNull(AtariBootSectors.parse(Arrays.copyOf(boot, 512)));
	}

	@Test
	public void aDosDiskShowsItsFilesAndItsBootSectors() {
		byte[] d = disk(128, 3, 0x0700, 0x0706);
		int entry = 16 + 360 * 128;
		byte[] name = { 0x42, 1, 0, 4, 0, 'A', ' ', ' ', ' ', ' ', ' ', ' ', ' ', ' ', ' ', ' ' };
		System.arraycopy(name, 0, d, entry, 16);
		d[16 + 3 * 128 + 127] = 5;
		AtariDiskContents c = AtariDiskContents.read(d, "x.atr");
		assertEquals("[A, " + AtariBootSectors.MEMBER_NAME + "]",
			c.members().stream().map(AtariDosImage.Member::name).toList().toString());
		assertEquals(0, c.problems().size());
	}

	@Test
	public void aHeaderlessBootDiskNeedsTheXfdName() {
		byte[] d = disk(128, 3, 0x0700, 0x0706);
		byte[] raw = Arrays.copyOfRange(d, 16, d.length);
		assertNotNull(AtariDiskContents.read(raw, "GAME.XFD"));
		assertNull(AtariDiskContents.read(raw, "game.img"));
		assertNull(AtariDiskContents.read(raw, null));
		assertEquals(1, AtariDiskContents.read(d, null).problems().size());
	}
}
