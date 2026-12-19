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
package retromachines.apple2;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

import ghidra.app.util.bin.ByteArrayProvider;

import retromachines.apple2.AppleDskImage.Order;

/** The boot stage of a disk with no file system (grm-1.10.7). */
public class AppleBootImageTest {

	private static final int[] PO = { 0, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 15 };

	/**
	 * A 140K image whose track 0 PHYSICAL sector p is filled with 0x40+p (byte 0 of physical 0 is
	 * the count), stored in {@code order}: physical -> DOS logical -> file sector.
	 */
	private static byte[] bootDisk(int count, Order order) {
		byte[] img = new byte[AppleDskImage.SIZE];
		for (int p = 0; p < 16; p++) {
			int logical = AppleBootImage.dosSectorOf(p);
			int fileSector = order == Order.DOS ? logical : PO[logical];
			int off = fileSector * AppleDskImage.SECTOR_SIZE;
			for (int i = 0; i < AppleDskImage.SECTOR_SIZE; i++) {
				img[off + i] = (byte) (0x40 + p);
			}
		}
		img[physicalOffset(0, order)] = (byte) count;
		return img;
	}

	private static int physicalOffset(int p, Order order) {
		int logical = AppleBootImage.dosSectorOf(p);
		return (order == Order.DOS ? logical : PO[logical]) * AppleDskImage.SECTOR_SIZE;
	}

	@Test
	public void interleaveIsTheDos33Skew() {
		// DOS 3.3 RWTS: logical 1 is physical 13, logical 7 is physical 1 (Beneath Apple DOS).
		assertEquals(7, AppleBootImage.dosSectorOf(1));
		assertEquals(1, AppleBootImage.dosSectorOf(13));
		assertEquals(15, AppleBootImage.dosSectorOf(15));
	}

	@Test
	public void loadsPhysicalSectorsInBootRomOrder() {
		for (Order order : Order.values()) {
			byte[] boot = AppleBootImage.recover(AppleDskImage.of(bootDisk(3, order), order));
			assertNotNull(order.name(), boot);
			assertEquals(3 * 256, boot.length);
			assertEquals(3, boot[0]);
			assertEquals(0x40, boot[1]);
			assertEquals(0x41, boot[256]);
			assertEquals(0x42, boot[512]);
		}
	}

	@Test
	public void zeroOrOneIsOneSector() {
		assertEquals(256, AppleBootImage.recover(AppleDskImage.of(bootDisk(0, Order.DOS),
			Order.DOS)).length);
		assertEquals(256, AppleBootImage.recover(AppleDskImage.of(bootDisk(1, Order.DOS),
			Order.DOS)).length);
		assertEquals(16 * 256, AppleBootImage.recover(AppleDskImage.of(bootDisk(16, Order.DOS),
			Order.DOS)).length);
	}

	@Test
	public void insaneCountOrBlankTrackIsRefused() {
		assertNull(AppleBootImage.recover(AppleDskImage.of(bootDisk(17, Order.DOS), Order.DOS)));
		assertNull(AppleBootImage.recover(
			AppleDskImage.of(new byte[AppleDskImage.SIZE], Order.DOS)));
	}

	@Test
	public void probeClaimsOnlyDisksWithNoFileSystem() throws Exception {
		assertTrue(AppleBootFileSystemFactory.probe(
			new ByteArrayProvider("game.dsk", bootDisk(1, Order.DOS))));
		assertFalse(AppleBootFileSystemFactory.probe(
			new ByteArrayProvider("blank.dsk", new byte[AppleDskImage.SIZE])));
		assertFalse(AppleBootFileSystemFactory.probe(new ByteArrayProvider("short.dsk",
			new byte[1024])));
		byte[] dos = new Dos33ImageTest.Builder().file("HELLO", 0x02, new byte[] { 3, 0, 1, 2, 3 })
				.build(Order.DOS);
		dos[0] = 1;
		dos[1] = (byte) 0xA9;
		assertFalse(AppleBootFileSystemFactory.probe(new ByteArrayProvider("dos.dsk", dos)));
	}

	@Test
	public void poExtensionSelectsProdosOrder() throws Exception {
		byte[] po = bootDisk(2, Order.PRODOS);
		AppleDskImage img = AppleBootFileSystem.imageOf(new ByteArrayProvider("game.po", po));
		assertEquals(Order.PRODOS, img.order());
		assertArrayEquals(AppleBootImage.recover(AppleDskImage.of(po, Order.PRODOS)),
			AppleBootImage.recover(img));
	}

	@Test
	public void memberNameMatchesOnlyTheExactBaseName() {
		assertTrue(AppleBootImage.isBootMember("BOOT0#060800"));
		assertTrue(AppleBootImage.isBootMember("dir/game.dsk/BOOT0#060800"));
		assertFalse(AppleBootImage.isBootMember("XBOOT0#060800"));
		assertFalse(AppleBootImage.isBootMember("BOOT0#062000"));
		assertFalse(AppleBootImage.isBootMember(null));
	}
}
