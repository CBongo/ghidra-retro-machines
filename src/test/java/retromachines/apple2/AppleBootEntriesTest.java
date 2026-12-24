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
import static org.junit.Assert.assertTrue;

import java.util.List;
import java.util.Set;

import org.junit.Test;

import ghidra.app.util.bin.ByteArrayProvider;
import ghidra.formats.gfilesystem.FSRLRoot;
import ghidra.formats.gfilesystem.GFile;
import ghidra.formats.gfilesystem.fileinfo.FileAttributeType;
import ghidra.util.task.TaskMonitor;

import retromachines.apple2.AppleDskImage.Order;

/** Boot sectors beside the files of a disk with a catalog (grm-1.10.43). */
public class AppleBootEntriesTest {

	private static final String NAME = "#BOOT0#060800";

	/** A DOS 3.3 disk with one file, whose boot sector is one sector of {@code fill}. */
	private static byte[] disk(int fill) {
		byte[] img = new Dos33ImageTest.Builder().file("HELLO", 0x02, new byte[] { 3, 0, 1, 2, 3 })
				.build(Order.DOS);
		if (fill != 0) {
			java.util.Arrays.fill(img, 0, 256, (byte) fill);
			img[0] = 1;
		}
		return img;
	}

	/** A boot sector with DOS 3.3's parameters; {@code leftover} is in the part not used. */
	private static byte[] dosLike(int leftover, int page) {
		byte[] b = new byte[256];
		b[0] = 1;
		b[1] = 0x55;
		b[0x5D] = (byte) leftover;
		b[0xFE] = (byte) page;
		b[0xFF] = 9;
		return b;
	}

	@Test
	public void anUnknownBootSectorIsListed() {
		var entries = AppleBootEntries.of(AppleDskImage.of(disk(0x41), Order.DOS));
		assertEquals(Set.of(NAME), entries.keySet());
		assertEquals(256, entries.get(NAME).length);
	}

	@Test
	public void aBlankTrackOrAnotherSizeHasNone() {
		assertTrue(AppleBootEntries.of(AppleDskImage.of(disk(0), Order.DOS)).isEmpty());
		assertTrue(AppleBootEntries.of(AppleDskImage.of(new byte[1024], Order.DOS)).isEmpty());
	}

	@Test
	public void stockIsToldByItsCodeAndNotByLeftovers() {
		String dos = AppleBootStages.sha256(dosLike(0, 0x36), 0, 0x5D);
		assertTrue(AppleBootEntries.isStock(dosLike(0, 0x36), dos, ""));
		assertTrue("slave disk, other leftovers",
			AppleBootEntries.isStock(dosLike(7, 0xB6), dos, ""));
		assertFalse("loads elsewhere", AppleBootEntries.isStock(dosLike(0, 0x40), dos, ""));
		byte[] patched = dosLike(0, 0x36);
		patched[0x4B] = 1;
		assertFalse("a crack's patch", AppleBootEntries.isStock(patched, dos, ""));
		byte[] prodos = dosLike(1, 2);
		String whole = AppleBootStages.sha256(prodos, 0, 256);
		assertTrue(AppleBootEntries.isStock(prodos, "", whole));
		assertFalse(AppleBootEntries.isStock(dosLike(2, 2), "", whole));
	}

	@Test
	public void theDiskListsAndReadsTheEntry() throws Exception {
		byte[] img = disk(0x41);
		try (Dos33FileSystem fs = new Dos33FileSystem(FSRLRoot.makeRoot("dos33"),
			new ByteArrayProvider("game.dsk", img), null)) {
			List<GFile> files = fs.getListing(null);
			assertEquals(List.of("HELLO#FC0801", NAME),
				files.stream().map(GFile::getName).sorted(java.util.Comparator.reverseOrder())
						.toList());
			GFile boot = fs.lookup("/" + NAME);
			assertArrayEquals(java.util.Arrays.copyOf(img, 256),
				fs.getByteProvider(boot, TaskMonitor.DUMMY).readBytes(0, 256));
			assertEquals(256L, (long) fs.getFileAttributes(boot, TaskMonitor.DUMMY)
					.get(FileAttributeType.SIZE_ATTR, Long.class, 0L));
		}
	}

	@Test
	public void aProdosVolumeListsAndReadsTheEntryInEitherOrder() throws Exception {
		ProdosImageTest.Vol v = ProdosImageTest.sample();
		java.util.Arrays.fill(v.blk[0], (byte) 0x41);
		v.blk[0][0] = 1;
		for (byte[] img : List.of(v.raw(), v.dosOrder())) {
			try (ProdosFileSystem fs = new ProdosFileSystem(FSRLRoot.makeRoot("prodos"),
				new ByteArrayProvider("vol.dsk", img), null)) {
				GFile boot = fs.lookup("/" + NAME);
				assertArrayEquals(java.util.Arrays.copyOf(v.blk[0], 256),
					fs.getByteProvider(boot, TaskMonitor.DUMMY).readBytes(0, 256));
			}
		}
	}

	@Test
	public void aLargerProdosVolumeHasNoFloppyBootSectors() throws Exception {
		ProdosImageTest.Vol v = new ProdosImageTest.Vol(1600);
		java.util.Arrays.fill(v.blk[0], (byte) 0x41);
		v.blk[0][0] = 1;
		try (ProdosFileSystem fs = new ProdosFileSystem(FSRLRoot.makeRoot("prodos"),
			new ByteArrayProvider("vol.po", v.raw()), null)) {
			assertEquals(List.of(), fs.getListing(null));
		}
	}

	@Test
	public void theLoaderStartsItLikeAPlainBootMember() {
		assertTrue(AppleBootImage.isBootMember("game.dsk/" + NAME));
		assertTrue(AppleBootStages.isStageMember(NAME));
		assertEquals(AppleBootImage.ENTRY, AppleBootStages.entryOf(NAME));
		assertEquals(0xA806, AppleBootStages.entryOf("#BOOT1_A806#069600"));
	}
}
