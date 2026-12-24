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

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Random;

import org.junit.Assume;
import org.junit.Test;

import retromachines.apple2.AppleDskImage.Order;

/**
 * Pure-JUnit coverage of {@link AppleDskImage} and {@link Dos33Image} (bead grm-1.10.5) over
 * images built in the test, in both sector orders. Nothing here is derived from a real disk.
 */
public class Dos33ImageTest {

	private static final int[] PO = { 0, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 15 };

	// ------------------------------------------------------------------
	// Synthetic image builder
	// ------------------------------------------------------------------

	/** Builds a DOS 3.3 disk logically, then serializes it in either sector order. */
	static final class Builder {
		final byte[][][] sec = new byte[35][16][256];
		int nextTrack = 1;
		int nextSector = 0;
		final List<byte[]> entries = new ArrayList<>();

		Builder() {
			byte[] v = sec[17][0];
			v[0] = 4;
			v[3] = 3;
			v[0x27] = 122;
			v[0x34] = 35;
			v[0x35] = 16;
			v[0x37] = 1;
		}

		int[] alloc() {
			if (nextTrack == 17) {
				nextTrack = 18;
			}
			int[] ts = { nextTrack, nextSector };
			if (++nextSector == 16) {
				nextSector = 0;
				nextTrack++;
			}
			return ts;
		}

		static byte[] name(String s) {
			byte[] n = new byte[30];
			java.util.Arrays.fill(n, (byte) 0xA0);
			for (int i = 0; i < s.length(); i++) {
				n[i] = (byte) (s.charAt(i) | 0x80);
			}
			return n;
		}

		/** Adds a file whose data is {@code data} (zero-padded to whole sectors). */
		Builder file(String name, int type, byte[] data) {
			return file(name(name), type, data, false);
		}

		Builder file(byte[] name, int type, byte[] data, boolean holeFirst) {
			int dataSectors = (data.length + 255) / 256;
			int[][] pairs = new int[dataSectors + (holeFirst ? 1 : 0)][];
			int p = 0;
			if (holeFirst) {
				pairs[p++] = new int[] { 0, 0 };
			}
			for (int i = 0; i < dataSectors; i++) {
				int[] ts = alloc();
				pairs[p++] = ts;
				System.arraycopy(data, i * 256, sec[ts[0]][ts[1]], 0,
					Math.min(256, data.length - i * 256));
			}
			int lists = Math.max(1, (pairs.length + 121) / 122);
			int[][] listTs = new int[lists][];
			for (int i = 0; i < lists; i++) {
				listTs[i] = alloc();
			}
			for (int i = 0; i < lists; i++) {
				byte[] l = sec[listTs[i][0]][listTs[i][1]];
				if (i + 1 < lists) {
					l[1] = (byte) listTs[i + 1][0];
					l[2] = (byte) listTs[i + 1][1];
				}
				l[5] = (byte) ((i * 122) & 0xff);
				l[6] = (byte) ((i * 122) >> 8);
				for (int k = 0; k < 122 && i * 122 + k < pairs.length; k++) {
					int[] ts = pairs[i * 122 + k];
					l[0x0C + 2 * k] = (byte) ts[0];
					l[0x0D + 2 * k] = (byte) ts[1];
				}
			}
			byte[] e = new byte[35];
			e[0] = (byte) listTs[0][0];
			e[1] = (byte) listTs[0][1];
			e[2] = (byte) type;
			System.arraycopy(name, 0, e, 3, 30);
			int count = dataSectors + lists;
			e[33] = (byte) count;
			e[34] = (byte) (count >> 8);
			entries.add(e);
			return this;
		}

		/** Adds a raw (possibly deleted) catalog entry. */
		Builder rawEntry(byte[] e) {
			entries.add(e);
			return this;
		}

		/** Logical image: catalog sectors 17/15, 17/14, ... chained, then serialized. */
		byte[] build(Order order) {
			int cat = 15;
			sec[17][0][1] = 17;
			sec[17][0][2] = (byte) cat;
			for (int i = 0; i < entries.size(); i++) {
				if (i > 0 && i % 7 == 0) {
					sec[17][cat][1] = 17;
					sec[17][cat][2] = (byte) (cat - 1);
					cat--;
				}
				System.arraycopy(entries.get(i), 0, sec[17][cat], 0x0B + (i % 7) * 35, 35);
			}
			byte[] img = new byte[AppleDskImage.SIZE];
			for (int t = 0; t < 35; t++) {
				for (int s = 0; s < 16; s++) {
					int fs = order == Order.DOS ? s : PO[s];
					System.arraycopy(sec[t][s], 0, img, (t * 16 + fs) * 256, 256);
				}
			}
			return img;
		}
	}

	private static byte[] ramp(int n, int seed) {
		byte[] b = new byte[n];
		for (int i = 0; i < n; i++) {
			b[i] = (byte) (seed + i * 7 + (i >> 8));
		}
		return b;
	}

	private static byte[] bFile(int addr, int len, byte[] body) {
		byte[] b = new byte[4 + body.length];
		b[0] = (byte) addr;
		b[1] = (byte) (addr >> 8);
		b[2] = (byte) len;
		b[3] = (byte) (len >> 8);
		System.arraycopy(body, 0, b, 4, body.length);
		return b;
	}

	private static Dos33Image.Member find(Dos33Image img, String name) {
		for (Dos33Image.Member m : img.members()) {
			if (m.fileName().equals(name)) {
				return m;
			}
		}
		return null;
	}

	private static byte[] sample(Order order) {
		return new Builder().file("HELLO", 0x02, new byte[] { 3, 0, 1, 2, 3 })
			.file("PROG", 0x04, bFile(0x2000, 300, ramp(300, 5)))
			.file("TEXT", 0x00, new byte[] { (byte) 0xC1, (byte) 0xC2, 0, 0 })
			.build(order);
	}

	// ------------------------------------------------------------------
	// Image layer
	// ------------------------------------------------------------------

	@Test
	public void imageSizeAndRange() {
		assertNull(AppleDskImage.of(new byte[100], Order.DOS));
		AppleDskImage a = AppleDskImage.of(new byte[AppleDskImage.SIZE], Order.PRODOS);
		assertNotNull(a);
		assertNull(a.sector(35, 0));
		assertNull(a.sector(0, 16));
		assertNull(a.block(280));
		assertNotNull(a.block(279));
	}

	@Test
	public void sectorReadsHonourOrder() {
		byte[] img = new byte[AppleDskImage.SIZE];
		// file sector 3 of track 5
		img[(5 * 16 + 3) * 256] = 0x42;
		assertEquals(0x42, AppleDskImage.of(img, Order.DOS).sector(5, 3)[0]);
		// in ProDOS order, file sector 3 holds logical sector PO[3] = 12
		assertEquals(0x42, AppleDskImage.of(img, Order.PRODOS).sector(5, PO[3])[0]);
		assertEquals(0, AppleDskImage.of(img, Order.PRODOS).sector(5, 3)[0]);
	}

	@Test
	public void blockReadsAreOrderGeneric() {
		// Label every logical sector, build both file orders, and compare block reads.
		Builder b = new Builder();
		for (int t = 0; t < 35; t++) {
			for (int s = 0; s < 16; s++) {
				java.util.Arrays.fill(b.sec[t][s], (byte) (t * 16 + s));
			}
		}
		AppleDskImage dos = AppleDskImage.of(b.build(Order.DOS), Order.DOS);
		AppleDskImage po = AppleDskImage.of(b.build(Order.PRODOS), Order.PRODOS);
		int[][] pairs = { { 0, 14 }, { 13, 12 }, { 11, 10 }, { 9, 8 }, { 7, 6 }, { 5, 4 },
			{ 3, 2 }, { 1, 15 } };
		for (int n = 0; n < AppleDskImage.BLOCKS; n++) {
			byte[] a = dos.block(n);
			assertArrayEquals(a, po.block(n));
			int track = n / 8;
			assertEquals((byte) (track * 16 + pairs[n % 8][0]), a[0]);
			assertEquals((byte) (track * 16 + pairs[n % 8][1]), a[256]);
		}
	}

	@Test
	public void proDosOrderBlockIsContiguousInFile() {
		byte[] img = new byte[AppleDskImage.SIZE];
		for (int i = 0; i < 512; i++) {
			img[7 * 512 + i] = (byte) (i + 1);
		}
		assertArrayEquals(java.util.Arrays.copyOfRange(img, 7 * 512, 8 * 512),
			AppleDskImage.of(img, Order.PRODOS).block(7));
	}

	// ------------------------------------------------------------------
	// DOS 3.3 parsing, both orders
	// ------------------------------------------------------------------

	@Test
	public void parsesCatalogInBothOrders() {
		for (Order order : Order.values()) {
			Dos33Image img = Dos33Image.parse(sample(order));
			assertNotNull(order.name(), img);
			assertEquals(order, img.order());
			assertEquals(3, img.members().size());
			assertTrue(img.problems().toString(), img.problems().isEmpty());
			assertNotNull(find(img, "HELLO#FC0801"));
			assertNotNull(find(img, "PROG#062000"));
			assertNotNull(find(img, "TEXT#040000"));
			assertTrue(img.score().clean());
			assertTrue(img.score().total() <= img.otherOrderScore().total());
		}
	}

	@Test
	public void bHeaderStripAndTruncate() {
		byte[] body = ramp(300, 5);
		Dos33Image img = Dos33Image.parse(sample(Order.DOS));
		Dos33Image.Member m = find(img, "PROG#062000");
		assertEquals(0x2000, m.auxType());
		assertEquals(0x06, m.proDosType());
		assertArrayEquals(body, m.data());
	}

	@Test
	public void bHeaderLengthShorterAndLongerThanData() {
		byte[] short1 = bFile(0x0300, 10, ramp(40, 1));
		byte[] long1 = bFile(0x0400, 5000, ramp(40, 2));
		byte[] img = new Builder().file("SHORT", 0x04, short1).file("LONG", 0x04, long1)
			.build(Order.DOS);
		Dos33Image d = Dos33Image.parse(img);
		assertEquals(10, find(d, "SHORT#060300").data().length);
		// the file occupies one sector, so the clamp is to the sector's 256 - 4 bytes
		assertEquals(252, find(d, "LONG#060400").data().length);
	}

	@Test
	public void applesoftIntegerAndTextNaming() {
		byte[] a = { 5, 0, 10, 11, 12, 13, 14, 99, 99 };
		byte[] t = { (byte) 0xC8, (byte) 0xC9, 0x0D, 0, 7, 7 };
		byte[] img = new Builder().file("BASIC", 0x02, a).file("NEWA", 0xA0, a)
			.file("INT", 0x01, a).file("TXT", 0x00, t).file("SBIN", 0x08, a)
			.file("REL", 0x10, a).build(Order.PRODOS);
		Dos33Image d = Dos33Image.parse(img);
		assertEquals(6, d.members().size());
		assertArrayEquals(new byte[] { 10, 11, 12, 13, 14 }, find(d, "BASIC#FC0801").data());
		assertTrue(find(d, "NEWA#FC0801").locked());
		assertArrayEquals(new byte[] { 10, 11, 12, 13, 14 }, find(d, "INT#FA0000").data());
		assertArrayEquals(new byte[] { (byte) 0xC8, (byte) 0xC9, 0x0D }, find(d, "TXT#040000").data());
		assertEquals(256, find(d, "SBIN#000000").data().length);
		assertEquals(256, find(d, "REL#000000").data().length);
	}

	@Test
	public void multiSectorCatalogChain() {
		Builder b = new Builder();
		for (int i = 0; i < 20; i++) {
			b.file("F" + i, 0x04, bFile(0x800 + i, 3, new byte[] { 1, 2, 3 }));
		}
		for (Order order : Order.values()) {
			Dos33Image d = Dos33Image.parse(b.build(order));
			assertEquals(order, d.order());
			assertEquals(20, d.members().size());
			assertNotNull(find(d, "F19#060813"));
		}
	}

	@Test
	public void tsListChainAcrossTwoListSectors() {
		byte[] data = ramp(130 * 256, 9);
		Builder b = new Builder().file("BIG", 0x02, bFile(0, 0, new byte[0]));
		// an Applesoft file: first two bytes are the length, so build the content accordingly
		data[0] = (byte) 0xFF;
		data[1] = (byte) 0xFF;
		b.file("BIGGER", 0x02, data);
		for (Order order : Order.values()) {
			Dos33Image d = Dos33Image.parse(b.build(order));
			Dos33Image.Member m = find(d, "BIGGER#FC0801");
			assertNotNull(m);
			// length word 0xFFFF clamps to everything after the 2-byte header
			assertEquals(130 * 256 - 2, m.data().length);
			assertEquals(data[2 + 129 * 256], m.data()[129 * 256]);
			assertEquals(data[2 + 123 * 256 + 5], m.data()[123 * 256 + 5]);
		}
	}

	@Test
	public void sparseTextFileKeepsHoles() {
		byte[] data = new byte[256];
		java.util.Arrays.fill(data, (byte) 0xC1);
		byte[] img = new Builder()
			.file(Builder.name("SPARSE"), 0x04, data, true).build(Order.DOS);
		// a B file: holes are skipped, so the file is one sector
		Dos33Image d = Dos33Image.parse(img);
		Dos33Image.Member m = find(d, "SPARSE#06C1C1");
		assertNotNull(m);
		// T files keep the hole as a zero sector, and the text stops at the first 0 byte
		img = new Builder().file(Builder.name("HOLEY"), 0x00, data, true).build(Order.DOS);
		d = Dos33Image.parse(img);
		assertEquals(0, find(d, "HOLEY#040000").data().length);
	}

	@Test
	public void deletedAndUnusedEntriesAreSkipped() {
		Builder b = new Builder().file("KEEP", 0x04, bFile(0x300, 1, new byte[] { 9 }));
		byte[] deleted = new byte[35];
		deleted[0] = (byte) 0xFF;
		deleted[2] = 0x04;
		System.arraycopy(Builder.name("GONE"), 0, deleted, 3, 30);
		b.rawEntry(deleted);
		b.rawEntry(new byte[35]);
		Dos33Image d = Dos33Image.parse(b.build(Order.DOS));
		assertEquals(1, d.members().size());
		assertEquals(1, d.score().liveFiles);
	}

	@Test
	public void namesAreSanitizedAndDeduplicated() {
		byte[] nasty = Builder.name("A/B:C#D");
		nasty[10] = (byte) ('x' | 0x80);
		nasty[11] = 0x01; // control character, no high bit
		byte[] data = bFile(0x300, 1, new byte[] { 9 });
		Builder b = new Builder().file(nasty, 0x04, data, false);
		b.file("DUP", 0x04, data).file("DUP", 0x04, data).file("dup", 0x04, data);
		Dos33Image d = Dos33Image.parse(b.build(Order.DOS));
		assertNotNull(find(d, "A_B_C_D   x_#060300"));
		assertNotNull(find(d, "DUP#060300"));
		assertNotNull(find(d, "DUP~2#060300"));
		assertNotNull(find(d, "dup~3#060300"));
		assertEquals("UNNAMED", Dos33Image.sanitizeName(new byte[] { (byte) 0xA0, (byte) 0xA0 }));
	}

	@Test
	public void tsListLoopIsGuarded() {
		Builder b = new Builder().file("LOOP", 0x04, bFile(0x300, 1, new byte[] { 9 }));
		// point the file's only list sector at itself
		byte[] e = b.entries.get(0);
		byte[] l = b.sec[e[0] & 0xff][e[1] & 0xff];
		l[1] = e[0];
		l[2] = e[1];
		byte[] img = b.build(Order.DOS);
		Dos33Image.Score s = Dos33Image.score(img, Order.DOS);
		assertTrue(s.hard > 0);
		assertFalse(Dos33Image.looksLikeDos33(img));
		Dos33Image d = Dos33Image.parse(img);
		assertNotNull(d);
		assertEquals(0, d.members().size());
		assertEquals(1, d.problems().size());
	}

	@Test
	public void probeToleratesOneJunkEntryInManyButNotInFew() {
		byte[] data = bFile(0x300, 1, new byte[] { 9 });
		Builder many = new Builder();
		for (int i = 0; i < 9; i++) {
			many.file("OK" + i, 0x04, data);
		}
		byte[] junk = new byte[35];
		junk[0] = 99; // list track off the disk
		junk[2] = 0x04;
		System.arraycopy(Builder.name("JUNK"), 0, junk, 3, 30);
		many.rawEntry(junk);
		assertTrue(Dos33Image.looksLikeDos33(many.build(Order.DOS)));
		Builder few = new Builder().file("OK", 0x04, data).rawEntry(junk);
		assertFalse(Dos33Image.looksLikeDos33(few.build(Order.DOS)));
	}

	/** Gemstone Warrior: the last catalog sector is overwritten, after all the files (grm-1.10.44). */
	@Test
	public void probeToleratesABrokenCatalogEndAfterEnoughFiles() {
		assertFalse("the wrong order", Dos33Image.score(brokenCatalogEnd(9), Order.PRODOS).clean());
		assertTrue(Dos33Image.looksLikeDos33(brokenCatalogEnd(9)));
		assertEquals(9, Dos33Image.parse(brokenCatalogEnd(9)).members().size());
		assertFalse(Dos33Image.looksLikeDos33(brokenCatalogEnd(7)));
	}

	private static byte[] brokenCatalogEnd(int files) {
		Builder b = new Builder();
		for (int i = 0; i < files; i++) {
			b.file("OK" + i, 0x04, bFile(0x2000, 900, ramp(900, i)));
		}
		b.sec[17][files > 7 ? 14 : 15][1] = (byte) 255; // the link of the last catalog sector
		return b.build(Order.DOS);
	}

	@Test
	public void catalogLoopIsGuarded() {
		Builder b = new Builder();
		for (int i = 0; i < 8; i++) {
			b.file("F" + i, 0x04, bFile(0x300, 1, new byte[] { 9 }));
		}
		byte[] img;
		// second catalog sector (17/14) points back at the first (17/15)
		b.sec[17][14][1] = 17;
		b.sec[17][14][2] = 15;
		img = b.build(Order.DOS);
		assertTrue(Dos33Image.score(img, Order.DOS).hard > 0);
		assertNotNull(Dos33Image.parse(img));
	}

	@Test
	public void badDataLinkFailsOnlyThatFile() {
		Builder b = new Builder().file("GOOD", 0x04, bFile(0x300, 1, new byte[] { 9 }))
			.file("BAD", 0x04, bFile(0x300, 1, new byte[] { 9 }));
		byte[] e = b.entries.get(1);
		b.sec[e[0] & 0xff][e[1] & 0xff][0x0C] = 99;
		Dos33Image d = Dos33Image.parse(b.build(Order.PRODOS));
		assertEquals(1, d.members().size());
		assertNotNull(find(d, "GOOD#060300"));
		assertEquals(1, d.problems().size());
	}

	// ------------------------------------------------------------------
	// Order detection and probe
	// ------------------------------------------------------------------

	@Test
	public void orderDetectionIsContentBasedBothWays() {
		Builder b = new Builder();
		for (int i = 0; i < 12; i++) {
			b.file("FILE" + i, i % 2 == 0 ? 0x04 : 0x02,
				bFile(0x2000 + i, 600, ramp(600, i)));
		}
		byte[] dos = b.build(Order.DOS);
		byte[] po = b.build(Order.PRODOS);
		Dos33Image d1 = Dos33Image.parse(dos, true); // hint says PO, content says DOS
		assertEquals(Order.DOS, d1.order());
		assertEquals(12, d1.members().size());
		assertTrue(d1.otherOrderScore().total() > d1.score().total());
		Dos33Image d2 = Dos33Image.parse(po, false); // hint says DOS, content says PO
		assertEquals(Order.PRODOS, d2.order());
		assertEquals(12, d2.members().size());
		assertTrue(d2.otherOrderScore().total() > d2.score().total());
		assertTrue(Dos33Image.looksLikeDos33(dos));
		assertTrue(Dos33Image.looksLikeDos33(po));
	}

	@Test
	public void ambiguousDiskFollowsExtensionHintThenDos() {
		// Only a VTOC and an empty-name catalog: no live file, so both orders score the same.
		byte[] img = new Builder().build(Order.DOS);
		assertEquals(Order.DOS, Dos33Image.parse(img, false).order());
		assertEquals(Order.PRODOS, Dos33Image.parse(img, true).order());
		assertFalse(Dos33Image.looksLikeDos33(img)); // no live file
	}

	@Test
	public void probeRejectsRandomZeroAndWrongSize() {
		assertFalse(Dos33Image.looksLikeDos33(new byte[AppleDskImage.SIZE]));
		assertNull(Dos33Image.parse(new byte[AppleDskImage.SIZE]));
		for (long seed = 1; seed <= 20; seed++) {
			byte[] r = new byte[AppleDskImage.SIZE];
			new Random(seed).nextBytes(r);
			assertFalse(Dos33Image.looksLikeDos33(r));
			assertNull(Dos33Image.parse(r));
		}
		assertFalse(Dos33Image.looksLikeDos33(new byte[1000]));
		assertNull(Dos33Image.parse(new byte[1000]));
	}

	@Test
	public void probeRejectsProDosVolume() {
		// A ProDOS volume directory in block 2 and ordinary file data where the VTOC would be.
		byte[] img = new byte[AppleDskImage.SIZE];
		new Random(7).nextBytes(img);
		byte[] blk2 = new byte[512];
		blk2[4] = (byte) 0xF5;
		blk2[5] = 'V';
		blk2[0x23] = 0x27;
		blk2[0x24] = 0x0D;
		System.arraycopy(blk2, 0, img, 2 * 512, 512);
		assertFalse(Dos33Image.looksLikeDos33(img));
		assertNull(Dos33Image.parse(img));
	}

	// ------------------------------------------------------------------
	// Optional real-disk sanity (owner machine only; no path is committed)
	// ------------------------------------------------------------------

	@Test
	public void realDiskDirectoryIfConfigured() throws IOException {
		String dir = System.getenv("GRM_APPLE_DSK_DIR");
		Assume.assumeTrue(dir != null && !dir.isEmpty());
		try (var files = Files.list(Path.of(dir))) {
			for (Path p : (Iterable<Path>) files::iterator) {
				if (Files.size(p) != AppleDskImage.SIZE) {
					continue;
				}
				byte[] b = Files.readAllBytes(p);
				boolean po = p.getFileName().toString().toLowerCase(java.util.Locale.ROOT).endsWith(".po");
				Dos33Image d = Dos33Image.parse(b, po);
				System.out.println("DOS33SCAN " + p.getFileName() + " clean=" +
					Dos33Image.looksLikeDos33(b) + " order=" + (d == null ? "-" : d.order()) +
					" files=" + (d == null ? 0 : d.members().size()) + " problems=" +
					(d == null ? 0 : d.problems().size()) + " hard=" +
					(d == null ? "-" : d.score().hard) + "/" +
					(d == null ? "-" : d.otherOrderScore().hard) + " boot=" +
					(d == null ? "-" : AppleBootEntries.of(d.image()).keySet()));
			}
		}
	}
}
