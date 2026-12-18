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

import java.util.Random;

import org.junit.Test;

import retromachines.apple2.AppleDskImage.Order;

/**
 * Pure-JUnit coverage of {@link ProdosImage} (bead grm-1.10.6) over volumes built in the test:
 * every storage type, subdirectories, extended files, every container, and the probe's
 * rejections. Nothing here is derived from a real disk.
 */
public class ProdosImageTest {

	private static final int[] PO = { 0, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 15 };

	// ------------------------------------------------------------------
	// Synthetic volume builder
	// ------------------------------------------------------------------

	/** A ProDOS volume built block by block; serialized into any container. */
	static final class Vol {
		final byte[][] blk;
		int next = 6; // 0-1 boot, 2-5 volume directory (room for chaining), 6.. free
		final int total;
		/** Per directory key block: the next free entry slot (0-based, header is slot 0). */
		private final java.util.Map<Integer, Integer> slots = new java.util.HashMap<>();
		private final java.util.Map<Integer, Integer> lastBlock = new java.util.HashMap<>();

		Vol(int total) {
			this.total = total;
			blk = new byte[total][512];
			byte[] d = blk[2];
			d[4] = (byte) 0xF7;
			System.arraycopy("TESTVOL".getBytes(java.nio.charset.StandardCharsets.US_ASCII), 0, d, 5, 7);
			d[0x23] = 0x27;
			d[0x24] = 0x0D;
			put16(d, 0x27, 3);
			put16(d, 0x29, total);
			slots.put(2, 1);
			lastBlock.put(2, 2);
		}

		static void put16(byte[] b, int at, int v) {
			b[at] = (byte) v;
			b[at + 1] = (byte) (v >> 8);
		}

		int alloc() {
			return next++;
		}

		/** Entry bytes position for the next entry of directory {@code dirKey}, chaining blocks. */
		private int[] slot(int dirKey) {
			int s = slots.get(dirKey);
			int last = lastBlock.get(dirKey);
			if (s == 13) {
				int nb = dirKey == 2 ? 3 + (last - 2) : alloc();
				put16(blk[last], 2, nb);
				put16(blk[nb], 0, last);
				last = nb;
				lastBlock.put(dirKey, nb);
				s = 0;
			}
			slots.put(dirKey, s + 1);
			return new int[] { last, 4 + s * 0x27 };
		}

		/** Writes an entry; returns its position (block, offset). */
		int[] entry(int dirKey, int storage, String name, int type, int key, int eof, int aux) {
			int[] p = slot(dirKey);
			byte[] d = blk[p[0]];
			int o = p[1];
			d[o] = (byte) (storage << 4 | name.length());
			for (int i = 0; i < name.length(); i++) {
				d[o + 1 + i] = (byte) name.charAt(i);
			}
			d[o + 0x10] = (byte) type;
			put16(d, o + 0x11, key);
			d[o + 0x15] = (byte) eof;
			d[o + 0x16] = (byte) (eof >> 8);
			d[o + 0x17] = (byte) (eof >> 16);
			put16(d, o + 0x1F, aux);
			d[o + 0x1E] = (byte) 0xC3;
			return p;
		}

		/** Writes {@code data} as a file whose storage type follows its size; returns the key. */
		int[] file(int dirKey, String name, int type, int aux, byte[] data) {
			int n = (data.length + 511) / 512;
			int storage = n <= 1 ? 1 : n <= 256 ? 2 : 3;
			int key = writeForkBlocks(storage, data, null);
			return entry(dirKey, storage, name, type, key, data.length, aux);
		}

		/**
		 * Writes the blocks of one file. {@code sparse}, when non-null, is a {from, to}
		 * block-index range (half open) that is left as pointer 0.
		 */
		int writeForkBlocks(int storage, byte[] data, int[] sparse) {
			int n = Math.max(1, (data.length + 511) / 512);
			int[] ptr = new int[n];
			for (int i = 0; i < n; i++) {
				if (sparse != null && i >= sparse[0] && i < sparse[1]) {
					continue;
				}
				ptr[i] = alloc();
				System.arraycopy(data, i * 512, blk[ptr[i]], 0, Math.min(512, data.length - i * 512));
			}
			if (storage == 1) {
				return ptr[0];
			}
			if (storage == 2) {
				return index(ptr, 0, n);
			}
			int master = alloc();
			for (int m = 0; m * 256 < n; m++) {
				int ip = index(ptr, m * 256, Math.min(n, m * 256 + 256));
				blk[master][m] = (byte) ip;
				blk[master][256 + m] = (byte) (ip >> 8);
			}
			return master;
		}

		private int index(int[] ptr, int from, int to) {
			int ib = alloc();
			for (int i = from; i < to; i++) {
				blk[ib][i - from] = (byte) ptr[i];
				blk[ib][256 + i - from] = (byte) (ptr[i] >> 8);
			}
			return ib;
		}

		/** Creates a subdirectory in {@code dirKey}; returns its key block. */
		int dir(int dirKey, String name) {
			int key = alloc();
			byte[] d = blk[key];
			d[4] = (byte) (0xE0 | name.length());
			for (int i = 0; i < name.length(); i++) {
				d[5 + i] = (byte) name.charAt(i);
			}
			d[0x23] = 0x27;
			d[0x24] = 0x0D;
			slots.put(key, 1);
			lastBlock.put(key, key);
			entry(dirKey, 0xD, name, 0x0F, key, 512, 0);
			return key;
		}

		/** An extended file: data fork bytes and resource fork bytes. */
		void extended(int dirKey, String name, int type, int aux, byte[] data, byte[] rsrc) {
			int kb = alloc();
			fork(kb, 0, data);
			fork(kb, 0x100, rsrc);
			entry(dirKey, 5, name, type, kb, data.length + rsrc.length, aux);
		}

		private void fork(int kb, int at, byte[] data) {
			int n = (data.length + 511) / 512;
			int storage = n <= 1 ? 1 : 2;
			byte[] k = blk[kb];
			k[at] = (byte) storage;
			put16(k, at + 1, data.length == 0 ? 0 : writeForkBlocks(storage, data, null));
			put16(k, at + 3, n);
			k[at + 5] = (byte) data.length;
			k[at + 6] = (byte) (data.length >> 8);
			k[at + 7] = (byte) (data.length >> 16);
		}

		byte[] raw() {
			byte[] out = new byte[total * 512];
			for (int i = 0; i < total; i++) {
				System.arraycopy(blk[i], 0, out, i * 512, 512);
			}
			return out;
		}

		/** 140K only: DOS-order file, each block as two logical sectors via the interleave. */
		byte[] dosOrder() {
			byte[] out = new byte[AppleDskImage.SIZE];
			for (int n = 0; n < AppleDskImage.BLOCKS; n++) {
				int t = n / 8;
				int b = n % 8;
				for (int h = 0; h < 2; h++) {
					int logical = PO[2 * b + h];
					System.arraycopy(blk[n], h * 256, out, (t * 16 + logical) * 256, 256);
				}
			}
			return out;
		}
	}

	static byte[] ramp(int n, int seed) {
		byte[] b = new byte[n];
		for (int i = 0; i < n; i++) {
			b[i] = (byte) (seed + i * 7 + (i >> 8));
		}
		return b;
	}

	/** A 140K volume with one of each interesting thing. */
	static Vol sample() {
		Vol v = new Vol(280);
		v.file(2, "SEED", 0x06, 0x2000, ramp(100, 1));
		v.file(2, "SAP", 0x04, 0, ramp(1500, 2));
		int sub = v.dir(2, "SUB");
		v.file(sub, "SYS.FILE", 0xFF, 0, ramp(700, 3));
		int deep = v.dir(sub, "DEEP");
		v.file(deep, "LEAF", 0x06, 0x0800, ramp(10, 4));
		return v;
	}

	private static ProdosImage.Member find(ProdosImage img, String path) {
		for (ProdosImage.Member m : img.members()) {
			if (m.path().equals(path)) {
				return m;
			}
		}
		return null;
	}

	private static byte[] twoImg(byte[] data, int format, int blocks) {
		byte[] out = new byte[64 + data.length];
		out[0] = '2';
		out[1] = 'I';
		out[2] = 'M';
		out[3] = 'G';
		out[4] = 'T';
		out[5] = 'E';
		out[6] = 'S';
		out[7] = 'T';
		out[8] = 64;
		out[10] = 1;
		out[12] = (byte) format;
		out[20] = (byte) blocks;
		out[21] = (byte) (blocks >> 8);
		out[24] = 64;
		out[28] = (byte) data.length;
		out[29] = (byte) (data.length >> 8);
		out[30] = (byte) (data.length >> 16);
		System.arraycopy(data, 0, out, 64, data.length);
		return out;
	}

	// ------------------------------------------------------------------
	// Content
	// ------------------------------------------------------------------

	@Test
	public void storageTypesSubdirsAndNames() {
		ProdosImage img = ProdosImage.parse(sample().raw(), true);
		assertNotNull(img);
		assertEquals("TESTVOL", img.volumeName());
		assertEquals(280, img.totalBlocks());
		assertEquals(0, img.problems().size());
		assertEquals(4, img.members().size());
		assertArrayEquals(ramp(100, 1), find(img, "SEED#062000").data());
		assertArrayEquals(ramp(1500, 2), find(img, "SAP#040000").data());
		assertArrayEquals(ramp(700, 3), find(img, "SUB/SYS.FILE#FF0000").data());
		assertArrayEquals(ramp(10, 4), find(img, "SUB/DEEP/LEAF#060800").data());
		assertEquals(java.util.List.of("SUB", "SUB/DEEP"), img.directories());
		assertEquals(2, find(img, "SAP#040000").storageType());
	}

	@Test
	public void treeFileAndSparseBlocks() {
		Vol v = new Vol(2000);
		// 300 blocks: tree. Zero the middle (sparse) by building then clearing pointers.
		byte[] big = ramp(300 * 512 - 77, 9);
		int key = v.writeForkBlocks(3, big, new int[] { 10, 14 });
		v.entry(2, 3, "BIG", 0x06, key, big.length, 0x4000);
		// A sapling with a hole at block 1 and a trailing partial block.
		byte[] sap = ramp(5 * 512 - 10, 3);
		int sk = v.writeForkBlocks(2, sap, new int[] { 1, 2 });
		v.entry(2, 2, "HOLE", 0x06, sk, sap.length, 0x1000);
		ProdosImage img = ProdosImage.parse(v.raw());
		assertNotNull(img);
		assertEquals(0, img.problems().size());
		byte[] expect = big.clone();
		java.util.Arrays.fill(expect, 10 * 512, 14 * 512, (byte) 0);
		ProdosImage.Member m = find(img, "BIG#064000");
		assertEquals(3, m.storageType());
		assertArrayEquals(expect, m.data());
		byte[] expectSap = sap.clone();
		java.util.Arrays.fill(expectSap, 512, 1024, (byte) 0);
		assertArrayEquals(expectSap, find(img, "HOLE#061000").data());
	}

	@Test
	public void extendedFileExposesBothForks() {
		Vol v = new Vol(280);
		v.extended(2, "FORKED", 0x06, 0x2000, ramp(600, 5), ramp(40, 6));
		v.extended(2, "NORSRC", 0xB3, 0x0000, ramp(30, 7), new byte[0]);
		ProdosImage img = ProdosImage.parse(v.raw());
		assertNotNull(img);
		assertEquals(0, img.problems().size());
		ProdosImage.Member data = find(img, "FORKED#062000");
		ProdosImage.Member rsrc = find(img, "FORKED#062000.rsrc");
		assertArrayEquals(ramp(600, 5), data.data());
		assertArrayEquals(ramp(40, 6), rsrc.data());
		assertEquals(ProdosImage.Fork.DATA, data.fork());
		assertEquals(ProdosImage.Fork.RESOURCE, rsrc.fork());
		assertNull(find(img, "NORSRC#B30000.rsrc"));
		assertNotNull(find(img, "NORSRC#B30000"));
		// The loader must see the data fork as a candidate and never the resource fork.
		assertNotNull(AppleProgramFile.fromName(data.path(), data.data().length));
		assertNull(AppleProgramFile.fromName(rsrc.path(), rsrc.data().length));
	}

	@Test
	public void loaderNamesRoundTrip() {
		ProdosImage img = ProdosImage.parse(sample().raw());
		ProdosImage.Member sys = find(img, "SUB/SYS.FILE#FF0000");
		AppleProgramFile f = AppleProgramFile.fromName(sys.path(), sys.data().length);
		assertNotNull(f);
		assertEquals(AppleProgramFile.Kind.SYS, f.kind());
		AppleProgramFile b = AppleProgramFile.fromName("SEED#062000", 100);
		assertEquals(0x2000, b.loadAddress());
	}

	@Test
	public void deletedEntriesAndPascalAreasAreSkipped() {
		Vol v = new Vol(280);
		v.file(2, "KEEP", 0x06, 0x300, ramp(20, 1));
		int[] p = v.file(2, "GONE", 0x06, 0x300, ramp(20, 2));
		v.blk[p[0]][p[1]] = 0; // deleted
		v.entry(2, 4, "PASCAL", 0, v.alloc(), 512, 0);
		ProdosImage img = ProdosImage.parse(v.raw());
		assertEquals(1, img.members().size());
		assertEquals(1, img.pascalAreas());
	}

	@Test
	public void directoryChainsAcrossBlocks() {
		Vol v = new Vol(280);
		for (int i = 0; i < 20; i++) {
			v.file(2, "F" + i, 0x04, 0, ramp(5, i));
		}
		ProdosImage img = ProdosImage.parse(v.raw());
		assertNotNull(img);
		assertEquals(20, img.members().size());
		assertEquals(0, img.problems().size());
		assertNotNull(find(img, "F19#040000"));
	}

	@Test
	public void gsosLowercaseAndNameCollisions() {
		Vol v = new Vol(280);
		int[] p = v.file(2, "HELLO", 0x04, 0, ramp(5, 1));
		// bit 15 set, bit 14 (first char) and bit 13 (second) set: "heLLO"
		Vol.put16(v.blk[p[0]], p[1] + 0x1C, 0x8000 | 1 << 14 | 1 << 13);
		v.file(2, "HE.LO", 0x04, 0, ramp(5, 1));
		int[] q = v.file(2, "OTHER", 0x04, 0, ramp(5, 1));
		// A second entry spelling the same name but another case forces a ~2.
		Vol.put16(v.blk[q[0]], q[1] + 0x1C, 0);
		ProdosImage img = ProdosImage.parse(v.raw());
		assertNotNull(find(img, "heLLO#040000"));
		assertNotNull(find(img, "HE.LO#040000"));
		Vol w = new Vol(280);
		w.file(2, "DUP", 0x04, 0, ramp(5, 1));
		w.file(2, "DUP", 0x04, 0, ramp(5, 2));
		ProdosImage d = ProdosImage.parse(w.raw());
		assertNotNull(find(d, "DUP#040000"));
		assertNotNull(find(d, "DUP~2#040000"));
	}

	// ------------------------------------------------------------------
	// Containers
	// ------------------------------------------------------------------

	@Test
	public void floppyInBothOrders() {
		Vol v = sample();
		ProdosImage po = ProdosImage.parse(v.raw());
		ProdosImage dos = ProdosImage.parse(v.dosOrder());
		assertEquals(Order.PRODOS, po.order());
		assertEquals(Order.DOS, dos.order());
		assertEquals(po.members().size(), dos.members().size());
		for (ProdosImage.Member m : po.members()) {
			assertArrayEquals(m.data(), find(dos, m.path()).data());
		}
		// the extension hint cannot override content
		assertEquals(Order.DOS, ProdosImage.parse(v.dosOrder(), true).order());
		assertEquals(Order.PRODOS, ProdosImage.parse(v.raw(), false).order());
		assertTrue(ProdosImage.looksLikeProdos(v.raw()));
		assertTrue(ProdosImage.looksLikeProdos(v.dosOrder()));
	}

	@Test
	public void raw800KPo() {
		Vol v = new Vol(1600);
		v.file(2, "BIGDISK", 0x06, 0x2000, ramp(5000, 3));
		byte[] raw = v.raw();
		assertEquals(819200, raw.length);
		ProdosImage img = ProdosImage.parse(raw);
		assertNotNull(img);
		assertEquals(1600, img.totalBlocks());
		assertEquals(Order.PRODOS, img.order());
		assertArrayEquals(ramp(5000, 3), find(img, "BIGDISK#062000").data());
		assertTrue(ProdosImage.looksLikeProdos(raw));
		assertTrue(ProdosImage.plausibleRawHeader(java.util.Arrays.copyOf(raw, 1536), raw.length));
	}

	@Test
	public void twoImgInEachOrder() {
		Vol v = sample();
		ProdosImage a = ProdosImage.parse(twoImg(v.dosOrder(), 0, 280));
		ProdosImage b = ProdosImage.parse(twoImg(v.raw(), 1, 280));
		assertNotNull(a);
		assertNotNull(b);
		assertTrue(a.twoImg() && b.twoImg());
		assertEquals(Order.DOS, a.order());
		assertEquals(Order.PRODOS, b.order());
		assertEquals(4, a.members().size());
		assertEquals(4, b.members().size());
		Vol big = new Vol(1600);
		big.file(2, "X", 0x06, 0x1000, ramp(9, 1));
		ProdosImage c = ProdosImage.parse(twoImg(big.raw(), 1, 1600));
		assertEquals(1, c.members().size());
		// Data length 0 falls back to the block count.
		byte[] z = twoImg(big.raw(), 1, 1600);
		z[28] = 0;
		z[29] = 0;
		z[30] = 0;
		assertNotNull(ProdosImage.parse(z));
		assertTrue(ProdosImage.looksLikeProdos(twoImg(v.raw(), 1, 280)));
	}

	@Test
	public void twoImgRefusals() {
		Vol v = sample();
		assertNull(ProdosImage.parse(twoImg(v.raw(), 2, 280))); // nibble
		byte[] shortHdr = twoImg(v.raw(), 1, 280);
		shortHdr[8] = 10; // header length below 64
		assertNull(ProdosImage.parse(shortHdr));
		assertNull(ProdosImage.parse(twoImg(new byte[1000], 0, 0))); // DOS order, not 140K
		byte[] badOffset = twoImg(v.raw(), 1, 280);
		badOffset[24] = (byte) 0xFF;
		badOffset[25] = (byte) 0xFF;
		assertNull(ProdosImage.parse(badOffset));
	}

	// ------------------------------------------------------------------
	// Probe rejections and hostile metadata
	// ------------------------------------------------------------------

	@Test
	public void probeRejectsDos33Disk() {
		byte[] dos = new Dos33ImageTest.Builder().file("HELLO", 0x02, new byte[] { 3, 0, 1, 2, 3 })
			.build(Order.DOS);
		assertFalse(ProdosImage.looksLikeProdos(dos));
		assertNull(ProdosImage.parse(dos));
		byte[] po = new Dos33ImageTest.Builder().file("HELLO", 0x02, new byte[] { 3, 0, 1, 2, 3 })
			.build(Order.PRODOS);
		assertFalse(ProdosImage.looksLikeProdos(po));
	}

	@Test
	public void dos33ProbeRejectsProdosVolumes() {
		Vol v = sample();
		assertFalse(Dos33Image.looksLikeDos33(v.raw()));
		assertFalse(Dos33Image.looksLikeDos33(v.dosOrder()));
		assertNull(Dos33Image.parse(v.raw()));
		assertNull(Dos33Image.parse(v.dosOrder()));
	}

	@Test
	public void probeRejectsRandomAndEmptyAndNull() {
		byte[] r = new byte[AppleDskImage.SIZE];
		new Random(11).nextBytes(r);
		assertFalse(ProdosImage.looksLikeProdos(r));
		assertFalse(ProdosImage.looksLikeProdos(new byte[AppleDskImage.SIZE]));
		assertFalse(ProdosImage.looksLikeProdos(new byte[0]));
		assertFalse(ProdosImage.looksLikeProdos(null));
		assertFalse(ProdosImage.looksLikeProdos(new byte[513]));
		byte[] big = new byte[512 * 100];
		new Random(12).nextBytes(big);
		assertFalse(ProdosImage.looksLikeProdos(big));
		assertFalse(ProdosImage.plausibleRawHeader(new byte[1536], 51200));
	}

	@Test
	public void probeRejectsTruncatedAndCorruptVolumes() {
		Vol v = sample();
		byte[] raw = v.raw();
		// truncated: total blocks no longer fits the image
		byte[] cut = java.util.Arrays.copyOf(raw, 100 * 512);
		assertFalse(ProdosImage.looksLikeProdos(cut));
		// wrong entry length
		Vol w = sample();
		w.blk[2][0x23] = 0x26;
		assertFalse(ProdosImage.looksLikeProdos(w.raw()));
		// storage type of the header
		Vol x = sample();
		x.blk[2][4] = (byte) 0xE7;
		assertFalse(ProdosImage.looksLikeProdos(x.raw()));
		// root entry with a key pointer far outside the volume
		Vol y = new Vol(280);
		y.entry(2, 1, "BAD", 0x06, 5000, 10, 0);
		assertFalse(ProdosImage.looksLikeProdos(y.raw()));
		// but parse still reads the volume and records the problem
		ProdosImage p = ProdosImage.parse(y.raw());
		assertNotNull(p);
		assertTrue(p.rootProblems() > 0);
		assertFalse(p.problems().isEmpty());
	}

	@Test
	public void directoryCyclesTerminate() {
		// root chain loops back on itself
		Vol v = new Vol(280);
		v.file(2, "A", 0x06, 0, ramp(5, 1));
		Vol.put16(v.blk[2], 2, 2);
		ProdosImage img = ProdosImage.parse(v.raw());
		assertNotNull(img);
		assertFalse(img.problems().isEmpty());
		assertFalse(ProdosImage.looksLikeProdos(v.raw()));
		// a subdirectory that lists itself and its parent
		Vol w = new Vol(280);
		int sub = w.dir(2, "LOOP");
		w.entry(sub, 0xD, "SELF", 0x0F, sub, 512, 0);
		w.entry(sub, 0xD, "UP", 0x0F, 2, 512, 0);
		w.file(sub, "OK", 0x06, 0, ramp(5, 2));
		ProdosImage c = ProdosImage.parse(w.raw());
		assertNotNull(c);
		assertNotNull(find(c, "LOOP/OK#060000"));
		assertFalse(c.problems().isEmpty());
	}

	@Test
	public void badDataPointersReadAsHoles() {
		Vol v = new Vol(280);
		byte[] data = ramp(1500, 1);
		int key = v.writeForkBlocks(2, data, null);
		// point block 1 outside the volume
		v.blk[key][1] = (byte) 0xFF;
		v.blk[key][257] = (byte) 0xFF;
		v.entry(2, 2, "DAMAGED", 0x06, key, data.length, 0);
		// a seedling claiming more than a block, and a huge EOF on a sapling
		int s = v.alloc();
		v.entry(2, 1, "LIAR", 0x06, s, 5000, 0);
		int hk = v.alloc();
		v.entry(2, 2, "HUGE", 0x06, hk, 0xFFFFFF, 0);
		ProdosImage img = ProdosImage.parse(v.raw());
		assertNotNull(img);
		byte[] got = find(img, "DAMAGED#060000").data();
		assertEquals(1500, got.length);
		for (int i = 512; i < 1024; i++) {
			assertEquals(0, got[i]);
		}
		assertEquals(data[0], got[0]);
		assertEquals(data[1100], got[1100]);
		assertEquals(5000, find(img, "LIAR#060000").data().length);
		assertEquals(0xFFFFFF, find(img, "HUGE#060000").data().length);
		assertFalse(img.problems().isEmpty());
	}

	@Test
	public void fuzzNeverThrows() {
		Random rnd = new Random(2024);
		byte[] base = sample().raw();
		for (int round = 0; round < 300; round++) {
			byte[] b = base.clone();
			int flips = 1 + rnd.nextInt(40);
			for (int i = 0; i < flips; i++) {
				// bias toward the metadata blocks 2-12
				int at = rnd.nextBoolean() ? 1024 + rnd.nextInt(512 * 11) : rnd.nextInt(b.length);
				b[at] = (byte) rnd.nextInt(256);
			}
			ProdosImage.looksLikeProdos(b);
			ProdosImage.parse(b);
			ProdosImage.parse(twoImg(b, 1, 280));
		}
	}
}
