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
package retromachines.cbm;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import java.io.ByteArrayOutputStream;
import java.util.Arrays;

import org.junit.Test;

/**
 * Pure-JUnit coverage of {@link G64Image} (bead grm-i5zg): the test carries its own GCR encoder
 * and builds synthetic raw tracks, including blocks that wrap past the end of the track, a data
 * block whose pad bytes are cut short or invalid, and checksum errors.
 */
public class G64ImageTest {

	private static final int[] CODES = { 0x0A, 0x0B, 0x12, 0x13, 0x0E, 0x0F, 0x16, 0x17, 0x09,
		0x19, 0x1A, 0x1B, 0x0D, 0x1D, 0x1E, 0x15 };

	/** Appends bits MSB first and yields bytes (zero padded). */
	private static final class Bits {
		private final ByteArrayOutputStream out = new ByteArrayOutputStream();
		private int acc;
		private int n;

		void bit(int b) {
			acc = acc << 1 | b;
			if (++n == 8) {
				out.write(acc);
				acc = 0;
				n = 0;
			}
		}

		void bits(int value, int count) {
			for (int i = count - 1; i >= 0; i--) {
				bit((value >> i) & 1);
			}
		}

		void gcr(byte[] data) {
			for (byte b : data) {
				bits(CODES[(b >> 4) & 15], 5);
				bits(CODES[b & 15], 5);
			}
		}

		void sync() {
			for (int i = 0; i < 5; i++) {
				bits(0xFF, 8);
			}
		}

		void gap(int bytes) {
			for (int i = 0; i < bytes; i++) {
				bits(0x55, 8);
			}
		}

		byte[] toBytes() {
			return out.toByteArray();
		}
	}

	static byte[] header(int track, int sector, boolean goodChecksum) {
		int id1 = 0x41;
		int id2 = 0x42;
		int sum = (sector ^ track ^ id2 ^ id1) & 0xff;
		return new byte[] { 0x08, (byte) (goodChecksum ? sum : sum ^ 0x55), (byte) sector,
			(byte) track, (byte) id2, (byte) id1, 0x0F, 0x0F };
	}

	/** Block bytes decoded: $07, data, checksum, then {@code pad} bytes of 0. */
	static byte[] dataBlock(byte[] data, boolean goodChecksum, int pad) {
		byte[] b = new byte[258 + pad];
		b[0] = 0x07;
		System.arraycopy(data, 0, b, 1, 256);
		int x = 0;
		for (byte v : data) {
			x ^= v & 0xff;
		}
		b[257] = (byte) (goodChecksum ? x : x ^ 0x33);
		return b;
	}

	/** One track of sectors {@code 0..n-1} taken from {@code sectors[s]}; pad -1 = invalid pad code. */
	static byte[] encodeTrack(int track, byte[][] sectors, int pad) {
		Bits w = new Bits();
		for (int s = 0; s < sectors.length; s++) {
			w.sync();
			w.gcr(header(track, s, true));
			w.gap(9);
			w.sync();
			w.gcr(dataBlock(sectors[s], true, Math.max(pad, 0)));
			if (pad < 0) {
				w.bits(0, 20); // 5-bit code 00000 is not a GCR code
			}
			w.gap(8);
		}
		return w.toBytes();
	}

	static byte[] rotate(byte[] raw, int by) {
		byte[] out = new byte[raw.length];
		for (int i = 0; i < raw.length; i++) {
			out[i] = raw[(i + by) % raw.length];
		}
		return out;
	}

	/** A g64 with the given full tracks (index 0 = track 1; null = absent). */
	static byte[] g64(byte[][] tracks) {
		int halfTracks = 84;
		int pos = 12 + 8 * halfTracks;
		ByteArrayOutputStream body = new ByteArrayOutputStream();
		byte[] head = new byte[pos];
		System.arraycopy("GCR-1541".getBytes(java.nio.charset.StandardCharsets.US_ASCII), 0, head, 0,
			8);
		head[9] = (byte) halfTracks;
		head[10] = (byte) 0xF8;
		head[11] = 0x1E;
		for (int t = 0; t < tracks.length; t++) {
			if (tracks[t] == null) {
				continue;
			}
			int at = 12 + 4 * 2 * t;
			head[at] = (byte) pos;
			head[at + 1] = (byte) (pos >> 8);
			head[at + 2] = (byte) (pos >> 16);
			body.write(tracks[t].length & 0xff);
			body.write(tracks[t].length >> 8);
			body.write(tracks[t], 0, tracks[t].length);
			pos += 2 + tracks[t].length;
		}
		byte[] out = Arrays.copyOf(head, pos);
		System.arraycopy(body.toByteArray(), 0, out, head.length, body.size());
		return out;
	}

	static byte[][] sectorData(int track, int count) {
		byte[][] s = new byte[count][256];
		for (int i = 0; i < count; i++) {
			for (int j = 0; j < 256; j++) {
				s[i][j] = (byte) (track * 31 + i * 17 + j * 7 + (j >> 3));
			}
		}
		return s;
	}

	private static int errAt(byte[] d64, int track, int sector) {
		int index = D64Image.sectorIndexForTest(track, sector);
		return d64[D64Image.SIZE_35 + index] & 0xff;
	}

	private static byte[] sector(byte[] d64, int track, int sector) {
		int off = D64Image.sectorIndexForTest(track, sector) * 256;
		return Arrays.copyOfRange(d64, off, off + 256);
	}

	@Test
	public void decodesTrackWithBlocksWrappingTheEnd() {
		byte[][] data = sectorData(1, 21);
		byte[] raw = encodeTrack(1, data, 2);
		// Rotate so a header and a data block straddle the end of the track.
		byte[] g = g64(new byte[][] { rotate(raw, 410) });
		byte[] d64 = G64Image.toD64(g);
		assertNotNull(d64);
		assertEquals(D64Image.SIZE_35_ERRORS, d64.length);
		for (int s = 0; s < 21; s++) {
			assertArrayEquals("sector " + s, data[s], sector(d64, 1, s));
			assertEquals(1, errAt(d64, 1, s));
		}
		// Track 2 is absent: every sector flagged unreadable, zero-filled.
		assertEquals(2, errAt(d64, 2, 0));
		assertArrayEquals(new byte[256], sector(d64, 2, 0));
	}

	@Test
	public void everyRotationDecodesAllSectors() {
		byte[][] data = sectorData(5, 21);
		byte[] raw = encodeTrack(5, data, 2);
		for (int by = 0; by < raw.length; by += 211) {
			byte[] d64 = G64Image.toD64(g64(new byte[][] { null, null, null, null,
				rotate(raw, by) }));
			for (int s = 0; s < 21; s++) {
				assertArrayEquals("rot " + by + " sector " + s, data[s], sector(d64, 5, s));
				assertEquals(1, errAt(d64, 5, s));
			}
		}
	}

	@Test
	public void shortOrInvalidPadStillDecodes() {
		for (int pad : new int[] { 0, 1, -1 }) {
			byte[][] data = sectorData(3, 21);
			byte[] raw = encodeTrack(3, data, pad);
			byte[] d64 = G64Image.toD64(g64(new byte[][] { null, null, rotate(raw, 123) }));
			for (int s = 0; s < 21; s++) {
				assertArrayEquals("pad " + pad + " sector " + s, data[s], sector(d64, 3, s));
				assertEquals(1, errAt(d64, 3, s));
			}
		}
	}

	@Test
	public void checksumErrorsAreFlaggedNotHidden() {
		byte[][] data = sectorData(1, 2);
		Bits w = new Bits();
		w.sync();
		w.gcr(header(1, 0, true));
		w.gap(9);
		w.sync();
		w.gcr(dataBlock(data[0], false, 2));
		w.gap(8);
		w.sync();
		w.gcr(header(1, 1, false));
		w.gap(9);
		w.sync();
		w.gcr(dataBlock(data[1], true, 2));
		w.gap(8);
		byte[] d64 = G64Image.toD64(g64(new byte[][] { w.toBytes() }));
		assertEquals(5, errAt(d64, 1, 0));
		assertEquals(9, errAt(d64, 1, 1));
		assertEquals(2, errAt(d64, 1, 2));
		assertArrayEquals(data[0], sector(d64, 1, 0));
	}

	@Test
	public void rejectsNonG64() {
		assertFalse(G64Image.isG64(new byte[100]));
		assertNull(G64Image.toD64(new byte[100]));
		byte[] truncated = Arrays.copyOf(g64(new byte[0][]), 20);
		assertTrue(G64Image.isG64(truncated));
		assertNull(G64Image.toD64(truncated));
	}

	@Test
	public void directoryAndFilesReadThroughAG64() {
		// A d64 with a directory and files, re-encoded track by track as GCR, then decoded: the
		// file system sees the same members it sees on the d64.
		D64ImageTest.Builder b = new D64ImageTest.Builder(D64Image.SIZE_35_ERRORS);
		byte[] payload = new byte[600];
		for (int i = 0; i < payload.length; i++) {
			payload[i] = (byte) (i * 5 + 1);
		}
		b.file(0x82, "HELLO".getBytes(java.nio.charset.StandardCharsets.US_ASCII), payload);
		byte[][] tracks = new byte[35][];
		for (int t = 1; t <= 35; t++) {
			int n = D64Image.sectorsPerTrack(t);
			byte[][] secs = new byte[n][];
			for (int s = 0; s < n; s++) {
				int off = D64ImageTest.Builder.off(t, s);
				secs[s] = Arrays.copyOfRange(b.img, off, off + 256);
			}
			tracks[t - 1] = rotate(encodeTrack(t, secs, 2), 17 * t);
		}
		byte[] g = g64(tracks);
		byte[] bytes = D64Image.asD64Bytes(g);
		assertArrayEquals(b.img, bytes);
		D64Image img = D64Image.parse(bytes);
		assertNotNull(img);
		assertEquals(1, img.members().size());
		assertEquals("HELLO.prg", img.members().get(0).fileName());
		assertArrayEquals(payload, img.members().get(0).data());
	}
}
