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

/**
 * Decoder for the {@code "GCR-1541"} raw-track disk image format (bead grm-i5zg), producing the
 * standard 35-track {@code .d64} layout with a trailing error-info table so {@link D64Image}
 * reads it unchanged. Pure logic; imports nothing from {@code ghidra.*}. Port of
 * {@code tools/recon/c64/g64.py}.
 * <p>
 * Format: the 8-byte magic, a version byte, the half-track count, the maximum track size (word),
 * then a dword offset per half-track (0 = absent) and the same count of speed-zone dwords. A
 * track is a length word followed by that many raw GCR bytes. The track is a circular bit stream:
 * a sync is at least 10 one bits and the block after it starts at the next zero bit. Blocks that
 * run past the end of the track continue at its start.
 * <p>
 * A header block is {@code $08, checksum, sector, track, id2, id1, ...} and a data block is
 * {@code $07, 256 bytes, checksum, 2 pad bytes}. The two pad bytes are deliberately not required
 * to decode: Bard's Tale I's 18/0 and 18/1 end in an invalid code there. A sector with no
 * decodable data block is flagged unreadable in the error table (code 2); a data checksum
 * mismatch is flagged 5 and a header checksum mismatch 9 (the standard d64 error bytes, 1 = OK).
 * Only tracks 1-35 are emitted.
 */
public final class G64Image {

	private static final byte[] MAGIC = { 'G', 'C', 'R', '-', '1', '5', '4', '1' };
	private static final int TRACKS = 35;
	private static final int ERR_OK = 1;
	private static final int ERR_NO_SECTOR = 2;
	private static final int ERR_DATA_CHECKSUM = 5;
	private static final int ERR_HEADER_CHECKSUM = 9;
	private static final int[] GCR_DECODE = new int[32];

	static {
		java.util.Arrays.fill(GCR_DECODE, -1);
		int[] codes = { 0x0A, 0x0B, 0x12, 0x13, 0x0E, 0x0F, 0x16, 0x17, 0x09, 0x19, 0x1A, 0x1B,
			0x0D, 0x1D, 0x1E, 0x15 };
		for (int v = 0; v < codes.length; v++) {
			GCR_DECODE[codes[v]] = v;
		}
	}

	private G64Image() {
	}

	/** True when the bytes start with the {@code GCR-1541} magic. */
	public static boolean isG64(byte[] bytes) {
		if (bytes.length < 12 + 8) {
			return false;
		}
		for (int i = 0; i < MAGIC.length; i++) {
			if (bytes[i] != MAGIC[i]) {
				return false;
			}
		}
		return true;
	}

	/**
	 * Decodes tracks 1-35 into a {@code .d64} image with an error-info table (175531 bytes);
	 * null when the bytes are not a well-formed g64. Sectors that did not decode are zero-filled
	 * and flagged, never silently passed off as data.
	 */
	public static byte[] toD64(byte[] g64) {
		if (!isG64(g64)) {
			return null;
		}
		int halfTracks = g64[9] & 0xff;
		if (halfTracks < 2 || 12 + 8 * halfTracks > g64.length) {
			return null;
		}
		int total = 0;
		for (int t = 1; t <= TRACKS; t++) {
			total += D64Image.sectorsPerTrack(t);
		}
		byte[] out = new byte[total * D64Image.SECTOR_SIZE + total];
		java.util.Arrays.fill(out, total * D64Image.SECTOR_SIZE, out.length, (byte) ERR_NO_SECTOR);
		int index = 0;
		for (int t = 1; t <= TRACKS; t++) {
			int count = D64Image.sectorsPerTrack(t);
			byte[] raw = trackBytes(g64, 2 * (t - 1), halfTracks);
			if (raw != null) {
				decodeTrack(raw, count, out, index, total);
			}
			index += count;
		}
		return out;
	}

	private static byte[] trackBytes(byte[] g64, int halfTrackIndex, int halfTracks) {
		if (halfTrackIndex >= halfTracks) {
			return null;
		}
		long offset = u32(g64, 12 + 4 * halfTrackIndex);
		if (offset == 0 || offset + 2 > g64.length) {
			return null;
		}
		int o = (int) offset;
		int length = (g64[o] & 0xff) | (g64[o + 1] & 0xff) << 8;
		if (length == 0 || o + 2 + length > g64.length) {
			return null;
		}
		byte[] raw = new byte[length];
		System.arraycopy(g64, o + 2, raw, 0, length);
		return raw;
	}

	private static long u32(byte[] b, int at) {
		return (b[at] & 0xffL) | (b[at + 1] & 0xffL) << 8 | (b[at + 2] & 0xffL) << 16 |
			(b[at + 3] & 0xffL) << 24;
	}

	/** Bit {@code i} of the circular stream doubled in length; -1 past the doubled end. */
	private static int bit(byte[] raw, long i) {
		long n = raw.length * 8L;
		if (i >= 2 * n) {
			return -1;
		}
		long p = i % n;
		return (raw[(int) (p >> 3)] >> (7 - (int) (p & 7))) & 1;
	}

	/** {@code count} decoded bytes at bit {@code start}; null on an invalid 5-bit code or end of stream. */
	private static byte[] decode(byte[] raw, long start, int count) {
		byte[] out = new byte[count];
		long p = start;
		for (int n = 0; n < count; n++) {
			int hi = nibble(raw, p);
			int lo = nibble(raw, p + 5);
			if (hi < 0 || lo < 0) {
				return null;
			}
			out[n] = (byte) (hi << 4 | lo);
			p += 10;
		}
		return out;
	}

	private static int nibble(byte[] raw, long p) {
		int v = 0;
		for (int i = 0; i < 5; i++) {
			int b = bit(raw, p + i);
			if (b < 0) {
				return -1;
			}
			v = v << 1 | b;
		}
		return GCR_DECODE[v];
	}

	/** Bit positions where a block starts (after each sync), in track order for one revolution. */
	private static java.util.List<Long> blockStarts(byte[] raw) {
		java.util.List<Long> starts = new java.util.ArrayList<>();
		long n = raw.length * 8L;
		long i = 0;
		while (i < n) {
			// first position j >= i beginning 10 consecutive one bits
			int run = 0;
			long found = -1;
			for (long p = i; ; p++) {
				int b = bit(raw, p);
				if (b < 0) {
					break;
				}
				run = b == 1 ? run + 1 : 0;
				if (run == 10) {
					found = p - 9;
					break;
				}
			}
			long j = found;
			if (j < 0 || j >= n) {
				break;
			}
			long k = j;
			while (bit(raw, k) == 1) {
				k++;
			}
			if (bit(raw, k) < 0) {
				break;
			}
			starts.add(k);
			i = k;
		}
		return starts;
	}

	private static void decodeTrack(byte[] raw, int sectors, byte[] out, int firstIndex,
			int totalSectors) {
		boolean[] seen = new boolean[sectors];
		int pendingSector = -1;
		boolean pendingHeaderOk = false;
		java.util.List<Long> starts = blockStarts(raw);
		// Two passes over the revolution: a header just before the end of the track pairs with a
		// data block just after its start. Sectors already decoded are kept (seen[]).
		for (int pass = 0; pass < 2; pass++) {
			for (long k : starts) {
				byte[] first = decode(raw, k, 1);
				if (first == null) {
					continue;
				}
				int id = first[0] & 0xff;
				if (id == 0x08) {
					byte[] h = decode(raw, k, 8);
					if (h == null) {
						pendingSector = -1;
						continue;
					}
					pendingHeaderOk = (h[1] & 0xff) == ((h[2] ^ h[3] ^ h[4] ^ h[5]) & 0xff);
					pendingSector = h[2] & 0xff;
				}
				else if (id == 0x07) {
					// id, 256 bytes, checksum; the 2 pad bytes may be cut short by the gap.
					byte[] d = decode(raw, k, 258);
					int sector = pendingSector;
					pendingSector = -1;
					if (d == null || sector < 0 || sector >= sectors || seen[sector]) {
						continue;
					}
					seen[sector] = true;
					int x = 0;
					for (int i = 1; i <= 256; i++) {
						x ^= d[i] & 0xff;
					}
					int at = firstIndex + sector;
					System.arraycopy(d, 1, out, at * D64Image.SECTOR_SIZE, D64Image.SECTOR_SIZE);
					int err = ERR_OK;
					if (x != (d[257] & 0xff)) {
						err = ERR_DATA_CHECKSUM;
					}
					else if (!pendingHeaderOk) {
						err = ERR_HEADER_CHECKSUM;
					}
					out[totalSectors * D64Image.SECTOR_SIZE + at] = (byte) err;
				}
			}
		}
	}
}
