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

import java.util.Arrays;
import java.util.List;

/**
 * Pure-logic sector layer for Atari 8-bit disk images (bead grm-1.11.4): {@code .atr}, which has a
 * 16-byte header, and {@code .xfd}, the same data without one. {@code .atx}, the format for protected
 * disks, is read by {@link AtxImage} and shows here as its best copy of each sector. Imports nothing from
 * {@code ghidra.*}. Sectors are numbered from 1.
 * <p>
 * <b>Header.</b> {@code $96 $02}, the data size in 16-byte paragraphs (low word at 2, high word at 6)
 * and the sector size at 4. Only sector sizes 128 and 256 are accepted.
 * <p>
 * <b>The first three sectors hold 128 bytes even on a double-density disk</b>, and images store them
 * in three ways, told apart as atari800's {@code sio.c} does ({@link Boot}). An odd number of
 * 128-byte units means they are stored short. Otherwise they take 768 bytes, either one per 256-byte
 * slot or packed at the front with 384 zero bytes after them.
 */
public final class AtrImage {

	private static final int HEADER_SIZE = 16;
	private static final int BOOT_SECTORS = 3;
	private static final int BOOT_SIZE = 128;
	private static final int PACKED = BOOT_SECTORS * BOOT_SIZE;
	private static final int SLOTS = BOOT_SECTORS * 256;

	/** How the three boot sectors are stored. */
	public enum Boot {
		/** 128 bytes each, with sector 4 straight after them. Always so in single density. */
		SHORT,
		/** One per 256-byte slot. */
		SLOTTED,
		/** 128 bytes each, then padding up to 768 bytes. */
		PADDED
	}

	private final AtxImage atx;
	private final byte[] image;
	private final int start;
	private final int end;
	private final int sectorSize;
	private final Boot boot;
	private final int sectorCount;
	private final boolean truncated;

	private AtrImage(AtxImage atx) {
		this.atx = atx;
		image = new byte[0];
		start = 0;
		end = 0;
		sectorSize = BOOT_SIZE;
		boot = Boot.SHORT;
		sectorCount = AtxImage.SECTORS;
		truncated = false;
	}

	private AtrImage(byte[] image, int start, long size, int sectorSize) {
		this.atx = null;
		this.image = image;
		this.start = start;
		this.end = (int) Math.min(image.length, start + size);
		this.sectorSize = sectorSize;
		this.truncated = start + size > image.length;
		if (sectorSize == BOOT_SIZE || (size / BOOT_SIZE) % 2 != 0) {
			boot = Boot.SHORT;
		}
		else {
			boolean zero = true;
			for (int i = start + PACKED; i < Math.min(start + SLOTS, end); i++) {
				zero &= image[i] == 0;
			}
			boot = zero ? Boot.PADDED : Boot.SLOTTED;
		}
		int front = boot == Boot.SHORT ? PACKED : SLOTS;
		sectorCount = size < front ? (int) (size / BOOT_SIZE)
				: BOOT_SECTORS + (int) ((size - front) / sectorSize);
	}

	/** True when {@code bytes} starts with an {@code .atr} or {@code .atx} header this class can read. */
	public static boolean hasHeader(byte[] bytes) {
		return AtxImage.matches(bytes) || hasAtrHeader(bytes);
	}

	private static boolean hasAtrHeader(byte[] bytes) {
		return bytes.length > HEADER_SIZE && u8(bytes, 0) == 0x96 && u8(bytes, 1) == 0x02 &&
			isSectorSize(u8(bytes, 4) | u8(bytes, 5) << 8);
	}

	private static boolean isSectorSize(int size) {
		return size == 128 || size == 256;
	}

	/**
	 * Wraps {@code bytes} (not copied). Without a header only the four standard 40-track sizes are
	 * accepted: 720 or 1040 sectors of 128 bytes, and 720 of 256 with short or full boot sectors.
	 *
	 * @param bytes the whole file
	 * @return the image, or {@code null} when the file is neither
	 */
	public static AtrImage of(byte[] bytes) {
		if (AtxImage.matches(bytes)) {
			return new AtrImage(AtxImage.of(bytes));
		}
		if (hasAtrHeader(bytes)) {
			long paragraphs = u8(bytes, 2) | u8(bytes, 3) << 8 | (long) u8(bytes, 6) << 16 |
				(long) u8(bytes, 7) << 24;
			long size = paragraphs == 0 ? bytes.length - HEADER_SIZE : paragraphs * 16;
			return new AtrImage(bytes, HEADER_SIZE, size, u8(bytes, 4) | u8(bytes, 5) << 8);
		}
		return switch (bytes.length) {
			case 720 * 128, 1040 * 128 -> new AtrImage(bytes, 0, bytes.length, 128);
			case 720 * 256 - PACKED, 720 * 256 -> new AtrImage(bytes, 0, bytes.length, 256);
			default -> null;
		};
	}

	/** Bytes per sector from sector 4 on: 128 or 256. */
	public int sectorSize() {
		return sectorSize;
	}

	/** The number of the last sector. */
	public int sectorCount() {
		return sectorCount;
	}

	/** How the boot sectors are stored. */
	public Boot boot() {
		return boot;
	}

	/** True when the file is shorter than its header says. */
	public boolean truncated() {
		return truncated;
	}

	/**
	 * The bytes of sector {@code n} (a copy).
	 *
	 * @param n the sector number, from 1
	 * @return 128 bytes for sectors 1 to 3, otherwise {@link #sectorSize()}; {@code null} when the
	 *         image does not hold the whole sector
	 */
	public byte[] sector(int n) {
		if (n < 1 || n > sectorCount) {
			return null;
		}
		if (atx != null) {
			return atx.best(n);
		}
		int size = n <= BOOT_SECTORS ? BOOT_SIZE : sectorSize;
		int at;
		if (n <= BOOT_SECTORS) {
			at = start + (n - 1) * (boot == Boot.SLOTTED ? 256 : BOOT_SIZE);
		}
		else {
			at = start + (boot == Boot.SHORT ? PACKED : SLOTS) + (n - 1 - BOOT_SECTORS) * sectorSize;
		}
		return at + size > end ? null : Arrays.copyOfRange(image, at, at + size);
	}

	/**
	 * What a drive returns for sector {@code n}, which on a protected disk may be an error with data,
	 * or another copy than last time.
	 *
	 * @param turn how often this sector was read before
	 */
	AtxImage.Copy read(int n, int turn) {
		if (atx != null) {
			return atx.read(n, turn);
		}
		byte[] data = sector(n);
		return new AtxImage.Copy(data == null ? AtxImage.MISSING : 0, data);
	}

	/** What is unusual about the sectors of a protected disk; empty for the plain formats. */
	List<String> problems() {
		return atx == null ? List.of() : atx.problems();
	}

	private static int u8(byte[] b, int at) {
		return b[at] & 0xff;
	}
}
