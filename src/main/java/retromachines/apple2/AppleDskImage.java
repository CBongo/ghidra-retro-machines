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

/**
 * Pure-logic sector/block layer for a 140K Apple II floppy image (bead grm-1.10.5): 35 tracks x 16
 * sectors x 256 bytes = 143360 bytes. Imports nothing from {@code ghidra.*}. Shared by
 * {@link Dos33Image} and the ProDOS file system (grm-1.10.6).
 * <p>
 * The file stores its sectors in one of two orders: <b>DOS order</b> ({@code .do}/{@code .dsk}:
 * file sector = logical DOS sector) or <b>ProDOS order</b> ({@code .po}: file sector
 * {@code PO[logical]}). {@code PO} is its own inverse. Reads here are by <em>logical</em> DOS
 * sector, whatever the order; the order is a constructor argument. Nothing in the bytes says which
 * order a file uses (sector 0 maps to itself in both), so callers detect it from content, as
 * {@link Dos33Image} does.
 * <p>
 * A ProDOS 512-byte block {@code n} lives on track {@code n/8} and is two logical sectors,
 * {@code PO[2b]} then {@code PO[2b+1]} for {@code b = n%8}: (0,14), (13,12), (11,10), (9,8),
 * (7,6), (5,4), (3,2), (1,15). That is contiguous in a ProDOS-order file and two scattered sectors
 * in a DOS-order file; {@link #block} hides the difference.
 */
public final class AppleDskImage {

	public static final int SECTOR_SIZE = 256;
	public static final int SECTORS_PER_TRACK = 16;
	public static final int TRACKS = 35;
	public static final int SIZE = TRACKS * SECTORS_PER_TRACK * SECTOR_SIZE;
	public static final int BLOCK_SIZE = 512;
	public static final int BLOCKS = SIZE / BLOCK_SIZE;

	/** Logical DOS sector to file sector in a ProDOS-order image (and the inverse: same table). */
	private static final int[] PO = { 0, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 15 };

	/** How the file arranges the 16 sectors of each track. */
	public enum Order {
		DOS, PRODOS
	}

	private final byte[] image;
	private final Order order;

	private AppleDskImage(byte[] image, Order order) {
		this.image = image;
		this.order = order;
	}

	/** Wraps {@code bytes} (not copied) under {@code order}; null unless exactly {@link #SIZE}. */
	public static AppleDskImage of(byte[] bytes, Order order) {
		if (bytes == null || bytes.length != SIZE) {
			return null;
		}
		return new AppleDskImage(bytes, order);
	}

	public Order order() {
		return order;
	}

	private int offsetOf(int track, int sector) {
		int fileSector = order == Order.DOS ? sector : PO[sector];
		return (track * SECTORS_PER_TRACK + fileSector) * SECTOR_SIZE;
	}

	/** True when track/sector (logical DOS sector) is inside the 35 x 16 geometry. */
	public static boolean inRange(int track, int sector) {
		return track >= 0 && track < TRACKS && sector >= 0 && sector < SECTORS_PER_TRACK;
	}

	/** The 256 bytes of a logical DOS sector (a copy), or null when out of range. */
	public byte[] sector(int track, int sector) {
		if (!inRange(track, sector)) {
			return null;
		}
		byte[] out = new byte[SECTOR_SIZE];
		System.arraycopy(image, offsetOf(track, sector), out, 0, SECTOR_SIZE);
		return out;
	}

	/** The 512 bytes of ProDOS block {@code n} (a copy), or null when out of range. */
	public byte[] block(int n) {
		if (n < 0 || n >= BLOCKS) {
			return null;
		}
		int track = n / 8;
		int b = n % 8;
		byte[] out = new byte[BLOCK_SIZE];
		System.arraycopy(image, offsetOf(track, PO[2 * b]), out, 0, SECTOR_SIZE);
		System.arraycopy(image, offsetOf(track, PO[2 * b + 1]), out, SECTOR_SIZE, SECTOR_SIZE);
		return out;
	}
}
