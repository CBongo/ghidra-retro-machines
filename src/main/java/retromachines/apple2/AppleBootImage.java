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
 * What the Disk II boot ROM loads from a 140K disk: the first stage of a disk with no file
 * system (grm-1.10.7), the Apple counterpart of the C64's {@code EaBootImage}.
 * <p>
 * The P5A boot ROM ({@code 341-0027}, {@code $Cn5C}) reads track 0 physical sector 0 into
 * {@code $0800}, then loops ({@code $C6DB-$C6E8}): {@code INC $27} (next page), {@code INC $3D}
 * (next sector), {@code LDA $3D}, {@code CMP $0800}, {@code BCC} read again, else
 * {@code JMP $0801}. So byte 0 = N loads physical sectors 0..N-1 of track 0 at {@code $0800} up,
 * and 0 or 1 both load one sector. The numbers are PHYSICAL sector numbers, from the address
 * fields on the disk, while a {@code .dsk} stores DOS logical sectors, so each is mapped through
 * the DOS 3.3 interleave; {@link AppleDskImage} then applies the image's own order.
 * <p>
 * Later stages are per-game code: this is the one stage every bootable disk shares.
 */
final class AppleBootImage {

	/**
	 * Name of the synthetic member: a BIN at {@code $0800}, so the Apple program loader claims it
	 * by its {@code #TTAAAA} suffix. The loader starts it at {@code $0801} on this exact name.
	 */
	static final String MEMBER_NAME = "BOOT0#060800";

	/** Where the boot ROM places the first sector. */
	static final int LOAD_ADDRESS = 0x0800;

	/** Where the boot ROM jumps once the sectors are in: past the count byte. */
	static final int ENTRY = 0x0801;

	/** The most sectors byte 0 can ask for: the ROM never leaves track 0, which has 16. */
	static final int MAX_SECTORS = AppleDskImage.SECTORS_PER_TRACK;

	/** Physical sector to DOS 3.3 logical sector. */
	private static final int[] PHYSICAL_TO_DOS =
		{ 0, 7, 14, 6, 13, 5, 12, 4, 11, 3, 10, 2, 9, 1, 8, 15 };

	private AppleBootImage() {
	}

	/** True when {@code name} (a path or a bare name) is the synthetic boot member. */
	static boolean isBootMember(String name) {
		return name != null && baseName(name).equals(MEMBER_NAME);
	}

	/** {@code name} without its path and without the mark of a virtual entry. */
	static String baseName(String name) {
		String base = name.substring(Math.max(name.lastIndexOf('/'), name.lastIndexOf('\\')) + 1);
		return base.startsWith(AppleBootEntries.PREFIX)
				? base.substring(AppleBootEntries.PREFIX.length()) : base;
	}

	/** The DOS logical sector holding a physical sector of a track. */
	static int dosSectorOf(int physical) {
		return PHYSICAL_TO_DOS[physical];
	}

	/**
	 * The bytes the boot ROM places at {@code $0800}, or null when track 0 sector 0 does not look
	 * like a boot sector: byte 0 above {@link #MAX_SECTORS}, or a sector of one repeated value (a
	 * blank or formatted-only track 0, as on a game's data disks).
	 */
	static byte[] recover(AppleDskImage image) {
		byte[] first = image.sector(0, 0);
		int count = first[0] & 0xFF;
		if (count > MAX_SECTORS || uniform(first)) {
			return null;
		}
		int sectors = Math.max(count, 1);
		byte[] out = new byte[sectors * AppleDskImage.SECTOR_SIZE];
		for (int p = 0; p < sectors; p++) {
			byte[] s = image.sector(0, dosSectorOf(p));
			System.arraycopy(s, 0, out, p * AppleDskImage.SECTOR_SIZE, s.length);
		}
		return out;
	}

	private static boolean uniform(byte[] sector) {
		for (byte b : sector) {
			if (b != sector[0]) {
				return false;
			}
		}
		return true;
	}
}
