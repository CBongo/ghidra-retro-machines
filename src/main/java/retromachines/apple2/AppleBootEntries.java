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

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import ghidra.formats.gfilesystem.fileinfo.FileAttributeType;
import ghidra.formats.gfilesystem.fileinfo.FileAttributes;
import ghidra.formats.gfilesystem.fileinfo.FileType;


/**
 * The boot sectors of a disk that has a catalog, as virtual entries beside its files (owner ruling,
 * grm-1.10.43). Ghidra opens one file system for a disk, so {@code dos33} and {@code prodos} list
 * them themselves: {@code #BOOT0#060800}, and the later stages when {@link AppleBootStages} knows
 * the loader. A stock DOS 3.3 or ProDOS boot sector is on nearly every disk and is not listed.
 * A DOS 3.3 boot sector's own stage is listed when it is not the stock one (grm-1.10.45).
 * <p>
 * {@link Dos33Image} and {@link ProdosImage} replace {@code #} in the names of real files, so the
 * leading {@link #PREFIX} cannot be the start of one.
 */
final class AppleBootEntries {

	/** Marks an entry that is not in the disk's catalog. */
	static final String PREFIX = "#";

	/** sha256 of the DOS 3.3 boot sector's count byte, code and sector table. */
	private static final String DOS33_SHA256 =
		"3957879bf452bad73a509121ec0b564514f804ea385da94a3a35ad0639b2df97";
	/** The rest of the DOS 3.3 sector is not used and holds different leftovers on each disk. */
	private static final int DOS33_USED = 0x5D;
	/** sha256 of the ProDOS boot sector, the first half of block 0. */
	private static final String PRODOS_SHA256 =
		"fe5da4c20f0a0e4eb611b454a88f755a8d5b415278288458be86c08588396544";

	private AppleBootEntries() {
	}

	/** The entries by name, in boot order; empty for a stock or an unbootable disk. */
	static Map<String, byte[]> of(AppleDskImage image) {
		Map<String, byte[]> out = new LinkedHashMap<>();
		byte[] boot = image == null ? null : AppleBootImage.recover(image);
		if (boot == null) {
			return out;
		}
		if (!isStock(boot)) {
			out.put(PREFIX + AppleBootImage.MEMBER_NAME, boot);
			List<AppleBootStages.Stage> next = AppleBootStages.recover(image, boot);
			for (AppleBootStages.Stage s : next) {
				out.put(PREFIX + s.name(), s.data());
			}
			if (!next.isEmpty()) {
				for (AppleBootStages.Stage s : AppleBootStages.recoverBoot2(image, boot)) {
					out.put(PREFIX + s.name(), s.data());
				}
			}
		}
		// A stock boot sector can load a modified DOS, so this does not depend on the above.
		for (AppleBootStages.Stage s : AppleBootStages.recoverDos33(image, boot)) {
			out.put(PREFIX + s.name(), s.data());
		}
		return out;
	}

	/** Whether {@code boot}, {@link AppleBootImage#recover}'s bytes, is DOS 3.3's or ProDOS's own. */
	static boolean isStock(byte[] boot) {
		return isStock(boot, DOS33_SHA256, PRODOS_SHA256);
	}

	/** {@link #isStock(byte[])} against other hashes: the test seam. */
	static boolean isStock(byte[] boot, String dos33Sha256, String prodosSha256) {
		if (boot.length != AppleDskImage.SECTOR_SIZE) {
			return false;
		}
		// $08FD-$08FF: where RWTS goes ($3600, or $B600 on a slave disk) and its last sector.
		int page = boot[0xFE] & 0xFF;
		if (boot[0xFD] == 0 && (page == 0x36 || page == 0xB6) && boot[0xFF] == 9 &&
			dos33Sha256.equals(AppleBootStages.sha256(boot, 0, DOS33_USED))) {
			return true;
		}
		return prodosSha256.equals(AppleBootStages.sha256(boot, 0, boot.length));
	}

	/** The attributes of one entry, for the file system browser. */
	static FileAttributes attributes(String name, byte[] data) {
		FileAttributes result = new FileAttributes();
		result.add(FileAttributeType.NAME_ATTR, name);
		result.add(FileAttributeType.SIZE_ATTR, (long) data.length);
		result.add(FileAttributeType.FILE_TYPE_ATTR, FileType.FILE);
		result.add("Virtual entry", "boot code of the disk; not in its catalog");
		return result;
	}
}
