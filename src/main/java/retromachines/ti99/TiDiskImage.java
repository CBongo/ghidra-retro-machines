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
package retromachines.ti99;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * The files on a TI-99/4A disk, from a sector dump (bead grm-1.12.9). Pure logic.
 * <p>
 * Sectors have 256 bytes. Sector 0 has the disk's name, its number of sectors at 10, and "DSK" at 13.
 * Sector 1 lists the sectors of the file descriptors, up to a 0. A descriptor has the name, the type, and from
 * byte 28 the pieces of the file: three bytes each, with the first sector in the low 12 bits, low byte first,
 * and the number of the piece's last sector, counted in the file, in the high 12. This reads all 1378 disks
 * of a collection, with one bad file among 13670.
 * <p>
 * A member is the file in a TIFILES container, so that its type is not lost: {@link TiFile} reads it.
 *
 * @param name the disk's name
 * @param sectors the number of sectors it should have
 * @param members the files
 * @param problems what could not be read
 */
record TiDiskImage(String name, int sectors, List<Member> members, List<String> problems) {

	private static final int SECTOR = TiFile.SECTOR;
	private static final int MARK = 13;
	private static final int PIECES = 28;
	private static final int PIECES_END = 0xFE;
	/** 1600 sectors is the largest floppy; 4096 is what 12 bits reach. */
	static final int MAX_SIZE = 4096 * SECTOR + 768;

	/**
	 * A file.
	 *
	 * @param name the name for the member: without the characters that a path cannot have
	 * @param title the name on the disk
	 * @param file the file with its type
	 * @param firstSector the first data sector, or 0
	 * @param locked whether it is protected
	 * @param container the member's bytes
	 */
	@SuppressWarnings("ArrayRecordComponent") // never compared; the file's own bytes
	record Member(String name, String title, TiFile file, int firstSector, boolean locked,
			byte[] container) {
	}

	/** Whether {@code start}, the first sector, is that of a disk of {@code length} bytes. */
	static boolean isDisk(byte[] start, long length) {
		if (start.length < SECTOR || length > MAX_SIZE || !TiFile.ascii(start, MARK, 3).equals("DSK")) {
			return false;
		}
		int sectors = TiFile.word(start, 10);
		// Some dumps end with a map of the bad sectors.
		return sectors >= 3 && length >= 3 * SECTOR && length <= (long) sectors * SECTOR + 768;
	}

	/** Null when {@code disk} is not such a dump. */
	static TiDiskImage read(byte[] disk) {
		if (!isDisk(disk, disk.length)) {
			return null;
		}
		List<Member> members = new ArrayList<>();
		List<String> problems = new ArrayList<>();
		Set<String> names = new HashSet<>();
		int sectors = TiFile.word(disk, 10);
		if (disk.length < sectors * SECTOR) {
			problems.add("the disk has " + sectors + " sectors, and the image " + disk.length / SECTOR);
		}
		for (int i = 0; i < SECTOR; i += 2) {
			int at = TiFile.word(disk, SECTOR + i);
			if (at == 0) {
				break;
			}
			if ((at + 1) * SECTOR > disk.length) {
				problems.add("a file's descriptor is in sector " + at + ", outside the image");
				continue;
			}
			byte[] d = Arrays.copyOfRange(disk, at * SECTOR, (at + 1) * SECTOR);
			String title = TiFile.ascii(d, 0, 10).trim();
			byte[] container = new byte[TiFile.HEADER + TiFile.word(d, 14) * SECTOR];
			String problem = TiFile.word(d, 14) > sectors ? "it is larger than the disk" : copy(disk, d, container);
			if (problem != null) {
				problems.add("file \"" + title + "\" is left out: " + problem);
				continue;
			}
			header(d, container);
			members.add(new Member(unique(memberName(title), names), title, TiFile.parse(container),
				low12(d, PIECES), (d[12] & 0x08) != 0, container));
		}
		return new TiDiskImage(TiFile.ascii(disk, 0, 10).trim(), sectors, members, problems);
	}

	/** Collects the pieces of the file. Returns what is wrong, or null. */
	private static String copy(byte[] disk, byte[] d, byte[] container) {
		int to = TiFile.HEADER;
		int last = -1;
		for (int o = PIECES; o + 2 < PIECES_END && to < container.length; o += 3) {
			int first = low12(d, o);
			int end = ((d[o + 1] & 0xF0) >> 4) | ((d[o + 2] & 0xFF) << 4);
			int length = (end - last) * SECTOR;
			if (first == 0 || length <= 0 || first * SECTOR + length > disk.length ||
				to + length > container.length) {
				return String.format(Locale.ROOT, "a piece of it, sector %d up to file sector %d, is not possible",
					first, end);
			}
			System.arraycopy(disk, first * SECTOR, container, to, length);
			to += length;
			last = end;
		}
		return to < container.length ? "its pieces are shorter than its length" : null;
	}

	private static int low12(byte[] d, int at) {
		return (d[at] & 0xFF) | ((d[at + 1] & 0x0F) << 8);
	}

	private static void header(byte[] d, byte[] container) {
		container[0] = 7;
		for (int i = 0; i < 7; i++) {
			container[1 + i] = (byte) "TIFILES".charAt(i);
		}
		System.arraycopy(d, 14, container, 8, 2); // sectors
		container[10] = d[12]; // type
		container[11] = d[13]; // records in a sector
		container[12] = d[16]; // bytes used in the last sector
		container[13] = d[17]; // record length
		container[14] = d[18]; // number of records, low byte first
		container[15] = d[19];
		System.arraycopy(d, 0, container, 16, 10);
	}

	/** Slashes are common in the names, as in GAME/O. */
	static String memberName(String title) {
		String name = title.replaceAll("[\\\\/:*?\"<>|\\x00-\\x1F\\x7F-\\xFF]", "_");
		return name.isEmpty() ? "_" : name;
	}

	private static String unique(String name, Set<String> names) {
		String result = name;
		for (int n = 2; !names.add(result.toUpperCase(Locale.ROOT)); n++) {
			result = name + "~" + n;
		}
		return result;
	}
}
