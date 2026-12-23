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

import java.io.ByteArrayOutputStream;
import java.util.ArrayList;
import java.util.BitSet;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Pure-logic reader for the Atari DOS 2 file system on an {@link AtrImage} (bead grm-1.11.4): DOS
 * 2.0, DOS 2.5 and the root directory of a MyDOS disk. Imports nothing from {@code ghidra.*};
 * {@link AtariDiskFileSystem} is the thin Ghidra adapter.
 * <p>
 * <b>Directory.</b> Sectors 361 to 368, eight 16-byte entries in the first 128 bytes of each: flag,
 * sector count, first sector, 8 name and 3 extension bytes padded with spaces. A {@code $00} flag
 * ends it. Flag bits: {@code $80} deleted, {@code $40} in use, {@code $20} locked, {@code $01} open
 * for output, {@code $02} made by DOS 2, and from MyDOS {@code $10} subdirectory and {@code $04} no
 * file number in the links. DOS 2.5 marks a file that uses sectors above 719 with {@code $03} and no
 * {@code $40}, to hide it from DOS 2.0.
 * <p>
 * <b>Data sectors</b> end in three bytes: the file's directory position (6 bits) and the next sector
 * (10 bits, or 16 with no file number under flag {@code $04}), then the number of data bytes. Next
 * sector 0 ends the file.
 * <p>
 * A file whose chain is broken is left out, with the reason in {@link #problems()}, so a member is
 * never silently short. Not read: MyDOS subdirectories (reported) and SpartaDOS disks, whose layout
 * is different.
 */
public final class AtariDosImage {

	private static final int FIRST_DIRECTORY_SECTOR = 361;
	private static final int DIRECTORY_SECTORS = 8;
	private static final int ENTRIES_PER_SECTOR = 8;
	private static final int ENTRY_SIZE = 16;
	private static final int LINK_BYTES = 3;

	private static final int DELETED = 0x80;
	private static final int IN_USE = 0x40;
	private static final int LOCKED = 0x20;
	private static final int SUBDIRECTORY = 0x10;
	private static final int NO_FILE_NUMBER = 0x04;
	private static final int DOS2 = 0x02;
	private static final int OPEN = 0x01;

	/** One file that was read whole. {@code name} ({@code NAME.EXT}) is unique in the image. */
	@SuppressWarnings("ArrayRecordComponent") // shared, never compared; callers must not modify it
	public record Member(String name, boolean locked, int firstSector, int sectors, byte[] data) {
	}

	private final AtrImage image;
	private final List<Member> members = new ArrayList<>();
	private final List<String> problems = new ArrayList<>();
	private int broken;
	private int subdirectories;

	private AtariDosImage(AtrImage image) {
		this.image = image;
		readDirectory();
	}

	/**
	 * Reads every file of a disk image.
	 *
	 * @param bytes the whole {@code .atr}, {@code .xfd} or {@code .atx} file
	 * @return the file system, or {@code null} when this is not an Atari disk image with one
	 */
	public static AtariDosImage parse(byte[] bytes) {
		AtrImage image = AtrImage.of(bytes);
		if (image == null || image.sector(FIRST_DIRECTORY_SECTOR + DIRECTORY_SECTORS - 1) == null) {
			return null;
		}
		AtariDosImage dos = new AtariDosImage(image);
		// Nothing marks a DOS 2 disk as one. A boot disk with other data where the directory would be
		// fails here, because a sector chain must also carry the right file number.
		return dos.members.size() + dos.subdirectories > dos.broken ? dos : null;
	}

	/** The files that were read, in directory order. */
	public List<Member> members() {
		return members;
	}

	/** Notes on entries that were left out. */
	public List<String> problems() {
		return problems;
	}

	/** The sector layer. */
	public AtrImage image() {
		return image;
	}

	private void readDirectory() {
		Set<String> names = new HashSet<>();
		for (int number = 0; number < DIRECTORY_SECTORS * ENTRIES_PER_SECTOR; number++) {
			byte[] sector = image.sector(FIRST_DIRECTORY_SECTOR + number / ENTRIES_PER_SECTOR);
			if (sector == null) {
				broken++;
				problems.add("directory sector " + (number / ENTRIES_PER_SECTOR + 1) + " cannot be read");
				number += ENTRIES_PER_SECTOR - 1;
				continue;
			}
			int at = number % ENTRIES_PER_SECTOR * ENTRY_SIZE;
			int flag = sector[at] & 0xff;
			if (flag == 0) {
				return;
			}
			if ((flag & DELETED) != 0) {
				continue;
			}
			String name = name(sector, at + 5);
			if ((flag & ~LOCKED) == SUBDIRECTORY) {
				subdirectories++;
				problems.add(name + ": a MyDOS subdirectory; its files are not read");
				continue;
			}
			boolean extended = (flag & (IN_USE | DOS2 | OPEN)) == (DOS2 | OPEN);
			if (!extended && (flag & IN_USE) == 0) {
				broken++;
				problems.add(String.format("%s: unknown directory flag $%02X", name, flag));
				continue;
			}
			if (!extended && (flag & OPEN) != 0) {
				problems.add(name + ": was never closed after writing; not read");
				continue;
			}
			int first = u16(sector, at + 3);
			ByteArrayOutputStream data = new ByteArrayOutputStream();
			String problem = readChain(first, (flag & NO_FILE_NUMBER) != 0 ? -1 : number, data);
			if (problem != null) {
				broken++;
				problems.add(name + ": " + problem);
				continue;
			}
			String unique = name;
			for (int n = 2; !names.add(unique); n++) {
				unique = name + "~" + n;
			}
			members.add(new Member(unique, (flag & LOCKED) != 0, first, u16(sector, at + 1),
				data.toByteArray()));
		}
	}

	/** Collects one file's bytes; returns what is wrong with its chain, or null. */
	private String readChain(int first, int number, ByteArrayOutputStream out) {
		BitSet seen = new BitSet();
		int link = image.sectorSize() - LINK_BYTES;
		int n = first;
		do {
			byte[] sector = n < 4 ? null : image.sector(n);
			if (sector == null) {
				return "its chain leads to sector " + n + ", which cannot hold file data";
			}
			if (seen.get(n)) {
				return "its chain loops back to sector " + n;
			}
			seen.set(n);
			int next = (sector[link] & 0xff) << 8 | (sector[link + 1] & 0xff);
			if (number >= 0) {
				int owner = next >> 10;
				if (owner != number) {
					return "sector " + n + " belongs to directory entry " + owner + ", not " + number;
				}
				next &= 0x3ff;
			}
			int count = sector[link + 2] & 0xff;
			if (image.sectorSize() == 128) {
				count &= 0x7f; // bit 7 is the older "short sector" mark
			}
			if (count > link) {
				return "sector " + n + " claims " + count + " data bytes, more than it holds";
			}
			out.write(sector, 0, count);
			n = next;
		}
		while (n != 0);
		return null;
	}

	/** NAME.EXT with the padding removed; bytes that are not plain ASCII, and slashes, become '_'. */
	private static String name(byte[] sector, int at) {
		StringBuilder sb = new StringBuilder();
		for (int i = 0; i < 11; i++) {
			char c = (char) (sector[at + i] & 0xff);
			sb.append(c >= ' ' && c < 0x7f && "/\\:".indexOf(c) < 0 ? c : '_');
		}
		String base = sb.substring(0, 8).stripTrailing();
		String extension = sb.substring(8).stripTrailing();
		return (base.isEmpty() ? "_" : base) + (extension.isEmpty() ? "" : "." + extension);
	}

	private static int u16(byte[] b, int at) {
		return (b[at] & 0xff) | (b[at + 1] & 0xff) << 8;
	}
}
