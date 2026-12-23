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
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.TreeSet;

/**
 * Pure-logic reader for {@code .atx} (VAPI) disk images (bead grm-1.11.23), which keep what a copy
 * protection looks at: sectors with a bad checksum, missing ones, and several with one number.
 * Imports nothing from {@code ghidra.*}. {@link AtrImage} puts it behind the same calls as the plain
 * formats.
 * <p>
 * <b>Layout</b> (atari800's {@code sio.c}, the {@code VAPI_} code; all little-endian). The header has
 * {@code AT8X}, the density at 18 and the offset of the first track record at 28. A track record has
 * its size at 0, its type at 4 (0 is sector data), the track number at 8, the sector count at 10 and
 * the offset of its first chunk at 20. Chunks have a size, a type byte and three more bytes. Chunk
 * type 1 lists the sectors, 8 bytes each: number from 1, status, position on the track and where the
 * data is, counted from the start of the track record. A status of 0 is a good sector.
 * <p>
 * Only single density is read: 40 tracks of 18 sectors with 128 bytes.
 */
final class AtxImage {

	static final int SECTORS = 720;
	/** Status bits as the drive reports them, after inversion, in its hardware status byte. */
	static final int MISSING = 0x10;
	private static final int PER_TRACK = 18;
	private static final int SIZE = 128;
	private static final int HEADER_SIZE = 48;
	private static final int TRACK_HEADER_SIZE = 32;
	private static final int SECTOR_LIST = 1;
	private static final int WEAK_BITS = 0x10;

	/**
	 * One sector as the disk has it.
	 *
	 * @param status 0 when good, otherwise the error bits; a bad sector still has data
	 * @param data its 128 bytes, or null when the disk has none
	 */
	@SuppressWarnings("ArrayRecordComponent") // never compared
	record Copy(int status, byte[] data) {
	}

	private final List<List<Copy>> sectors = new ArrayList<>();
	private final List<String> problems = new ArrayList<>();

	private AtxImage(byte[] b) {
		for (int i = 0; i < SECTORS; i++) {
			sectors.add(new ArrayList<>());
		}
		TreeSet<Integer> weak = new TreeSet<>();
		long at = u32(b, 28);
		while (at + TRACK_HEADER_SIZE <= b.length) {
			long size = u32(b, (int) at);
			if (size < TRACK_HEADER_SIZE) {
				break;
			}
			if (at + size > b.length) {
				problems.add("the image ends inside track " + u8(b, (int) at + 8));
			}
			if (u16(b, (int) at + 4) == 0) {
				readTrack(b, (int) at, (int) Math.min(b.length, at + size), weak);
			}
			at += size;
		}
		report(weak);
	}

	/** True when {@code b} is an {@code .atx} this class can read. */
	static boolean matches(byte[] b) {
		return b.length >= HEADER_SIZE && b[0] == 'A' && b[1] == 'T' && b[2] == '8' && b[3] == 'X' &&
			b[18] == 0;
	}

	/** Reads an image that {@link #matches}. */
	static AtxImage of(byte[] b) {
		return new AtxImage(b);
	}

	private void readTrack(byte[] b, int track, int end, TreeSet<Integer> weak) {
		int number = u8(b, track + 8);
		if (number >= SECTORS / PER_TRACK) {
			problems.add("track " + number + " is past the end of the disk; not read");
			return;
		}
		List<Integer> listed = new ArrayList<>();
		long chunk = track + u32(b, track + 20);
		while (chunk + 8 <= end) {
			long size = u32(b, (int) chunk);
			if (size < 8) {
				break;
			}
			int type = u8(b, (int) chunk + 4);
			if (type == SECTOR_LIST) {
				int count = u16(b, track + 10);
				for (int i = 0; i < count && chunk + 16 + 8L * i <= Math.min(end, chunk + size); i++) {
					listed.add(readSector(b, track, end, number, (int) chunk + 8 + 8 * i));
				}
			}
			else if (type == WEAK_BITS && u8(b, (int) chunk + 5) < listed.size()) {
				weak.add(listed.get(u8(b, (int) chunk + 5)));
			}
			chunk += size;
		}
	}

	/** Reads one entry of a sector list and returns the sector's number on the disk. */
	private int readSector(byte[] b, int track, int end, int trackNumber, int entry) {
		int onTrack = u8(b, entry);
		int number = trackNumber * PER_TRACK + onTrack;
		if (onTrack < 1 || onTrack > PER_TRACK) {
			problems.add("track " + trackNumber + " has a sector numbered " + onTrack +
				", which a drive never asks for");
			return number;
		}
		int status = u8(b, entry + 1);
		long data = track + u32(b, entry + 4);
		boolean has = (status & MISSING) == 0;
		if (has && data + SIZE > end) {
			problems.add("the data of sector " + number + " is not in the file");
			has = false;
		}
		sectors.get(number - 1).add(new Copy(has ? status : status | MISSING,
			has ? Arrays.copyOfRange(b, (int) data, (int) data + SIZE) : null));
		return number;
	}

	/** One line for each kind of sector that a plain image could not hold. */
	private void report(TreeSet<Integer> weak) {
		TreeSet<Integer> bad = new TreeSet<>();
		TreeSet<Integer> repeated = new TreeSet<>();
		int missing = 0;
		for (int n = 1; n <= SECTORS; n++) {
			List<Copy> copies = sectors.get(n - 1);
			missing += copies.stream().allMatch(c -> c.data == null) ? 1 : 0;
			if (copies.size() > 1) {
				repeated.add(n);
			}
			if (copies.stream().anyMatch(c -> c.data != null && c.status != 0)) {
				bad.add(n);
			}
		}
		note(bad, "read with an error (a bad checksum, usually on purpose)");
		note(repeated, "on the disk more than once; files are read from the first good copy");
		note(weak, "with bits that read differently each time; one reading is used");
		if (missing > 0) {
			problems.add(String.format(Locale.ROOT, "%d of %d sectors are not on the disk", missing,
				SECTORS));
		}
	}

	private void note(TreeSet<Integer> numbers, String what) {
		if (!numbers.isEmpty()) {
			problems.add("sector(s) " + numbers.toString().replaceAll("[\\[\\]]", "") + ": " + what);
		}
	}

	/** What a plain image of this disk could not hold, and any damage to the file. */
	List<String> problems() {
		return problems;
	}

	/** The bytes to use for sector {@code n}: the first good copy, else the first with data, else null. */
	byte[] best(int n) {
		byte[] found = null;
		for (Copy c : copies(n)) {
			if (c.data != null && c.status == 0) {
				return c.data.clone();
			}
			found = found == null ? c.data : found;
		}
		return found == null ? null : found.clone();
	}

	/**
	 * What a drive returns for sector {@code n}. With several copies it is the next one to pass under
	 * the head; without timing, they take turns.
	 *
	 * @param turn how often this sector was read before
	 */
	Copy read(int n, int turn) {
		List<Copy> copies = copies(n);
		return copies.isEmpty() ? new Copy(MISSING, null) : copies.get(turn % copies.size());
	}

	private List<Copy> copies(int n) {
		return n < 1 || n > SECTORS ? List.of() : sectors.get(n - 1);
	}

	private static int u8(byte[] b, int at) {
		return b[at] & 0xff;
	}

	private static int u16(byte[] b, int at) {
		return u8(b, at) | u8(b, at + 1) << 8;
	}

	private static long u32(byte[] b, int at) {
		return u16(b, at) | (long) u16(b, at + 2) << 16;
	}
}
