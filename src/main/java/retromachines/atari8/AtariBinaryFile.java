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
import java.util.List;
import java.util.Locale;

/**
 * An Atari DOS binary load file ({@code .xex}, {@code .com}, {@code .exe}) split into its segments
 * (bead grm-1.11.3). Pure logic, no Ghidra types.
 * <p>
 * The file starts with the marker {@code $FFFF}. Each segment is a start address, an inclusive end
 * address, both little-endian, and the data; the marker may repeat before any later segment. This
 * is what the atari800 emulator's {@code binload.c} reads. That emulator runs whatever arrived
 * before a file breaks off; this parser instead reports a broken file in {@link #problem}, so an
 * import never presents half a program as a whole one.
 *
 * @param segments the segments in file order, up to the first broken one
 * @param problem why the file is malformed, or null when it is sound
 * @param ignored what follows the last segment and was skipped, or null for nothing
 */
record AtariBinaryFile(List<Segment> segments, String problem, String ignored) {

	/** The marker that opens the file and may precede any segment. */
	static final int MARKER = 0xFFFF;

	/**
	 * One segment.
	 *
	 * @param number 1 for the first in the file
	 * @param start the first address loaded
	 * @param end the last address loaded, inclusive
	 * @param offset where its data starts in the file
	 */
	record Segment(int number, int start, int end, int offset) {
		int length() {
			return end - start + 1;
		}

		boolean contains(int address) {
			return address >= start && address <= end;
		}

		/** The file offset of the byte loaded at {@code address}. */
		int offsetOf(int address) {
			return offset + address - start;
		}

		@Override
		public String toString() {
			return String.format(Locale.ROOT, "segment %d ($%04X-$%04X)", number, start, end);
		}
	}

	/** True when {@code b} opens with the marker. */
	static boolean hasMarker(byte[] b) {
		return b.length >= 2 && word(b, 0) == MARKER;
	}

	/** Splits {@code b}. Never throws: anything wrong is in {@link #problem}. */
	static AtariBinaryFile parse(byte[] b) {
		List<Segment> segments = new ArrayList<>();
		if (!hasMarker(b)) {
			return new AtariBinaryFile(segments, "no $FFFF marker at the start of the file", null);
		}
		int at = 0;
		String ignored = null;
		while (at < b.length) {
			// Disk copies leave padding or a stray byte after the last segment. No segment can be
			// hiding in it: a header alone is four bytes, and one of all zeros loads one byte at
			// $0000, a cell of the OS that no program loads.
			if (!segments.isEmpty() && (b.length - at < 4 || allZero(b, at))) {
				ignored = String.format(Locale.ROOT, "%d byte(s) after the last segment, at file offset $%X",
					b.length - at, at);
				break;
			}
			int header = at;
			if (word(b, at) == MARKER) {
				at += 2;
			}
			String where = String.format(Locale.ROOT, "segment %d (file offset $%X)", segments.size() + 1,
				header);
			if (at + 4 > b.length) {
				return broken(segments, where + ": the file ends inside its header");
			}
			int start = word(b, at);
			int end = word(b, at + 2);
			at += 4;
			if (start == MARKER) {
				return broken(segments, where + ": no start address after the $FFFF marker");
			}
			if (end < start) {
				return broken(segments, String.format(Locale.ROOT, "%s: its end $%04X is below its start $%04X", where,
					end, start));
			}
			int length = end - start + 1;
			if (length > b.length - at) {
				return broken(segments, String.format(Locale.ROOT,
					"%s: $%04X-$%04X needs %d bytes but only %d are left in the file", where, start,
					end, length, b.length - at));
			}
			segments.add(new Segment(segments.size() + 1, start, end, at));
			at += length;
		}
		return new AtariBinaryFile(List.copyOf(segments), null, ignored);
	}

	private static AtariBinaryFile broken(List<Segment> segments, String problem) {
		return new AtariBinaryFile(List.copyOf(segments), problem, null);
	}

	private static boolean allZero(byte[] b, int from) {
		for (int i = from; i < b.length; i++) {
			if (b[i] != 0) {
				return false;
			}
		}
		return true;
	}

	private static int word(byte[] b, int at) {
		return at + 1 < b.length ? (b[at] & 0xFF) | (b[at + 1] & 0xFF) << 8 : -1;
	}
}
