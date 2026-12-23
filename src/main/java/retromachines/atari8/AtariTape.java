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
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;

/**
 * An Atari cassette in a {@code .cas} image (bead grm-1.11.16). Pure logic, no Ghidra types.
 * <p>
 * <b>Layout.</b> Chunks, each a four-letter type, a length and a type-specific word (both
 * little-endian), then the data. {@code FUJI} comes first and describes the image, {@code baud} sets the
 * speed, and {@code data} is one record, whose word is the silence before it in milliseconds.
 * <p>
 * <b>Records</b> of the OS's {@code C:} device are 132 bytes: two bytes {@code $55} to measure the
 * speed, a control byte, 128 bytes of data and a checksum. The control byte is {@code $FC} for a full
 * record, {@code $FA} for a partly filled one with the count in its last data byte, and {@code $FE} for
 * the end of a file. Anything else, such as the fast loaders of protected tapes, is left out and noted.
 *
 * @param records the standard records in tape order
 * @param problems notes on what was left out
 */
record AtariTape(List<Block> records, List<String> problems) {

	static final int RECORD = 128;

	private static final int CHUNK_HEADER = 8;
	private static final int STORED = RECORD + 4;
	private static final int PARTIAL = 0xFA;
	private static final int FULL = 0xFC;
	private static final int END = 0xFE;
	/**
	 * Silence of at least this many milliseconds is the leader before a file. The OS writes about 20
	 * seconds and waits about 10 when it opens a file to read; inside a file it is at most 3.
	 */
	private static final int LEADER = 5000;

	/** One record: the silence before it, its control byte and all 128 data bytes. */
	@SuppressWarnings("ArrayRecordComponent") // never compared
	record Block(int gap, int control, byte[] data) {
		/** How many of the data bytes belong to the file. */
		int length() {
			return control == END ? 0
					: control == PARTIAL ? Math.min(data[RECORD - 1] & 0xFF, RECORD - 1) : RECORD;
		}

		boolean isEnd() {
			return control == END;
		}

		boolean leader() {
			return gap >= LEADER;
		}
	}

	/** True when {@code b} starts as a {@code .cas} image does. */
	static boolean matches(byte[] b) {
		return b.length >= CHUNK_HEADER && type(b, 0).equals("FUJI");
	}

	/** Reads an image, or returns null when {@code b} is not one. Never throws. */
	static AtariTape of(byte[] b) {
		if (!matches(b)) {
			return null;
		}
		List<Block> records = new ArrayList<>();
		List<String> problems = new ArrayList<>();
		int other = 0;
		int at = 0;
		while (at + CHUNK_HEADER <= b.length) {
			String type = type(b, at);
			int length = word(b, at + 4);
			int data = at + CHUNK_HEADER;
			if (data + length > b.length) {
				problems.add(String.format(Locale.ROOT, "the image ends inside the chunk at $%X", at));
				break;
			}
			if (type.equals("data") && isRecord(b, data, length)) {
				if (checksum(b, data) != (b[data + STORED - 1] & 0xFF)) {
					problems.add("wrong checksum in record " + (records.size() + 1));
				}
				records.add(new Block(word(b, at + 6), b[data + 2] & 0xFF,
					Arrays.copyOfRange(b, data + 3, data + 3 + RECORD)));
			}
			else if (!type.equals("FUJI") && !type.equals("baud")) {
				other++;
			}
			at = data + length;
		}
		if (other > 0) {
			problems.add(other + " part(s) of the tape are not standard records and were left out");
		}
		return new AtariTape(List.copyOf(records), List.copyOf(problems));
	}

	private static boolean isRecord(byte[] b, int at, int length) {
		int control = length == STORED ? b[at + 2] & 0xFF : 0;
		return (control == FULL || control == PARTIAL || control == END) && b[at] == 0x55 &&
			b[at + 1] == 0x55;
	}

	/** The sum of all bytes before it, each carry added back in. */
	private static int checksum(byte[] b, int at) {
		int sum = 0;
		for (int i = 0; i < STORED - 1; i++) {
			sum += b[at + i] & 0xFF;
			sum = (sum & 0xFF) + (sum >> 8);
		}
		return sum;
	}

	/**
	 * What the OS loads when the machine is started with START held down, or null when the tape does
	 * not begin with a boot file. The header is that of boot sectors ({@link AtariBootSectors}); the OS
	 * takes whole records and does not look at their control bytes.
	 */
	byte[] boot() {
		AtariBootSectors header =
			records.isEmpty() ? null : AtariBootSectors.header(records.get(0).data());
		if (header == null || header.length() / RECORD > firstFile()) {
			return null;
		}
		ByteArrayOutputStream out = new ByteArrayOutputStream();
		for (Block r : records.subList(0, header.length() / RECORD)) {
			out.write(r.data(), 0, RECORD);
		}
		return out.toByteArray();
	}

	/** The number of records before the first end of file. */
	private int firstFile() {
		int n = 0;
		while (n < records.size() && !records.get(n).isEnd()) {
			n++;
		}
		return n;
	}

	/** The contents of each file on the tape. */
	List<byte[]> files() {
		List<byte[]> files = new ArrayList<>();
		ByteArrayOutputStream file = new ByteArrayOutputStream();
		for (Block r : records) {
			if (r.leader() || r.isEnd()) {
				if (file.size() > 0) {
					files.add(file.toByteArray());
				}
				file.reset();
			}
			file.write(r.data(), 0, r.length());
		}
		if (file.size() > 0) {
			files.add(file.toByteArray());
		}
		return files;
	}

	private static String type(byte[] b, int at) {
		return new String(b, at, 4, StandardCharsets.ISO_8859_1);
	}

	private static int word(byte[] b, int at) {
		return (b[at] & 0xFF) | (b[at + 1] & 0xFF) << 8;
	}
}
