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
 * An Atari cartridge image: 8K at $A000 or 16K at $8000 (bead grm-1.11.11), either raw or in the
 * {@code .car} container, or 128K with bank switching (bead grm-1.11.22), in the container only. Pure
 * logic, no Ghidra types.
 * <p>
 * <b>Container</b> (atari800's {@code DOC/cart.txt}): {@code CART}, then the type and the sum of the
 * ROM bytes as big-endian words, four unused bytes and the ROM. Types 1 and 2 are the standard
 * ones. Type 14 has sixteen 8K banks: the last always at $A000, and at $8000 the one that a store to
 * $D500-$D5FF names, bank 0 at first. Every other type switches banks another way, has an unusual
 * address or is for the 5200, and is reported in {@link #problem} rather than guessed at.
 * <p>
 * <b>Header</b> (Operating System Reference Notes, section 10), in the last six bytes of each 8K
 * half: the start address, a zero byte that shows a cartridge is present, option flags and the
 * initialization address. The OS looks for one at $BFFA and one at $9FFA, and calls each
 * initialization routine it finds, so a 16K cartridge can have two. Then it jumps to the start
 * address if flag {@code $04} is set, trying $BFFA first. With flag {@code $80} at $BFFD the
 * cartridge is a diagnostic one: the OS jumps to its initialization address before doing anything
 * else.
 *
 * @param offset where the ROM starts in the file
 * @param length the ROM size
 * @param banks how many 8K banks take turns at $8000, or 0 without bank switching
 * @param headers the headers with a zero presence byte, the one at $BFFA first
 * @param problem why the image cannot be mapped, or null
 * @param note something to log about a usable image, or null
 */
record AtariCartridge(int offset, int length, int banks, List<Header> headers, String problem,
		String note) {

	private static final int CONTAINER = 16;
	/** Half of a 16K cartridge, or one bank. */
	static final int HALF = 0x2000;
	private static final int BANKED_TYPE = 14;
	private static final int BANKS = 16;
	private static final int START_FLAG = 0x04;
	private static final int DIAGNOSTIC_FLAG = 0x80;
	private static final int KNOWN_FLAGS = DIAGNOSTIC_FLAG | START_FLAG | 0x01;

	/** One header. {@code at} is $BFFA or $9FFA. */
	record Header(int at, int start, int flags, int init) {
		boolean starts() {
			return (flags & START_FLAG) != 0;
		}
	}

	/** The first address the cartridge fills. */
	int base() {
		return has8000() ? 0x8000 : 0xA000;
	}

	/** Where in the file the 8K that the CPU sees at $A000 starts. */
	int fixedOffset() {
		return offset + length - HALF;
	}

	/** Whether the $8000-$9FFF half is filled; $A000-$BFFF always is. */
	boolean has8000() {
		return length > HALF;
	}

	/** Whether the OS hands over to the initialization address without starting up. */
	boolean diagnostic() {
		return !headers.isEmpty() && headers.get(0).at() == 0xBFFA &&
			(headers.get(0).flags() & DIAGNOSTIC_FLAG) != 0;
	}

	/** Where the cartridge takes over, or -1 when it does not start itself. */
	int run() {
		if (diagnostic()) {
			return headers.get(0).init();
		}
		return headers.stream().filter(Header::starts).findFirst().map(Header::start).orElse(-1);
	}

	/** Whether a file of this size with these first bytes is worth reading whole. */
	static boolean mayBe(long length, byte[] first) {
		return length == HALF || length == 2 * HALF ||
			(first.length >= 4 && first[0] == 'C' && first[1] == 'A' && first[2] == 'R' && first[3] == 'T');
	}

	/**
	 * Reads an image.
	 *
	 * @param b the whole file
	 * @return null when this is not a cartridge image. A raw one has nothing to name it, so it must
	 *         have a header at $BFFA whose addresses lie inside the cartridge.
	 */
	static AtariCartridge parse(byte[] b) {
		if (b.length > CONTAINER && b[0] == 'C' && b[1] == 'A' && b[2] == 'R' && b[3] == 'T') {
			return contained(b);
		}
		if (b.length != HALF && b.length != 2 * HALF) {
			return null;
		}
		AtariCartridge raw = new AtariCartridge(0, b.length, 0, headers(b, 0, b.length), null, null);
		if (raw.headers.isEmpty() || raw.headers.get(0).at() != 0xBFFA) {
			return null;
		}
		Header h = raw.headers.get(0);
		boolean sound = (h.flags() & ~KNOWN_FLAGS) == 0 && raw.contains(h.init()) &&
			(!h.starts() || raw.contains(h.start()));
		return sound ? raw : null;
	}

	private boolean contains(int address) {
		return address >= base() && address <= 0xBFFF;
	}

	private static AtariCartridge contained(byte[] b) {
		long type = word(b, 4);
		int length = b.length - CONTAINER;
		if (type != 1 && type != 2 && type != BANKED_TYPE) {
			return broken(length, String.format(Locale.ROOT,
				"cartridge type %d (%dK) is not one of the supported types: 1 (8K), 2 (16K) and 14 (128K in " +
					"banks)",
				type, length / 1024));
		}
		int banks = type == BANKED_TYPE ? BANKS : 0;
		int expected = banks > 0 ? banks * HALF : (int) type * HALF;
		if (length != expected) {
			return broken(length, String.format(Locale.ROOT,
				"cartridge type %d needs %d bytes of ROM but the file has %d", type, expected, length));
		}
		long sum = 0;
		for (int i = CONTAINER; i < b.length; i++) {
			sum += b[i] & 0xFF;
		}
		String note = sum == word(b, 8) ? null : String.format(Locale.ROOT,
			"the ROM adds up to $%08X but the file says $%08X: it may be damaged or patched", sum,
			word(b, 8));
		return new AtariCartridge(CONTAINER, length, banks, headers(b, CONTAINER, length), null, note);
	}

	private static AtariCartridge broken(int length, String problem) {
		return new AtariCartridge(CONTAINER, length, 0, List.of(), problem, null);
	}

	private static List<Header> headers(byte[] b, int offset, int length) {
		List<Header> found = new ArrayList<>();
		for (int end = 0xC000; end >= 0xA000; end -= HALF) {
			if (end == 0xA000 && length == HALF) {
				break;
			}
			// The first 8K of the ROM is what $8000 shows at power-up, the last is always at $A000.
			int at = offset + (end == 0xC000 ? length : HALF) - 6;
			if (b[at + 2] == 0) {
				found.add(new Header(end - 6, (b[at] & 0xFF) | (b[at + 1] & 0xFF) << 8,
					b[at + 3] & 0xFF, (b[at + 4] & 0xFF) | (b[at + 5] & 0xFF) << 8));
			}
		}
		return List.copyOf(found);
	}

	private static long word(byte[] b, int at) {
		return (b[at] & 0xFFL) << 24 | (b[at + 1] & 0xFFL) << 16 | (b[at + 2] & 0xFFL) << 8 |
			(b[at + 3] & 0xFFL);
	}
}
