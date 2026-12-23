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

import java.io.IOException;

/**
 * An Atari OS ROM image the user has, for {@link AtariBootRun} (bead grm-1.11.31). Some programs look
 * at the OS before they go on: both Archon disks refuse to load when it is not Atari's. Pure logic.
 * <p>
 * The 400/800 has 10K at $D800, the XL/XE 16K at $C000, of which $D000-$D7FF is hidden behind the
 * hardware. The tables the OS copies to RAM are at another place in each revision, so they are looked
 * for: the page 2 vectors by the addresses of SYSVBV and XITVBV in them, the device table by its names.
 */
final class AtariOsRom {

	/** Size of a 400/800 OS ROM. */
	static final int OLD_SIZE = 0x2800;
	private static final int XL_SIZE = 0x4000;

	/** The initial vectors at $0200, up to and with VVBLKD. */
	static final int VECTORS_LENGTH = 0x26;
	/** Five devices of a letter and an address. */
	static final int HANDLERS_LENGTH = 15;

	private static final int FIRST_ENTRY = 0xE450;
	private static final int LAST_ENTRY = 0xE47D;
	private static final int SYSVBV = 0xE45F;
	private static final int XITVBV = 0xE462;
	private static final int JMP = 0x4C;
	private static final String DEVICES = "PCESK";

	private final byte[] bytes;
	private final int base;
	private final int vectors;
	private final int handlers;

	/**
	 * Takes an image.
	 *
	 * @param bytes the whole file
	 * @throws IOException when it is not an Atari OS ROM; the message says why
	 */
	AtariOsRom(byte[] bytes) throws IOException {
		if (bytes.length != OLD_SIZE && bytes.length != XL_SIZE) {
			throw new IOException("the OS ROM must be 10240 bytes (400/800) or 16384 (XL/XE), not " +
				bytes.length);
		}
		this.bytes = bytes.clone();
		this.base = 0x10000 - bytes.length;
		this.vectors = findVectors();
		this.handlers = findHandlers();
		if (at(SYSVBV) != JMP || at(XITVBV) != JMP || vectors < 0 || handlers < 0) {
			throw new IOException("the OS ROM image is not an Atari OS: its tables were not found");
		}
	}

	private int findVectors() {
		for (int a = base; a + VECTORS_LENGTH <= 0x10000; a++) {
			if (word(a + 0x22) == word(SYSVBV + 1) && word(a + 0x24) == word(XITVBV + 1)) {
				return a;
			}
		}
		return -1;
	}

	private int findHandlers() {
		for (int a = base; a + HANDLERS_LENGTH <= 0x10000; a++) {
			int n = 0;
			while (n < DEVICES.length() && at(a + 3 * n) == DEVICES.charAt(n)) {
				n++;
			}
			if (n == DEVICES.length()) {
				return a;
			}
		}
		return -1;
	}

	/** Whether this is the 10K ROM of a 400/800. */
	boolean isOld() {
		return bytes.length == OLD_SIZE;
	}

	/** Where the image starts. */
	int base() {
		return base;
	}

	/** Where the initial vectors of page 2 are. */
	int vectors() {
		return vectors;
	}

	/** Where the initial device table is. */
	int handlers() {
		return handlers;
	}

	/** The byte at a CPU address from {@link #base} on. */
	int at(int address) {
		return bytes[address - base] & 0xFF;
	}

	int word(int address) {
		return at(address) | at(address + 1) << 8;
	}

	/** Whether the OS itself puts {@code value} in the page 2 vector at {@code vector}. */
	boolean isDefault(int vector, int value) {
		return word(vectors + vector - 0x0200) == value;
	}

	/** The jump table entry that leads to {@code address}, or {@code address} itself. */
	int entry(int address) {
		for (int e = FIRST_ENTRY; e <= LAST_ENTRY; e += 3) {
			if (at(e) == JMP && word(e + 1) == address) {
				return e;
			}
		}
		return address;
	}
}
