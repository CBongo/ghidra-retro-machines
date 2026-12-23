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

/**
 * The sectors the Atari OS loads when it boots a disk (bead grm-1.11.5): the counterpart of the
 * Apple's {@code AppleBootImage}. Pure logic, no Ghidra types.
 * <p>
 * They describe themselves (Operating System Reference Notes, section 10): byte 0 is flags, byte 1
 * the number of 128-byte sectors to load from sector 1 on (0 means 256), bytes 2-3 the load address
 * and bytes 4-5 the initialization address. With all of them in memory, header included, the OS
 * calls load address + 6, where a multistage boot goes on loading. If that returns with carry clear
 * it calls the initialization address, as it does again on every SYSTEM RESET, and then jumps
 * through DOSVEC.
 * <p>
 * Later stages are the program's own code; {@link AtariBootRun} runs it to find them.
 *
 * @param load where the first sector goes
 * @param init the initialization address
 * @param length the number of bytes loaded
 */
record AtariBootSectors(int load, int init, int length) {

	/**
	 * Name of the file-system member that holds them. Atari DOS names have at most 8 + 3 characters,
	 * so no file on the disk can have it.
	 */
	static final String MEMBER_NAME = "BOOTSECTORS.boot";
	/** What a file must be called for the loader to read it as boot sectors. */
	static final String EXTENSION = ".boot";

	private static final int SECTOR = 128;
	private static final int HEADER = 6;
	/** Below are the OS's own variables and stack; from $C000 on the OS ROM is in place. */
	private static final int LOWEST = 0x0200;
	private static final int HIGHEST = 0xBFFF;

	/** Where the OS goes when the sectors are in. */
	int entry() {
		return load + HEADER;
	}

	/**
	 * Reads the header.
	 *
	 * @param b the sectors, or at least the first one
	 * @return null when these cannot be boot sectors: the load range is not free RAM, or there is
	 *         nothing to run at load address + 6
	 */
	static AtariBootSectors header(byte[] b) {
		if (b.length < SECTOR) {
			return null;
		}
		int count = b[1] & 0xFF;
		AtariBootSectors boot = new AtariBootSectors(word(b, 2), word(b, 4),
			(count == 0 ? 256 : count) * SECTOR);
		boolean fits = boot.load >= LOWEST && boot.load + boot.length - 1 <= HIGHEST;
		return fits && b[HEADER] != 0 ? boot : null;
	}

	/** The header of a whole boot member, or null when {@code b} is not exactly one. */
	static AtariBootSectors parse(byte[] b) {
		AtariBootSectors boot = header(b);
		return boot != null && boot.length == b.length ? boot : null;
	}

	/**
	 * The bytes the OS loads from a disk, or null when it cannot boot. The OS asks for 128 bytes per
	 * sector, so on a double-density disk only the three short sectors can be read this way.
	 */
	static byte[] recover(AtrImage disk) {
		byte[] first = disk.sector(1);
		AtariBootSectors boot = first == null ? null : header(first);
		if (boot == null) {
			return null;
		}
		ByteArrayOutputStream out = new ByteArrayOutputStream();
		for (int n = 1; n <= boot.length / SECTOR; n++) {
			byte[] sector = disk.sector(n);
			if (sector == null || sector.length != SECTOR) {
				return null;
			}
			out.write(sector, 0, SECTOR);
		}
		return out.toByteArray();
	}

	private static int word(byte[] b, int at) {
		return (b[at] & 0xFF) | (b[at + 1] & 0xFF) << 8;
	}
}
