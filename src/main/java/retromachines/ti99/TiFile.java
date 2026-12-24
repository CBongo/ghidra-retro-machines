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

import java.util.Arrays;
import java.util.Locale;

/**
 * A file of the TI file system, taken out of the container that carries its type (bead grm-1.12.8).
 * Pure logic.
 * <p>
 * Two containers are in use, each a 128-byte header before the file's 256-byte sectors. TIFILES starts
 * with a byte 7 and that word. The other is that of the v9t9 emulator: the file's descriptor sector as the disk has it,
 * cut to 128 bytes, so it starts with the name. Without either the type is not known.
 *
 * @param name the name in the header, or null
 * @param container what the type was read from
 * @param flags the type: {@link #PROGRAM} and the other bits, or -1 when it is not known
 * @param recordLength bytes in a record, 0 for a PROGRAM file
 * @param offset where the data starts in the file that was read
 * @param data the data, for a PROGRAM file without the unused end of its last sector
 * @param problem why the file cannot be used, or null
 */
@SuppressWarnings("ArrayRecordComponent") // never compared; the file's own bytes
record TiFile(String name, String container, int flags, int recordLength, int offset, byte[] data,
		String problem) {

	static final int PROGRAM = 0x01;
	static final int INTERNAL = 0x02;
	static final int VARIABLE = 0x80;
	/** The bits that a real file can have: those, write protection, and two that later systems use. */
	private static final int KNOWN = PROGRAM | INTERNAL | VARIABLE | 0x08 | 0x10 | 0x20;
	static final int HEADER = 128;
	static final int SECTOR = 256;
	private static final int NAME = 10;

	static TiFile parse(byte[] file) {
		if (file.length >= HEADER && file[0] == 7 && ascii(file, 1, 7).equals("TIFILES")) {
			String name = ascii(file, 16, NAME);
			return contained(file, isName(name) ? name.trim() : null, "TIFILES", word(file, 8),
				file[10] & 0xFF, file[12] & 0xFF, file[13] & 0xFF);
		}
		if (file.length > HEADER && isDescriptor(file)) {
			return contained(file, ascii(file, 0, NAME).trim(), "v9t9", word(file, 14), file[12] & 0xFF,
				file[16] & 0xFF, file[17] & 0xFF);
		}
		return new TiFile(null, "raw", -1, 0, 0, file, null);
	}

	/** The v9t9 header has no mark, so everything in it must fit. */
	private static boolean isDescriptor(byte[] file) {
		int sectors = word(file, 14);
		int flags = file[12] & 0xFF;
		return isName(ascii(file, 0, NAME)) && word(file, 10) == 0 && (flags & ~KNOWN) == 0 &&
			sectors > 0 && file.length > HEADER + (sectors - 1) * SECTOR &&
			file.length <= HEADER + sectors * SECTOR && ((flags & PROGRAM) != 0) == (file[17] == 0);
	}

	private static TiFile contained(byte[] file, String name, String container, int sectors, int flags,
			int end, int recordLength) {
		int size = sectors * SECTOR;
		if ((flags & PROGRAM) != 0 && end != 0 && sectors > 0) {
			size -= SECTOR - end;
		}
		int there = file.length - HEADER;
		// Some programs leave out the unused end of the last sector.
		String problem = there >= size || (there > (sectors - 1) * SECTOR && (flags & PROGRAM) == 0) ? null
				: String.format(Locale.ROOT, "the %s header says %d bytes, and there are %d", container, size,
					there);
		return new TiFile(name, container, flags, recordLength, HEADER,
			Arrays.copyOfRange(file, HEADER, HEADER + Math.min(size, there)), problem);
	}

	boolean isProgram() {
		return flags >= 0 && (flags & PROGRAM) != 0;
	}

	/** Whether the type is that of object code: DISPLAY, FIXED 80. */
	boolean isFixed80() {
		return flags >= 0 && (flags & (PROGRAM | INTERNAL | VARIABLE)) == 0 && recordLength == 80;
	}

	/** The type as TI BASIC writes it. */
	String type() {
		if (flags < 0) {
			return "type not known";
		}
		return isProgram() ? "PROGRAM"
				: ((flags & INTERNAL) != 0 ? "INT" : "DIS") + ((flags & VARIABLE) != 0 ? "/VAR " : "/FIX ") +
					recordLength;
	}

	private static boolean isName(String s) {
		return s.charAt(0) != ' ' && s.chars().allMatch(c -> c >= ' ' && c < 0x7F && c != '.') &&
			!s.trim().contains(" ");
	}

	static String ascii(byte[] b, int at, int length) {
		StringBuilder s = new StringBuilder();
		for (int i = at; i < at + length; i++) {
			s.append((char) (b[i] & 0xFF));
		}
		return s.toString();
	}

	static int word(byte[] b, int at) {
		return (b[at] & 0xFF) << 8 | (b[at + 1] & 0xFF);
	}
}
