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

import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * A constant file control block, or PAB (Editor/Assembler manual 18.2; bead grm-1.12.14). A program copies it to video
 * RAM and calls a device with it. In 1293 programs of a collection, tools/recon/ti99/pabs.py finds some 390.
 *
 * @param operation 0 to 9: open, close, read, write, rewind, load, save, delete, scratch a record, status
 * @param flags the kind of file, for an open
 * @param buffer address in video RAM
 * @param record the record number, or for load and save the number of bytes
 * @param name the device, and the file on it
 */
record TiPab(int operation, int flags, int buffer, int recordLength, int count, int record, String name) {
	/** The bytes before the name. */
	static final int HEADER = 10;
	private static final int LONGEST_NAME = 40;
	private static final int LOAD = 5;
	private static final int SAVE = 6;
	/** How TI BASIC shows characters: >60 more than ASCII. */
	private static final int BASIC_OFFSET = 0x60;
	private static final int VIDEO_RAM = 0x4000;
	private static final String[] OPERATIONS = { "open", "close", "read", "write", "rewind", "load", "save",
		"delete", "scratch a record", "status" };
	private static final String[] MODES = { "update", "output", "input", "append" };
	private static final Pattern DEVICE =
		Pattern.compile("(?:DSK[1-9]?\\.|WDS\\d|HDX\\d|CS[12]|RS232|PIO|TP\\b|SPEECH|CLOCK).*");

	/** The block whose first byte is {@code bytes[at]}, or null. */
	static TiPab at(byte[] bytes, int at) {
		if (at < 0 || at + HEADER > bytes.length) {
			return null;
		}
		int length = bytes[at + 9] & 0xFF;
		if (length == 0 || length > LONGEST_NAME || at + HEADER + length > bytes.length) {
			return null;
		}
		int operation = bytes[at] & 0xFF;
		int buffer = TiFile.word(bytes, at + 2);
		int offset = bytes[at + 8] & 0xFF;
		if (operation >= OPERATIONS.length || buffer >= VIDEO_RAM || (offset != 0 && offset != BASIC_OFFSET)) {
			return null;
		}
		int any = 0;
		for (int i = 0; i < HEADER - 1; i++) {
			any |= bytes[at + i];
		}
		for (int i = 0; i < length; i++) {
			int c = bytes[at + HEADER + i];
			if (c < ' ' || c > '~') {
				return null;
			}
		}
		String name = new String(bytes, at + HEADER, length, StandardCharsets.US_ASCII);
		Matcher device = DEVICE.matcher(name);
		if (any == 0 || !device.matches()) {
			return null;
		}
		return new TiPab(operation, bytes[at + 1] & 0xFF, buffer, bytes[at + 4] & 0xFF, bytes[at + 5] & 0xFF,
			TiFile.word(bytes, at + 6), name);
	}

	int length() {
		return HEADER + name.length();
	}

	String describe() {
		StringBuilder text = new StringBuilder(OPERATIONS[operation]);
		if (operation == LOAD || operation == SAVE) {
			text.append(String.format(Locale.ROOT, ", %s>%04X bytes", operation == LOAD ? "up to " : "", record));
		}
		else if (operation == 0) {
			text.append(String.format(Locale.ROOT, ", %s/%s %d, %s%s", (flags & 8) != 0 ? "INT" : "DIS",
				(flags & 0x10) != 0 ? "VAR" : "FIX", recordLength, MODES[flags >> 1 & 3],
				(flags & 1) != 0 ? ", relative" : ""));
		}
		return text + String.format(Locale.ROOT, "; buffer >%04X in video RAM", buffer);
	}

	/** A label made of the name. */
	String label() {
		return "PAB_" + name.strip().replaceAll("[^A-Za-z0-9]+", "_");
	}
}
