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

import java.util.Arrays;
import java.util.StringJoiner;

/**
 * What is known of the block a program fills before it calls CIO (an IOCB) or SIO (the DCB), and the
 * comment that says it (bead grm-1.11.8). Command codes: Atari 400/800 Operating System User's Manual
 * CO16555, sections 5 and 9.
 */
final class AtariIoBlock {

	static final int IOCBS = 0x0340;
	static final int DCB = 0x0300;
	static final int IOCB_SIZE = 16;
	static final int DCB_SIZE = 12;

	// Field offsets in an IOCB.
	private static final int ICCOM = 2;
	private static final int ICBA = 4;
	private static final int ICBL = 8;
	private static final int ICAX1 = 10;
	// Field offsets in the DCB.
	private static final int DDEVIC = 0;
	private static final int DUNIT = 1;
	private static final int DCOMND = 2;
	private static final int DBUF = 4;
	private static final int DAUX = 10;

	private static final int OPEN = 3;

	private static final int UNTOUCHED = 0x100;

	private final int[] fields = new int[IOCB_SIZE];
	/** Fields that a loop around the call changes; the value is the one it starts with. */
	private final boolean[] varies = new boolean[IOCB_SIZE];

	AtariIoBlock() {
		clear();
	}

	void clear() {
		Arrays.fill(fields, -1);
		Arrays.fill(varies, false);
	}

	/** Sets every field to a mark that any store replaces. */
	void markUntouched() {
		Arrays.fill(fields, UNTOUCHED);
	}

	/** Marks the fields that {@code round}, which began untouched, has stored to. */
	void varyWhereTouched(AtariIoBlock round) {
		for (int i = 0; i < fields.length; i++) {
			varies[i] |= round.fields[i] != UNTOUCHED;
		}
	}

	/** Records a stored byte, or -1 when its value is not known. */
	void set(int offset, int value) {
		fields[offset] = value;
		varies[offset] = false;
	}

	/** A field that is the same each time the call runs, or -1. */
	private int fixed(int offset) {
		return varies[offset] ? -1 : fields[offset];
	}

	private boolean wordVaries(int offset) {
		return varies[offset] || varies[offset + 1];
	}

	boolean bufferVaries() {
		return wordVaries(ICBA);
	}

	private String bufferText() {
		return String.format(bufferVaries() ? "buffer from $%04X" : "buffer $%04X", buffer());
	}

	private int word(int offset) {
		return fields[offset] < 0 || fields[offset + 1] < 0 ? -1
				: fields[offset + 1] << 8 | fields[offset];
	}

	/** The buffer address, or -1. It is at the same offset in both blocks. */
	int buffer() {
		return word(ICBA);
	}

	/** Whether a CIO command takes a device or file name in its buffer. */
	boolean namesFile() {
		int c = fixed(ICCOM);
		return c == OPEN || (c >= 0x20 && c <= 0x24) || c == 0xFE;
	}

	/** Whether the buffer means anything to the CIO command. */
	boolean usesBuffer() {
		return namesFile() || (fixed(ICCOM) >= 5 && fixed(ICCOM) <= 0x0B);
	}

	/**
	 * The comment for a CIO call, or null when the command is not known. {@code number} is the IOCB
	 * number or -1, {@code name} the file name or null.
	 */
	String describeCio(int number, String name) {
		int command = fixed(ICCOM);
		if (command < 0) {
			return null;
		}
		StringJoiner s = new StringJoiner(", ",
			"CIO " + cioCommand(command) + (number < 0 ? "" : " #" + number) + ": ", "");
		s.setEmptyValue("CIO " + cioCommand(command) + (number < 0 ? "" : " #" + number));
		if (name != null) {
			s.add("\"" + name + "\"");
		}
		else if (usesBuffer() && buffer() >= 0) {
			s.add(bufferText());
		}
		if (command == OPEN && fixed(ICAX1) >= 0) {
			s.add(switch (fixed(ICAX1)) {
				case 4 -> "read";
				case 6 -> "read directory";
				case 8 -> "write";
				case 9 -> "append";
				case 12 -> "read and write";
				default -> String.format("mode $%02X", fixed(ICAX1));
			});
		}
		if (command >= 5 && command <= 0x0B && word(ICBL) >= 0 && !wordVaries(ICBL)) {
			s.add(word(ICBL) == 0 && (command & 2) != 0 ? "one byte in A" : word(ICBL) + " bytes");
		}
		return s.toString();
	}

	private static String cioCommand(int command) {
		return switch (command) {
			case OPEN -> "OPEN";
			case 0x05 -> "GET RECORD";
			case 0x07 -> "GET CHARACTERS";
			case 0x09 -> "PUT RECORD";
			case 0x0B -> "PUT CHARACTERS";
			case 0x0C -> "CLOSE";
			case 0x0D -> "GET STATUS";
			case 0x11 -> "DRAW LINE";
			case 0x12 -> "FILL";
			case 0x20 -> "RENAME";
			case 0x21 -> "DELETE";
			case 0x23 -> "LOCK";
			case 0x24 -> "UNLOCK";
			case 0x25 -> "POINT";
			case 0x26 -> "NOTE";
			case 0xFE -> "FORMAT";
			default -> String.format("command $%02X", command);
		};
	}

	/**
	 * The comment for an SIO call, or null when the command is not known. {@code disk} is true for a
	 * call through DSKINV, which fills in the device itself.
	 */
	String describeSio(boolean disk) {
		int command = fixed(DCOMND);
		if (command < 0) {
			return null;
		}
		boolean isDisk = disk || fixed(DDEVIC) == 0x31;
		StringBuilder s = new StringBuilder(isDisk ? "Disk" : fixed(DDEVIC) < 0 ? "SIO"
				: String.format("SIO device $%02X", fixed(DDEVIC)));
		if (fixed(DUNIT) >= 0) {
			s.append(isDisk ? " D" : " unit ").append(fixed(DUNIT)).append(isDisk ? ":" : "");
		}
		boolean sector = isDisk && (command == 0x52 || command == 0x57 || command == 0x50);
		s.append(' ').append(isDisk ? diskCommand(command) : String.format("command $%02X", command));
		if (sector && word(DAUX) >= 0) {
			s.append(wordVaries(DAUX) ? " sectors from " : " sector ").append(word(DAUX));
		}
		if (word(DBUF) >= 0) {
			s.append(", ").append(bufferText());
		}
		return s.toString();
	}

	private static String diskCommand(int command) {
		return switch (command) {
			case 0x52 -> "read";
			case 0x57 -> "write and verify";
			case 0x50 -> "write";
			case 0x53 -> "status";
			case 0x21 -> "format";
			case 0x22 -> "format medium density";
			default -> String.format("command $%02X", command);
		};
	}
}
