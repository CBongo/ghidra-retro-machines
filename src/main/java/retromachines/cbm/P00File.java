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
package retromachines.cbm;

import java.nio.charset.StandardCharsets;

/**
 * The PC64 {@code .P00} container (bead grm-z4va): {@code C64File\0}, the original file name
 * (16 bytes, zero padded), a REL record size byte (0 for a PRG), one more zero byte, then the PRG
 * (2-byte load address and payload). Pure logic; imports nothing from {@code ghidra.*}. Detected
 * by the magic, not by file name, because the real-ROM tier imports container members as
 * {@code <row id>.prg}.
 */
public final class P00File {

	/** Header length: magic 8, name 16, REL record size 1, spare 1. */
	public static final int HEADER_LENGTH = 26;
	private static final byte[] MAGIC = "C64File\0".getBytes(StandardCharsets.ISO_8859_1);

	private P00File() {
	}

	/**
	 * A parsed header: {@code name} is the original file name, or null with {@code problem} set
	 * when the container is unusable.
	 */
	public record Header(String name, String problem) {
	}

	/** True when {@code head} (at least the first 8 bytes of a file) starts with the magic. */
	public static boolean hasMagic(byte[] head) {
		if (head == null || head.length < MAGIC.length) {
			return false;
		}
		for (int i = 0; i < MAGIC.length; i++) {
			if (head[i] != MAGIC[i]) {
				return false;
			}
		}
		return true;
	}

	/**
	 * Parses the header of a file already known to {@link #hasMagic}. {@code header} holds the
	 * first {@link #HEADER_LENGTH} bytes (or fewer for a truncated file); {@code length} is the
	 * whole file's length. Rejects a REL file and a file with no room for a load address.
	 */
	public static Header parse(byte[] header, long length) {
		if (length < HEADER_LENGTH + 2 || header.length < HEADER_LENGTH) {
			return new Header(null, "P00 file is too short (" + length + " bytes; the 26-byte " +
				"header and a 2-byte PRG load address need 28)");
		}
		if (header[24] != 0) {
			return new Header(null, "P00 file is a REL file (record size " + (header[24] & 0xff) +
				"); only PRG programs are supported");
		}
		int end = 8;
		while (end < 24 && header[end] != 0) {
			end++;
		}
		return new Header(new String(header, 8, end - 8, StandardCharsets.ISO_8859_1), null);
	}

	/** Wraps {@code prg} as a P00 named {@code name} (at most 16 characters are kept). */
	public static byte[] wrap(String name, byte[] prg) {
		byte[] out = new byte[HEADER_LENGTH + prg.length];
		System.arraycopy(MAGIC, 0, out, 0, MAGIC.length);
		byte[] n = name.getBytes(StandardCharsets.ISO_8859_1);
		System.arraycopy(n, 0, out, 8, Math.min(n.length, 16));
		System.arraycopy(prg, 0, out, HEADER_LENGTH, prg.length);
		return out;
	}
}
