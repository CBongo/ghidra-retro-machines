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

import java.io.ByteArrayOutputStream;

/**
 * Recovers the boot image of an early Electronic Arts C64 disk (bead grm-t3n.6): raw sectors from
 * track 1 sector 0 onward, read by the EA loader straight off the disk (no directory file) and
 * decrypted with a rolling key. Pure logic; imports nothing from {@code ghidra.*}.
 * <p>
 * <b>Why there is no per-game table.</b> Every parameter is stored in, or computable from, the
 * loader file {@code EA2.PRG} that sits on the same disk (a PRG at {@code $C000}, 2562 bytes; the
 * directory name is {@code EA"<$9D>}), which is what lets this work on any disk using the
 * scheme without a curated key list:
 * <ul>
 * <li>{@code $C003/$C004/$C005} are the start page, end page (exclusive) and checksum of the
 * image. The image is {@code end - start} sectors, loaded at {@code start << 8}.</li>
 * <li>The sectors are read in the loader's own order: track 1 sector 0..19, then track 2
 * sector 0..19, and so on (20 per track although the zone has 21; the sector counter rolls at
 * 20).</li>
 * <li>The key's initial state and the address the decryption starts at are set by a short run of
 * the loader's own threaded bytecode at {@code $C47C}, up to its first call of the key step
 * {@code $C4D3} (ops: owner's ldwork.txt; operands are stored XOR {@code $292D} for addresses,
 * XOR {@code $6B} for immediates). {@link #runKeySetup} interprets exactly that straight-line
 * block, so the recipe is read from the loader rather than assumed. On the original loader it
 * computes {@code C6BF = rotsum($C008, $2E6 bytes) + ($C004)} and {@code C6C0 = rotsum($C309,
 * $227 bytes)}, where rotsum is the native {@code ASL; ADC (ptr),Y} loop at {@code $C4EB}, and
 * points the decryption at a fixed {@code $0800}. The loader measures itself AFTER two
 * self-modifications (the copy-protection success path turns the {@code INC} at {@code $C4D3}
 * into {@code DEC}; the sector loader stores {@code $F1} into the {@code $FF} operand at
 * {@code $C4E0}), so those two patches are applied first; a cracked file saved after the loader
 * ran already holds them.</li>
 * <li>The decryption starts at that fixed address, NOT at the image's load page, and runs until
 * the page key {@code (page ^ $7F)} reaches zero at {@code $7F00} (grm-xmd8). ACS loads at
 * {@code $0800}, so the two readings agree there; Mail Order Monsters loads at {@code $3F00},
 * where the key stream has already advanced {@code $6E0} steps, and Racing Destruction Set's
 * image runs to {@code $8C00}, so its pages from {@code $7F00} are stored in the clear.</li>
 * <li>{@code $C293} accepts the image when the plain sum of all decrypted bytes minus
 * {@code $C005} is zero. We apply the same test, so a loader variant with a different key
 * derivation fails loudly (no member) instead of yielding garbage.</li>
 * </ul>
 * A known crack (Racing Destruction Set, 2564 bytes) replaces the two sums with loads of a literal
 * key it appended at {@code $CA00}; the interpreter follows that form like any other.
 * <p>
 * Derived from the owner's disassembly (game-music-extraction c64/acs: ripsectors.pl, ldwork.txt,
 * ea2.txt) and checked byte for byte against ACS1.D64: NEXT at {@code $08C4}, DOCOL at
 * {@code $08E2}, sum {@code $F9} = {@code $C005}. The fixed stream start was found against a VICE
 * run of mailmons.d64 (grm-xmd8): RAM at the loader's jump into the image matches.
 */
public final class EaBootImage {

	/** Host name of the synthetic member's problem notes (the member itself is named by entry). */
	public static final String MEMBER_BASE_NAME = "EA_BOOT_IMAGE";
	/** Member name prefix; the member is {@code EA_BOOT_<XXXX>.prg}, XXXX the entry (grm-z4va). */
	public static final String MEMBER_PREFIX = "EA_BOOT_";
	private static final java.util.regex.Pattern MEMBER_NAME = java.util.regex.Pattern
			.compile("EA_BOOT_([0-9A-F]{4})(?:\\.PRG)?", java.util.regex.Pattern.CASE_INSENSITIVE);
	/** The operand of the loader's {@code JMP} into the image ({@code $C2EF}), pre-decrement. */
	static final int ENTRY_WORD = 0xC2EF;

	static final int LOADER_LENGTH = 2562;
	/** A crack's copy with a 2-byte literal key appended at {@code $CA00} (class comment). */
	static final int CRACKED_LOADER_LENGTH = LOADER_LENGTH + 2;
	static final int LOADER_ADDRESS = 0xC000;
	/** Where the key-setup bytecode starts, and the two native routines it calls. */
	static final int KEY_SETUP = 0xC47C;
	static final int KEY_STEP = 0xC4D3;
	static final int ROT_SUM = 0xC4EB;
	private static final int VM_ADDR_XOR = 0x292D;
	private static final int VM_IMM_XOR = 0x6B;
	private static final int VM_MAX_OPS = 64;
	static final int SECTORS_PER_TRACK_USED = 20;
	/** Key-step wrap value the loader stores at {@code $C4E0} before decrypting. */
	static final int WRAP_KEY = 0xF1;
	private static final int DEC_ABS = 0xCE;
	private static final int INC_ABS = 0xEE;
	private static final int PAGE_XOR = 0x7F;

	private EaBootImage() {
	}

	/**
	 * The entry address a boot member's name carries ({@code EA_BOOT_XXXX[.prg]}, directories and
	 * case ignored), or -1 when {@code name} is not such a name. Mirrors the Apple side's
	 * {@code AppleBootStages.entryOf}.
	 */
	public static int entryOf(String name) {
		if (name == null) {
			return -1;
		}
		String base = name.substring(Math.max(name.lastIndexOf('/'), name.lastIndexOf('\\')) + 1);
		java.util.regex.Matcher m = MEMBER_NAME.matcher(base);
		return m.matches() ? Integer.parseInt(m.group(1), 16) : -1;
	}

	/** The member name (with {@code .prg}) for an entry address. */
	public static String memberName(int entry) {
		return String.format("%s%04X.prg", MEMBER_PREFIX, entry & 0xFFFF);
	}

	/**
	 * Where the loader enters the image: after the checksum passes its bytecode decrements the
	 * operand of the {@code JMP} at {@code $C2EE} first by the end page ({@code $C004}) then by
	 * the checksum ({@code $C005}), 16-bit (grm-z4va). ACS $099F-$26-$F9 = $0880, Mail Order
	 * Monsters $40C3-$49-$97 = $3FE3, Racing Destruction Set $70E2-$8C-$56 = $7000.
	 */
	static int loaderEntry(byte[] loader) {
		int word = (loader[2 + ENTRY_WORD - LOADER_ADDRESS] & 0xff) |
			(loader[2 + ENTRY_WORD - LOADER_ADDRESS + 1] & 0xff) << 8;
		return (word - (loader[2 + 4] & 0xff) - (loader[2 + 5] & 0xff)) & 0xFFFF;
	}

	/** A recovered image: {@code data} is the 2-byte load address followed by the decrypted bytes. */
	public static final class Result {
		private final byte[] prg;
		private final int loadAddress;
		private final int entry;
		private final String note;

		Result(byte[] prg, int loadAddress, int entry, String note) {
			this.prg = prg;
			this.loadAddress = loadAddress;
			this.entry = entry;
			this.note = note;
		}

		/** Where the loader enters the image (the load address when the computed one is outside). */
		public int entry() {
			return entry;
		}

		/** A problem note about the entry (it fell outside the image), or null. */
		public String note() {
			return note;
		}

		/** The synthetic member's name, {@code EA_BOOT_<entry>} without extension. */
		public String memberBaseName() {
			return memberName(entry).substring(0, memberName(entry).length() - 4);
		}

		public byte[] prg() {
			return prg;
		}

		public int loadAddress() {
			return loadAddress;
		}
	}

	/** Either an image or the reason the loader was recognized but no image could be built. */
	public record Outcome(Result result, String problem) {
	}

	/**
	 * Looks for the EA loader among {@code image}'s members; null when the disk has none (the
	 * common case: nothing to report).
	 */
	public static Outcome recover(D64Image image) {
		byte[] loader = null;
		for (D64Image.Member m : image.members()) {
			// Any file kind: a real disk has it as PRG, and the headless fixture stores it as USR
			// so that only the synthetic boot member is imported as a program.
			if (looksLikeLoader(m.data())) {
				loader = m.data();
				break;
			}
		}
		if (loader == null) {
			return null;
		}
		int startPage = loader[2 + 3] & 0xff;
		int endPage = loader[2 + 4] & 0xff;
		int checksum = loader[2 + 5] & 0xff;
		int pages = endPage - startPage;
		// The image may not overlap the loader that reads it (Racing Destruction Set ends at $8C).
		if (pages <= 0 || endPage > LOADER_ADDRESS >> 8) {
			return new Outcome(null, "EA loader header has an implausible page range $" +
				hex2(startPage) + "-$" + hex2(endPage));
		}
		ByteArrayOutputStream raw = new ByteArrayOutputStream();
		int track = 1;
		int sector = 0;
		for (int n = 0; n < pages; n++) {
			byte[] s = image.rawSector(track, sector);
			if (s == null) {
				return new Outcome(null,
					"EA boot sector " + track + "/" + sector + " is missing or has a disk error");
			}
			raw.write(s, 0, s.length);
			if (++sector == SECTORS_PER_TRACK_USED) {
				sector = 0;
				track++;
			}
		}
		Key key = runKeySetup(loader);
		if (key.problem() != null) {
			return new Outcome(null, key.problem());
		}
		int loadAddress = startPage << 8;
		byte[] data =
			decrypt(raw.toByteArray(), loadAddress, key.streamStart(), key.c6bf(), key.c6c0());
		int sum = 0;
		for (byte b : data) {
			sum += b & 0xff;
		}
		if ((sum & 0xff) != checksum) {
			return new Outcome(null, "EA boot image checksum mismatch: decrypted sum $" +
				hex2(sum & 0xff) + ", loader header says $" + hex2(checksum) +
				" (unknown loader variant?)");
		}
		byte[] prg = new byte[data.length + 2];
		prg[0] = (byte) loadAddress;
		prg[1] = (byte) (loadAddress >> 8);
		System.arraycopy(data, 0, prg, 2, data.length);
		int entry = loaderEntry(loader);
		String note = null;
		if (entry < loadAddress || entry >= loadAddress + data.length) {
			note = "EA boot entry $" + String.format("%04X", entry) + " is outside the image $" +
				String.format("%04X-$%04X", loadAddress, loadAddress + data.length - 1) +
				"; using the load address";
			entry = loadAddress;
		}
		return new Outcome(new Result(prg, loadAddress, entry, note), null);
	}

	/**
	 * True for the loader PRG: {@code $C000}, 2562 bytes (2564 for the cracked copy), and the
	 * three machine-code anchors the key derivation depends on (the checksum routine at
	 * {@code $C293}, the key step at {@code $C4D3} in its INC or already-patched DEC form, the
	 * rotating sum at {@code $C4EB}). The mandatory checksum in {@link #recover} is the real guard;
	 * this only keeps unrelated files from being tried.
	 */
	static boolean looksLikeLoader(byte[] prg) {
		if ((prg.length != LOADER_LENGTH && prg.length != CRACKED_LOADER_LENGTH) ||
			(prg[0] & 0xff) != 0 || (prg[1] & 0xff) != 0xC0) {
			return false;
		}
		return at(prg, 0xC293, 0xA9, 0x00, 0x85, 0x2C, 0xAD, 0x03, 0xC0) &&
			(at(prg, KEY_STEP, INC_ABS, 0xBF, 0xC6, 0xAD, 0xBF, 0xC6) ||
				at(prg, KEY_STEP, DEC_ABS, 0xBF, 0xC6, 0xAD, 0xBF, 0xC6)) &&
			at(prg, ROT_SUM, 0xA0, 0x00, 0x98, 0x0A, 0x71, 0x2C);
	}

	private static boolean at(byte[] prg, int addr, int... bytes) {
		for (int i = 0; i < bytes.length; i++) {
			if ((prg[2 + addr - LOADER_ADDRESS + i] & 0xff) != bytes[i]) {
				return false;
			}
		}
		return true;
	}

	/** The loader's {@code ASL A; ADC (ptr),Y} sum over {@code count} bytes from {@code start}. */
	static int rotSum(byte[] mem, int start, int count) {
		int a = 0;
		for (int i = 0; i < count; i++) {
			int carry = (a >> 7) & 1;
			a = ((a << 1) & 0xff) + (mem[start + i] & 0xff) + carry;
			a &= 0xff;
		}
		return a;
	}

	/**
	 * The key state at the first key step: {@code C6BF}, {@code C6C0} and the address the
	 * decryption starts at ({@code $2C/$2D}), or {@code problem} when the bytecode is not the
	 * straight-line shape {@link #runKeySetup} understands.
	 */
	record Key(int c6bf, int c6c0, int streamStart, String problem) {
	}

	/**
	 * Runs the loader's key-setup bytecode from {@link #KEY_SETUP} until it calls the key step,
	 * on a 64K memory holding the loader (with its two run-time patches applied) and zeros
	 * elsewhere. Only straight-line ops occur there; anything else is reported, not guessed.
	 */
	static Key runKeySetup(byte[] prg) {
		byte[] m = new byte[0x10000];
		System.arraycopy(prg, 2, m, LOADER_ADDRESS, prg.length - 2);
		// The two run-time self-modifications that precede the self-checksum (class comment).
		m[KEY_STEP] = (byte) DEC_ABS;
		m[0xC4E0] = (byte) WRAP_KEY;
		int a = 0;
		int pc = KEY_SETUP;
		for (int n = 0; n < VM_MAX_OPS; n++) {
			int op = m[pc] & 0xff;
			int imm = (m[pc + 1] & 0xff) ^ VM_IMM_XOR;
			int addr = ((m[pc + 1] & 0xff) | (m[pc + 2] & 0xff) << 8) ^ VM_ADDR_XOR;
			switch (op) {
				case 0x01 -> a &= imm; // AND #
				case 0x04 -> a = imm; // LD #
				case 0x05 -> a = m[addr] & 0xff; // LD abs
				case 0x07 -> m[addr] = (byte) a; // ST abs
				case 0x0E -> a = (a + (m[addr] & 0xff)) & 0xff; // ADC abs
				case 0x03 -> { // JSRML: call a native routine
					if (addr == KEY_STEP) {
						int start = (m[0x2C] & 0xff) | (m[0x2D] & 0xff) << 8;
						return new Key(m[0xC6BF] & 0xff, m[0xC6C0] & 0xff, start, null);
					}
					if (addr == ROT_SUM) {
						int start = (m[0x2C] & 0xff) | (m[0x2D] & 0xff) << 8;
						int count = (m[0x2F] & 0xff) * 256 + (m[0x2E] & 0xff);
						if (start + count > m.length) {
							return new Key(0, 0, 0, "EA loader key setup sums past $FFFF");
						}
						a = rotSum(m, start, count);
						m[0xC6C0] = (byte) a; // the routine keeps its running sum there
					}
					// Any other call ($C198, a delay) leaves the key state alone.
				}
				default -> {
					return new Key(0, 0, 0, "EA loader key setup has bytecode op $" + hex2(op) +
						" at $" + String.format("%04X", pc) +
						" that is not modelled (unknown loader variant?)");
				}
			}
			pc += (op == 0x01 || op == 0x04) ? 2 : 3;
		}
		return new Key(0, 0, 0, "EA loader key setup never reaches the key step $C4D3");
	}

	/** The loader's decrypt loop for an image loaded where the key stream itself starts. */
	static byte[] decrypt(byte[] raw, int loadAddress, int c6bf, int c6c0) {
		return decrypt(raw, loadAddress, loadAddress, c6bf, c6c0);
	}

	/**
	 * The loader's decrypt loop ({@code $C4BE}): from {@code streamStart}, per key step
	 * ({@code $C4D3}, DEC form) four {@code EOR2C} operations, each XORing two bytes with the
	 * current key and then re-keying with {@code (next address high byte) ^ $7F}. Like the
	 * loader it stops when the key reaches zero after a group ({@code $7F00}); bytes of
	 * {@code raw} (loaded at {@code loadAddress}) outside the stream are left as they are. Also
	 * stops at the end of {@code raw} (the real loop runs on into whatever follows in RAM).
	 */
	static byte[] decrypt(byte[] raw, int loadAddress, int streamStart, int c6bf, int c6c0) {
		byte[] out = raw.clone();
		int end = loadAddress + raw.length;
		int idx = 0;
		int key;
		do {
			// $C4D3 (DEC): wrap through $F1 when the pair meets.
			c6bf = (c6bf - 1) & 0xff;
			if (c6bf == c6c0) {
				c6bf = WRAP_KEY;
				c6c0 = (c6c0 + 1) & 0xff;
				key = c6c0;
			}
			else {
				key = c6bf;
			}
			for (int op = 0; op < 4; op++) {
				for (int b = 0; b < 2; b++) {
					int i = streamStart + idx - loadAddress;
					if (i >= 0 && i < out.length) {
						out[i] ^= (byte) key;
					}
					idx++;
				}
				key = (((streamStart + idx) >> 8) & 0xff) ^ PAGE_XOR;
			}
		}
		while (key != 0 && streamStart + idx < end);
		return out;
	}

	private static String hex2(int v) {
		return String.format("%02X", v);
	}
}
