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
import java.util.Arrays;

/**
 * Recovers the boot image of an early Electronic Arts C64 disk (beads grm-t3n.6, grm-xmd8): raw
 * sectors from track 1 sector 0 onward, read by the EA loader straight off the disk (no directory
 * file) and decrypted with a rolling key. Pure logic; imports nothing from {@code ghidra.*}.
 * <p>
 * <b>Why there is no per-game table.</b> Every parameter is stored in, or computable from, the
 * loader file {@code EA2.PRG} that sits on the same disk (a PRG at {@code $C000}, 2562 bytes, 2564
 * for the Racing Destruction Set crack; the directory name is {@code EA"<$9D>}). The loader is
 * rebuilt per title (Seven Cities of Gold relocates the routines, changes the constants and
 * permutes three bytecode ops), so each value is read from the loader by SHAPE, not by address.
 * The reference model is {@code tools/recon/c64/ea_boot.py} (with {@code ea_vm.py}); this class is
 * its port and the two must agree:
 * <ul>
 * <li>{@code $C003/$C004/$C005} are the start page, end page (exclusive) and checksum of the
 * image, loaded at {@code start << 8}. Sectors are read in the loader's order: track 1 sector
 * 0..19, then track 2, and so on (20 per track although the zone has 21).</li>
 * <li>The loader runs most of its logic as a small threaded bytecode interpreter (ops: the owner's
 * ldwork.txt). Its address operands are stored XOR a constant, its immediates XOR another; both
 * are the EORs of the operand-fetch routine ({@code B1 26 49 lo ... 49 hi}). The op order comes
 * from the dispatch table ({@code BD tl th 18 69 base ...}): each table value is matched, as a
 * handler offset, against the ACS build's table, which names the op. The immediate XOR is the
 * first {@code EOR #} in the LD# handler. ACS: {@code $292D}/{@code $6B}.</li>
 * <li>The native key step ({@code INC|DEC v1; LDA v1; CMP v2; BEQ; RTS; LDA #wrap; STA v1; INC v2;
 * LDA v2; RTS}) and the rotating sum ({@code LDY #0; TYA; ASL; ADC ($2C),Y; ...}) are found by
 * those byte shapes, which also gives the key variables {@code v1}/{@code v2} (ACS
 * {@code $C6BF/$C6C0}).</li>
 * <li>The loader measures itself AFTER two self-modifications, which its bytecode performs as
 * {@code LD# x; ST K} and {@code LD# y; ST K+$0D}: the {@code INC} of the key step becomes
 * {@code DEC}, and the wrap value operand is set (ACS {@code $F1}). Those stores are applied first;
 * a crack saved after the loader ran already holds them. The key step must then be {@code DEC}.</li>
 * <li>The key-setup block is the first {@code LD# ; ST $2C} run that reaches a call of the
 * rotating sum within {@code $20} bytes; with no such run (a crack that removed the sums) it is
 * the run {@code LD#; ST $2C; LD#; ST $2D; JSRML K}. {@link #runKeySetup} interprets it up to its
 * call of the key step: the sums become {@code v1}/{@code v2} and {@code $2C/$2D} is where the
 * decryption starts ({@code $0800} in ACS, {@code $2000} in Seven Cities of Gold), NOT necessarily
 * the image's load page.</li>
 * <li>The key stream runs until the page key {@code (page ^ $7F)} reaches zero at
 * {@code $7F00}. Mail Order Monsters loads at {@code $3F00}, where the stream has already advanced
 * {@code $6E0} steps; Racing Destruction Set's image runs to {@code $8C00}, so its pages from
 * {@code $7F00} are stored in the clear.</li>
 * <li>The image's checksum is the plain sum of all decrypted bytes; the loader refuses a mismatch
 * and so do we, so an unknown loader variant fails loudly (no member) instead of yielding
 * garbage.</li>
 * <li>The entry: the bytecode tail {@code LD $C004; JSR; LD $C005; JSR; JMPML j} decrements the
 * operand of the {@code JMP} at {@code j} by the end page and then by the checksum, so entry =
 * word(j+1) - ($C004) - ($C005), 16 bit (grm-z4va): ACS $0880, Mail Order Monsters $3FE3,
 * Racing Destruction Set $7000, Seven Cities of Gold $1000.</li>
 * </ul>
 * Derived from the owner's disassembly (game-music-extraction c64/acs: ripsectors.pl, ldwork.txt,
 * ea2.txt) and checked byte for byte against ACS1.D64 (NEXT at {@code $08C4}, DOCOL at
 * {@code $08E2}); the fixed stream start was found against a VICE run of mailmons.d64.
 */
public final class EaBootImage {

	/** Host name of the synthetic member's problem notes (the member itself is named by entry). */
	public static final String MEMBER_BASE_NAME = "EA_BOOT_IMAGE";
	/** Member name prefix; the member is {@code EA_BOOT_<XXXX>.prg}, XXXX the entry (grm-z4va). */
	public static final String MEMBER_PREFIX = "EA_BOOT_";
	private static final java.util.regex.Pattern MEMBER_NAME = java.util.regex.Pattern
			.compile("EA_BOOT_([0-9A-F]{4})(?:\\.PRG)?", java.util.regex.Pattern.CASE_INSENSITIVE);

	static final int LOADER_LENGTH = 2562;
	/** A crack's copy with a 2-byte literal key appended at {@code $CA00}. */
	static final int CRACKED_LOADER_LENGTH = LOADER_LENGTH + 2;
	static final int LOADER_ADDRESS = 0xC000;
	private static final int VM_MAX_OPS = 64;
	static final int SECTORS_PER_TRACK_USED = 20;
	private static final int DEC_ABS = 0xCE;
	private static final int PAGE_XOR = 0x7F;
	/** Offset of the wrap-value operand from the key step's start. */
	private static final int WRAP_OFFSET = 0x0D;

	// The bytecode ops, numbered as in the ACS build (ldwork.txt).
	private static final int OP_AND_IMM = 1;
	private static final int OP_JSR = 2;
	private static final int OP_JSRML = 3;
	private static final int OP_LD_IMM = 4;
	private static final int OP_LD = 5;
	private static final int OP_ST = 7;
	private static final int OP_JMPML = 9;
	private static final int OP_ADC = 14;
	/** Operand bytes of each ACS op (0, 1 = immediate, 2 = address). */
	private static final int[] OP_OPERANDS =
		{ 2, 1, 2, 2, 1, 2, 2, 2, 1, 2, 0, 2, 0, 2, 2, 0, 2, 2, 2, 2 };
	/** The ACS build's dispatch table: handler offsets by op number; names the ops of any build. */
	private static final int[] REF_TABLE = { 0x00, 0x3C, 0x92, 0x3F, 0x67, 0x75, 0x5D, 0xB5, 0xC6,
		0x57, 0xAA, 0x81, 0xC1, 0xDB, 0xDE, 0xE1, 0xE4, 0xE7, 0xEA, 0xED };
	private static final int ACS_ADDR_XOR = 0x292D;
	private static final int ACS_IMM_XOR = 0x6B;

	private static final int ANY = -1;
	/** {@code LDA ($26),Y ... EOR #lo ... EOR #hi}: the operand fetch, whose EORs are the key. */
	private static final int[] FETCH = { 0xB1, 0x26, 0x49, ANY, 0xC8, 0xD0, 0x02, 0xE6, 0x27, 0x85,
		0x22, 0xB1, 0x26, 0xC8, 0xD0, 0x02, 0xE6, 0x27, 0x49, ANY, 0x85, 0x23 };
	/** The dispatch: {@code LDA table,X; CLC; ADC #base; STA ..; LDA #hi; ADC #0}. */
	private static final int[] DISPATCH =
		{ 0xBD, ANY, ANY, 0x18, 0x69, ANY, 0x8D, ANY, ANY, 0xA9, ANY, 0x69, 0x00 };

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
		byte[] data = decrypt(raw.toByteArray(), loadAddress, key.streamStart(), key.v1(),
			key.v2(), key.wrap());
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
		int entry = key.entry();
		String note = null;
		if (entry < 0) {
			note = "EA boot entry not found in the loader; using the load address";
			entry = loadAddress;
		}
		else if (entry < loadAddress || entry >= loadAddress + data.length) {
			note = "EA boot entry $" + String.format("%04X", entry) + " is outside the image $" +
				String.format("%04X-$%04X", loadAddress, loadAddress + data.length - 1) +
				"; using the load address";
			entry = loadAddress;
		}
		return new Outcome(new Result(prg, loadAddress, entry, note), null);
	}

	/**
	 * True for the loader PRG: {@code $C000}, 2562 bytes (2564 for the cracked copy), whose key
	 * step and rotating sum are found by shape. The mandatory checksum in {@link #recover} is the
	 * real guard; this only keeps unrelated files from being tried.
	 */
	static boolean looksLikeLoader(byte[] prg) {
		if ((prg.length != LOADER_LENGTH && prg.length != CRACKED_LOADER_LENGTH) ||
			(prg[0] & 0xff) != 0 || (prg[1] & 0xff) != 0xC0) {
			return false;
		}
		return new Loader(prg).hasShapes();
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
	 * What the loader's own code says: the key state at the first key step ({@code v1}, {@code v2}),
	 * the address the decryption starts at ({@code $2C/$2D}), the key step's wrap value, the
	 * image's entry (-1 when no entry tail is found), or {@code problem} when the loader is not a
	 * shape this class understands.
	 */
	record Key(int v1, int v2, int streamStart, int wrap, int entry, String problem) {
		static Key failed(String problem) {
			return new Key(0, 0, 0, 0, -1, problem);
		}
	}

	/** Derives everything from the loader and runs its key setup (class comment). */
	static Key runKeySetup(byte[] prg) {
		return new Loader(prg).derive();
	}

	/** One loader build, read by shape; the Java form of {@code ea_boot.Loader}. */
	static final class Loader {
		final byte[] mem = new byte[0x10000];
		final int size;
		/** Bytecode op number (ACS numbering) of each opcode byte, or -1. */
		final int[] opOf = new int[256];
		final int[] codeOf = new int[OP_OPERANDS.length];
		int addrXor = ACS_ADDR_XOR;
		int immXor = ACS_IMM_XOR;
		int keyStep = -1;
		int v1;
		int v2;
		int rotSum = -1;
		int setup = -1;

		Loader(byte[] prg) {
			size = prg.length - 2;
			System.arraycopy(prg, 2, mem, LOADER_ADDRESS, size);
			Arrays.fill(opOf, -1);
			for (int i = 0; i < OP_OPERANDS.length; i++) {
				opOf[i] = i;
			}
			readInterpreter();
			for (int i = 0; i < codeOf.length; i++) {
				codeOf[i] = -1;
			}
			for (int c = 0; c < 256; c++) {
				if (opOf[c] >= 0) {
					codeOf[opOf[c]] = c;
				}
			}
			findNativeRoutines();
		}

		boolean hasShapes() {
			return keyStep >= 0 && rotSum >= 0;
		}

		private int word(int at) {
			return (mem[at] & 0xff) | (mem[at + 1] & 0xff) << 8;
		}

		/** First index in [from, to - pattern length] where {@code pattern} matches, or -1. */
		private int search(int[] pattern, int from, int to) {
			for (int i = from; i + pattern.length <= to; i++) {
				boolean ok = true;
				for (int j = 0; ok && j < pattern.length; j++) {
					ok = pattern[j] == ANY || (mem[i + j] & 0xff) == pattern[j];
				}
				if (ok) {
					return i;
				}
			}
			return -1;
		}

		/** The interpreter's XORs and op order, from its own fetch routine and dispatch table. */
		private void readInterpreter() {
			int end = LOADER_ADDRESS + size;
			int f = search(FETCH, LOADER_ADDRESS, end);
			if (f >= 0) {
				addrXor = (mem[f + 3] & 0xff) | (mem[f + 19] & 0xff) << 8;
			}
			int d = search(DISPATCH, LOADER_ADDRESS, end);
			if (d < 0) {
				return;
			}
			int tab = word(d + 1);
			int base = mem[d + 5] & 0xff;
			int hbase = (mem[d + 10] & 0xff) << 8 | base;
			if (tab < LOADER_ADDRESS || tab + REF_TABLE.length > end) {
				return;
			}
			int[] table = new int[REF_TABLE.length];
			for (int i = 0; i < table.length; i++) {
				table[i] = mem[tab + i] & 0xff;
			}
			int[] a = table.clone();
			int[] b = REF_TABLE.clone();
			Arrays.sort(a);
			Arrays.sort(b);
			if (Arrays.equals(a, b)) {
				Arrays.fill(opOf, -1);
				for (int op = 0; op < table.length; op++) {
					for (int i = 0; i < REF_TABLE.length; i++) {
						if (REF_TABLE[i] == table[op]) {
							opOf[op] = i;
						}
					}
				}
			}
			// The LD# handler's own EOR # is the immediate key.
			int ldCode = -1;
			for (int c = 0; c < table.length; c++) {
				if (opOf[c] == OP_LD_IMM) {
					ldCode = c;
				}
			}
			if (ldCode >= 0) {
				int ld = hbase + table[ldCode];
				for (int k = ld; k < ld + 16 && k + 1 < mem.length; k++) {
					if (mem[k] == 0x49) {
						immXor = mem[k + 1] & 0xff;
						break;
					}
				}
			}
		}

		/**
		 * The key step ({@code (INC|DEC) v1; LDA v1; CMP v2; BEQ +1; RTS; LDA #wrap; STA v1; INC v2;
		 * LDA v2; RTS}) and rotating sum ({@code LDY #0; TYA; ASL; ADC ($2C),Y; CPY $2E; BNE ...;
		 * LDA v2; RTS; STA v2}), whose variables are repeated operands, hence no plain pattern.
		 */
		private void findNativeRoutines() {
			int end = LOADER_ADDRESS + size;
			for (int i = LOADER_ADDRESS; i + 24 <= end && keyStep < 0; i++) {
				int op = mem[i] & 0xff;
				if (op != 0xEE && op != 0xCE) {
					continue;
				}
				int a = word(i + 1);
				int b = word(i + 7);
				if (word(i + 4) == a && (mem[i + 3] & 0xff) == 0xAD &&
					(mem[i + 6] & 0xff) == 0xCD && (mem[i + 9] & 0xff) == 0xF0 &&
					mem[i + 10] == 0x01 && mem[i + 11] == 0x60 && (mem[i + 12] & 0xff) == 0xA9 &&
					(mem[i + 14] & 0xff) == 0x8D && word(i + 15) == a &&
					(mem[i + 17] & 0xff) == 0xEE && word(i + 18) == b &&
					(mem[i + 20] & 0xff) == 0xAD && word(i + 21) == b && mem[i + 23] == 0x60) {
					keyStep = i;
					v1 = a;
					v2 = b;
				}
			}
			int[] sumHead = { 0xA0, 0x00, 0x98, 0x0A, 0x71, 0x2C, 0xC4, 0x2E, 0xD0, 0x08, 0xC6, 0x2F,
				0x10, 0x04, 0xAD, ANY, ANY, 0x60, 0x8D, ANY, ANY };
			for (int i = LOADER_ADDRESS; rotSum < 0; i++) {
				i = search(sumHead, i, end);
				if (i < 0) {
					break;
				}
				if (word(i + 15) == word(i + 19)) {
					rotSum = i;
				}
			}
		}

		/** First run of {@code parts} (op number, operand or ANY pairs) from {@code start}, or -1. */
		private int find(int start, int... parts) {
			int len = 0;
			for (int p = 0; p < parts.length; p += 2) {
				if (codeOf[parts[p]] < 0) {
					return -1;
				}
				len += 1 + OP_OPERANDS[parts[p]];
			}
			int[] pattern = new int[len];
			int at = 0;
			for (int p = 0; p < parts.length; p += 2) {
				int n = OP_OPERANDS[parts[p]];
				int val = parts[p + 1];
				pattern[at++] = codeOf[parts[p]];
				if (n == 1) {
					pattern[at++] = val == ANY ? ANY : (val ^ immXor) & 0xff;
				}
				else if (n == 2) {
					int enc = val == ANY ? ANY : (val ^ addrXor) & 0xffff;
					pattern[at++] = val == ANY ? ANY : enc & 0xff;
					pattern[at++] = val == ANY ? ANY : enc >> 8;
				}
			}
			return search(pattern, start, LOADER_ADDRESS + size);
		}

		/** The loader's own stores into the key step: the DEC opcode and the wrap value. */
		private void applyPatches() {
			for (int target : new int[] { keyStep, keyStep + WRAP_OFFSET }) {
				int at = find(LOADER_ADDRESS, OP_LD_IMM, ANY, OP_ST, target);
				if (at >= 0) {
					mem[target] = (byte) ((mem[at + 1] & 0xff) ^ immXor);
				}
			}
		}

		private int findSetup() {
			int at = LOADER_ADDRESS;
			while ((at = find(at, OP_LD_IMM, ANY, OP_ST, 0x2C)) >= 0) {
				int call = find(at, OP_JSRML, rotSum);
				if (call >= 0 && call - at < 0x20) {
					return at;
				}
				at++;
			}
			// A crack with no sums: the setup is the run that ends in the key step's call.
			return find(LOADER_ADDRESS, OP_LD_IMM, ANY, OP_ST, 0x2C, OP_LD_IMM, ANY, OP_ST, 0x2D,
				OP_JSRML, keyStep);
		}

		Key derive() {
			if (!hasShapes()) {
				return Key.failed("EA loader has no key step / rotating sum of the known shape");
			}
			applyPatches();
			if ((mem[keyStep] & 0xff) != DEC_ABS) {
				return Key.failed(
					"EA loader key step is not DEC after the loader's own patches (unknown loader variant?)");
			}
			int wrap = mem[keyStep + WRAP_OFFSET] & 0xff;
			setup = findSetup();
			if (setup < 0) {
				return Key.failed("EA loader has no key-setup block (unknown loader variant?)");
			}
			int a = 0;
			int pc = setup;
			for (int n = 0; n < VM_MAX_OPS; n++) {
				int code = mem[pc] & 0xff;
				int op = opOf[code];
				if (op < 0 || pc + 2 >= mem.length) {
					return Key.failed(unmodelled(code, pc));
				}
				int size = OP_OPERANDS[op];
				int arg = size == 1 ? (mem[pc + 1] & 0xff) ^ immXor : word(pc + 1) ^ addrXor;
				switch (op) {
					case OP_AND_IMM -> a &= arg;
					case OP_LD_IMM -> a = arg;
					case OP_LD -> a = mem[arg] & 0xff;
					case OP_ST -> mem[arg] = (byte) a;
					case OP_ADC -> a = (a + (mem[arg] & 0xff)) & 0xff;
					case OP_JSRML -> {
						if (arg == rotSum) {
							int start = word(0x2C);
							int count = (mem[0x2F] & 0xff) * 256 + (mem[0x2E] & 0xff);
							if (start + count > mem.length) {
								return Key.failed("EA loader key setup sums past $FFFF");
							}
							a = rotSum(mem, start, count);
							mem[v2] = (byte) a; // the routine keeps its running sum there
						}
						else if (arg == keyStep) {
							return new Key(mem[v1] & 0xff, mem[v2] & 0xff, word(0x2C), wrap, entry(),
								null);
						}
						// Any other call (a delay) leaves the key state alone.
					}
					default -> {
						return Key.failed(unmodelled(code, pc));
					}
				}
				pc += 1 + size;
			}
			return Key.failed(String.format("EA loader key setup never reaches the key step $%04X",
				keyStep));
		}

		private static String unmodelled(int code, int pc) {
			return "EA loader key setup has bytecode op $" + hex2(code) + " at $" +
				String.format("%04X", pc) + " that is not modelled (unknown loader variant?)";
		}

		/** {@code LD $C004; JSR; LD $C005; JSR; JMPML j}: word(j+1) less both header bytes, or -1. */
		private int entry() {
			int at = find(LOADER_ADDRESS, OP_LD, LOADER_ADDRESS + 4, OP_JSR, ANY, OP_LD,
				LOADER_ADDRESS + 5, OP_JSR, ANY, OP_JMPML, ANY);
			if (at < 0) {
				return -1;
			}
			int j = word(at + 13) ^ addrXor;
			if (j < 0 || j + 2 >= mem.length) {
				return -1;
			}
			return (word(j + 1) - (mem[LOADER_ADDRESS + 4] & 0xff) -
				(mem[LOADER_ADDRESS + 5] & 0xff)) & 0xFFFF;
		}

		/** One line naming what was derived, for diagnostics and tests. */
		String describe(Key key) {
			return String.format(
				"xor $%04X/$%02X key step $%04X (v1 $%04X, v2 $%04X) sum $%04X setup $%04X keys $%02X/$%02X wrap $%02X stream $%04X entry $%04X",
				addrXor, immXor, keyStep, v1, v2, rotSum, setup, key.v1(), key.v2(), key.wrap(),
				key.streamStart(), key.entry());
		}
	}

	/**
	 * The loader's decrypt loop ({@code $C4BE} in ACS): from {@code streamStart}, per key step
	 * (DEC form, wrapping through {@code wrap}) four {@code EOR2C} operations, each XORing two
	 * bytes with the current key and then re-keying with {@code (next address high byte) ^ $7F}.
	 * Like the loader it stops when the key reaches zero after a group ({@code $7F00}); bytes of
	 * {@code raw} (loaded at {@code loadAddress}) outside the stream are left as they are. Also
	 * stops at the end of {@code raw} (the real loop runs on into whatever follows in RAM).
	 */
	static byte[] decrypt(byte[] raw, int loadAddress, int streamStart, int v1, int v2, int wrap) {
		byte[] out = raw.clone();
		int end = loadAddress + raw.length;
		int idx = 0;
		int key;
		do {
			v1 = (v1 - 1) & 0xff;
			if (v1 == v2) {
				v1 = wrap;
				v2 = (v2 + 1) & 0xff;
				key = v2;
			}
			else {
				key = v1;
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
