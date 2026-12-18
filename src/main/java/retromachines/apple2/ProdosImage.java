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
package retromachines.apple2;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Pure-logic parser for ProDOS volumes (bead grm-1.10.6). Imports nothing from {@code ghidra.*};
 * {@link ProdosFileSystem} is the thin Ghidra adapter. Sibling of {@link Dos33Image}; the
 * member-naming contract is the same.
 * <p>
 * <b>Containers.</b> The volume is a device of 512-byte blocks:
 * <ul>
 * <li>a 143360-byte image is a 140K floppy in either sector order ({@link AppleDskImage}). Nothing
 * says which, so each order is scanned and the one whose volume header validates (then the one
 * with fewer problems; on a tie the {@code .po}/2IMG hint, else DOS order) wins;</li>
 * <li>any other multiple of 512 (at least 3 blocks, at most 65535) is raw ProDOS blocks
 * ({@code .po}, {@code .hdv}, 800K);</li>
 * <li>a {@code .2mg} (magic {@code 2IMG}): the 64-byte header gives the format at offset 12 (0 DOS
 * order, 1 ProDOS order, 2 nibble: refused), the data offset at 24 and the data length at 28
 * (little-endian). A format-0 payload must be a 140K floppy; a format-1 payload is raw blocks, or
 * a 140K floppy that is still scanned in both orders with the header as the tie-break.</li>
 * </ul>
 * <b>Directories.</b> The volume directory header is in block 2 (storage type $F, entry length
 * $27, 13 entries per block, total block count that fits the device). Directory blocks chain
 * through the next pointer at offset 2 (previous at 0, which is checked). Subdirectories (storage
 * type $D, header type $E) are recursed, with a visited-block set and a depth cap, so a cycle
 * costs a problem entry and nothing else.
 * <p>
 * <b>Files.</b> Storage 1 seedling, 2 sapling, 3 tree; a zero block pointer is a sparse hole and
 * reads as zeros; content is truncated to the 3-byte EOF. Storage 5 (extended, GS/OS forked): the
 * key block holds a data-fork mini-entry at offset 0 and a resource-fork one at $100 (storage type,
 * key block, blocks used, 3-byte EOF). Storage 4 (Pascal area) is skipped, and counted in
 * {@link #pascalAreas()}; deleted entries (storage 0) are skipped. Bad metadata (out-of-range
 * pointers, wrong header types, cycles) is recorded in {@link #problems()} and never thrown; a
 * bad data pointer reads as a hole. Total decoded bytes are capped at {@code BUDGET}.
 * <p>
 * <b>Member naming (the contract with {@link AppleProgramFile}).</b> A member's path is
 * {@code DIR/SUB/NAME#TTAAAA}: two upper-case hex digits of file type, four of aux type. Every file
 * type is exposed, not only programs. Names are the entry's (GS/OS lower-case flags applied) with
 * path-hostile characters replaced; collisions get {@code ~2}. An extended file's data fork is
 * {@code NAME#TTAAAA}; its resource fork, only when non-empty, is {@code NAME#TTAAAA.rsrc}. That
 * name does not end in {@code #TTAAAA}, so the loader's name-suffix test does not claim it as a
 * program. Directories are exposed in {@link #directories()} (including empty ones).
 */
public final class ProdosImage {

	public static final int BLOCK_SIZE = 512;
	/** ProDOS volumes address at most 65535 blocks. */
	public static final int MAX_BLOCKS = 65535;
	private static final int MAX_DEPTH = 32;
	private static final long BUDGET = 128L << 20;
	private static final int MAX_PROBLEMS = 500;
	private static final int ENTRY_LENGTH = 0x27;
	private static final int ENTRIES_PER_BLOCK = 13;
	private static final int TWO_IMG_HEADER = 64;
	/** Suffix of an extended file's resource fork member. */
	public static final String RESOURCE_SUFFIX = ".rsrc";

	/** Which fork of a file a member holds. */
	public enum Fork {
		DATA, RESOURCE
	}

	/** One file (or fork). {@code path} is {@code DIR/SUB/NAME#TTAAAA}, unique in the image. */
	public static final class Member {
		private final String path;
		private final int fileType;
		private final int auxType;
		private final boolean locked;
		private final int storageType;
		private final Fork fork;
		private final byte[] data;

		Member(String path, int fileType, int auxType, boolean locked, int storageType, Fork fork,
				byte[] data) {
			this.path = path;
			this.fileType = fileType;
			this.auxType = auxType;
			this.locked = locked;
			this.storageType = storageType;
			this.fork = fork;
			this.data = data;
		}

		public String path() {
			return path;
		}

		public int fileType() {
			return fileType;
		}

		public int auxType() {
			return auxType;
		}

		public boolean locked() {
			return locked;
		}

		/** 1, 2, 3 or 5 (extended). */
		public int storageType() {
			return storageType;
		}

		public Fork fork() {
			return fork;
		}

		/** The bytes (shared, not copied; callers must not modify). */
		public byte[] data() {
			return data;
		}
	}

	private interface Blocks {
		int count();

		byte[] get(int n);
	}

	private static final class Scan {
		boolean headerOk;
		String volumeName = "";
		int totalBlocks;
		final List<Member> members = new ArrayList<>();
		final List<String> dirs = new ArrayList<>();
		final List<String> problems = new ArrayList<>();
		final Set<String> usedPaths = new HashSet<>();
		final Set<Integer> dirBlocks = new HashSet<>();
		int rootProblems;
		int pascal;
		long budget = BUDGET;
		boolean readData = true;
		boolean overflowNoted;

		void problem(boolean root, String msg) {
			if (root) {
				rootProblems++;
			}
			if (problems.size() < MAX_PROBLEMS) {
				problems.add(msg);
			}
			else if (!overflowNoted) {
				overflowNoted = true;
				problems.add("more problems, not listed");
			}
		}
	}

	private final Scan scan;
	private final AppleDskImage.Order order;
	private final boolean twoImg;

	private ProdosImage(Scan scan, AppleDskImage.Order order, boolean twoImg) {
		this.scan = scan;
		this.order = order;
		this.twoImg = twoImg;
	}

	public List<Member> members() {
		return scan.members;
	}

	/** Directory paths (no trailing slash), parents before children. */
	public List<String> directories() {
		return scan.dirs;
	}

	public List<String> problems() {
		return scan.problems;
	}

	/** Sector order of a 140K floppy; PRODOS for raw block images. */
	public AppleDskImage.Order order() {
		return order;
	}

	public boolean twoImg() {
		return twoImg;
	}

	public String volumeName() {
		return scan.volumeName;
	}

	public int totalBlocks() {
		return scan.totalBlocks;
	}

	/** Skipped storage-type 4 (Pascal area) entries. */
	public int pascalAreas() {
		return scan.pascal;
	}

	/** Structural problems found in the volume (root) directory itself. */
	public int rootProblems() {
		return scan.rootProblems;
	}

	// ------------------------------------------------------------------
	// Containers
	// ------------------------------------------------------------------

	private static final class Unwrapped {
		final byte[] data;
		final int format;

		Unwrapped(byte[] data, int format) {
			this.data = data;
			this.format = format;
		}
	}

	private static final class Candidate {
		final AppleDskImage.Order order;
		final Blocks dev;

		Candidate(AppleDskImage.Order order, Blocks dev) {
			this.order = order;
			this.dev = dev;
		}
	}

	/** True when the bytes start with the 2IMG magic. */
	public static boolean isTwoImg(byte[] b) {
		return b != null && b.length >= 4 && b[0] == '2' && b[1] == 'I' && b[2] == 'M' &&
			b[3] == 'G';
	}

	private static int le16(byte[] b, int at) {
		return (b[at] & 0xFF) | (b[at + 1] & 0xFF) << 8;
	}

	private static long le32(byte[] b, int at) {
		return (le16(b, at) | (long) le16(b, at + 2) << 16) & 0xFFFFFFFFL;
	}

	private static Unwrapped unwrap(byte[] b) {
		if (b.length < TWO_IMG_HEADER) {
			return null;
		}
		long headerLength = le16(b, 8);
		long format = le32(b, 12);
		long blocks = le32(b, 20);
		long offset = le32(b, 24);
		long length = le32(b, 28);
		if (format > 1 || headerLength < TWO_IMG_HEADER || headerLength > b.length) {
			return null;
		}
		if (offset == 0) {
			offset = headerLength;
		}
		if (offset < TWO_IMG_HEADER || offset > b.length) {
			return null;
		}
		long rest = b.length - offset;
		if (format == 0) {
			if (rest < AppleDskImage.SIZE) {
				return null;
			}
			length = AppleDskImage.SIZE;
		}
		else {
			if (length == 0 || length > rest) {
				length = blocks > 0 && blocks * BLOCK_SIZE <= rest ? blocks * BLOCK_SIZE : rest;
			}
			length -= length % BLOCK_SIZE;
		}
		return new Unwrapped(Arrays.copyOfRange(b, (int) offset, (int) (offset + length)),
			(int) format);
	}

	private static Blocks raw(byte[] data) {
		int n = Math.min(MAX_BLOCKS, data.length / BLOCK_SIZE);
		return new Blocks() {
			@Override
			public int count() {
				return n;
			}

			@Override
			public byte[] get(int b) {
				return b < 0 || b >= n ? null
						: Arrays.copyOfRange(data, b * BLOCK_SIZE, (b + 1) * BLOCK_SIZE);
			}
		};
	}

	private static Blocks floppy(AppleDskImage img) {
		return new Blocks() {
			@Override
			public int count() {
				return AppleDskImage.BLOCKS;
			}

			@Override
			public byte[] get(int b) {
				return img.block(b);
			}
		};
	}

	/**
	 * Strict probe: the bytes are a ProDOS volume whose header validates and whose volume directory
	 * chain and entries are structurally clean (no file contents are decoded).
	 */
	public static boolean looksLikeProdos(byte[] bytes) {
		ProdosImage p = parse(bytes, false, false);
		return p != null && p.rootProblems() == 0;
	}

	/**
	 * Cheap pre-check for a raw (non-2IMG, non-140K) image from its first {@code 3 * 512} bytes,
	 * so a probe can reject most files without reading them whole.
	 */
	public static boolean plausibleRawHeader(byte[] first, long totalLength) {
		if (first == null || first.length < 3 * BLOCK_SIZE || totalLength % BLOCK_SIZE != 0 ||
			totalLength < 3 * BLOCK_SIZE || totalLength > (long) MAX_BLOCKS * BLOCK_SIZE) {
			return false;
		}
		return headerOk(Arrays.copyOfRange(first, 2 * BLOCK_SIZE, 3 * BLOCK_SIZE),
			(int) (totalLength / BLOCK_SIZE));
	}

	/** Parses with no extension hint (a tie between the floppy orders goes to DOS order). */
	public static ProdosImage parse(byte[] bytes) {
		return parse(bytes, false);
	}

	/**
	 * Detects container and order and reads every file. {@code preferProdosOrder} only breaks a
	 * tie between the two floppy orders (pass true for {@code .po}). Returns null when no
	 * reading has a valid volume header.
	 */
	public static ProdosImage parse(byte[] bytes, boolean preferProdosOrder) {
		return parse(bytes, preferProdosOrder, true);
	}

	private static ProdosImage parse(byte[] bytes, boolean preferProdosOrder, boolean readData) {
		if (bytes == null) {
			return null;
		}
		byte[] data = bytes;
		boolean two = isTwoImg(bytes);
		boolean preferPo = preferProdosOrder;
		if (two) {
			Unwrapped u = unwrap(bytes);
			if (u == null) {
				return null;
			}
			data = u.data;
			preferPo = u.format == 1;
		}
		if (data.length == AppleDskImage.SIZE) {
			Candidate dos = new Candidate(AppleDskImage.Order.DOS,
				floppy(AppleDskImage.of(data, AppleDskImage.Order.DOS)));
			Candidate po = new Candidate(AppleDskImage.Order.PRODOS, raw(data));
			Scan sDos = scan(dos.dev, readData);
			Scan sPo = scan(po.dev, readData);
			boolean usePo;
			if (sDos.headerOk != sPo.headerOk) {
				usePo = sPo.headerOk;
			}
			else if (!sDos.headerOk) {
				return null;
			}
			else if (sDos.problems.size() == sPo.problems.size()) {
				usePo = preferPo;
			}
			else {
				usePo = sPo.problems.size() < sDos.problems.size();
			}
			return usePo ? new ProdosImage(sPo, po.order, two)
					: new ProdosImage(sDos, dos.order, two);
		}
		if (data.length % BLOCK_SIZE != 0 || data.length < 3 * BLOCK_SIZE ||
			data.length > (long) MAX_BLOCKS * BLOCK_SIZE) {
			return null;
		}
		Scan s = scan(raw(data), readData);
		return s.headerOk ? new ProdosImage(s, AppleDskImage.Order.PRODOS, two) : null;
	}

	// ------------------------------------------------------------------
	// Volume and directories
	// ------------------------------------------------------------------

	private static int u16(byte[] b, int at) {
		return le16(b, at);
	}

	private static int u24(byte[] b, int at) {
		return le16(b, at) | (b[at + 2] & 0xFF) << 16;
	}

	private static boolean nameChar(int c, boolean first) {
		if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')) {
			return true;
		}
		return !first && ((c >= '0' && c <= '9') || c == '.');
	}

	/** The volume directory header in block 2 is a plausible ProDOS volume header. */
	private static boolean headerOk(byte[] b, int devBlocks) {
		if (b == null || u16(b, 0) != 0 || (b[4] & 0xF0) != 0xF0) {
			return false;
		}
		int nl = b[4] & 0x0F;
		if (nl < 1) {
			return false;
		}
		for (int i = 0; i < nl; i++) {
			if (!nameChar(b[5 + i] & 0x7F, i == 0) || (b[5 + i] & 0x80) != 0) {
				return false;
			}
		}
		int total = u16(b, 0x29);
		int bitmap = u16(b, 0x27);
		return (b[0x23] & 0xFF) == ENTRY_LENGTH && (b[0x24] & 0xFF) == ENTRIES_PER_BLOCK &&
			total >= 7 && total <= devBlocks && bitmap >= 3 && bitmap < total;
	}

	private static Scan scan(Blocks dev, boolean readData) {
		Scan sc = new Scan();
		sc.readData = readData;
		byte[] hdr = dev.get(2);
		if (!headerOk(hdr, dev.count())) {
			return sc;
		}
		sc.headerOk = true;
		sc.totalBlocks = u16(hdr, 0x29);
		sc.volumeName = new String(hdr, 5, hdr[4] & 0x0F, java.nio.charset.StandardCharsets.US_ASCII);
		walkDir(dev, sc, 2, "", 0, true);
		return sc;
	}

	private static void walkDir(Blocks dev, Scan sc, int key, String prefix, int depth,
			boolean root) {
		int blk = key;
		int prev = 0;
		boolean first = true;
		while (blk != 0) {
			if (blk < 2 || blk >= sc.totalBlocks) {
				sc.problem(root, "directory block " + blk + " out of range");
				return;
			}
			if (!sc.dirBlocks.add(blk)) {
				sc.problem(root, "directory chain revisits block " + blk);
				return;
			}
			byte[] d = dev.get(blk);
			if (d == null) {
				sc.problem(root, "directory block " + blk + " unreadable");
				return;
			}
			if (u16(d, 0) != prev) {
				sc.problem(root, "directory block " + blk + " has a bad previous pointer");
			}
			if (first && !root && ((d[4] & 0xF0) != 0xE0 || (d[0x23] & 0xFF) != ENTRY_LENGTH ||
				(d[0x24] & 0xFF) != ENTRIES_PER_BLOCK)) {
				sc.problem(false, "block " + blk + " is not a subdirectory header");
				return;
			}
			for (int k = first ? 1 : 0; k < ENTRIES_PER_BLOCK; k++) {
				entry(dev, sc, d, 4 + k * ENTRY_LENGTH, prefix, depth, root);
			}
			prev = blk;
			blk = u16(d, 2);
			first = false;
		}
	}

	private static String uniquePath(Scan sc, String dir, String base, String suffix) {
		String name = dir + base + suffix;
		int n = 2;
		while (!sc.usedPaths.add(name.toLowerCase(Locale.ROOT))) {
			name = dir + base + "~" + n++ + suffix;
		}
		return name;
	}

	private static void entry(Blocks dev, Scan sc, byte[] d, int off, String prefix, int depth,
			boolean root) {
		int b0 = d[off] & 0xFF;
		int st = b0 >> 4;
		int nl = b0 & 0x0F;
		if (st == 0) {
			return;
		}
		if (nl == 0 || (st > 5 && st != 0xD)) {
			sc.problem(root, "directory entry with storage type " + st + " and name length " + nl);
			return;
		}
		byte[] name = Arrays.copyOfRange(d, off + 1, off + 1 + nl);
		int caseBits = u16(d, off + 0x1C);
		for (int i = 0; i < nl; i++) {
			int c = name[i] & 0xFF;
			if (!nameChar(c, false) || (c & 0x80) != 0) {
				sc.problem(false, "odd character in a file name");
			}
			if ((caseBits & 0x8000) != 0 && (caseBits & (1 << (14 - i))) != 0 && c >= 'A' && c <= 'Z') {
				name[i] = (byte) (c + 32);
			}
		}
		String base = Dos33Image.sanitizeName(name);
		int type = d[off + 0x10] & 0xFF;
		int key = u16(d, off + 0x11);
		int eof = u24(d, off + 0x15);
		int aux = u16(d, off + 0x1F);
		boolean locked = (d[off + 0x1E] & 0x02) == 0;
		if (st == 4) {
			sc.pascal++;
			return;
		}
		if (key < 2 || key >= sc.totalBlocks) {
			sc.problem(root, base + ": key block " + key + " out of range");
			return;
		}
		if (st == 0xD) {
			String path = uniquePath(sc, prefix, base, "");
			sc.dirs.add(path);
			if (depth >= MAX_DEPTH) {
				sc.problem(false, path + ": directories nested too deeply");
				return;
			}
			walkDir(dev, sc, key, path + "/", depth + 1, false);
			return;
		}
		String suffix = String.format("#%02X%04X", type, aux);
		String path = uniquePath(sc, prefix, base, suffix);
		if (st == 5) {
			byte[] kb = dev.get(key);
			if (kb == null) {
				sc.problem(false, path + ": extended key block unreadable");
				return;
			}
			addFork(dev, sc, path, type, aux, locked, 5, Fork.DATA, kb[0] & 0xFF, u16(kb, 1),
				u24(kb, 5));
			int rEof = u24(kb, 0x105);
			if (rEof > 0) {
				String rPath = path + RESOURCE_SUFFIX;
				sc.usedPaths.add(rPath.toLowerCase(Locale.ROOT));
				addFork(dev, sc, rPath, type, aux, locked, 5, Fork.RESOURCE, kb[0x100] & 0xFF,
					u16(kb, 0x101), rEof);
			}
			return;
		}
		addFork(dev, sc, path, type, aux, locked, st, Fork.DATA, st, key, eof);
	}

	private static void addFork(Blocks dev, Scan sc, String path, int type, int aux,
			boolean locked, int memberStorage, Fork fork, int forkStorage, int key, int eof) {
		if (forkStorage < 1 || forkStorage > 3) {
			sc.problem(false, path + ": bad fork storage type " + forkStorage);
			return;
		}
		if (eof > 0 && (key < 2 || key >= sc.totalBlocks)) {
			sc.problem(false, path + ": fork key block " + key + " out of range");
			return;
		}
		byte[] data = readFork(dev, sc, path, forkStorage, key, eof);
		if (data != null) {
			sc.members.add(new Member(path, type, aux, locked, memberStorage, fork, data));
		}
	}

	// ------------------------------------------------------------------
	// File contents
	// ------------------------------------------------------------------

	private static byte[] readFork(Blocks dev, Scan sc, String path, int st, int key, int eof) {
		if (eof == 0 || !sc.readData) {
			return new byte[0];
		}
		if (sc.budget < eof) {
			sc.problem(false, path + ": skipped, decoded size budget exhausted");
			return null;
		}
		sc.budget -= eof;
		byte[] out = new byte[eof];
		int need = (eof + BLOCK_SIZE - 1) / BLOCK_SIZE;
		if (st == 1) {
			if (need > 1) {
				sc.problem(false, path + ": seedling with EOF beyond one block");
			}
			copyBlock(dev, sc, path, key, out, 0);
		}
		else if (st == 2) {
			if (need > 256) {
				sc.problem(false, path + ": sapling with EOF beyond 256 blocks");
			}
			indexInto(dev, sc, path, key, out, 0, Math.min(need, 256));
		}
		else {
			if (need > 256 * 128) {
				sc.problem(false, path + ": tree with EOF beyond 128 index blocks");
			}
			byte[] master = dev.get(key);
			int indexes = Math.min((need + 255) / 256, 128);
			for (int m = 0; m < indexes && master != null; m++) {
				int ptr = (master[m] & 0xFF) | (master[256 + m] & 0xFF) << 8;
				if (ptr != 0) {
					indexInto(dev, sc, path, ptr, out, m * 256, Math.min(256, need - m * 256));
				}
			}
		}
		return out;
	}

	private static void indexInto(Blocks dev, Scan sc, String path, int indexBlock, byte[] out,
			int firstBlock, int count) {
		if (indexBlock < 2 || indexBlock >= sc.totalBlocks) {
			sc.problem(false, path + ": index block " + indexBlock + " out of range");
			return;
		}
		byte[] idx = dev.get(indexBlock);
		if (idx == null) {
			return;
		}
		for (int i = 0; i < count; i++) {
			int ptr = (idx[i] & 0xFF) | (idx[256 + i] & 0xFF) << 8;
			copyBlock(dev, sc, path, ptr, out, firstBlock + i);
		}
	}

	private static void copyBlock(Blocks dev, Scan sc, String path, int ptr, byte[] out,
			int blockIndex) {
		if (ptr == 0) {
			return;
		}
		if (ptr < 2 || ptr >= sc.totalBlocks) {
			sc.problem(false, path + ": data block " + ptr + " out of range");
			return;
		}
		byte[] b = dev.get(ptr);
		int at = blockIndex * BLOCK_SIZE;
		if (b != null && at < out.length) {
			System.arraycopy(b, 0, out, at, Math.min(BLOCK_SIZE, out.length - at));
		}
	}
}
