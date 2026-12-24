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

import java.io.ByteArrayOutputStream;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Pure-logic parser for Apple DOS 3.3 140K disk images (bead grm-1.10.5). Imports nothing from
 * {@code ghidra.*}; {@link Dos33FileSystem} is the thin Ghidra adapter. Sector access is
 * {@link AppleDskImage}'s, shared with the ProDOS bead.
 * <p>
 * <b>Layout.</b> VTOC at track 17 sector 0 (bytes 1-2 = first catalog sector, {@code $34} = tracks
 * per disk = 35, {@code $35} = sectors per track = 16). The catalog is a sector chain (next
 * track/sector at bytes 1-2, 0/0 ends) of 7 entries of 35 bytes from offset {@code $0B}: first
 * track/sector-list sector, type byte (bit 7 locked; {@code $00} T, {@code $01} I, {@code $02} A,
 * {@code $04} B, {@code $08} S, {@code $10} R, {@code $20} new A, {@code $40} new B), 30 name bytes
 * (high-bit ASCII, padded with {@code $A0}), 2-byte sector count. First byte {@code $FF} is a
 * deleted entry and {@code $00} an unused one; both are skipped. T/S list sectors hold the next
 * list at bytes 1-2 and 122 track/sector pairs from {@code $0C}; 0/0 is a sparse hole, which only
 * means something for T files.
 * <p>
 * <b>Sector order is detected from content</b> ({@link #parse}): the VTOC cannot decide it,
 * because sector 0 maps to itself in both orders and so a VTOC passes both ways on every DOS 3.3
 * disk. Each order is scored by walking the whole catalog chain and every file's T/S list chain;
 * links that leave the disk, loops and unknown type bytes are <em>hard</em> breaks, implausible
 * list headers and non-high-bit name characters are <em>soft</em> ones. The order with the fewest
 * breaks wins; on a tie the order the file extension implies (ProDOS order for {@code .po}), else
 * DOS. {@link #order()} and {@link #score} expose the decision.
 * <p>
 * <b>Member naming and content (the contract with the program loader, grm-1.10.4, and the ProDOS
 * file system, grm-1.10.6).</b> Members are named CiderPress style {@code NAME#TTAAAA}: two hex
 * digits of ProDOS file type, four of aux type, upper-case hex.
 * <ul>
 * <li>B (and new B) is {@code #06AAAA}, AAAA the load address from the file's 4-byte header
 * (address word, length word). The content is the data without that header, truncated to the
 * header length (clamped to the bytes present).
 * <li>A (and new A), Applesoft, is {@code #FC0801}; I, Integer BASIC, is {@code #FA0000}. Content
 * is the data after the 2-byte length word, truncated to that length.
 * <li>T is {@code #040000}: the raw sector data up to the first {@code $00} byte.
 * <li>S, R and anything else is {@code #000000}, raw.
 * </ul>
 */
public final class Dos33Image {

	private static final int VTOC_TRACK = 17;
	private static final int MIN_FILES_WITH_BROKEN_CATALOG = 8;
	private static final int MAX_CATALOG_SECTORS = 560;
	private static final int MAX_LIST_SECTORS = 600;
	private static final int ENTRIES_PER_SECTOR = 7;
	private static final int ENTRY_SIZE = 35;
	private static final int FIRST_ENTRY = 0x0B;
	private static final int NAME_LENGTH = 30;
	private static final int PAIRS_PER_LIST = 122;
	private static final int FIRST_PAIR = 0x0C;

	/** The DOS 3.3 file kinds. */
	public enum Kind {
		T(0x04, 0x0000), I(0xFA, 0x0000), A(0xFC, 0x0801), B(0x06, 0x0000), S(0x00, 0x0000),
		R(0x00, 0x0000);

		/** ProDOS file type, and the aux type unless the file supplies it (B). */
		public final int proDosType;
		public final int fixedAux;

		Kind(int type, int aux) {
			this.proDosType = type;
			this.fixedAux = aux;
		}
	}

	/** One successfully read file. {@code fileName} ({@code NAME#TTAAAA}) is unique in the image. */
	public static final class Member {
		private final String fileName;
		private final Kind kind;
		private final boolean locked;
		private final int auxType;
		private final byte[] data;

		Member(String fileName, Kind kind, boolean locked, int auxType, byte[] data) {
			this.fileName = fileName;
			this.kind = kind;
			this.locked = locked;
			this.auxType = auxType;
			this.data = data;
		}

		public String fileName() {
			return fileName;
		}

		public Kind kind() {
			return kind;
		}

		public boolean locked() {
			return locked;
		}

		/** ProDOS file type this member is exposed as. */
		public int proDosType() {
			return kind.proDosType;
		}

		/** ProDOS aux type this member is exposed as (the load address for B). */
		public int auxType() {
			return auxType;
		}

		/** The member's bytes (shared, not copied; callers must not modify). */
		public byte[] data() {
			return data;
		}
	}

	/** How badly one sector order reads as a DOS 3.3 disk; lower is better. */
	public static final class Score {
		/** True when the VTOC at 17/0 is sane in this order. Nothing else is meaningful if false. */
		public final boolean vtocOk;
		/** Out-of-range links, loops, unknown type bytes. */
		public final int hard;
		/** The part of {@link #hard} that is catalog-chain damage rather than one file's. */
		public final int catalogHard;
		/** Implausible T/S list headers, names with non-high-bit bytes, odd VTOC fields. */
		public final int soft;
		/** Live (not deleted) catalog entries seen. */
		public final int liveFiles;

		Score(boolean vtocOk, int hard, int catalogHard, int soft, int liveFiles) {
			this.vtocOk = vtocOk;
			this.hard = hard;
			this.catalogHard = catalogHard;
			this.soft = soft;
			this.liveFiles = liveFiles;
		}

		public int total() {
			return hard + soft;
		}

		/**
		 * True when the catalog chain is intact and a file exists, and at most one live entry in
		 * four is broken: real disks carry the odd junk entry (copy-protection or label entries
		 * with an impossible type byte or T/S list): Oregon Trail has one in 43, Gemstone Warrior
		 * two in 30. The wrong sector order breaks nearly every file, so this stays far from it.
		 * One break in the catalog chain counts like a broken file when there are enough files to
		 * judge by: Gemstone Warrior's last catalog sector, past its files, is overwritten
		 * (grm-1.10.44).
		 */
		public boolean clean() {
			return vtocOk && liveFiles > 0 && hard * 4 <= liveFiles &&
				(catalogHard == 0 || liveFiles >= MIN_FILES_WITH_BROKEN_CATALOG);
		}
	}

	private static final class FileScan {
		Kind kind;
		boolean locked;
		byte[] name;
		int count;
		int listSectors;
		boolean ok = true;
		String problem;
		/** track<<8|sector per pair position, 0 for a hole. */
		final List<Integer> pairs = new ArrayList<>();
	}

	private static final class Scan {
		boolean vtocOk;
		int hard;
		int catalogHard;
		int soft;
		final List<FileScan> files = new ArrayList<>();

		Score score() {
			return new Score(vtocOk, hard, catalogHard, soft, files.size());
		}
	}

	private final AppleDskImage image;
	private final Score score;
	private final Score otherScore;
	private final List<Member> members = new ArrayList<>();
	private final List<String> problems = new ArrayList<>();

	private Dos33Image(AppleDskImage image, Score score, Score otherScore) {
		this.image = image;
		this.score = score;
		this.otherScore = otherScore;
	}

	public List<Member> members() {
		return members;
	}

	/** Human-readable notes for files that were skipped or failed. */
	public List<String> problems() {
		return problems;
	}

	/** The sector order chosen from content. */
	public AppleDskImage.Order order() {
		return image.order();
	}

	/** The image under the chosen order, for reuse by callers that read raw sectors. */
	public AppleDskImage image() {
		return image;
	}

	/** The chosen order's score. */
	public Score score() {
		return score;
	}

	/** The score of the order that was not chosen. */
	public Score otherOrderScore() {
		return otherScore;
	}

	// ------------------------------------------------------------------
	// Parse / probe
	// ------------------------------------------------------------------

	/** Strict check used by the filesystem probe: 143360 bytes that read cleanly in some order. */
	public static boolean looksLikeDos33(byte[] bytes) {
		Score s = score(bytes, AppleDskImage.Order.DOS);
		if (s != null && s.clean()) {
			return true;
		}
		s = score(bytes, AppleDskImage.Order.PRODOS);
		return s != null && s.clean();
	}

	/** Scores {@code bytes} read in {@code order}; null when the size is wrong. */
	public static Score score(byte[] bytes, AppleDskImage.Order order) {
		AppleDskImage img = AppleDskImage.of(bytes, order);
		return img == null ? null : scan(img).score();
	}

	/** Parses with no extension hint (ties go to DOS order). */
	public static Dos33Image parse(byte[] bytes) {
		return parse(bytes, false);
	}

	/**
	 * Detects the sector order and reads every file. {@code preferProdosOrder} only breaks a tie
	 * (pass true for {@code .po}). Returns null when the size is wrong or neither order has a
	 * sane VTOC; per-file problems land in {@link #problems()}.
	 */
	public static Dos33Image parse(byte[] bytes, boolean preferProdosOrder) {
		AppleDskImage dos = AppleDskImage.of(bytes, AppleDskImage.Order.DOS);
		if (dos == null) {
			return null;
		}
		AppleDskImage po = AppleDskImage.of(bytes, AppleDskImage.Order.PRODOS);
		Scan sDos = scan(dos);
		Scan sPo = scan(po);
		boolean usePo;
		if (sDos.vtocOk != sPo.vtocOk) {
			usePo = sPo.vtocOk;
		}
		else if (!sDos.vtocOk) {
			return null;
		}
		else if (sDos.hard + sDos.soft == sPo.hard + sPo.soft) {
			usePo = preferProdosOrder;
		}
		else {
			usePo = sPo.hard + sPo.soft < sDos.hard + sDos.soft;
		}
		Scan chosen = usePo ? sPo : sDos;
		Dos33Image d = new Dos33Image(usePo ? po : dos, chosen.score(),
			(usePo ? sDos : sPo).score());
		d.readFiles(chosen);
		return d;
	}

	private static Scan scan(AppleDskImage img) {
		Scan sc = new Scan();
		byte[] v = img.sector(VTOC_TRACK, 0);
		int t = v[1] & 0xff;
		int s = v[2] & 0xff;
		if (t < 1 || !AppleDskImage.inRange(t, s) || (v[0x34] & 0xff) != AppleDskImage.TRACKS ||
			(v[0x35] & 0xff) != AppleDskImage.SECTORS_PER_TRACK) {
			return sc;
		}
		sc.vtocOk = true;
		if ((v[0x27] & 0xff) != PAIRS_PER_LIST) {
			sc.soft++;
		}
		Set<Integer> seen = new HashSet<>();
		for (int n = 0; n < MAX_CATALOG_SECTORS; n++) {
			if (!seen.add(t << 8 | s)) {
				sc.hard++;
		sc.catalogHard++;
				return sc;
			}
			byte[] cat = img.sector(t, s);
			for (int i = 0; i < ENTRIES_PER_SECTOR; i++) {
				int off = FIRST_ENTRY + i * ENTRY_SIZE;
				int first = cat[off] & 0xff;
				if (first == 0x00 || first == 0xFF) {
					continue;
				}
				scanEntry(img, sc, cat, off);
			}
			int nt = cat[1] & 0xff;
			int ns = cat[2] & 0xff;
			if (nt == 0 && ns == 0) {
				return sc;
			}
			if (nt == 0 || !AppleDskImage.inRange(nt, ns)) {
				sc.hard++;
		sc.catalogHard++;
				return sc;
			}
			t = nt;
			s = ns;
		}
		sc.hard++;
		sc.catalogHard++;
		return sc;
	}

	private static Kind kindOf(int type) {
		switch (type & 0x7f) {
			case 0x00:
				return Kind.T;
			case 0x01:
				return Kind.I;
			case 0x02:
			case 0x20:
				return Kind.A;
			case 0x04:
			case 0x40:
				return Kind.B;
			case 0x08:
				return Kind.S;
			case 0x10:
				return Kind.R;
			default:
				return null;
		}
	}

	private static void scanEntry(AppleDskImage img, Scan sc, byte[] cat, int off) {
		FileScan f = new FileScan();
		int type = cat[off + 2] & 0xff;
		f.kind = kindOf(type);
		f.locked = (type & 0x80) != 0;
		f.name = new byte[NAME_LENGTH];
		System.arraycopy(cat, off + 3, f.name, 0, NAME_LENGTH);
		f.count = (cat[off + 33] & 0xff) | (cat[off + 34] & 0xff) << 8;
		sc.files.add(f);
		if (f.kind == null) {
			sc.hard++;
			f.ok = false;
			f.problem = String.format("unknown file type byte $%02X", type);
			return;
		}
		for (byte b : f.name) {
			if (b >= 0) {
				sc.soft++;
				break;
			}
		}
		int t = cat[off] & 0xff;
		int s = cat[off + 1] & 0xff;
		if (t == 0 && s == 0) {
			checkCount(sc, f);
			return;
		}
		Set<Integer> seen = new HashSet<>();
		for (int n = 0; n < MAX_LIST_SECTORS; n++) {
			if (!AppleDskImage.inRange(t, s)) {
				sc.hard++;
				f.ok = false;
				f.problem = "T/S list link " + t + "/" + s + " is out of range";
				return;
			}
			if (!seen.add(t << 8 | s)) {
				sc.hard++;
				f.ok = false;
				f.problem = "T/S list chain loops at " + t + "/" + s;
				return;
			}
			byte[] l = img.sector(t, s);
			f.listSectors++;
			boolean odd = l[0] != 0 || l[3] != 0 || l[4] != 0;
			for (int i = 7; i <= 0x0B; i++) {
				odd |= l[i] != 0;
			}
			if (odd) {
				sc.soft++;
			}
			boolean badPair = false;
			for (int i = 0; i < PAIRS_PER_LIST; i++) {
				int pt = l[FIRST_PAIR + 2 * i] & 0xff;
				int ps = l[FIRST_PAIR + 2 * i + 1] & 0xff;
				if (pt != 0 || ps != 0) {
					badPair |= !AppleDskImage.inRange(pt, ps);
				}
				f.pairs.add(pt << 8 | ps);
			}
			if (badPair) {
				sc.hard++;
				f.ok = false;
				f.problem = "data sector link out of range in T/S list " + t + "/" + s;
				return;
			}
			int nt = l[1] & 0xff;
			int ns = l[2] & 0xff;
			if (nt == 0 && ns == 0) {
				checkCount(sc, f);
				return;
			}
			t = nt;
			s = ns;
		}
		sc.hard++;
		f.ok = false;
		f.problem = "T/S list chain too long";
	}

	/**
	 * Compares the data sectors the T/S lists name with the entry's sector count (which includes
	 * the list sectors). A file that claims data but whose lists name none is a hard break: it is
	 * what the wrong sector order reads, since most sectors read as zeros there. Any other
	 * disagreement is soft (stale counts exist on real disks).
	 */
	private static void checkCount(Scan sc, FileScan f) {
		int nonzero = 0;
		for (int p : f.pairs) {
			if (p != 0) {
				nonzero++;
			}
		}
		int expected = f.count - f.listSectors;
		if (expected > 0 && nonzero == 0) {
			sc.hard++;
			f.ok = false;
			f.problem = "entry claims " + f.count + " sectors but its T/S lists name no data";
		}
		else if (nonzero != Math.max(expected, 0)) {
			sc.soft++;
		}
	}

	// ------------------------------------------------------------------
	// Files
	// ------------------------------------------------------------------

	private void readFiles(Scan sc) {
		Set<String> used = new HashSet<>();
		for (FileScan f : sc.files) {
			String base = sanitizeName(f.name);
			if (!f.ok) {
				problems.add(base + ": " + f.problem);
				continue;
			}
			byte[] raw = readData(f);
			Kind kind = f.kind;
			byte[] data;
			int aux = kind.fixedAux;
			switch (kind) {
				case B:
					if (raw.length < 4) {
						problems.add(base + ": B file shorter than its 4-byte header");
						continue;
					}
					aux = (raw[0] & 0xff) | (raw[1] & 0xff) << 8;
					data = strip(raw, 4, (raw[2] & 0xff) | (raw[3] & 0xff) << 8);
					break;
				case A:
				case I:
					if (raw.length < 2) {
						problems.add(base + ": " + kind + " file shorter than its length word");
						continue;
					}
					data = strip(raw, 2, (raw[0] & 0xff) | (raw[1] & 0xff) << 8);
					break;
				case T:
					int end = 0;
					while (end < raw.length && raw[end] != 0) {
						end++;
					}
					data = java.util.Arrays.copyOf(raw, end);
					break;
				default:
					data = raw;
					break;
			}
			String name = uniqueName(base, kind.proDosType, aux, used);
			members.add(new Member(name, kind, f.locked, aux, data));
		}
	}

	/** Bytes after a {@code skip}-byte header, at most {@code length} of them and what exists. */
	private static byte[] strip(byte[] raw, int skip, int length) {
		int n = Math.min(length, raw.length - skip);
		return java.util.Arrays.copyOfRange(raw, skip, skip + n);
	}

	/**
	 * The file's sector data in list order. Stops at the file's sector count (the entry's count
	 * less its list sectors) when that is plausible; T files keep holes as zero sectors up to the
	 * last real sector, other kinds just skip them.
	 */
	private byte[] readData(FileScan f) {
		int limit = f.count - f.listSectors;
		int last = -1;
		for (int i = 0; i < f.pairs.size(); i++) {
			if (f.pairs.get(i) != 0) {
				last = i;
			}
		}
		ByteArrayOutputStream out = new ByteArrayOutputStream();
		int real = 0;
		for (int i = 0; i <= last; i++) {
			if (limit > 0 && real >= limit) {
				break;
			}
			int p = f.pairs.get(i);
			if (p == 0) {
				if (f.kind == Kind.T) {
					out.write(new byte[AppleDskImage.SECTOR_SIZE], 0, AppleDskImage.SECTOR_SIZE);
				}
				continue;
			}
			byte[] sec = image.sector(p >> 8, p & 0xff);
			out.write(sec, 0, sec.length);
			real++;
		}
		return out.toByteArray();
	}

	private static String uniqueName(String base, int type, int aux, Set<String> used) {
		String suffix = String.format("#%02X%04X", type, aux);
		String name = base + suffix;
		int n = 2;
		while (!used.add(name.toLowerCase(Locale.ROOT))) {
			name = base + "~" + n++ + suffix;
		}
		return name;
	}

	// ------------------------------------------------------------------
	// Names
	// ------------------------------------------------------------------

	private static final String HOSTILE = "/\\:*?\"<>|#";

	/**
	 * Converts a 30-byte DOS 3.3 catalog name to a host-safe base name: high bit stripped,
	 * trailing spaces (and dots) trimmed, control characters and path-hostile characters (and the
	 * {@code #} that starts the type suffix) replaced by {@code _}. Never empty.
	 */
	static String sanitizeName(byte[] name) {
		StringBuilder sb = new StringBuilder();
		for (byte raw : name) {
			int b = raw & 0x7f;
			char c = (char) b;
			if (b < 0x20 || b == 0x7f || HOSTILE.indexOf(c) >= 0) {
				c = '_';
			}
			sb.append(c);
		}
		String s = sb.toString().stripTrailing();
		while (s.endsWith(".")) {
			s = s.substring(0, s.length() - 1).stripTrailing();
		}
		return s.isEmpty() ? "UNNAMED" : s;
	}
}
