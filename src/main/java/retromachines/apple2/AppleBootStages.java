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

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The stage a recognized boot loader reads after {@code BOOT0} (bead grm-1.10.41). Pure logic.
 * <p>
 * <b>Why there is no per-game table.</b> As with the C64's {@code EaBootImage}, the load list
 * is in the loader's own code, so it is read from there and works for every disk that carries
 * the loader. Today one loader is known: the five-sector {@code BOOT0} of the Electronic Arts
 * titles as cracked by 4am and san inc (Adventure Construction Set, Ali Baba, Archon, Marble
 * Madness, Return of Heracles, Seven Cities of Gold, The Bard's Tale; the same bytes on each).
 * <ul>
 * <li>It is recognized by its track reader and the routines it calls ({@code $0900-$0C57}), by
 * sha256. The call list in front of them may differ; it is parsed, not compared.</li>
 * <li>{@code $0C00} seeks to track A and reads all 16 sectors of it, physical sector
 * {@code p} (from the address field) to page {@code $3E + T[p]}, with {@code T} the 16-byte
 * table at {@code $0C48}. On these disks {@code T[p] = 15 - dos(p)}: DOS 3.3 order backwards.</li>
 * <li>The code from {@code $0804} up to its first {@code JMP} sets the page
 * ({@code LDA #pp / STA $3E}), reads a track ({@code LDA #tt / JSR $0C00}) and pushes a return
 * address ({@code LDA #hi / PHA ... LDA #lo / PHA}); its last routine ends in {@code RTS}, which
 * enters the stage at that address + 1. On these disks: track 2 to {@code $B000}, track 1 to
 * {@code $A000}, entered at {@code $A806}.</li>
 * </ul>
 * What the stage at {@code $A806} loads next is driven by a byte list after its code (from
 * {@code $A851}) and is not decoded.
 */
final class AppleBootStages {

	/** One contiguous run of pages the loader fills. {@code entry} is -1 when not inside it. */
	// Never compared or hashed: the file system stores data as the member's bytes.
	@SuppressWarnings("ArrayRecordComponent")
	record Stage(String name, int loadAddress, byte[] data, int entry) {
	}

	/** sha256 of {@code $0900-$0C57} of the known loader. */
	private static final String EA_ROUTINES_SHA256 =
		"c8017b8e41cb75cd6e5c3888c74ef9cdf9b3483aacc1b693c3316432eab2f532";
	private static final int ROUTINES_START = 0x0900;
	private static final int ROUTINES_END = 0x0C58;
	private static final int READ_TRACK = 0x0C00;
	private static final int PAGE_TABLE = 0x0C48;
	private static final int CALLS_START = 0x0804;
	private static final int PAGE_POINTER = 0x3E;

	private static final int LDA_IMM = 0xA9;
	private static final int STA_ZP = 0x85;
	private static final int PHA = 0x48;
	private static final int JSR = 0x20;
	private static final int JMP = 0x4C;

	/** {@code BOOT<n>_<entry>#06<load>}: a boot stage the loader enters at {@code entry}. */
	private static final Pattern STAGE_NAME =
		Pattern.compile("BOOT([0-9]+)(?:_([0-9A-F]{4}))?#06([0-9A-F]{4})");

	private AppleBootStages() {
	}

	/**
	 * Where a boot member starts, from its name: {@code $0801} for {@code BOOT0}, the
	 * {@code _XXXX} part for a later stage, else -1 (not a boot member, or one with no entry).
	 * {@code name} may be a path.
	 */
	static int entryOf(String name) {
		if (name == null) {
			return -1;
		}
		String base = name.substring(Math.max(name.lastIndexOf('/'), name.lastIndexOf('\\')) + 1);
		if (base.equals(AppleBootImage.MEMBER_NAME)) {
			return AppleBootImage.ENTRY;
		}
		Matcher m = STAGE_NAME.matcher(base);
		return m.matches() && m.group(2) != null ? Integer.parseInt(m.group(2), 16) : -1;
	}

	/** True for any boot member's name, with or without an entry. */
	static boolean isStageMember(String name) {
		if (name == null) {
			return false;
		}
		String base = name.substring(Math.max(name.lastIndexOf('/'), name.lastIndexOf('\\')) + 1);
		return base.equals(AppleBootImage.MEMBER_NAME) || STAGE_NAME.matcher(base).matches();
	}

	/**
	 * The next stage of {@code boot0} ({@link AppleBootImage#recover}'s bytes at {@code $0800})
	 * read from {@code image}, or an empty list when the loader is not one this class knows.
	 */
	static List<Stage> recover(AppleDskImage image, byte[] boot0) {
		return recover(image, boot0, EA_ROUTINES_SHA256);
	}

	/** {@link #recover(AppleDskImage, byte[])} against another routines hash: the test seam. */
	static List<Stage> recover(AppleDskImage image, byte[] boot0, String routinesSha256) {
		if (boot0 == null || boot0.length < ROUTINES_END - AppleBootImage.LOAD_ADDRESS ||
			!routinesSha256.equals(routinesSha256(boot0))) {
			return List.of();
		}
		byte[] memory = new byte[0x10000];
		boolean[] loaded = new boolean[0x100];
		int page = -1;
		List<Integer> pushes = new ArrayList<>();
		int at = CALLS_START - AppleBootImage.LOAD_ADDRESS;
		while (at + 4 < boot0.length && (boot0[at] & 0xFF) != JMP) {
			int op = boot0[at] & 0xFF;
			int arg = boot0[at + 1] & 0xFF;
			if (op == LDA_IMM && (boot0[at + 2] & 0xFF) == STA_ZP &&
				(boot0[at + 3] & 0xFF) == PAGE_POINTER) {
				page = arg;
				at += 4;
			}
			else if (op == LDA_IMM && (boot0[at + 2] & 0xFF) == PHA) {
				pushes.add(arg);
				at += 3;
			}
			else if (op == LDA_IMM && (boot0[at + 2] & 0xFF) == JSR &&
				word(boot0, at + 3) == READ_TRACK) {
				if (page < 0 || arg >= AppleDskImage.TRACKS) {
					return List.of();
				}
				readTrack(image, boot0, arg, page, memory, loaded);
				at += 5;
			}
			else {
				at++;
			}
		}
		int entry = pushes.size() == 2 ? ((pushes.get(0) << 8 | pushes.get(1)) + 1) & 0xFFFF : -1;
		return stages(memory, loaded, entry);
	}

	private static void readTrack(AppleDskImage image, byte[] boot0, int track, int base,
			byte[] memory, boolean[] loaded) {
		for (int p = 0; p < AppleDskImage.SECTORS_PER_TRACK; p++) {
			int target = (base + (boot0[PAGE_TABLE - AppleBootImage.LOAD_ADDRESS + p] & 0xFF)) &
				0xFF;
			byte[] s = image.sector(track, AppleBootImage.dosSectorOf(p));
			System.arraycopy(s, 0, memory, target << 8, AppleDskImage.SECTOR_SIZE);
			loaded[target] = true;
		}
	}

	private static List<Stage> stages(byte[] memory, boolean[] loaded, int entry) {
		List<Stage> out = new ArrayList<>();
		int p = 0;
		while (p < loaded.length) {
			if (!loaded[p]) {
				p++;
				continue;
			}
			int first = p;
			while (p < loaded.length && loaded[p]) {
				p++;
			}
			int start = first << 8;
			int end = p << 8;
			byte[] data = new byte[end - start];
			System.arraycopy(memory, start, data, 0, data.length);
			boolean inside = entry >= start && entry < end;
			String name = "BOOT1" + (inside ? String.format(Locale.ROOT, "_%04X", entry) : "") +
				String.format(Locale.ROOT, "#06%04X", start);
			out.add(new Stage(name, start, data, inside ? entry : -1));
		}
		return out;
	}

	/** sha256 of {@code $0900-$0C57} of a {@code BOOT0} at least that long. */
	static String routinesSha256(byte[] boot0) {
		return sha256(boot0, ROUTINES_START - AppleBootImage.LOAD_ADDRESS,
			ROUTINES_END - ROUTINES_START);
	}

	private static int word(byte[] b, int at) {
		return (b[at] & 0xFF) | (b[at + 1] & 0xFF) << 8;
	}

	private static String sha256(byte[] b, int offset, int length) {
		try {
			MessageDigest md = MessageDigest.getInstance("SHA-256");
			md.update(b, offset, length);
			return HexFormat.of().formatHex(md.digest());
		}
		catch (NoSuchAlgorithmException e) {
			throw new IllegalStateException(e);
		}
	}
}
