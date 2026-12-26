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
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import retromachines.cpu.Nmos6502;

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
 * {@code $A851}). That list is not decoded: the stage is <i>run</i> (grm-1.10.42), on
 * {@link Nmos6502}, from {@code $0801} with only the hardware-facing routines replaced
 * (the track readers, seeks and delay loops of {@code BOOT0} and of the stage, and the monitor
 * ROM, see {@link #recoverBoot2}). The pages its own track reader fills, at the moment it jumps
 * out of the loader into the game, are the {@code BOOT2} members.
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

	private static final int STAGE_ENTRY = 0xA806;
	private static final int BOOT0_SEEK = 0x09C8;
	private static final int BOOT0_DELAY = 0x0A05;
	private static final int STAGE_READ = 0xBF1F;
	private static final int STAGE_SEEK = 0xBCD4;
	private static final int STAGE_DELAY = 0xBD11;
	private static final int STAGE_PAGE_TABLE = 0xBF64;
	private static final int STAGE_HALF_TRACK = 0xBC0C;
	private static final int STAGE_BUSY = 0xBC0D;
	private static final int STEP_BUDGET = 5_000_000;
	/** The routine bytes the stage hooks stand in for, checked before they are installed. */
	private static final int[][] STAGE_ROUTINES = {
		{ STAGE_READ, 0xA0, 0x0F, 0xB9, 0x64, 0xBF, 0x18, 0x65, 0x3E },
		{ STAGE_SEEK, 0x0A, 0x85, 0x4A, 0xAD, 0x0C, 0xBC },
		{ STAGE_DELAY, 0xA9, 0x28, 0x38, 0x48, 0xE9, 0x01, 0xD0, 0xFC, 0x68, 0xE9, 0x01, 0xD0, 0xF6,
			0x60 } };

	private static final int LDA_IMM = 0xA9;
	private static final int STA_ZP = 0x85;
	private static final int PHA = 0x48;
	private static final int JSR = 0x20;
	private static final int JMP = 0x4C;

	/** sha256 of the DOS 3.3 boot sector's load loop, {@code $0801-$0838}. */
	private static final String DOS33_LOOP_SHA256 =
		"3812f21f054388341ba2378ad9355e1e3707d18330dce3e168703dfaa7469e39";
	/**
	 * sha256 of the stock DOS 3.3 RWTS code ({@link #dos33CodeSha256}): as INIT writes it, loaded at
	 * $B600, and as the System Master has it, loaded at $3600. Each is what several unrelated disks
	 * have in common (grm-1.10.45); disks with a patched RWTS differ.
	 */
	private static final Set<String> DOS33_STAGE_SHA256 =
		Set.of("7ab91c20e77a6d124df75ea098c8d4804644e6300e95d9875fa336a890e8702c",
			"8eed8f9022f2b8ccff25d8c81823e776770e29668e9f1c7f97d5f3cbf00cdc65");
	/**
	 * The code in the stage, as {start, end} offsets from $B600. Left out, because it differs between
	 * stock disks: the copy of the boot sector, the page of settings INIT saves, the sector buffers
	 * ($BB00-$BC55), the format map ($BFA8-$BFB7) and the unused gaps.
	 */
	private static final int[][] DOS33_CODE = { { 0x200, 0x3FD }, { 0x400, 0x469 },
		{ 0x496, 0x500 }, { 0x656, 0x6DF }, { 0x700, 0x9A8 }, { 0x9B8, 0x9C8 } };
	private static final int DOS33_LOOP_END = 0x39;
	private static final int DOS33_SECTOR_TABLE = 0x4D;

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
		String base = AppleBootImage.baseName(name);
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
		String base = AppleBootImage.baseName(name);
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
		return stages(memory, loaded, entry, "BOOT1");
	}

	/**
	 * The stage a DOS 3.3 {@code BOOT0} reads (grm-1.10.45): RWTS and the rest of track 0. Its
	 * loop ({@code $081F-$0836}) reads physical sector {@code T[x]} ({@code T} at {@code $084D})
	 * to page {@code P + x}, for x from N down to 0, with {@code P} in {@code $08FE} and N in
	 * {@code $08FF}. It then adds 2 to the page it counted down to and jumps through
	 * {@code $08FD}, so the entry is in page {@code P + 1}; a boot sector that leaves another way
	 * gives a stage with no entry. Empty when the loop is not DOS 3.3's, the parameters are out
	 * of range, or the stage is the stock one.
	 */
	static List<Stage> recoverDos33(AppleDskImage image, byte[] boot0) {
		return recoverDos33(image, boot0, DOS33_LOOP_SHA256, DOS33_STAGE_SHA256);
	}

	/** {@link #recoverDos33(AppleDskImage, byte[])} against other hashes: the test seam. */
	static List<Stage> recoverDos33(AppleDskImage image, byte[] boot0, String loopSha256,
			Set<String> stageSha256) {
		if (boot0 == null || boot0.length != AppleDskImage.SECTOR_SIZE ||
			!loopSha256.equals(sha256(boot0, 1, DOS33_LOOP_END - 1))) {
			return List.of();
		}
		int page = boot0[0xFE] & 0xFF;
		int last = boot0[0xFF] & 0xFF;
		// The pages must be RAM above the boot sector and below the I/O space.
		if (last >= AppleDskImage.SECTORS_PER_TRACK || page < 0x09 || page + last >= 0xC0) {
			return List.of();
		}
		byte[] data = new byte[(last + 1) * AppleDskImage.SECTOR_SIZE];
		for (int x = 0; x <= last; x++) {
			int physical = boot0[DOS33_SECTOR_TABLE + x] & 0xFF;
			if (physical >= AppleDskImage.SECTORS_PER_TRACK) {
				return List.of();
			}
			System.arraycopy(image.sector(0, AppleBootImage.dosSectorOf(physical)), 0, data,
				x * AppleDskImage.SECTOR_SIZE, AppleDskImage.SECTOR_SIZE);
		}
		if (stageSha256.contains(dos33CodeSha256(data))) {
			return List.of();
		}
		int load = page << 8;
		// INC $08FE twice at $0839, then JMP ($08FD) at $084A.
		boolean stockExit = word(boot0, 0x39) == 0xFEEE && word(boot0, 0x3B) == 0xEE08 &&
			word(boot0, 0x3D) == 0x08FE && word(boot0, 0x4A) == 0xFD6C && boot0[0x4C] == 0x08;
		int entry = stockExit ? (page + 1) << 8 | (boot0[0xFD] & 0xFF) : -1;
		if (entry >= load + data.length) {
			entry = -1;
		}
		String name = "BOOT1" + (entry < 0 ? "" : String.format(Locale.ROOT, "_%04X", entry)) +
			String.format(Locale.ROOT, "#06%04X", load);
		return List.of(new Stage(name, load, data, entry));
	}

	/**
	 * The later stage, by running the loader (grm-1.10.42): {@code BOOT0} runs from {@code $0801}
	 * with its disk routines hooked (track read {@code $0C00}, seek {@code $09C8}, delay
	 * {@code $0A05}); once it enters the stage at {@code $A806}, the stage's own routines are
	 * hooked instead (read the current track {@code $BF1F}, seek {@code $BCD4}, delay
	 * {@code $BD11}) after their bytes are checked, and monitor ROM calls return at once. The run
	 * ends when the PC leaves {@code $A000-$BFFF} into a page a stage read filled, which is the
	 * game's entry. The members are the contiguous page runs the <i>stage's</i> reads filled, as
	 * they stand then, named {@code BOOT2_<entry>#06<load>} for the run holding the entry and
	 * {@code BOOT2#06<load>} for the others. Empty when the loader is unknown, a hook site
	 * differs, the run hits BRK, an undocumented opcode or {@value #STEP_BUDGET} steps, or the
	 * entry is not inside a filled run.
	 */
	static List<Stage> recoverBoot2(AppleDskImage image, byte[] boot0) {
		return recoverBoot2(image, boot0, EA_ROUTINES_SHA256);
	}

	/** {@link #recoverBoot2(AppleDskImage, byte[])} against another routines hash: the test seam. */
	static List<Stage> recoverBoot2(AppleDskImage image, byte[] boot0, String routinesSha256) {
		if (boot0 == null || boot0.length < ROUTINES_END - AppleBootImage.LOAD_ADDRESS ||
			!routinesSha256.equals(routinesSha256(boot0))) {
			return List.of();
		}
		BootMachine m = new BootMachine(image);
		System.arraycopy(boot0, 0, m.memory, AppleBootImage.LOAD_ADDRESS, boot0.length);
		m.memory[0x2B] = 0x60;
		m.cpu.setS(0xFF);
		m.cpu.setPc(AppleBootImage.ENTRY);
		for (int steps = 0; steps < STEP_BUDGET; steps++) {
			int pc = m.cpu.pc();
			if (pc == STAGE_ENTRY && !m.stageEntered) {
				if (!m.enterStage()) {
					return List.of();
				}
			}
			if (m.hook(pc)) {
				if (m.failed) {
					return List.of();
				}
				continue;
			}
			if (m.stageEntered && pc < 0xA000 &&
				m.stageFilled[pc >> 8]) {
				return stages(m.memory, m.stageFilled, pc, "BOOT2");
			}
			if (!m.cpu.step()) {
				return List.of();
			}
		}
		return List.of();
	}

	/** Memory, the {@link Nmos6502} on it, and the loader's hooks. */
	private static final class BootMachine implements Nmos6502.Bus {
		final AppleDskImage image;
		final byte[] memory = new byte[0x10000];
		final boolean[] stageFilled = new boolean[0x100];
		final Nmos6502 cpu = new Nmos6502(this);
		boolean stageEntered;
		boolean failed;
		private boolean keyGiven;

		BootMachine(AppleDskImage image) {
			this.image = image;
		}

		@Override
		public int read(int addr) {
			if (addr >= 0xC000 && addr < 0xC100) {
				boolean key = addr == 0xC000 && !keyGiven;
				keyGiven |= key;
				return key ? 0x8D : 0;
			}
			return memory[addr] & 0xFF;
		}

		@Override
		public void write(int addr, int value) {
			if (addr < 0xC000 || addr >= 0xC100) {
				memory[addr] = (byte) value;
			}
		}

		/** The stage is entered: its routines must be the ones the hooks stand in for. */
		boolean enterStage() {
			for (int[] r : STAGE_ROUTINES) {
				for (int i = 1; i < r.length; i++) {
					if ((memory[r[0] + i - 1] & 0xFF) != r[i]) {
						return false;
					}
				}
			}
			stageEntered = true;
			return true;
		}

		/** Replace the routine at {@code pc} if it is a hooked one; true when it was. */
		boolean hook(int pc) {
			if (pc >= 0xD000) {
				cpu.rts();
				return true;
			}
			if (!stageEntered && pc == AppleBootStages.READ_TRACK) {
				readTrack(cpu.a(), AppleBootStages.PAGE_TABLE, false);
			}
			else if (stageEntered && pc == STAGE_READ) {
				readTrack(read(STAGE_HALF_TRACK) >> 1, STAGE_PAGE_TABLE, true);
				memory[STAGE_BUSY] = 0;
			}
			else if (stageEntered && pc == STAGE_SEEK) {
				memory[STAGE_HALF_TRACK] = (byte) (cpu.a() * 2);
			}
			else if ((!stageEntered && (pc == BOOT0_SEEK || pc == BOOT0_DELAY)) ||
				(stageEntered && pc == STAGE_DELAY)) {
				// Nothing to do: just return (BOOT0's delay pops the address it pushed).
			}
			else {
				return false;
			}
			cpu.rts();
			return true;
		}

		private void readTrack(int track, int table, boolean fromStage) {
			if (track >= AppleDskImage.TRACKS) {
				failed = true;
				return;
			}
			int base = memory[PAGE_POINTER] & 0xFF;
			for (int p = 0; p < AppleDskImage.SECTORS_PER_TRACK; p++) {
				int page = (base + (memory[table + p] & 0xFF)) & 0xFF;
				byte[] s = image.sector(track, AppleBootImage.dosSectorOf(p));
				System.arraycopy(s, 0, memory, page << 8, AppleDskImage.SECTOR_SIZE);
				stageFilled[page] |= fromStage;
			}
		}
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

	private static List<Stage> stages(byte[] memory, boolean[] loaded, int entry, String prefix) {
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
			String name = prefix + (inside ? String.format(Locale.ROOT, "_%04X", entry) : "") +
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

	/** sha256 of the {@link #DOS33_CODE} parts of a stage, or "" when it is too short for them. */
	static String dos33CodeSha256(byte[] stage) {
		if (stage.length < 0xA00) {
			return "";
		}
		ByteArrayOutputStream code = new ByteArrayOutputStream();
		for (int[] part : DOS33_CODE) {
			code.write(stage, part[0], part[1] - part[0]);
		}
		return sha256(code.toByteArray(), 0, code.size());
	}

	static String sha256(byte[] b, int offset, int length) {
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
