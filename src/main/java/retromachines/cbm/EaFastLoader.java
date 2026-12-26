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
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

/**
 * Recovers the sector chains the Electronic Arts PirateSlayer / PirateBusters fast loader streams
 * from the disk (bead grm-i5zg), so the game's main program becomes importable. Pure logic;
 * imports nothing from {@code ghidra.*}. Port of {@code tools/recon/c64/ea_chains.py}, whose
 * docstring has the drive-side evidence.
 * <p>
 * The chains are not directory files. The drive code (uploaded by the {@code LOADER} file) streams
 * a chain by the ordinary track/sector links: the first sector's bytes 2/3 are the load address
 * and its data starts at byte 4, later sectors' data at byte 2, and a last sector (link track 0 or
 * past 35) delivers {@code link sector} bytes from byte 2, one more than DOS's rule. The C64 side
 * XORs address and data with {@code $EA}. The first stage then asks for the rest through the
 * C64 entry {@code $0200} with {@code A} = command, {@code Y} = track, {@code X} = sector, which
 * a scan for {@code JSR $0200} with immediate loads recovers.
 * <p>
 * <b>Everything per-family lives in {@link Family}</b> (banner and how the first chain is found);
 * adding a family is one entry in {@link #FAMILIES}.
 */
public final class EaFastLoader {

	/** Prefix of the synthetic member names ({@code EA_CHAIN_T21S00}). */
	public static final String MEMBER_PREFIX = "EA_CHAIN_";

	static final int XOR = 0xEA;

	/** Where the loader's C64 side is called while it is resident. */
	static final int C64_ENTRY = 0x0200;
	static final String C64_ENTRY_LABEL = "EA_LOADER";
	static final String C64_ENTRY_NOTE =
		"EA fast loader, C64 side. It is in RAM while the game loads and is not in this file.\n" +
			"A = command, Y = track, X = sector. $00 sets the buffer for single sectors (Y = high byte, " +
			"X = low);\n$80 reads one sector into it, $90 writes one from it, $F0 ends the drive's code. " +
			"Other commands\nload the chain of sectors that starts there ($E0 and $E2 in the known games).";
	/** Drive-stage encryption of the PirateBusters 2.0 protection sectors. */
	static final int STAGE_XOR = 0xAA;
	/** Prefix of the member names of those stages ({@code EA_DRIVE_T35S13}). */
	public static final String DRIVE_PREFIX = "EA_DRIVE_";
	/** Where the drive runs a stage. */
	static final int STAGE_ADDRESS = 0x0700;

	private static final int MAX_STAGE_HOPS = 4;
	private static final int MAX_CHAIN_BLOCKS = 700;
	/**
	 * The commands that load no chain, by the high nibble of A, which is all the loader looks at
	 * (Marble Madness and Bard's Tale II, $FCAD-$FCCD in RAM, grm-dnqs). $00 is told apart before that.
	 */
	private static final Set<Integer> NON_CHAIN_COMMANDS = Set.of(0x10, 0x70, 0x80, 0x90, 0xF0);

	private EaFastLoader() {
	}

	/** Reads one sector's 256 bytes; null when the sector does not exist or is flagged unreadable. */
	public interface SectorSource {
		byte[] sector(int track, int sector);
	}

	/** A track/sector pair. */
	public record TrackSector(int track, int sector) {
	}

	/** How a family's first chain start is found. */
	public enum StartRule {
		/** A constant of the resident drive code (PirateSlayer: 3/0 on all six known disks). */
		CONSTANT,
		/** Derived from the XOR-$AA protection stages at 35/13 (PirateBusters 2.0). */
		DRIVE_STAGES
	}

	/** One loader family: the {@code LOADER} banner and the way its first chain is found. */
	public record Family(String name, String banner, StartRule rule, TrackSector constant,
			TrackSector firstStage) {
	}

	public static final Family PIRATESLAYER = new Family("PirateSlayer", "PIRATESLAYER BOOT",
		StartRule.CONSTANT, new TrackSector(3, 0), null);
	public static final Family PIRATEBUSTERS = new Family("PirateBusters",
		"PIRATEBUSTERS BOOT", StartRule.DRIVE_STAGES, null, new TrackSector(35, 13));

	/** Every known family; new ones are added here. */
	public static final List<Family> FAMILIES = List.of(PIRATESLAYER, PIRATEBUSTERS);

	/** One delivered chain: {@code data} is still XORed with {@code $EA}. */
	@SuppressWarnings("ArrayRecordComponent") // immutable by convention; callers only read
	public record Chain(TrackSector start, int loadAddress, byte[] data, List<TrackSector> path) {

		/** The decoded bytes (XOR $EA removed). */
		public byte[] decoded() {
			byte[] out = new byte[data.length];
			for (int i = 0; i < out.length; i++) {
				out[i] = (byte) (data[i] ^ XOR);
			}
			return out;
		}

		/** The PRG form: 2-byte little-endian load address then the decoded bytes. */
		public byte[] prg() {
			byte[] d = decoded();
			byte[] prg = new byte[d.length + 2];
			prg[0] = (byte) loadAddress;
			prg[1] = (byte) (loadAddress >> 8);
			System.arraycopy(d, 0, prg, 2, d.length);
			return prg;
		}

		public String memberBaseName() {
			return nameOf(start);
		}
	}

	public static String nameOf(TrackSector ts) {
		return nameOf(MEMBER_PREFIX, ts);
	}

	private static String nameOf(String prefix, TrackSector ts) {
		return String.format("%sT%02dS%02d", prefix, ts.track(), ts.sector());
	}

	/** A protection stage of PirateBusters 2.0: one sector of 1541 code, decrypted. */
	@SuppressWarnings("ArrayRecordComponent") // immutable by convention; callers only read
	public record DriveStage(TrackSector at, byte[] code) {

		/** The PRG form, with the address where the drive runs it. */
		public byte[] prg() {
			byte[] prg = new byte[code.length + 2];
			prg[0] = (byte) STAGE_ADDRESS;
			prg[1] = (byte) (STAGE_ADDRESS >> 8);
			System.arraycopy(code, 0, prg, 2, code.length);
			return prg;
		}

		/** The member name, from the sector the stage is stored in. */
		public String memberBaseName() {
			return nameOf(DRIVE_PREFIX, at);
		}
	}

	/** A {@code JSR $0200} call site; a register is null when no immediate load was found for it. */
	public record Call(int address, Integer a, Integer y, Integer x) {
		/** True when A, Y and X are known and A is a command that loads a chain. */
		public boolean isChainRequest() {
			return a != null && y != null && x != null && a != 0 &&
				!NON_CHAIN_COMMANDS.contains(a & 0xF0);
		}
	}

	/** Result of {@link #recover}: the chains and drive stages found and the notes for what failed. */
	public record Outcome(Family family, List<Chain> chains, List<DriveStage> stages,
			List<String> problems) {
	}

	// ------------------------------------------------------------------
	// Detection
	// ------------------------------------------------------------------

	/** The family whose banner occurs in the {@code LOADER} bytes, or null. */
	public static Family detect(byte[] loader) {
		for (Family f : FAMILIES) {
			if (contains(loader, f.banner().getBytes(java.nio.charset.StandardCharsets.US_ASCII))) {
				return f;
			}
		}
		return null;
	}

	private static boolean contains(byte[] hay, byte[] needle) {
		for (int i = 0; i + needle.length <= hay.length; i++) {
			int j = 0;
			while (j < needle.length && hay[i + j] == needle[j]) {
				j++;
			}
			if (j == needle.length) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Recovers the chains of a disk whose directory has {@code EA} and {@code LOADER} PRGs with a
	 * known banner. Null when the disk is not such a loader disk (nothing to report); an outcome
	 * with no chains and a problem when it is but the first chain cannot be trusted.
	 */
	public static Outcome recover(D64Image image) {
		byte[] loader = null;
		boolean ea = false;
		for (D64Image.Member m : image.members()) {
			if (m.kind() != D64Image.Kind.PRG) {
				continue;
			}
			String base = m.fileName().substring(0, m.fileName().lastIndexOf('.'));
			if (base.equals("EA")) {
				ea = true;
			}
			else if (base.equals("LOADER")) {
				loader = m.data();
			}
		}
		if (!ea || loader == null) {
			return null;
		}
		Family family = detect(loader);
		if (family == null) {
			return null;
		}
		return recover(family, image::rawSector);
	}

	/** {@link #recover(D64Image)} for a known family over any sector source. */
	public static Outcome recover(Family family, SectorSource disk) {
		List<Chain> chains = new ArrayList<>();
		List<DriveStage> stages = new ArrayList<>();
		List<String> problems = new ArrayList<>();
		TrackSector start = firstStart(family, disk, stages, problems);
		if (start == null) {
			return new Outcome(family, chains, stages, problems);
		}
		Chain first;
		try {
			first = follow(disk, start);
		}
		catch (IllegalStateException e) {
			problems.add(family.name() + " first chain " + start.track() + "/" + start.sector() +
				": " + e.getMessage());
			return new Outcome(family, chains, stages, problems);
		}
		chains.add(first);
		Set<TrackSector> done = new HashSet<>();
		done.add(start);
		for (Call c : scanCalls(first.decoded(), first.loadAddress())) {
			if (!c.isChainRequest()) {
				continue;
			}
			TrackSector ts = new TrackSector(c.y(), c.x());
			if (!done.add(ts)) {
				continue;
			}
			try {
				chains.add(follow(disk, ts));
			}
			catch (IllegalStateException e) {
				problems.add(String.format("chain %d/%d requested at $%04X: %s", ts.track(),
					ts.sector(), c.address(), e.getMessage()));
			}
		}
		return new Outcome(family, chains, stages, problems);
	}

	private static TrackSector firstStart(Family family, SectorSource disk, List<DriveStage> stages,
			List<String> problems) {
		if (family.rule() == StartRule.CONSTANT) {
			return family.constant();
		}
		TrackSector start = deriveStart(disk, family.firstStage(), stages);
		if (start == null) {
			stages.clear(); // unproven: the sectors need not be code
			problems.add(family.name() + ": first chain start not derivable from the drive stages at " +
				family.firstStage().track() + "/" + family.firstStage().sector());
		}
		return start;
	}

	// ------------------------------------------------------------------
	// Chains
	// ------------------------------------------------------------------

	private static boolean validTrackSector(int track, int sector) {
		return track >= 1 && track <= 35 && sector >= 0 && sector < D64Image.sectorsPerTrack(track);
	}

	/**
	 * Follows a chain with the drive's semantics. Throws {@link IllegalStateException} (with a
	 * reason) on an unreadable sector, a link out of range, or a loop.
	 */
	public static Chain follow(SectorSource disk, TrackSector start) {
		ByteArrayOutputStream out = new ByteArrayOutputStream();
		List<TrackSector> path = new ArrayList<>();
		Set<TrackSector> seen = new HashSet<>();
		int track = start.track();
		int sector = start.sector();
		int load = -1;
		while (true) {
			TrackSector here = new TrackSector(track, sector);
			if (!validTrackSector(track, sector)) {
				throw new IllegalStateException("link " + track + "/" + sector + " is out of range");
			}
			if (!seen.add(here) || path.size() >= MAX_CHAIN_BLOCKS) {
				throw new IllegalStateException("chain loops at " + track + "/" + sector);
			}
			byte[] d = disk.sector(track, sector);
			if (d == null) {
				throw new IllegalStateException(
					"sector " + track + "/" + sector + " is missing or has a disk error");
			}
			path.add(here);
			int from = 2;
			if (load < 0) {
				load = ((d[2] & 0xff) ^ XOR) | ((d[3] & 0xff) ^ XOR) << 8;
				from = 4;
			}
			int linkTrack = d[0] & 0xff;
			int linkSector = d[1] & 0xff;
			boolean last = linkTrack == 0 || linkTrack >= 36;
			int to = last ? Math.min(256, 2 + linkSector) : 256;
			if (to > from) {
				out.write(d, from, to - from);
			}
			if (last) {
				return new Chain(start, load, out.toByteArray(), path);
			}
			track = linkTrack;
			sector = linkSector;
		}
	}

	// ------------------------------------------------------------------
	// First-chain start (PirateBusters 2.0)
	// ------------------------------------------------------------------

	/**
	 * Derives the first chain's start from the drive stages: sector {@code stage} bytes 4.. XOR
	 * {@code $AA} is drive code; {@code LDA #t STA $18 LDA #s STA $19} followed by
	 * {@code JMP $0203} names the next stage to load and run, followed by {@code RTS} it is the
	 * last stage and the first chain is at t / s+1 (the resident code adds one sector). Null when
	 * the pattern is not found within a few hops.
	 */
	public static TrackSector deriveStart(SectorSource disk, TrackSector stage) {
		return deriveStart(disk, stage, new ArrayList<>());
	}

	/** {@link #deriveStart(SectorSource, TrackSector)}, adding each stage it goes through. */
	private static TrackSector deriveStart(SectorSource disk, TrackSector stage,
			List<DriveStage> stages) {
		int t = stage.track();
		int s = stage.sector();
		for (int hop = 0; hop < MAX_STAGE_HOPS; hop++) {
			byte[] d = disk.sector(t, s);
			if (d == null) {
				return null;
			}
			byte[] code = new byte[d.length - 4];
			for (int i = 0; i < code.length; i++) {
				code[i] = (byte) (d[4 + i] ^ STAGE_XOR);
			}
			stages.add(new DriveStage(new TrackSector(t, s), code));
			int nextT = -1;
			int nextS = -1;
			for (int i = 0; i < code.length - 10; i++) {
				if (u(code, i) != 0xA9 || u(code, i + 2) != 0x85 || u(code, i + 3) != 0x18 ||
					u(code, i + 4) != 0xA9 || u(code, i + 6) != 0x85 || u(code, i + 7) != 0x19) {
					continue;
				}
				if (u(code, i + 8) == 0x4C && u(code, i + 9) == 0x03 && u(code, i + 10) == 0x02) {
					nextT = u(code, i + 1);
					nextS = u(code, i + 5);
					break;
				}
				if (u(code, i + 8) == 0x60) {
					return new TrackSector(u(code, i + 1), u(code, i + 5) + 1);
				}
			}
			if (nextT < 0) {
				return null;
			}
			t = nextT;
			s = nextS;
		}
		return null;
	}

	private static int regsKnown(Integer a, Integer y, Integer x) {
		return (a == null ? 0 : 1) + (y == null ? 0 : 1) + (x == null ? 0 : 1);
	}

	private static int u(byte[] b, int i) {
		return b[i] & 0xff;
	}

	// ------------------------------------------------------------------
	// Call sites
	// ------------------------------------------------------------------

	/**
	 * What each {@code JSR $0200} in {@code stage} does, by address (bead grm-dnqs). A call whose
	 * command, or for a chain whose track and sector, is not an immediate value is left out, as is
	 * one that names no sector of the disk: those bytes need not be a call at all. Marble Madness
	 * reads single sectors at places it computes, so for those the registers are named instead.
	 *
	 * @param disk where the chains are, or null when the disk is not at hand
	 */
	static Map<Integer, String> describeCalls(byte[] stage, int load, SectorSource disk) {
		Map<Integer, String> out = new TreeMap<>();
		for (Call c : scanCalls(stage, load)) {
			if (c.a() != null && c.a() == 0xF0) {
				out.put(c.address(), "EA loader: end the drive's code");
				continue;
			}
			if (c.a() != null && c.a() == 0) {
				out.put(c.address(), "EA loader: set the sector buffer, Y = high byte, X = low byte");
				continue;
			}
			boolean one = c.a() != null && (c.a() == 0x80 || c.a() == 0x90);
			if (one && c.y() == null && c.x() == null) {
				out.put(c.address(), "EA loader: " + (c.a() == 0x80 ? "read" : "write") +
					" one sector, Y = track, X = sector");
				continue;
			}
			if (c.a() == null || c.y() == null || c.x() == null ||
				!validTrackSector(c.y(), c.x())) {
				continue;
			}
			TrackSector ts = new TrackSector(c.y(), c.x());
			String where = ts.track() + "/" + ts.sector();
			if (one) {
				out.put(c.address(),
					"EA loader: " + (c.a() == 0x80 ? "read" : "write") + " sector " + where);
				continue;
			}
			if (!c.isChainRequest()) {
				continue; // $1x and $7x: not seen in a game yet
			}
			String range = "";
			if (disk != null) {
				try {
					Chain chain = follow(disk, ts);
					range = String.format(" to $%04X-$%04X", chain.loadAddress(),
						chain.loadAddress() + chain.data().length - 1);
				}
				catch (IllegalStateException e) {
					range = " (" + e.getMessage() + ")";
				}
			}
			out.put(c.address(), "EA loader: load chain " + where + range + ", " + nameOf(ts));
		}
		return out;
	}

	/**
	 * Every {@code JSR $0200} in {@code stage} (loaded at {@code load}) with the immediate
	 * {@code LDA/LDY/LDX} loads directly before it, in any order.
	 */
	public static List<Call> scanCalls(byte[] stage, int load) {
		List<Call> found = new ArrayList<>();
		for (int i = 0; i + 3 <= stage.length; i++) {
			if (u(stage, i) != 0x20 || u(stage, i + 1) != 0x00 || u(stage, i + 2) != 0x02) {
				continue;
			}
			Integer a = null;
			Integer y = null;
			Integer x = null;
			int j = i - 2;
			while (j >= 0 && regsKnown(a, y, x) < 3) {
				int op = u(stage, j);
				if (op != 0xA9 && op != 0xA0 && op != 0xA2) {
					break;
				}
				int v = u(stage, j + 1);
				if (op == 0xA9 && a == null) {
					a = v;
				}
				else if (op == 0xA0 && y == null) {
					y = v;
				}
				else if (op == 0xA2 && x == null) {
					x = v;
				}
				j -= 2;
			}
			found.add(new Call(load + i, a, y, x));
		}
		return found;
	}
}
