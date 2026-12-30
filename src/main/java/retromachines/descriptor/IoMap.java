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
package retromachines.descriptor;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.WeakHashMap;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;

import gdtbuilder.BankRanges;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;

/**
 * The machine's hardware I/O address map, as the descriptor declares it, for analyzers that must
 * not treat an I/O access like a memory access (bead grm-9nxj.87). It replaces machine constants
 * in generic code: what is I/O on a machine is a descriptor fact, not an analyzer's guess.
 *
 * <p>Built from every {@code kind: io} region of the compiled descriptor, whether or not the
 * loader makes a block of it ({@code materialize: false}), repeated into each bank its
 * {@code mirror_banks:} lists, plus the whole range of any banked window that has an I/O
 * occupant (conservative: the occupant may be switched out). A program with no descriptor, or
 * a descriptor with no I/O facts, falls back to the memory blocks the loader marked volatile,
 * read live from the program.
 *
 * <p>Addresses are 24-bit: {@code bank << 16 | offset}. All query ranges are inclusive.
 */
public final class IoMap {

	/** One I/O region: its home 24-bit range and the banks it repeats in. */
	private static final class Region {
		final long lo;
		final long hi;
		final boolean[] banks;

		Region(long lo, long hi, boolean[] banks) {
			this.lo = lo;
			this.hi = hi;
			this.banks = banks;
		}

		int homeBank() {
			return (int) (lo >> 16);
		}
	}

	private static final Map<Program, IoMap> CACHE =
		Collections.synchronizedMap(new WeakHashMap<>());

	private final Program fallback;      // non-null: consult volatile blocks, no descriptor facts
	private final List<Region> regions;
	private final long[][] known;        // merged, sorted 24-bit intervals over every bank
	private final long[][] anyBank;      // merged, sorted 16-bit offset intervals over all banks
	private int multiplier = -1;

	private IoMap(Program fallback, List<Region> regions) {
		this.fallback = fallback;
		this.regions = regions;
		List<long[]> all = new ArrayList<>();
		List<long[]> offs = new ArrayList<>();
		for (Region r : regions) {
			long lo16 = r.lo & 0xFFFF;
			long hi16 = r.hi & 0xFFFF;
			offs.add(new long[] { lo16, hi16 });
			for (int b = 0; b < 256; b++) {
				if (r.banks[b]) {
					all.add(new long[] { (long) b << 16 | lo16, (long) b << 16 | hi16 });
				}
			}
		}
		this.known = merge(all);
		this.anyBank = merge(offs);
	}

	/**
	 * The I/O map of {@code program}: from its descriptor, cached per program, or the
	 * volatile-block fallback (not cached; it reads the live blocks).
	 */
	public static IoMap of(Program program) {
		IoMap cached = CACHE.get(program);
		if (cached != null) {
			return cached;
		}
		IoMap built = null;
		String path = DescriptorHints.programInfoString(program,
			DescriptorHints.MAP_PATH_PROPERTY);
		if (path != null && !path.isBlank()) {
			try {
				built = fromMap(DescriptorResources.loadMap(path));
			}
			catch (IOException | RuntimeException e) {
				built = null;   // unreadable descriptor: behave as if it declared nothing
			}
		}
		if (built == null || !built.hasDescriptorFacts()) {
			return new IoMap(program, List.of());
		}
		CACHE.put(program, built);
		return built;
	}

	/** The I/O map of a compiled descriptor ({@code .map} JSON), without a program. */
	public static IoMap fromMap(JsonObject map) {
		List<Region> out = new ArrayList<>();
		int multiplier = -1;
		if (map.has("regions")) {
			for (JsonElement e : map.getAsJsonArray("regions")) {
				JsonObject r = e.getAsJsonObject();
				if (!"io".equals(r.get("kind").getAsString())) {
					continue;
				}
				long lo = r.get("start").getAsLong();
				long hi = r.get("end").getAsLong();
				boolean[] banks = new boolean[256];
				if (r.has("mirror_banks")) {
					banks = BankRanges.parse(r.get("mirror_banks").getAsString());
				}
				banks[(int) (lo >> 16) & 0xFF] = true;   // the home bank is implied
				out.add(new Region(lo, hi, banks));
				if (r.has("multiplier")) {
					multiplier = r.get("multiplier").getAsInt();
				}
			}
		}
		if (map.has("windows")) {
			for (JsonElement e : map.getAsJsonArray("windows")) {
				JsonObject w = e.getAsJsonObject();
				if (hasIoOccupant(w)) {
					long lo = w.get("start").getAsLong();
					boolean[] banks = new boolean[256];
					banks[(int) (lo >> 16) & 0xFF] = true;
					out.add(new Region(lo, w.get("end").getAsLong(), banks));
				}
			}
		}
		IoMap io = new IoMap(null, out);
		io.multiplier = multiplier;
		return io;
	}

	/**
	 * {@return the first of the two registers of an unsigned 8x8 multiplier, or -1 when the machine
	 * has none} The factors are written there, and the product is read back from the same two, low
	 * byte first (docs/SCHEMA.md, "A multiplier").
	 */
	public int multiplier() {
		return multiplier;
	}

	private static boolean hasIoOccupant(JsonObject window) {
		JsonArray occ = window.has("occupants") && window.get("occupants").isJsonArray()
				? window.getAsJsonArray("occupants")
				: null;
		if (occ == null) {
			return false;
		}
		for (JsonElement o : occ) {
			if ("io".equals(o.getAsJsonObject().get("kind").getAsString())) {
				return true;
			}
		}
		return false;
	}

	/** Whether the descriptor declared any I/O (false: the volatile-block fallback is in use). */
	public boolean hasDescriptorFacts() {
		return fallback == null && !regions.isEmpty();
	}

	/**
	 * Whether the 24-bit range {@code [lo24, hi24]} may touch I/O. A range crossing a bank
	 * boundary is checked across the boundary.
	 */
	public boolean mayTouchIo(long lo24, long hi24) {
		if (fallback != null) {
			return volatileOverlaps(lo24, hi24);
		}
		return overlaps(known, lo24, hi24);
	}

	/**
	 * Whether the 16-bit offset range {@code [off16lo, off16hi]} may touch I/O in ANY bank,
	 * for an access whose data bank is unknown: true if some bank has I/O there, mirrors
	 * included.
	 */
	public boolean mayTouchIoAnyBank(int off16lo, int off16hi) {
		if (fallback != null) {
			for (MemoryBlock b : fallback.getMemory().getBlocks()) {
				if (b.isVolatile() && overlapsOffsets(b, off16lo, off16hi)) {
					return true;
				}
			}
			return false;
		}
		return overlaps(anyBank, off16lo, off16hi);
	}

	/**
	 * The canonical address of an I/O address: a mirror copy maps to the home bank of the
	 * region that declared it (where the loader places the block and the data types live),
	 * anything else maps to itself. For a {@code materialize: false} region the home address is
	 * still the declared one, though no block exists there.
	 */
	public long home(long addr24) {
		long bank = addr24 >> 16 & 0xFF;
		long off = addr24 & 0xFFFF;
		for (Region r : regions) {
			if (r.banks[(int) bank] && off >= (r.lo & 0xFFFF) && off <= (r.hi & 0xFFFF)) {
				return (long) r.homeBank() << 16 | off;
			}
		}
		return addr24;
	}

	private boolean volatileOverlaps(long lo, long hi) {
		for (MemoryBlock b : fallback.getMemory().getBlocks()) {
			if (b.isVolatile() && b.getStart().getOffset() <= hi && b.getEnd().getOffset() >= lo) {
				return true;
			}
		}
		return false;
	}

	/** A volatile block's offsets in any bank it touches overlap [lo, hi] (16-bit). */
	private static boolean overlapsOffsets(MemoryBlock b, int lo, int hi) {
		long s = b.getStart().getOffset();
		long e = b.getEnd().getOffset();
		if (e - s >= 0xFFFF) {
			return true;
		}
		long sOff = s & 0xFFFF;
		long eOff = e & 0xFFFF;
		if (sOff <= eOff) {
			return sOff <= hi && eOff >= lo;
		}
		return sOff <= hi || eOff >= lo;   // the block wraps a bank boundary
	}

	private static boolean overlaps(long[][] sorted, long lo, long hi) {
		int a = 0;
		int b = sorted.length - 1;
		while (a <= b) {
			int mid = (a + b) >>> 1;
			if (sorted[mid][1] < lo) {
				a = mid + 1;
			}
			else if (sorted[mid][0] > hi) {
				b = mid - 1;
			}
			else {
				return true;
			}
		}
		return false;
	}

	private static long[][] merge(List<long[]> spans) {
		spans.sort((x, y) -> Long.compare(x[0], y[0]));
		List<long[]> out = new ArrayList<>();
		for (long[] s : spans) {
			long[] last = out.isEmpty() ? null : out.get(out.size() - 1);
			if (last != null && s[0] <= last[1] + 1) {
				last[1] = Math.max(last[1], s[1]);
			}
			else {
				out.add(new long[] { s[0], s[1] });
			}
		}
		return out.toArray(new long[0][]);
	}
}
