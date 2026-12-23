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

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import retromachines.atari8.AtariBinaryFile.Segment;

/**
 * What loading a binary file does to memory, worked out from its segments (bead grm-1.11.3). Pure
 * logic, no Ghidra types.
 * <p>
 * <b>INIT and RUN.</b> DOS loads the segments in order. A segment that writes INITAD ($02E2) names
 * a routine DOS calls right after that segment; RUNAD ($02E0) names where to go when the file ends.
 * As in the atari800 emulator, INITAD counts when its high byte is written, it must be written again
 * for each call, and a file that never writes RUNAD runs from the start of its first segment. Here
 * that last guess is dropped when the file has an INIT, since such a file may run entirely from it,
 * and when the bytes there are not code: many files are data that a program loads for itself.
 * <p>
 * <b>Overlapping segments.</b> A later segment may load over an earlier one, usually after an INIT
 * routine has finished with it (title screens, decompressors). {@link #resident} is memory as the
 * run address finds it, so the last segment to write an address owns it. What it replaced is kept
 * in {@link #superseded}: the whole earlier segment when an INIT ran before the overwrite, because
 * its code may have run and a decompiler needs it in one piece; otherwise only the replaced part,
 * a patch that nothing ever ran without. Rewriting a byte with the same value replaces nothing.
 * The four RUNAD and INITAD bytes are instructions to DOS and do not count either.
 * <p>
 * <b>Hardware pages.</b> $D000-$D7FF has no RAM, so a segment there writes registers as it loads.
 * Those bytes are in {@link #registerWrites} and are never placed in memory.
 *
 * @param resident runs of bytes in memory when the file has loaded, by address
 * @param superseded earlier segments that a later one overwrote
 * @param inits the INIT calls, in order
 * @param run where the program starts, or -1 when the file does not say
 * @param runGuessed true when {@code run} is the first segment's start, for want of a RUNAD
 * @param registerWrites the parts of segments that fall on the hardware pages
 */
record AtariLoadPlan(List<Run> resident, List<Superseded> superseded, List<Init> inits, int run,
		boolean runGuessed, List<Run> registerWrites) {

	static final int RUNAD = 0x02E0;
	static final int INITAD = 0x02E2;
	static final int IO_START = 0xD000;
	static final int IO_END = 0xD7FF;

	/** Bytes {@code start..end} that come from {@code offset} on in the file, out of one segment. */
	record Run(int segment, int start, int end, int offset) {
		int length() {
			return end - start + 1;
		}

		boolean contains(int address) {
			return address >= start && address <= end;
		}
	}

	/**
	 * A segment kept as it was before a later one loaded over it.
	 *
	 * @param segment the overwritten segment's number
	 * @param by the first segment that changed it
	 * @param whole true when all of it is kept, false for only the replaced part
	 * @param runs its bytes, split only around the hardware pages
	 */
	record Superseded(int segment, int by, boolean whole, List<Run> runs) {
		boolean contains(int address) {
			return runs.stream().anyMatch(r -> r.contains(address));
		}
	}

	/**
	 * One INIT call.
	 *
	 * @param after the segment it follows
	 * @param address the routine
	 * @param inSuperseded the superseded segment holding the routine as it was called, or 0 when
	 *            it is still resident at the end (or was never in the file)
	 * @param memory the memory at the time: a byte value, or -1 where nothing was loaded
	 */
	@SuppressWarnings("ArrayRecordComponent") // never compared; 64K cells, too many to box
	record Init(int after, int address, int inSuperseded, short[] memory) {
	}

	static AtariLoadPlan of(List<Segment> segments, byte[] file) {
		int[] owner = new int[0x10000]; // segment number, 0 for none
		short[] memory = new short[0x10000];
		Arrays.fill(memory, (short) -1);
		int[] firstLost = new int[segments.size() + 1]; // lowest replaced address
		int[] lastLost = new int[segments.size() + 1];
		int[] lostTo = new int[segments.size() + 1];
		boolean[] ranBefore = new boolean[segments.size() + 1];
		Arrays.fill(firstLost, -1);
		int lastInitAfter = 0;
		List<Init> calls = new ArrayList<>();
		int[] initOwner = new int[segments.size() + 1];
		List<Run> registers = new ArrayList<>();

		for (Segment s : segments) {
			for (int a = s.start(); a <= s.end(); a++) {
				if (a >= IO_START && a <= IO_END) {
					continue;
				}
				short value = (short) (file[s.offsetOf(a)] & 0xFF);
				int old = owner[a];
				if (old != 0 && memory[a] != value && (a < RUNAD || a > INITAD + 1)) {
					if (firstLost[old] < 0) {
						firstLost[old] = lastLost[old] = a;
						lostTo[old] = s.number();
					}
					firstLost[old] = Math.min(firstLost[old], a);
					lastLost[old] = Math.max(lastLost[old], a);
					// An INIT after segment n ran with segments 1..n in memory.
					ranBefore[old] |= lastInitAfter >= old;
				}
				owner[a] = s.number();
				memory[a] = value;
			}
			if (s.start() <= IO_END && s.end() >= IO_START) {
				int from = Math.max(s.start(), IO_START);
				registers.add(new Run(s.number(), from, Math.min(s.end(), IO_END), s.offsetOf(from)));
			}
			if (s.contains(INITAD + 1) && memory[INITAD] >= 0) {
				int target = memory[INITAD] | memory[INITAD + 1] << 8;
				initOwner[calls.size()] = owner[target];
				calls.add(new Init(s.number(), target, 0, memory.clone()));
				lastInitAfter = s.number();
			}
		}

		List<Superseded> superseded = new ArrayList<>();
		for (Segment s : segments) {
			int n = s.number();
			if (firstLost[n] >= 0) {
				int from = ranBefore[n] ? s.start() : firstLost[n];
				int to = ranBefore[n] ? s.end() : lastLost[n];
				superseded.add(new Superseded(n, lostTo[n], ranBefore[n], aroundIo(s, from, to)));
			}
		}
		List<Init> inits = new ArrayList<>();
		for (int i = 0; i < calls.size(); i++) {
			Init c = calls.get(i);
			int home = 0;
			for (Superseded s : superseded) {
				if (s.segment() == initOwner[i] && s.whole() && s.contains(c.address())) {
					home = s.segment();
				}
			}
			inits.add(new Init(c.after(), c.address(), home, c.memory()));
		}

		boolean hasRun = memory[RUNAD] >= 0 && memory[RUNAD + 1] >= 0;
		boolean guess = !hasRun && inits.isEmpty() && !segments.isEmpty() &&
			AtariMachineEvidence.startsWithCode(memory, segments.get(0).start());
		int run = hasRun ? memory[RUNAD] | memory[RUNAD + 1] << 8
				: guess ? segments.get(0).start() : -1;
		return new AtariLoadPlan(residentRuns(segments, owner), superseded, inits, run, guess,
			registers);
	}

	/** The plan for boot sectors: one run, entered at load address + 6, with one INIT routine. */
	static AtariLoadPlan of(AtariBootSectors boot, byte[] file) {
		short[] memory = new short[0x10000];
		Arrays.fill(memory, (short) -1);
		for (int i = 0; i < boot.length(); i++) {
			memory[boot.load() + i] = (short) (file[i] & 0xFF);
		}
		return new AtariLoadPlan(
			List.of(new Run(1, boot.load(), boot.load() + boot.length() - 1, 0)), List.of(),
			List.of(new Init(1, boot.init(), 0, memory)), boot.entry(), false, List.of());
	}

	/** The plan for a cartridge as it is at power-up, with each header's INIT routine. */
	static AtariLoadPlan of(AtariCartridge cart, byte[] file) {
		short[] memory = new short[0x10000];
		Arrays.fill(memory, (short) -1);
		List<Run> runs = new ArrayList<>();
		if (cart.banks() > 0) {
			runs.add(new Run(1, 0x8000, 0x9FFF, cart.offset()));
			runs.add(new Run(1, 0xA000, 0xBFFF, cart.fixedOffset()));
		}
		else {
			runs.add(new Run(1, cart.base(), 0xBFFF, cart.offset()));
		}
		for (Run r : runs) {
			for (int a = r.start(); a <= r.end(); a++) {
				memory[a] = (short) (file[r.offset() + a - r.start()] & 0xFF);
			}
		}
		List<Init> inits = cart.headers()
				.stream()
				.map(h -> new Init(1, h.init(), 0, memory))
				.toList();
		return new AtariLoadPlan(List.copyOf(runs), List.of(),
			inits, cart.run(), false, List.of());
	}

	private static List<Run> residentRuns(List<Segment> segments, int[] owner) {
		List<Run> runs = new ArrayList<>();
		int a = 0;
		while (a < owner.length) {
			int start = a;
			int n = owner[a];
			while (a < owner.length && owner[a] == n) {
				a++;
			}
			if (n != 0) {
				runs.add(new Run(n, start, a - 1, segments.get(n - 1).offsetOf(start)));
			}
		}
		return runs;
	}

	private static List<Run> aroundIo(Segment s, int from, int to) {
		List<Run> runs = new ArrayList<>();
		if (from < IO_START) {
			runs.add(new Run(s.number(), from, Math.min(to, IO_START - 1), s.offsetOf(from)));
		}
		if (to > IO_END) {
			int start = Math.max(from, IO_END + 1);
			runs.add(new Run(s.number(), start, to, s.offsetOf(start)));
		}
		return runs;
	}
}
