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
package retromachines.dispatch;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.NavigableMap;
import java.util.Objects;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.function.IntUnaryOperator;

import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

import retromachines.dispatch.HandlerRuns.End;
import retromachines.dispatch.HandlerRuns.Run;

/**
 * The note bytes of a music driver (bead grm-m36q.13): bytes that do not go through the table of
 * opcodes, and that hold a pitch, a duration, or both.
 *
 * <p><b>The model.</b> A byte is {@code high * divisor + low}, and one part is the pitch, the other
 * the duration. Capcom's driver has 32 with the duration high, Konami's 16 with the pitch high,
 * Square's 14 or 15 with the pitch high. In Nintendo's the whole byte is a pitch.
 *
 * <p><b>Method.</b> The dispatch is run on every such byte with surroundings that are otherwise the
 * same, so whatever differs comes from the byte. The divisor is the one with which the most
 * instructions read memory at an address that goes by one part alone. Of several it is the largest
 * when the quotient is read by, as half of a divisor serves as well; else the smallest.
 *
 * <p><b>Which part is which.</b> A rest or a tie has a duration but no pitch, so the code that
 * uses the duration runs for every byte, and the code that uses the pitch does not. The other
 * evidence is a table of frequencies, in which each entry is a semitone from the next. Without
 * either, or when they disagree, nothing is said.
 *
 * @param divisor what the byte is divided by; 0 when all of it is the pitch
 * @param pitchHigh whether the quotient is the pitch
 * @param pitchTable the first address of the table of frequencies, or -1 when it is not known
 * @param durationTable the address of the first duration, or -1 when no fixed table is read
 * @param notes the bytes, by value
 */
record NoteBytes(int divisor, boolean pitchHigh, int pitchTable, int durationTable,
		NavigableMap<Integer, Note> notes) {

	/** The kinds of a byte. */
	enum Kind {
		/** It has a pitch. */
		NOTE("note"),
		/** It writes 0 where a note puts its pitch. */
		REST("rest"),
		/** It uses a pitch, but the one from before. */
		TIE("tie"),
		/** It has no pitch; whether the note before goes on is not known. */
		NO_PITCH("rest_or_tie");

		final String label;

		Kind(String label) {
			this.label = label;
		}
	}

	/**
	 * What one byte says.
	 *
	 * @param kind the kind
	 * @param pitch the part that is the pitch, or -1
	 * @param length the part that is the duration, or -1
	 * @param duration what the table of durations has for it, or -1
	 */
	record Note(Kind kind, int pitch, int length, int duration) {

		/** {@return this in words} */
		String text() {
			List<String> out = new ArrayList<>();
			if (pitch >= 0) {
				out.add(String.format("pitch %02x", pitch));
			}
			else {
				out.add(kind == Kind.NO_PITCH ? "no pitch" : kind.label);
			}
			if (duration >= 0) {
				out.add(String.format("duration %02x", duration));
			}
			else if (length >= 0) {
				out.add(String.format("length %02x", length));
			}
			return String.join(", ", out);
		}
	}

	private static final int SEEDS = 24;
	/**
	 * The same when those do not tell, or all of the byte is the pitch: a driver can keep a voice
	 * silent in most states.
	 */
	private static final int MORE_SEEDS = 96;
	/** Fewer bytes than this that take time are no notes. */
	private static final int MIN_BYTES = 16;
	/** Something has to go by the byte in so many runs. */
	private static final int MIN_SEEDS = 2;
	private static final int MAX_DIVISOR = 64;
	private static final int SEMITONES = 12;
	/** The ratio of two neighbours in a table of frequencies, 2^(1/12), rounded in the table. */
	private static final double LEAST_RATIO = 1.035;
	private static final double MOST_RATIO = 1.085;
	private static final int MIN_FREQUENCIES = 8;

	/** What an instruction read, or a cell got: a value for each run and byte, or -1. */
	@SuppressWarnings("ArrayRecordComponent") // never compared
	private record Watched(int at, boolean read, int[][] values) {

		/** How many runs it differs in, when in all of them it is fixed by {@code part}; else 0. */
		int goesBy(IntUnaryOperator part) {
			int seeds = 0;
			for (int[] row : values) {
				int[] of = new int[0x100];
				Arrays.fill(of, -1);
				boolean differs = false;
				int first = -1;
				for (int b = 0; b < row.length; b++) {
					if (row[b] < 0) {
						continue;
					}
					int p = part.applyAsInt(b);
					if (of[p] >= 0 && of[p] != row[b]) {
						return 0;
					}
					of[p] = row[b];
					first = first < 0 ? row[b] : first;
					differs |= row[b] != first;
				}
				seeds += differs ? 1 : 0;
			}
			return seeds >= MIN_SEEDS ? seeds : 0;
		}

		/** Whether the instruction ever ran for {@code b}, or the cell was written. */
		boolean has(int b) {
			return Arrays.stream(values).anyMatch(row -> row[b] >= 0);
		}
	}

	/**
	 * Finds the note bytes of an interpreter.
	 *
	 * @param runner runs the interpreter
	 * @param monitor checked for each byte
	 * @return what they are, or null when the bytes are not notes or cannot be told apart
	 * @throws CancelledException if the monitor is cancelled
	 */
	static NoteBytes find(HandlerRuns runner, TaskMonitor monitor) throws CancelledException {
		List<Integer> direct = runner.directBytes();
		if (direct.size() < MIN_BYTES) {
			return null;
		}
		runner.learnDirect(direct);
		NoteBytes found = find(runner, direct, SEEDS, monitor);
		return found != null && found.divisor > 0 ? found
				: find(runner, direct, MORE_SEEDS, monitor);
	}

	private static NoteBytes find(HandlerRuns runner, List<Integer> direct, int seeds,
			TaskMonitor monitor) throws CancelledException {
		NavigableMap<Integer, Run[]> runs = new TreeMap<>();
		for (int b : direct) {
			monitor.checkCancelled();
			Run[] own = new Run[seeds];
			int returns = 0;
			for (int seed = 0; seed < seeds; seed++) {
				Run r = runner.direct(b, seed);
				// a byte that reads on, such as a modifier of the next note, tells of that
				// note
				if (!r.crossed && r.end == End.RETURN &&
					(r.next < 0 || r.next == r.at + 1)) {
					own[seed] = r;
					returns++;
				}
			}
			if (returns * 4 >= seeds) { // time has to pass, which the caller sees to
				runs.put(b, own);
			}
		}
		return runs.size() < MIN_BYTES ? null : new Finder(runner, runs, seeds).find();
	}

	/** {@return the bytes of one kind as ranges} */
	String ranges(Kind kind) {
		StringBuilder sb = new StringBuilder();
		int from = -1;
		for (int b = 0; b <= 0x100; b++) {
			boolean in = notes.containsKey(b) && notes.get(b).kind() == kind;
			if (in && from < 0) {
				from = b;
			}
			else if (!in && from >= 0) {
				sb.append(sb.isEmpty() ? "" : " ").append(String.format("%02x", from));
				if (b - 1 > from) {
					sb.append(String.format("-%02x", b - 1));
				}
				from = -1;
			}
		}
		return sb.toString();
	}

	/** {@return the bytes of each kind, how they are made, and the tables} */
	String describe() {
		List<String> out = new ArrayList<>();
		for (Kind k : Kind.values()) {
			String in = ranges(k);
			if (!in.isEmpty()) {
				out.add(k.label + " " + in);
			}
		}
		out.add(coding());
		if (pitchTable >= 0) {
			out.add(String.format("frequencies at %04x", pitchTable));
		}
		return String.join("; ", out);
	}

	/** {@return how a byte is made, in words} */
	String coding() {
		if (divisor == 0) {
			return "pitch = byte" +
				(notes.firstKey() == 0 ? "" : String.format(" - %02x", notes.firstKey()));
		}
		boolean bits = Integer.bitCount(divisor) == 1;
		String high = bits ? "byte >> " + Integer.numberOfTrailingZeros(divisor)
				: "byte / " + divisor;
		String low = bits ? String.format("byte & %02x", divisor - 1) : "byte % " + divisor;
		return "pitch = " + (pitchHigh ? high : low) + ", " + (durationTable < 0
				? "length = " + (pitchHigh ? low : high)
				: String.format("duration = byte[%04x + (%s)]", durationTable,
					pitchHigh ? low : high));
	}

	/** Works out the parts from the runs. */
	private static final class Finder {
		private final HandlerRuns runner;
		private final NavigableMap<Integer, Run[]> runs;
		private final int seeds;
		private final List<Watched> watched = new ArrayList<>();

		Finder(HandlerRuns runner, NavigableMap<Integer, Run[]> runs, int seeds) {
			this.seeds = seeds;
			this.runner = runner;
			this.runs = runs;
			Map<Integer, int[][]> reads = new TreeMap<>();
			Map<Integer, int[][]> writes = new TreeMap<>();
			runs.forEach((b, own) -> {
				for (int seed = 0; seed < seeds; seed++) {
					Run r = own[seed];
					if (r == null) {
						continue;
					}
					int s = seed;
					r.readAt.forEach((pc, a) -> row(reads, pc, s)[b] = a);
					r.writes.forEach((a, v) -> {
						if (!r.isPosition(a)) {
							row(writes, a, s)[b] = v;
						}
					});
				}
			});
			reads.forEach((pc, v) -> watched.add(new Watched(pc, true, v)));
			writes.forEach((a, v) -> watched.add(new Watched(a, false, v)));
			watched.removeIf(w -> w.goesBy(b -> b) == 0);
		}

		private int[] row(Map<Integer, int[][]> in, int key, int seed) {
			return in.computeIfAbsent(key, k -> {
				int[][] rows = new int[seeds][0x100];
				for (int[] r : rows) {
					Arrays.fill(r, -1);
				}
				return rows;
			})[seed];
		}

		NoteBytes find() {
			int best = 0;
			long most = 0;
			for (int d = 3; d <= MAX_DIVISOR; d++) {
				int by = d;
				List<Watched> high = by(b -> b / by);
				List<Watched> low = by(b -> b % by);
				long highReads = high.stream().filter(Watched::read).count();
				long reads = highReads + low.stream().filter(Watched::read).count();
				if (!high.isEmpty() && !low.isEmpty() &&
					(reads > most || (reads == most && highReads > 0))) {
					most = reads;
					best = d;
				}
			}
			NoteBytes found = best == 0 ? null : split(best);
			return found == null ? whole() : found;
		}

		private List<Watched> by(IntUnaryOperator part) {
			return watched.stream().filter(w -> w.goesBy(part) > 0).toList();
		}

		private NoteBytes split(int d) {
			List<Watched> high = by(b -> b / d);
			List<Watched> low = by(b -> b % d);
			int highTable = frequencies(high);
			int lowTable = frequencies(low);
			boolean highAlways = always(high);
			boolean lowAlways = always(low);
			boolean pitchHigh;
			if ((highTable >= 0) != (lowTable >= 0)) {
				pitchHigh = highTable >= 0;
				if (pitchHigh ? highAlways && !lowAlways : lowAlways && !highAlways) {
					return null; // every byte has this pitch, and some have no duration
				}
			}
			else if (highAlways != lowAlways) {
				pitchHigh = lowAlways;
			}
			else {
				return null;
			}
			if (!pitchHigh && d % SEMITONES == 0) {
				return null; // the quotient is an octave
			}
			int durations = fixedTable(pitchHigh ? low : high,
				pitchHigh ? b -> b % d : b -> b / d);
			return result(d, pitchHigh, pitchHigh ? highTable : lowTable, durations,
				pitchHigh ? high : low);
		}

		private long returns(int b) {
			return Arrays.stream(runs.get(b)).filter(Objects::nonNull).count();
		}

		/** Whether something that goes by a part is there for every byte. */
		private boolean always(List<Watched> part) {
			return part.stream().anyMatch(w -> runs.keySet().stream().allMatch(w::has));
		}

		/** All of the byte chooses the frequency, mostly after a transposition and modulo 12. */
		private NoteBytes whole() {
			List<Watched> pitch = new ArrayList<>();
			int table = -1;
			for (Watched w : by(b -> b)) {
				int own = frequencies(List.of(w));
				if (own >= 0) {
					pitch.add(w);
					table = table < 0 ? own : Math.min(table, own);
				}
			}
			return pitch.isEmpty() ? null : result(0, true, table, -1, pitch);
		}

		/** The lowest address of a table of frequencies that one of these reads, or -1. */
		private int frequencies(List<Watched> part) {
			for (Watched w : part) {
				Set<Integer> at = new TreeSet<>();
				for (int[] row : w.read ? w.values : new int[0][]) {
					Arrays.stream(row).filter(a -> a >= 0 && runner.isLoaded(a)).forEach(at::add);
				}
				for (int first : at) {
					if (isScale(first)) {
						return first;
					}
				}
			}
			return -1;
		}

		/** Whether words from {@code at} on are each a semitone from the one before. */
		private boolean isScale(int at) {
			int up = 0;
			int down = 0;
			for (int n = 0; n < MIN_FREQUENCIES; n++) {
				int a = runner.loadedWord(at + 2 * n);
				int b = runner.loadedWord(at + 2 * n + 2);
				if (a <= 0 || b <= 0) {
					return false;
				}
				double ratio = (double) Math.max(a, b) / Math.min(a, b);
				if (ratio < LEAST_RATIO || ratio > MOST_RATIO) {
					return false;
				}
				up += b > a ? 1 : 0;
				down += a > b ? 1 : 0;
			}
			return up == 0 || down == 0;
		}

		/** Where the entry 0 is of a table that one of these always reads at the same place. */
		private int fixedTable(List<Watched> part, IntUnaryOperator index) {
			for (Watched w : part) {
				int base = -1;
				boolean same = w.read;
				for (int[] row : w.read ? w.values : new int[0][]) {
					for (int b = 0; b < row.length && same; b++) {
						if (row[b] >= 0) {
							int at = row[b] - index.applyAsInt(b);
							base = base < 0 ? at : base;
							same = at == base && runner.isLoaded(row[b]);
						}
					}
				}
				if (same && base >= 0) {
					return base;
				}
			}
			return -1;
		}

		private NoteBytes result(int d, boolean pitchHigh, int pitchTable, int durations,
				List<Watched> pitch) {
			List<Watched> reads = pitch.stream().filter(w -> w.read).toList();
			List<Watched> used = reads.isEmpty() ? pitch : reads;
			NavigableMap<Integer, Note> out = new TreeMap<>();
			int lowest = runs.firstKey();
			for (int b : runs.keySet()) {
				boolean sounds =
					used.stream().anyMatch(w -> d == 0 ? follows(w, b) : w.has(b));
				int high = d == 0 ? b - lowest : b / d;
				int low = d == 0 ? -1 : b % d;
				int length = d == 0 ? -1 : pitchHigh ? low : high;
				out.put(b, new Note(sounds ? Kind.NOTE : Kind.NO_PITCH,
					!sounds ? -1 : pitchHigh ? high : low, length,
					durations < 0 ? -1 : runner.loadedByte(durations + length)));
			}
			if (d > 0) {
				Set<Integer> old = tied(used, pitchHigh ? b -> b / d : b -> b % d);
				// when a rest also goes on with the pitch before, the two cannot be told apart
				Kind kind = out.values().stream().anyMatch(n -> n.kind() == Kind.NO_PITCH)
						? Kind.TIE : Kind.NO_PITCH;
				out.replaceAll((b, n) -> old.contains(n.pitch())
						? new Note(kind, -1, n.length(), n.duration()) : n);
				Set<Integer> others = new TreeSet<>();
				out.keySet().stream().filter(b -> isOther(b, out)).forEach(others::add);
				out.keySet().removeAll(others);
			}
			long least = out.entrySet()
					.stream()
					.filter(e -> e.getValue().kind() == Kind.NOTE)
					.mapToLong(e -> returns(e.getKey()))
					.min()
					.orElse(0);
			// it goes on to other code in a state where a note does not: there it is a command
			out.entrySet()
					.removeIf(
						e -> e.getValue().kind() == Kind.NO_PITCH && returns(e.getKey()) < least);
			NavigableMap<Integer, Note> all = new TreeMap<>(out);
			out.replaceAll((b, n) -> n.kind() == Kind.NO_PITCH && silences(b, all)
					? new Note(Kind.REST, -1, n.length(), n.duration()) : n);
			return new NoteBytes(d, pitchHigh, pitchTable, durations, out);
		}

		/**
		 * The pitches with which the address in the table of pitches does not go by the byte. It is
		 * then the address of another pitch, and of a different one in each run.
		 */
		private static Set<Integer> tied(List<Watched> reads, IntUnaryOperator part) {
			Map<Integer, Set<Integer>> like = new TreeMap<>();
			Map<Integer, Integer> seeds = new TreeMap<>();
			Map<Integer, Integer> same = new TreeMap<>();
			for (Watched w : reads) {
				for (int[] row : w.read ? w.values : new int[0][]) {
					Map<Integer, Integer> at = new TreeMap<>();
					for (int b = 0; b < row.length; b++) {
						if (row[b] >= 0) {
							at.put(part.applyAsInt(b), row[b]);
						}
					}
					at.forEach((p, a) -> {
						seeds.merge(p, 1, Integer::sum);
						Set<Integer> others = new TreeSet<>();
						at.forEach((q, x) -> {
							if (!q.equals(p) && x.equals(a)) {
								others.add(q);
							}
						});
						if (!others.isEmpty()) {
							same.merge(p, 1, Integer::sum);
							like.computeIfAbsent(p, k -> new TreeSet<>()).addAll(others);
						}
					});
				}
			}
			Set<Integer> out = new TreeSet<>();
			same.forEach((p, n) -> {
				if (n * 2 > seeds.get(p) && like.get(p).size() > 1) {
					out.add(p);
				}
			});
			return out;
		}

		/**
		 * Whether {@code b} has no pitch, and yet reads something that goes by the part where the
		 * pitch would be: then it is a command.
		 */
		private boolean isOther(int b, Map<Integer, Note> notes) {
			Note own = notes.get(b);
			if (own.kind() != Kind.NO_PITCH) {
				return false;
			}
			for (Map.Entry<Integer, Note> e : notes.entrySet()) {
				int o = e.getKey();
				if (o == b || e.getValue().kind() != Kind.NO_PITCH ||
					e.getValue().length() != own.length()) {
					continue;
				}
				for (Watched w : watched) {
					int differs = 0;
					for (int[] row : w.read ? w.values : new int[0][]) {
						differs += row[b] >= 0 && row[o] >= 0 && row[b] != row[o] &&
							runner.isLoaded(row[b]) ? 1 : 0;
					}
					if (differs >= MIN_SEEDS) {
						return true;
					}
				}
			}
			return false;
		}

		/**
		 * Whether the address in the table of frequencies goes by {@code b}: it is a semitone away
		 * from that of the byte before or after. A tie can come to the table as well, with the
		 * pitch before.
		 */
		private static boolean follows(Watched w, int b) {
			int runs = 0;
			int fits = 0;
			for (int[] row : w.values) {
				if (row[b] < 0) {
					continue;
				}
				runs++;
				boolean fit = false;
				for (int by : new int[] { -1, 1 }) {
					int o = b + by;
					fit |= o >= 0 && o < row.length && row[o] >= 0 &&
						Math.floorMod(row[o] - row[b] - 2 * by, 2 * SEMITONES) == 0;
				}
				fits += fit ? 1 : 0;
			}
			// a transposition can carry out of the byte between the two; a tie fits by chance,
			// 1 in 12 times
			return fits > 0 && fits * 4 >= runs;
		}

		/** Whether {@code b} puts a 0 in every place where notes put what goes by their pitch. */
		private boolean silences(int b, Map<Integer, Note> notes) {
			int silent = 0;
			for (int seed = 0; seed < seeds; seed++) {
				Run own = runs.get(b)[seed];
				if (own == null) {
					continue;
				}
				// two notes of the same length, so that only the pitch is different
				List<Run> two = new ArrayList<>();
				for (Map.Entry<Integer, Note> e : notes.entrySet()) {
					Run r = runs.get(e.getKey())[seed];
					if (two.size() < 2 && r != null && e.getValue().kind() == Kind.NOTE &&
						e.getValue().length() == notes.get(b).length()) {
						two.add(r);
					}
				}
				if (two.size() < 2) {
					continue;
				}
				boolean some = false;
				for (Map.Entry<Integer, Integer> e : two.get(0).writes.entrySet()) {
					Integer other = two.get(1).writes.get(e.getKey());
					Integer mine = own.writes.get(e.getKey());
					// a scratch cell that the rest does not use says nothing
					if (other != null && !other.equals(e.getValue()) && mine != null &&
						!own.isPosition(e.getKey())) {
						if (mine != 0) {
							return false;
						}
						some = true;
					}
				}
				silent += some ? 1 : 0;
			}
			return silent >= MIN_SEEDS;
		}
	}
}
