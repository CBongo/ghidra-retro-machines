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

import java.util.Arrays;

/**
 * Does a binary's own code say it runs somewhere other than where it is placed (grm-1.10.37)?
 * <p>
 * A DOS 3.3 or ProDOS header gives the address {@code BLOAD} uses, but a game that names every
 * address in its load commands can leave a stale one there: Ultima IV's {@code ULT4} header says
 * {@code $2800} and {@code BOOT} runs it at {@code $4000}. Placed at the header's address, every
 * internal call misses its routine.
 * <p>
 * The test reads every {@code $20} (JSR abs) and {@code $4C} (JMP abs) byte as an opcode, without
 * decoding, so the site list is the same for every candidate base. For a base {@code B}, a site's
 * target {@code T} is in range when {@code B < T < B+len}, and a hit when the byte before it is
 * {@code $60} (RTS): routines start where the previous one returned. Bases are page-aligned from
 * {@code $0800} while the image still ends at or below {@code $C000}, a wide search on purpose:
 * small shifts around the header found a false fit for ULT4 ({@code $27FD}, 9 of 599), while the
 * real base scores 445 of 1017 against the header's 5 of 599.
 * <p>
 * The tool {@code tools/recon/apple2/load_base_fit.py} applies the same rule to a corpus; that is
 * how the threshold in {@link #better} was chosen (307 DOS 3.3 B files, 2026-12-19).
 */
final class AppleLoadAddressFit {

	static final int LOW = 0x0800;
	static final int HIGH = 0xC000;
	/** The fewest hits a better base needs before it is reported. */
	static final int MIN_HITS = 16;
	/** How many times the placed base's hits the better base needs. */
	static final int RATIO = 4;

	private static final int RTS = 0x60;
	private static final int JSR = 0x20;
	private static final int JMP = 0x4C;

	/** One base's score: hits (target follows an RTS) out of in-range targets. */
	record Score(int base, int hits, int inRange) {
	}

	/** A base that fits clearly better than the placed one, with both scores. */
	record Better(Score placed, Score best) {
	}

	private AppleLoadAddressFit() {
	}

	static Score score(byte[] data, int[] targets, int base) {
		int end = base + data.length;
		int inRange = 0;
		int hits = 0;
		for (int t : targets) {
			if (t > base && t < end) {
				inRange++;
				if ((data[t - base - 1] & 0xFF) == RTS) {
					hits++;
				}
			}
		}
		return new Score(base, hits, inRange);
	}

	static int[] targets(byte[] data) {
		int[] out = new int[Math.max(0, data.length - 2)];
		int n = 0;
		for (int i = 0; i + 2 < data.length; i++) {
			int op = data[i] & 0xFF;
			if (op == JSR || op == JMP) {
				out[n++] = (data[i + 1] & 0xFF) | ((data[i + 2] & 0xFF) << 8);
			}
		}
		return Arrays.copyOf(out, n);
	}

	/**
	 * The best-fitting base when it beats the placed one clearly: at least {@link #MIN_HITS} hits,
	 * {@link #RATIO} times the placed base's (counting zero as one), and at least one in ten of its
	 * in-range targets. Ties go to the base nearest the placed one.
	 *
	 * @param data the image bytes
	 * @param placed the address the image is placed at
	 * @return the better fit, or null when the placed address is not clearly beaten
	 */
	static Better better(byte[] data, int placed) {
		int[] targets = targets(data);
		Score here = score(data, targets, placed);
		Score best = here;
		for (int b = LOW; b + data.length <= HIGH; b += 0x100) {
			Score s = score(data, targets, b);
			if (s.hits() > best.hits() || (s.hits() == best.hits() &&
				Math.abs(b - placed) < Math.abs(best.base() - placed))) {
				best = s;
			}
		}
		if (best.base() == placed || best.hits() < MIN_HITS ||
			best.hits() < RATIO * Math.max(here.hits(), 1) || best.hits() * 10 < best.inRange()) {
			return null;
		}
		return new Better(here, best);
	}
}
