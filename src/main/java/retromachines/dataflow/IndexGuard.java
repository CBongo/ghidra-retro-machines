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
package retromachines.dataflow;

import java.util.List;

/**
 * The pure range arithmetic of a recovered INDEX GUARD (grm-c9d.8.2): {@code CMP reg,#imm}
 * followed by a conditional carry branch bounds an 8-bit register on the path that falls through
 * the branch, and a few affine register moves carry that range to the register a table is indexed
 * by. No Ghidra types: {@link IndexGuardRecovery} reads the listing, this class only decides what
 * the numbers mean. CMP, BCC and BCS are the same instructions on 6502, 65816 and SPC700 (carry
 * set when {@code reg >= imm}, unsigned), so one core serves them all.
 *
 * <p>A {@link Range} is the set {@code lo, lo+step, ..., hi} of 8-bit values (16-bit with the
 * {@code bits} overloads, grm-9nxj.41.7: the 65816 with X = 0). Only the maps that
 * keep a range contiguous (modulo 2^bits) are modelled, and everything else yields {@code null}:
 * a caller must treat that as "no guard", never as a guess.
 */
public final class IndexGuard {

	private IndexGuard() {}

	/** The carry branch after the CMP; named for the branch, not for the path analysed. */
	enum Branch {
		/** Taken when the register is below the immediate (carry clear). */
		BCC,
		/** Taken when the register is at or above the immediate (carry set). */
		BCS,
		/** Taken when the register equals the immediate (zero set); only inside a chain. */
		BEQ,
		/** Taken when the register differs from the immediate; only inside a chain. */
		BNE;

		boolean isCarry() {
			return this == BCC || this == BCS;
		}

		/** Whether {@code reg} (compared against {@code imm}) falls through this branch. */
		boolean notTaken(int reg, int imm) {
			switch (this) {
				case BCC:
					return reg >= imm;
				case BCS:
					return reg < imm;
				case BEQ:
					return reg != imm;
				default:
					return reg == imm;
			}
		}
	}

	/** Most branches a chain between one CMP and the path analysed may hold. */
	static final int MAX_CHAIN = 3;

	/** The kinds of register map {@link Op} carries. */
	enum Kind {
		/** {@code ASL A}: x2, modulo 2^bits. */
		ASL,
		/** {@code LSR A}: logical shift right by one. */
		LSR,
		/** Add the constant {@link Op#k()}, modulo 2^bits (negative for a subtraction). */
		ADD
	}

	/**
	 * A register-to-register map carried along a straight run; plain copies are not listed.
	 * {@code k} is meaningful only for {@link Kind#ADD}: {@code SEC / SBC #n} is {@code add(-n)} and
	 * {@code CLC / ADC #n} is {@code add(n)} (the carry pinned by the instruction before, decimal
	 * mode assumed off, grm-c9d.10).
	 */
	record Op(Kind kind, int k) {
		/** {@code ASL A}: x2, modulo 2^bits. */
		static final Op ASL1 = new Op(Kind.ASL, 0);
		/** {@code LSR A}: logical shift right by one. */
		static final Op LSR1 = new Op(Kind.LSR, 0);

		/** {@code reg := reg + k} modulo 2^bits. */
		static Op add(int k) {
			return new Op(Kind.ADD, k);
		}
	}

	/** {@code lo, lo+step, ..., hi}: {@code step >= 1}, {@code (hi - lo) % step == 0}. */
	public record Range(int lo, int hi, int step) {
		public Range {
			if (lo < 0 || hi > 0xffff || lo > hi || step < 1 || (hi - lo) % step != 0) {
				throw new IllegalArgumentException("bad range " + lo + ".." + hi + "/" + step);
			}
		}

		@Override
		public String toString() {
			return String.format("%02x..%02x%s", lo, hi, step == 1 ? "" : " step " + step);
		}
	}

	/**
	 * The values {@code reg} can hold on the path that does NOT take {@code branch} after
	 * {@code CMP reg,#imm}: BCC not taken means {@code reg >= imm}, BCS not taken means
	 * {@code reg < imm}. Null when that set is empty, which no real guard produces.
	 */
	static Range fallThrough(Branch branch, int imm) {
		return fallThrough(List.of(branch), imm);
	}

	/**
	 * grm-gipk.18: the values {@code reg} can hold after {@code CMP reg,#imm} when the path falls
	 * through EVERY branch of {@code chain} (BEQ/BNE/BCC/BCS reading the one CMP's flags, at most
	 * {@link #MAX_CHAIN} of them, at least one a carry branch). 7th Saga: {@code CMP A,#$df / BEQ /
	 * BCC} not taken is {@code $e0..$ff}. Computed by enumerating the 256 values; null unless the
	 * survivors are one non-empty plain run (so no wrap, no holes).
	 */
	static Range fallThrough(List<Branch> chain, int imm) {
		return fallThrough(chain, imm, 8);
	}

	/**
	 * {@link #fallThrough(List, int)} for a register of {@code bits} (8 or 16) bits: the 65816's
	 * 16-bit index registers (grm-9nxj.41.7). Enumerates all {@code 2^bits} values (65536 at most,
	 * a few comparisons each); null unless the survivors are one non-empty plain run.
	 */
	static Range fallThrough(List<Branch> chain, int imm, int bits) {
		int mask = (1 << bits) - 1;
		if (imm < 0 || imm > mask || chain.isEmpty() || chain.size() > MAX_CHAIN ||
			chain.stream().noneMatch(Branch::isCarry)) {
			return null;
		}
		int lo = -1;
		int hi = -1;
		int count = 0;
		for (int v = 0; v <= mask; v++) {
			final int reg = v;
			if (chain.stream().allMatch(b -> b.notTaken(reg, imm))) {
				if (lo < 0) {
					lo = v;
				}
				hi = v;
				count++;
			}
		}
		return count == 0 || count != hi - lo + 1 ? null : new Range(lo, hi, 1);
	}

	/** The image of {@code r} under one {@code op}, or null when it is not a contiguous range. */
	static Range apply(Range r, Op op) {
		return apply(r, op, 8);
	}

	/** {@link #apply(Range, Op)} for a register of {@code bits} (8 or 16) bits; wraps mod {@code 2^bits}. */
	static Range apply(Range r, Op op, int bits) {
		int mod = 1 << bits;
		switch (op.kind()) {
			case ADD:
				// the image is contiguous only if the whole range stays inside one 2^bits block
				long lo = (long) r.lo() + op.k();
				long hi = (long) r.hi() + op.k();
				if (Math.floorDiv(lo, mod) != Math.floorDiv(hi, mod)) {
					return null;
				}
				return new Range(Math.floorMod(lo, mod), Math.floorMod(hi, mod), r.step());
			case ASL:
				// 2x stays in one 2^bits-block only if the whole range is below half or at/above half
				if (r.hi() * 2 < mod) {
					return new Range(r.lo() * 2, r.hi() * 2, r.step() * 2);
				}
				if (r.lo() * 2 >= mod) {
					return new Range(r.lo() * 2 - mod, r.hi() * 2 - mod, r.step() * 2);
				}
				return null;
			case LSR:
				if (r.step() == 1) {
					return new Range(r.lo() >> 1, r.hi() >> 1, 1);
				}
				// an even step maps even-aligned values to distinct neighbours; odd steps do not
				return r.step() % 2 == 0 && r.lo() % 2 == 0
						? new Range(r.lo() >> 1, r.hi() >> 1, r.step() / 2)
						: null;
			default:
				return null;
		}
	}

	/** {@link #apply(Range, Op)} for each of {@code ops} in program order; null if any declines. */
	static Range apply(Range r, List<Op> ops) {
		return apply(r, ops, 8);
	}

	/** {@link #apply(Range, List)} for a register of {@code bits} bits. */
	static Range apply(Range r, List<Op> ops, int bits) {
		Range cur = r;
		for (Op op : ops) {
			if (cur == null) {
				return null;
			}
			cur = apply(cur, op, bits);
		}
		return cur;
	}

	/** The smallest range holding both: what every caller of a routine may pass in. */
	static Range hull(Range a, Range b) {
		int step = gcd(gcd(a.step(), b.step()), Math.abs(a.lo() - b.lo()));
		int lo = Math.min(a.lo(), b.lo());
		int hi = Math.max(a.hi(), b.hi());
		return new Range(lo, hi, Math.max(1, step));
	}

	private static int gcd(int a, int b) {
		return b == 0 ? a : gcd(b, a % b);
	}

	/**
	 * The table slots a register range reaches when the register is a BYTE OFFSET into a table of
	 * {@code entryBytes}-wide entries: slots {@code lo/entryBytes .. hi/entryBytes}, returned as
	 * {@code {first, last}}. Null unless every reachable offset starts an entry, i.e. the step is
	 * the entry width and {@code lo} is a multiple of it (a step of 1 into word entries reaches
	 * the odd bytes between entries, and a step wider than the entry skips some, so neither is a
	 * contiguous run of slots).
	 */
	public static int[] slotSpan(Range offsets, int entryBytes) {
		if (offsets == null || entryBytes < 1 || offsets.step() != entryBytes ||
			offsets.lo() % entryBytes != 0) {
			return null;
		}
		return new int[] { offsets.lo() / entryBytes, offsets.hi() / entryBytes };
	}
}
