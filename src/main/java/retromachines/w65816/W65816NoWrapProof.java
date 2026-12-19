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
package retromachines.w65816;

import retromachines.descriptor.IoMap;

/**
 * The pure proof predicates behind {@link W65816NoWrapAnalyzer} (bead grm-9nxj.61, .88): given what
 * the analyzer knows about one 16-bit access, may its two byte accesses be presented as one word
 * access at the low byte's address? Each method returns {@code null} when proved, else the reason the
 * access stays split. No program state (the machine's I/O facts arrive as an {@link IoMap}, its
 * register typing as a {@link WordTyping}), so the cases are unit-testable.
 *
 * <p>Two things must both hold. (1) <b>No wrap edge</b>: the spec computes the high byte's address
 * separately, and it is {@code lo + 1} exactly except for a direct-page access whose low byte is
 * at {@code $FFFF} (the 16-bit DP wrap into bank 0). Data-bank and long modes are linear 24-bit,
 * stack-relative is linear by the spec (grm-9nxj.44). (2) <b>Not an I/O register, unless the
 * machine declares it a 16-bit register</b>: a register pair read must stay two reads, so an access
 * whose reach may touch I/O stays split, where "may touch" is the machine descriptor's
 * ({@link IoMap}), with an unknown data bank meaning any bank. The one exception is a plain,
 * unindexed access in a known bank whose two bytes are exactly one 2-byte field the descriptor
 * types at the register's home address ({@link WordTyping}); that is a register the machine
 * declares as a word. This class holds no machine constant.
 */
final class W65816NoWrapProof {

	static final String DP_WRAP_EDGE = "dp-wrap-edge";
	static final String IO_TOUCH = "io-may-touch";
	static final String IO_INDEXED = "io-may-touch(indexed)";
	static final String IO_UNKNOWN_BANK = "io-may-touch(unknown-bank)";
	static final String IO_STRADDLE = "io-not-a-typed-word";

	/** Whether the descriptor types the 24-bit address as one 2-byte field starting exactly there. */
	interface WordTyping {
		boolean isWordField(long home24);
	}

	private W65816NoWrapProof() {
	}

	/**
	 * A plain direct-page access in native mode with DP known. {@code lo} is the spec's low
	 * address, {@code (dp + nn) & $FFFF}; the word access is exact unless it is {@code $FFFF}.
	 * Direct page is bank 0, so the I/O test is the known-bank one over {@code [lo, lo+1]}.
	 */
	static String directPage(long dp, int nn, IoMap io, WordTyping typing) {
		long lo = (dp + (nn & 0xff)) & 0xffff;
		if (lo == 0xffff) {
			return DP_WRAP_EDGE;
		}
		return ioVerdict(io, typing, lo, false, false, 0, false);
	}

	/**
	 * A data-bank or long access at {@code bank:off}, optionally indexed; {@code bank} is -1 when
	 * unknown. The two bytes are {@code off} and {@code off+1} (carrying into the next bank at
	 * {@code $FFFF}); an 8-bit index widens the reach by up to {@code $FF}, a 16-bit index by up to
	 * {@code $FFFF} (the effective address may carry into the next bank, wrapping at 24 bits).
	 * {@code assumeIndex} drops the index from the I/O test (diagnostic; not a proof).
	 */
	static String linear(long off, boolean indexed, boolean x16, long bank, boolean assumeIndex,
			IoMap io, WordTyping typing) {
		return ioVerdict(io, typing, off, indexed && !assumeIndex, x16, bank, bank < 0);
	}

	private static String ioVerdict(IoMap io, WordTyping typing, long off, boolean widen,
			boolean x16, long bank, boolean unknownBank) {
		long reach = 1 + (widen ? (x16 ? 0xffffL : 0xffL) : 0L);   // bytes beyond the low byte
		if (unknownBank) {
			if (!mayTouchAnyBank(io, off, off + reach)) {
				return null;
			}
			return IO_UNKNOWN_BANK;
		}
		long lo24 = (bank & 0xff) << 16 | off;
		if (!mayTouch24(io, lo24, lo24 + reach)) {
			return null;
		}
		if (widen) {
			return IO_INDEXED;
		}
		if (!io.hasDescriptorFacts() || !mayTouch24(io, lo24, lo24) || !mayTouch24(io, lo24 + 1, lo24 + 1)) {
			return IO_TOUCH;
		}
		return typing.isWordField(io.home(lo24)) ? null : IO_STRADDLE;
	}

	/** {@link IoMap#mayTouchIo} over a span that may run past bank $FF (24-bit wrap). */
	private static boolean mayTouch24(IoMap io, long lo, long hi) {
		if (hi > 0xffffffL) {
			return io.mayTouchIo(lo, 0xffffffL) || io.mayTouchIo(0, hi & 0xffffffL);
		}
		return io.mayTouchIo(lo, hi);
	}

	/** {@link IoMap#mayTouchIoAnyBank} over an offset span that may carry past {@code $FFFF}. */
	private static boolean mayTouchAnyBank(IoMap io, long lo, long hi) {
		if (hi > 0xffffL) {
			return io.mayTouchIoAnyBank((int) lo, 0xffff) || io.mayTouchIoAnyBank(0, (int) (hi - 0x10000));
		}
		return io.mayTouchIoAnyBank((int) lo, (int) hi);
	}
}
