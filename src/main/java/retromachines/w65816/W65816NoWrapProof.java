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

/**
 * The pure proof predicates behind {@link W65816NoWrapAnalyzer} (bead grm-9nxj.61): given what the
 * analyzer knows about one 16-bit access, may its two byte accesses be presented as one word access
 * at the low byte's address? Each method returns {@code null} when proved, else the reason the
 * access stays split. No program state, so the cases are unit-testable.
 *
 * <p>Two things must both hold. (1) <b>No wrap edge</b>: the spec computes the high byte's address
 * separately, and it is {@code lo + 1} exactly except for a direct-page access whose low byte is
 * at {@code $FFFF} (the 16-bit DP wrap into bank 0). Data-bank and long modes are linear 24-bit,
 * stack-relative is linear by the spec (grm-9nxj.44). (2) <b>Not an I/O register</b>: a register
 * pair read must stay two reads, so an access that may touch {@code $2000-$5FFF} of a system bank
 * ({@code bank & $7F <= $3F}) stays split. That window is a backstop; the analyzer also keeps
 * split any access overlapping a block the loader marked volatile.
 */
final class W65816NoWrapProof {

	static final String DP_WRAP_EDGE = "dp-wrap-edge";
	static final String IO_WINDOW = "io-window";
	static final String IO_INDEX16 = "io-possible(index16,sysbank)";

	/** Low and high end of the I/O backstop window (PPU, APU, joypad, DMA, coprocessor ports). */
	static final long IO_LO = 0x2000;
	static final long IO_HI = 0x5fff;

	private W65816NoWrapProof() {
	}

	/** Whether {@code bank} is one whose {@code $2000-$5FFF} holds hardware registers. */
	static boolean isSystemBank(long bank) {
		return (bank & 0x7f) <= 0x3f;
	}

	/** Whether the offset range {@code [lo, hi]} overlaps the I/O window. */
	static boolean touchesIoWindow(long lo, long hi) {
		return lo <= IO_HI && hi >= IO_LO;
	}

	/**
	 * A plain direct-page access in native mode with DP known. {@code lo} is the spec's low
	 * address, {@code (dp + nn) & $FFFF}; the word access is exact unless it is {@code $FFFF}.
	 * Direct page is bank 0, a system bank.
	 */
	static String directPage(long dp, int nn) {
		long lo = (dp + (nn & 0xff)) & 0xffff;
		if (lo == 0xffff) {
			return DP_WRAP_EDGE;
		}
		return touchesIoWindow(lo, lo + 1) ? IO_WINDOW : null;
	}

	/**
	 * A data-bank or long access at {@code bank:off}, optionally indexed; {@code bank} is -1 when
	 * unknown. Not indexed: the two bytes are {@code off} and {@code off+1}. Indexed with an 8-bit
	 * index: the access lies within {@code [off, off+$100]}. Indexed with a 16-bit index the
	 * effective address can carry into the next bank, so it is proved only when the bank is known
	 * and neither it nor the next one is a system bank. {@code assumeIndex} drops the index from
	 * the I/O test (diagnostic; not a proof).
	 */
	static String linear(long off, boolean indexed, boolean x16, long bank, boolean assumeIndex) {
		boolean widen = indexed && !assumeIndex;
		if (widen && x16) {
			boolean safe = bank >= 0 && !isSystemBank(bank) && !isSystemBank(bank + 1);
			return safe ? null : IO_INDEX16;
		}
		long hi = off + (widen ? 0x100L : 1L);
		boolean system = bank < 0 || isSystemBank(bank);
		return system && touchesIoWindow(off, Math.min(hi, 0xffffL)) ? IO_WINDOW : null;
	}
}
