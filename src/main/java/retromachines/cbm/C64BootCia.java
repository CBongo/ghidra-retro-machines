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

/**
 * The timers and interrupt flags of one 6526 CIA, for {@link C64BootRun} (bead grm-5c93.8). Pure
 * logic. The registers' other jobs (ports, clock, serial shift) stay with the run.
 * <p>
 * Time comes in lumps of a few cycles, one per instruction, so a counter is right on average and
 * not to the cycle. Timers that count the CNT pin never move: nothing drives it.
 */
@SuppressWarnings("OperatorPrecedence") // bit fields, as in Nmos6502
final class C64BootCia {

	private static final int START = 0x01, ONE_SHOT = 0x08, FORCE_LOAD = 0x10;
	private static final int TIMER_A = 0, TIMER_B = 1;

	private final int[] latch = { 0xFFFF, 0xFFFF };
	private final int[] count = { 0xFFFF, 0xFFFF };
	private final int[] control = new int[2];
	private int mask;
	private int flags;

	/** Let {@code cycles} pass. */
	void tick(int cycles) {
		int underflows = 0;
		if ((control[TIMER_A] & (START | 0x20)) == START) {
			underflows = advance(TIMER_A, cycles);
		}
		if ((control[TIMER_B] & START) != 0) {
			switch (control[TIMER_B] >> 5 & 3) {
				case 0 -> advance(TIMER_B, cycles);
				case 2 -> advance(TIMER_B, underflows);
				default -> {
					// counts CNT
				}
			}
		}
	}

	/** Count down {@code by}; the number of times the timer ran out. */
	private int advance(int timer, int by) {
		count[timer] -= by;
		int underflows = 0;
		while (count[timer] < 0) {
			underflows++;
			flags |= 1 << timer;
			if ((control[timer] & ONE_SHOT) != 0) {
				control[timer] &= ~START;
				count[timer] = latch[timer];
				break;
			}
			count[timer] += latch[timer] + 1;
		}
		return underflows;
	}

	/** Whether the chip holds its interrupt line down. */
	boolean interrupt() {
		return (flags & mask) != 0;
	}

	/** The interrupt mask, bits 0-4. */
	int mask() {
		return mask;
	}

	/** Timer A (0) or B (1) as it stands. */
	int count(int timer) {
		return count[timer];
	}

	/** Control register A (0) or B (1); the start bit is clear once a one-shot timer ran out. */
	int control(int timer) {
		return control[timer];
	}

	/** Read timer, flag or control register {@code reg} (4-7, 13-15). Reading 13 clears the flags. */
	int read(int reg) {
		return switch (reg) {
			case 4, 6 -> count[(reg - 4) / 2] & 0xFF;
			case 5, 7 -> count[(reg - 4) / 2] >> 8;
			case 13 -> {
				int v = flags | (interrupt() ? 0x80 : 0);
				flags = 0;
				yield v;
			}
			case 14, 15 -> control[reg - 14];
			default -> throw new IllegalArgumentException("not a timer register: " + reg);
		};
	}

	/** Write timer, mask or control register {@code reg} (4-7, 13-15). */
	void write(int reg, int value) {
		switch (reg) {
			case 4, 6 -> latch[(reg - 4) / 2] = latch[(reg - 4) / 2] & 0xFF00 | value;
			case 5, 7 -> {
				int t = (reg - 4) / 2;
				latch[t] = latch[t] & 0xFF | value << 8;
				if ((control[t] & START) == 0) {
					count[t] = latch[t]; // a stopped timer takes the latch with its high byte
				}
			}
			case 13 -> { // bit 7 says set or clear the others
				int bits = value & 0x1F;
				mask = (value & 0x80) != 0 ? mask | bits : mask & ~bits;
			}
			case 14, 15 -> {
				int t = reg - 14;
				control[t] = value & ~FORCE_LOAD;
				if ((value & FORCE_LOAD) != 0) {
					count[t] = latch[t];
				}
			}
			default -> throw new IllegalArgumentException("not a timer register: " + reg);
		}
	}
}
