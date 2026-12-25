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
 * Drive 8 as the serial lines see it, for {@link C64BootRun} (bead grm-5c93.11): the standard
 * Commodore serial protocol, answered by {@link Cbm1541Dos}. Pure logic.
 * <p>
 * The run answers the KERNAL ROM's serial routines at their entries and does not need this. It is
 * for a program that carries its own copy of them: copies differ in addresses and zero page cells,
 * but a stock 1541 has to understand all of them, so the lines are what they have in common.
 * <p>
 * A line is <i>asserted</i> when either side pulls it low. The other side of the protocol is the
 * KERNAL's code at {@code $ED11-$EEBA}. Fast loaders are not this protocol; they need the drive's CPU.
 */
final class C64SerialDrive {

	/** What the drive waits for or does next. */
	private enum State {
		/** Not addressed. */
		IDLE,
		/** ATN came, and holds DATA; the C64 asserts CLK only after ATN. */
		ATTENTION,
		/** Holds DATA; the C64 releases CLK when it is ready to send a byte. */
		HOLD,
		/** Released DATA; the C64 asserts CLK for the first bit, or waits to say it is the last byte. */
		READY,
		/** Holds DATA for a moment to acknowledge "last byte". */
		LAST_BYTE_SEEN,
		/** A bit is being set up: DATA counts when the C64 releases CLK. */
		BIT_SETUP,
		/** The bit was taken; the C64 asserts CLK again. */
		BIT_TAKEN,
		/** After TALK: the C64 releases CLK, then the drive takes it. */
		TURNAROUND,
		/** Holds CLK for a moment before offering a byte. */
		TALK_PAUSE,
		/** Released CLK; the C64 releases DATA when it is ready. */
		TALK_OFFER,
		/** The last byte: says so by waiting until the C64 asserts DATA. */
		TALK_LAST,
		/** The C64 acknowledged; it releases DATA again. */
		TALK_LAST_SEEN,
		/** The moment before the first bit. */
		TALK_START,
		/** Holds CLK with a bit on DATA. */
		TALK_BIT,
		/** Released CLK: the bit is valid. */
		TALK_BIT_VALID,
		/** All bits sent; the C64 asserts DATA to acknowledge. */
		TALK_DONE
	}

	private static final int DEVICE = 8;
	private static final int UNLISTEN = 0x3F, UNTALK = 0x5F;
	private static final int BITS = 8;
	/** A talker silent this long says that its next byte is the last. */
	private static final int LAST_BYTE_CYCLES = 200;
	/** Under the 256 cycles after which the C64 takes a silence for "last byte". */
	private static final int SHORT_PAUSE = 60;
	/** Longer than the C64's polling loop, about ten instructions. */
	private static final int BIT_CYCLES = 80;

	private final Cbm1541Dos dos;
	private State state = State.IDLE;
	private boolean atn;
	private boolean clockIn;
	private boolean dataIn;
	private boolean clockOut;
	private boolean dataOut;
	private boolean listening;
	private boolean talking;
	private int elapsed;
	private int shift;
	private int bits;
	private boolean last;

	C64SerialDrive(Cbm1541Dos dos) {
		this.dos = dos;
	}

	/** Let go of the bus: the KERNAL ROM's routines are answered elsewhere. */
	void reset() {
		listening = false;
		talking = false;
		enter(State.IDLE, false, false);
	}

	/** Whether CLK is asserted by the drive. */
	boolean clock() {
		return clockOut;
	}

	/** Whether DATA is asserted by the drive. */
	boolean data() {
		return dataOut;
	}

	/** Let {@code cycles} pass. */
	void tick(int cycles) {
		elapsed += cycles;
		advance();
	}

	/** The C64 set its three output lines; true is asserted. */
	void lines(boolean attention, boolean clock, boolean data) {
		clockIn = clock;
		dataIn = data;
		if (attention != atn) {
			atn = attention;
			if (attention) {
				enter(State.ATTENTION, false, true); // every device listens to a command
			}
			else if (talking) {
				enter(State.TURNAROUND, false, true);
			}
			else if (!listening) {
				enter(State.IDLE, false, false);
			}
		}
		advance();
	}

	private void enter(State next, boolean clock, boolean data) {
		state = next;
		clockOut = clock;
		dataOut = data;
		elapsed = 0;
	}

	private void advance() {
		switch (state) {
			case IDLE -> {
				// nothing to do
			}
			case ATTENTION -> {
				if (clockIn) {
					enter(State.HOLD, false, true);
				}
			}
			case HOLD -> {
				if (!clockIn) {
					bits = 0;
					shift = 0;
					last = false;
					enter(State.READY, false, false);
				}
			}
			case READY -> {
				if (clockIn) {
					enter(State.BIT_SETUP, false, false);
				}
				else if (!last && elapsed > LAST_BYTE_CYCLES) {
					last = true;
					enter(State.LAST_BYTE_SEEN, false, true);
				}
			}
			case LAST_BYTE_SEEN -> {
				if (elapsed >= SHORT_PAUSE) {
					enter(State.READY, false, false);
				}
			}
			case BIT_SETUP -> {
				if (!clockIn) {
					shift |= (dataIn ? 0 : 1) << bits++;
					enter(State.BIT_TAKEN, false, false);
				}
			}
			case BIT_TAKEN -> {
				if (clockIn && bits < BITS) {
					enter(State.BIT_SETUP, false, false);
				}
				else if (clockIn) {
					enter(State.HOLD, false, true);
					received(shift);
				}
			}
			case TURNAROUND -> {
				if (!clockIn) {
					enter(State.TALK_PAUSE, true, false);
				}
			}
			case TALK_PAUSE -> {
				if (elapsed >= BIT_CYCLES) {
					enter(State.TALK_OFFER, false, false);
				}
			}
			case TALK_OFFER -> {
				if (!dataIn) {
					offer();
				}
			}
			case TALK_LAST -> {
				if (dataIn) {
					enter(State.TALK_LAST_SEEN, false, false);
				}
			}
			case TALK_LAST_SEEN -> {
				if (!dataIn) {
					enter(State.TALK_START, false, false);
				}
			}
			case TALK_START -> {
				if (elapsed >= SHORT_PAUSE) {
					sendBit();
				}
			}
			case TALK_BIT -> {
				if (elapsed >= BIT_CYCLES) {
					enter(State.TALK_BIT_VALID, false, dataOut);
				}
			}
			case TALK_BIT_VALID -> {
				if (elapsed >= BIT_CYCLES && bits < BITS) {
					sendBit();
				}
				else if (elapsed >= BIT_CYCLES) {
					enter(State.TALK_DONE, true, false);
				}
			}
			case TALK_DONE -> {
				if (dataIn && last) {
					enter(State.IDLE, false, false);
				}
				else if (dataIn) {
					enter(State.TALK_PAUSE, true, false);
				}
			}
		}
	}

	/** The C64 wants a byte. With none to send the drive stays silent, and the C64 times out. */
	private void offer() {
		int value = dos.read();
		if (value < 0) {
			enter(State.IDLE, false, false);
			return;
		}
		shift = value;
		bits = 0;
		last = dos.isLastByte();
		enter(last ? State.TALK_LAST : State.TALK_START, false, false);
	}

	private void sendBit() {
		boolean one = (shift >> bits++ & 1) != 0;
		enter(State.TALK_BIT, true, !one);
	}

	private void received(int value) {
		if (!atn) {
			dos.write(value);
		}
		else if (value == UNLISTEN) {
			if (listening) {
				dos.unlisten();
			}
			listening = false;
		}
		else if (value == UNTALK) {
			if (talking) {
				dos.untalk();
			}
			talking = false;
		}
		else if ((value & 0xE0) == 0x20) {
			listening = (value & 0x1F) == DEVICE;
		}
		else if ((value & 0xE0) == 0x40) {
			talking = (value & 0x1F) == DEVICE;
		}
		else if (listening) {
			dos.listen(value);
		}
		else if (talking) {
			dos.talk(value);
		}
	}
}
