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

import java.io.ByteArrayOutputStream;

/**
 * POKEY's serial port with one disk drive on it, for loaders that do not use the OS (bead
 * grm-1.11.27). Pure logic, no Ghidra types.
 * <p>
 * The program holds the command line low (port B control, $D303) while it sends five bytes: device,
 * command, two bytes of sector number, checksum. When it lets go, the drive answers {@code A}, then
 * {@code C} or {@code E}, the data and a checksum. Each byte causes an interrupt if IRQEN allows it.
 * <p>
 * Time is counted in instructions, and the drive waits for the program: the next byte comes a little
 * after the last one was read, so none is lost and there is no baud rate.
 */
final class AtariSerialPort {

	/** The disk behind the port. */
	interface Drive {
		/** The answer to a command: {@code C} or {@code E} and the data, or null to refuse. */
		byte[] answer(int command, int sector);
	}

	static final int SERIN_SEROUT = 0xD20D;
	static final int IRQST_IRQEN = 0xD20E;
	static final int PBCTL = 0xD303;

	/** Interrupt bits of IRQEN and IRQST. */
	static final int INPUT_READY = 0x20;
	static final int OUTPUT_READY = 0x10;
	static final int OUTPUT_DONE = 0x08;

	private static final int DEVICE = 0x31;
	private static final int BYTE_TIME = 20;

	private final Drive drive;
	private final ByteArrayOutputStream frame = new ByteArrayOutputStream();
	private byte[] answer = new byte[0];
	private int next;
	/** Instructions until the next byte arrives, or 0 when none is on its way. */
	private int arriving;
	/** Instructions until the byte being sent has left, or 0. */
	private int leaving;
	private int input = 0xFF;
	private int enabled;
	/** Latched interrupts, a set bit for each; {@link #OUTPUT_DONE} is not latched. */
	private int pending;
	private boolean commandLine;
	private boolean used;

	AtariSerialPort(Drive drive) {
		this.drive = drive;
	}

	/** One instruction passes. */
	void step() {
		if (arriving > 0 && --arriving == 0) {
			input = answer[next++] & 0xFF;
			pending |= INPUT_READY & enabled;
		}
		if (leaving > 0) {
			leaving--;
		}
	}

	/** The enabled interrupts that are waiting. */
	int interrupts() {
		return (pending | (used && leaving == 0 ? OUTPUT_DONE : 0)) & enabled;
	}

	/** IRQST: a waiting interrupt reads as 0. */
	int status() {
		return ~(pending | (used && leaving == 0 ? OUTPUT_DONE : 0)) & 0xFF;
	}

	/** Forgets interrupts, as the OS does before it calls the handler. */
	void acknowledge(int interrupts) {
		pending &= ~interrupts;
	}

	/** SERIN. */
	int read() {
		if (arriving == 0 && next < answer.length) {
			arriving = BYTE_TIME;
		}
		return input;
	}

	void write(int address, int value) {
		switch (address) {
			case SERIN_SEROUT -> {
				used = true;
				leaving = BYTE_TIME;
				pending |= OUTPUT_READY & enabled;
				if (commandLine) {
					frame.write(value);
				}
			}
			case IRQST_IRQEN -> {
				enabled = value;
				pending &= value; // disabling an interrupt also forgets it
			}
			case PBCTL -> commandLine((value & 0x38) == 0x30);
			default -> {
				// not part of the serial port
			}
		}
	}

	private void commandLine(boolean low) {
		if (low && !commandLine) {
			frame.reset();
			answer = new byte[0];
			next = 0;
			arriving = 0;
		}
		if (!low && commandLine) {
			byte[] f = frame.toByteArray();
			if (f.length == 5 && (f[0] & 0xFF) == DEVICE && (f[4] & 0xFF) == checksum(f, 0, 4)) {
				answer = reply(drive.answer(f[1] & 0xFF, (f[2] & 0xFF) | (f[3] & 0xFF) << 8));
				arriving = BYTE_TIME;
			}
		}
		commandLine = low;
	}

	private static byte[] reply(byte[] result) {
		if (result == null) {
			return new byte[] { 'N' };
		}
		ByteArrayOutputStream all = new ByteArrayOutputStream();
		all.write('A');
		all.writeBytes(result);
		if (result.length > 1) {
			all.write(checksum(result, 1, result.length));
		}
		return all.toByteArray();
	}

	/** The sum of the bytes, each carry added back in. */
	static int checksum(byte[] b, int from, int to) {
		int sum = 0;
		for (int i = from; i < to; i++) {
			sum += b[i] & 0xFF;
			sum = (sum & 0xFF) + (sum >> 8);
		}
		return sum;
	}
}
