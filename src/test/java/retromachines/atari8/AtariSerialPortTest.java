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

import static org.junit.Assert.assertEquals;

import java.util.HexFormat;

import org.junit.Test;

/** The drive on POKEY's serial port (bead grm-1.11.27). */
public class AtariSerialPortTest {

	private static final String READ_SECTOR_258 = "3152020186";

	/** Sends a command frame and reads what comes back, as hex. */
	private static String exchange(AtariSerialPort port, String frame) {
		port.write(AtariSerialPort.IRQST_IRQEN, AtariSerialPort.INPUT_READY);
		port.write(AtariSerialPort.PBCTL, 0x34);
		for (byte b : HexFormat.of().parseHex(frame)) {
			port.write(AtariSerialPort.SERIN_SEROUT, b & 0xFF);
			assertEquals("still sending", 8, port.status() & AtariSerialPort.OUTPUT_DONE);
			pass(port);
			assertEquals("sent", 0, port.status() & AtariSerialPort.OUTPUT_DONE);
		}
		port.write(AtariSerialPort.PBCTL, 0x3C);
		StringBuilder got = new StringBuilder();
		pass(port);
		while (port.interrupts() == AtariSerialPort.INPUT_READY) {
			port.write(AtariSerialPort.IRQST_IRQEN, 0);
			port.write(AtariSerialPort.IRQST_IRQEN, AtariSerialPort.INPUT_READY);
			got.append(String.format("%02x", port.read()));
			pass(port);
		}
		return got.toString();
	}

	private static void pass(AtariSerialPort port) {
		for (int i = 0; i < 50; i++) {
			port.step();
		}
	}

	private static AtariSerialPort port(String answer) {
		return new AtariSerialPort((command, sector) -> command == 0x52 && sector == 0x0102
				? HexFormat.of().parseHex(answer)
				: null);
	}

	@Test
	public void aSectorComesWithItsChecksum() {
		assertEquals("41" + "43" + "f0f0" + "e1", exchange(port("43f0f0"), READ_SECTOR_258));
	}

	@Test
	public void aBadSectorAnswersEWithItsData() {
		assertEquals("41" + "45" + "0102" + "03", exchange(port("450102"), READ_SECTOR_258));
	}

	@Test
	public void anUnknownCommandIsRefused() {
		assertEquals("4e", exchange(port("43"), "3121020155"));
	}

	@Test
	public void aDamagedFrameOrAnotherDeviceGetsNoAnswer() {
		assertEquals("", exchange(port("43f0"), "3152020100"));
		assertEquals("", exchange(port("43f0"), "3252020187"));
		assertEquals("", exchange(port("43f0"), "3152"));
	}

	@Test
	public void aNewCommandDropsTheOldAnswer() {
		AtariSerialPort port = port("43f0f0");
		exchange(port, READ_SECTOR_258);
		assertEquals("4143f0f0e1", exchange(port, READ_SECTOR_258));
	}
}
