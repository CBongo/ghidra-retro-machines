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

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

/** {@link C64BootCia}. */
public class C64BootCiaTest {

	private static C64BootCia timerA(int latch, int control) {
		C64BootCia cia = new C64BootCia();
		cia.write(4, latch & 0xFF);
		cia.write(5, latch >> 8);
		cia.write(14, control);
		return cia;
	}

	@Test
	public void timerRunsOutOnceInLatchPlusOneCycles() {
		C64BootCia cia = timerA(99, 0x11);
		cia.write(13, 0x81);
		for (int i = 0; i < 24; i++) {
			cia.tick(4);
		}
		assertFalse(cia.interrupt());
		assertEquals(3, cia.count(0));
		cia.tick(4);
		assertTrue(cia.interrupt());
		assertEquals(99, cia.count(0));
	}

	@Test
	public void readingTheFlagsClearsThem() {
		C64BootCia cia = timerA(3, 0x11);
		cia.tick(4);
		assertFalse("masked", cia.interrupt());
		assertEquals(0x01, cia.read(13));
		assertEquals(0, cia.read(13));
		cia.write(13, 0x81);
		cia.tick(4);
		assertEquals(0x81, cia.read(13));
		assertFalse(cia.interrupt());
	}

	@Test
	public void maskBitsAreSetAndClearedApart() {
		C64BootCia cia = new C64BootCia();
		cia.write(13, 0x83);
		assertEquals(3, cia.mask());
		cia.write(13, 0x01);
		assertEquals(2, cia.mask());
		cia.write(13, 0x7F);
		assertEquals(0, cia.mask());
	}

	@Test
	public void aOneShotTimerStops() {
		C64BootCia cia = timerA(3, 0x19);
		assertEquals("the load strobe is not kept", 0x09, cia.control(0));
		cia.tick(4);
		assertEquals(0x08, cia.control(0));
		cia.read(13);
		cia.tick(400);
		assertEquals(0, cia.read(13));
	}

	@Test
	public void timerBCanCountTimerA() {
		C64BootCia cia = timerA(3, 0x11);
		cia.write(6, 1);
		cia.write(7, 0);
		cia.write(15, 0x51);
		cia.tick(4);
		assertEquals(0, cia.count(1));
		cia.tick(4);
		assertEquals(0x03, cia.read(13));
	}
}
