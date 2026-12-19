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

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;

import org.junit.Test;

/** The load-address fit test (grm-1.10.37): a stale header base is noted, a right one is not. */
public class AppleLoadAddressFitTest {

	/**
	 * {@code routines} routines of 8 bytes each, assembled for {@code base}: each starts with
	 * {@code JSR} to the next routine, pads with NOPs and ends with RTS, so every call target
	 * follows an RTS at {@code base} and nowhere else.
	 */
	private static byte[] image(int base, int routines) {
		byte[] d = new byte[1 + routines * 8];
		d[0] = 0x60;
		for (int r = 0; r < routines; r++) {
			int at = 1 + r * 8;
			int next = base + 1 + ((r + 1) % routines) * 8;
			d[at] = 0x20;
			d[at + 1] = (byte) next;
			d[at + 2] = (byte) (next >> 8);
			for (int i = 3; i < 7; i++) {
				d[at + i] = (byte) 0xEA;
			}
			d[at + 7] = 0x60;
		}
		return d;
	}

	@Test
	public void staleHeaderBaseIsBeaten() {
		byte[] d = image(0x4000, 64);
		AppleLoadAddressFit.Better fit = AppleLoadAddressFit.better(d, 0x2800);
		assertNotNull(fit);
		assertEquals(0x4000, fit.best().base());
		assertEquals(64, fit.best().hits());
		assertEquals(0, fit.placed().hits());
	}

	@Test
	public void rightBaseIsNotNoted() {
		assertNull(AppleLoadAddressFit.better(image(0x4000, 64), 0x4000));
	}

	@Test
	public void unalignedRightBaseIsNotNoted() {
		// The placed base is a candidate even when it is not page-aligned.
		assertNull(AppleLoadAddressFit.better(image(0x4003, 64), 0x4003));
	}

	@Test
	public void fewHitsAreNotEnough() {
		assertNull(AppleLoadAddressFit.better(image(0x4000, AppleLoadAddressFit.MIN_HITS - 1),
			0x2800));
	}

	@Test
	public void dataWithoutCallsIsNotNoted() {
		assertNull(AppleLoadAddressFit.better(new byte[4096], 0x2000));
	}
}
