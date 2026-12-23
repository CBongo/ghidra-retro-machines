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
import static org.junit.Assert.assertNull;

import org.junit.Test;

/** {@link AtariIoBlock} (bead grm-1.11.8): what a call's comment says. */
public class AtariIoBlockTest {

	private static AtariIoBlock block(int... offsetsAndValues) {
		AtariIoBlock b = new AtariIoBlock();
		for (int i = 0; i < offsetsAndValues.length; i += 2) {
			b.set(offsetsAndValues[i], offsetsAndValues[i + 1]);
		}
		return b;
	}

	@Test
	public void cio() {
		assertEquals("CIO OPEN #1: \"D:X\", read", block(2, 3, 4, 0, 5, 0x30, 10, 4).describeCio(1, "D:X"));
		assertEquals("CIO CLOSE #2", block(2, 12, 4, 0, 5, 0x30).describeCio(2, null));
		assertEquals("CIO GET CHARACTERS: buffer $3000, 512 bytes",
			block(2, 7, 4, 0, 5, 0x30, 8, 0, 9, 2).describeCio(-1, null));
		assertEquals("CIO PUT CHARACTERS #0: one byte in A",
			block(2, 11, 8, 0, 9, 0).describeCio(0, null));
		assertNull("command not known", block(4, 0, 5, 0x30).describeCio(1, null));
	}

	@Test
	public void sio() {
		assertEquals("Disk D1: read sector 720, buffer $3200",
			block(0, 0x31, 1, 1, 2, 0x52, 4, 0, 5, 0x32, 10, 0xD0, 11, 2).describeSio(false));
		assertEquals("Disk write", block(2, 0x50, 10, 5).describeSio(true));
		assertEquals("SIO device $50 unit 1 command $57", block(0, 0x50, 1, 1, 2, 0x57).describeSio(false));
		assertNull(block(0, 0x31).describeSio(true));
	}
}
