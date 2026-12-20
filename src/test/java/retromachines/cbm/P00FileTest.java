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

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import java.util.Arrays;

import org.junit.Test;

/** Pure-JUnit coverage of {@link P00File} (bead grm-z4va). */
public class P00FileTest {

	private static final byte[] PRG = { 0x00, 0x08, (byte) 0xA9, 0x01, 0x60 };

	@Test
	public void wrapThenParseRoundTrips() {
		byte[] p00 = P00File.wrap("EA_BOOT_3FE3", PRG);
		assertEquals(P00File.HEADER_LENGTH + PRG.length, p00.length);
		assertTrue(P00File.hasMagic(p00));
		P00File.Header h = P00File.parse(Arrays.copyOf(p00, P00File.HEADER_LENGTH), p00.length);
		assertNull(h.problem());
		assertEquals("EA_BOOT_3FE3", h.name());
		assertArrayEquals(PRG, Arrays.copyOfRange(p00, P00File.HEADER_LENGTH, p00.length));
		assertEquals(0, p00[24]);
		assertEquals(0, p00[25]);
	}

	@Test
	public void magicIsRequired() {
		assertFalse(P00File.hasMagic(PRG));
		assertFalse(P00File.hasMagic(null));
		assertFalse(P00File.hasMagic("C64File".getBytes(java.nio.charset.StandardCharsets.ISO_8859_1)));
	}

	@Test
	public void relFileIsRejected() {
		byte[] p00 = P00File.wrap("DATA", PRG);
		p00[24] = 64;
		P00File.Header h = P00File.parse(Arrays.copyOf(p00, P00File.HEADER_LENGTH), p00.length);
		assertNull(h.name());
		assertNotNull(h.problem());
		assertTrue(h.problem(), h.problem().contains("REL"));
	}

	@Test
	public void tooShortIsRejected() {
		byte[] p00 = P00File.wrap("X", new byte[0]);
		P00File.Header h = P00File.parse(p00, p00.length);
		assertTrue(h.problem(), h.problem().contains("too short"));
		byte[] truncated = Arrays.copyOf(P00File.wrap("X", PRG), 20);
		assertNotNull(P00File.parse(truncated, truncated.length).problem());
	}

	@Test
	public void fullWidthNameIsKept() {
		byte[] p00 = P00File.wrap("0123456789ABCDEF", PRG);
		assertEquals("0123456789ABCDEF",
			P00File.parse(Arrays.copyOf(p00, P00File.HEADER_LENGTH), p00.length).name());
	}
}
