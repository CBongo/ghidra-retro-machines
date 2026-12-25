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
package retromachines.ti99;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import java.util.HexFormat;

import org.junit.Test;

import generic.test.AbstractGenericTest;

/** Constant file control blocks and the names of console routines (bead grm-1.12.14). */
public class TiPabTest extends AbstractGenericTest { // the descriptors need its Application

	private static TiPab at(String header, String name) {
		String text = HexFormat.of().formatHex(name.getBytes(java.nio.charset.StandardCharsets.US_ASCII));
		return TiPab.at(HexFormat.of().parseHex("ffff" + header.replace(" ", "") + text), 2);
	}

	@Test
	public void aLoad() {
		TiPab pab = at("05 00 1000 00 00 2200 00 0a", "DSK1.UTIL1");
		assertEquals("load, up to >2200 bytes; buffer >1000 in video RAM", pab.describe());
		assertEquals("PAB_DSK1_UTIL1", pab.label());
		assertEquals(20, pab.length());
	}

	@Test
	public void anOpen() {
		assertEquals("open, DIS/VAR 80, output; buffer >1000 in video RAM",
			at("00 12 1000 50 00 0000 00 06", "PIO.CR").describe());
		assertEquals("open, INT/FIX 254, update, relative; buffer >1000 in video RAM",
			at("00 09 1000 fe 00 0000 60 06", "DSK2.X").describe());
	}

	/** Text with a device name in it, a buffer outside video RAM, no field set, a wrong length. */
	@Test
	public void otherBytesAreNoBlock() {
		assertNotNull(at("00 14 1000 50 50 0000 00 05", "DSK2."));
		assertNull(at("20 20 2020 20 20 2020 20 07", "DSK1.MG"));
		assertNull(at("00 14 4000 50 50 0000 00 05", "DSK2."));
		assertNull(at("00 00 0000 00 00 0000 00 05", "DSK2."));
		assertNull(at("00 14 1000 50 50 0000 00 06", "DSK2."));
		assertNull(at("00 14 1000 50 50 0000 00 05", "HELLO"));
	}

	@Test
	public void theNamesComeFromTheDescriptors() throws Exception {
		TiConsoleRoutines console = new TiConsoleRoutines();
		assertEquals("FADD, FAC = ARG + FAC", console.xml(0x06));
		assertNull(console.xml(0x70));
		assertTrue(console.grom(0x0034), console.grom(0x0034).startsWith("ACCEPT_TONE, "));
	}
}
