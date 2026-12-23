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
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import java.io.IOException;
import java.util.HexFormat;

import org.junit.Test;

/** {@link AtariOsRom}, and {@link AtariBootRun} with one (bead grm-1.11.31). No real ROM is used. */
public class AtariOsRomTest {

	private static final int VECTORS = 0xF800;

	/** An OS ROM with the tables and nothing else but two routines. */
	static byte[] rom(int size) {
		byte[] b = new byte[size];
		put(b, 0xE45F, "4c00f0" + "4c10f0"); // SYSVBV, XITVBV
		put(b, VECTORS + 0x10, "20f020f020f0"); // the timers: $F020
		put(b, VECTORS + 0x22, "00f010f0");
		put(b, 0xF900, "5030e44340e44500e45310e44b20e4"); // P C E S K
		put(b, 0xD9AA, "a942" + "60"); // a floating point routine: LDA #$42 / RTS
		put(b, 0xF020, "6840");
		return b;
	}

	private static void put(byte[] b, int address, String hex) {
		byte[] data = HexFormat.of().parseHex(hex);
		System.arraycopy(data, 0, b, address - (0x10000 - b.length), data.length);
	}

	private static AtariBootRun run(String code, byte[] rom) throws IOException {
		AtrImage image = AtrImage.of(
			AtariBootRunTest.disk(code + AtariBootRunTest.READ_5_TO_2000 + "4c0020", "4c0020", ""));
		return AtariBootRun.run(image, AtariBootSectors.recover(image), 1,
			rom == null ? null : new AtariOsRom(rom));
	}

	@Test
	public void findsTheTablesOfBothSizes() throws Exception {
		for (int size : new int[] { 0x2800, 0x4000 }) {
			AtariOsRom os = new AtariOsRom(rom(size));
			assertEquals(size == 0x2800, os.isOld());
			assertEquals(VECTORS, os.vectors());
			assertEquals(0xF900, os.handlers());
			assertEquals("the routine behind SYSVBV", 0xE45F, os.entry(0xF000));
			assertEquals(0xF123, os.entry(0xF123));
			assertTrue(os.isDefault(0x0224, 0xF010));
			assertFalse(os.isDefault(0x0224, 0x0740));
		}
	}

	@Test
	public void refusesOtherFiles() {
		assertTrue(assertThrows(IOException.class, () -> new AtariOsRom(new byte[8192])).getMessage()
				.contains("not 8192"));
		assertTrue(assertThrows(IOException.class, () -> new AtariOsRom(new byte[0x2800])).getMessage()
				.contains("not an Atari OS"));
	}

	/** As Archon does: LDA $E45F / CMP #$4C / BNE *, then the C: handler and a timer vector. */
	@Test
	public void theProgramFindsTheOs() throws Exception {
		String check = "ad5fe4c94cd0fe" + "ad1d03c943d0fe" + "ad1102c9f0d0fe";
		assertEquals(0x2000, run(check, rom(0x2800)).stage().entry());
		AtariBootRun without = run(check, null);
		assertEquals(null, without.stage());
		assertTrue(without.stop(), without.stop().contains("it read the OS ROM, first at $E45F"));
	}

	@Test
	public void theFloatingPointRoutinesRun() throws Exception {
		String call = "20aad9" + "c942d0fe"; // JSR $D9AA / CMP #$42 / BNE *
		assertEquals(0x2000, run(call, rom(0x2800)).stage().entry());
		assertEquals("OS routine $D9AA", run(call, null).stop());
	}

	/** LDA $C000 / CMP $C000 / BEQ *: only a 400/800 has nothing there. */
	@Test
	public void nothingIsAtC000OnA400() throws Exception {
		String check = "ad00c0cd00c0f0fe";
		assertEquals(0x2000, run(check, rom(0x2800)).stage().entry());
		assertEquals(null, run(check, rom(0x4000)).stage());
	}

	/** The OS's own vertical blank handlers are still replaced: a loop on the clock ends. */
	@Test
	public void theDefaultInterruptHandlersAreModelled() throws Exception {
		// 40,000 instructions with the interrupt on: LDX #0 / LDY #40 / DEX / BNE / DEY / BNE.
		String wait = "a200a040" + "cad0fd" + "88d0fa";
		assertEquals(0x2000, run(wait, rom(0x2800)).stage().entry());
	}
}
