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
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import java.util.Arrays;
import java.util.Random;

import org.junit.Test;

/** Pure-JUnit coverage of {@link AtariCartridge} (beads grm-1.11.11 and grm-1.11.22). */
public class AtariCartridgeTest {

	/** A ROM of {@code kb} K filled with NOPs, with a header in its last six bytes. */
	private static byte[] rom(int kb, int start, int flags, int init) {
		byte[] b = new byte[kb * 1024];
		Arrays.fill(b, (byte) 0xEA);
		header(b, b.length - 6, start, flags, init);
		return b;
	}

	private static void header(byte[] b, int at, int start, int flags, int init) {
		b[at] = (byte) start;
		b[at + 1] = (byte) (start >> 8);
		b[at + 2] = 0;
		b[at + 3] = (byte) flags;
		b[at + 4] = (byte) init;
		b[at + 5] = (byte) (init >> 8);
	}

	private static byte[] car(int type, byte[] rom) {
		byte[] b = new byte[16 + rom.length];
		System.arraycopy(new byte[] { 'C', 'A', 'R', 'T', 0, 0, 0, (byte) type }, 0, b, 0, 8);
		int sum = 0;
		for (byte r : rom) {
			sum += r & 0xFF;
		}
		for (int i = 0; i < 4; i++) {
			b[8 + i] = (byte) (sum >> (24 - 8 * i));
		}
		System.arraycopy(rom, 0, b, 16, rom.length);
		return b;
	}

	@Test
	public void rawAndContainedImagesReadTheSame() {
		byte[] rom = rom(8, 0xA000, 0x04, 0xA100);
		AtariCartridge raw = AtariCartridge.parse(rom);
		AtariCartridge car = AtariCartridge.parse(car(1, rom));
		assertEquals(raw.headers(), car.headers());
		assertEquals(16, car.offset());
		assertNull(car.note());
		assertNull(car.problem());
		assertEquals(0xA000, raw.base());
		assertEquals(0xA000, raw.run());
	}

	@Test
	public void a16KCartridgeCanHaveAHeaderInEachHalf() {
		byte[] rom = rom(16, 0x8000, 0x04, 0xBFF9);
		assertEquals(1, AtariCartridge.parse(rom).headers().size());
		header(rom, 0x1FFA, 0x8000, 0x04, 0x9FF9);
		AtariCartridge c = AtariCartridge.parse(rom);
		assertEquals(0x8000, c.base());
		assertTrue(c.has8000());
		assertEquals(0xBFF9, c.headers().get(0).init());
		assertEquals(0x9FF9, c.headers().get(1).init());
	}

	@Test
	public void flagsDecideWhereItStarts() {
		assertEquals("init only", -1, AtariCartridge.parse(rom(8, 0xA000, 0x01, 0xA100)).run());
		AtariCartridge diagnostic = AtariCartridge.parse(rom(8, 0xA000, 0x80, 0xA100));
		assertTrue(diagnostic.diagnostic());
		assertEquals(0xA100, diagnostic.run());
	}

	@Test
	public void otherTypesAndWrongSizesAreReported() {
		String banked = AtariCartridge.parse(car(13, new byte[0x10000])).problem();
		assertTrue(banked, banked.contains("type 13 (64K)"));
		String cut = AtariCartridge.parse(car(14, new byte[0x10000])).problem();
		assertTrue(cut, cut.contains("needs 131072 bytes"));
		String size = AtariCartridge.parse(car(2, rom(8, 0xA000, 4, 0xA000))).problem();
		assertTrue(size, size.contains("needs 16384 bytes") && size.contains("8192"));
		byte[] patched = car(1, rom(8, 0xA000, 4, 0xA000));
		patched[100]++;
		assertNotNull(AtariCartridge.parse(patched).note());
		assertNull(AtariCartridge.parse(patched).problem());
	}

	@Test
	public void aBankedCartridgeShowsItsFirstAndLastBanks() {
		byte[] rom = rom(128, 0xA000, 0x04, 0xA100);
		rom[0] = 1;
		rom[0x2000] = 2;
		rom[0x1E000] = 3;
		byte[] file = car(14, rom);
		AtariCartridge c = AtariCartridge.parse(file);
		assertNull(c.problem());
		assertEquals(16, c.banks());
		assertEquals(0x8000, c.base());
		assertEquals("only the fixed bank has a header", 1, c.headers().size());
		assertEquals(0xA000, c.run());
		short[] memory = AtariLoadPlan.of(c, file).inits().get(0).memory();
		assertEquals(1, memory[0x8000]);
		assertEquals(3, memory[0xA000]);
		// A raw image has nothing to say which kind of 128K cartridge it is.
		assertNull(AtariCartridge.parse(rom));
	}

	@Test
	public void aRawFileNeedsASoundHeader() {
		assertNull("no presence byte", AtariCartridge.parse(new byte[] { 1, 2, 3 }));
		assertNull("INIT outside", AtariCartridge.parse(rom(8, 0xA000, 4, 0x9000)));
		assertNull("start outside", AtariCartridge.parse(rom(8, 0x8000, 4, 0xA000)));
		assertNull("unknown flags", AtariCartridge.parse(rom(8, 0xA000, 0x14, 0xA000)));
		assertNull("all zero", AtariCartridge.parse(new byte[0x2000]));
		Random r = new Random(5);
		int claimed = 0;
		byte[] noise = new byte[0x2000];
		for (int i = 0; i < 2000; i++) {
			r.nextBytes(noise);
			claimed += AtariCartridge.parse(noise) == null ? 0 : 1;
		}
		assertEquals(0, claimed);
	}
}
