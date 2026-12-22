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

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import java.util.Arrays;
import java.util.List;
import java.util.Random;

import org.junit.Test;

import retromachines.atari8.AtrImage.Boot;

/**
 * Pure-JUnit coverage of {@link AtrImage} and {@link AtariDosImage} (bead grm-1.11.4) over images
 * built in the test. Nothing here is derived from a real disk.
 */
public class AtariDosImageTest {

	/** A disk as sectors, written out in any of the image layouts. */
	private static final class Disk {
		final int size;
		final byte[][] sectors;

		Disk(int size, int count) {
			this.size = size;
			sectors = new byte[count + 1][];
			for (int n = 1; n <= count; n++) {
				sectors[n] = new byte[n < 4 ? 128 : size];
				if (n < 4) {
					Arrays.fill(sectors[n], (byte) n);
				}
			}
		}

		/** Writes one data sector. {@code number} is -1 for a MyDOS 16-bit link. */
		void data(int n, int number, int next, byte[] bytes) {
			byte[] s = sectors[n];
			System.arraycopy(bytes, 0, s, 0, bytes.length);
			s[size - 3] = (byte) (number < 0 ? next >> 8 : number << 2 | next >> 8);
			s[size - 2] = (byte) next;
			s[size - 1] = (byte) bytes.length;
		}

		void entry(int number, int flag, String name, int first, int count) {
			byte[] s = sectors[361 + number / 8];
			int at = number % 8 * 16;
			s[at] = (byte) flag;
			s[at + 1] = (byte) count;
			s[at + 3] = (byte) first;
			s[at + 4] = (byte) (first >> 8);
			for (int i = 0; i < 11; i++) {
				s[at + 5 + i] = (byte) name.charAt(i);
			}
		}

		byte[] raw(Boot boot) {
			int front = boot == Boot.SHORT ? 384 : 768;
			byte[] out = new byte[front + (sectors.length - 4) * size];
			for (int n = 1; n < sectors.length; n++) {
				int at = n > 3 ? front + (n - 4) * size : (n - 1) * (boot == Boot.SLOTTED ? 256 : 128);
				System.arraycopy(sectors[n], 0, out, at, sectors[n].length);
			}
			return out;
		}

		byte[] atr(Boot boot) {
			byte[] raw = raw(boot);
			byte[] out = new byte[raw.length + 16];
			int paragraphs = raw.length / 16;
			out[0] = (byte) 0x96;
			out[1] = 2;
			out[2] = (byte) paragraphs;
			out[3] = (byte) (paragraphs >> 8);
			out[4] = (byte) size;
			out[5] = (byte) (size >> 8);
			out[6] = (byte) (paragraphs >> 16);
			System.arraycopy(raw, 0, out, 16, raw.length);
			return out;
		}

		AtariDosImage read() {
			return AtariDosImage.parse(atr(Boot.SHORT));
		}
	}

	private static byte[] bytes(int length, int seed) {
		byte[] b = new byte[length];
		new Random(seed).nextBytes(b);
		return b;
	}

	private static byte[] join(byte[] a, byte[] b) {
		byte[] out = Arrays.copyOf(a, a.length + b.length);
		System.arraycopy(b, 0, out, a.length, b.length);
		return out;
	}

	private static List<String> names(AtariDosImage dos) {
		return dos.members().stream().map(AtariDosImage.Member::name).toList();
	}

	/** A disk with one good file, GOOD, as entry 0 in sector 4. */
	private static Disk withGoodFile() {
		Disk d = new Disk(128, 720);
		d.data(4, 0, 0, bytes(10, 1));
		d.entry(0, 0x42, "GOOD       ", 4, 1);
		return d;
	}

	@Test
	public void singleDensityFileFollowsItsLinks() {
		Disk d = new Disk(128, 720);
		byte[] a = bytes(125, 1);
		byte[] b = bytes(125, 2);
		byte[] c = bytes(7, 3);
		d.data(700, 0, 5, a);
		d.data(5, 0, 300, b);
		d.data(300, 0, 0, c);
		d.sectors[300][127] |= (byte) 0x80; // the "short sector" mark
		d.entry(0, 0x62, "GAME    XEX", 700, 3);
		for (byte[] image : List.of(d.atr(Boot.SHORT), d.raw(Boot.SHORT))) {
			AtariDosImage dos = AtariDosImage.parse(image);
			assertEquals(List.of("GAME.XEX"), names(dos));
			assertArrayEquals(join(join(a, b), c), dos.members().get(0).data());
			assertTrue(dos.members().get(0).locked());
			assertEquals(720, dos.image().sectorCount());
		}
	}

	@Test
	public void doubleDensityReadsTheSameInEveryBootLayout() {
		Disk d = new Disk(256, 720);
		byte[] a = bytes(253, 4);
		byte[] b = bytes(200, 5);
		d.data(4, 0, 719, a);
		d.data(719, 0, 0, b);
		d.entry(0, 0x42, "PROG    COM", 4, 2);
		for (Boot boot : Boot.values()) {
			for (byte[] image : List.of(d.atr(boot), d.raw(boot))) {
				AtariDosImage dos = AtariDosImage.parse(image);
				assertNotNull(boot.toString(), dos);
				assertEquals(boot, dos.image().boot());
				assertEquals(720, dos.image().sectorCount());
				assertArrayEquals(d.sectors[3], dos.image().sector(3));
				assertArrayEquals(join(a, b), dos.members().get(0).data());
			}
		}
	}

	@Test
	public void dos25FileAboveSector719IsRead() {
		Disk d = new Disk(128, 1040);
		byte[] a = bytes(125, 6);
		d.data(1000, 0, 1023, a);
		d.data(1023, 0, 0, a);
		d.entry(0, 0x03, "HIGH    DAT", 1000, 2);
		assertArrayEquals(join(a, a), d.read().members().get(0).data());
	}

	@Test
	public void myDosLinksWithoutFileNumbersReachPast1023() {
		Disk d = new Disk(256, 2000);
		byte[] a = bytes(253, 7);
		d.data(4, -1, 1999, a);
		d.data(1999, -1, 0, a);
		d.entry(0, 0x46, "BIG     XEX", 4, 2);
		d.entry(1, 0x10, "SUB        ", 100, 8);
		AtariDosImage dos = d.read();
		assertEquals(List.of("BIG.XEX"), names(dos));
		assertArrayEquals(join(a, a), dos.members().get(0).data());
		assertEquals(List.of("SUB: a MyDOS subdirectory; its files are not read"), dos.problems());
	}

	@Test
	public void aDamagedFileIsLeftOutWithTheReason() {
		Disk loop = withGoodFile();
		loop.data(10, 1, 11, bytes(125, 1));
		loop.data(11, 1, 10, bytes(125, 1));
		Disk number = withGoodFile();
		number.data(10, 1, 11, bytes(125, 1));
		number.data(11, 5, 0, bytes(125, 1));
		Disk range = withGoodFile();
		range.data(10, 1, 900, bytes(125, 1));
		Disk count = withGoodFile();
		count.data(10, 1, 0, bytes(5, 1));
		count.sectors[10][127] = 126;
		Object[][] cases = { { loop, "its chain loops back to sector 10" },
			{ number, "sector 11 belongs to directory entry 5, not 1" },
			{ range, "its chain leads to sector 900, which cannot hold file data" },
			{ count, "sector 10 claims 126 data bytes, more than it holds" } };
		for (Object[] c : cases) {
			Disk d = (Disk) c[0];
			d.entry(1, 0x42, "BAD        ", 10, 2);
			// A second good file, so that the good ones outnumber the bad.
			d.data(20, 2, 0, bytes(3, 2));
			d.entry(2, 0x42, "LAST       ", 20, 1);
			AtariDosImage dos = d.read();
			assertEquals(List.of("GOOD", "LAST"), names(dos));
			assertEquals(List.of("BAD: " + c[1]), dos.problems());
		}
	}

	@Test
	public void deletedAndUnclosedEntriesAreSkippedAndTheFirstUnusedOneEndsTheDirectory() {
		Disk d = withGoodFile();
		d.entry(1, 0x80, "GONE       ", 10, 1);
		d.entry(2, 0x43, "OPEN       ", 11, 1);
		d.data(12, 3, 0, bytes(1, 1));
		d.entry(3, 0x42, "GOOD       ", 12, 1);
		d.entry(5, 0x42, "PAST       ", 13, 1);
		AtariDosImage dos = d.read();
		assertEquals(List.of("GOOD", "GOOD~2"), names(dos));
		assertEquals(List.of("OPEN: was never closed after writing; not read"), dos.problems());
	}

	@Test
	public void otherContentIsNotClaimed() {
		assertNull("empty directory", new Disk(128, 720).read());
		Disk noise = new Disk(128, 720);
		Random r = new Random(9);
		for (int run = 0; run < 200; run++) {
			for (int n = 1; n <= 720; n++) {
				r.nextBytes(noise.sectors[n]);
			}
			assertNull("random disk " + run, noise.read());
		}
		assertNull(AtariDosImage.parse(new byte[143360]));
		assertNull(AtariDosImage.parse(new byte[0]));
		byte[] sector512 = withGoodFile().atr(Boot.SHORT);
		sector512[4] = 0;
		sector512[5] = 2;
		assertNull(AtariDosImage.parse(sector512));
	}

	@Test
	public void aTruncatedImageKeepsTheFilesThatAreWhole() {
		Disk d = withGoodFile();
		byte[] atr = d.atr(Boot.SHORT);
		AtariDosImage dos = AtariDosImage.parse(Arrays.copyOf(atr, 16 + 500 * 128));
		assertEquals(List.of("GOOD"), names(dos));
		assertTrue(dos.image().truncated());
		assertNull(dos.image().sector(501));
		assertFalse(AtariDosImage.parse(atr).image().truncated());
	}
}
