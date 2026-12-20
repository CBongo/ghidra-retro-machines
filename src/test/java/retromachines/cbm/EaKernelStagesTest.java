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
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import java.util.List;

import org.junit.Test;

/**
 * Pure-JUnit coverage of {@link EaKernelStages} (bead grm-xmd8). The kernel is synthetic but
 * carries the ACS decrypt word and its call site exactly as acsmain.txt lists them
 * ({@code $22B7} and {@code $2299}); the file is synthetic, encrypted by the inverse transform.
 */
public class EaKernelStagesTest {

	private static final int KERNEL_BASE = 0x0800;
	private static final int WORD_AT = 0x22B7;
	private static final int CALL_AT = 0x2299;

	/** The ACS word at $22B7 with {@code key}, {@code start}, {@code end}. */
	private static int[] xorWord(int key, int start, int end) {
		return new int[] { 0x08E2, 0x08AA, key, 0x08AA, start, 0x0C82, 0x08AA, end, 0x08AA, start,
			0x09E9, 0x0A0F, 0x0C67, 0x0A0F, 0x0D4D, 0x0C67, 0x0AFC, 0x0A0F, 0x0D4D, 0x0C82, 0x0DE8,
			0x09B9, 0xFFEA, 0x0B2E };
	}

	private static byte[] kernel(int[] word, char letter) {
		byte[] prg = new byte[2 + 0x2400 - KERNEL_BASE];
		prg[0] = (byte) KERNEL_BASE;
		prg[1] = (byte) (KERNEL_BASE >> 8);
		putWords(prg, WORD_AT, word);
		// $2299: DOCOL, LIT <letter>, LOAD-STK ($1F7C), the decrypt word, ...
		putWords(prg, CALL_AT, new int[] { 0x08E2, 0x08AA, letter, 0x1F7C, WORD_AT, 0x22AB });
		return prg;
	}

	private static void putWords(byte[] prg, int address, int[] words) {
		int o = 2 + address - KERNEL_BASE;
		for (int w : words) {
			prg[o++] = (byte) w;
			prg[o++] = (byte) (w >> 8);
		}
	}

	/** A plain file at {@code load} whose first word is {@code key}, and its encrypted form. */
	private static byte[][] plainAndEncrypted(int load, int length, int key, int end) {
		byte[] plain = new byte[length];
		plain[0] = (byte) load;
		plain[1] = (byte) (load >> 8);
		for (int i = 2; i < length; i++) {
			plain[i] = (byte) (i * 37 + 11);
		}
		plain[2] = (byte) key;
		plain[3] = (byte) (key >> 8);
		byte[] enc = plain.clone();
		enc[2] = 0x55;
		enc[3] = 0x66;
		for (int a = load; a < end; a += 2) {
			int o = 2 + a - load;
			enc[o + 2] = (byte) (plain[o + 2] ^ plain[o]);
			enc[o + 3] = (byte) (plain[o + 3] ^ plain[o + 1]);
		}
		return new byte[][] { plain, enc };
	}

	private static D64Image.Member member(String name, byte[] data) {
		return new D64Image.Member(name, D64Image.Kind.PRG, data);
	}

	@Test
	public void findsTheWordAndTheFileItIsCalledFor() {
		List<EaKernelStages.Stage> s =
			EaKernelStages.find(kernel(xorWord(0x444C, 0x8009, 0x8DBB), 'M'));
		assertEquals(1, s.size());
		assertEquals('M', s.get(0).letter());
		assertEquals(new EaKernelStages.XorWord(WORD_AT, 0x444C, 0x8009, 0x8DBB), s.get(0).xor());
	}

	@Test
	public void decryptsTheFileAsTheKernelDoes() {
		byte[][] pe = plainAndEncrypted(0x8009, 3513, 0x444C, 0x8DBB);
		List<EaKernelStages.Outcome> out = EaKernelStages.recover(
			kernel(xorWord(0x444C, 0x8009, 0x8DBB), 'M'), List.of(member("M.prg", pe[1])));
		assertEquals(1, out.size());
		assertNull(out.get(0).problem());
		assertEquals("EA_DECRYPTED_M", out.get(0).baseName());
		assertArrayEquals(pe[0], out.get(0).prg());
	}

	@Test
	public void storeAddressMustBeTheLoopStart() {
		int[] w = xorWord(0x444C, 0x8009, 0x8DBB);
		w[4] = 0x800B;
		assertTrue(EaKernelStages.find(kernel(w, 'M')).isEmpty());
	}

	@Test
	public void kernelWithoutTheWordAddsNothing() {
		byte[] k = kernel(xorWord(0x444C, 0x8009, 0x8DBB), 'M');
		putWords(k, WORD_AT + 2 * 16, new int[] { 0x0BCA }); // + instead of XOR
		assertTrue(EaKernelStages.recover(k, List.of()).isEmpty());
	}

	@Test
	public void missingFileIsReported() {
		List<EaKernelStages.Outcome> out = EaKernelStages.recover(
			kernel(xorWord(0x444C, 0x8009, 0x8DBB), 'M'), List.of(member("X.prg", new byte[8])));
		assertEquals(1, out.size());
		assertNull(out.get(0).prg());
		assertTrue(out.get(0).problem(), out.get(0).problem().contains("no such PRG"));
	}

	@Test
	public void rangePastTheFileIsReported() {
		byte[][] pe = plainAndEncrypted(0x8009, 0x100, 0x444C, 0x8009 + 0xF0);
		List<EaKernelStages.Outcome> out = EaKernelStages.recover(
			kernel(xorWord(0x444C, 0x8009, 0x8DBB), 'M'), List.of(member("M.prg", pe[1])));
		assertNull(out.get(0).prg());
		assertTrue(out.get(0).problem(), out.get(0).problem().contains("outside file"));
	}
}
