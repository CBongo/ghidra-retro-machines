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

import org.junit.Test;

/**
 * Pure-JUnit coverage of {@link EaBootImage} (bead grm-t3n.6). The loader and the boot image are
 * synthetic; only the key-step vectors use the ACS key pair ({@code $73}/{@code $14}) the
 * owner's rip derived from the real loader.
 */
public class EaBootImageTest {

	/**
	 * The key-setup bytecode at $C47C as the original loader has it (ldwork.txt ops; operands XOR
	 * $292D / $6B): sum $C008+$2E6, ADC ($C004), ST $C6BF; sum $C309+$227; point $2C/$2D at
	 * $0800; JSRML $C4D3.
	 */
	static final int[] KEY_SETUP_BYTECODE = { 0x05, 0x8F, 0x29, 0x01, 0x64, 0x03, 0xB5, 0xE8, 0x04,
		0x63, 0x07, 0x01, 0x29, 0x05, 0xCF, 0xE0, 0x07, 0x2E, 0xF4, 0x04, 0xAB, 0x07, 0x00, 0x29,
		0x04, 0x8D, 0x07, 0x03, 0x29, 0x04, 0x69, 0x07, 0x02, 0x29, 0x03, 0xC6, 0xED, 0x0E, 0x29,
		0xE9, 0x07, 0x92, 0xEF, 0x04, 0x62, 0x07, 0x01, 0x29, 0x04, 0xA8, 0x07, 0x00, 0x29, 0x04,
		0x4C, 0x07, 0x03, 0x29, 0x04, 0x69, 0x07, 0x02, 0x29, 0x03, 0xC6, 0xED, 0x04, 0x6B, 0x07,
		0x01, 0x29, 0x04, 0x63, 0x07, 0x00, 0x29, 0x03, 0xFE, 0xED };

	/** A 2562-byte loader PRG with the anchors, the key-setup bytecode and a header. */
	static byte[] syntheticLoader(int startPage, int endPage, int checksum) {
		return syntheticLoader(startPage, endPage, checksum, EaBootImage.LOADER_LENGTH);
	}

	static byte[] syntheticLoader(int startPage, int endPage, int checksum, int length) {
		byte[] prg = new byte[length];
		prg[1] = (byte) 0xC0;
		for (int i = 2; i < prg.length; i++) {
			prg[i] = (byte) (i * 31 + 7);
		}
		prg[2 + 3] = (byte) startPage;
		prg[2 + 4] = (byte) endPage;
		prg[2 + 5] = (byte) checksum;
		put(prg, 0xC293, 0xA9, 0x00, 0x85, 0x2C, 0xAD, 0x03, 0xC0);
		put(prg, 0xC4D3, 0xEE, 0xBF, 0xC6, 0xAD, 0xBF, 0xC6);
		put(prg, 0xC4E0, 0xFF);
		put(prg, 0xC4EB, 0xA0, 0x00, 0x98, 0x0A, 0x71, 0x2C);
		put(prg, EaBootImage.KEY_SETUP, KEY_SETUP_BYTECODE);
		// The JMP operand at $C2EF: the loader decrements it by the end page and the checksum, so
		// store entry (load + $10) + both.
		int word = ((startPage << 8) + 0x10 + endPage + checksum) & 0xFFFF;
		put(prg, EaBootImage.ENTRY_WORD, word & 0xff, word >> 8);
		return prg;
	}

	private static void put(byte[] prg, int addr, int... bytes) {
		for (int i = 0; i < bytes.length; i++) {
			prg[2 + addr - 0xC000 + i] = (byte) bytes[i];
		}
	}

	static byte[] plainImage(int pages) {
		byte[] b = new byte[pages * 256];
		for (int i = 0; i < b.length; i++) {
			b[i] = (byte) (i * 13 + (i >> 8) + 5);
		}
		return b;
	}

	static int sum(byte[] b) {
		int s = 0;
		for (byte x : b) {
			s += x & 0xff;
		}
		return s & 0xff;
	}

	/** Builds a disk: the loader as a PRG file, the encrypted image in raw T1S0.. sectors. */
	static byte[] syntheticDisk(byte[] loader, byte[] plain, int startPage) {
		D64ImageTest.Builder b = new D64ImageTest.Builder(D64Image.SIZE_35);
		b.nextTrack = 5;
		b.file(0x82, D64ImageTest.name("EA2"), loader);
		EaBootImage.Key key = EaBootImage.runKeySetup(loader);
		assertNull(key.problem());
		byte[] enc = EaBootImage.decrypt(plain, startPage << 8, key.streamStart(), key.c6bf(),
			key.c6c0());
		int track = 1;
		int sector = 0;
		for (int p = 0; p < enc.length / 256; p++) {
			System.arraycopy(enc, p * 256, b.img, D64ImageTest.Builder.off(track, sector), 256);
			if (++sector == 20) {
				sector = 0;
				track++;
			}
		}
		return b.img;
	}

	/** The synthetic boot member, whatever its entry-bearing name. */
	static D64Image.Member bootMember(D64Image d) {
		for (D64Image.Member m : d.members()) {
			if (m.fileName().startsWith(EaBootImage.MEMBER_PREFIX)) {
				return m;
			}
		}
		return null;
	}

	@Test
	public void memberNameCarriesTheEntry() {
		byte[] plain = plainImage(5);
		byte[] loader = syntheticLoader(0x08, 0x0D, sum(plain));
		D64Image d = D64Image.parse(syntheticDisk(loader, plain, 0x08));
		assertEquals("EA_BOOT_0810.prg", bootMember(d).fileName());
		assertTrue(d.problems().toString(), d.problems().isEmpty());
	}

	@Test
	public void entryComputationMatchesTheRealDisks() {
		// word - end page - checksum, 16-bit: ACS1, mailmons, racdesa (grm-z4va).
		assertEquals(0x0880, entryFromWord(0x099F, 0x26, 0xF9));
		assertEquals(0x3FE3, entryFromWord(0x40C3, 0x49, 0x97));
		assertEquals(0x7000, entryFromWord(0x70E2, 0x8C, 0x56));
		// Wraps at 16 bits.
		assertEquals(0xFFF0, entryFromWord(0x0000, 0x08, 0x08));
	}

	private static int entryFromWord(int word, int endPage, int checksum) {
		byte[] loader = syntheticLoader(0x08, endPage, checksum);
		put(loader, EaBootImage.ENTRY_WORD, word & 0xff, word >> 8);
		return EaBootImage.loaderEntry(loader);
	}

	@Test
	public void outOfRangeEntryFallsBackToTheLoadAddressWithANote() {
		byte[] plain = plainImage(5);
		byte[] loader = syntheticLoader(0x08, 0x0D, sum(plain));
		put(loader, EaBootImage.ENTRY_WORD, 0x34, 0x12); // entry far below/above the image
		D64Image d = D64Image.parse(syntheticDisk(loader, plain, 0x08));
		assertEquals("EA_BOOT_0800.prg", bootMember(d).fileName());
		assertEquals(1, d.problems().size());
		assertTrue(d.problems().get(0), d.problems().get(0).contains("outside the image"));
	}

	@Test
	public void entryOfParsesNames() {
		assertEquals(0x3FE3, EaBootImage.entryOf("EA_BOOT_3FE3.prg"));
		assertEquals(0x3FE3, EaBootImage.entryOf("dir/sub\\ea_boot_3fe3"));
		assertEquals(0x0880, EaBootImage.entryOf("C:/x/EA_BOOT_0880.PRG"));
		assertEquals(-1, EaBootImage.entryOf("EA_BOOT_IMAGE.prg"));
		assertEquals(-1, EaBootImage.entryOf("EA_BOOT_380.prg"));
		assertEquals(-1, EaBootImage.entryOf("XEA_BOOT_3FE3.prg"));
		assertEquals(-1, EaBootImage.entryOf(null));
		assertEquals("EA_BOOT_7000.prg", EaBootImage.memberName(0x7000));
	}

	@Test
	public void keyStepAcsPair() {
		// First key is C6BF-1 = $72 for the first pair, then (page ^ $7F) = $77 for the rest.
		byte[] out = EaBootImage.decrypt(new byte[8], 0x0800, 0x73, 0x14);
		assertArrayEquals(new byte[] { 0x72, 0x72, 0x77, 0x77, 0x77, 0x77, 0x77, 0x77 }, out);
	}

	@Test
	public void keyStepWrapsThroughF1() {
		// C6BF-1 meets C6C0: C6BF = $F1, C6C0 = $15, and the returned key is the new C6C0.
		byte[] out = EaBootImage.decrypt(new byte[16], 0x0800, 0x15, 0x14);
		assertEquals(0x15, out[0] & 0xff);
		// The second step continues from C6BF = $F1: $F0.
		assertEquals(0xF0, out[8] & 0xff);
	}

	@Test
	public void decryptIsInvolutive() {
		byte[] plain = plainImage(3);
		byte[] enc = EaBootImage.decrypt(plain, 0x0800, 0x73, 0x14);
		assertEquals(false, java.util.Arrays.equals(plain, enc));
		assertArrayEquals(plain, EaBootImage.decrypt(enc, 0x0800, 0x73, 0x14));
	}

	@Test
	public void rotSumEndAroundCarry() {
		// 0x80 then 0x00: a = $80; next ASL carries out, so a = 0 + 0 + 1.
		assertEquals(1, EaBootImage.rotSum(new byte[] { (byte) 0x80, 0 }, 0, 2));
		assertEquals(0x5, EaBootImage.rotSum(new byte[] { 1, 3 }, 0, 2));
	}

	@Test
	public void recoversSyntheticBootImage() {
		byte[] plain = plainImage(5);
		byte[] loader = syntheticLoader(0x08, 0x0D, sum(plain));
		D64Image d = D64Image.parse(syntheticDisk(loader, plain, 0x08));
		assertNotNull(d);
		assertTrue(d.problems().toString(), d.problems().isEmpty());
		D64Image.Member m = bootMember(d);
		assertNotNull(m);
		byte[] prg = m.data();
		assertEquals(plain.length + 2, prg.length);
		assertEquals(0x00, prg[0]);
		assertEquals(0x08, prg[1]);
		byte[] body = new byte[plain.length];
		System.arraycopy(prg, 2, body, 0, body.length);
		assertArrayEquals(plain, body);
		assertNotNull(D64ImageTest.find(d, "EA2.prg"));
	}

	@Test
	public void keySetupRunsTheLoaderBytecode() {
		byte[] loader = syntheticLoader(0x08, 0x0D, 0);
		EaBootImage.Key key = EaBootImage.runKeySetup(loader);
		assertNull(key.problem());
		assertEquals(0x0800, key.streamStart());
		// The recipe the bytecode spells out, computed directly.
		byte[] mem = java.util.Arrays.copyOfRange(loader, 2, loader.length);
		mem[0xC4D3 - 0xC000] = (byte) 0xCE;
		mem[0xC4E0 - 0xC000] = (byte) 0xF1;
		assertEquals((EaBootImage.rotSum(mem, 0x008, 0x2E6) + 0x0D) & 0xff, key.c6bf());
		assertEquals(EaBootImage.rotSum(mem, 0x309, 0x227), key.c6c0());
	}

	/** Mail Order Monsters' shape: the image loads at $3F00 but the key stream starts at $0800. */
	@Test
	public void recoversImageLoadedAboveTheStreamStart() {
		byte[] plain = plainImage(4);
		byte[] loader = syntheticLoader(0x3F, 0x43, sum(plain));
		D64Image d = D64Image.parse(syntheticDisk(loader, plain, 0x3F));
		assertNotNull(d);
		assertTrue(d.problems().toString(), d.problems().isEmpty());
		byte[] prg = bootMember(d).data();
		assertEquals(0x3F, prg[1]);
		assertArrayEquals(plain, java.util.Arrays.copyOfRange(prg, 2, prg.length));
		// Encrypting from the load page instead would give different sector bytes.
		EaBootImage.Key key = EaBootImage.runKeySetup(loader);
		assertFalse(java.util.Arrays.equals(
			EaBootImage.decrypt(plain, 0x3F00, key.c6bf(), key.c6c0()),
			EaBootImage.decrypt(plain, 0x3F00, 0x0800, key.c6bf(), key.c6c0())));
	}

	@Test
	public void streamStopsAtPage7F() {
		// Racing Destruction Set's image runs past $7F00: those bytes are stored in the clear.
		byte[] out = EaBootImage.decrypt(new byte[0x200], 0x7E00, 0x0800, 0x73, 0x14);
		assertEquals(0, out[0x100]);
		assertEquals(0, out[0x1FF]);
		assertTrue(out[0xFF] != 0);
	}

	/** Racing Destruction Set's crack: DEC already patched in, key loaded from $CA00/$CA01. */
	@Test
	public void crackedLoaderWithLiteralKey() {
		// $7000-$81FF: past the stream's $7F00 stop and the old $80 page cap.
		byte[] plain = plainImage(0x12);
		byte[] loader = syntheticLoader(0x70, 0x82, sum(plain), EaBootImage.CRACKED_LOADER_LENGTH);
		put(loader, 0xC4D3, 0xCE);
		put(loader, 0xC4E0, 0xF1);
		put(loader, 0xC4A1, 0x05, 0x2D, 0xE3); // LD $CA00 (then ST $C6BF)
		put(loader, 0xC4B8, 0x05, 0x2C, 0xE3, 0x07, 0xED, 0xEF); // LD $CA01; ST $C6C0
		put(loader, 0xCA00, 0xD9, 0x14);
		assertTrue(EaBootImage.looksLikeLoader(loader));
		EaBootImage.Key key = EaBootImage.runKeySetup(loader);
		assertEquals(0xD9, key.c6bf());
		assertEquals(0x14, key.c6c0());
		D64Image d = D64Image.parse(syntheticDisk(loader, plain, 0x70));
		assertTrue(d.problems().toString(), d.problems().isEmpty());
		byte[] prg = bootMember(d).data();
		assertArrayEquals(plain, java.util.Arrays.copyOfRange(prg, 2, prg.length));
	}

	@Test
	public void unknownBytecodeIsReported() {
		byte[] plain = plainImage(2);
		byte[] loader = syntheticLoader(0x08, 0x0A, sum(plain));
		put(loader, 0xC4A1, 0x13, 0x00, 0x00); // SETXY: not in the straight-line block
		assertTrue(EaBootImage.runKeySetup(loader).problem().contains("op $13"));
	}

	@Test
	public void wrongChecksumFailsLoudlyWithoutMember() {
		byte[] plain = plainImage(5);
		byte[] loader = syntheticLoader(0x08, 0x0D, sum(plain) + 1);
		D64Image d = D64Image.parse(syntheticDisk(loader, plain, 0x08));
		assertNotNull(d);
		assertNull(bootMember(d));
		assertEquals(1, d.problems().size());
		assertTrue(d.problems().get(0), d.problems().get(0).contains("checksum mismatch"));
	}

	/** Real ACS1.D64 when a GRM_C64_ROM_DIR dir holds it (the real-ROM tier's env); else skipped. */
	@Test
	public void realAcsDiskWhenAvailable() throws java.io.IOException {
		String dirs = System.getenv("GRM_C64_ROM_DIR");
		org.junit.Assume.assumeTrue(dirs != null);
		java.nio.file.Path found = null;
		for (String dir : dirs.split(";")) {
			java.nio.file.Path p = java.nio.file.Path.of(dir.strip(), "ACS1.D64");
			if (java.nio.file.Files.isRegularFile(p)) {
				found = p;
			}
		}
		org.junit.Assume.assumeTrue(found != null);
		D64Image d = D64Image.parse(java.nio.file.Files.readAllBytes(found));
		assertNotNull(d);
		D64Image.Member m = bootMember(d);
		assertNotNull(d.problems().toString(), m);
		assertEquals("EA_BOOT_0880.prg", m.fileName());
		byte[] prg = m.data();
		assertEquals(0x1E00 + 2, prg.length);
		// NEXT at $08C4 and DOCOL at $08E2.
		byte[] next = { (byte) 0xA0, 0x01, (byte) 0xB1, 0x7E, (byte) 0x85, (byte) 0x82 };
		byte[] docol = { (byte) 0xA5, 0x7F, 0x48, (byte) 0xA5, 0x7E, 0x48 };
		assertArrayEquals(next, java.util.Arrays.copyOfRange(prg, 2 + 0xC4, 2 + 0xC4 + 6));
		assertArrayEquals(docol, java.util.Arrays.copyOfRange(prg, 2 + 0xE2, 2 + 0xE2 + 6));
	}

	@Test
	public void unrelatedDiskGetsNoMember() {
		D64ImageTest.Builder b = new D64ImageTest.Builder(D64Image.SIZE_35);
		b.file(0x82, D64ImageTest.name("X"), D64ImageTest.pattern(2562, 4));
		D64Image d = D64Image.parse(b.img);
		assertNotNull(d);
		assertEquals(1, d.members().size());
		assertTrue(d.problems().isEmpty());
	}
}
