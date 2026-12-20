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

	// The bytecode ops by ACS number (EaBootImage's numbering) and their operand sizes.
	static final int AND_IMM = 1, JSR = 2, JSRML = 3, LD_IMM = 4, LD = 5, ST = 7, JMPML = 9, ADC = 14;
	static final int[] OPERANDS = { 2, 1, 2, 2, 1, 2, 2, 2, 1, 2, 0, 2, 0, 2, 2, 0, 2, 2, 2, 2 };
	static final int[] REF_TABLE = { 0x00, 0x3C, 0x92, 0x3F, 0x67, 0x75, 0x5D, 0xB5, 0xC6, 0x57,
		0xAA, 0x81, 0xC1, 0xDB, 0xDE, 0xE1, 0xE4, 0xE7, 0xEA, 0xED };
	/** The operand of the JMP the loader's tail patches, in the ACS layout. */
	static final int ENTRY_WORD = 0xC2EF;

	/** Where a synthetic loader build keeps each piece the derivation reads, and its constants. */
	static final class Spec {
		int[] codeOf = new int[20];
		int axor = 0x292D;
		int ixor = 0x6B;
		int dispatchAt = 0xC100;
		int tableAt = 0xC110;
		int hbase = 0xC300;
		int fetchAt = 0xC130;
		int tailAt = 0xC240;
		int jmpAt = 0xC2EE;
		int patchAt = 0xC440;
		int setupAt = 0xC47C;
		int keyStep = 0xC4D3;
		int rotSum = 0xC4EB;
		int v1 = 0xC6BF;
		int v2 = 0xC6C0;
		int wrap = 0xF1;
		/** True: the ACS key-setup bytes; false: generated from the fields below. */
		boolean acsSetup = true;
		int stream = 0x0800;
		int sum1Start = 0xC008;
		int sum1Len = 0x2E6;
		int sum2Start = 0xC309;
		int sum2Len = 0x227;

		Spec() {
			for (int i = 0; i < codeOf.length; i++) {
				codeOf[i] = i;
			}
		}

		/** A build in the manner of Seven Cities of Gold's: everything moved, permuted, re-keyed. */
		static Spec rebuilt() {
			Spec s = new Spec();
			for (int i = 0; i < 20; i++) {
				s.codeOf[i] = (i * 7 + 3) % 20;
			}
			s.axor = 0xB5C3;
			s.ixor = 0x5A;
			s.dispatchAt = 0xC0A0;
			s.tableAt = 0xC0B0;
			s.fetchAt = 0xC0E0;
			s.hbase = 0xC380;
			s.tailAt = 0xC220;
			s.jmpAt = 0xC2A0;
			s.patchAt = 0xC520;
			s.setupAt = 0xC540;
			s.keyStep = 0xC7A0;
			s.rotSum = 0xC7C0;
			s.v1 = 0xC8F0;
			s.v2 = 0xC8F1;
			s.wrap = 0xE7;
			s.acsSetup = false;
			s.stream = 0x2400;
			s.sum1Start = 0xC010;
			s.sum1Len = 0x1C0;
			s.sum2Start = 0xC300;
			s.sum2Len = 0x4F0; // covers the key step, so the patches must come first
			return s;
		}

		int entryWord() {
			return jmpAt + 1;
		}

		/** Encodes (op number, operand) pairs the way this build's interpreter reads them. */
		byte[] asm(int... parts) {
			java.io.ByteArrayOutputStream o = new java.io.ByteArrayOutputStream();
			for (int p = 0; p < parts.length; p += 2) {
				o.write(codeOf[parts[p]]);
				int n = OPERANDS[parts[p]];
				if (n == 1) {
					o.write((parts[p + 1] ^ ixor) & 0xff);
				}
				else if (n == 2) {
					int e = (parts[p + 1] ^ axor) & 0xffff;
					o.write(e & 0xff);
					o.write(e >> 8);
				}
			}
			return o.toByteArray();
		}

		void putAsm(byte[] prg, int addr, int... parts) {
			byte[] b = asm(parts);
			for (int i = 0; i < b.length; i++) {
				prg[2 + addr - 0xC000 + i] = b[i];
			}
		}

		byte[] generatedSetup() {
			byte[] a = asm(LD_IMM, sum1Start & 0xff, ST, 0x2C, LD_IMM, sum1Start >> 8, ST, 0x2D,
				JSRML, 0xC198, LD_IMM, sum1Len & 0xff, ST, 0x2E, LD_IMM, sum1Len >> 8, ST, 0x2F, JSRML,
				rotSum, ADC, 0xC004, ST, v1, LD_IMM, sum2Start & 0xff, ST, 0x2C, LD_IMM, sum2Start >> 8,
				ST, 0x2D, LD_IMM, sum2Len & 0xff, ST, 0x2E, LD_IMM, sum2Len >> 8, ST, 0x2F, JSRML,
				rotSum, LD_IMM, stream & 0xff, ST, 0x2C, LD_IMM, stream >> 8, ST, 0x2D, JSRML, keyStep);
			return a;
		}

		byte[] build(int startPage, int endPage, int checksum, int length) {
			byte[] prg = new byte[length];
			prg[1] = (byte) 0xC0;
			for (int i = 2; i < prg.length; i++) {
				prg[i] = (byte) (i * 31 + 7);
			}
			prg[2 + 3] = (byte) startPage;
			prg[2 + 4] = (byte) endPage;
			prg[2 + 5] = (byte) checksum;
			// The native routines, as the real loader has them (variables are repeated operands).
			put(prg, keyStep, 0xEE, v1 & 0xff, v1 >> 8, 0xAD, v1 & 0xff, v1 >> 8, 0xCD, v2 & 0xff,
				v2 >> 8, 0xF0, 0x01, 0x60, 0xA9, 0xFF, 0x8D, v1 & 0xff, v1 >> 8, 0xEE, v2 & 0xff, v2 >> 8,
				0xAD, v2 & 0xff, v2 >> 8, 0x60);
			put(prg, rotSum, 0xA0, 0x00, 0x98, 0x0A, 0x71, 0x2C, 0xC4, 0x2E, 0xD0, 0x08, 0xC6, 0x2F, 0x10,
				0x04, 0xAD, v2 & 0xff, v2 >> 8, 0x60, 0x8D, v2 & 0xff, v2 >> 8);
			// The interpreter: operand fetch (the XORs), dispatch table, and the LD# handler.
			put(prg, fetchAt, 0xB1, 0x26, 0x49, axor & 0xff, 0xC8, 0xD0, 0x02, 0xE6, 0x27, 0x85, 0x22,
				0xB1, 0x26, 0xC8, 0xD0, 0x02, 0xE6, 0x27, 0x49, axor >> 8, 0x85, 0x23);
			put(prg, dispatchAt, 0xBD, tableAt & 0xff, tableAt >> 8, 0x18, 0x69, hbase & 0xff, 0x8D, 0x00,
				0x00, 0xA9, hbase >> 8, 0x69, 0x00);
			for (int i = 0; i < 20; i++) {
				put(prg, tableAt + codeOf[i], REF_TABLE[i]);
			}
			put(prg, hbase + REF_TABLE[LD_IMM] + 3, 0x49, ixor);
			// The loader's own stores into the key step, then the key setup.
			putAsm(prg, patchAt, LD_IMM, 0xCE, ST, keyStep, LD_IMM, wrap, ST, keyStep + 0x0D);
			put(prg, setupAt, acsSetup ? KEY_SETUP_BYTECODE : toInts(generatedSetup()));
			// The tail that patches the JMP at jmpAt by the end page and the checksum.
			putAsm(prg, tailAt, LD, 0xC004, JSR, 0xC26C, LD, 0xC005, JSR, 0xC26C, JMPML, jmpAt);
			put(prg, jmpAt, 0x4C);
			// The JMP operand: the loader decrements it by the end page and the checksum, so store
			// entry (load + $10) + both.
			int word = ((startPage << 8) + 0x10 + endPage + checksum) & 0xFFFF;
			put(prg, entryWord(), word & 0xff, word >> 8);
			return prg;
		}

		/** What a correct derivation yields, computed straight from the loader's bytes. */
		int[] expectedKeys(byte[] prg) {
			byte[] mem = new byte[0x10000];
			System.arraycopy(prg, 2, mem, 0xC000, prg.length - 2);
			mem[keyStep] = (byte) 0xCE;
			mem[keyStep + 0x0D] = (byte) wrap;
			return new int[] { (EaBootImage.rotSum(mem, sum1Start, sum1Len) + (mem[0xC004] & 0xff)) & 0xff,
				EaBootImage.rotSum(mem, sum2Start, sum2Len) };
		}
	}

	private static int[] toInts(byte[] b) {
		int[] r = new int[b.length];
		for (int i = 0; i < b.length; i++) {
			r[i] = b[i] & 0xff;
		}
		return r;
	}

	/** A 2562-byte loader PRG in the ACS layout, with a header. */
	static byte[] syntheticLoader(int startPage, int endPage, int checksum) {
		return syntheticLoader(startPage, endPage, checksum, EaBootImage.LOADER_LENGTH);
	}

	static byte[] syntheticLoader(int startPage, int endPage, int checksum, int length) {
		return new Spec().build(startPage, endPage, checksum, length);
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
		byte[] enc = EaBootImage.decrypt(plain, startPage << 8, key.streamStart(), key.v1(),
			key.v2(), key.wrap());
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
		put(loader, ENTRY_WORD, word & 0xff, word >> 8);
		return EaBootImage.runKeySetup(loader).entry();
	}

	@Test
	public void outOfRangeEntryFallsBackToTheLoadAddressWithANote() {
		byte[] plain = plainImage(5);
		byte[] loader = syntheticLoader(0x08, 0x0D, sum(plain));
		put(loader, ENTRY_WORD, 0x34, 0x12); // entry far below/above the image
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
		byte[] out = EaBootImage.decrypt(new byte[8], 0x0800, 0x0800, 0x73, 0x14, 0xF1);
		assertArrayEquals(new byte[] { 0x72, 0x72, 0x77, 0x77, 0x77, 0x77, 0x77, 0x77 }, out);
	}

	@Test
	public void keyStepWrapsThroughF1() {
		// C6BF-1 meets C6C0: C6BF = $F1, C6C0 = $15, and the returned key is the new C6C0.
		byte[] out = EaBootImage.decrypt(new byte[16], 0x0800, 0x0800, 0x15, 0x14, 0xF1);
		assertEquals(0x15, out[0] & 0xff);
		// The second step continues from C6BF = $F1: $F0.
		assertEquals(0xF0, out[8] & 0xff);
	}

	@Test
	public void decryptIsInvolutive() {
		byte[] plain = plainImage(3);
		byte[] enc = EaBootImage.decrypt(plain, 0x0800, 0x0800, 0x73, 0x14, 0xF1);
		assertEquals(false, java.util.Arrays.equals(plain, enc));
		assertArrayEquals(plain, EaBootImage.decrypt(enc, 0x0800, 0x0800, 0x73, 0x14, 0xF1));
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
		assertEquals((EaBootImage.rotSum(mem, 0x008, 0x2E6) + 0x0D) & 0xff, key.v1());
		assertEquals(EaBootImage.rotSum(mem, 0x309, 0x227), key.v2());
		assertEquals(0xF1, key.wrap());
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
			EaBootImage.decrypt(plain, 0x3F00, 0x3F00, key.v1(), key.v2(), key.wrap()),
			EaBootImage.decrypt(plain, 0x3F00, 0x0800, key.v1(), key.v2(), key.wrap())));
	}

	@Test
	public void streamStopsAtPage7F() {
		// Racing Destruction Set's image runs past $7F00: those bytes are stored in the clear.
		byte[] out = EaBootImage.decrypt(new byte[0x200], 0x7E00, 0x0800, 0x73, 0x14, 0xF1);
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
		assertEquals(0xD9, key.v1());
		assertEquals(0x14, key.v2());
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

	/** The encoder reads back as the ACS bytecode (ldwork.txt ops, XOR $292D / $6B). */
	@Test
	public void specEncoderMatchesTheAcsBytes() {
		byte[] b = new Spec().asm(LD, 0x00A2, AND_IMM, 0x0F, JSRML, 0xC198, ST, 0x2C);
		assertArrayEquals(new byte[] { 0x05, (byte) 0x8F, 0x29, 0x01, 0x64, 0x03, (byte) 0xB5,
			(byte) 0xE8, 0x07, 0x01, 0x29 }, b);
	}

	/**
	 * A rebuilt loader in the manner of Seven Cities of Gold's: ops permuted, other XORs, every
	 * routine and variable moved, another wrap value and stream start. Nothing of it is known to
	 * the code; the derivation and the decrypt must round-trip.
	 */
	@Test
	public void rebuiltLoaderIsDerivedAndRoundTrips() {
		Spec spec = Spec.rebuilt();
		byte[] plain = plainImage(6);
		byte[] loader = spec.build(0x20, 0x26, sum(plain), EaBootImage.LOADER_LENGTH);
		assertTrue(EaBootImage.looksLikeLoader(loader));
		EaBootImage.Loader l = new EaBootImage.Loader(loader);
		EaBootImage.Key key = l.derive();
		assertNull(key.problem());
		assertEquals(spec.axor, l.addrXor);
		assertEquals(spec.ixor, l.immXor);
		assertEquals(spec.keyStep, l.keyStep);
		assertEquals(spec.v1, l.v1);
		assertEquals(spec.v2, l.v2);
		assertEquals(spec.rotSum, l.rotSum);
		assertEquals(spec.setupAt, l.setup);
		int[] keys = spec.expectedKeys(loader);
		assertEquals(keys[0], key.v1());
		assertEquals(keys[1], key.v2());
		assertEquals(0xE7, key.wrap());
		assertEquals(0x2400, key.streamStart());
		assertEquals(0x2010, key.entry());
		D64Image d = D64Image.parse(syntheticDisk(loader, plain, 0x20));
		assertTrue(d.problems().toString(), d.problems().isEmpty());
		D64Image.Member m = bootMember(d);
		assertEquals("EA_BOOT_2010.prg", m.fileName());
		assertArrayEquals(plain, java.util.Arrays.copyOfRange(m.data(), 2, m.data().length));
		// The first 0x400 bytes precede the stream start and are stored in the clear.
		D64Image.Member raw = D64ImageTest.find(d, "EA2.prg");
		assertNotNull(raw);
	}

	@Test
	public void keyStepThatIsNotPatchedToDecIsReported() {
		Spec spec = new Spec();
		byte[] loader = spec.build(0x08, 0x0A, 0, EaBootImage.LOADER_LENGTH);
		put(loader, spec.patchAt, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF);
		assertTrue(EaBootImage.runKeySetup(loader).problem().contains("not DEC"));
	}

	@Test
	public void loaderWithoutEntryTailFallsBackToTheLoadAddress() {
		Spec spec = new Spec();
		byte[] plain = plainImage(5);
		byte[] loader = spec.build(0x08, 0x0D, sum(plain), EaBootImage.LOADER_LENGTH);
		put(loader, spec.tailAt, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
			0xFF, 0xFF, 0xFF, 0xFF);
		assertEquals(-1, EaBootImage.runKeySetup(loader).entry());
		D64Image d = D64Image.parse(syntheticDisk(loader, plain, 0x08));
		assertEquals("EA_BOOT_0800.prg", bootMember(d).fileName());
		assertTrue(d.problems().toString(), d.problems().get(0).contains("not found"));
	}

	/** A disk by file name from the dirs of GRM_C64_ROM_DIR (the real-ROM tier's env), or null. */
	static java.nio.file.Path findDisk(String name) {
		String dirs = System.getenv("GRM_C64_ROM_DIR");
		if (dirs == null) {
			return null;
		}
		for (String dir : dirs.split(";")) {
			java.nio.file.Path p = java.nio.file.Path.of(dir.strip(), name);
			if (java.nio.file.Files.isRegularFile(p)) {
				return p;
			}
		}
		return null;
	}

	/** Real ACS1.D64 when a GRM_C64_ROM_DIR dir holds it; else skipped. */
	@Test
	public void realAcsDiskWhenAvailable() throws java.io.IOException {
		java.nio.file.Path found = findDisk("ACS1.D64");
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

	/** The parameters derived from each real loader build (ea_boot.py is the reference). */
	@Test
	public void realDisksDeriveTheirParameters() throws java.io.IOException {
		String[][] disks = {
			{ "ACS1.D64", "xor $292D/$6B key step $C4D3 (v1 $C6BF, v2 $C6C0) sum $C4EB setup $C484 keys $73/$14 wrap $F1 stream $0800 entry $0880" },
			{ "mailmons.d64", "xor $292D/$6B key step $C4D3 (v1 $C6BF, v2 $C6C0) sum $C4EB setup $C484 keys $96/$14 wrap $F1 stream $0800 entry $3FE3" },
			{ "7CITIES1.D64", "xor $CE41/$8B key step $C44D (v1 $C639, v2 $C63A) sum $C465 setup $C404 keys $7E/$EF wrap $EE stream $2000 entry $1000" } };
		int seen = 0;
		for (String[] disk : disks) {
			java.nio.file.Path p = findDisk(disk[0]);
			if (p == null) {
				continue;
			}
			seen++;
			D64Image d = D64Image.parse(java.nio.file.Files.readAllBytes(p));
			byte[] loader = null;
			for (D64Image.Member m : d.members()) {
				if (EaBootImage.looksLikeLoader(m.data())) {
					loader = m.data();
				}
			}
			assertNotNull(disk[0], loader);
			EaBootImage.Loader l = new EaBootImage.Loader(loader);
			String line = l.describe(l.derive());
			System.out.println(disk[0] + ": " + line);
			assertEquals(disk[0], disk[1], line);
			assertNotNull(disk[0], bootMember(d));
		}
		org.junit.Assume.assumeTrue(seen > 0);
	}

	/** Seven Cities of Gold's rebuilt loader: image sha256 (load address included) as ea_boot.py's output (grm-xmd8). */
	@Test
	public void realSevenCitiesImageWhenAvailable() throws Exception {
		java.nio.file.Path found = findDisk("7CITIES1.D64");
		org.junit.Assume.assumeTrue(found != null);
		D64Image d = D64Image.parse(java.nio.file.Files.readAllBytes(found));
		D64Image.Member m = bootMember(d);
		assertNotNull(d.problems().toString(), m);
		assertEquals("EA_BOOT_1000.prg", m.fileName());
		byte[] prg = m.data();
		assertEquals(0x08, prg[1]);
		assertEquals(0x2C00 + 2, prg.length);
		assertEquals("cebd6ece99a599f303a3c8d1b3eeec60e47b50600bf07609dc189e4eaacbea9e",
			shaOf(prg));
	}

	private static String shaOf(byte[] b) throws java.security.NoSuchAlgorithmException {
		StringBuilder hex = new StringBuilder();
		for (byte x : java.security.MessageDigest.getInstance("SHA-256").digest(b)) {
			hex.append(String.format("%02x", x));
		}
		return hex.toString();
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
