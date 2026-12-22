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

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.util.List;

import org.junit.Assume;
import org.junit.Test;

/**
 * {@link C64BootRun}. The machine needs real ROMs, which the project cannot ship, so every run here
 * is opt-in: {@code GRM_C64_KERNAL} and {@code GRM_C64_BASIC} name the ROM files, and the disk tests
 * look in the {@code GRM_C64_ROM_DIR} directories.
 */
public class C64BootRunTest {

	private static byte[] rom(String env) throws IOException {
		String path = System.getenv(env);
		Assume.assumeTrue(env + " unset", path != null && !path.isBlank());
		return Files.readAllBytes(new File(path).toPath());
	}

	private static C64BootRun machine(byte[] d64) throws IOException {
		D64Image disk = D64Image.parse(d64);
		assertNotNull(disk);
		return new C64BootRun(disk, rom("GRM_C64_KERNAL"), rom("GRM_C64_BASIC"));
	}

	private static byte[] realDisk(String name) throws IOException {
		String dirs = System.getenv("GRM_C64_ROM_DIR");
		Assume.assumeTrue("GRM_C64_ROM_DIR unset", dirs != null && !dirs.isBlank());
		for (String d : dirs.split(";")) {
			File f = new File(d.strip(), name);
			if (f.isFile()) {
				return Files.readAllBytes(f.toPath());
			}
		}
		Assume.assumeTrue(name + " not found", false);
		return null;
	}

	private static void print(C64BootRun.Result r) {
		for (C64BootRun.Stage s : r.stages()) {
			StringBuilder sb = new StringBuilder("  " + s.description());
			sb.append(String.format(" entry %04X", s.entry() & 0xFFFF));
			for (int[] g : s.ranges()) {
				sb.append(String.format(" %04X-%04X", g[0], g[1]));
			}
			System.out.println(sb);
		}
		System.out.println("  stop: " + r.stop() + " after " + r.steps());
	}

	private static byte[] bytes(int... v) {
		byte[] b = new byte[v.length];
		for (int i = 0; i < v.length; i++) {
			b[i] = (byte) v[i];
		}
		return b;
	}

	@Test
	public void refusesRomsItsHooksDoNotFit() {
		assertNotNull(C64BootRun.romProblem(null, new byte[0x2000]));
		String p = C64BootRun.romProblem(new byte[0x2000], new byte[0x2000]);
		assertTrue(p, p.contains("not a stock one"));
	}

	/** 10 SYS2061, then code that copies 40 bytes to $C000 with EOR #$FF and jumps there. */
	private static byte[] copierDisk() {
		byte[] head = bytes(0x01, 0x08, 0x0B, 0x08, 10, 0, 0x9E, '2', '0', '6', '1', 0, 0, 0,
			// 080D: LDX #39 / LDA $081D,X / EOR #$FF / STA $C000,X / DEX / BPL / JMP $C000
			0xA2, 39, 0xBD, 0x1D, 0x08, 0x49, 0xFF, 0x9D, 0x00, 0xC0, 0xCA, 0x10, 0xF5, 0x4C, 0x00,
			0xC0);
		byte[] prg = new byte[head.length + 40];
		System.arraycopy(head, 0, prg, 0, head.length);
		int[] code = { 0xEE, 0x20, 0xD0, 0x00 }; // INC $D020 / BRK
		for (int i = 0; i < 40; i++) {
			prg[head.length + i] = (byte) ~(i < code.length ? code[i] : 0xEA);
		}
		return new D64ImageTest.Builder(D64Image.SIZE_35).file(0x82, bytes('B', 'O', 'O', 'T'), prg)
				.img;
	}

	@Test
	public void loadsRunsAndSeesDecryptedCode() throws IOException {
		C64BootRun m = machine(copierDisk());
		C64BootRun.Result r = m.run(99, C64BootRun.DEFAULT_STEPS);
		print(r);
		List<C64BootRun.Stage> s = r.stages();
		assertEquals(2, s.size());
		assertEquals(C64BootRun.StageKind.LOAD, s.get(0).kind());
		assertEquals(0x080D, s.get(0).entry());
		assertEquals(0x0801, s.get(0).ranges().get(0)[0]);
		assertEquals(C64BootRun.StageKind.WRITTEN_CODE, s.get(1).kind());
		assertEquals(0xC000, s.get(1).entry());
		assertTrue(r.stop(), r.stop().contains("$C003"));
	}

	@Test
	public void stopsAfterTheStageAskedFor() throws IOException {
		C64BootRun m = machine(copierDisk());
		C64BootRun.Result r = m.run(1, C64BootRun.DEFAULT_STEPS);
		assertEquals(1, r.stages().size());
		assertEquals(0x080D, m.cpu().pc());
		assertTrue(r.stop(), r.stop().contains("as asked"));
	}

	@Test
	public void anEmptyDiskEndsAtThePrompt() throws IOException {
		C64BootRun.Result r = machine(new D64ImageTest.Builder(D64Image.SIZE_35).img).run(99,
			C64BootRun.DEFAULT_STEPS);
		assertEquals(0, r.stages().size());
		assertTrue(r.stop(), r.stop().contains("prompt"));
	}

	/** The run up to the boot image, which {@link EaBootImage} recovers statically. */
	private static C64BootRun assertMatchesEaBootImage(String diskName, int stages)
			throws IOException {
		byte[] d64 = realDisk(diskName);
		EaBootImage.Result image = EaBootImage.recover(D64Image.parse(d64)).result();
		C64BootRun m = machine(d64);
		C64BootRun.Result r = m.run(stages, C64BootRun.DEFAULT_STEPS);
		print(r);
		int entry = r.stages().get(stages - 1).entry();
		assertEquals(image.memberBaseName(), String.format("EA_BOOT_%04X", entry));
		assertInMemory(image.prg(), m);
		return m;
	}

	/** Every byte of {@code prg} (load address first) is in the machine's RAM. */
	private static void assertInMemory(byte[] prg, C64BootRun m) {
		int load = (prg[0] & 0xFF) | (prg[1] & 0xFF) << 8;
		int differ = 0;
		for (int i = 2; i < prg.length; i++) {
			differ += prg[i] == m.ram()[load + i - 2] ? 0 : 1;
		}
		assertEquals("bytes that differ", 0, differ);
	}

	@Test
	public void acsBootImageMatchesTheStaticRecognizer() throws IOException {
		assertMatchesEaBootImage("ACS1.D64", 3);
	}

	@Test
	public void sevenCitiesBootImageMatchesTheStaticRecognizer() throws IOException {
		assertMatchesEaBootImage("7CITIES1.D64", 3);
	}

	/** Ten stages in, the ACS kernel has loaded its files and decrypted the music driver M. */
	@Test
	public void acsMusicDriverMatchesTheStaticRecognizer() throws IOException {
		byte[] d64 = realDisk("ACS1.D64");
		D64Image disk = D64Image.parse(d64);
		byte[] kernel = EaBootImage.recover(disk).result().prg();
		List<EaKernelStages.Outcome> later = EaKernelStages.recover(kernel, disk.members());
		assertEquals(1, later.size());
		C64BootRun m = machine(d64);
		C64BootRun.Result r = m.run(10, C64BootRun.DEFAULT_STEPS);
		print(r);
		assertEquals(0x800C, r.stages().get(9).entry());
		assertInMemory(later.get(0).prg(), m);
	}

	/**
	 * Mail Order Monsters' first file takes over during its own LOAD, runs drive code, and checks for
	 * an original disk by moving the drive head before it loads its boot image.
	 */
	@Test
	public void mailOrderMonstersBootImageMatchesTheStaticRecognizer() throws IOException {
		C64BootRun m = assertMatchesEaBootImage("mailmons.d64", 8);
		assertEquals(0x735, m.dos().deliveries().get(0).entry());
		assertTrue(m.dos().ramWritten()[0x735]);
		assertTrue(m.dos().headMoved());
	}

	/** Another ACS build: its loader makes the same disk check. */
	@Test
	public void acs1BootImageMatchesTheStaticRecognizer() throws IOException {
		C64BootRun m = assertMatchesEaBootImage("acs-1.d64", 5);
		assertEquals(0x745, m.dos().deliveries().get(0).entry());
	}
}
