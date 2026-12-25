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
import java.util.Arrays;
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

	private static byte[] disk(byte[] prg) {
		return new D64ImageTest.Builder(D64Image.SIZE_35).file(0x82, bytes('B', 'O', 'O', 'T'), prg)
				.img;
	}

	/** 10 SYS2061 followed by {@code code} at $080D. */
	private static byte[] basicStub(int... code) {
		byte[] head = bytes(0x01, 0x08, 0x0B, 0x08, 10, 0, 0x9E, '2', '0', '6', '1', 0, 0, 0);
		byte[] prg = Arrays.copyOf(head, head.length + code.length);
		System.arraycopy(bytes(code), 0, prg, head.length, code.length);
		return prg;
	}

	private static byte[] sysDisk(int... code) {
		return disk(basicStub(code));
	}

	/** The KERNAL's own timer interrupt moves the jiffy clock. */
	@Test
	public void theJiffyClockRuns() throws IOException {
		// 080D: LDA $A2 / 080F: CMP $A2 / BEQ $080F / BRK
		C64BootRun.Result r = machine(sysDisk(0xA5, 0xA2, 0xC5, 0xA2, 0xF0, 0xFC, 0x00)).run(99,
			C64BootRun.DEFAULT_STEPS);
		assertTrue(r.stop(), r.stop().contains("opcode $00 at $0813"));
	}

	/** A raster handler the program copied to $C000 runs, and is not where the boot "went on". */
	@Test
	public void aRasterHandlerRunsWithoutMakingAStage() throws IOException {
		C64BootRun m = machine(sysDisk(
			0x78, // 080D SEI
			0xA2, 39, 0xBD, 0x40, 0x08, 0x9D, 0x00, 0xC0, 0xCA, 0x10, 0xF7, // copy $0840 to $C000
			0xA9, 0x7F, 0x8D, 0x0D, 0xDC, // 0819 LDA #$7F / STA $DC0D
			0xA9, 0x00, 0x8D, 0x14, 0x03, 0xA9, 0xC0, 0x8D, 0x15, 0x03, // 081E $0314 = $C000
			0xA9, 0x01, 0x8D, 0x1A, 0xD0, // 0828 LDA #$01 / STA $D01A
			0xA9, 0x1B, 0x8D, 0x11, 0xD0, // 082D line $037, not the KERNAL's $137, which NTSC lacks
			0xA9, 0x00, 0x85, 0xFB, 0x58, // 0832 LDA #0 / STA $FB / CLI
			0xA5, 0xFB, 0xC9, 0x03, 0xD0, 0xFA, 0x00, 0xEA, 0xEA, // 0837 until $FB is 3 / BRK
			// 0840: INC $FB / LDA #1 / STA $D019 / JMP $EA81
			0xE6, 0xFB, 0xA9, 0x01, 0x8D, 0x19, 0xD0, 0x4C, 0x81, 0xEA));
		C64BootRun.Result r = m.run(99, C64BootRun.DEFAULT_STEPS);
		print(r);
		assertTrue(r.stop(), r.stop().contains("opcode $00 at $083D"));
		assertEquals(1, r.stages().size());
		assertEquals(3, m.ram()[0xFB]);
	}

	/** An interrupt does not hide a wait that never ends. */
	@Test
	public void aDeadLoopIsStillNoticedWithInterruptsOn() throws IOException {
		C64BootRun.Result r = machine(sysDisk(0xA5, 0xFB, 0x4C, 0x0D, 0x08)).run(99,
			C64BootRun.DEFAULT_STEPS);
		assertTrue(r.stop(), r.stop().contains("waiting in a loop at $08"));
	}

	/** GETIN by its jump table entry, as programs call it, and directly (grm-5c93.10). */
	@Test
	public void aKeyWaitIsNamed() throws IOException {
		for (int[] getin : new int[][] { { 0xE4, 0xFF }, { 0x3E, 0xF1 } }) {
			// 080D: JSR GETIN / BEQ $080D / BRK
			C64BootRun.Result r = machine(sysDisk(0x20, getin[0], getin[1], 0xF0, 0xFB, 0x00)).run(99,
				C64BootRun.DEFAULT_STEPS);
			assertEquals("the program waits for a key", r.stop());
		}
	}

	/** The same calls with input from a device other than the keyboard are not a wait for a key. */
	@Test
	public void readingAFileThroughGetinIsNotAKeyWait() throws IOException {
		// 080D: LDA #2 / STA $99 / JSR $FFE4 / JMP $0811, with $99 = 2 (RS-232, always empty)
		C64BootRun.Result r = machine(sysDisk(0xA9, 0x02, 0x85, 0x99, 0x20, 0xE4, 0xFF, 0x4C, 0x11,
			0x08)).run(99, 20_000_000);
		assertTrue(r.stop(), r.stop().contains("instruction budget"));
	}

	/** A file loaded over the IRQ vector starts itself: there the handler is where it went on. */
	@Test
	public void aFileOverTheIrqVectorTakesOver() throws IOException {
		byte[] prg = new byte[2 + 0x316 - 0x2A7];
		System.arraycopy(bytes(0xA7, 0x02, 0xEE, 0x20, 0xD0, 0x00), 0, prg, 0, 6); // INC $D020 / BRK
		int vectors = 2 + 0x300 - 0x2A7;
		System.arraycopy(bytes(0x8B, 0xE3, 0x83, 0xA4, 0x7C, 0xA5, 0x1A, 0xA7, 0xE4, 0xA7, 0x86,
			0xAE, 0, 0, 0, 0, 0x4C, 0x48, 0xB2, 0, 0xA7, 0x02), 0, prg, vectors, 0x16);
		C64BootRun.Result r = machine(disk(prg)).run(99, C64BootRun.DEFAULT_STEPS);
		print(r);
		assertEquals(1, r.stages().size());
		assertEquals(C64BootRun.StageKind.LOAD, r.stages().get(0).kind());
		assertEquals(0x2A7, r.stages().get(0).entry());
		assertTrue(r.stop(), r.stop().contains("opcode $00 at $02AA"));
	}

	/**
	 * The stock KERNAL's own serial code against {@link C64SerialDrive}: copied to RAM with the ROM
	 * switched off, no hook applies and its LOAD has to work over the lines (grm-5c93.11).
	 */
	@Test
	public void aRamCopyOfTheKernalLoadsOverTheSerialLines() throws IOException {
		byte[] boot = basicStub(0x78, // 080D SEI
			0xA9, 0x00, 0x85, 0xFB, 0xA9, 0xE0, 0x85, 0xFC, 0xA0, 0x00, // $FB = $E000, Y = 0
			0xB1, 0xFB, 0x91, 0xFB, 0xC8, 0xD0, 0xF9, 0xE6, 0xFC, 0xD0, 0xF5, // copy up to $FFFF
			0xA9, 0x35, 0x85, 0x01, // 0823 ROMs off
			0xA9, 0x01, 0xA2, 0x08, 0xA0, 0x01, 0x20, 0xBA, 0xFF, // 0827 SETLFS 1,8,1
			0xA9, 0x04, 0xA2, 0x3F, 0xA0, 0x08, 0x20, 0xBD, 0xFF, // 0830 SETNAM "DATA" at $083F
			0xA9, 0x00, 0x20, 0xD5, 0xFF, // 0839 LOAD; its name is what follows the BRK
			0x00, 'D', 'A', 'T', 'A');
		byte[] data = new byte[2 + 700];
		data[1] = (byte) 0xC0; // $C000
		for (int i = 2; i < data.length; i++) {
			data[i] = (byte) (i * 7 ^ i >> 8);
		}
		C64BootRun m = machine(new D64ImageTest.Builder(D64Image.SIZE_35)
				.file(0x82, bytes('B', 'O', 'O', 'T'), boot)
				.file(0x82, bytes('D', 'A', 'T', 'A'), data).img);
		C64BootRun.Result r = m.run(99, 20_000_000);
		print(r);
		assertTrue(r.stop(), r.stop().contains("opcode $00 at $083E"));
		assertEquals("no error", 0, m.cpu().p() & 1);
		assertInMemory(data, m);
	}

	/** The VIC's bank shares $DD00 with the serial lines, and CIA registers repeat (grm-5c93.11). */
	@Test
	public void selectingTheVicBankIsNotACustomLoader() throws IOException {
		// 080D: LDA #$FF / STA $DD00 / BRK
		C64BootRun.Result all = machine(sysDisk(0xA9, 0xFF, 0x8D, 0x00, 0xDD, 0x00)).run(99,
			C64BootRun.DEFAULT_STEPS);
		assertTrue(all.stop(), all.stop().contains("opcode $00 at $0812"));
		// 080D: LDA $DD80 / AND #$FC / STA $DD80 / BRK
		C64BootRun m = machine(sysDisk(0xAD, 0x80, 0xDD, 0x29, 0xFC, 0x8D, 0x80, 0xDD, 0x00));
		C64BootRun.Result r = m.run(99, C64BootRun.DEFAULT_STEPS);
		assertTrue(r.stop(), r.stop().contains("opcode $00 at $0815"));
		assertEquals("bank bits cleared, lines free", 0x04, m.ioRegister(0xDD00) & 0x3F);
	}

	/** QuantumLink calls LISTEN past its first instructions; what it sends then is drive code. */
	@Test
	public void aCommandSentThroughTheMiddleOfListenArrives() throws IOException {
		C64BootRun m = machine(sysDisk(
			0xA9, 0x28, 0x20, 0x11, 0xED, 0xA9, 0x6F, 0x20, 0x93, 0xFF, // LISTEN 8, channel 15
			0xA2, 0x00, 0xBD, 0x2F, 0x08, 0x20, 0xA8, 0xFF, 0xE8, 0xE0, 0x05, 0xD0, 0xF5, // 0817
			0x20, 0xAE, 0xFF, // 0824 UNLISTEN
			0xA9, 0x27, 0x8D, 0x00, 0xDD, 0x00, 0x00, 0x00, // 0827 LDA #$27 / STA $DD00 / BRK
			'M', '-', 'E', 0x00, 0x05));
		C64BootRun.Result r = m.run(99, C64BootRun.DEFAULT_STEPS);
		print(r);
		assertEquals(0x500, m.dos().deliveries().get(0).entry());
		assertTrue(r.stop(), r.stop().contains("after giving the drive code"));
	}

	/** Flight Simulator II brings its own serial routines and loads the game with them. */
	@Test
	public void flightSimulatorLoadsWithItsOwnSerialRoutines() throws IOException {
		C64BootRun.Result r = machine(realDisk("flightsim2_mhi.d64")).run(3, 15_000_000);
		print(r);
		assertEquals(3, r.stages().size());
		assertEquals(0xA7E2, r.stages().get(2).entry());
	}

	/** Seven Cities counts frames in its raster handler: its title waits at $103A for $14. */
	@Test
	public void sevenCitiesTitleCountsFrames() throws IOException {
		C64BootRun m = machine(realDisk("7CITIES1.D64"));
		C64BootRun.Result r = m.run(99, 12_000_000);
		assertTrue(r.stop(), r.stop().contains("instruction budget"));
		assertTrue("frames counted", (m.ram()[0x13] & 0xFF) >= 4);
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
