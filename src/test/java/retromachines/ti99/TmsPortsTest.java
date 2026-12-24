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
import static org.junit.Assert.assertNull;

import java.util.HashMap;
import java.util.Map;
import java.util.function.IntUnaryOperator;

import org.junit.Test;

/** {@link TmsConstants} and {@link TmsPorts} (bead grm-1.12.13) on straight code, without a Program. */
public class TmsPortsTest {

	private static final IntUnaryOperator NO_ROM = at -> at == 0x6500 ? 0x12 : TmsConstants.UNKNOWN;

	/** Runs the code with this WP. Returns the comments by byte offset. */
	private static Map<Integer, String> run(int wp, String hex) {
		String[] b = hex.trim().split("\\s+");
		IntUnaryOperator words = at -> at < 0 || at / 2 >= b.length ? -1 : Integer.parseInt(b[at / 2], 16);
		TmsConstants values = new TmsConstants();
		TmsPorts ports = new TmsPorts();
		values.workspace(wp);
		Map<Integer, String> found = new HashMap<>();
		for (int pc = 0; pc < 2 * b.length;) {
			TmsCode c = TmsCode.at(words, pc);
			String cru = TmsPorts.cru(c, values.register(12), n -> n == 18 ? "COLUMN" : null);
			int read = values.fixedRead(c);
			TmsConstants.Store s = values.step(c, NO_ROM);
			if (read >= 0) {
				ports.read(read);
			}
			String text = s == null ? cru : ports.write(s);
			if (text != null) {
				found.put(pc, text);
			}
			pc += c.length();
		}
		return found;
	}

	private static String only(int wp, String hex) {
		Map<Integer, String> found = run(wp, hex);
		assertEquals(found.toString(), 1, found.size());
		return found.values().iterator().next();
	}

	/** LI R0,>4300 / SWPB R0 / MOVB R0,@>8C02 / SWPB R0 / MOVB R0,@>8C02 */
	private static final String SWAPPED = "0200 4300 06C0 D800 8C02 06C0 D800 8C02";

	@Test
	public void videoAddress() {
		assertEquals("video RAM address >0300, write", only(0x8300, SWAPPED));
		assertEquals("without a known WP", "video RAM address >0300, write",
			only(TmsConstants.UNKNOWN, SWAPPED));
		assertEquals("video RAM address >0300, read",
			only(0x8300, SWAPPED.replace("4300", "0300")));
	}

	@Test
	public void lowByteByItsAddress() {
		// LI R0,>4345 / MOVB @>8301,@>8C02 / MOVB R0,@>8C02
		String code = "0200 4345 D820 8301 8C02 D800 8C02";
		assertEquals("video RAM address >0345, write", only(0x8300, code));
		assertEquals("another workspace: >8301 is not R0", Map.of(), run(0x8320, code));
	}

	@Test
	public void videoRegister() {
		assertEquals("video register 7 = >17, text and backdrop color",
			only(0x8300, SWAPPED.replace("4300", "8717")));
		assertEquals("video register 2 = >01, screen table at >0400",
			only(0x8300, SWAPPED.replace("4300", "8201")));
	}

	/** The console keeps R15 = >8C02 and R13 = >9800 in its workspace. */
	@Test
	public void portsInRegisters() {
		// LI R0,>4300 / SWPB R0 / MOVB R0,*R15 / SWPB R0 / MOVB R0,*R15
		String code = "0200 4300 06C0 D7C0 06C0 D7C0";
		assertEquals("video RAM address >0300, write", only(0x83E0, code));
		assertEquals(Map.of(), run(0x8300, code));
	}

	@Test
	public void aDataReadStartsTheAddressAgain() {
		// MOVB R1,@>8C02 (not known) / MOVB @>8800,R2, then a whole address
		assertEquals("video RAM address >0300, write",
			only(0x8300, "D801 8C02 D0A0 8800 " + SWAPPED));
		assertEquals("without it the bytes pair up otherwise", Map.of(),
			run(0x8300, "D801 8C02 0200 4300 D800 8C02"));
	}

	/** High byte first: LI R1,>6012 / MOVB R1,@>9C02 / SWPB R1 / MOVB R1,@>9C02 */
	@Test
	public void gromAddress() {
		assertEquals("GROM address >6012", only(0x8300, "0201 6012 D801 9C02 06C1 D801 9C02"));
	}

	@Test
	public void sound() {
		// LI R1,>8E0F / MOVB R1,@>8400 / SWPB R1 / MOVB R1,@>8400: period >0FE = 254
		Map<Integer, String> found = run(0x8300, "0201 8E0F D801 8400 06C1 D801 8400");
		assertEquals("sound: tone 1, low 4 bits of the period", found.get(4));
		assertEquals("sound: tone 1 period 254, 440 Hz", found.get(10));
		assertEquals("sound: tone 2 off", only(0x8300, "0201 BF00 D801 8400"));
		assertEquals("sound: white noise, rate of tone 3", only(0x8300, "0201 E700 D801 8400"));
		assertEquals("from ROM: a second byte alone says nothing", Map.of(),
			run(0x8300, "D820 6500 8400"));
	}

	@Test
	public void soundListAndSpeech() {
		assertEquals("sound list at >1000 of video RAM or GROM",
			only(0x8300, "0205 1000 C805 83CC"));
		assertEquals("speech: speak external", only(0x8300, "0201 6000 D801 9400"));
	}

	@Test
	public void interruptHook() {
		assertEquals("interrupt hook, routine at >7E84", only(0x8300, "0204 7E84 C804 83C4"));
		assertEquals("interrupt hook off", only(0x8300, "04E0 83C4"));
		assertEquals("R4 is not known", Map.of(), run(0x8300, "C804 83C4"));
	}

	@Test
	public void cru() {
		// LI R12,>24 / LDCR R1,3 ; SBO 0 ; and with R12 = >1100
		Map<Integer, String> found = run(0x8300, "020C 0024 30C1 1D00 020C 1100 1D00 1EFF");
		assertEquals("CRU bits 18 to 20, COLUMN to 20", found.get(4));
		assertEquals("CRU bit 18, COLUMN", found.get(6));
		assertEquals("CRU bit 0 of card >1100", found.get(12));
		assertEquals("a displacement is signed", "CRU bit 127 of card >1000", found.get(14));
		assertEquals("R12 is not known", Map.of(), run(0x8300, "1D00"));
	}

	@Test
	public void joinsKeepWhatBothKnow() {
		TmsConstants a = new TmsConstants();
		TmsConstants b = new TmsConstants();
		a.workspace(0x8300);
		b.workspace(0x8300);
		a.step(TmsCode.at(at -> at == 0 ? 0x0201 : 0x1234, 0), NO_ROM);
		b.step(TmsCode.at(at -> at == 0 ? 0x0201 : 0x1235, 0), NO_ROM);
		a.join(b);
		assertEquals(TmsConstants.UNKNOWN, a.register(1));
		TmsPorts half = new TmsPorts();
		half.write(new TmsConstants.Store(0x8C02, 1, 0, -1));
		half.join(new TmsPorts());
		assertNull(half.write(new TmsConstants.Store(0x8C02, 1, 0x43, -1)));
		assertNull("nobody knows which byte this is",
			half.write(new TmsConstants.Store(0x8C02, 1, 0x43, -1)));
	}
}
