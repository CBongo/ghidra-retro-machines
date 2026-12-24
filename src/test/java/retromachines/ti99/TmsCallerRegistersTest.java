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

import org.junit.Test;

/** Which registers of its caller a BLWP routine uses (bead grm-1.12.11). The routine is at >6000. */
public class TmsCallerRegistersTest {

	private static TmsCallerRegisters.Use use(String... parts) {
		int[] words = new int[0x400];
		java.util.Arrays.fill(words, -1);
		for (int i = 0; i < parts.length; i++) {
			String[] w = parts[i].split(" ");
			for (int k = 0; k < w.length; k++) {
				words[i * 0x80 + k] = Integer.parseInt(w[k], 16);
			}
		}
		return new TmsCallerRegisters(
			at -> at < 0x6000 || at >= 0x6800 ? -1 : words[(at - 0x6000) / 2], 0x6000).of(0x8320);
	}

	private static void check(int reads, int writes, String... parts) {
		assertEquals(new TmsCallerRegisters.Use(reads, writes), use(parts));
	}

	@Test
	public void throughR13() {
		check(0b0001, 0, "c01d 0380");                     // MOV *R13,R0 / RTWP
		check(0b0100, 0, "c02d 0004 0380");                // MOV @4(R13),R0
		check(0, 0b1000, "cb40 0006 0380");                // MOV R0,@6(R13)
		check(0b0001, 0b0001, "059d 0380");                // INC *R13
		check(0b0011, 0, "c03d c07d 0380");                // MOV *R13+,R0 / MOV *R13+,R1
		check(0b0010, 0, "c24d 05c9 c019 0380");           // through a copy that is moved on by INCT
		check(0, 0, "04cd c01d 0380");                     // R13 cleared first
		check(0, 0, "02e0 8340 c01d 0380");                // another workspace's R13
	}

	/** Only one byte is written, so the other one has to be put in RAM first. */
	@Test
	public void halfARegister() {
		check(0b0100, 0b0100, "db60 8800 0004 0380");      // MOVB @>8800,@4(R13)
		check(0, 0b0100, "db60 8800 0004 db60 8800 0005 0380");
	}

	/** Burger Builder: BL to a routine that fetches R0 to R2 and puts R13 back; then @2(R13). */
	@Test
	public void throughACommonRoutine() {
		check(0b0111, 0b0010, "06a0 6100 cb60 8800 0002 0380",
			"c03d c07d c0bd 022d fffa 045b");
	}

	/** Popeye: the routine knows its caller's workspace. */
	@Test
	public void byAddress() {
		check(0b0010, 0b0100, "c020 8322 c800 8324 c020 8340 0380");
		check(0b0001, 0, "d020 8321 0380");                // the low byte of R0
	}

	@Test
	public void everyPathCounts() {
		check(0b0011, 0, "1302 c01d 0380 c02d 0002 0380"); // JEQ
	}
}
