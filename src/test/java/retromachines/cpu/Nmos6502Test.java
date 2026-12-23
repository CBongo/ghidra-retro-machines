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
package retromachines.cpu;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import java.io.File;
import java.io.IOException;
import java.io.Reader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.Arrays;

import org.junit.Assume;
import org.junit.Test;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

/**
 * {@link Nmos6502}: focused cases, plus an opt-in run of the SingleStepTests/65x02 vectors
 * ({@code GRM_6502_VECTORS}, the first 200 cases of every opcode the core runs).
 */
public class Nmos6502Test {

	private final byte[] ram = new byte[0x10000];
	private final Nmos6502.Bus bus = new Nmos6502.Bus() {
		@Override
		public int read(int addr) {
			return ram[addr] & 0xFF;
		}

		@Override
		public void write(int addr, int value) {
			ram[addr] = (byte) value;
		}
	};
	private Nmos6502 cpu = new Nmos6502(bus);

	private void load(int at, int... bytes) {
		for (int i = 0; i < bytes.length; i++) {
			ram[at + i] = (byte) bytes[i];
		}
	}

	/** Run {@code bytes} from $0200 for {@code n} instructions. */
	private void run(int n, int... bytes) {
		load(0x200, bytes);
		cpu.setPc(0x200);
		for (int i = 0; i < n; i++) {
			assertTrue(cpu.step());
		}
	}

	private boolean flag(int mask) {
		return (cpu.p() & mask) != 0;
	}

	@Test
	public void binaryAdcSetsCarryAndOverflow() {
		run(3, 0x18, 0xA9, 0x50, 0x69, 0x50); // CLC LDA #$50 ADC #$50
		assertEquals(0xA0, cpu.a());
		assertTrue(flag(0x40));
		assertTrue(flag(0x80));
		assertFalse(flag(0x01));
		run(3, 0x18, 0xA9, 0xFF, 0x69, 0x01);
		assertEquals(0, cpu.a());
		assertTrue(flag(0x01));
		assertTrue(flag(0x02));
	}

	@Test
	public void interruptPushesAndRtiReturns() {
		load(0xFFFE, 0x00, 0x30);
		load(0x3000, 0x40); // RTI
		run(3, 0xA2, 0xFF, 0x9A, 0x38, 0xEA); // LDX #$FF TXS SEC
		cpu.setP((cpu.p() & ~0x04) | 0x10);
		cpu.interrupt(0xFFFE);
		assertEquals(0x3000, cpu.pc());
		assertTrue(flag(0x04));
		assertEquals(0x02, ram[0x1FF]);
		assertEquals(0x04, ram[0x1FE]);
		assertEquals("B is clear on the stack", 0x20, ram[0x1FD] & 0x30);
		assertTrue(cpu.step());
		assertEquals(0x204, cpu.pc());
		assertEquals(0xFF, cpu.s());
		assertFalse(flag(0x04));
		assertTrue(flag(0x01));
	}

	@Test
	public void binarySbcBorrows() {
		run(3, 0x38, 0xA9, 0x00, 0xE9, 0x01); // SEC LDA #0 SBC #1
		assertEquals(0xFF, cpu.a());
		assertFalse(flag(0x01));
		assertTrue(flag(0x80));
	}

	@Test
	public void decimalAdcAndSbc() {
		run(4, 0xF8, 0x18, 0xA9, 0x58, 0x69, 0x46); // SED CLC LDA #$58 ADC #$46
		assertEquals(0x04, cpu.a());
		assertTrue(flag(0x01));
		run(4, 0xF8, 0x38, 0xA9, 0x46, 0xE9, 0x12);
		assertEquals(0x34, cpu.a());
		assertTrue(flag(0x01));
		run(4, 0xF8, 0x38, 0xA9, 0x12, 0xE9, 0x21);
		assertEquals(0x91, cpu.a());
		assertFalse(flag(0x01));
	}

	@Test
	public void compareAndBitFlags() {
		run(2, 0xA9, 0x40, 0xC9, 0x40);
		assertTrue(flag(0x02));
		assertTrue(flag(0x01));
		ram[0x10] = (byte) 0xC0;
		run(2, 0xA9, 0x01, 0x24, 0x10); // BIT $10
		assertTrue(flag(0x80));
		assertTrue(flag(0x40));
		assertTrue(flag(0x02));
		assertEquals(0x01, cpu.a());
	}

	@Test
	public void branchesTakenAndNot() {
		run(2, 0xA9, 0x00, 0xF0, 0x02, 0xEA); // LDA #0 BEQ +2 (taken)
		assertEquals(0x206, cpu.pc());
		run(2, 0xA9, 0x01, 0xF0, 0x02);
		assertEquals(0x204, cpu.pc());
		run(2, 0xA9, 0x01, 0xD0, 0xFC); // BNE -4
		assertEquals(0x200, cpu.pc());
	}

	@Test
	public void jsrAndRts() {
		load(0x300, 0x60);
		cpu.setS(0xFF);
		run(1, 0x20, 0x00, 0x03);
		assertEquals(0x300, cpu.pc());
		assertEquals(0xFD, cpu.s());
		assertTrue(cpu.step());
		assertEquals(0x203, cpu.pc());
		run(1, 0x20, 0x00, 0x03);
		cpu.rts();
		assertEquals(0x203, cpu.pc());
	}

	@Test
	public void jmpIndirectWrapsInThePage() {
		ram[0x12FF] = 0x34;
		ram[0x1200] = 0x56;
		ram[0x1300] = 0x78;
		run(1, 0x6C, 0xFF, 0x12);
		assertEquals(0x5634, cpu.pc());
	}

	@Test
	public void stackWrapsInPageOne() {
		cpu.setS(0);
		run(2, 0xA9, 0x77, 0x48); // LDA #$77 PHA
		assertEquals(0xFF, cpu.s());
		assertEquals(0x77, ram[0x100] & 0xFF);
		run(1, 0x68);
		assertEquals(0, cpu.s());
	}

	@Test
	public void brkAndUndocumentedStopTheRun() {
		load(0x200, 0x00);
		cpu.setPc(0x200);
		assertFalse(cpu.step());
		assertEquals(0x200, cpu.pc());
		load(0x200, 0xA7);
		assertFalse(cpu.step());
		assertFalse(Nmos6502.isDocumented(0x02));
		assertTrue(Nmos6502.isDocumented(0xEA));
	}

	@Test
	public void undocumentedOpcodesRunOnlyWhenAsked() {
		ram[0x10] = 0x5A;
		load(0x200, 0xA7, 0x10); // LAX $10
		cpu.setPc(0x200);
		assertFalse(cpu.step());
		cpu = new Nmos6502(bus, true);
		run(1, 0xA7, 0x10);
		assertEquals(0x5A, cpu.a());
		assertEquals(0x5A, cpu.x());
		run(2, 0xA9, 0x5A, 0xC7, 0x10); // LDA #$5A DCP $10
		assertEquals(0x59, ram[0x10]);
		assertTrue(flag(0x01));
		assertFalse(flag(0x02));
	}

	@Test
	public void unpredictableOpcodesAlwaysStop() {
		cpu = new Nmos6502(bus, true);
		int stopped = 0;
		for (int op = 0; op < 256; op++) {
			load(0x200, op, 0, 0);
			cpu.setPc(0x200);
			if (!cpu.step()) {
				assertEquals(0x200, cpu.pc());
				stopped++;
			}
		}
		assertEquals("BRK, ANE, LXA and 12 JAMs", 15, stopped);
	}

	private static final String VECTORS_ENV = "GRM_6502_VECTORS";

	@Test
	public void singleStepVectorsFirst200PerDocumentedOpcode() throws IOException {
		runVectors(true, 150);
	}

	@Test
	public void singleStepVectorsFirst200PerUndocumentedOpcode() throws IOException {
		cpu = new Nmos6502(bus, true);
		runVectors(false, 91);
	}

	private void runVectors(boolean documented, int expectedOpcodes) throws IOException {
		String dir = System.getenv(VECTORS_ENV);
		Assume.assumeTrue(VECTORS_ENV + " unset", dir != null && !dir.isBlank());
		int cases = 0;
		int opcodes = 0;
		StringBuilder fails = new StringBuilder();
		for (int op = 0; op < 256; op++) {
			boolean stops = op == 0 || op == 0x8B || op == 0xAB ||
				(op & 0x1F) == 0x12 || (op & 0x9F) == 0x02; // the last two are JAM
			if (stops || Nmos6502.isDocumented(op) != documented) {
				continue;
			}
			File f = new File(dir, String.format("6502/v1/%02x.json", op));
			Assume.assumeTrue(f.getPath() + " missing", f.isFile());
			JsonArray all;
			try (Reader r = Files.newBufferedReader(f.toPath(), StandardCharsets.UTF_8)) {
				all = JsonParser.parseReader(r).getAsJsonArray();
			}
			opcodes++;
			for (int i = 0; i < Math.min(200, all.size()); i++) {
				JsonObject c = all.get(i).getAsJsonObject();
				String bad = runCase(c);
				cases++;
				if (bad != null && fails.length() < 4000) {
					fails.append(c.get("name").getAsString()).append(": ").append(bad).append('\n');
				}
			}
		}
		System.out.println("Nmos6502 vectors: " + opcodes + " opcodes, " + cases + " cases");
		assertEquals(fails.toString(), 0, fails.length());
		assertEquals(expectedOpcodes, opcodes);
	}

	private String runCase(JsonObject c) {
		Arrays.fill(ram, (byte) 0);
		JsonObject in = c.getAsJsonObject("initial");
		JsonObject out = c.getAsJsonObject("final");
		for (JsonElement e : in.getAsJsonArray("ram")) {
			ram[e.getAsJsonArray().get(0).getAsInt()] = e.getAsJsonArray().get(1).getAsByte();
		}
		cpu.setPc(in.get("pc").getAsInt());
		cpu.setS(in.get("s").getAsInt());
		cpu.setA(in.get("a").getAsInt());
		cpu.setX(in.get("x").getAsInt());
		cpu.setY(in.get("y").getAsInt());
		cpu.setP(in.get("p").getAsInt());
		if (!cpu.step()) {
			return "step refused";
		}
		String[] names = { "pc", "s", "a", "x", "y" };
		int[] got = { cpu.pc(), cpu.s(), cpu.a(), cpu.x(), cpu.y() };
		for (int i = 0; i < names.length; i++) {
			if (got[i] != out.get(names[i]).getAsInt()) {
				return names[i] + " " + Integer.toHexString(got[i]) + " != " +
					Integer.toHexString(out.get(names[i]).getAsInt());
			}
		}
		// Bits 4 and 5 are not flags.
		if ((cpu.p() & 0xCF) != (out.get("p").getAsInt() & 0xCF)) {
			return "p " + Integer.toHexString(cpu.p()) + " != " + out.get("p").getAsInt();
		}
		for (JsonElement e : out.getAsJsonArray("ram")) {
			int addr = e.getAsJsonArray().get(0).getAsInt();
			if ((ram[addr] & 0xFF) != e.getAsJsonArray().get(1).getAsInt()) {
				return "ram " + Integer.toHexString(addr);
			}
		}
		return null;
	}
}
