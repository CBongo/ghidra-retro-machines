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
package retromachines.koei;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import java.io.ByteArrayInputStream;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.junit.Test;

import ghidra.program.database.mem.FileBytes;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.task.TaskMonitor;

import retromachines.support.AbstractProgramTest;

/**
 * The routines and calls in an image of a Koei game, and the program made of them (bead
 * grm-m36q.27). The image has two banks of 8K, the fixed 16K and the code that the games have in
 * common.
 */
public class KoeiBytecodeProgramTest extends AbstractProgramTest {

	private static final int FIXED = KoeiRom.FIXED;
	private static final String ENTER = "20 d1 e4 00 00 ";

	/** The size of the image. */
	static final int SIZE = 16 + 0x8000;

	private final byte[] file = new byte[SIZE];

	private static void put(byte[] file, int bank, int address, String hex) {
		int at = 16 + (bank == FIXED ? 0x4000 + address - 0xc000
				: bank * 0x2000 + (address & 0x1fff));
		for (String b : hex.trim().split(" ")) {
			file[at++] = (byte) Integer.parseInt(b, 16);
		}
	}

	private KoeiRom image() {
		return KoeiRom.of(image(file));
	}

	/** Fills {@code file} with the image and returns it. */
	static byte[] image(byte[] file) {
		byte[] header = { 'N', 'E', 'S', 0x1a, 2, 0, 0x50, 0 };
		System.arraycopy(header, 0, file, 0, header.length);
		put(file, FIXED, 0xe4d1, "68 85 08 68 85 09 68 85 00 68 85 01 a0 07 38 a5 02 e9 09");
		put(file, FIXED, 0xf412,
			"20 f9 f3 20 e7 f3 a5 08 a0 04 91 02 c8 a5 09 91 02 a0 06 b1 02 85 0c");
		// far(2, 0x81, a100, 5), then a call into a window, a native one, and the return
		put(file, FIXED, 0xc100,
			ENTER + "65 8e 00 a1 8e 81 00 62 e9 12 f4 08 ac 00 80 61 e9 00 f0 02 cf");
		put(file, FIXED, 0xf000, "60");
		put(file, 0, 0x8000, ENTER + "d6 09 80 cf cf");
		put(file, 0, 0x9ffa, ENTER + "40"); // and goes on in the next bank
		put(file, 1, 0xa000, "cf");
		put(file, 1, 0xa100, ENTER + "0c d8 0b a1 41 cf 42 cf"); // param1 == 0 ? 2 : 1
		put(file, 1, 0xa200, ENTER + "80"); // no such opcode
		return file;
	}

	private static KoeiRom.Place place(int bank, int at) {
		return new KoeiRom.Place(bank, at);
	}

	@Test
	public void routinesAndTheirCallsComeFromTheBytes() {
		KoeiRom rom = image();
		assertEquals(0xe4d1, rom.entry());
		assertEquals(0x8000, rom.windowOf(0));
		assertEquals(0xa000, rom.windowOf(1));
		assertEquals(Set.of(place(FIXED, 0xc100), place(0, 0x8000), place(0, 0x9ffa),
			place(1, 0xa100)), rom.starts);
		assertEquals(List.of(place(1, 0xa200)), rom.rejected);
		assertEquals(Map.of(place(FIXED, 0xc10d), new KoeiRom.Target(place(1, 0xa100), 3),
			place(FIXED, 0xc111), new KoeiRom.Target(place(0, 0x8000), 0),
			place(FIXED, 0xc115), new KoeiRom.Target(place(FIXED, 0xf000), 0)), rom.targets);
		assertEquals(Map.of(0, 0xa001), rom.ends);
	}

	@Test
	public void anotherImageIsNone() {
		image();
		file[16 + 0x4000 + 0x24d1] = 0;
		assertNull(KoeiRom.of(file));
		assertNull(KoeiRom.of(new byte[4]));
	}

	@Test
	public void theProgramHasTheRoutinesAndTheirNames() throws Exception {
		image();
		builder = newBuilder("Game", "6502:LE:16:2a03");
		program = builder.getProgram();
		inTx(program, "image", () -> {
			FileBytes bytes = program.getMemory()
					.createFileBytes("game.nes", 0, file.length, new ByteArrayInputStream(file),
						TaskMonitor.DUMMY);
			program.getMemory()
					.createInitializedBlock("WC000", addr("0xc000"), bytes, 16 + 0x4000, 0x4000,
						false);
			program.getMemory().createUninitializedBlock("RAM", addr("0x0"), 0x800, false);
			program.getSymbolTable().createLabel(addr("0x50"), "number", SourceType.USER_DEFINED);
		});
		builder.createFunction("0xc100");
		inTx(program, "name", () -> program.getFunctionManager()
				.getFunctionAt(addr("0xc100"))
				.setName("main", SourceType.USER_DEFINED));
		List<String> log = new ArrayList<>();
		Program made = KoeiBytecodeProgram.create(program, "bytecode", this, log::add,
			TaskMonitor.DUMMY);
		try {
			assertEquals(List.of("4 routines in bytecode, 1 native ones that they call",
				"No routine, or one that cannot be followed: [bank 1::a200]"), log);
			Function main = made.getFunctionManager()
					.getFunctionAt(made.getAddressFactory().getAddress("c100"));
			assertEquals("main", main.getName());
			String c = KoeiLanguageTest.decompile(made, main);
			assertTrue(c, c.contains("FUN_WA000_B1__a100(5);"));
			assertTrue(c, c.contains("FUN_W8000_B0__8000();"));
			assertTrue(c, c.contains("native_f000("));
			Function joined = made.getFunctionManager()
					.getFunctionAt(made.getAddressFactory().getAddress("W8000_B0::9ffa"));
			assertEquals(7, joined.getBody().getNumAddresses());
			assertNotNull(made.getMemory().getBlock("W8000_B0_next"));
			assertEquals("number", made.getSymbolTable()
					.getPrimarySymbol(made.getAddressFactory().getAddress("0050"))
					.getName());
		}
		finally {
			made.release(this);
		}
	}
}
