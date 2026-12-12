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
package retromachines;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;

import org.junit.Before;
import org.junit.Test;

import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.mem.MemoryBlock;
import retromachines.SnesRomHeader.MapType;

/** grm-9nxj.83: cartridge SRAM placement per map type, and folding its mirrors onto it. */
public class SnesCartSramTest extends AbstractProgramTest {

	@Before
	public void setUp() throws Exception {
		builder = newBuilder("Test", "65816:LE:24:retro");
		builder.createMemory("LOWRAM_00", "0x000000", 0x2000);
		program = builder.getProgram();
		inTx(program, "format", () -> program.setExecutableFormat(SnesRomLoader.NAME));
	}

	private void sram(MapType type, int chipset, long size) {
		inTx(program, "sram", () -> SnesRomLoader.createCartSram(program,
			program.getAddressFactory().getDefaultAddressSpace(), type, chipset, size,
			new MessageLog()));
	}

	private MemoryBlock block(long at) {
		return program.getMemory().getBlock(addr(at));
	}

	private void assertFold(long from, long expect) {
		assertEquals(addr(expect), SnesRomLoader.foldSystemMirror(program, addr(from)));
	}

	@Test
	public void loRomSmallSramIsOneBlock() {
		sram(MapType.LOROM, 0x02, 0x800);
		MemoryBlock b = block(0x700000);
		assertNotNull(b);
		assertEquals("SRAM", b.getName());
		assertEquals(0x800, b.getSize());
		assertFalse(b.isVolatile());
		assertFalse(b.isInitialized());
		assertEquals(null, block(0x710000));
	}

	@Test
	public void loRomLargeSramContinuesInNextBank() {
		sram(MapType.LOROM, 0x02, 0x10000);
		assertEquals(0x8000, block(0x700000).getSize());
		assertEquals(0x8000, block(0x710000).getSize());
		assertEquals("SRAM_71", block(0x710000).getName());
	}

	@Test
	public void hiRomSramAt306000() {
		sram(MapType.HIROM, 0x02, 0x2000);
		assertEquals(0x2000, block(0x306000).getSize());
		assertEquals(null, block(0x316000));
	}

	@Test
	public void hiRomLargeSramContinuesInNextBank() {
		sram(MapType.HIROM, 0x02, 0x4000);
		assertEquals(0x2000, block(0x316000).getSize());
	}

	@Test
	public void unsupportedMapAndCoprocessorGetNoBlock() {
		sram(MapType.EXHIROM, 0x02, 0x2000);
		sram(MapType.LOROM, 0x15, 0x2000);
		sram(MapType.LOROM, 0x02, 0);
		assertEquals(null, program.getMemory().getBlock("SRAM"));
	}

	@Test
	public void dspBoardsKeepOrdinarySramPlacement() {
		// grm-9nxj.84: chipset 0x05 (DSP) HiROM, as Super Mario Kart; 0x04 is DSP + ROM + RAM.
		sram(MapType.HIROM, 0x05, 0x800);
		assertEquals(0x800, block(0x306000).getSize());
		assertFold(0xb06010, 0x306010);
		sram(MapType.LOROM, 0x04, 0x2000);
		assertEquals(0x2000, block(0x700000).getSize());
	}

	@Test
	public void otherCoprocessorsStillGetNoBlock() {
		sram(MapType.LOROM, 0x25, 0x2000); // OBC1
		sram(MapType.HIROM, 0x55, 0x2000); // S-RTC
		sram(MapType.HIROM, 0x45, 0x2000); // S-DD1
		assertEquals(null, program.getMemory().getBlock("SRAM"));
	}

	@Test
	public void loRomMirrorsFold() {
		sram(MapType.LOROM, 0x02, 0x800);
		assertFold(0x700123, 0x700123);
		assertFold(0x750123, 0x700123);
		assertFold(0xf00010, 0x700010);
		assertFold(0x700923, 0x700123); // repeats every 2 KiB
		assertFold(0x708000, 0x708000); // not an SRAM window
	}

	@Test
	public void loRomLargeSramFoldsAcrossBanks() {
		sram(MapType.LOROM, 0x02, 0x10000);
		assertFold(0x720100, 0x700100);
		assertFold(0x730100, 0x710100); // 64 KiB total: bank 73 -> 71
	}

	@Test
	public void hiRomMirrorsFold() {
		sram(MapType.HIROM, 0x02, 0x2000);
		assertFold(0x206000, 0x306000);
		assertFold(0xa07ff1, 0x307ff1);
		assertFold(0x3f6000, 0x306000);
		assertFold(0x306000, 0x306000);
	}

	@Test
	public void nonSramAddressesAndSystemFoldUnchanged() {
		sram(MapType.HIROM, 0x02, 0x2000);
		assertFold(0x205fff, 0x205fff); // below the window, and not in low RAM
		assertFold(0x200123, 0x000123); // system-area fold still applies
		assertFold(0x7e0123, 0x7e0123);
	}
}
