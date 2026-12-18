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
package retromachines.snes;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

import org.junit.Before;
import org.junit.Test;

import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.mem.MemoryBlock;
import retromachines.snes.SnesRomHeader.MapType;

import retromachines.support.AbstractProgramTest;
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
		sram(type, chipset, size, 0, new MessageLog());
	}

	private void sram(MapType type, int chipset, long size, long expansion, MessageLog log) {
		inTx(program, "sram", () -> SnesRomLoader.createCartSram(program,
			program.getAddressFactory().getDefaultAddressSpace(), type, chipset, size, expansion,
			log));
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
		sram(MapType.LOROM, 0x02, 0);
		sram(MapType.EXHIROM, 0x55, 0x2000); // ExHiROM + S-RTC: board not documented
		sram(MapType.HIROM, 0x25, 0x2000); // OBC1 only on LoROM
		assertEquals(null, program.getMemory().getBlock("SRAM"));
	}

	@Test
	public void exHiRomSramAt806000AndMirrors() {
		sram(MapType.EXHIROM, 0x02, 0x2000);
		assertEquals(0x2000, block(0x806000).getSize());
		assertEquals(null, block(0x816000));
		assertFold(0xbf6010, 0x806010);
		assertFold(0x877ff0, 0x807ff0);
		assertFold(0x205010, 0x205010); // below the window
		assertFold(0x306010, 0x306010); // $00-$7F is the other ROM half on ExHiROM, not SRAM
	}

	@Test
	public void exHiRomLargeSramContinuesInNextBank() {
		sram(MapType.EXHIROM, 0x02, 0x4000);
		assertEquals(0x2000, block(0x816000).getSize());
		assertEquals("SRAM_81", block(0x816000).getName());
		assertFold(0x826000, 0x806000);
	}

	@Test
	public void obc1SramAt006000() {
		sram(MapType.LOROM, 0x25, 0x2000);
		MemoryBlock b = block(0x006000);
		assertEquals("SRAM", b.getName());
		assertEquals(0x2000, b.getSize()); // covers the $7FF0-$7FF7 ports too
		assertFold(0x807ff4, 0x007ff4);
		assertFold(0x1f6123, 0x006123);
		assertFold(0xbf7fff, 0x007fff);
		assertFold(0x405000, 0x405000);
		assertFold(0x408000, 0x408000);
	}

	@Test
	public void superFxRamAt700000() {
		sram(MapType.LOROM, 0x15, 0x8000);
		MemoryBlock b = block(0x700000);
		assertEquals("GSU_RAM", b.getName());
		assertEquals(0x8000, b.getSize());
		assertEquals(null, program.getMemory().getBlock("SRAM"));
		assertFold(0xf00010, 0x700010);
		assertFold(0x710010, 0x700010); // 32 KiB repeats through the 64 KiB banks
		assertFold(0x708010, 0x700010);
		assertFold(0x006010, 0x700010); // first 8K mirror in the system area
		assertFold(0xa07ff0, 0x701ff0);
	}

	@Test
	public void superFx128KiBSpansTwoBanks() {
		sram(MapType.LOROM, 0x14, 0x20000);
		assertEquals(0x10000, block(0x700000).getSize());
		assertEquals(0x10000, block(0x710000).getSize());
		assertEquals("GSU_RAM_71", block(0x710000).getName());
		assertFold(0xf10020, 0x710020);
	}

	/** grm-9nxj.86: Yoshi's Island / Doom shape -- $FFD8 = 0, size only in the extended header. */
	@Test
	public void superFxSizedFromExpansionRamWhenFfd8IsZero() {
		sram(MapType.LOROM, 0x15, 0, 0x8000, new MessageLog());
		MemoryBlock b = block(0x700000);
		assertNotNull(b);
		assertEquals("GSU_RAM", b.getName());
		assertEquals(0x8000, b.getSize());
		assertFold(0x006010, 0x700010);
	}

	@Test
	public void superFxPrefersFfd8WhenBothAreSet() {
		sram(MapType.LOROM, 0x14, 0x8000, 0x10000, new MessageLog());
		assertEquals(0x8000, block(0x700000).getSize());
	}

	@Test
	public void superFxWithNoDeclaredSizeIsLogged() {
		MessageLog log = new MessageLog();
		sram(MapType.LOROM, 0x14, 0, 0, log);
		assertEquals(null, block(0x700000));
		assertTrue(log.toString(), log.toString().contains("Super FX Game Pak RAM not created"));
	}

	@Test
	public void expansionRamIgnoredOffSuperFx() {
		MessageLog log = new MessageLog();
		sram(MapType.LOROM, 0x02, 0, 0x8000, log); // plain LoROM: no SRAM declared
		sram(MapType.LOROM, 0x13, 0, 0x8000, log); // MC1 stays unmodelled
		assertEquals(null, block(0x700000));
		assertEquals("", log.toString());
	}

	@Test
	public void superFxMarioChip1IsNotModelled() {
		sram(MapType.LOROM, 0x13, 0x8000);
		assertEquals(null, block(0x700000));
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
	public void declinedCoprocessorsStillGetNoBlock() {
		sram(MapType.HIROM, 0x55, 0x2000); // S-RTC: only its ports are documented
		sram(MapType.HIROM, 0x45, 0x2000); // S-DD1: "SRAM (if any)", no address
		sram(MapType.HIROM, 0xf5, 0x2000); // SPC7110: banks only "probably"
		sram(MapType.LOROM, 0xf3, 0x2000); // Cx4: SRAM "not installed"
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
