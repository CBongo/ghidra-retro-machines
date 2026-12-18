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

import org.junit.Before;
import org.junit.Test;

import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Program;
import retromachines.snes.SnesRomHeader.MapType;

import retromachines.support.AbstractProgramTest;
import retromachines.descriptor.DescriptorHints;
/**
 * grm-9nxj.64: {@link SnesCanonical} puts data references on the canonical address of the
 * memory they touch: low RAM on $7E, ROM per speed class, SA-1 I-RAM/BW-RAM, SRAM mirrors; IO
 * never; and with the option off keeps the old as-written policy.
 */
public class SnesCanonicalTest extends AbstractProgramTest {

	@Before
	public void setUp() throws Exception {
		builder = newBuilder("Test", "65816:LE:24:retro");
		builder.createMemory("WRAM", "0x7e0000", 0x20000);
		builder.createMemory("LOWRAM_00", "0x000000", 0x2000);
		builder.createMemory("LOWRAM_80", "0x800000", 0x2000);
		builder.createMemory("IO_00", "0x002100", 0x100);
		program = builder.getProgram();
		inTx(program, "format", () -> program.setExecutableFormat(SnesRomLoader.NAME));
	}

	private void mapping(String text) {
		inTx(program, "map", () -> program.getOptions(Program.PROGRAM_INFO)
				.setString(DescriptorHints.SNES_MAPPING_PROPERTY, text));
	}

	private void option(String value) {
		inTx(program, "opt", () -> program.getOptions(Program.PROGRAM_INFO)
				.setString(DescriptorHints.SNES_CANONICAL_REFS_PROPERTY, value));
	}

	private void sa1() {
		mapping("SA-1 (SlowROM)");
		inTx(program, "sa1", () -> program.getOptions(Program.PROGRAM_INFO)
				.setString(DescriptorHints.SNES_CHIPSET_PROPERTY, "0x35 (SA-1)"));
	}

	private void assertResolve(long from, long expect) {
		assertEquals(addr(expect), SnesCanonical.resolve(program, addr(0x9000), addr(from)));
	}

	// ---- RAM -------------------------------------------------------------------------------

	@Test
	public void lowRamInEverySystemBankLandsOnWram() {
		mapping("LoROM (SlowROM)");
		assertResolve(0x000010, 0x7e0010);
		assertResolve(0x800010, 0x7e0010);
		assertResolve(0x050010, 0x7e0010);   // folded to $00 first
		assertResolve(0xa51fff, 0x7e1fff);
		assertResolve(0x7e0010, 0x7e0010);
	}

	@Test
	public void ioIsNeverMoved() {
		mapping("LoROM (SlowROM)");
		assertResolve(0x002140, 0x002140);
		assertResolve(0x052140, 0x002140);   // the old no-block fold, still
	}

	@Test
	public void optionOffKeepsAsWritten() {
		mapping("LoROM (SlowROM)");
		option("No");
		assertResolve(0x000010, 0x000010);
		assertResolve(0x800010, 0x800010);
		assertResolve(0x050010, 0x000010);   // fold only when there is no block
	}

	@Test
	public void nonSnesProgramIsUntouched() {
		inTx(program, "format", () -> program.setExecutableFormat("x"));
		assertResolve(0x000010, 0x000010);
	}

	// ---- ROM -------------------------------------------------------------------------------

	@Test
	public void loRomClassesAreAlreadyCanonical() throws Exception {
		builder.createMemory("ROM_00_8000", "0x008000", 0x8000);
		builder.createMemory("ROM_00_8000_mirror", "0x808000", 0x8000);
		mapping("LoROM (FastROM)");
		assertResolve(0x008123, 0x008123);
		assertResolve(0x808123, 0x808123);
		SnesAddressMap map = new SnesAddressMap(MapType.LOROM, 0x400000);
		assertEquals(0x018000L, SnesCanonical.canonicalRom(map, 0x018000));
		assertEquals(0x818000L, SnesCanonical.canonicalRom(map, 0x818000));
		assertEquals(0xfe8000L, SnesCanonical.canonicalRom(map, 0xfe8000));
	}

	@Test
	public void hiRomFastFoldsOntoHomeAndSlowStaysInSystemBank() throws Exception {
		builder.createMemory("ROM_C0_0000", "0xc00000", 0x10000);
		builder.createMemory("ROM_00_8000_mirror", "0x008000", 0x8000);
		builder.createMemory("ROM_80_8000_mirror", "0x808000", 0x8000);
		mapping("HiROM (SlowROM)");
		assertResolve(0x808123, 0xc08123);
		assertResolve(0xc00123, 0xc00123);
		assertResolve(0x008123, 0x008123);
		assertResolve(0x408123, 0x008123);   // the unmaterialized $40-$7D view of the same byte
		assertResolve(0x400123, 0x400123);   // lower half has no system-bank view
	}

	@Test
	public void hiRomOptionOffKeepsMirrorAsWritten() throws Exception {
		builder.createMemory("ROM_C0_0000", "0xc00000", 0x10000);
		builder.createMemory("ROM_80_8000_mirror", "0x808000", 0x8000);
		mapping("HiROM (SlowROM)");
		option("No");
		assertResolve(0x808123, 0x808123);
	}

	@Test
	public void exHiRomEachChunkHasOneClass() throws Exception {
		builder.createMemory("ROM_C0_0000", "0xc00000", 0x10000);
		builder.createMemory("ROM_40_0000", "0x400000", 0x10000);
		builder.createMemory("ROM_80_8000_mirror", "0x808000", 0x8000);
		builder.createMemory("ROM_00_8000_mirror", "0x008000", 0x8000);
		mapping("ExHiROM (SlowROM)");
		assertResolve(0x808123, 0xc08123);   // first chunk, fast
		assertResolve(0x008123, 0x408123);   // second chunk, slow
		assertResolve(0x408123, 0x408123);
		assertResolve(0xc00000, 0xc00000);
	}

	@Test
	public void sa1ChunksUseWindowHomeOrLinearView() throws Exception {
		sa1();
		builder.createMemory("ROM_00_8000", "0x008000", 0x8000);      // chunk 0 home
		builder.createMemory("ROM_80_8000", "0x808000", 0x8000);      // chunk 2 home
		builder.createMemory("ROM_C0_0000_mirror", "0xc00000", 0x10000);
		builder.createMemory("ROM_E0_0000_mirror", "0xe00000", 0x10000);
		assertResolve(0x008000, 0x008000);
		assertResolve(0xc00000, 0xc00000);   // chunk 0's only fast view
		assertResolve(0xe00000, 0x808000);   // chunk 2: the window is the home
		assertResolve(0x808000, 0x808000);
	}

	@Test
	public void pureRomRulesPerMap() {
		SnesAddressMap hi = new SnesAddressMap(MapType.HIROM, 0x400000);
		assertEquals(0xc18000L, SnesCanonical.canonicalRom(hi, 0x818000));
		assertEquals(0x018000L, SnesCanonical.canonicalRom(hi, 0x418000));
		assertEquals(0x410000L, SnesCanonical.canonicalRom(hi, 0x410000));   // no slow view
		SnesAddressMap ex = new SnesAddressMap(MapType.EXHIROM, 0x600000);
		assertEquals(0x458000L, SnesCanonical.canonicalRom(ex, 0x058000));
		assertEquals(0xc18000L, SnesCanonical.canonicalRom(ex, 0x818000));
		SnesAddressMap sa = new SnesAddressMap(MapType.SA1, 0x400000);
		assertEquals(0x018000L, SnesCanonical.canonicalRom(sa, 0x018000));   // chunk 0 slow home
		assertEquals(0xc08000L, SnesCanonical.canonicalRom(sa, 0xc08000));   // chunk 0 fast
		assertEquals(0x818000L, SnesCanonical.canonicalRom(sa, 0xe08000));
		assertEquals(0x123456L, SnesCanonical.canonicalRom(sa, 0x123456));   // not ROM
	}

	@Test
	public void unmappedCanonicalLeavesAsWritten() {
		mapping("HiROM (SlowROM)");
		assertResolve(0x808123, 0x808123);   // mirrors off: no block anywhere
	}

	// ---- SA-1 and cartridge RAM --------------------------------------------------------------

	@Test
	public void sa1IramAndBwRamFoldToOneAddress() throws Exception {
		sa1();
		builder.createMemory("SA1_IRAM", "0x003000", 0x800);
		builder.createMemory("SA1_IRAM_80", "0x803000", 0x800);
		builder.createMemory("SA1_BWRAM", "0x400000", 0x8000);
		builder.createMemory("SA1_BWRAM_00", "0x006000", 0x2000);
		builder.createMemory("SA1_BWRAM_80", "0x806000", 0x2000);
		assertResolve(0x803010, 0x003010);
		assertResolve(0x053010, 0x003010);   // folded to $00 first
		assertResolve(0x003010, 0x003010);
		assertResolve(0x806100, 0x400100);
		assertResolve(0x006100, 0x400100);
		assertResolve(0x410004, 0x400004);   // mirror of the 32 KiB RAM
		assertResolve(0x400004, 0x400004);
	}

	@Test
	public void sa1OnlyCodeLowRamIsIramAndUpperLowRamStays() throws Exception {
		sa1();
		builder.createMemory("SA1_IRAM", "0x003000", 0x800);
		inTx(program, "only", () -> SnesSa1.setOnlyCode(program,
			new AddressSet(addr(0x9000), addr(0x9fff))));
		assertResolve(0x000010, 0x003010);
		assertResolve(0x000900, 0x000900);   // not S-CPU RAM in SA-1 code, left as written
		assertEquals(addr(0x7e0900),
			SnesCanonical.resolve(program, addr(0x8000), addr(0x000900)));   // S-CPU code
	}

	@Test
	public void sramMirrorFoldsOntoCanonicalBlock() throws Exception {
		mapping("LoROM (SlowROM)");
		builder.createMemory("SRAM", "0x700000", 0x8000);
		assertResolve(0xf00010, 0x700010);
		assertResolve(0x700010, 0x700010);
		option("No");
		assertResolve(0xf00010, 0x700010);   // unchanged policy: an unmapped mirror folds
	}
}
