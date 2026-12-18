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

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import org.junit.Before;
import org.junit.Test;

import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.RefType;

import retromachines.support.AbstractProgramTest;
import retromachines.descriptor.DescriptorHints;
/**
 * {@link SnesBusPlausibility#isOpenBus} with and without an enhancement chip recorded on the
 * program (grm-9nxj.67): the chip's own ranges of the {@code $2200-$3FFF} hole are not open bus.
 */
public class SnesBusPlausibilityTest extends AbstractProgramTest {

	@Before
	public void setUp() throws Exception {
		builder = newBuilder("Test", "65816:LE:24:retro");
		builder.createMemory("ROM", "0x008000", 0x8000);
		program = builder.getProgram();
		inTx(program, "format", () -> program.setExecutableFormat(SnesRomLoader.NAME));
	}

	private void chipset(int chipset) {
		inTx(program, "chipset", () -> program.getOptions(Program.PROGRAM_INFO)
				.setString(DescriptorHints.SNES_CHIPSET_PROPERTY,
					SnesRomHeader.chipsetText(chipset)));
	}

	private boolean open(int offset) {
		return SnesBusPlausibility.isOpenBus(program, 0x81, offset);
	}

	/** grm-1.10.15: another 65816 machine (an Apple IIgs) has no SNES bus. */
	@Test
	public void aNonSnesProgramHasNoOpenBusAndNoRegisterMap() {
		inTx(program, "format", () -> program.setExecutableFormat("Apple II Program"));
		assertFalse(open(0x2200));
		assertNull(SnesBusPlausibility.dpImplausibility(program, 0x2200, 0x10, RefType.READ, false));
		assertNull(SnesBusPlausibility.dpImplausibility(program, 0x2100, 0x00, RefType.READ, false));
	}

	@Test
	public void aPlainCartridgeHasTheWholeHole() {
		assertTrue(open(0x2200));   // no property at all
		chipset(0x02);
		assertTrue(open(0x2200));
		assertTrue(open(0x3000));
	}

	@Test
	public void sa1DecodesItsRegistersAndIram() {
		chipset(0x35);
		assertFalse(open(0x2200));
		assertFalse(open(0x23FF));
		assertTrue(open(0x2400));
		assertFalse(open(0x3000));
		assertFalse(open(0x37FF));
		assertTrue(open(0x3800));
	}

	@Test
	public void superFxDecodesItsRegisters() {
		chipset(0x15);
		assertTrue(open(0x2200));
		assertFalse(open(0x3000));
		assertTrue(open(0x3500));
	}
}
