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
import static org.junit.Assert.assertTrue;

import java.math.BigInteger;

import org.junit.Before;
import org.junit.Test;

import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.Reference;
import ghidra.util.task.TaskMonitor;

/** grm-9nxj.80: SA-1 entry points from its vector registers, and its I-RAM references. */
public class SnesSa1Test extends AbstractProgramTest {

	@Before
	public void setUp() throws Exception {
		builder = newBuilder("Test", "65816:LE:24:retro");
		builder.createMemory("LOWRAM_00", "0x000000", 0x2000);
		builder.createMemory("SA1_IRAM", "0x003000", 0x800);
		builder.createMemory("ROM_00", "0x008000", 0x8000);
		program = builder.getProgram();
		inTx(program, "sa1", () -> {
			program.setExecutableFormat(SnesRomLoader.NAME);
			program.getOptions(Program.PROGRAM_INFO)
					.setString(DescriptorHints.SNES_CHIPSET_PROPERTY, "0x35 (SA-1)");
			set("ctx_EF", 0);
			set("ctx_MF", 1);
			set("ctx_XF", 0);
			set("DP", 0);
		});
		builder.setBytes("0x9000", "a5 10 20 00 98 60", false);   // LDA $10 / JSR $9800 / RTS
		builder.setBytes("0x9800", "a5 20 60", false); // LDA $20 / RTS
	}

	private void set(String reg, int v) throws Exception {
		program.getProgramContext().setValue(program.getRegister(reg), addr(0x8000),
			addr(0xffff), BigInteger.valueOf(v));
	}

	private void boot(String code) throws Exception {
		put("0x8000", code);
		inTx(program, "entry",
			() -> program.getSymbolTable().addExternalEntryPoint(addr(0x8000)));
		builder.disassemble("0x8000", code.split(" ").length, true);
		seed();
	}

	private void seed() throws Exception {
		inTx(program, "seed", () -> new SnesSa1EntryAnalyzer().added(program,
			new AddressSet(addr(0x8000), addr(0xffff)), TaskMonitor.DUMMY, new MessageLog()));
	}

	private void attribute() throws Exception {
		inTx(program, "attribute", () -> SnesSa1CodeAnalyzer.update(program, TaskMonitor.DUMMY));
	}

	private boolean isSa1Entry(long a) {
		return SnesSa1.entries(program).contains(addr(a));
	}

	private Address dataRef(String at) {
		Reference[] refs = instructionAt(at).getReferencesFrom();
		assertEquals(1, refs.length);
		return refs[0].getToAddress();
	}

	/** Puts the direct-page reference the DP analyzer would have on each LDA dp. */
	private void dpRefs() {
		inTx(program, "refs", () -> {
			W65816OperandReferenceAnalyzer.normalize(instructionAt("0x9000"));
			W65816OperandReferenceAnalyzer.normalize(instructionAt("0x9800"));
		});
	}

	@Test
	public void wideStoreSeedsTheReset() throws Exception {
		boot("a2 00 90 8e 03 22 60");   // LDX #$9000 / STX $2203 / RTS
		assertTrue(isSa1Entry(0x9000));
		assertEquals("SA1_RESET", program.getListing().getFunctionAt(addr(0x9000)).getName());
		// the SA-1 resets into emulation mode
		assertEquals(1, instructionAt("0x9000")
				.getValue(program.getRegister("ctx_EF"), false).intValue());
	}

	@Test
	public void twoByteStoresSeedTheIrqInNativeMode() throws Exception {
		boot("a9 00 8d 07 22 a9 90 8d 08 22 60");
		assertTrue(isSa1Entry(0x9000));
		assertEquals(0, instructionAt("0x9000")
				.getValue(program.getRegister("ctx_EF"), false).intValue());
		assertTrue(DescriptorHints.parseAsyncEntryPoints(program).contains(addr(0x9000)));
	}

	@Test
	public void mainCpuVectorIsNotAnSa1Entry() throws Exception {
		boot("a2 00 90 8e 0c 22 60");   // STX $220C: the S-CPU's NMI
		assertFalse(isSa1Entry(0x9000));
		assertTrue(program.getSymbolTable().isExternalEntryPoint(addr(0x9000)));
	}

	@Test
	public void unknownValueOrRamTargetSeedsNothing() throws Exception {
		boot("a6 10 8e 03 22 a2 00 01 8e 03 22 60");   // LDX $10 / STX ; LDX #$0100 / STX
		assertTrue(SnesSa1.entries(program).isEmpty());
	}

	@Test
	public void plainCartridgeIsNotAnalyzed() throws Exception {
		assertTrue(new SnesSa1EntryAnalyzer().canAnalyze(program));
		inTx(program, "plain", () -> program.getOptions(Program.PROGRAM_INFO)
				.setString(DescriptorHints.SNES_CHIPSET_PROPERTY, "0x00 (ROM)"));
		assertFalse(new SnesSa1EntryAnalyzer().canAnalyze(program));
	}

	@Test
	public void sa1OnlyCodeReferencesIram() throws Exception {
		boot("a2 00 90 8e 03 22 60");
		dpRefs();
		assertEquals(addr(0x10), dataRef("0x9000"));
		attribute();
		assertEquals(addr(0x3010), dataRef("0x9000"));
		assertEquals(addr(0x3020), dataRef("0x9800"));
		dpRefs();   // the analyzers that place references agree
		assertEquals(addr(0x3010), dataRef("0x9000"));
	}

	@Test
	public void codeFoundToBeSharedGoesBackToWorkRam() throws Exception {
		boot("a2 00 90 8e 03 22 60");
		dpRefs();
		attribute();
		put("0xa000", "20 00 98 60");   // unattributed code that calls $9800
		builder.disassemble("0xa000", 4, true);
		attribute();
		assertEquals(addr(0x3010), dataRef("0x9000"));
		assertEquals(addr(0x20), dataRef("0x9800"));
	}
}
