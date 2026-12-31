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
package retromachines.dataflow;

import static org.junit.Assert.*;

import java.util.ArrayList;
import java.util.List;
import java.util.stream.Collectors;

import org.junit.Before;
import org.junit.Test;

import ghidra.app.util.importer.MessageLog;
import ghidra.program.database.ProgramBuilder;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.util.task.TaskMonitor;

import retromachines.flow.HardwareShadowAnalyzer;
import retromachines.nes.NesRomLoader;
import retromachines.support.AbstractBundledLanguageTest;

/** Shadows of hardware registers (bead grm-nnrx). */
public class HardwareShadowsTest extends AbstractBundledLanguageTest {

	private ProgramBuilder builder;
	private Program program;
	private int next = 0x8000;

	@Before
	public void setUp() throws Exception {
		builder = newBuilder("shadows", "6502:LE:16:nmos");
		uninitializedRam(builder, "RAM", "0x0", 0x800);
		builder.createMemory("PPU", "0x2000", 8);
		builder.createMemory("APU", "0x4000", 0x20);
		builder.createMemory("PRG", "0x8000", 0x1000);
		program = builder.getProgram();
		inTx(program, "test", () -> {
			program.setExecutableFormat(NesRomLoader.NAME);
			program.getMemory().getBlock(at(0x2000)).setVolatile(true);
			program.getMemory().getBlock(at(0x4000)).setVolatile(true);
			label(0x2000, "PPUCTRL", SourceType.IMPORTED);
			label(0x2001, "PPUMASK", SourceType.IMPORTED);
			label(0x2005, "PPUSCROLL", SourceType.IMPORTED);
			label(0x4014, "OAMDMA", SourceType.IMPORTED);
		});
	}

	private Address at(int offset) {
		return program.getAddressFactory().getDefaultAddressSpace().getAddress(offset);
	}

	private void label(int offset, String name, SourceType source) throws Exception {
		program.getSymbolTable().createLabel(at(offset), name, source);
	}

	/** Puts a routine after the last one. */
	private void code(String bytes) throws Exception {
		int length = bytes.split(" ").length;
		builder.setBytes("0x" + Integer.toHexString(next), bytes);
		builder.disassemble("0x" + Integer.toHexString(next), length);
		next += length;
	}

	private String found() throws Exception {
		List<String> refused = new ArrayList<>();
		return HardwareShadows.find(program, refused, TaskMonitor.DUMMY)
				.stream()
				.map(s -> s.name() + " " + s.at())
				.sorted()
				.collect(Collectors.joining(", "));
	}

	private void analyze() throws Exception {
		inTx(program, "test", () -> {
			new HardwareShadowAnalyzer().added(program, new AddressSet(program.getMemory()),
				TaskMonitor.DUMMY, new MessageLog());
		});
	}

	@Test
	public void aCellThatIsLoadedOrSavedWithTheRegisterIsItsShadow() throws Exception {
		code("a9 00 8d 00 20 60"); // reset: LDA #0, STA PPUCTRL
		code("a5 ff 09 80 8d 00 20 85 ff 60"); // set a bit in both
		code("a5 ff 8d 00 20 60");
		assertEquals("PPUCTRL_shadow 00ff", found());
	}

	@Test
	public void theTwoScrollWritesHaveACellEach() throws Exception {
		code("a5 fd 8d 05 20 a5 fc 8d 05 20 60");
		assertEquals("PPUSCROLL_x_shadow 00fd, PPUSCROLL_y_shadow 00fc", found());
	}

	@Test
	public void theSpritePageIsInTheCode() throws Exception {
		code("a9 02 8d 14 40 60");
		assertEquals("OAM_shadow 0200", found());
	}

	@Test
	public void aScratchCellIsNot() throws Exception {
		code("a5 10 8d 00 20 60");
		code("a5 10 8d 01 20 60");
		assertEquals("one cell for two registers", "", found());
	}

	@Test
	public void aPointerIsNot() throws Exception {
		code("a5 10 8d 00 20 60");
		code("a5 10 8d 00 20 b1 10 60");
		assertEquals("", found());
	}

	@Test
	public void aConstantBetweenBreaksTheTie() throws Exception {
		code("85 10 a9 80 8d 00 20 60"); // STA $10, LDA #$80, STA PPUCTRL
		code("85 10 a9 80 8d 00 20 60");
		assertEquals("", found());
	}

	@Test
	public void labelsFollowWhatIsKnownAndLeaveTheUsersAlone() throws Exception {
		code("a5 fd 8d 05 20 a5 fc 8d 05 20 60");
		inTx(program, "test", () -> {
			label(0xfc, "camera_y", SourceType.USER_DEFINED);
			label(0x20, "PPUMASK_shadow", SourceType.ANALYSIS); // no longer so
		});
		analyze();
		analyze();
		assertEquals("PPUSCROLL_x_shadow", name(0xfd));
		assertEquals("camera_y", name(0xfc));
		assertEquals(1, program.getSymbolTable().getSymbols(at(0xfc)).length);
		assertNull(name(0x20));
	}

	private String name(int offset) {
		Symbol s = program.getSymbolTable().getPrimarySymbol(at(offset));
		return s == null || s.isDynamic() ? null : s.getName();
	}
}
