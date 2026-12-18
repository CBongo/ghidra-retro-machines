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
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import java.util.List;

import org.junit.Before;
import org.junit.Test;

import ghidra.framework.model.DomainObjectChangeRecord;
import ghidra.framework.model.DomainObjectChangedEvent;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.PointerDataType;
import ghidra.program.model.data.WordDataType;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.util.ProgramChangeRecord;
import ghidra.program.util.ProgramEvent;
import ghidra.util.task.TaskMonitor;

import retromachines.support.AbstractProgramTest;
import retromachines.descriptor.DescriptorHints;
/**
 * grm-9nxj.64: {@link SnesMirrors} copies a name and a data type on a canonical address to every
 * byte-mapped view of the same memory, keeps them in step with rename and delete, never touches
 * IO, never overwrites a user's own label, creates no references, and is off with the option.
 */
public class SnesMirrorsTest extends AbstractProgramTest {

	@Before
	public void setUp() throws Exception {
		builder = newBuilder("Test", "65816:LE:24:retro");
		builder.createMemory("WRAM", "0x7e0000", 0x20000);
		MemoryBlock io = builder.createMemory("IO", "0x002100", 0x100);
		builder.createMemory("ROM_C0_0000", "0xc00000", 0x10000);
		program = builder.getProgram();
		inTx(program, "format", () -> {
			program.setExecutableFormat(SnesRomLoader.NAME);
			io.setVolatile(true);
			map("LOWRAM_00", 0x000000, 0x7e0000, 0x2000);
			map("LOWRAM_80", 0x800000, 0x7e0000, 0x2000);
			map("ROM_80_8000_mirror", 0x808000, 0xc08000, 0x8000);
			map("ROM_00_8000_mirror", 0x008000, 0xc08000, 0x8000);
			map("IO_80", 0x802100, 0x002100, 0x100);
		});
	}

	private void map(String name, long at, long from, long size) {
		try {
			MemoryBlock b = program.getMemory().createByteMappedBlock(name, addr(at), addr(from),
				size, false);
			b.setRead(true);
		}
		catch (Exception e) {
			throw new AssertionError(e);
		}
	}

	private Symbol label(long at, String name, SourceType source) {
		Symbol[] out = new Symbol[1];
		inTx(program, "label", () -> {
			try {
				out[0] = program.getSymbolTable().createLabel(addr(at), name, source);
			}
			catch (Exception e) {
				throw new AssertionError(e);
			}
		});
		return out[0];
	}

	private String nameAt(long at) {
		Symbol s = program.getSymbolTable().getPrimarySymbol(addr(at));
		return s == null || s.getSource() == SourceType.DEFAULT ? null : s.getName();
	}

	private void sync(long... at) {
		inTx(program, "sync", () -> {
			Address[] a = new Address[at.length];
			for (int i = 0; i < at.length; i++) {
				a[i] = addr(at[i]);
			}
			SnesMirrors.syncAt(program, List.of(a));
		});
	}

	private void syncAll() {
		inTx(program, "syncAll", () -> {
			try {
				SnesMirrors.syncAll(program, TaskMonitor.DUMMY);
			}
			catch (Exception e) {
				throw new AssertionError(e);
			}
		});
	}

	@Test
	public void labelOnWramReachesBothSystemBanks() {
		label(0x7e0010, "player_x", SourceType.USER_DEFINED);
		syncAll();
		assertEquals("player_x", nameAt(0x000010));
		assertEquals("player_x", nameAt(0x800010));
		assertTrue(SnesMirrors.mirrorSymbols(program).contains(addr(0x000010)));
		assertEquals(SourceType.ANALYSIS,
			program.getSymbolTable().getPrimarySymbol(addr(0x000010)).getSource());
	}

	@Test
	public void labelOnAnAliasReachesTheOtherViews() {
		label(0x000011, "from_dp", SourceType.USER_DEFINED);
		syncAll();
		assertEquals("from_dp", nameAt(0x7e0011));
		assertEquals("from_dp", nameAt(0x800011));
	}

	@Test
	public void renameFollowsAndDeleteRemoves() {
		Symbol s = label(0x7e0010, "player_x", SourceType.USER_DEFINED);
		sync(0x7e0010);
		inTx(program, "rename", () -> {
			try {
				s.setName("pos_x", SourceType.USER_DEFINED);
			}
			catch (Exception e) {
				throw new AssertionError(e);
			}
		});
		sync(0x7e0010);
		assertEquals("pos_x", nameAt(0x000010));
		assertEquals("pos_x", nameAt(0x800010));
		inTx(program, "delete", s::delete);
		sync(0x7e0010);
		assertNull(nameAt(0x000010));
		assertNull(nameAt(0x800010));
		assertFalse(SnesMirrors.mirrorSymbols(program).contains(addr(0x000010)));
	}

	@Test
	public void syncIsIdempotent() {
		label(0x7e0010, "player_x", SourceType.USER_DEFINED);
		syncAll();
		long before = program.getSymbolTable().getNumSymbols();
		syncAll();
		sync(0x000010, 0x7e0010);
		assertEquals(before, program.getSymbolTable().getNumSymbols());
	}

	@Test
	public void usersOwnLabelOnAViewIsKept() {
		label(0x000010, "mine", SourceType.USER_DEFINED);
		label(0x7e0010, "player_x", SourceType.USER_DEFINED);
		syncAll();
		assertEquals("mine", nameAt(0x000010));
		assertEquals(SourceType.USER_DEFINED,
			program.getSymbolTable().getPrimarySymbol(addr(0x000010)).getSource());
		assertFalse(SnesMirrors.mirrorSymbols(program).contains(addr(0x000010)));
	}

	@Test
	public void renamingAMirrorMakesItTheUsers() {
		label(0x7e0010, "player_x", SourceType.USER_DEFINED);
		syncAll();
		Symbol m = program.getSymbolTable().getPrimarySymbol(addr(0x000010));
		inTx(program, "rename mirror", () -> {
			try {
				m.setName("custom", SourceType.USER_DEFINED);
			}
			catch (Exception e) {
				throw new AssertionError(e);
			}
		});
		syncAll();
		assertEquals("custom", nameAt(0x000010));
		assertFalse(SnesMirrors.mirrorSymbols(program).contains(addr(0x000010)));
	}

	@Test
	public void userLabelBeatsAnalysisLabel() {
		label(0x7e0010, "auto_name", SourceType.ANALYSIS);
		label(0x000010, "user_name", SourceType.USER_DEFINED);
		syncAll();
		assertEquals("user_name", nameAt(0x800010));
		assertEquals("auto_name", nameAt(0x7e0010));   // its own label is left alone
	}

	@Test
	public void ioIsNeverMirrored() {
		label(0x002140, "APUIO0", SourceType.IMPORTED);
		syncAll();
		assertNull(nameAt(0x802140));
	}

	@Test
	public void dataTypeIsMirroredAndNoReferencesAreCreated() throws Exception {
		label(0x7e0020, "score", SourceType.USER_DEFINED);
		inTx(program, "data", () -> {
			try {
				program.getListing().createData(addr(0x7e0020), WordDataType.dataType);
			}
			catch (Exception e) {
				throw new AssertionError(e);
			}
		});
		syncAll();
		Data d = program.getListing().getDefinedDataAt(addr(0x000020));
		assertNotNull(d);
		assertEquals(2, d.getLength());
		assertEquals(0, d.getReferencesFrom().length);
		assertEquals(0, program.getReferenceManager().getReferenceCountTo(addr(0x000020)));
		// removing the data removes the mirror data
		inTx(program, "clear", () -> program.getListing().clearCodeUnits(addr(0x7e0020),
			addr(0x7e0021), false));
		sync(0x7e0020);
		assertNull(program.getListing().getDefinedDataAt(addr(0x000020)));
		assertEquals("score", nameAt(0x000020));
	}

	@Test
	public void pointerDataIsNotMirrored() {
		label(0x7e0030, "ptr", SourceType.USER_DEFINED);
		inTx(program, "data", () -> {
			try {
				program.getListing().createData(addr(0x7e0030), PointerDataType.dataType);
			}
			catch (Exception e) {
				throw new AssertionError(e);
			}
		});
		syncAll();
		assertEquals("ptr", nameAt(0x000030));
		assertNull(program.getListing().getDefinedDataAt(addr(0x000030)));
	}

	@Test
	public void romLabelReachesTheMirrors() {
		label(0xc08123, "table", SourceType.USER_DEFINED);
		syncAll();
		assertEquals("table", nameAt(0x808123));
		assertEquals("table", nameAt(0x008123));
	}

	@Test
	public void codeLabelsAreNotMirrored() throws Exception {
		put("0xc08200", "ea");
		builder.disassemble("0xc08200", 1, true);
		label(0xc08200, "entry", SourceType.USER_DEFINED);
		syncAll();
		assertNull(nameAt(0x808200));
	}

	@Test
	public void optionOffDoesNothing() {
		inTx(program, "opt", () -> program.getOptions(Program.PROGRAM_INFO)
				.setString(DescriptorHints.SNES_CANONICAL_REFS_PROPERTY, "No"));
		label(0x7e0010, "player_x", SourceType.USER_DEFINED);
		syncAll();
		assertNull(nameAt(0x000010));
	}

	@Test
	public void changedAddressesPicksSymbolAndCodeEvents() {
		List<DomainObjectChangeRecord> recs = List.of(
			new ProgramChangeRecord(ProgramEvent.SYMBOL_RENAMED, addr(0x7e0010), addr(0x7e0010),
				null, "a", "b"),
			new ProgramChangeRecord(ProgramEvent.CODE_ADDED, addr(0x7e0020), addr(0x7e0021), null,
				null, null),
			new ProgramChangeRecord(ProgramEvent.MEMORY_BLOCK_ADDED, addr(0x7e0030),
				addr(0x7e0031), null, null, null));
		List<Address> at = SnesMirrorPlugin.changedAddresses(new DomainObjectChangedEvent(program,
			recs));
		assertEquals(List.of(addr(0x7e0010), addr(0x7e0020)), at);
	}
}
