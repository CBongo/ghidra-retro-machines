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
package retromachines.dispatch;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;

import java.lang.reflect.Field;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Program;
import ghidra.util.classfinder.ClassFileInfo;
import ghidra.util.classfinder.ClassSearcher;

import retromachines.support.AbstractProgramTest;
import retromachines.banking.BankContext;
import retromachines.banking.BankState;
import retromachines.descriptor.DescriptorHints;
import retromachines.nes.NesRomLoader;
import retromachines.banking.strategy.SelectDataBankSwitchStrategy;
/**
 * grm-gipk.45 on a SYNTHETIC MMC3 image: {@link BankContext#stateAfterHelper} on Astyanax's
 * helper shape ({@code e3e7}: R6 = [$08], R7 = [$08] + 1 through two select/data pairs), and
 * {@link BankedRecordDispatch#match} on the dispatch shape around it. No ROM bytes are copied in.
 *
 * <pre>
 *   e040  LDA $f2 / TAX / LDA $e098,X / STA $18 / LDA $e099,X / STA $19 / LDA $e097,X / STA $08
 *         JSR $e200 / JMP ($0018)
 *   e200  LDY $08 / LDA #6 / STA $8000 / STY $8001 / INY / LDA #7 / STA $8000 / STY $8001 / RTS
 * </pre>
 */
public class BankedRecordDispatchTest extends AbstractProgramTest {

	private static final int R6_SHIFT = 4;
	private static final int R7_SHIFT = 10;
	private static final int BANK_MASK = 0x3F;

	private static final String DISPATCH = "a5 f2 aa bd 98 e0 85 18 bd 99 e0 85 19 bd 97 e0 85 08 "
		+ "20 00 e2 6c 18 00";
	private static final String HELPER = "a4 08 a9 06 8d 00 80 8c 01 80 c8 a9 07 8d 00 80 8c 01 80 60";

	/** ClassSearcher's global state before {@link #injectStrategies}, put back in tearDown. */
	private Object savedMap;
	private boolean savedHasSearched;

	/**
	 * Seeds ClassSearcher's BankSwitchStrategy bucket with select-data. ClassSearcher is JVM-global
	 * and gradle runs several test classes per fork, so the previous state is saved here and
	 * restored in {@link #tearDown}: leaving {@code hasSearched=true} behind made
	 * BoardBankAnalyzerCacheProgramTest (which injects only when no search has happened) skip its own
	 * register-write injection and fail 3 tests when it ran after this class in the same fork.
	 */
	@SuppressWarnings("unchecked")
	private void injectStrategies() throws Exception {
		Field hasSearchedField = ClassSearcher.class.getDeclaredField("hasSearched");
		hasSearchedField.setAccessible(true);
		Field mapField = ClassSearcher.class.getDeclaredField("extensionPointSuffixToInfoMap");
		mapField.setAccessible(true);
		savedHasSearched = hasSearchedField.getBoolean(null);
		savedMap = mapField.get(null);
		Map<String, Set<ClassFileInfo>> old =
			(Map<String, Set<ClassFileInfo>>) savedMap;
		Set<ClassFileInfo> bucket = new HashSet<>();
		if (old != null && old.get("BankSwitchStrategy") != null) {
			bucket.addAll(old.get("BankSwitchStrategy"));
		}
		String name = SelectDataBankSwitchStrategy.class.getName();
		if (bucket.stream().noneMatch(c -> c.name().equals(name))) {
			bucket.add(new ClassFileInfo("grm-gipk.45-test-injected", name, "BankSwitchStrategy",
				""));
		}
		Map<String, Set<ClassFileInfo>> map = new HashMap<>();
		if (old != null) {
			map.putAll(old);
		}
		map.put("BankSwitchStrategy", bucket);
		mapField.set(null, map);
		hasSearchedField.set(null, true);
	}

	@After
	public void tearDown() throws Exception {
		Field hasSearchedField = ClassSearcher.class.getDeclaredField("hasSearched");
		hasSearchedField.setAccessible(true);
		Field mapField = ClassSearcher.class.getDeclaredField("extensionPointSuffixToInfoMap");
		mapField.setAccessible(true);
		mapField.set(null, savedMap);
		hasSearchedField.set(null, savedHasSearched);
	}

	@Before
	public void setUp() throws Exception {
		injectStrategies();
		builder = newBuilder("Test", "6502:LE:16:default");
		uninitializedRam(builder, ".ram", "0x0", 0x800);
		builder.createMemory("PRG", "0x8000", 0x8000);
		program = builder.getProgram();
		inTx(program, "describe import", () -> {
			program.setExecutableFormat(NesRomLoader.NAME);
			program.getOptions(Program.PROGRAM_INFO).setString(DescriptorHints.MAP_PATH_PROPERTY,
				"machines/nes-mmc3.map");
		});
	}

	private BankContext context() {
		BankContext ctx = BankContext.forProgram(program);
		assertNotNull("not recognised as a banked-board import", ctx);
		return ctx;
	}

	private BankState helperResult(int bank) throws Exception {
		if (program.getListing().getInstructionAt(addr(0xe200)) == null) {
			put(0xe200, HELPER);
		}
		return context().stateAfterHelper(addr(0xe200), new BankState(0, 0),
			Map.of(0x08L, bank));
	}

	@Test
	public void theHelperCommitsTheCellsBankToR6AndTheNextToR7() throws Exception {
		for (int bank : new int[] { 0, 2, 4 }) {
			BankState s = helperResult(bank);
			assertNotNull(s);
			assertEquals(BANK_MASK << R6_SHIFT, s.knownMask() & (BANK_MASK << R6_SHIFT));
			assertEquals(BANK_MASK << R7_SHIFT, s.knownMask() & (BANK_MASK << R7_SHIFT));
			assertEquals(bank, (s.bits() >>> R6_SHIFT) & BANK_MASK);
			assertEquals(bank + 1, (s.bits() >>> R7_SHIFT) & BANK_MASK);
		}
	}

	@Test
	public void aHelperWithABranchIsNotStraightLine() throws Exception {
		// LDY $08 / LDA #6 / STA $8000 / STY $8001 / BEQ +6 / INY / LDA #7 / STA $8000 / STY $8001 / RTS
		put(0xe200, "a4 08 a9 06 8d 00 80 8c 01 80 f0 0a c8 a9 07 8d 00 80 8c 01 80 60");
		assertNull(context().stateAfterHelper(addr(0xe200), new BankState(0, 0),
			Map.of(0x08L, 2)));
	}

	@Test
	public void anUnseededCellLeavesTheBitsItOwnsUnknown() throws Exception {
		put(0xe200, HELPER);
		BankState s = context().stateAfterHelper(addr(0xe200), new BankState(0, 0), Map.of());
		assertNotNull(s);
		assertEquals(0, s.knownMask() & (BANK_MASK << R6_SHIFT));
		assertEquals(0, s.knownMask() & (BANK_MASK << R7_SHIFT));
	}

	@Test
	public void matchesTheAstyanaxShape() throws Exception {
		put(0xe040, DISPATCH);
		BankedRecordDispatch.Shape shape =
			BankedRecordDispatch.match(program, instructionAt(addr(0xe040 + 21)));
		assertNotNull(shape);
		assertEquals(addr(0xe097), shape.table());
		assertEquals(0x08L, shape.cell());
		assertEquals(addr(0xe200), shape.helper());
		assertEquals(0, shape.bankOff());
		assertEquals(1, shape.loOff());
		assertEquals(2, shape.hiOff());
	}

	@Test
	public void rejectsAShapeWhoseIndexRegisterChangesBetweenTheLoads() throws Exception {
		// INX between the lo and hi loads
		put(0xe040, "a5 f2 aa bd 98 e0 85 18 e8 bd 99 e0 85 19 bd 97 e0 85 08 20 00 e2 6c 18 00");
		Address jmp = addr(0xe040 + 22);
		assertNull(BankedRecordDispatch.match(program, instructionAt(jmp)));
	}

	@Test
	public void rejectsAShapeWhoseThreeLoadsAreNotAStrideThreeRecord() throws Exception {
		put(0xe040, "a5 f2 aa bd 98 e0 85 18 bd 9a e0 85 19 bd 97 e0 85 08 20 00 e2 6c 18 00");
		assertNull(BankedRecordDispatch.match(program, instructionAt(addr(0xe040 + 21))));
	}
}
