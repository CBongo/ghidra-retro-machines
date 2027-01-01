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
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import java.lang.reflect.Field;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;
import java.util.Set;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import ghidra.app.util.importer.MessageLog;
import ghidra.program.database.ProgramBuilder;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Program;
import ghidra.util.classfinder.ClassFileInfo;
import ghidra.util.classfinder.ClassSearcher;
import ghidra.util.task.TaskMonitor;

import retromachines.banking.strategy.MemoryLatchBankSwitchStrategy;
import retromachines.descriptor.DescriptorHints;
import retromachines.nes.NesRomLoader;
import retromachines.support.AbstractBundledLanguageTest;

/**
 * grm-m36q.11: {@link BytecodeFarCalls} on a small synthetic MMC5 program. The interpreter is at
 * 8000, and its opcodes are 0: step, 1: call a native routine, 2: goto, 3: put a byte in $30, 4:
 * goto if $31 is not 0. The native routine at 9200 puts bank [$30] at A000 and jumps there.
 */
public class BytecodeFarCallsTest extends AbstractBundledLanguageTest {

	private static final String SWITCH = "a5 30 8d 15 51 4c 00 a0";

	private ProgramBuilder builder;
	/** The rest of the memory: address and bytes, alternately. */
	private String[] more = {};
	/** The bank fields that are at home while the interpreter runs, in JSON. */
	private String home;
	/** Which of them to disassemble. */
	private String codeAt;
	private String opcode0 = "e6 08 4c 00 80";
	private String loadWord = "ad 00 04 0a aa bd 00 95 85 32 bd 01 95 85 33 4c 00 80";
	private Object savedMap;
	private boolean savedHasSearched;

	private static Field searcher(String name) throws Exception {
		Field f = ClassSearcher.class.getDeclaredField(name);
		f.setAccessible(true);
		return f;
	}

	/** Makes the one strategy of the board known; put back afterwards, as the JVM is shared. */
	@Before
	public void setUp() throws Exception {
		savedHasSearched = searcher("hasSearched").getBoolean(null);
		savedMap = searcher("extensionPointSuffixToInfoMap").get(null);
		Map<Object, Object> map = new HashMap<>();
		if (savedMap instanceof Map<?, ?> old) {
			map.putAll(old);
		}
		map.put("BankSwitchStrategy", Set.of(new ClassFileInfo("grm-m36q.11-test",
			MemoryLatchBankSwitchStrategy.class.getName(), "BankSwitchStrategy", "")));
		searcher("extensionPointSuffixToInfoMap").set(null, map);
		searcher("hasSearched").set(null, true);
	}

	@After
	public void tearDown() throws Exception {
		searcher("extensionPointSuffixToInfoMap").set(null, savedMap);
		searcher("hasSearched").set(null, savedHasSearched);
	}

	private void create(String nativeRoutine, String stream, String... routine) throws Exception {
		builder = newBuilder("Test", "6502:LE:16:nmos");
		uninitializedRam(builder, ".ram", "0x0", 0x800);
		builder.createMemory("W8000", "0x8000", 0x2000);
		builder.createMemory("WA000", "0xa000", 0x2000);
		builder.createMemory("WC000", "0xc000", 0x4000);
		builder.createOverlayMemory("WA000_B5", "0xa000", 0x2000);
		builder.setBytes("WA000_B5::a000", "a9 01 60", false);
		builder.createOverlayMemory("WA000_B6", "0xa000", 0x2000);
		builder.setBytes("WA000_B6::a000", "a9 02 60", false);
		builder.setBytes("0x8000",
			"a0 00 b1 06 e6 06 d0 02 e6 07 aa bd 00 82 85 00 bd 00 83 85 01 6c 00 00", true);
		builder.setBytes("0x8200", "40 00 20 60 80 d0 f0", false);
		builder.setBytes("0x8300", "84 84 84 84 84 84 84", false);
		builder.setBytes("0x8400", "b1 06 85 10 c8 b1 06 85 11 20 90 84" +
			" 18 a5 06 69 02 85 06 90 02 e6 07 4c 00 80", true);
		builder.setBytes("0x8490", "6c 10 00", true);
		builder.setBytes("0x8420", "b1 06 aa c8 b1 06 86 06 85 07 4c 00 80", true);
		builder.setBytes("0x8440", opcode0, true);
		builder.setBytes("0x8460", "b1 06 85 30 e6 06 d0 02 e6 07 4c 00 80", true);
		builder.setBytes("0x8480", "a5 31 d0 9c 4c c0 84", true);
		builder.setBytes("0x84c0", "18 a5 06 69 02 85 06 90 02 e6 07 4c 00 80", true);
		// 05 LDA $0400 / ASL / TAX / $32 = word[$9500 + X]; 06 JSR 8498, which is JMP ($0032)
		builder.setBytes("0x84d0", loadWord, true);
		builder.setBytes("0x84f0", "20 98 84 4c 00 80", true);
		builder.setBytes("0x8498", "6c 32 00", true);
		builder.setBytes("0x8700", "68 85 06 68 85 07 e6 06 d0 02 e6 07 4c 00 80", true);
		builder.createFunction("0x8700");
		builder.setBytes("0x9000", "20 00 87", true);
		builder.setBytes("0x9003", stream, false);
		builder.setBytes("0x9200", nativeRoutine, true);
		if (routine.length > 0) {
			builder.setBytes(routine[0], routine[1], false);
			builder.disassemble(routine[0], 3);
		}
		if (more.length > 0) {
			builder.createOverlayMemory("WC000_B7", "0xc000", 0x2000);
			builder.createOverlayMemory("WC000_B8", "0xc000", 0x2000);
			// switches the window at C000, and the one at A000, and comes back
			builder.setBytes("0x9210", "a5 30 8d 16 51 60", true);
			builder.setBytes("0x9220", "a5 30 8d 15 51 60", true);
		}
		for (int i = 0; i < more.length; i += 2) {
			builder.setBytes(more[i], more[i + 1], more[i].equals(codeAt));
		}
		Program program = builder.getProgram();
		inTx(program, "describe import", () -> {
			program.setExecutableFormat(NesRomLoader.NAME);
			program.getOptions(Program.PROGRAM_INFO)
					.setString(DescriptorHints.MAP_PATH_PROPERTY, "machines/nes-mmc5.map");
			program.getOptions(Program.PROGRAM_INFO)
					.setString(DescriptorHints.LAYOUT_MODE_PROPERTY, "3");
			if (home != null) {
				program.getOptions(Program.PROGRAM_INFO)
						.setString(DescriptorHints.INTERPRETERS_PROPERTY,
							"{\"interpreters\": [{\"table\": 33280, \"home\": " + home + "}]}");
			}
		});
		inTx(program, "analyze", () -> new BytecodeInterpreterAnalyzer().added(program,
			new AddressSet(program.getMemory()), TaskMonitor.DUMMY, new MessageLog()));
	}

	/**
	 * grm-m36q.29: a sound driver borrows the window at C000 and puts its bank back, so a call
	 * there from bytecode is certain only when the game file says so.
	 */
	@Test
	public void aWindowCanBeAtHomeWhileTheInterpreterRuns() throws Exception {
		for (String fields : new String[] { null, "[\"bank_5116\"]" }) {
			home = fields;
			more = new String[] { "0xc100", "a9 01 60" };
			create("60", "01 00 c1 06");
			assertEquals(fields != null, builder.getProgram()
					.getFunctionManager()
					.getFunctionAt(builder.addr("0xc100")) != null);
		}
	}

	private String comment(String at) {
		return builder.getProgram()
				.getListing()
				.getComment(CommentType.EOL, builder.addr(at));
	}

	private boolean targetIsFunction() {
		Address target = builder.addr("WA000_B5::a000");
		return builder.getProgram().getFunctionManager().getFunctionAt(target) != null;
	}

	/** Romance of the Three Kingdoms II, E034: the bank is pushed a few commands earlier. */
	@Test
	public void theBankComesFromAnEarlierCommand() throws Exception {
		create(SWITCH, "03 85 00 01 00 92 02 02 90");
		assertEquals("call_native_01 9200; native call; switches a bank and calls WA000_B5::a000",
			comment("0x9006"));
		assertTrue(targetIsFunction());
	}

	@Test
	public void aBankNobodyKnowsIsLeftAlone() throws Exception {
		create(SWITCH, "00 00 01 00 92 02 02 90");
		assertEquals("call_native_01 9200; native call", comment("0x9005"));
		assertFalse(targetIsFunction());
	}

	/** Romance of the Three Kingdoms II, bank 1 8053: two branches push a bank each. */
	@Test
	public void eachWayToTheCallHasItsOwnBank() throws Exception {
		create(SWITCH, "03 85 01 00 92 03 86 02 05 90");
		assertEquals("call_native_01 9200; native call; switches a bank and calls " +
			"WA000_B5::a000 or WA000_B6::a000", comment("0x9005"));
	}

	/** Opcode 0 at 8440 now writes through a pointer nobody knows, here before the bank is set. */
	@Test
	public void aCommandThatCannotBeRunIsSkipped() throws Exception {
		opcode0 = "a5 40 91 41 4c 00 80";
		create(SWITCH, "00 03 85 01 00 92 02 02 90");
		assertEquals("call_native_01 9200; native call; switches a bank and calls WA000_B5::a000",
			comment("0x9006"));
	}

	/** The routine jumps away only for some values of a byte the stream has nothing to do with. */
	@Test
	public void aJumpThatDependsOnUnknownMemoryIsLeftAlone() throws Exception {
		create("a5 31 29 01 f0 01 60 " + SWITCH, "03 85 01 00 92 02 02 90");
		assertEquals("call_native_01 9200; native call", comment("0x9005"));
	}

	/** A routine in bank 5 calls C000. The banks of both windows are set before it is called. */
	private static final String[] CALLS_C000 = {
		"WA000_B5::a000", "20 00 87 01 00 c0 02 03 a0",
		"WC000_B7::c000", "20 00 87 00 02 03 c0",
		"WC000_B8::c000", "a9 01 60" };

	/** Two callers of 9300, whose stream calls the bank that they have put in $30. */
	private static final String TWO_CALLERS = "03 85 01 00 93 03 86 01 00 93 02 0d 90";

	/** Romance of the Three Kingdoms II, bank 24 8003: the bank is an argument of the routine. */
	@Test
	public void theCallersOfTheRoutineKnowTheBank() throws Exception {
		create(SWITCH, TWO_CALLERS, "0x9300", "20 00 87 01 00 92 02 06 93");
		assertEquals("call_native_01 9200; native call; switches a bank and calls " +
			"WA000_B5::a000 or WA000_B6::a000", comment("0x9303"));
	}

	/** Bank 15 80B5: a branch before the call, and two that put in what it needs before that. */
	@Test
	public void aBranchOnTheWayToTheCall() throws Exception {
		create(SWITCH, "04 0b 90 03 85 04 0d 90 03 86 01 00 92 02 10 90");
		assertEquals("call_native_01 9200; native call; switches a bank and calls " +
			"WA000_B5::a000 or WA000_B6::a000", comment("0x900d"));
	}

	/** Romance of the Three Kingdoms II, bank 2 A000: 96E5 is in the bank of the caller. */
	@Test
	public void theCallersKnowTheBankOfTheOtherWindow() throws Exception {
		more = CALLS_C000;
		create(SWITCH, "03 87 01 10 92 03 85 01 00 92 02 0a 90");
		assertEquals("call_native_01 WC000_B7::c000; native call, in the bank its callers have " +
			"there", comment("WA000_B5::a003"));
		assertNotNull(builder.getProgram()
				.getFunctionManager()
				.getFunctionAt(builder.addr("WC000_B7::c000")));
	}

	@Test
	public void callersWithDifferentBanksSettleNothing() throws Exception {
		more = CALLS_C000;
		create(SWITCH, "03 87 01 10 92 03 85 01 00 92" +
			" 03 88 01 10 92 03 85 01 00 92 02 14 90");
		assertEquals("call_native_01 c000; native call", comment("WA000_B5::a003"));
	}

	/** The routine at A000 of bank 5 is also called by machine code, whose banks nobody knows. */
	@Test
	public void anUnknownCallerIsSaidWhenTheRoutineLooksRight() throws Exception {
		more = Arrays.copyOf(CALLS_C000, CALLS_C000.length + 2);
		more[CALLS_C000.length] = "WA000_B5::a100";
		more[CALLS_C000.length + 1] = "20 00 a0 60";
		codeAt = "WA000_B5::a100";
		create(SWITCH, "03 87 01 10 92 03 85 01 00 92 02 0a 90");
		assertEquals("call_native_01 WC000_B7::c000; native call, in the bank its known callers " +
			"have there", comment("WA000_B5::a003"));
	}

	@Test
	public void anUnknownCallerCountsWhenTheRoutineIsOrdinaryCode() throws Exception {
		more = Arrays.copyOf(CALLS_C000, CALLS_C000.length + 2);
		more[CALLS_C000.length] = "WA000_B5::a100";
		more[CALLS_C000.length + 1] = "20 00 a0 60";
		codeAt = "WA000_B5::a100";
		create(SWITCH, "03 88 01 10 92 03 85 01 00 92 02 0a 90");
		assertEquals("call_native_01 c000; native call", comment("WA000_B5::a003"));
	}

	/** Romance of the Three Kingdoms II, bank 15 9FFE: the stream goes on in bank 16. */
	@Test
	public void aStreamGoesOnInTheBankThatItHasSwitchedIn() throws Exception {
		more = new String[] { "WA000_B5::a010", "00 02 10 a0" };
		create(SWITCH, "03 85 01 20 92 02 10 a0");
		assertEquals("goto_02 WA000_B5::a010", comment("0x9008"));
		assertEquals("add_00; $08 += 1", comment("WA000_B5::a010"));
	}

	@Test
	public void aStreamStopsWhereTheBankIsNotKnown() throws Exception {
		more = new String[] { "WA000_B5::a010", "00 02 10 a0" };
		create(SWITCH, "02 10 a0");
		assertEquals("goto_02 a010; goes on in another window, bank not known",
			comment("0x9003"));
		assertNull(comment("0xa010"));
	}

	/** Romance of the Three Kingdoms II, bank 10 A716: the index is in memory nobody knows. */
	@Test
	public void aComputedAddressComesFromATableOfRoutines() throws Exception {
		more = new String[] { "0x9500", "00 96 10 96 34 12", "0x9600", "20 00 87 00 02 04 96",
			"0x9610", "20 00 87 00 02 14 96" };
		create(SWITCH, "05 06 02 05 90");
		assertEquals("call_native_06; calls 9600 or 9610, from the table at 9500",
			comment("0x9004"));
		assertEquals("goto_02 9005; end", comment("0x9005"));
		assertEquals("add_00; $08 += 1", comment("0x9613"));
		assertNotNull(builder.getProgram()
				.getFunctionManager()
				.getFunctionAt(builder.addr("0x9610")));
	}

	/**
	 * Romance of the Three Kingdoms II, bank 6 A770 (grm-m36q.19): the table has rows of three
	 * words, and the MMC5 multiplies the row's number by the size of one.
	 */
	@Test
	public void aTableWithRowsNeedsTheMultiplier() throws Exception {
		// $5205 = $0400 / $5206 = 6 / $32 = $5205 / A = $0402 * 2 + $32 / X = A /
		// $32 = word[$9500 + X]
		String load = "ad 00 04 8d 05 52 a9 06 8d 06 52 ad 05 52 85 32 ad 02 04 0a 18 65 32 aa " +
			"bd 00 95 85 32 bd 01 95 85 33 4c 00 80";
		more = new String[] { "0x9500", "00 96 10 96 20 96 30 96 34 12",
			"0x9600", "20 00 87 00 02 04 96", "0x9610", "20 00 87 00 02 14 96",
			"0x9620", "20 00 87 00 02 24 96", "0x9630", "20 00 87 00 02 34 96",
			"0x8520", load };
		codeAt = "0x8520";
		loadWord = "4c 20 85";
		create(SWITCH, "05 06 02 05 90");
		assertEquals("call_native_06; calls 9600 or 9610 or 9620 or 9630, from the table at 9500",
			comment("0x9004"));
	}

	/** The first word leads to a routine, the second does not: that is no table. */
	@Test
	public void oneRoutineIsNoTable() throws Exception {
		more = new String[] { "0x9500", "00 96 10 96", "0x9600", "20 00 87 00 02 04 96" };
		create(SWITCH, "05 06 02 05 90");
		assertEquals("call_native_06", comment("0x9004"));
		assertEquals("goto_02 9005; end", comment("0x9005"));
	}

	/** Switching without going there is an ordinary bank switch. */
	@Test
	public void aRoutineThatOnlySwitchesIsNoFarCall() throws Exception {
		create("a5 30 8d 15 51 60", "03 85 01 00 92 02 02 90");
		assertEquals("call_native_01 9200; native call", comment("0x9005"));
		assertNull(builder.getProgram().getListing().getInstructionAt(
			builder.addr("WA000_B5::a000")));
	}
}
