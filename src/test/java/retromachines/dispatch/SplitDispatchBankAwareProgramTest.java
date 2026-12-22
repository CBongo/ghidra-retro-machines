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

import java.lang.reflect.Field;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

import org.junit.Before;
import org.junit.Test;

import ghidra.app.util.importer.MessageLog;
import ghidra.program.database.ProgramBuilder;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.Reference;
import ghidra.util.classfinder.ClassFileInfo;
import ghidra.util.classfinder.ClassSearcher;
import ghidra.util.task.TaskMonitor;

import retromachines.support.AbstractBundledLanguageTest;
import retromachines.descriptor.DescriptorHints;
import retromachines.banking.strategy.MemoryLatchBankSwitchStrategy;
import retromachines.nes.NesRomLoader;
import retromachines.banking.strategy.RegisterWriteBankSwitchStrategy;
/**
 * grm-gipk.36: a split dispatch whose handlers sit in a banked window, with a SYNTHETIC
 * reproduction of rygar's {@code c190} shape on the UxROM bus-conflict latch. The bank of entry
 * {@code i} is byte {@code i} of a table read by {@code LDX tbl,Y} (before the index is doubled),
 * and a helper the caller calls ({@code LDA $8100,X / STA $8100,X}) switches to it:
 * <pre>
 *   c000: LDY $12 / LDX $c200,Y / TYA / ASL A / TAY
 *         LDA $c300,Y / STA $00 / LDA $c301,Y / STA $01 / JSR $c040 / JMP ($0000)
 *   c040: LDA $c100,X / STA $c100,X / RTS      ($c100 holds 0,1,2,3)
 * </pre>
 * Every entry points at {@code $9000}; each must be placed in its OWN bank's overlay.
 */
public class SplitDispatchBankAwareProgramTest extends AbstractBundledLanguageTest {

	private ProgramBuilder builder;
	private ProgramDB program;

	@SuppressWarnings("unchecked")
	private static void injectStrategies() throws Exception {
		Field hasSearchedField = ClassSearcher.class.getDeclaredField("hasSearched");
		hasSearchedField.setAccessible(true);
		Field mapField = ClassSearcher.class.getDeclaredField("extensionPointSuffixToInfoMap");
		mapField.setAccessible(true);
		Map<String, Set<ClassFileInfo>> old =
			(Map<String, Set<ClassFileInfo>>) mapField.get(null);
		Set<ClassFileInfo> bucket = new HashSet<>();
		if (old != null && old.get("BankSwitchStrategy") != null) {
			bucket.addAll(old.get("BankSwitchStrategy"));
		}
		for (Class<?> strategy : new Class<?>[] { MemoryLatchBankSwitchStrategy.class,
			RegisterWriteBankSwitchStrategy.class }) {
			String name = strategy.getName();
			if (bucket.stream().noneMatch(c -> c.name().equals(name))) {
				bucket.add(new ClassFileInfo("grm-gipk.36-test-injected", name, "BankSwitchStrategy",
					""));
			}
		}
		Map<String, Set<ClassFileInfo>> map = new HashMap<>();
		if (old != null) {
			map.putAll(old);
		}
		map.put("BankSwitchStrategy", bucket);
		mapField.set(null, map);
		hasSearchedField.set(null, true);
	}

	private Address bankAddr(int bank, long offset) {
		return bank == 0 ? builder.addr(hex(offset))
				: program.getAddressFactory().getAddressSpace("PRG_LO_B" + bank)
						.getAddress(offset);
	}

	/** Builds the program; {@code bankBytes} is the per-entry bank table at {@code $c200}. */
	private void build(String bankBytes, String ldx) throws Exception {
		injectStrategies();
		builder = newBuilder("Test", "6502:LE:16:default");
		uninitializedRam(builder, ".ram", "0x0", 0x800);
		builder.createMemory("PRG_LO", "0x8000", 0x4000); // switched window, home bank 0
		for (int b = 1; b <= 3; b++) {
			builder.createOverlayMemory("PRG_LO_B" + b, "0x8000", 0x4000);
		}
		builder.createMemory("PRG_HI", "0xc000", 0x4000); // fixed bank
		program = builder.getProgram();
		String caller = "a4 12 " + ldx + " 98 0a a8 b9 00 c3 85 00 b9 01 c3 85 01 20 40 c0 6c 00 00";
		builder.setBytes("0xc000", caller, true);
		builder.setBytes("0xc040", "bd 00 c1 9d 00 c1 60", true);
		builder.setBytes("0xc100", "00 01 02 03", false);
		builder.setBytes("0xc200", bankBytes, false);
		// three entries at $9000, then a null slot that ends the table
		builder.setBytes("0xc300", "00 90 00 90 00 90 00 00", false);
		for (int b = 0; b <= 3; b++) {
			builder.setBytes(bankAddr(b, 0x9000).toString(), "60", false);
		}
		inTx(program, "describe import", () -> {
			program.setExecutableFormat(NesRomLoader.NAME);
			program.getOptions(Program.PROGRAM_INFO)
					.setString(DescriptorHints.MAP_PATH_PROPERTY, "machines/nes-uxrom.map");
		});
	}

	private Set<Address> run() throws Exception {
		SplitDispatchTableAnalyzer analyzer = new SplitDispatchTableAnalyzer();
		inTx(program, "analyze", () -> analyzer.added(program,
			new AddressSet(bankAddr(0, 0xc000), bankAddr(0, 0xcfff)), TaskMonitor.DUMMY,
			new MessageLog()));
		Set<Address> targets = new HashSet<>();
		Address jmp = bankAddr(0, 0xc000 + 21);
		assertNotNull(program.getListing().getInstructionAt(jmp));
		for (Reference r : program.getListing().getInstructionAt(jmp).getReferencesFrom()) {
			if (r.getReferenceType().isComputed()) {
				targets.add(r.getToAddress());
			}
		}
		return targets;
	}

	@Before
	public void noop() {
		// each test builds its own program
	}

	@Test
	public void placesEachEntryInItsOwnBanksOverlay() throws Exception {
		build("01 02 03", "be 00 c2");
		assertEquals(Set.of(bankAddr(1, 0x9000), bankAddr(2, 0x9000), bankAddr(3, 0x9000)), run());
	}

	/**
	 * grm-x2mu: the resolved dispatch leaves its bank table where later passes read it: the
	 * jump, the {@code LDX}, the table, the cell the index came from, and the banks of exactly the
	 * accepted slots (the fourth table byte is past the extent and must not be named).
	 */
	@Test
	public void recordsTheBankTableOfAResolvedDispatch() throws Exception {
		build("01 02 03 07", "be 00 c2");
		run();
		var entries = DispatchBankTable.entriesFor(program, bankAddr(0, 0xc200));
		assertEquals(1, entries.size());
		DispatchBankTable.Entry e = entries.get(0);
		assertEquals(bankAddr(0, 0xc000 + 21), e.jump());
		assertEquals(bankAddr(0, 0xc002), e.load());
		assertEquals(Long.valueOf(0x12), e.indexCell());
		assertEquals(3, e.slots());
		assertEquals(java.util.Set.of(1, 2, 3), e.banks());
	}

	@Test
	public void theBankTableRecordIsStableAcrossAReRun() throws Exception {
		build("01 02 03", "be 00 c2");
		run();
		var before = DispatchBankTable.entriesFor(program, bankAddr(0, 0xc200));
		run();
		assertEquals(before, DispatchBankTable.entriesFor(program, bankAddr(0, 0xc200)));
	}

	/** A dispatch whose bank byte is not read per entry resolves nothing and records nothing. */
	@Test
	public void aDeclinedDispatchRecordsNoBankTable() throws Exception {
		build("01 02 03", "ea ea ea");
		run();
		assertEquals(0, DispatchBankTable.entriesFor(program, bankAddr(0, 0xc200)).size());
	}

	/** The bank byte is not read per entry: nothing proves a bank, so every entry is declined. */
	@Test
	public void declinesEveryEntryWhenNoBankIsProven() throws Exception {
		build("01 02 03", "ea ea ea"); // NOPs where the bank byte would be loaded
		assertEquals(Set.of(), run());
	}

	/**
	 * grm-00ma, deadly_towers' trampoline shape: an inline dispatch in the SWITCHED window that
	 * first latches a bank ({@code LDX $c10n / STX $c10n}, a bus-conflict write of {@code n}),
	 * then loads its table from that window:
	 * <pre>
	 *   8000: LDX $c10n / STX $c10n / LDY $12 / LDA $8100,Y / STA $00 / LDA $8101,Y / STA $01 /
	 *         JMP ($0000)
	 * </pre>
	 * With {@code n} another bank, the bytes after the store are that bank's, so the home copy's
	 * table is never read: declined. With {@code n} the home bank, the table is followed.
	 */
	private Set<Address> runSelfSwitchingDispatch(int bank) throws Exception {
		build("01 02 03", "ea ea ea");
		String latch = word(0xc100 + bank);
		builder.setBytes("0x8000", "ae " + latch + " 8e " + latch +
			" a4 12 b9 00 81 85 00 b9 01 81 85 01 6c 00 00", true);
		builder.setBytes("0x8100", "00 90 00 90 00 00", false);
		SplitDispatchTableAnalyzer analyzer = new SplitDispatchTableAnalyzer();
		inTx(program, "analyze", () -> analyzer.added(program,
			new AddressSet(bankAddr(0, 0x8000), bankAddr(0, 0x80ff)), TaskMonitor.DUMMY,
			new MessageLog()));
		Set<Address> targets = new HashSet<>();
		for (Reference r : program.getListing()
				.getInstructionAt(bankAddr(0, 0x8000 + 18))
				.getReferencesFrom()) {
			if (r.getReferenceType().isComputed()) {
				targets.add(r.getToAddress());
			}
		}
		return targets;
	}

	private static String word(long w) {
		return String.format("%02x %02x", w & 0xff, (w >> 8) & 0xff);
	}

	@Test
	public void declinesATableLoadedAfterSwitchingItsOwnWindowAway() throws Exception {
		assertEquals(Set.of(), runSelfSwitchingDispatch(1));
	}

	@Test
	public void followsATableLoadedAfterSwitchingToItsOwnBank() throws Exception {
		Set<Address> targets = runSelfSwitchingDispatch(0);
		assertEquals(Set.of(bankAddr(0, 0x9000)), targets);
	}
}
