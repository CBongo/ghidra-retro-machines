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
package retromachines.banking;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import java.lang.reflect.Field;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

import org.junit.Test;

import ghidra.app.util.importer.MessageLog;
import ghidra.program.database.ProgramBuilder;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.BookmarkType;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.util.classfinder.ClassFileInfo;
import ghidra.util.classfinder.ClassSearcher;
import ghidra.util.task.TaskMonitor;

import retromachines.banking.strategy.MemoryLatchBankSwitchStrategy;
import retromachines.banking.strategy.RegisterWriteBankSwitchStrategy;
import retromachines.descriptor.DescriptorHints;
import retromachines.nes.NesRomLoader;
import retromachines.support.AbstractBundledLanguageTest;

/**
 * {@link InlineArgFarCallAnalyzer} on a SYNTHETIC dbz2-shaped inline-argument far-call thunk
 * (Bandai FCG, 16K window + fixed bank, banks 1-3 as overlays; grm-m95.1). No ROM bytes are copied in.
 *
 * <pre>
 *   c830  JSR thunk / .byte 3 / .word $8001        c836  JSR thunk / .byte 1 / .word $8004
 *   thunk PLA STA $19 PLA STA $1a / read (ret),1..3 into $18 $1b $1c / LDA $18 / JSR mech / JSR jump / RTS
 *   mech  STA $8008 / RTS          jump  JMP ($001b)
 * </pre>
 */
public class InlineArgFarCallAnalyzerTest extends AbstractBundledLanguageTest {

	private static final long THUNK = 0xd000;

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
				bucket.add(new ClassFileInfo("grm-m95.1-test-injected", name, "BankSwitchStrategy",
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

	private void build(boolean bank3SlotIsAJump) throws Exception {
		build(bank3SlotIsAJump, false);
	}

	/**
	 * {@code unreachedRun}: two more stubs continue the run at $C83C and $C842 with no static
	 * caller (never disassembled), and a lone stub sits apart at $C850 (grm-m95.2).
	 */
	private void build(boolean bank3SlotIsAJump, boolean unreachedRun) throws Exception {
		injectStrategies();
		builder = newBuilder("Test", "6502:LE:16:default");
		uninitializedRam(builder, ".ram", "0x0", 0x800);
		builder.createMemory("PRG_LO", "0x8000", 0x4000);
		builder.createMemory("PRG_HI", "0xC000", 0x4000);
		for (int b = 1; b <= 3; b++) {
			builder.createOverlayMemory("PRG_LO_B" + b, "0x8000", 0x4000);
		}
		program = builder.getProgram();
		builder.setBytes(hex(THUNK), "68 85 19 68 85 1a a0 01 b1 19 85 18 c8 b1 19 85 1b c8 b1 19 " +
			"85 1c a5 18 20 30 d0 20 40 d0 60", true);
		builder.setBytes(hex(0xd030), "8d 08 80 60", true);
		builder.setBytes(hex(0xd040), "6c 1b 00", true);
		builder.setBytes(hex(0xc830), "20 00 d0 03 01 80", true);
		builder.setBytes(hex(0xc836), "20 00 d0 01 04 80", true);
		if (unreachedRun) {
			builder.setBytes(hex(0xc83c), "20 00 d0 02 04 80", false);
			builder.setBytes(hex(0xc842), "20 00 d0 01 01 80", false);
			builder.setBytes(hex(0xc850), "20 00 d0 02 01 80", false);
		}
		for (int b = 1; b <= 3; b++) {
			String slot = b == 3 && !bank3SlotIsAJump ? "ea ea ea" : "4c 00 a4";
			builder.setBytes(bankAddr(b, 0x8001).toString(), slot, false);
			builder.setBytes(bankAddr(b, 0x8004).toString(), "4c 00 a4", false);
			builder.setBytes(bankAddr(b, 0xa400).toString(), "60", false);
		}
		inTx(program, "describe import", () -> {
			program.setExecutableFormat(NesRomLoader.NAME);
			program.getOptions(Program.PROGRAM_INFO)
					.setString(DescriptorHints.MAP_PATH_PROPERTY, "machines/nes-bandai-fcg.map");
		});
	}

	private void analyze() throws Exception {
		InlineArgFarCallAnalyzer analyzer = new InlineArgFarCallAnalyzer();
		assertTrue(analyzer.canAnalyze(program));
		inTx(program, "analyze", () -> {
			analyzer.added(program, new AddressSet(builder.addr(hex(0x8000)),
				builder.addr(hex(0xffff))), TaskMonitor.DUMMY, new MessageLog());
		});
	}

	private Set<Address> computedTargets(long stub) {
		Instruction site = program.getListing().getInstructionAt(builder.addr(hex(stub)));
		assertNotNull(site);
		Set<Address> targets = new HashSet<>();
		for (Reference ref : site.getReferencesFrom()) {
			if (RefType.COMPUTED_CALL.equals(ref.getReferenceType())) {
				targets.add(ref.getToAddress());
			}
		}
		return targets;
	}

	private boolean isCode(Address a) {
		return program.getListing().getInstructionAt(a) != null;
	}

	@Test
	public void placesEachStubsTargetInItsDestinationBank() throws Exception {
		build(true);
		analyze();
		assertEquals(Set.of(bankAddr(3, 0x8001)), computedTargets(0xc830));
		assertEquals(Set.of(bankAddr(1, 0x8004)), computedTargets(0xc836));
		assertTrue(isCode(bankAddr(3, 0x8001)));
		assertTrue(isCode(bankAddr(1, 0x8004)));
		assertTrue("bank 2 was never a destination", !isCode(bankAddr(2, 0x8001)));
		assertTrue("the inline bytes are not code", !isCode(builder.addr(hex(0xc833))));
		assertEquals("byte", program.getListing().getDataAt(builder.addr(hex(0xc833)))
				.getDataType().getName());
		assertEquals("word", program.getListing().getDataAt(builder.addr(hex(0xc834)))
				.getDataType().getName());
		String eol = program.getListing().getComment(CommentType.EOL, builder.addr(hex(0xc830)));
		assertNotNull(eol);
		assertTrue(eol, eol.contains("far call -> bank $3"));
	}

	@Test
	public void isIdempotent() throws Exception {
		build(true);
		analyze();
		analyze();
		assertEquals(1, computedTargets(0xc830).size());
	}

	@Test
	public void declinesOnlyTheSiteWhoseTargetIsNotAJumpEntry() throws Exception {
		build(false);
		analyze();
		assertTrue(computedTargets(0xc830).isEmpty());
		assertEquals(Set.of(bankAddr(1, 0x8004)), computedTargets(0xc836));
		assertNotNull(program.getBookmarkManager().getBookmark(builder.addr(hex(0xc830)),
			BookmarkType.NOTE, InlineArgFarCallAnalyzer.BOOKMARK_CATEGORY));
		assertNull(program.getBookmarkManager().getBookmark(builder.addr(hex(0xc836)),
			BookmarkType.NOTE, InlineArgFarCallAnalyzer.BOOKMARK_CATEGORY));
	}

	/** grm-m95.2: an anchored run's unreached members are seeded and resolved; a lone stub is not. */
	@Test
	public void seedsTheUnreachedMembersOfAnAnchoredRun() throws Exception {
		build(true, true);
		assertTrue("precondition: unreached", !isCode(builder.addr(hex(0xc83c))));
		analyze();
		assertEquals(Set.of(bankAddr(2, 0x8004)), computedTargets(0xc83c));
		assertEquals(Set.of(bankAddr(1, 0x8001)), computedTargets(0xc842));
		// The function is only scheduled (AutoAnalysisManager.createFunction), as by
		// FarCallStubRunSeeder; the seed is marked with a NOTE.
		assertNotNull(program.getBookmarkManager().getBookmark(builder.addr(hex(0xc83c)),
			BookmarkType.NOTE, InlineArgFarCallAnalyzer.RUN_CATEGORY));
		assertNull("accepted, so no decline note", program.getBookmarkManager().getBookmark(
			builder.addr(hex(0xc83c)), BookmarkType.NOTE, InlineArgFarCallAnalyzer.BOOKMARK_CATEGORY));
		assertTrue("a stub apart from the run is not seeded", !isCode(builder.addr(hex(0xc850))));
		analyze();
		assertEquals("idempotent", 1, computedTargets(0xc83c).size());
	}
}
