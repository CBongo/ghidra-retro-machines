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

	// ---- the zero-page-parameter shape (bead grm-m95.3) ----------------------------------------

	/**
	 * dbz_datach-shaped: callers {@code LDA #off / STA $58 / LDA #bank / STA $59 / JSR $D100}; the
	 * thunk {@code JSR mech / LDY $58 / LDA $8001,Y / STA $5A / LDA $8002,Y / STA $5B / JSR jump / RTS}
	 * ({@code mech: LDA $59 / STA $8008 / RTS}, {@code jump: JMP ($005A)}). Each bank's table holds
	 * plain code pointers: offset 2 is $8100 in bank 2 (code) and $8200 in bank 3 (zeros, no code).
	 *
	 * <pre>
	 *   c830  bank 2 offset 2: placed          c850  bank from RAM: declined (unknown)
	 *   c870  bank 3 offset 2: declined (not code)
	 *   c890  bank 2, label on the STA $59 (a jump into it): declined, not seeded across the label
	 * </pre>
	 */
	private void buildZp() throws Exception {
		injectStrategies();
		builder = newBuilder("Test", "6502:LE:16:default");
		uninitializedRam(builder, ".ram", "0x0", 0x800);
		builder.createMemory("PRG_LO", "0x8000", 0x4000);
		builder.createMemory("PRG_HI", "0xC000", 0x4000);
		for (int b = 1; b <= 3; b++) {
			builder.createOverlayMemory("PRG_LO_B" + b, "0x8000", 0x4000);
		}
		program = builder.getProgram();
		builder.setBytes(hex(0xd100), "20 30 d1 a4 58 b9 01 80 85 5a b9 02 80 85 5b 20 40 d1 60", true);
		builder.setBytes(hex(0xd130), "a5 59 8d 08 80 60", true);
		builder.setBytes(hex(0xd140), "6c 5a 00", true);
		builder.setBytes(hex(0xc830), "a9 02 85 58 a9 02 85 59 20 00 d1 60", true);
		builder.setBytes(hex(0xc850), "a9 02 85 58 ad 00 02 85 59 20 00 d1 60", true);
		builder.setBytes(hex(0xc870), "a9 02 85 58 a9 03 85 59 20 00 d1 60", true);
		builder.setBytes(hex(0xc890), "a9 02 85 58 a9 02 85 59 20 00 d1 60", true);
		builder.setBytes(hex(0xc8b0), "4c 96 c8", true); // a jump into the STA $59 at c896
		builder.setBytes(hex(0xc8d0), "a9 04 85 58 a9 02 85 59 20 00 d1 60", true); // -> $800d: RTS
		builder.setBytes(hex(0xc8f0), "a9 06 85 58 a9 02 85 59 20 00 d1 60", true); // -> $800e
		for (int b = 2; b <= 3; b++) {
			builder.setBytes(bankAddr(b, 0x8003).toString(), b == 2 ? "00 81" : "00 82", false);
		}
		builder.setBytes(bankAddr(2, 0x8100).toString(), "a9 01 85 10 a5 10 60", false);
		builder.setBytes(bankAddr(2, 0x8005).toString(), "0d 80 0e 80", false);
		// a lone RTS, and LDA $97 / JSR $C9F0 followed by an undocumented inline byte
		builder.setBytes(bankAddr(2, 0x800d).toString(), "60 a5 97 20 f0 c9 13", false);
		inTx(program, "describe import", () -> {
			program.setExecutableFormat(NesRomLoader.NAME);
			program.getOptions(Program.PROGRAM_INFO)
					.setString(DescriptorHints.MAP_PATH_PROPERTY, "machines/nes-bandai-fcg.map");
		});
	}

	private boolean declinedZp(long jsrSite) {
		return program.getBookmarkManager().getBookmark(builder.addr(hex(jsrSite)), BookmarkType.NOTE,
			InlineArgFarCallAnalyzer.ZP_CATEGORY) != null;
	}

	@Test
	public void placesAZeroPageParameterFarCallFromItsPreamble() throws Exception {
		buildZp();
		analyze();
		assertEquals(Set.of(bankAddr(2, 0x8100)), computedTargets(0xc838));
		assertTrue(isCode(bankAddr(2, 0x8100)));
		String eol = program.getListing().getComment(CommentType.EOL, builder.addr(hex(0xc838)));
		assertNotNull(eol);
		assertTrue(eol, eol.contains("far call -> bank $2"));
		assertTrue("no decline note at the placed site", !declinedZp(0xc838));
		assertTrue("the JSR still falls through to the RTS", isCode(builder.addr(hex(0xc83b))));
		assertNull("no inline bytes are laid", program.getListing().getDataAt(builder.addr(hex(0xc83b))));
	}

	@Test
	public void declinesAZeroPageSiteWhoseBankCallerLeavesUnknown() throws Exception {
		buildZp();
		analyze();
		assertTrue(computedTargets(0xc859).isEmpty());
		assertTrue(declinedZp(0xc859));
		String note = program.getBookmarkManager()
				.getBookmark(builder.addr(hex(0xc859)), BookmarkType.NOTE,
					InlineArgFarCallAnalyzer.ZP_CATEGORY)
				.getComment();
		assertTrue(note, note.contains("not known"));
	}

	@Test
	public void declinesAZeroPageTargetThatDoesNotDecodeAsCode() throws Exception {
		buildZp();
		analyze();
		assertTrue(computedTargets(0xc878).isEmpty());
		assertTrue(declinedZp(0xc878));
		assertTrue(!isCode(bankAddr(3, 0x8200)));
	}

	@Test
	public void aLabelBetweenTheStoresAndTheJsrIsNotSeededAcross() throws Exception {
		buildZp();
		inTx(program, "xref into the STA $59", () -> program.getReferenceManager().addMemoryReference(
			builder.addr(hex(0xc8b0)), builder.addr(hex(0xc896)), RefType.UNCONDITIONAL_JUMP,
			ghidra.program.model.symbol.SourceType.ANALYSIS, 0));
		Instruction jsr = program.getListing().getInstructionAt(builder.addr(hex(0xc898)));
		assertEquals(builder.addr(hex(0xc896)),
			InlineArgFarCallAnalyzer.preambleStart(program, jsr).getMinAddress());
		analyze();
		assertTrue(computedTargets(0xc898).isEmpty());
		assertTrue(declinedZp(0xc898));
		assertEquals("the unlabelled twin at c830 is still placed", Set.of(bankAddr(2, 0x8100)),
			computedTargets(0xc838));
	}

	@Test
	public void theZeroPageShapeIsIdempotent() throws Exception {
		buildZp();
		analyze();
		analyze();
		assertEquals(1, computedTargets(0xc838).size());
	}

	/** A target that is a lone RTS, or a JSR followed by inline data, is real code (grm-m95.3). */
	@Test
	public void placesATargetThatIsAnRtsOrAJsrFollowedByInlineData() throws Exception {
		buildZp();
		analyze();
		assertEquals(Set.of(bankAddr(2, 0x800d)), computedTargets(0xc8d8));
		assertEquals(Set.of(bankAddr(2, 0x800e)), computedTargets(0xc8f8));
		assertTrue(!declinedZp(0xc8d8) && !declinedZp(0xc8f8));
	}

	// ---- far-call table seeding (bead grm-m95.4) ----------------------------------------------

	private static final String CODE = "a9 01 85 10 a5 10 60";

	/**
	 * Bank 2's table at $8001: {@code $8020, $0000 (hole), $8030, $8009}; the last entry is the
	 * lowest pointer, so the table ends at $8009. Bank 3's: {@code $8020, $C100 (outside the
	 * window), $8030}. Bank 1 has the same words as bank 2 but no site. One site per bank 2 and 3
	 * places a target (c830: bank 2 offset 4 = entry 2; c850: bank 3 offset 0 = entry 0); every
	 * target holds code in every bank.
	 */
	private void buildZpTables() throws Exception {
		injectStrategies();
		builder = newBuilder("Test", "6502:LE:16:default");
		uninitializedRam(builder, ".ram", "0x0", 0x800);
		builder.createMemory("PRG_LO", "0x8000", 0x4000);
		builder.createMemory("PRG_HI", "0xC000", 0x4000);
		for (int b = 1; b <= 3; b++) {
			builder.createOverlayMemory("PRG_LO_B" + b, "0x8000", 0x4000);
		}
		program = builder.getProgram();
		builder.setBytes(hex(0xd100), "20 30 d1 a4 58 b9 01 80 85 5a b9 02 80 85 5b 20 40 d1 60", true);
		builder.setBytes(hex(0xd130), "a5 59 8d 08 80 60", true);
		builder.setBytes(hex(0xd140), "6c 5a 00", true);
		builder.setBytes(hex(0xc830), "a9 04 85 58 a9 02 85 59 20 00 d1 60", true);
		builder.setBytes(hex(0xc850), "a9 00 85 58 a9 03 85 59 20 00 d1 60", true);
		for (int b = 1; b <= 3; b++) {
			String table = b == 3 ? "20 80 00 c1 30 80" : "20 80 00 00 30 80 09 80";
			builder.setBytes(bankAddr(b, 0x8001).toString(), table, false);
			for (long at : new long[] { 0x8020, 0x8030, 0x8009 }) {
				builder.setBytes(bankAddr(b, at).toString(), CODE, false);
			}
		}
		builder.setBytes(bankAddr(1, 0x9000).toString(), "a9 04 85 58 a9 02 85 59 20 00 d1 60", true);
		// a wrapper that sets the parameters and calls the thunk, and a caller of the wrapper
		builder.setBytes(hex(0xd200), "a9 04 85 58 a9 02 85 59 20 00 d1 60", true);
		builder.setBytes(hex(0xc8a0), "20 00 d2 60", true);
		inTx(program, "describe import", () -> {
			program.setExecutableFormat(NesRomLoader.NAME);
			program.getOptions(Program.PROGRAM_INFO)
					.setString(DescriptorHints.MAP_PATH_PROPERTY, "machines/nes-bandai-fcg.map");
		});
	}

	@Test
	public void aPlacedSiteSeedsTheRestOfItsBanksTable() throws Exception {
		buildZpTables();
		analyze();
		assertEquals(Set.of(bankAddr(2, 0x8030)), computedTargets(0xc838));
		for (long entry : new long[] { 0x8020, 0x8030, 0x8009 }) {
			assertTrue("bank 2 $" + Long.toHexString(entry), isCode(bankAddr(2, entry)));
		}
		// the entries are words with a DATA reference to their targets and a comment naming them
		assertEquals("word", program.getListing().getDataAt(bankAddr(2, 0x8001)).getDataType().getName());
		boolean ref = false;
		for (Reference r : program.getReferenceManager().getReferencesFrom(bankAddr(2, 0x8001))) {
			ref |= r.getToAddress().equals(bankAddr(2, 0x8020)) && RefType.DATA.equals(r.getReferenceType());
		}
		assertTrue(ref);
		String note = program.getListing().getComment(CommentType.EOL, bankAddr(2, 0x8007));
		assertNotNull(note);
		assertTrue(note, note.contains("entry 3 of bank $2"));
	}

	@Test
	public void theHoleIsSkippedAndTheTableEndsAtItsLowestPointer() throws Exception {
		buildZpTables();
		analyze();
		assertNull("the $0000 hole is not typed as a pointer to anything",
			program.getListing().getComment(CommentType.EOL, bankAddr(2, 0x8003)));
		// the table ends at $8009 (the lowest pointer): bytes from there on are code, not entries
		assertTrue(isCode(bankAddr(2, 0x8009)));
		assertNull(program.getListing().getDataAt(bankAddr(2, 0x8009)));
	}

	@Test
	public void anEntryOutsideTheWindowEndsTheTable() throws Exception {
		buildZpTables();
		analyze();
		assertEquals(Set.of(bankAddr(3, 0x8020)), computedTargets(0xc858));
		assertTrue(!isCode(bankAddr(3, 0x8030)));
	}

	@Test
	public void aBankWithNoEvidenceIsNotSeeded() throws Exception {
		buildZpTables();
		analyze();
		for (long entry : new long[] { 0x8020, 0x8030, 0x8009 }) {
			assertTrue("bank 1 $" + Long.toHexString(entry), !isCode(bankAddr(1, entry)));
		}
	}

	/** A caller inside a banked overlay (dbz_datach's unreached banks) is placed like a fixed one. */
	@Test
	public void placesACallerThatLivesInABankedOverlay() throws Exception {
		buildZpTables();
		analyze();
		Instruction jsr = program.getListing().getInstructionAt(bankAddr(1, 0x9008));
		assertNotNull(jsr);
		Set<Address> targets = new HashSet<>();
		for (Reference ref : jsr.getReferencesFrom()) {
			if (RefType.COMPUTED_CALL.equals(ref.getReferenceType())) {
				targets.add(ref.getToAddress());
			}
		}
		assertEquals(Set.of(bankAddr(2, 0x8030)), targets);
	}

	/** A wrapper that calls the thunk is not the thunk: its own caller gets no far-call reference. */
	@Test
	public void aWrapperOfTheThunkIsNotItself() throws Exception {
		buildZpTables();
		analyze();
		assertTrue(computedTargets(0xc8a0).isEmpty());
		assertEquals("the call inside the wrapper is the far call", Set.of(bankAddr(2, 0x8030)),
			computedTargets(0xd208));
	}

	// ---- the bank-table + pointer-table dispatch shape (bead grm-m95.6) ------------------------

	/**
	 * rygar-shaped (UxROM, bus conflicts): {@code c900} loops Y over 4 slots calling {@code c920},
	 * which reads the slot's bank from {@code $D300,Y} and handler pointer from {@code $D310,2Y},
	 * switches through {@code mech} ({@code LDA $D350,X / STA $D350,X}, the identity table) and
	 * enters {@code JMP ($0000)} at {@code $C93A}. Slots 0-2 are live (banks 1-3); slot 3 is a null
	 * pointer in bank 0. {@code c800} calls {@code c900}.
	 *
	 * @param scale extra {@code ASL}s on the pointer index (1 = word stride, the proper shape)
	 * @param initY whether {@code c900} starts the index at 0 (otherwise it is unknown RAM)
	 */
	private void buildDispatch(int scale, boolean initY) throws Exception {
		injectStrategies();
		builder = newBuilder("Test", "6502:LE:16:default");
		uninitializedRam(builder, ".ram", "0x0", 0x800);
		builder.createMemory("PRG_LO", "0x8000", 0x4000);
		builder.createMemory("PRG_HI", "0xC000", 0x4000);
		for (int b = 1; b <= 3; b++) {
			builder.createOverlayMemory("PRG_LO_B" + b, "0x8000", 0x4000);
		}
		program = builder.getProgram();
		builder.setBytes(hex(0xc800), "20 00 c9 60", true);
		builder.setBytes(hex(0xc900), (initY ? "a0 00 84 12" : "ea ea ea ea") +
			" 20 20 c9 e6 12 a4 12 c0 04 90 f5 60", true);
		String asls = "0a ".repeat(scale);
		String body = "a4 12 be 00 03 f0 " + String.format("%02x", 0x16 + scale - 1) +
			" be 00 d3 98 " + asls + "a8 b9 10 d3 85 00 b9 11 d3 85 01 20 40 d3 6c 00 00 60";
		builder.setBytes(hex(0xc920), body, true);
		builder.setBytes(hex(0xd340), "bd 50 d3 9d 50 d3 cd ff bf 60", true);
		builder.setBytes(hex(0xd350), "00 01 02 03", false);
		builder.setBytes(hex(0xd300), "01 02 03 00", false);
		builder.setBytes(hex(0xd310), scale == 1 ? "00 80 10 80 20 80 00 00"
				: "00 80 00 00 10 80 00 00 20 80 00 00 00 00 00 00", false);
		for (int b = 1; b <= 3; b++) {
			builder.setBytes(bankAddr(b, 0x8000 + 0x10 * (b - 1)).toString(), CODE, false);
		}
		inTx(program, "describe import", () -> {
			program.setExecutableFormat(NesRomLoader.NAME);
			program.getOptions(Program.PROGRAM_INFO)
					.setString(DescriptorHints.MAP_PATH_PROPERTY, "machines/nes-uxrom.map");
		});
	}

	@Test
	public void placesATableDispatchOneReferencePerLiveSlot() throws Exception {
		buildDispatch(1, true);
		analyze();
		assertEquals(Set.of(bankAddr(1, 0x8000), bankAddr(2, 0x8010), bankAddr(3, 0x8020)),
			computedTargets(0xc93a));
		assertTrue(isCode(bankAddr(2, 0x8010)));
		assertTrue("the null slot's home-bank pointer is not code", !isCode(builder.addr(hex(0x8000))));
		assertTrue("nothing is placed on the call that runs the dispatcher",
			computedTargets(0xc800).isEmpty());
		assertTrue("and it is not declined either", !declinedZp(0xc800));
		String eol = program.getListing().getComment(CommentType.EOL, builder.addr(hex(0xc93a)));
		assertNotNull(eol);
		assertTrue(eol, eol.contains("table dispatch -> 3 live slot(s)"));
		assertEquals("byte", program.getListing().getDataAt(builder.addr(hex(0xd301)))
				.getDataType().getName());
		assertEquals("word", program.getListing().getDataAt(builder.addr(hex(0xd312)))
				.getDataType().getName());
		Set<Address> refs = new HashSet<>();
		for (Reference r : program.getReferenceManager().getReferencesFrom(builder.addr(hex(0xd312)))) {
			refs.add(r.getToAddress());
		}
		assertEquals(Set.of(bankAddr(2, 0x8010)), refs);
		analyze();
		assertEquals("idempotent", 3, computedTargets(0xc93a).size());
	}

	@Test
	public void aTableDispatchWhoseIndexIsUnknownIsNotPlaced() throws Exception {
		buildDispatch(1, false);
		analyze();
		assertTrue(computedTargets(0xc93a).isEmpty());
	}

	@Test
	public void aPointerIndexThatIsNotTheBankIndexIsNotPlaced() throws Exception {
		buildDispatch(2, true); // pointers at a stride of 4: not the same slot index as the banks
		analyze();
		assertTrue(computedTargets(0xc93b).isEmpty());
	}
}
