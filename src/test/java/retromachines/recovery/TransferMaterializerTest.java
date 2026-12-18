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
package retromachines.recovery;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import java.util.ArrayList;
import java.util.List;

import org.junit.Test;

import ghidra.app.util.importer.MessageLog;
import ghidra.program.database.ProgramBuilder;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Bookmark;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.util.task.TaskMonitor;

import retromachines.support.AbstractBundledLanguageTest;
import retromachines.banking.strategy.BankStrategyProgramTest;
/**
 * Tier-2 ({@code AbstractBundledLanguageTest} + {@code ProgramBuilder}) coverage of
 * {@link TransferMaterializer#materialize} -- the grm-chu placement policy that decides whether a
 * recovered run-from-elsewhere copy is carved into its containing block <em>in place</em> or
 * falls back to a byte-mapped {@code OVERLAY}, plus the carve geometry itself (bead grm-chu).
 * Each test builds its own minimal memory map with a plain {@code ProgramBuilder} (no loader, no
 * analyzer) so the placement decision and the carve/overlay mechanics are exercised in isolation,
 * mirroring {@link BankStrategyProgramTest}'s style. {@code TransferMaterializer},
 * {@code TransferSpec}, and {@code TransferPlacement} are all package-private, so
 * this test lives in {@code retromachines} to reach them directly -- there is no public API to
 * test through.
 *
 * <p>Every test calls {@link #materialize} inside its own {@code program.startTransaction} /
 * {@code endTransaction} pair, since the production method mutates memory (splits, converts,
 * writes bytes, bookmarks) and {@code ProgramBuilder}'s own transaction helper is not in scope
 * once the builder has handed back its {@code ProgramDB}.
 */
public class TransferMaterializerTest extends AbstractBundledLanguageTest {

	private static final String CATEGORY = "Test";

	private ProgramBuilder newBuilder() throws Exception {
		return newBuilder("Test", "6502:LE:16:default");
	}

	/** Runs {@link TransferMaterializer#materialize} inside its own transaction, as production
	 *  callers (the analyzer, the loader) always do. */
	private TransferPlacement materialize(ProgramDB program, TransferSpec spec) {
		return materialize(program, spec, new MessageLog());
	}

	/** Same as {@link #materialize(ProgramDB, TransferSpec)}, but with a caller-supplied
	 *  {@link MessageLog} so a test can inspect what got logged (e.g. a grm-ppmr collision). */
	private TransferPlacement materialize(ProgramDB program, TransferSpec spec, MessageLog log) {
		int tx = program.startTransaction("materialize");
		boolean commit = false;
		try {
			TransferPlacement placement =
				TransferMaterializer.materialize(program, spec, CATEGORY, TaskMonitor.DUMMY, log);
			commit = true;
			return placement;
		}
		finally {
			program.endTransaction(tx, commit);
		}
	}

	/** A plain verbatim copy spec: {@code IDENTITY} transform, disassembly off (the carve/overlay
	 *  decision and the memory map are what these tests exercise, not disassembly -- that is
	 *  covered by the headless {@code copyloop}/{@code copydata}/{@code copyoverlay} fixtures). */
	private static TransferSpec identitySpec(Address src, Address dst, int len,
			TransferTarget target, Address provenanceSite) {
		return new TransferSpec(src, dst, len, TransferTransform.IDENTITY, target,
			provenanceSite, TransferSpec.Confidence.CANDIDATE, false, false, dst, null,
			"copy loop");
	}

	private static void assertBlock(MemoryBlock block, String name, Address start, Address end,
			boolean initialized) {
		assertNotNull("expected a block at " + start, block);
		assertEquals("block name", name, block.getName());
		assertEquals("block start", start, block.getStart());
		assertEquals("block end", end, block.getEnd());
		assertEquals("block " + name + " isInitialized", initialized, block.isInitialized());
	}

	private static void assertNoSplitNames(ProgramDB program) {
		for (MemoryBlock b : program.getMemory().getBlocks()) {
			assertFalse("block name leaked a Memory.split() default: " + b.getName(),
				b.getName().endsWith(".split"));
		}
	}

	private static byte[] readBlock(MemoryBlock block, int len) throws Exception {
		byte[] buf = new byte[len];
		block.getBytes(block.getStart(), buf);
		return buf;
	}

	/** Address+name+init snapshot of every block, for idempotence's before/after comparison. */
	private static List<String> snapshotBlocks(ProgramDB program) {
		List<String> out = new ArrayList<>();
		for (MemoryBlock b : program.getMemory().getBlocks()) {
			out.add(b.getName() + " " + b.getStart() + "-" + b.getEnd() + " init=" +
				b.isInitialized());
		}
		return out;
	}

	// ------------------------------------------------------------------
	// 1. Unreadable source -> SKIPPED, no block of any kind
	// ------------------------------------------------------------------

	@Test
	public void unreadableSourceIsSkippedAndLeavesDestinationBlockUnsplit() throws Exception {
		ProgramBuilder builder = newBuilder();
		// Source range is uninitialized -- Memory.getBytes over it throws, so gate 0 fails.
		builder.createUninitializedMemory("SRC", "0x2000", 0x10);
		uninitializedRam(builder, "RAM_C000", "0xC000", 0x10);
		ProgramDB program = builder.getProgram();

		Address src = builder.addr("0x2000");
		Address dst = builder.addr("0xC000");
		TransferSpec spec =
			identitySpec(src, dst, 8, TransferTarget.SAME_SPACE, src);

		TransferPlacement placement = materialize(program, spec);

		assertEquals(TransferPlacement.SKIPPED, placement);
		assertNull("no COPY_ block should exist", program.getMemory().getBlock("COPY_c000"));
		// Destination's containing block is untouched: same name, same start/end, still
		// uninitialized -- gate 0 fires before any split/convert/write is attempted.
		assertBlock(program.getMemory().getBlock(dst), "RAM_C000", dst, builder.addr("0xC00f"),
			false);

		// Gate 0's documented behavior: a WARNING bookmark at the provenance site, so the missing
		// source can be found and supplied later (materialization is idempotent -- see test 7).
		boolean warned = false;
		for (Bookmark bm : program.getBookmarkManager().getBookmarks(src)) {
			if (CATEGORY.equals(bm.getCategory()) && "Warning".equals(bm.getTypeString())) {
				warned = true;
			}
		}
		assertTrue("expected a WARNING bookmark at the provenance site", warned);
	}

	// ------------------------------------------------------------------
	// 2. Non-IDENTITY transform -> SKIPPED, no block created
	// ------------------------------------------------------------------

	@Test
	public void nonIdentityTransformIsSkippedEvenWhenDestinationIsCarvable() throws Exception {
		ProgramBuilder builder = newBuilder();
		builder.createMemory("SRC", "0x2000", 0x10);
		builder.setBytes("0x2000", "01 02 03 04 05 06 07 08");
		// A destination that WOULD be perfectly carvable under IDENTITY -- proves the transform
		// check is its own fence, not a side effect of an unreadable source or bad geometry.
		uninitializedRam(builder, "RAM_C000", "0xC000", 0x10);
		ProgramDB program = builder.getProgram();

		Address src = builder.addr("0x2000");
		Address dst = builder.addr("0xC000");
		Address end = builder.addr("0xC00f");
		// CONSTANT_XOR: grm-1.7.1 recovers verbatim copies only, so a transformed transfer has no
		// computed bytes to place. This is also the fence that stops a future decrypt-unification
		// (grm-1.7.2) from carving a destination and overwriting its real encrypted bytes with a
		// synthetic fill -- canCarve re-checks the same condition independently for exactly that
		// reason (see TransferMaterializer's class javadoc).
		TransferSpec spec = new TransferSpec(src, dst, 8, TransferTransform.CONSTANT_XOR,
			TransferTarget.SAME_SPACE, src, TransferSpec.Confidence.CANDIDATE, false,
			false, dst, null, "copy loop");

		TransferPlacement placement = materialize(program, spec);

		assertEquals(TransferPlacement.SKIPPED, placement);
		assertNull(program.getMemory().getBlock("COPY_c000"));
		assertBlock(program.getMemory().getBlock(dst), "RAM_C000", dst, end, false);
	}

	// ------------------------------------------------------------------
	// 3. Destination block already initialized -> OVERLAY
	// ------------------------------------------------------------------

	@Test
	public void initializedDestinationBlockFallsBackToOverlay() throws Exception {
		ProgramBuilder builder = newBuilder();
		builder.createMemory("SRC", "0x2000", 0x10);
		builder.setBytes("0x2000", "01 02 03 04 05 06 07 08");
		// Destination already holds real (loaded) bytes -- never overwrite them with a carve.
		builder.createMemory("RAM_C000", "0xC000", 0x10);
		ProgramDB program = builder.getProgram();

		Address src = builder.addr("0x2000");
		Address dst = builder.addr("0xC000");
		Address end = builder.addr("0xC00f");
		TransferSpec spec = identitySpec(src, dst, 8, TransferTarget.SAME_SPACE, src);

		TransferPlacement placement = materialize(program, spec);

		assertEquals(TransferPlacement.OVERLAY, placement);
		MemoryBlock overlay = program.getMemory().getBlock("COPY_c000");
		assertNotNull(overlay);
		assertTrue("carved-overlay block should be an overlay block", overlay.isOverlay());
		assertTrue(overlay.getStart().getAddressSpace().isOverlaySpace());
		// The original initialized block is completely untouched: not split, not renamed.
		assertBlock(program.getMemory().getBlock(dst), "RAM_C000", dst, end, true);
	}

	// ------------------------------------------------------------------
	// 4. Destination range straddles two blocks -> OVERLAY
	// ------------------------------------------------------------------

	@Test
	public void destinationStraddlingTwoBlocksFallsBackToOverlay() throws Exception {
		ProgramBuilder builder = newBuilder();
		builder.createMemory("SRC", "0x2000", 0x10);
		builder.setBytes("0x2000", "01 02 03 04 05 06 07 08");
		// Two adjacent uninitialized blocks; dst..dst+len-1 crosses the boundary between them.
		uninitializedRam(builder, "BLOCK_A", "0xC000", 4); // C000-C003
		uninitializedRam(builder, "BLOCK_B", "0xC004", 4); // C004-C007
		ProgramDB program = builder.getProgram();

		Address src = builder.addr("0x2000");
		Address dst = builder.addr("0xC002"); // range C002-C005: half in A, half in B
		TransferSpec spec = identitySpec(src, dst, 4, TransferTarget.SAME_SPACE, src);

		TransferPlacement placement = materialize(program, spec);

		assertEquals(TransferPlacement.OVERLAY, placement);
		MemoryBlock overlay = program.getMemory().getBlock("COPY_c002");
		assertNotNull(overlay);
		assertTrue(overlay.isOverlay());
		// Neither original block was split or converted -- multi-block carve is out of scope.
		assertBlock(program.getMemory().getBlock(builder.addr("0xC000")), "BLOCK_A",
			builder.addr("0xC000"), builder.addr("0xC003"), false);
		assertBlock(program.getMemory().getBlock(builder.addr("0xC004")), "BLOCK_B",
			builder.addr("0xC004"), builder.addr("0xC007"), false);
	}

	// ------------------------------------------------------------------
	// 4b. Wholly unmapped destination -> NEW_BLOCK (grm-1.7.6)
	// ------------------------------------------------------------------

	@Test
	public void whollyUnmappedDestinationGetsItsOwnBaseSpaceBlock() throws Exception {
		ProgramBuilder builder = newBuilder();
		builder.createMemory("SRC", "0x2000", 0x10);
		builder.setBytes("0x2000", "01 02 03 04 05 06 07 08");
		// Nothing at all covers 0x6000 -- the case of an NES board whose descriptor declares no
		// PRG-RAM region. There is no block to carve, but equally no conflict to avoid, so an
		// overlay would be the worst of the three placements: the bytes belong in the base space
		// where a JSR into them resolves for free.
		ProgramDB program = builder.getProgram();

		Address src = builder.addr("0x2000");
		Address dst = builder.addr("0x6000");
		TransferSpec spec = identitySpec(src, dst, 8, TransferTarget.SAME_SPACE, src);

		TransferPlacement placement = materialize(program, spec);

		assertEquals(TransferPlacement.NEW_BLOCK, placement);
		MemoryBlock block = program.getMemory().getBlock("COPY_6000");
		assertBlock(block, "COPY_6000", dst, builder.addr("0x6007"), true);
		assertFalse("the whole point is a base-space block, not an overlay", block.isOverlay());
		assertArrayEquals(new byte[] { 1, 2, 3, 4, 5, 6, 7, 8 }, readBlock(block, 8));
	}

	@Test
	public void destinationStartingInAHoleButEndingInABlockFallsBackToOverlay() throws Exception {
		ProgramBuilder builder = newBuilder();
		builder.createMemory("SRC", "0x2000", 0x10);
		builder.setBytes("0x2000", "01 02 03 04 05 06 07 08");
		uninitializedRam(builder, "RAM_6004", "0x6004", 4); // 6004-6007; 6000-6003 is a hole
		ProgramDB program = builder.getProgram();

		Address src = builder.addr("0x2000");
		Address dst = builder.addr("0x6000"); // range 6000-6007: half hole, half block

		TransferPlacement placement =
			materialize(program, identitySpec(src, dst, 8, TransferTarget.SAME_SPACE, src));

		// getBlock(dst) is null here too, so the emptiness test has to be whole-range: creating a
		// block over this range would collide with RAM_6004.
		assertEquals(TransferPlacement.OVERLAY, placement);
		assertTrue(program.getMemory().getBlock("COPY_6000").isOverlay());
		assertBlock(program.getMemory().getBlock(builder.addr("0x6004")), "RAM_6004",
			builder.addr("0x6004"), builder.addr("0x6007"), false);
	}

	// ------------------------------------------------------------------
	// 5. TargetKind.SAME_SPACE_OVERLAY forces OVERLAY even when carvable
	// ------------------------------------------------------------------

	@Test
	public void explicitOverlayTargetIsHonoredEvenWhenCarvable() throws Exception {
		ProgramBuilder builder = newBuilder();
		builder.createMemory("SRC", "0x2000", 0x10);
		builder.setBytes("0x2000", "01 02 03 04 05 06 07 08");
		// A destination that is otherwise perfectly carvable (whole uninitialized DEFAULT block).
		uninitializedRam(builder, "RAM_C000", "0xC000", 0x10);
		ProgramDB program = builder.getProgram();

		Address src = builder.addr("0x2000");
		Address dst = builder.addr("0xC000");
		Address end = builder.addr("0xC00f");
		TransferSpec spec =
			identitySpec(src, dst, 8, TransferTarget.SAME_SPACE_OVERLAY, src);

		TransferPlacement placement = materialize(program, spec);

		assertEquals(TransferPlacement.OVERLAY, placement);
		MemoryBlock overlay = program.getMemory().getBlock("COPY_c000");
		assertNotNull(overlay);
		assertTrue(overlay.isOverlay());
		// The carvable block was left exactly as it was -- the front-end asked for the overlay
		// representation and got it, with no split/convert side effect.
		assertBlock(program.getMemory().getBlock(dst), "RAM_C000", dst, end, false);
	}

	// ------------------------------------------------------------------
	// 6. Carve geometry -- four cases
	// ------------------------------------------------------------------

	@Test
	public void carveInteriorOfBlockYieldsThreeBlocks() throws Exception {
		ProgramBuilder builder = newBuilder();
		builder.createMemory("SRC", "0x2000", 0x10);
		builder.setBytes("0x2000", "11 12 13 14 15 16 17 18");
		uninitializedRam(builder, "RAM_C000", "0xC000", 0x1000); // C000-CFFF
		ProgramDB program = builder.getProgram();

		Address src = builder.addr("0x2000");
		Address dst = builder.addr("0xC100"); // strictly interior
		TransferSpec spec = identitySpec(src, dst, 8, TransferTarget.SAME_SPACE, src);

		TransferPlacement placement = materialize(program, spec);

		assertEquals(TransferPlacement.IN_PLACE, placement);
		// 3 carve pieces (RAM_C000, COPY_c100, RAM_C000_C108) + the untouched SRC block.
		assertEquals(4, program.getMemory().getBlocks().length);
		assertBlock(program.getMemory().getBlock(builder.addr("0xC000")), "RAM_C000",
			builder.addr("0xC000"), builder.addr("0xC0ff"), false);
		MemoryBlock copy = program.getMemory().getBlock("COPY_c100");
		assertBlock(copy, "COPY_c100", dst, builder.addr("0xC107"), true);
		assertBlock(program.getMemory().getBlock(builder.addr("0xC108")), "RAM_C000_C108",
			builder.addr("0xC108"), builder.addr("0xCfff"), false);
		assertArrayEquals(new byte[] {0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18},
			readBlock(copy, 8));
		assertNoSplitNames(program);
	}

	@Test
	public void carveAtBlockStartYieldsTwoBlocks() throws Exception {
		ProgramBuilder builder = newBuilder();
		builder.createMemory("SRC", "0x200e", 0x10);
		builder.setBytes("0x200e", "01 02 03 04 05 06 07 08");
		uninitializedRam(builder, "RAM_C000", "0xC000", 0x1000); // C000-CFFF
		ProgramDB program = builder.getProgram();

		Address src = builder.addr("0x200e");
		Address dst = builder.addr("0xC000"); // dst == block start
		TransferSpec spec = identitySpec(src, dst, 8, TransferTarget.SAME_SPACE, src);

		TransferPlacement placement = materialize(program, spec);

		assertEquals(TransferPlacement.IN_PLACE, placement);
		// 2 carve pieces (COPY_c000, RAM_C000_C008) + the untouched SRC block.
		assertEquals(3, program.getMemory().getBlocks().length);
		// The bare name RAM_C000 is consumed by the carve -- there is no lower fragment to keep it.
		assertNull(program.getMemory().getBlock("RAM_C000"));
		MemoryBlock copy = program.getMemory().getBlock("COPY_c000");
		assertBlock(copy, "COPY_c000", dst, builder.addr("0xC007"), true);
		assertBlock(program.getMemory().getBlock(builder.addr("0xC008")), "RAM_C000_C008",
			builder.addr("0xC008"), builder.addr("0xCfff"), false);
		assertArrayEquals(new byte[] {1, 2, 3, 4, 5, 6, 7, 8}, readBlock(copy, 8));
		assertNoSplitNames(program);
	}

	@Test
	public void carveAtBlockEndYieldsTwoBlocks() throws Exception {
		ProgramBuilder builder = newBuilder();
		builder.createMemory("SRC", "0x2000", 0x10);
		builder.setBytes("0x2000", "21 22 23 24 25 26 27 28");
		uninitializedRam(builder, "RAM_C000", "0xC000", 0x1000); // C000-CFFF
		ProgramDB program = builder.getProgram();

		Address src = builder.addr("0x2000");
		Address dst = builder.addr("0xCFF8"); // dst end (0xCFFF) == block end
		TransferSpec spec = identitySpec(src, dst, 8, TransferTarget.SAME_SPACE, src);

		TransferPlacement placement = materialize(program, spec);

		assertEquals(TransferPlacement.IN_PLACE, placement);
		// 2 carve pieces (RAM_C000, COPY_cff8) + the untouched SRC block.
		assertEquals(3, program.getMemory().getBlocks().length);
		assertBlock(program.getMemory().getBlock(builder.addr("0xC000")), "RAM_C000",
			builder.addr("0xC000"), builder.addr("0xCff7"), false);
		MemoryBlock copy = program.getMemory().getBlock("COPY_cff8");
		assertBlock(copy, "COPY_cff8", dst, builder.addr("0xCfff"), true);
		assertArrayEquals(new byte[] {0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28},
			readBlock(copy, 8));
		assertNoSplitNames(program);
	}

	@Test
	public void carveOfWholeBlockYieldsOneBlockWithNoSplits() throws Exception {
		ProgramBuilder builder = newBuilder();
		builder.createMemory("SRC", "0x2000", 0x10);
		builder.setBytes("0x2000", "31 32 33 34 35 36 37 38");
		uninitializedRam(builder, "RAM_C000", "0xC000", 8); // C000-C007, exactly len
		ProgramDB program = builder.getProgram();

		Address src = builder.addr("0x2000");
		Address dst = builder.addr("0xC000");
		TransferSpec spec = identitySpec(src, dst, 8, TransferTarget.SAME_SPACE, src);

		TransferPlacement placement = materialize(program, spec);

		assertEquals(TransferPlacement.IN_PLACE, placement);
		// 1 carve piece (COPY_c000, no splits at all) + the untouched SRC block.
		assertEquals(2, program.getMemory().getBlocks().length);
		MemoryBlock copy = program.getMemory().getBlock("COPY_c000");
		assertBlock(copy, "COPY_c000", dst, builder.addr("0xC007"), true);
		assertArrayEquals(new byte[] {0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38},
			readBlock(copy, 8));
		assertNoSplitNames(program);
	}

	// ------------------------------------------------------------------
	// 7. Idempotence
	// ------------------------------------------------------------------

	@Test
	public void secondMaterializePassIsSkippedAndLeavesMapUnchanged() throws Exception {
		ProgramBuilder builder = newBuilder();
		builder.createMemory("SRC", "0x200e", 0x10);
		builder.setBytes("0x200e", "01 02 03 04 05 06 07 08");
		uninitializedRam(builder, "RAM_C000", "0xC000", 0x1000);
		ProgramDB program = builder.getProgram();

		Address src = builder.addr("0x200e");
		Address dst = builder.addr("0xC000");
		TransferSpec spec = identitySpec(src, dst, 8, TransferTarget.SAME_SPACE, src);

		assertEquals(TransferPlacement.IN_PLACE, materialize(program, spec));
		List<String> before = snapshotBlocks(program);

		assertEquals(TransferPlacement.SKIPPED, materialize(program, spec));
		List<String> after = snapshotBlocks(program);

		assertEquals("a re-run must not touch the map a prior pass already materialized", before,
			after);
	}

	// ------------------------------------------------------------------
	// 8. Banked destinations (grm-bqs)
	// ------------------------------------------------------------------
	// The C64 arrangement that produced the bug: the HIROM window's home occupant is KERNAL, so
	// the BASE-space block at $E000 is the ROM -- uninitialized when no dump was supplied, and
	// therefore carvable-looking. The RAM the copy really lands in is the RAM_E000 overlay. Note
	// this is the mirror image of DescriptorCopyHintAnalyzerTest's inverted fixture, which puts
	// RAM_E000 in the base space to exercise SOURCE resolution.

	/** KERNAL home in the base space (a ROM: readable, NOT writable), RAM_E000 as the overlay. */
	private static void c64HiromWindow(ProgramBuilder builder) throws Exception {
		builder.createUninitializedMemory("KERNAL", "0xE000", 0x2000); // rom: no write flag
		uninitializedRamOverlay(builder, "RAM_E000", "0xE000", 0x2000);
	}

	@Test
	public void resolvedOverlayDestinationIsCarvedThere() throws Exception {
		ProgramBuilder builder = newBuilder();
		builder.createMemory("SRC", "0x200e", 0x10);
		builder.setBytes("0x200e", "a1 a2 a3 a4 a5 a6 a7 a8");
		c64HiromWindow(builder);
		ProgramDB program = builder.getProgram();

		Address src = builder.addr("0x200e");
		// The front-end resolved the store's write reference into the RAM_E000 overlay.
		Address dst = program.getAddressFactory().getAddressSpace("RAM_E000").getAddress(0xE000);
		TransferSpec spec = identitySpec(src, dst, 8, TransferTarget.RESOLVED_SPACE, src);

		TransferPlacement placement = materialize(program, spec);

		assertEquals(TransferPlacement.IN_PLACE_BANKED, placement);
		// The name carries the overlay space, because the offset alone is not a unique key
		// across spaces (grm-0p7, RecoveredBlockNames).
		MemoryBlock copy = program.getMemory().getBlock("COPY_RAM_E000_e000");
		assertBlock(copy, "COPY_RAM_E000_e000", dst, dst.add(7), true);
		assertEquals("the copy belongs to the occupant the write reaches", "RAM_E000",
			copy.getStart().getAddressSpace().getName());
		assertArrayEquals(new byte[] {(byte) 0xa1, (byte) 0xa2, (byte) 0xa3, (byte) 0xa4,
			(byte) 0xa5, (byte) 0xa6, (byte) 0xa7, (byte) 0xa8}, readBlock(copy, 8));
		// The whole point: the ROM block is untouched, not split into KERNAL/COPY_.../KERNAL_E008.
		assertBlock(program.getMemory().getBlock(builder.addr("0xE000")), "KERNAL",
			builder.addr("0xE000"), builder.addr("0xFFFF"), false);
		assertNoSplitNames(program);
	}

	@Test
	public void redirectHappensEvenWhenTheRomOccupantIsInitialized() throws Exception {
		ProgramBuilder builder = newBuilder();
		builder.createMemory("SRC", "0x200e", 0x10);
		builder.setBytes("0x200e", "a1 a2 a3 a4 a5 a6 a7 a8");
		builder.createMemory("KERNAL", "0xE000", 0x2000); // a real ROM dump WAS supplied
		uninitializedRamOverlay(builder, "RAM_E000", "0xE000", 0x2000);
		ProgramDB program = builder.getProgram();

		Address src = builder.addr("0x200e");
		Address dst = program.getAddressFactory().getAddressSpace("RAM_E000").getAddress(0xE000);
		TransferSpec spec = identitySpec(src, dst, 8, TransferTarget.RESOLVED_SPACE, src);

		// Where the write lands is a hardware fact, not a fallback for an uninitialized ROM block:
		// supplying the dump must not change the placement.
		assertEquals(TransferPlacement.IN_PLACE_BANKED, materialize(program, spec));
		assertEquals("RAM_E000", program.getMemory().getBlock("COPY_RAM_E000_e000").getStart()
				.getAddressSpace().getName());
	}

	@Test
	public void unresolvedOverlayDestinationIsStillRefused() throws Exception {
		ProgramBuilder builder = newBuilder();
		builder.createMemory("SRC", "0x200e", 0x10);
		builder.setBytes("0x200e", "a1 a2 a3 a4 a5 a6 a7 a8");
		c64HiromWindow(builder);
		ProgramDB program = builder.getProgram();

		Address src = builder.addr("0x200e");
		Address dst = program.getAddressFactory().getAddressSpace("RAM_E000").getAddress(0xE000);
		// Same destination, but NOT resolved by the front-end -- it merely happens to be in an
		// overlay. This is the nescopytest contract (VerifyBankTest:747-749): a destination that
		// stayed in its executing overlay must not be carved.
		TransferSpec spec = identitySpec(src, dst, 8, TransferTarget.SAME_SPACE, src);

		// SKIPPED rather than OVERLAY, and that is long-standing behavior rather than anything
		// grm-bqs changed: createByteMappedBlock only allocates a fresh overlay space when the
		// destination is NOT already in one (MemoryMapDB guards the createOverlaySpace call on
		// exactly that), so for an overlay destination it tries to build the block inside the
		// existing space and collides with the occupant already there. An unresolved overlay
		// destination therefore has no representation at all -- which is the point: it is the
		// resolution that earns the carve.
		assertEquals(TransferPlacement.SKIPPED, materialize(program, spec));
		assertNull("nothing may be materialized for an unresolved overlay destination",
			program.getMemory().getBlock("COPY_RAM_E000_e000"));
	}

	@Test
	public void romOccupantIsNeverCarvedByAFrontEndWithNothingToResolve() throws Exception {
		ProgramBuilder builder = newBuilder();
		builder.createMemory("SRC", "0x200e", 0x10);
		builder.setBytes("0x200e", "a1 a2 a3 a4 a5 a6 a7 a8");
		c64HiromWindow(builder);
		ProgramDB program = builder.getProgram();

		Address src = builder.addr("0x200e");
		Address dst = builder.addr("0xE000"); // the BASE-space ROM block, as a descriptor hint
		                                      // or the manual command would name it
		TransferSpec spec = identitySpec(src, dst, 8, TransferTarget.SAME_SPACE, src);

		// Uninitialized, DEFAULT, unmapped, wholly containing -- carvable on every pre-grm-bqs
		// test. Refused now because a ROM occupant is not writable.
		assertEquals(TransferPlacement.OVERLAY, materialize(program, spec));
		assertBlock(program.getMemory().getBlock(dst), "KERNAL", builder.addr("0xE000"),
			builder.addr("0xFFFF"), false);
		assertNoSplitNames(program);
	}

	@Test
	public void volatileIoBlockIsNeverCarved() throws Exception {
		ProgramBuilder builder = newBuilder();
		builder.createMemory("SRC", "0x200e", 0x10);
		builder.setBytes("0x200e", "a1 a2 a3 a4 a5 a6 a7 a8");
		// The C64 CHARIO window with I/O banked in: the base-space block is a VIC register file.
		// Writable (registers are written) but volatile, so it is not somewhere bytes come to rest.
		MemoryBlock vic = builder.createUninitializedMemory("VIC", "0xD000", 0x400);
		builder.setWrite(vic, true);
		int tx = builder.getProgram().startTransaction("volatile");
		vic.setVolatile(true);
		builder.getProgram().endTransaction(tx, true);
		ProgramDB program = builder.getProgram();

		Address src = builder.addr("0x200e");
		Address dst = builder.addr("0xD000");
		TransferSpec spec = identitySpec(src, dst, 8, TransferTarget.SAME_SPACE, src);

		assertEquals(TransferPlacement.OVERLAY, materialize(program, spec));
		assertBlock(program.getMemory().getBlock(dst), "VIC", builder.addr("0xD000"),
			builder.addr("0xD3ff"), false);
		assertNoSplitNames(program);
	}

	// ------------------------------------------------------------------
	// 9. The block name is address-space aware (grm-0p7)
	// ------------------------------------------------------------------
	// The name doubles as the idempotence key, and Memory.getBlock(String) searches every space
	// while an Address is a (space, offset) pair. Two banks of the same window are two overlays
	// over the SAME base-space offsets, so before RecoveredBlockNames the second recovery at a
	// shared offset was reported "already recovered on a prior pass" and never materialized.

	/** A two-bank window: a ROM home in the base space plus one RAM overlay per bank, all three
	 *  covering the identical CPU range. This is what a banked loader produces for a window whose
	 *  non-home occupants have no image behind them. */
	private static void twoBankWindow(ProgramBuilder builder) throws Exception {
		builder.createUninitializedMemory("KERNAL", "0xE000", 0x2000); // rom: no write flag
		uninitializedRamOverlay(builder, "RAM_E000_B0", "0xE000", 0x2000);
		uninitializedRamOverlay(builder, "RAM_E000_B1", "0xE000", 0x2000);
	}

	private static Address inSpace(ProgramDB program, String spaceName, long offset) {
		return program.getAddressFactory().getAddressSpace(spaceName).getAddress(offset);
	}

	@Test
	public void twoOverlaysAtTheSameOffsetBothMaterializeUnderDistinctNames() throws Exception {
		ProgramBuilder builder = newBuilder();
		builder.createMemory("SRC", "0x2000", 0x20);
		builder.setBytes("0x2000", "a1 a2 a3 a4 a5 a6 a7 a8");
		builder.setBytes("0x2010", "b1 b2 b3 b4 b5 b6 b7 b8");
		twoBankWindow(builder);
		ProgramDB program = builder.getProgram();

		Address b0 = inSpace(program, "RAM_E000_B0", 0xE000);
		Address b1 = inSpace(program, "RAM_E000_B1", 0xE000);

		assertEquals(TransferPlacement.IN_PLACE_BANKED, materialize(program,
			identitySpec(builder.addr("0x2000"), b0, 8, TransferTarget.RESOLVED_SPACE,
				builder.addr("0x2000"))));
		// Same CPU offset, different bank: this is the recovery that used to vanish.
		assertEquals("a recovery in a second overlay at the same offset must not be mistaken " +
			"for a re-run of the first", TransferPlacement.IN_PLACE_BANKED,
			materialize(program, identitySpec(builder.addr("0x2010"), b1, 8,
				TransferTarget.RESOLVED_SPACE, builder.addr("0x2010"))));

		MemoryBlock first = program.getMemory().getBlock("COPY_RAM_E000_B0_e000");
		MemoryBlock second = program.getMemory().getBlock("COPY_RAM_E000_B1_e000");
		assertBlock(first, "COPY_RAM_E000_B0_e000", b0, b0.add(7), true);
		assertBlock(second, "COPY_RAM_E000_B1_e000", b1, b1.add(7), true);
		assertEquals("RAM_E000_B0", first.getStart().getAddressSpace().getName());
		assertEquals("RAM_E000_B1", second.getStart().getAddressSpace().getName());
		// Each bank got its own bytes -- neither is a stale view of the other.
		assertArrayEquals(new byte[] {(byte) 0xa1, (byte) 0xa2, (byte) 0xa3, (byte) 0xa4,
			(byte) 0xa5, (byte) 0xa6, (byte) 0xa7, (byte) 0xa8}, readBlock(first, 8));
		assertArrayEquals(new byte[] {(byte) 0xb1, (byte) 0xb2, (byte) 0xb3, (byte) 0xb4,
			(byte) 0xb5, (byte) 0xb6, (byte) 0xb7, (byte) 0xb8}, readBlock(second, 8));
		// The base-space ROM home is untouched by either.
		assertBlock(program.getMemory().getBlock(builder.addr("0xE000")), "KERNAL",
			builder.addr("0xE000"), builder.addr("0xFFFF"), false);
		assertNoSplitNames(program);
	}

	@Test
	public void idempotenceStillHoldsWithinASingleOverlaySpace() throws Exception {
		ProgramBuilder builder = newBuilder();
		builder.createMemory("SRC", "0x2000", 0x20);
		builder.setBytes("0x2000", "a1 a2 a3 a4 a5 a6 a7 a8");
		twoBankWindow(builder);
		ProgramDB program = builder.getProgram();

		Address b0 = inSpace(program, "RAM_E000_B0", 0xE000);
		TransferSpec spec = identitySpec(builder.addr("0x2000"), b0, 8,
			TransferTarget.RESOLVED_SPACE, builder.addr("0x2000"));

		assertEquals(TransferPlacement.IN_PLACE_BANKED, materialize(program, spec));
		List<String> before = snapshotBlocks(program);

		// Widening the key must not cost idempotence: the same recovery in the same space is
		// still recognized as already done.
		assertEquals(TransferPlacement.SKIPPED, materialize(program, spec));
		assertEquals("a re-run in the same space must not stack a second block", before,
			snapshotBlocks(program));
	}

	@Test
	public void baseSpaceDestinationKeepsTheUnqualifiedLegacyName() throws Exception {
		ProgramBuilder builder = newBuilder();
		builder.createMemory("SRC", "0x2000", 0x10);
		builder.setBytes("0x2000", "01 02 03 04 05 06 07 08");
		uninitializedRam(builder, "RAM_C000", "0xC000", 0x1000);
		ProgramDB program = builder.getProgram();

		Address dst = builder.addr("0xC000");
		assertEquals(TransferPlacement.IN_PLACE, materialize(program, identitySpec(
			builder.addr("0x2000"), dst, 8, TransferTarget.SAME_SPACE, builder.addr("0x2000"))));

		// Pinned deliberately: the default space's names are the ones in the golden dumps, and
		// qualifying them would move every one of those for no gain -- an offset in the default
		// space is already unambiguous.
		assertEquals("COPY_c000", RecoveredBlockNames.forCopy(program, dst));
		assertNotNull(program.getMemory().getBlock("COPY_c000"));
		for (MemoryBlock b : program.getMemory().getBlocks()) {
			assertFalse("a default-space name must not gain a space component: " + b.getName(),
				b.getName().startsWith("COPY_RAM"));
		}
	}

	@Test
	public void decryptedNamesFollowTheSameRule() throws Exception {
		ProgramBuilder builder = newBuilder();
		twoBankWindow(builder);
		ProgramDB program = builder.getProgram();

		// C64DecryptLoopAnalyzer's own materialize() is private and reachable only through a full
		// analyzer run over a recognized decrypt loop, which the headless decryptloop /
		// rollingdecrypt / suspectdecrypt fixtures already cover; what grm-0p7 changes there is
		// exactly this name derivation, so it is pinned here directly.
		assertEquals("DECRYPTED_2010",
			RecoveredBlockNames.forDecrypted(program, builder.addr("0x2010")));
		assertEquals("DECRYPTED_RAM_E000_B0_e000",
			RecoveredBlockNames.forDecrypted(program, inSpace(program, "RAM_E000_B0", 0xE000)));
	}

	// ------------------------------------------------------------------
	// 9b. sanitizeSpaceName is not injective -- a folded-name collision is refused, never
	// silently treated as an idempotent no-op (grm-ppmr)
	// ------------------------------------------------------------------
	// "RAM-A" and "RAM_A" both sanitize to "RAM_A": distinct overlay spaces, one recovered name.
	// MemoryMapDB.fixupOverlaySpaceName only maps ':' and control characters, so a hyphenated
	// space name survives as-is into the overlay Ghidra creates for it (grm-ppmr's class-javadoc
	// point about fixupOverlaySpaceName being the looser rule).

	/** Two RAM overlays whose space names differ only in a character the sanitizer folds --
	 *  {@code "RAM-A"} and {@code "RAM_A"} -- both covering the identical CPU range. */
	private static void foldCollidingWindow(ProgramBuilder builder) throws Exception {
		uninitializedRamOverlay(builder, "RAM-A", "0xE000", 0x2000);
		uninitializedRamOverlay(builder, "RAM_A", "0xE000", 0x2000);
	}

	@Test
	public void repeatRecoveryInTheSameFoldedSpaceStaysIdempotent() throws Exception {
		ProgramBuilder builder = newBuilder();
		builder.createMemory("SRC", "0x2000", 0x10);
		builder.setBytes("0x2000", "01 02 03 04 05 06 07 08");
		foldCollidingWindow(builder);
		ProgramDB program = builder.getProgram();

		Address dst = inSpace(program, "RAM-A", 0xE000);
		TransferSpec spec = identitySpec(builder.addr("0x2000"), dst, 8,
			TransferTarget.RESOLVED_SPACE, builder.addr("0x2000"));

		assertEquals(TransferPlacement.IN_PLACE_BANKED, materialize(program, spec));
		List<String> before = snapshotBlocks(program);

		// Same space, same recovered name ("COPY_RAM_A_e000" for both "RAM-A" and "RAM_A" after
		// folding): a re-run at the SAME space is still a genuine idempotent hit.
		MessageLog log = new MessageLog();
		assertEquals(TransferPlacement.SKIPPED, materialize(program, spec, log));
		assertEquals("a re-run in the same (folded) space must not stack a second block", before,
			snapshotBlocks(program));
		assertFalse("a same-space idempotent hit must not be logged as a collision",
			log.toString().contains("collision"));
	}

	@Test
	public void foldedNameCollisionAcrossDistinctSpacesIsRefusedNotSilentlyIdempotent()
			throws Exception {
		ProgramBuilder builder = newBuilder();
		builder.createMemory("SRC", "0x2000", 0x20);
		builder.setBytes("0x2000", "a1 a2 a3 a4 a5 a6 a7 a8");
		builder.setBytes("0x2010", "b1 b2 b3 b4 b5 b6 b7 b8");
		foldCollidingWindow(builder);
		ProgramDB program = builder.getProgram();

		Address dstA = inSpace(program, "RAM-A", 0xE000);
		Address dstB = inSpace(program, "RAM_A", 0xE000);

		assertEquals(TransferPlacement.IN_PLACE_BANKED, materialize(program,
			identitySpec(builder.addr("0x2000"), dstA, 8, TransferTarget.RESOLVED_SPACE,
				builder.addr("0x2000"))));

		// "RAM-A" sanitizes to the same "RAM_A" as the literal space "RAM_A" -- the second
		// recovery's name collides with the first's, even though the spaces are distinct. This
		// must be refused (logged, SKIPPED), never reported as "already recovered".
		MessageLog log = new MessageLog();
		assertEquals("a folded-name collision across distinct spaces must be refused, not "
			+ "materialized as if the destination space differed", TransferPlacement.SKIPPED,
			materialize(program,
				identitySpec(builder.addr("0x2010"), dstB, 8, TransferTarget.RESOLVED_SPACE,
					builder.addr("0x2010")),
				log));

		String logged = log.toString();
		assertTrue("collision log must name the recovered block name",
			logged.contains("COPY_RAM_A_e000"));
		assertTrue("collision log must name the space the existing block lives in",
			logged.contains("RAM-A"));
		assertTrue("collision log must name the space this recovery targeted",
			logged.contains("RAM_A"));

		// Only the first recovery's block exists; the second space was left untouched (still the
		// original uncarved placeholder, not a COPY_ block).
		assertNotNull("the first recovery's block must be untouched",
			program.getMemory().getBlock("COPY_RAM_A_e000"));
		assertEquals("RAM-A", program.getMemory().getBlock("COPY_RAM_A_e000").getStart()
				.getAddressSpace().getName());
		MemoryBlock untouched = program.getMemory().getBlock(dstB);
		assertNotNull(untouched);
		assertEquals("the refused space must not have been carved", "RAM_A", untouched.getName());
		assertFalse("the refused space must remain uninitialized", untouched.isInitialized());
	}
}
