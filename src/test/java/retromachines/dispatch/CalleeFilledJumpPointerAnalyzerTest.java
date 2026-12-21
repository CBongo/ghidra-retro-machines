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

import java.util.ArrayList;
import java.util.List;

import org.junit.Test;

import ghidra.app.util.importer.MessageLog;
import ghidra.program.database.ProgramBuilder;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.util.task.TaskMonitor;

import retromachines.support.AbstractBundledLanguageTest;
/**
 * End-to-end coverage of {@link CalleeFilledJumpPointerAnalyzer} on a SYNTHETIC copy of the
 * metroid/kicarus sound-engine shape (grm-gipk.42.2): two {@code LDX #c / BNE} entries share
 * {@code JSR setter / JMP ($e2)}; the setter copies a 5-byte record and loads a handler word.
 */
public class CalleeFilledJumpPointerAnalyzerTest extends AbstractBundledLanguageTest {

	private static final String LANG = "6502:LE:16:default";
	private static final long SITE = 0x800b;

	private ProgramBuilder builder;

	private Address addr(long offset) {
		return builder.addr(String.format("0x%x", offset));
	}

	private static String word(long w) {
		return String.format("%02x %02x", w & 0xff, (w >> 8) & 0xff);
	}

	private ProgramDB build(boolean gapStore) throws Exception {
		return build(gapStore, false);
	}

	/** {@code deferEntry2}: the {@code LDX #$10 / BNE} entry (which jumps over the other one, so no
	 *  run falls into it) is bytes, not yet code. */
	private ProgramDB build(boolean gapStore, boolean deferEntry2) throws Exception {
		builder = newBuilder("Test", LANG);
		uninitializedRam(builder, ".ram", "0x0", 0x800);
		builder.createMemory(".text", "0x8000", 0x8000);
		String jump = gapStore ? "91 f0 6c e2 00" : "6c e2 00";
		if (deferEntry2) {
			builder.setBytes("0x8000", "a2 10 d0 04", false);
			builder.setBytes("0x8004", "a2 20 d0 00", true);
			builder.setBytes("0x8008", "20 00 81 " + jump, true);
		}
		else {
			builder.setBytes("0x8000", "a2 10 d0 04 a2 20 d0 00 20 00 81 " + jump, true);
		}
		builder.setBytes("0x8100", "8d 4d 06 86 e4 a0 90 84 e5 a0 00 b1 e4 99 e0 00 c8 98 c9 04 d0 " +
			"f5 a0 00 ad 4d 06 48 0e 4d 06 b0 0c c8 c8 98 c9 10 d0 f4 68 8d 4d 06 60 b1 e0 85 e2 c8 " +
			"b1 e0 85 e3 4c 28 81", true);
		// records at $9010 / $9020: table, default, flags
		builder.setBytes("0x9010", word(0x9100) + " " + word(0xa000) + " 00", false);
		builder.setBytes("0x9020", word(0x9200) + " " + word(0xa100) + " 00", false);
		StringBuilder t1 = new StringBuilder();
		StringBuilder t2 = new StringBuilder();
		for (int i = 0; i < 8; i++) {
			t1.append(word(0xa010 + 0x10 * i)).append(' ');
			t2.append(word(0xa110 + 0x10 * i)).append(' ');
		}
		builder.setBytes("0x9100", t1.toString().trim(), false);
		builder.setBytes("0x9200", t2.toString().trim(), false);
		for (int i = 0; i < 9; i++) {
			builder.setBytes(String.format("0x%x", 0xa000 + 0x10 * i), "60", false);
			builder.setBytes(String.format("0x%x", 0xa100 + 0x10 * i), "60", false);
		}
		return builder.getProgram();
	}

	private void run(ProgramDB program) throws Exception {
		CalleeFilledJumpPointerAnalyzer analyzer = new CalleeFilledJumpPointerAnalyzer();
		assertTrue(analyzer.canAnalyze(program));
		inTx(program, "analyze", () -> {
			analyzer.added(program, new AddressSet(addr(0x8000), addr(0xffff)), TaskMonitor.DUMMY,
				new MessageLog());
		});
	}

	private List<Long> targets(ProgramDB program, long site) {
		List<Long> out = new ArrayList<>();
		for (Reference r : program.getListing().getInstructionAt(addr(site)).getReferencesFrom()) {
			if (r.getReferenceType().isComputed()) {
				assertEquals(RefType.COMPUTED_CALL, r.getReferenceType());
				out.add(r.getToAddress().getOffset());
			}
		}
		out.sort(null);
		return out;
	}

	/** Every constant selector's default and 8-entry table become the jump's targets. */
	@Test
	public void followsDefaultAndTableOfEveryReachingRecord() throws Exception {
		ProgramDB program = build(false);
		run(program);
		List<Long> expected = new ArrayList<>();
		expected.add(0xa000L);
		expected.add(0xa100L);
		for (int i = 0; i < 8; i++) {
			expected.add(0xa010L + 0x10 * i);
			expected.add(0xa110L + 0x10 * i);
		}
		expected.sort(null);
		assertEquals(expected, targets(program, SITE));
		assertNotNull(program.getListing().getInstructionAt(addr(0xa070)));
		String eol = program.getListing().getComment(CommentType.EOL, addr(SITE));
		assertNotNull(eol);
		assertTrue(eol, eol.startsWith("callee-filled pointer: 18 target(s)"));
	}

	/** A store through an unknown pointer between the call and the jump may overwrite the pointer:
	 *  nothing is claimed. */
	@Test
	public void indirectStoreInTheGapDeclines() throws Exception {
		ProgramDB program = build(true);
		run(program);
		assertTrue(targets(program, SITE + 2).isEmpty());
		assertNull(program.getListing().getComment(CommentType.EOL, addr(SITE + 2)));
	}

	/** An entry disassembled after the jump was resolved adds its targets and keeps the earlier
	 *  ones; the comment count is refreshed. */
	@Test
	public void revisitsResolvedSiteWhenLaterEntryArrives() throws Exception {
		ProgramDB program = build(false, true);
		run(program);
		List<Long> first = targets(program, SITE);
		assertEquals(9, first.size());
		assertTrue(first.contains(0xa100L));
		assertFalse(first.contains(0xa000L));
		builder.disassemble("0x8000", 4, true);
		CalleeFilledJumpPointerAnalyzer analyzer = new CalleeFilledJumpPointerAnalyzer();
		inTx(program, "analyze2", () -> {
			analyzer.added(program, new AddressSet(addr(0x8000), addr(0x8003)), TaskMonitor.DUMMY,
				new MessageLog());
		});
		List<Long> expected = new ArrayList<>(first);
		expected.add(0xa000L);
		for (int i = 0; i < 8; i++) {
			expected.add(0xa010L + 0x10 * i);
		}
		expected.sort(null);
		assertEquals(expected, targets(program, SITE));
		String eol = program.getListing().getComment(CommentType.EOL, addr(SITE));
		assertTrue(eol, eol.startsWith("callee-filled pointer: 18 target(s)"));
	}

	/** Code added elsewhere does not rerun a resolved site. */
	@Test
	public void unrelatedAdditionLeavesResolvedSiteAlone() throws Exception {
		ProgramDB program = build(false);
		run(program);
		List<Long> before = targets(program, SITE);
		CalleeFilledJumpPointerAnalyzer analyzer = new CalleeFilledJumpPointerAnalyzer();
		inTx(program, "analyze2", () -> {
			analyzer.added(program, new AddressSet(addr(0xa000), addr(0xa000)), TaskMonitor.DUMMY,
				new MessageLog());
		});
		assertEquals(before, targets(program, SITE));
	}
}
