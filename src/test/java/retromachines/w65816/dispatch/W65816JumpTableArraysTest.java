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
package retromachines.w65816.dispatch;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.List;

import org.junit.Before;
import org.junit.Test;

import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.data.Array;
import ghidra.program.model.data.WordDataType;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Data;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.task.TaskMonitor;

import retromachines.support.AbstractProgramTest;
import retromachines.dispatch.JumpTableArrays;
/**
 * grm-iv4i: {@link W65816JumpTableAnalyzer} lays its word tables through
 * {@link JumpTableArrays#layWords}, so every kept entry carries one {@code ANALYSIS} DATA
 * reference to its bank:word target -- both when a table is first bounded and when a later
 * dispatch shortens it -- and no reference sits on bytes past the bound.
 */
public class W65816JumpTableArraysTest extends AbstractProgramTest {

	@Before
	public void setUp() throws Exception {
		builder = newBuilder("Test", "65816:LE:24:retro");
		MemoryBlock rom = builder.createMemory(".rom", "0x8000", 0x1000);
		program = builder.getProgram();
		setWritable(rom, false);
		inTx(program, "rom executable", () -> rom.setExecute(true));
		setContext("ctx_EF", 0);
		setContext("ctx_MF", 1);
		setContext("ctx_XF", 1);
		// Handlers: one RTS each, undecoded until the analyzer reaches them.
		for (long t = 0x8200; t <= 0x8230; t += 0x10) {
			builder.setBytes(hex(t), "60", false);
		}
		// Four entries, then $0000 (unmapped: implausible) ends the table.
		builder.setBytes("0x8100", "00 82 10 82 20 82 30 82 00 00", false);
	}

	@Test
	public void eachKeptEntryReferencesItsTarget() throws Exception {
		dispatchAt("0x8000", 0x8100);

		assertWordArray(0x8100, 4);
		assertEntryRefs(0x8100, 0x8200, 0x8210, 0x8220, 0x8230);
		assertEquals("no reference past the bound", 0, dataRefsFrom(0x8108).size());
	}

	/**
	 * A dispatch decoded later reads a table starting inside the first one, which
	 * {@code repairOverreads} then cuts there: the shortened array keeps a reference per entry.
	 */
	@Test
	public void aShortenedTableKeepsItsEntryReferences() throws Exception {
		dispatchAt("0x8000", 0x8100);
		assertWordArray(0x8100, 4);

		dispatchAt("0x8010", 0x8104);

		assertWordArray(0x8100, 2);
		assertEntryRefs(0x8100, 0x8200, 0x8210);
		assertWordArray(0x8104, 2);
		assertEntryRefs(0x8104, 0x8220, 0x8230);
	}

	/**
	 * grm-9nxj.78 (Knights of the Round {@code $81:8043}): the last word is really the first two
	 * opcodes of a routine whose callers are decoded after the table is laid. The call cuts the
	 * table there, and the routine is decoded and made a function.
	 */
	@Test
	public void aLaterCallIntoTheTailCutsTheTable() throws Exception {
		// Word 3 is $8208 (PHP / .byte $82 ..): BRL +0 lands on the RTS after it.
		builder.setBytes("0x8208", "60", false);
		builder.setBytes("0x8106", "08 82 00 00 60", false);
		dispatchAt("0x8000", 0x8100);
		assertWordArray(0x8100, 4);

		builder.setBytes("0x8020", "20 06 81 60", false);   // JSR $8106
		builder.disassemble("0x8020", 4, true);
		analyzeNothing();

		assertWordArray(0x8100, 3);
		assertEntryRefs(0x8100, 0x8200, 0x8210, 0x8220);
		assertSiteTargets("0x8000", 0x8200, 0x8210, 0x8220);
		assertEquals("PHP",
			program.getListing().getInstructionAt(addr(0x8106)).getMnemonicString());
		assertNotNull(program.getFunctionManager().getFunctionAt(addr(0x8106)));
	}

	/** A call whose target does not decode as code (here a BRK) is not evidence: nothing is cut. */
	@Test
	public void aCallToImplausibleCodeDoesNotCutTheTable() throws Exception {
		dispatchAt("0x8000", 0x8100);
		builder.setBytes("0x8020", "20 06 81 60", false);   // JSR $8106: 30 82 00 00, BMI / BRK
		builder.disassemble("0x8020", 4, true);
		analyzeNothing();
		assertWordArray(0x8100, 4);
	}

	/** Entry 0 is vouched for by the dispatch: a call there never withdraws the table. */
	@Test
	public void aCallToEntryZeroDoesNotCutTheTable() throws Exception {
		builder.setBytes("0x8208", "60", false);
		builder.setBytes("0x8100", "08 82 10 82 20 82 30 82", false);
		dispatchAt("0x8000", 0x8100);
		builder.setBytes("0x8020", "20 00 81 60", false);   // JSR $8100
		builder.disassemble("0x8020", 4, true);
		analyzeNothing();
		assertWordArray(0x8100, 4);
	}

	/**
	 * grm-gipk.16.11 (Timecop {@code JSR ($AF90,X)} / {@code JSR ($AF92,X)}): two dispatches over
	 * the same words, one entry apart. The lower table runs through the upper one's start; the upper
	 * is the same words read from one entry over, so it shares the array rather than cutting it.
	 */
	@Test
	public void entryAlignedOverlappingTablesShareTheWordsLowerFirst() throws Exception {
		builder.setBytes("0x8000", "7c 00 81 7c 02 81", false);   // two dispatches, both decoded
		builder.disassemble("0x8000", 6, false);
		analyzeSite("0x8000");
		assertWordArray(0x8100, 4);
		analyzeSite("0x8003");
		assertWordArray(0x8100, 4);
		assertSiteTargets("0x8000", 0x8200, 0x8210, 0x8220, 0x8230);
		assertSiteTargets("0x8003", 0x8210, 0x8220, 0x8230);
		analyzeNothing();
		assertWordArray(0x8100, 4);   // a later run does not cut it at the other start
	}

	@Test
	public void entryAlignedOverlappingTablesShareTheWordsUpperFirst() throws Exception {
		builder.setBytes("0x8000", "7c 00 81 7c 02 81", false);
		builder.disassemble("0x8000", 6, false);
		analyzeSite("0x8003");
		assertWordArray(0x8102, 3);
		analyzeSite("0x8000");
		assertWordArray(0x8100, 4);
		assertSiteTargets("0x8000", 0x8200, 0x8210, 0x8220, 0x8230);
		assertSiteTargets("0x8003", 0x8210, 0x8220, 0x8230);
		analyzeNothing();
		assertWordArray(0x8100, 4);
	}

	/** Starts two entries apart are neighbours, not one table: the lower is cut at the upper. */
	@Test
	public void startsTwoEntriesApartStayCut() throws Exception {
		builder.setBytes("0x8000", "7c 00 81 7c 04 81", false);
		builder.disassemble("0x8000", 6, false);
		analyzeSite("0x8000");
		analyzeSite("0x8003");
		analyzeNothing();
		assertWordArray(0x8100, 2);
		assertWordArray(0x8104, 2);
	}

	/**
	 * grm-9nxj.23 (Metal Combat $01:E74A shape): {@code LDA tbl,X / STA $0F / SEP / LDA tbl+2,X /
	 * STA $11 / PHA / PLB / REP / JML [$000F]} over a table of 3-byte (lo, hi, bank) entries. Each
	 * entry names its own bank: one DATA reference per entry into its own bank:word, a 3-byte
	 * element (not a pointer), and a bank byte that is not ROM ends the table.
	 */
	@Test
	public void aLongTableCarriesABankPerEntry() throws Exception {
		MemoryBlock rom2 = builder.createMemory(".rom2", "0x018000", 0x1000);
		setWritable(rom2, false);
		inTx(program, "rom2 executable", () -> rom2.setExecute(true));
		builder.setBytes("0x018210", "60", false);
		// (8200, bank 0), (8210, bank 1), (8220, bank 0), then bank $55: not mapped.
		builder.setBytes("0x8100", "00 82 00 10 82 01 20 82 00 00 00 55", false);
		builder.setBytes("0x8000",
			"c2 20 bf 00 81 00 85 0f e2 20 bf 02 81 00 85 11 48 ab c2 20 dc 0f 00", false);
		builder.disassemble("0x8000", 23, false);
		analyzeSite("0x8014");

		Data d = program.getListing().getDefinedDataAt(addr(0x8100));
		assertNotNull(d);
		assertTrue(JumpTableArrays.isLongArray(d.getDataType()));
		assertEquals(3, ((Array) d.getDataType()).getNumElements());
		assertEquals(addr(0x8200), dataRefsFrom(0x8100).get(0).getToAddress());
		assertEquals(addr(0x018210), dataRefsFrom(0x8103).get(0).getToAddress());
		assertEquals(addr(0x8220), dataRefsFrom(0x8106).get(0).getToAddress());
		assertEquals("no reference past the bound", 0, dataRefsFrom(0x8109).size());
		assertSiteTargets("0x8014", 0x8200, 0x018210, 0x8220);
		assertNotNull("target in the second bank decoded", program.getListing()
				.getInstructionAt(addr(0x018210)));
	}

	/**
	 * grm-9nxj.23 (Tetris Attack $00:A70B shape): overlapping 16-bit loads, a pushed return
	 * address before the JML. The targets are recovered and become functions.
	 */
	@Test
	public void aCallLikeLongTableMakesItsTargetsFunctions() throws Exception {
		builder.setBytes("0x8100", "00 82 00 10 82 00 20 82 00 00 00 55", false);
		builder.setBytes("0x8000", "c2 20 bd 00 81 85 00 bd 01 81 85 01 e2 20 a9 80 48 c2 20 " +
			"a9 23 a7 48 dc 00 00", false);
		builder.disassemble("0x8000", 27, false);
		analyzeSite("0x8017");

		Data d = program.getListing().getDefinedDataAt(addr(0x8100));
		assertNotNull(d);
		assertTrue(JumpTableArrays.isLongArray(d.getDataType()));
		assertEquals(3, ((Array) d.getDataType()).getNumElements());
		assertNotNull(program.getFunctionManager().getFunctionAt(addr(0x8200)));
	}

	private void analyzeSite(String site) throws Exception {
		Address s = addr(site);
		inTx(program, "analyze", () -> new W65816JumpTableAnalyzer().added(program,
			new AddressSet(s, s.add(2)), TaskMonitor.DUMMY, new MessageLog()));
	}

	private void analyzeNothing() throws Exception {
		inTx(program, "analyze", () -> new W65816JumpTableAnalyzer().added(program,
			new AddressSet(), TaskMonitor.DUMMY, new MessageLog()));
	}

	private void assertSiteTargets(String site, long... targets) {
		java.util.Set<Address> got = new java.util.TreeSet<>();
		for (Reference r : program.getReferenceManager().getReferencesFrom(addr(site))) {
			if (r.getReferenceType().isFlow()) {
				got.add(r.getToAddress());
			}
		}
		java.util.Set<Address> want = new java.util.TreeSet<>();
		for (long t : targets) {
			want.add(addr(t));
		}
		assertEquals("flow targets of " + site, want, got);
	}

	/**
	 * grm-9nxj.25: the dispatch refers to its table (a primary READ on the operand), so the
	 * table's XREFs name the dispatcher -- for both dispatches when one later cuts the other.
	 */
	@Test
	public void eachDispatchReferencesItsTable() throws Exception {
		dispatchAt("0x8000", 0x8100);
		assertTableRef("0x8000", 0x8100, true);

		dispatchAt("0x8010", 0x8104);
		assertTableRef("0x8000", 0x8100, true);
		assertTableRef("0x8010", 0x8104, true);
	}

	/** Removing a withdrawn table's reference leaves the target references alone. */
	@Test
	public void unreferTableRemovesOnlyTheTableReference() throws Exception {
		dispatchAt("0x8000", 0x8100);
		int before = program.getReferenceManager().getReferencesFrom(addr("0x8000")).length;
		inTx(program, "unrefer", () -> W65816JumpTableAnalyzer.unreferTable(program,
			addr("0x8000"), addr("0x8100")));
		var refs = program.getReferenceManager().getReferencesFrom(addr("0x8000"));
		assertEquals(before - 1, refs.length);
		for (var r : refs) {
			assertTrue(r.getReferenceType().isFlow());
		}
	}

	private void assertTableRef(String site, long table, boolean primary) {
		var hits = new java.util.ArrayList<ghidra.program.model.symbol.Reference>();
		for (var r : program.getReferenceManager().getReferencesFrom(addr(site))) {
			if (r.getToAddress().equals(addr(table)) &&
				r.getReferenceType().equals(ghidra.program.model.symbol.RefType.READ)) {
				hits.add(r);
			}
		}
		assertEquals("READ refs " + site + " -> " + hex(table), 1, hits.size());
		assertEquals(primary, hits.get(0).isPrimary());
		assertEquals(0, hits.get(0).getOperandIndex());
	}

	/** {@code JMP ($table,X)} at {@code site}, disassembled, then the analyzer run over it. */
	private void dispatchAt(String site, long table) throws Exception {
		builder.setBytes(site,
			String.format("7c %02x %02x", table & 0xff, (table >> 8) & 0xff), false);
		builder.disassemble(site, 3, false);
		Address s = addr(site);
		inTx(program, "analyze", () -> new W65816JumpTableAnalyzer().added(program,
			new AddressSet(s, s.add(2)), TaskMonitor.DUMMY, new MessageLog()));
	}

	private void assertWordArray(long at, int n) {
		Data d = program.getListing().getDefinedDataAt(addr(at));
		assertNotNull("no table at " + hex(at), d);
		assertTrue("not an array at " + hex(at), d.getDataType() instanceof Array);
		Array a = (Array) d.getDataType();
		assertTrue(a.getDataType() instanceof WordDataType);
		assertEquals("entries at " + hex(at), n, a.getNumElements());
	}

	private void assertEntryRefs(long table, long... targets) {
		for (int i = 0; i < targets.length; i++) {
			List<Reference> refs = dataRefsFrom(table + 2L * i);
			assertEquals("refs from entry " + i + " of " + hex(table), 1, refs.size());
			assertEquals(addr(targets[i]), refs.get(0).getToAddress());
		}
	}

	private List<Reference> dataRefsFrom(long from) {
		List<Reference> out = new ArrayList<>();
		for (Reference r : program.getReferenceManager().getReferencesFrom(addr(from))) {
			if (RefType.DATA.equals(r.getReferenceType()) && r.getSource() == SourceType.ANALYSIS) {
				out.add(r);
			}
		}
		return out;
	}

	private void setContext(String field, int value) throws Exception {
		Register register = program.getLanguage().getRegister(field);
		assertNotNull("no context field named " + field, register);
		inTx(program, "set " + field, () -> program.getProgramContext()
				.setValue(register, addr("0x8000"), addr("0x8fff"), BigInteger.valueOf(value)));
	}
}
