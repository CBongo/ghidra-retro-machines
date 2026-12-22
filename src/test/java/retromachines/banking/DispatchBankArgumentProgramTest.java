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

import java.util.List;
import java.util.TreeSet;

import org.junit.Before;
import org.junit.Test;

import com.google.gson.JsonObject;

import retromachines.banking.strategy.MemoryLatchBankSwitchStrategy;
import retromachines.dataflow.HelperDiscovery.HelperModel;
import retromachines.dispatch.DispatchBankTable;
import retromachines.support.AbstractProgramTest;

/**
 * Bead grm-x2mu: the call-site half. {@code LDY $12 / LDX $9400,Y / JSR helper}, where {@code
 * $9400} is the bank table of a dispatch the analyzer resolved (a {@link DispatchBankTable}
 * record) and the helper is {@code LDA $E100,X / STA $E000 / RTS} (the bank is {@code table[X]}),
 * is a NOTE naming the table's live banks. Every condition that fails keeps the WARNING (null).
 * <p>
 * Layout: the helper at {@code $9100} (switch site {@code $9103}); the dispatch at {@code $8100}
 * ({@code LDY $12 / LDX $9400,Y / JSR $9100 / JMP ($0000)}, so its {@code LDX} is {@code $8102}
 * and its jump {@code $8108}); the bank table at {@code $9400} (live banks 3, 5, 6).
 */
public class DispatchBankArgumentProgramTest extends AbstractProgramTest {

	@Before
	public void setUp() throws Exception {
		builder = newBuilder("Test", "6502:LE:16:default");
		var zp = builder.createMemory(".zp", "0x0", 0x100);
		builder.createMemory("PRG", "0x8000", 0x8000);
		program = builder.getProgram();
		makeWritable(zp);
		put("0x9100", "bd 00 e1 8d 00 e0 60"); // the helper: LDA $E100,X / STA $E000 / RTS
		builder.setBytes("0xe100", "05 01 03 07");
		builder.setBytes("0x9400", "03 05 06 06");
		put("0x8100", "a4 12 be 00 94 20 00 91 6c 00 00"); // the dispatch
	}

	private HelperModel helper() {
		JsonObject params = new JsonObject();
		params.addProperty("start", 0xE000);
		params.addProperty("end", 0xFFFF);
		params.addProperty("mask", 0x07);
		MemoryLatchBankSwitchStrategy latch = new MemoryLatchBankSwitchStrategy();
		latch.configure(program, params, 0x07);
		return new HelperModel(null, addr("0x9100"), null, 'A', 0x07, 0, latch, addr("0x9103"),
			addr("0x9103"), null);
	}

	private DispatchBankTable.Entry entry(long load, long cell, int... banks) {
		TreeSet<Integer> set = new TreeSet<>();
		for (int b : banks) {
			set.add(b);
		}
		return new DispatchBankTable.Entry(addr("0x8108"), addr(load), addr("0x9400"),
			Long.valueOf(cell), 4, set);
	}

	private void record(DispatchBankTable.Entry entry) {
		inTx(program, "record", () -> DispatchBankTable.record(program, entry));
	}

	private String detail(String call) {
		return DispatchBankArgument.detail(program, instructionAt(call), helper());
	}

	/** The restore shape (c549): the index is re-read from the dispatch's own cell. */
	@Test
	public void theSameIndexCellNamesTheDispatchsBanks() throws Exception {
		record(entry(0x8102, 0x12, 3, 5, 6));
		put("0x8000", "a4 12 be 00 94 20 00 91"); // LDY $12 / LDX $9400,Y / JSR $9100
		String d = detail("0x8005");
		assertNotNull(d);
		assertTrue(d, d.contains("$9400") && d.contains("{$3, $5, $6}") && d.contains("$12") &&
			d.contains("8108"));
	}

	/** The dispatch's own call (c18d): its load IS the recorded one, whatever the cell. */
	@Test
	public void theDispatchsOwnCallNamesItsBanks() throws Exception {
		record(entry(0x8102, 0x12, 3, 5, 6));
		assertNotNull(detail("0x8105"));
	}

	@Test
	public void aDifferentIndexCellKeepsTheWarning() throws Exception {
		record(entry(0x8102, 0x12, 3, 5, 6));
		put("0x8000", "a4 13 be 00 94 20 00 91");
		assertNull(detail("0x8005"));
	}

	@Test
	public void anIndexCellTheRecordCouldNotTraceKeepsTheWarning() throws Exception {
		DispatchBankTable.Entry untraced = new DispatchBankTable.Entry(addr("0x8108"),
			addr("0x8102"), addr("0x9400"), (Long) null, 4, new TreeSet<>(List.of(3, 5, 6)));
		record(untraced);
		put("0x8000", "a4 12 be 00 94 20 00 91");
		assertNull(detail("0x8005"));
	}

	@Test
	public void aTableNoDispatchResolvedKeepsTheWarning() throws Exception {
		put("0x8000", "a4 12 be 00 94 20 00 91");
		assertNull(detail("0x8005"));
	}

	/** The record is trusted only while the program still shows what it was made from. */
	@Test
	public void aRecordWhoseLoadIsGoneKeepsTheWarning() throws Exception {
		record(entry(0x8101, 0x12, 3, 5, 6)); // 8101 is mid-instruction, not the LDX
		put("0x8000", "a4 12 be 00 94 20 00 91");
		assertNull(detail("0x8005"));
	}

	@Test
	public void aRecordWhoseJumpIsNoLongerAComputedJumpKeepsTheWarning() throws Exception {
		record(new DispatchBankTable.Entry(addr("0x8100"), addr("0x8102"), addr("0x9400"),
			Long.valueOf(0x12), 4, new TreeSet<>(List.of(3, 5, 6))));
		put("0x8000", "a4 12 be 00 94 20 00 91");
		assertNull(detail("0x8005"));
	}

	@Test
	public void aRecordWhoseLoadIsNoLongerAnIndexedReadOfTheTableKeepsTheWarning()
			throws Exception {
		record(entry(0x8100, 0x12, 3, 5, 6)); // 8100 is the LDY, not an indexed load of $9400
		put("0x8000", "a4 12 be 00 94 20 00 91");
		assertNull(detail("0x8005"));
	}

	@Test
	public void twoDispatchesOnOneTableKeepTheWarning() throws Exception {
		record(entry(0x8102, 0x12, 3, 5, 6));
		put("0x8200", "a4 12 be 00 94 20 00 91 6c 00 00");
		inTx(program, "record", () -> DispatchBankTable.record(program,
			new DispatchBankTable.Entry(addr("0x8208"), addr("0x8202"), addr("0x9400"),
				Long.valueOf(0x12), 4, new TreeSet<>(List.of(3)))));
		put("0x8000", "a4 12 be 00 94 20 00 91");
		assertNull(detail("0x8005"));
	}

	/** The index register is changed after the table load: not the loaded value any more. */
	@Test
	public void theArgumentRegisterRewrittenBeforeTheCallKeepsTheWarning() throws Exception {
		record(entry(0x8102, 0x12, 3, 5, 6));
		put("0x8000", "a4 12 be 00 94 e8 20 00 91"); // ... INX / JSR
		assertNull(detail("0x8006"));
	}

	@Test
	public void aCallBetweenTheLoadAndTheCallKeepsTheWarning() throws Exception {
		record(entry(0x8102, 0x12, 3, 5, 6));
		put("0x8000", "a4 12 be 00 94 20 50 80 20 00 91"); // JSR $8050 in between
		put("0x8050", "60");
		assertNull(detail("0x8008"));
	}

	@Test
	public void aJoinBetweenTheLoadAndTheCallKeepsTheWarning() throws Exception {
		record(entry(0x8102, 0x12, 3, 5, 6));
		put("0x8000", "a4 12 be 00 94 ea 20 00 91 60"); // NOP then JSR; branched into below
		put("0x8010", "4c 05 80"); // JMP $8005 -- another way into the NOP
		assertNull(detail("0x8006"));
	}

	/** A helper whose bank is not table[argument] never gets the note. */
	@Test
	public void aHelperWhoseTableIsWritableMemoryKeepsTheWarning() throws Exception {
		record(entry(0x8102, 0x12, 3, 5, 6));
		put("0x9200", "bd 80 00 8d 00 e0 60"); // LDA $0080,X / STA $E000
		HelperModel h = helper();
		HelperModel ram = new HelperModel(null, addr("0x9200"), null, 'A', 0x07, 0, h.strategy(),
			addr("0x9203"), addr("0x9203"), null);
		put("0x8000", "a4 12 be 00 94 20 00 92");
		assertNull(DispatchBankArgument.detail(program, instructionAt("0x8005"), ram));
	}

	/** The recorded value survives a re-record and reads back exactly. */
	@Test
	public void theRecordRoundTripsAndIsWriteFreeWhenUnchanged() throws Exception {
		record(entry(0x8102, 0x12, 3, 5, 6));
		long before = program.getModificationNumber();
		record(entry(0x8102, 0x12, 3, 5, 6));
		assertEquals("an unchanged record writes nothing", before, program.getModificationNumber());
		List<DispatchBankTable.Entry> got = DispatchBankTable.entriesFor(program, addr("0x9400"));
		assertEquals(1, got.size());
		assertEquals(entry(0x8102, 0x12, 3, 5, 6), got.get(0));
	}

	// ------------------------------------------------------------------
	// The index-cell trace
	// ------------------------------------------------------------------

	private Long cellAt(String load) {
		return DispatchBankTable.indexCellOffset(instructionAt(load));
	}

	@Test
	public void theCellIsFoundBackThroughStraightLineCode() throws Exception {
		put("0x8000", "a4 12 a2 00 be 00 94"); // LDY $12 / LDX #0 / LDX $9400,Y
		assertEquals(Long.valueOf(0x12), cellAt("0x8004"));
	}

	@Test
	public void theCellIsFoundThroughTheOneBranchIntoTheBlock() throws Exception {
		// LDY $12 / BPL $8005 / RTS / LDX $9400,Y: the LDX follows an RTS, only the branch reaches it
		put("0x8000", "a4 12 10 01 60 be 00 94");
		assertEquals(Long.valueOf(0x12), cellAt("0x8005"));
	}

	@Test
	public void theIndexRegisterSetByATransferHasNoCell() throws Exception {
		put("0x8000", "a4 12 a8 be 00 94"); // LDY $12 / TAY / LDX $9400,Y
		assertNull(cellAt("0x8003"));
	}

	@Test
	public void theIndexRegisterSetByAnIndexedLoadHasNoCell() throws Exception {
		put("0x8000", "bc 00 95 be 00 94"); // LDY $9500,X / LDX $9400,Y
		assertNull(cellAt("0x8003"));
	}

	@Test
	public void aCallInTheWayLeavesNoCell() throws Exception {
		put("0x8000", "a4 12 20 50 80 be 00 94");
		put("0x8050", "60");
		assertNull(cellAt("0x8005"));
	}
}
