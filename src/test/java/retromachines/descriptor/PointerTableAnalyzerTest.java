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
package retromachines.descriptor;

import static org.junit.Assert.assertEquals;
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
import ghidra.program.model.data.WordDataType;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Reference;
import ghidra.util.task.TaskMonitor;

import retromachines.support.AbstractBundledLanguageTest;

/** grm-hb6.29: {@link PointerTableAnalyzer} over small synthetic 6502 programs. */
public class PointerTableAnalyzerTest extends AbstractBundledLanguageTest {

	private static void run(ProgramDB program, List<DescriptorHints.PointerTable> tables) {
		int tx = program.startTransaction("pointer tables");
		try {
			new PointerTableAnalyzer().apply(program, tables, TaskMonitor.DUMMY, new MessageLog());
		}
		finally {
			program.endTransaction(tx, true);
		}
	}

	private static DescriptorHints.PointerTable table(long start, String block, int count,
			int stride) {
		return new DescriptorHints.PointerTable(start, block, count, stride, 2, "code");
	}

	@Test
	public void contiguousAndStridedTablesLayWordsRefsAndFunctions() throws Exception {
		ProgramBuilder b = newBuilder("T", "6502:LE:16:default");
		b.createMemory("ROM", "0x8000", 0x100);
		// contiguous: 8010 -> 8040, 8020; strided (stride 5): 8030 -> 8060, 8035 -> 8070
		b.setBytes("0x8010", "40 80 20 80", false);
		b.setBytes("0x8032", "60 80", false);
		b.setBytes("0x8037", "70 80", false);
		b.setBytes("0x8040", "60", true);   // RTS
		b.setBytes("0x8020", "60", true);
		b.setBytes("0x8060", "60", true);
		b.setBytes("0x8070", "60", true);
		ProgramDB p = b.getProgram();
		run(p, List.of(table(0x8010, null, 2, 2), table(0x8032, null, 2, 5)));
		run(p, List.of(table(0x8010, null, 2, 2), table(0x8032, null, 2, 5))); // idempotent

		Listing l = p.getListing();
		Data d = l.getDefinedDataAt(b.addr("0x8010"));
		assertTrue(d.getDataType() instanceof WordDataType);
		Reference[] refs = p.getReferenceManager().getReferencesFrom(b.addr("0x8012"));
		assertEquals(1, refs.length);
		assertEquals(b.addr("0x8020"), refs[0].getToAddress());
		for (String a : new String[] { "0x8040", "0x8020", "0x8060", "0x8070" }) {
			assertNotNull(a, p.getFunctionManager().getFunctionAt(b.addr(a)));
		}
		assertNotNull(l.getDefinedDataAt(b.addr("0x8037")));
		assertNull("stride gap stays untouched", l.getDefinedDataAt(b.addr("0x8034")));
	}

	@Test
	public void aBigEndianProgramReadsTheHighByteFirst() throws Exception {
		ProgramBuilder b = newBuilder("T", "TMS9900:BE:16:retro");
		b.createMemory("ROM", "0x6000", 0x100);
		b.setBytes("0x6010", "60 40 60 20", false);
		b.setBytes("0x6040", "04 5b", false); // B *R11
		b.setBytes("0x6020", "04 5b", false);
		ProgramDB p = b.getProgram();
		run(p, List.of(table(0x6010, null, 2, 2)));
		assertNotNull(p.getFunctionManager().getFunctionAt(b.addr("0x6040")));
		assertNotNull(p.getFunctionManager().getFunctionAt(b.addr("0x6020")));
		assertEquals(b.addr("0x6040"),
			p.getReferenceManager().getReferencesFrom(b.addr("0x6010"))[0].getToAddress());
	}

	@Test
	public void hintClearsInstructionsOverTheTable() throws Exception {
		ProgramBuilder b = newBuilder("T", "6502:LE:16:default");
		b.createMemory("ROM", "0x8000", 0x100);
		b.setBytes("0x8010", "A9 80 A9 80", true);   // two LDA #$80 over the table
		b.setBytes("0x80a9", "60", true);
		ProgramDB p = b.getProgram();
		assertNotNull(p.getListing().getInstructionAt(b.addr("0x8010")));
		run(p, List.of(table(0x8010, null, 2, 2)));
		assertNull(p.getListing().getInstructionAt(b.addr("0x8010")));
		assertNotNull(p.getListing().getDefinedDataAt(b.addr("0x8012")));
		assertNotNull(p.getFunctionManager().getFunctionAt(b.addr("0x80a9")));
	}

	@Test
	public void badBlockAndUnmappedTargetAreSkippedWithoutThrowing() throws Exception {
		ProgramBuilder b = newBuilder("T", "6502:LE:16:default");
		b.createMemory("ROM", "0x8000", 0x100);
		b.setBytes("0x8010", "00 F0 20 80", false);   // F000 unmapped, 8020 mapped
		b.setBytes("0x8020", "60", true);
		ProgramDB p = b.getProgram();
		run(p, List.of(table(0x8010, "NOPE", 2, 2), table(0x8010, null, 2, 2)));
		assertNotNull(p.getFunctionManager().getFunctionAt(b.addr("0x8020")));
		assertEquals(0, p.getReferenceManager().getReferencesFrom(b.addr("0x8010")).length);
	}

	@Test
	public void overlayBlockTargetsResolveInTheBlock() throws Exception {
		ProgramBuilder b = newBuilder("T", "6502:LE:16:default");
		b.createMemory("BASE", "0x0000", 0x100);
		MemoryBlock ov = b.createOverlayMemory("W8000_B4", "0x8000", 0x100);
		b.setBytes(ov.getStart().toString(), "00");   // make sure block exists
		ProgramDB p = b.getProgram();
		int tx = p.startTransaction("bytes");
		Address t = ov.getStart().getAddressSpace().getAddress(0x8010);
		p.getMemory().setBytes(t, new byte[] { 0x40, (byte) 0x80 });
		p.getMemory().setByte(ov.getStart().getAddressSpace().getAddress(0x8040), (byte) 0x60);
		p.endTransaction(tx, true);

		run(p, List.of(table(0x8010, "W8000_B4", 1, 2)));
		Address tgt = ov.getStart().getAddressSpace().getAddress(0x8040);
		assertNotNull(p.getFunctionManager().getFunctionAt(tgt));
		Reference[] refs = p.getReferenceManager().getReferencesFrom(t);
		assertEquals(1, refs.length);
		assertEquals(tgt, refs[0].getToAddress());
	}

	@Test
	public void acceptsWordArrayAlreadyLaidByAnotherAnalyzer() throws Exception {
		ProgramBuilder b = newBuilder("T", "6502:LE:16:default");
		b.createMemory("ROM", "0x8000", 0x100);
		b.setBytes("0x8010", "40 80 20 80", false);
		b.setBytes("0x8040", "60", true);
		b.setBytes("0x8020", "60", true);
		ProgramDB p = b.getProgram();
		int tx = p.startTransaction("pre-lay");
		p.getListing().createData(b.addr("0x8010"),
			new ghidra.program.model.data.ArrayDataType(WordDataType.dataType, 2, 2));
		p.endTransaction(tx, true);
		run(p, List.of(table(0x8010, null, 2, 2)));
		assertNotNull(p.getFunctionManager().getFunctionAt(b.addr("0x8040")));
		assertNotNull(p.getFunctionManager().getFunctionAt(b.addr("0x8020")));
		assertEquals(1, p.getReferenceManager().getReferencesFrom(b.addr("0x8012")).length);
	}

	@Test
	public void propertyRoundTripsAndRejectsMalformed() {
		com.google.gson.JsonObject doc = com.google.gson.JsonParser.parseString("""
			{"pointer_tables": [{"start": 41392, "block": "W8000_B4", "count": 48,
			  "stride": 2, "width": 2, "kind": "code", "provenance": "x"}]}
			""").getAsJsonObject();
		String spec = DescriptorHints.formatPointerTables(doc, "games/x.gmap");
		List<String> problems = new ArrayList<>();
		List<DescriptorHints.PointerTable> parsed = DescriptorHints.parsePointerTables(spec, problems);
		assertTrue(problems.isEmpty());
		assertEquals(1, parsed.size());
		assertEquals(41392, parsed.get(0).start());
		assertEquals("W8000_B4", parsed.get(0).block());
		assertEquals(48, parsed.get(0).count());
		problems.clear();
		assertTrue(DescriptorHints.parsePointerTables("junk", problems).isEmpty());
		assertEquals(1, problems.size());
		assertNull(DescriptorHints.formatPointerTables(new com.google.gson.JsonObject(), "s"));
	}
}
