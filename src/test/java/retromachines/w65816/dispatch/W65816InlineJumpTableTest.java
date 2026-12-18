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
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import java.math.BigInteger;

import org.junit.Before;
import org.junit.Test;

import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.data.Array;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.FlowOverride;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Reference;
import ghidra.util.task.TaskMonitor;

import retromachines.support.AbstractProgramTest;
/**
 * grm-gipk.46: the 65816 inline jump table ({@link W65816InlineJumpTable},
 * {@link W65816InlineJumpTableAnalyzer}), with Super Mario World's two dispatchers byte for byte:
 * ExecutePtr (word entries) at $8000 and ExecutePtrLong (long entries) at $8040, both entered
 * with M=1 X=1. Call sites sit at $8100/$8180, handlers (one {@code RTL}) at $8200...
 */
public class W65816InlineJumpTableTest extends AbstractProgramTest {

	private static final String EXECUTE_PTR =
		"84 03 7a 84 00 c2 30 29 ff 00 0a a8 68 85 01 c8 b7 00 85 00 e2 30 a4 03 dc 00 00";
	private static final String EXECUTE_PTR_LONG = "84 05 7a 84 02 c2 30 29 ff 00 85 03 0a 65 03 " +
		"a8 68 85 03 c8 b7 02 85 00 c8 b7 02 85 01 e2 30 a4 05 dc 00 00";

	@Before
	public void setUp() throws Exception {
		builder = newBuilder("Test", "65816:LE:24:retro");
		MemoryBlock rom = builder.createMemory(".rom", "0x8000", 0x1000);
		MemoryBlock rom1 = builder.createMemory(".rom1", "0x018000", 0x1000);
		program = builder.getProgram();
		for (MemoryBlock b : new MemoryBlock[] { rom, rom1 }) {
			setWritable(b, false);
			inTx(program, "rom executable", () -> b.setExecute(true));
		}
		setContext("0x8000", "0x8fff", "ctx_EF", 0);
		setContext("0x8000", "0x8fff", "ctx_MF", 1);
		setContext("0x8000", "0x8fff", "ctx_XF", 1);
		for (long t : new long[] { 0x8200, 0x8210, 0x8220, 0x018300 }) {
			builder.setBytes(hex(t), "6b", false);
		}
		builder.setBytes("0x8000", EXECUTE_PTR, true);
		builder.setBytes("0x8040", EXECUTE_PTR_LONG, true);
		builder.disassemble("0x8000", 27, false);
		builder.disassemble("0x8040", 37, false);
	}

	private void setContext(String start, String end, String field, int value) throws Exception {
		Register register = program.getLanguage().getRegister(field);
		assertNotNull(register);
		inTx(program, "set " + field, () -> program.getProgramContext()
				.setValue(register, builder.addr(start), builder.addr(end),
					BigInteger.valueOf(value)));
	}

	/** {@code JSL target} at {@code at} followed by {@code table} bytes, decoded as ordinary code. */
	private Address site(String at, long target, String table) throws Exception {
		builder.setBytes(at, String.format("22 %02x %02x 00 %s", target & 0xff, (target >> 8) & 0xff,
			table), false);
		builder.disassemble(at, 4, false);
		Address jsl = addr(at);
		// What stock does: falls through the call and decodes the table as code.
		builder.disassemble(hex(jsl.getOffset() + 4), 6, false);
		return jsl;
	}

	private void analyze(Address jsl) throws Exception {
		W65816InlineJumpTableAnalyzer analyzer = new W65816InlineJumpTableAnalyzer();
		assertTrue(analyzer.canAnalyze(program));
		inTx(program, "analyze", () -> analyzer.added(program,
			new AddressSet(jsl, jsl.add(3)), TaskMonitor.DUMMY, new MessageLog()));
	}

	private W65816InlineJumpTable.Shape shapeAt(long entry) {
		W65816InlineJumpTable.Outcome o = W65816InlineJumpTable.recognize(program, addr(entry));
		assertTrue(o.conclusive());
		return o.shape();
	}

	private void assertTable(Address table, int n, int stride) {
		Data d = program.getListing().getDefinedDataAt(table);
		assertNotNull("no table at " + table, d);
		Array a = (Array) d.getDataType();
		assertEquals(n, a.getNumElements());
		assertEquals(stride, a.getElementLength());
	}

	private void assertRef(Address table, int stride, int entry, long target) {
		Reference[] refs = program.getReferenceManager().getReferencesFrom(
			table.add((long) stride * entry));
		assertEquals(1, refs.length);
		assertEquals(addr(target), refs[0].getToAddress());
		assertNotNull("target not decoded: " + hex(target),
			program.getListing().getInstructionAt(addr(target)));
	}

	@Test
	public void wordDispatcherIsTwoByteEntries() {
		W65816InlineJumpTable.Shape s = shapeAt(0x8000);
		assertEquals(2, s.stride());
		assertEquals(Integer.valueOf(1), s.m());
		assertEquals(Integer.valueOf(1), s.x());
	}

	@Test
	public void longDispatcherIsThreeByteEntries() {
		assertEquals(3, shapeAt(0x8040).stride());
	}

	@Test
	public void wordTableTakesTheCallersBank() throws Exception {
		Address jsl = site("0x8100", 0x8000, "00 82 10 82 20 82 00 00 00 00 00 00");
		analyze(jsl);
		Address table = addr(0x8104);
		assertTable(table, 3, 2);
		assertRef(table, 2, 0, 0x8200);
		assertRef(table, 2, 1, 0x8210);
		assertRef(table, 2, 2, 0x8220);
		assertEquals(FlowOverride.CALL_RETURN, instructionAt(jsl).getFlowOverride());
		assertNull(program.getListing().getInstructionAt(table));
	}

	@Test
	public void longTableCarriesItsOwnBank() throws Exception {
		Address jsl = site("0x8180", 0x8040, "00 82 00 00 83 01 00 00 00 00 00 00");
		analyze(jsl);
		Address table = addr(0x8184);
		assertTable(table, 2, 3);
		assertRef(table, 3, 0, 0x8200);
		assertRef(table, 3, 1, 0x018300);
		assertEquals(FlowOverride.CALL_RETURN, instructionAt(jsl).getFlowOverride());
	}

	@Test
	public void targetsAreDecodedAtTheDispatchersExitWidth() throws Exception {
		// REP #$30 then 8-bit-width-dependent immediate: M=1 from the dispatcher's SEP #$30.
		builder.setBytes("0x8200", "a9 01 6b", false);
		Address jsl = site("0x8100", 0x8000, "00 82 00 00 00 00 00 00 00 00");
		analyze(jsl);
		Instruction lda = instructionAt(addr(0x8200));
		assertEquals(2, lda.getLength());
	}

	@Test
	public void callToAnOrdinaryRoutineIsUntouched() throws Exception {
		builder.setBytes("0x8080", "ad 00 01 6b", true);
		builder.disassemble("0x8080", 4, false);
		Address jsl = site("0x8100", 0x8080, "00 82 10 82 00 00 00 00");
		assertNull(shapeAt(0x8080));
		analyze(jsl);
		assertFalse(FlowOverride.CALL_RETURN.equals(instructionAt(jsl).getFlowOverride()));
		assertNull(program.getListing().getDefinedDataAt(addr(0x8104)));
	}

	@Test
	public void singlePopWithoutTheReturnAddressStoresDeclines() throws Exception {
		// A copy of ExecutePtr whose second pull is not stored (PLA ; STA $09 instead of $01).
		builder.setBytes("0x8080", EXECUTE_PTR.replace("68 85 01", "68 85 09"), true);
		builder.disassemble("0x8080", 27, false);
		assertNull(shapeAt(0x8080));
	}

	@Test
	public void indexNotOffsetByTheReturnAddressDeclines() throws Exception {
		// No INY: the table would be read from the JSL's last byte, not after it.
		builder.setBytes("0x8080", EXECUTE_PTR.replace("85 01 c8 b7", "85 01 ea b7"), true);
		builder.disassemble("0x8080", 27, false);
		assertNull(shapeAt(0x8080));
	}

	@Test
	public void firstHandlerJustPastTheTableSurvivesTheMisdecodeOverhang() throws Exception {
		// Entry 0 is the byte after the table (SMW $0D:A41A). The table's own mis-decode
		// (PHP; STA ($10,X); BRL) runs one instruction past the table, so that target is "inside"
		// an instruction until the table is cleared.
		Address jsl = site("0x8100", 0x8000, "08 81 10 82 6b ea");
		assertNotNull(program.getListing().getInstructionContaining(addr(0x8108)));
		analyze(jsl);
		Address table = addr(0x8104);
		assertTable(table, 2, 2);
		assertRef(table, 2, 0, 0x8108);
		assertRef(table, 2, 1, 0x8210);
	}
}
