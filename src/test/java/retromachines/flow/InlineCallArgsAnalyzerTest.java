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
package retromachines.flow;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import java.util.List;

import org.junit.Test;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import ghidra.program.database.ProgramBuilder;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.symbol.Reference;
import ghidra.util.task.TaskMonitor;

import retromachines.support.AbstractBundledLanguageTest;
/**
 * Coverage for grm-1.10.9: calls whose inline argument bytes come from a descriptor fact
 * ({@code inline_calls:}), the ProDOS MLI shape {@code JSR $BF00 / .byte command / .word params}.
 */
public class InlineCallArgsAnalyzerTest extends AbstractBundledLanguageTest {

	private static final String MAP = """
		{ "inline_calls": [ { "addr": 48896, "name": "MLI", "size": 3, "args": [
		  { "name": "command", "type": "byte", "size": 1,
		    "names": { "200": "OPEN", "202": "READ" } },
		  { "name": "params", "type": "pointer", "size": 2, "names": {} } ] } ] }
		""";

	private ProgramBuilder builder;

	private Address addr(long offset) {
		return builder.addr(String.format("0x%x", offset));
	}

	/**
	 * $2000 JSR MLI / C8 / $2020 ; $2006 JSR MLI / E7 / $2030 ; $200c RTS. The blocks at $2020 and
	 * $2030 are the parameter lists.
	 */
	private ProgramDB program() throws Exception {
		builder = newBuilder("Test", "6502:LE:16:default");
		uninitializedRam(builder, "ZP", "0x0", 0x800);
		builder.createMemory(".text", "0x2000", 0x100);
		uninitializedRam(builder, "MLIPAGE", "0xbf00", 0x100);
		builder.setBytes("0x2000", "20 00 bf c8 20 20 20 00 bf e7 30 20 60", false);
		builder.setBytes("0x2020", "03 00 00", false);
		builder.setBytes("0x2030", "01 00", false);
		return builder.getProgram();
	}

	private Instruction instrAt(ProgramDB program, long offset) {
		return program.getListing().getInstructionAt(addr(offset));
	}

	private void run(ProgramDB program, AddressSet set) throws Exception {
		InlineCallArgsAnalyzer analyzer = new InlineCallArgsAnalyzer();
		List<InlineCallArgsAnalyzer.InlineCall> calls =
			InlineCallArgsAnalyzer.parse(JsonParser.parseString(MAP).getAsJsonObject());
		inTx(program, "analyze", () -> analyzer.analyze(program, calls, set, TaskMonitor.DUMMY));
	}

	private static String eol(ProgramDB program, Address a) {
		return program.getListing().getComment(CommentType.EOL, a);
	}

	@Test
	public void parsesTheCompiledEntry() {
		JsonObject map = JsonParser.parseString(MAP).getAsJsonObject();
		List<InlineCallArgsAnalyzer.InlineCall> calls = InlineCallArgsAnalyzer.parse(map);
		assertEquals(1, calls.size());
		assertEquals(0xBF00, calls.get(0).addr());
		assertEquals(3, calls.get(0).size());
		assertEquals("OPEN", calls.get(0).args().get(0).names().get(0xC8));
		assertTrue(InlineCallArgsAnalyzer.parse(new JsonObject()).isEmpty());
	}

	@Test
	public void resumesPastTheInlineBytesAndNamesTheCommands() throws Exception {
		ProgramDB program = program();
		// the plain disassembly: JSR, then the three inline bytes decoded as code
		builder.disassemble("0x2000", 3, false);
		builder.disassemble("0x2003", 3, false);
		builder.disassemble("0x2006", 3, false);
		builder.disassemble("0x2009", 4, false);
		run(program, new AddressSet(addr(0x2000), addr(0x2008)));
		// the first fix-up clears the false decode, which here swallowed the second call; the
		// engine re-runs the analyzer over what the resume disassembles
		run(program, new AddressSet(addr(0x2000), addr(0x200c)));

		assertEquals(addr(0x2006), instrAt(program, 0x2000).getFallThrough());
		assertEquals(addr(0x200c), instrAt(program, 0x2006).getFallThrough());
		Data command = program.getListing().getDefinedDataAt(addr(0x2003));
		assertNotNull("the command byte is data", command);
		assertEquals(1, command.getLength());
		Data params = program.getListing().getDefinedDataAt(addr(0x2004));
		assertNotNull("the parameter pointer is data", params);
		assertEquals(2, params.getLength());
		assertTrue(params.getDataType() instanceof ghidra.program.model.data.Pointer);
		assertNotNull("the second call's inline bytes are data too",
			program.getListing().getDefinedDataAt(addr(0x2009)));
		assertNotNull("code resumes after the second call", instrAt(program, 0x200c));
		assertNull("nothing decoded over the inline bytes", instrAt(program, 0x2003));

		assertEquals("MLI OPEN", eol(program, addr(0x2000)));
		assertEquals("MLI $E7", eol(program, addr(0x2006)));

		boolean refersToBlock = false;
		for (Reference r : program.getReferenceManager().getReferencesFrom(addr(0x2004))) {
			refersToBlock |= r.getToAddress().equals(addr(0x2020));
		}
		assertTrue("the pointer references its parameter block", refersToBlock);
		assertNotNull("param_count byte typed",
			program.getListing().getDefinedDataAt(addr(0x2020)));
		assertEquals("MLI OPEN parameter block", eol(program, addr(0x2020)));
		assertEquals("MLI $E7 parameter block", eol(program, addr(0x2030)));
	}

	@Test
	public void aSecondRunChangesNothing() throws Exception {
		ProgramDB program = program();
		builder.disassemble("0x2000", 3, false);
		AddressSet set = new AddressSet(addr(0x2000), addr(0x2002));
		run(program, set);
		String first = eol(program, addr(0x2000));
		long codeUnits = program.getListing().getNumCodeUnits();
		run(program, set);
		assertEquals(first, eol(program, addr(0x2000)));
		assertEquals(codeUnits, program.getListing().getNumCodeUnits());
		assertEquals(addr(0x2006), instrAt(program, 0x2000).getFallThrough());
		int toBlock = 0;
		for (Reference r : program.getReferenceManager().getReferencesFrom(addr(0x2004))) {
			if (r.getToAddress().equals(addr(0x2020))) {
				toBlock++;
			}
		}
		assertEquals(1, toBlock);
	}

	@Test
	public void noDeclaredCallsDoesNothing() throws Exception {
		ProgramDB program = program();
		builder.disassemble("0x2000", 3, false);
		inTx(program, "analyze", () -> {
			InlineCallArgsAnalyzer analyzer = new InlineCallArgsAnalyzer();
			assertEquals(0, analyzer.analyze(program, List.of(),
				new AddressSet(addr(0x2000), addr(0x2002)), TaskMonitor.DUMMY));
		});
		assertEquals(addr(0x2003), instrAt(program, 0x2000).getFallThrough());
		assertNull(eol(program, addr(0x2000)));
	}
}
