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
package retromachines.w65816;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;

import java.math.BigInteger;
import java.util.Map;

import org.junit.Test;

import com.google.gson.JsonParser;

import ghidra.program.database.ProgramBuilder;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.ArrayDataType;
import ghidra.program.model.data.ByteDataType;
import ghidra.program.model.data.DWordDataType;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.PointerDataType;
import ghidra.program.model.data.StructureDataType;
import ghidra.program.model.data.TypedefDataType;
import ghidra.program.model.data.Undefined1DataType;
import ghidra.program.model.data.WordDataType;
import ghidra.program.model.listing.Data;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.util.task.TaskMonitor;

import retromachines.support.AbstractBundledLanguageTest;

/** Types and names for the data passed to system calls (grm-1.10.53). */
public class W65816CallDataTest extends AbstractBundledLanguageTest {

	private static final String MAP = """
		{ "register_calls": [ { "addr": 14745600, "name": "Toolbox", "argument": "x",
		    "names": { "1": "GetEvent", "2": "SetTitle", "3": "SetFilter", "4": "NewThing",
		      "5": "DrawRect", "6": "OpenIt", "7": "SetPoint", "8": "Copy", "9": "OpenFile" },
		    "pops": { "1": 4, "2": 4, "3": 4, "4": 0, "5": 4, "6": 6, "7": 4, "8": 4, "9": 4 },
		    "results": { "4": 4 }, "result_types": { "4": "Event **" },
		    "stack_args": {
		      "1": [ { "name": "event", "size": 4, "type": "Event *" } ],
		      "2": [ { "name": "title", "size": 4, "type": "PascalString255 *" } ],
		      "3": [ { "name": "filter", "size": 4, "type": "ToolProc *" } ],
		      "5": [ { "name": "rect", "size": 4, "type": "Rect *" } ],
		      "6": [ { "name": "thing", "size": 4, "type": "Event **" }, { "name": "flag", "size": 2 } ],
		      "7": [ { "name": "point", "size": 4, "type": "Point *" } ],
		      "8": [ { "name": "source", "size": 4, "kind": "pointer" } ],
		      "9": [ { "name": "params", "size": 4, "type": "OpenRec *" } ] } } ] }
		""";

	private static final Map<String, DataType> TYPES = types();

	private ProgramBuilder builder;

	private static Map<String, DataType> types() {
		StructureDataType string = record("GSString255", new String[] { "length", "text" },
			WordDataType.dataType, new ArrayDataType(ByteDataType.dataType, 255, 1));
		return Map.of("ToolProc", new TypedefDataType("ToolProc", DataType.DEFAULT),
			"Event", record("Event", new String[] { "what", "when" }, WordDataType.dataType,
				DWordDataType.dataType),
			"Rect", new StructureDataType("Rect", 8), "Point", new StructureDataType("Point", 4),
			"OpenRec", record("OpenRec", new String[] { "pCount", "ref", "path", "access" },
				WordDataType.dataType, WordDataType.dataType, new PointerDataType(string, 4),
				WordDataType.dataType));
	}

	private static StructureDataType record(String name, String[] fields, DataType... types) {
		StructureDataType s = new StructureDataType(name, 0);
		for (int i = 0; i < fields.length; i++) {
			s.add(types[i], fields[i], null);
		}
		return s;
	}

	private Address at(int offset) {
		return builder.addr(String.format("0x%x", offset));
	}

	/** {@code code} at $020000 in native 16-bit mode, with its calls declared; data at $020080. */
	private ProgramDB program(String code) throws Exception {
		builder = newBuilder("Test", "65816:LE:24:retro");
		builder.createMemory("seg", "0x20000", 0x100);
		builder.setBytes("0x20000", code, false);
		ProgramDB program = builder.getProgram();
		inTx(program, "native", () -> {
			program.getMemory().getBlock(at(0x20000)).setExecute(true);
			for (String name : new String[] { "ctx_EF", "ctx_MF", "ctx_XF", "ctx_DF" }) {
				program.getProgramContext().setValue(program.getRegister(name), at(0x20000),
					at(0x200FF), BigInteger.ZERO);
			}
		});
		builder.disassemble("0x20000", 0x60, true);
		inTx(program, "declare", () -> W65816SystemCallAnalyzer.analyze(program,
			W65816SystemCallAnalyzer.byAddress(program,
				W65816SystemCallAnalyzer.parse(JsonParser.parseString(MAP).getAsJsonObject())),
			program.getMemory(), TaskMonitor.DUMMY, TYPES::get));
		return program;
	}

	private int[] apply(ProgramDB program) throws Exception {
		int[][] done = new int[1][];
		inTx(program, "apply",
			() -> done[0] = W65816CallDataAnalyzer.analyze(program, true, TaskMonitor.DUMMY));
		return done[0];
	}

	/** PEA $0002 / PEA offset / LDX #number / JSL $E10000. */
	private static String pass(int offset, int number) {
		return "f4 02 00 f4 " + String.format("%02x 00 a2 %02x 00 22 00 00 e1 ", offset, number);
	}

	private String type(ProgramDB program, int offset) {
		Data d = program.getListing().getDefinedDataAt(at(offset));
		return d == null ? null : d.getDataType().getName();
	}

	private String name(ProgramDB program, int offset) {
		Symbol s = program.getSymbolTable().getPrimarySymbol(at(offset));
		return s == null || s.getSource() == SourceType.DEFAULT ? null : s.getName();
	}

	@Test
	public void aPointedRecordIsTypedAndNamedAfterTheArgument() throws Exception {
		ProgramDB program = program(pass(0x80, 1) + "6b");
		assertArrayEquals(new int[] { 1, 1, 0 }, apply(program));
		assertEquals("Event", type(program, 0x20080));
		assertEquals("event_020080", name(program, 0x20080));
		assertArrayEquals(new int[3], apply(program)); // nothing is left to do
	}

	@Test
	public void aStringNeedsTextAndKeepsItsOwnLabel() throws Exception {
		ProgramDB program = program(pass(0x80, 2) + pass(0x90, 2) + "6b");
		builder.setBytes("0x20080", "02 4f 4b", false);
		builder.setBytes("0x20090", "02 01 4b", false);
		apply(program);
		assertEquals("PascalString255", type(program, 0x20080));
		assertEquals(3, program.getListing().getDefinedDataAt(at(0x20080)).getLength());
		assertNull(name(program, 0x20080));
		assertEquals("undefined1", type(program, 0x20090)); // data, but not a string
	}

	@Test
	public void aRoutineBecomesAFunctionOnlyWhereThereIsCode() throws Exception {
		ProgramDB program = program(pass(0x80, 3) + pass(0x90, 3) + "6b");
		builder.setBytes("0x20080", "a9 01 00 6b", false); // LDA #1 / RTL
		builder.setBytes("0x20090", "00 00 00 00", false); // BRK
		assertEquals(1, apply(program)[2]);
		assertEquals("filter_020080",
			program.getFunctionManager().getFunctionAt(at(0x20080)).getName());
		assertNull(program.getFunctionManager().getFunctionAt(at(0x20090)));
	}

	/** The result of one call is stored, loaded and passed to the next. */
	@Test
	public void variablesTakeTheTypeOfTheResultAndTheArgument() throws Exception {
		// PHA / PHA / LDX #4 / JSL / PLA / STA $0080 / PLA / STA $0082 /
		// LDA $0092 / PHA / LDA $0090 / PHA / LDA $0094 / PHA / LDX #6 / JSL / RTL
		ProgramDB program = program("48 48 a2 04 00 22 00 00 e1 68 8d 80 00 68 8d 82 00 " +
			"ad 92 00 48 ad 90 00 48 ad 94 00 48 a2 06 00 22 00 00 e1 6b");
		int[][] operands = { { 0xA, 0x80 }, { 0xE, 0x82 }, { 0x11, 0x92 }, { 0x15, 0x90 },
			{ 0x19, 0x94 } };
		inTx(program, "refs", () -> {
			for (int[] o : operands) {
				program.getReferenceManager().removeAllReferencesFrom(at(0x20000 + o[0]));
				program.getReferenceManager().addMemoryReference(at(0x20000 + o[0]),
					at(0x20000 + o[1]), RefType.DATA, SourceType.ANALYSIS, 0);
			}
		});
		apply(program);
		assertEquals("Event *32 *32", type(program, 0x20080));
		assertEquals("Event *32 *32", type(program, 0x20090));
		assertEquals("thing_020090", name(program, 0x20090));
		assertEquals("word", type(program, 0x20094));
	}

	@Test
	public void callsThatDisagreeGiveNoTypeAndNoName() throws Exception {
		ProgramDB program = program(pass(0x80, 5) + pass(0x80, 7) + pass(0x90, 5) + pass(0x94, 5) +
			pass(0xA0, 5) + pass(0xA0, 8) + "6b");
		apply(program);
		assertEquals("undefined1", type(program, 0x20080));
		assertNull(name(program, 0x20080));
		assertEquals("undefined1", type(program, 0x20090)); // the two overlap
		assertEquals("undefined1", type(program, 0x20094));
		assertEquals("Rect", type(program, 0x200A0)); // an untyped pointer agrees with any
		assertNull(name(program, 0x200A0));           // but the names differ
	}

	@Test
	public void existingDataCodeAndNamesStay() throws Exception {
		ProgramDB program =
			program(pass(0x80, 1) + pass(0x90, 1) + pass(0xA0, 1) + pass(0x00, 1) + "6b");
		inTx(program, "existing", () -> {
			program.getListing().createData(at(0x20082), DWordDataType.dataType);
			program.getListing().createData(at(0x20090), Undefined1DataType.dataType);
			program.getSymbolTable().createLabel(at(0x20090), "mine", SourceType.USER_DEFINED);
			program.getSymbolTable().createLabel(at(0x200A2), "inside", SourceType.USER_DEFINED);
		});
		apply(program);
		assertNull(type(program, 0x20080));
		assertEquals("dword", type(program, 0x20082));
		assertEquals("Event", type(program, 0x20090));
		assertEquals("mine", name(program, 0x20090));
		assertNull(type(program, 0x200A0));
		assertNotNull(program.getListing().getInstructionAt(at(0x20000)));
	}

	/** Two of the three fields, and the path that the second one points to. */
	@Test
	public void aParameterBlockEndsWhereItsCountSays() throws Exception {
		ProgramDB program = program(pass(0x80, 9) + pass(0x90, 9) + "6b");
		builder.setBytes("0x20080", "02 00 00 00 a0 00 02 00", false);
		builder.setBytes("0x200a0", "03 00 61 62 63", false);
		apply(program);
		assertEquals("OpenRec_2", type(program, 0x20080));
		assertEquals(8, program.getListing().getDefinedDataAt(at(0x20080)).getLength());
		assertEquals("GSString255_3", type(program, 0x200A0));
		assertEquals("undefined1", type(program, 0x20090)); // no count: the program fills it in
	}

	@Test
	public void aJumpIntoTheArgumentsMakesThemUnknown() throws Exception {
		// BEQ over the first push: the stack is not the same on both ways
		ProgramDB program = program("f0 03 " + pass(0x80, 1) + "6b");
		assertArrayEquals(new int[3], apply(program));
	}
}
