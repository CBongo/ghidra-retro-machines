package retromachines.w65816;

import static org.junit.Assert.*;

import java.util.List;
import java.util.Map;
import java.util.stream.Stream;

import org.junit.Test;

import com.google.gson.JsonParser;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.plugin.core.analysis.ConstantPropagationContextEvaluator;
import ghidra.program.database.ProgramBuilder;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.EnumDataType;
import ghidra.program.model.data.StructureDataType;
import ghidra.program.model.data.Undefined1DataType;
import ghidra.program.model.data.WordDataType;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.reloc.Relocation;
import ghidra.program.util.SymbolicPropogator;
import ghidra.program.model.symbol.RefType;
import ghidra.util.task.TaskMonitor;

import retromachines.support.AbstractBundledLanguageTest;

/** Apple IIgs system calls (grm-1.10.48) and calls that a program patches (grm-1.10.47). */
public class W65816SystemCallTest extends AbstractBundledLanguageTest {

	private static final String MAP = """
		{ "inline_calls": [ { "addr": 14745768, "name": "GSOS", "pops": 0 } ],
		  "register_calls": [
		  { "addr": 14745600, "name": "Toolbox", "argument": "x", "names": { "2306": "NewHandle", "3845": "MenuSelect", "5379": "SysFailMgr" },
		    "no_return": [ 5379 ], "pops": { "2306": 12, "3845": 6, "5379": 6 }, "results": { "3845": 2 },
		    "stack_args": { "3845": [ { "name": "filter", "size": 4, "kind": "pointer" },
		      { "name": "flag", "size": 2 } ] } },
		  { "addr": 14745776, "name": "GSOS", "argument": "stack", "names": { "8208": "OpenGS" },
		    "pops": { "8208": 6 } } ] }
		""";

	private static final Map<String, DataType> TYPES = Map.of("Rect", new StructureDataType("Rect", 8),
		"Mask", new EnumDataType("Mask", 2), "Mouse", new StructureDataType("Mouse", 6));

	private ProgramBuilder builder;

	private Address at(int offset) {
		return builder.addr(String.format("0x%x", offset));
	}

	/** {@code code} at $020000 in native 16-bit mode, disassembled from each of {@code starts}. */
	private ProgramDB program(String code, int... starts) throws Exception {
		builder = newBuilder("Test", "65816:LE:24:retro");
		builder.createMemory("seg", "0x20000", 0x100);
		builder.setBytes("0x20000", code, false);
		ProgramDB program = builder.getProgram();
		inTx(program, "native", () -> {
			for (String name : new String[] { "ctx_EF", "ctx_MF", "ctx_XF", "ctx_DF" }) {
				program.getProgramContext().setValue(program.getRegister(name), at(0x20000),
					at(0x200FF), java.math.BigInteger.ZERO);
			}
		});
		for (int s : starts) {
			builder.disassemble(String.format("0x%x", s), 0x20, true);
		}
		return program;
	}

	private void name(ProgramDB program) throws Exception {
		List<W65816SystemCallAnalyzer.SystemCall> calls =
			W65816SystemCallAnalyzer.parse(JsonParser.parseString(MAP).getAsJsonObject());
		Map<Address, W65816SystemCallAnalyzer.SystemCall> byAddress =
			W65816SystemCallAnalyzer.byAddress(program, calls);
		inTx(program, "name", () -> W65816SystemCallAnalyzer.analyze(program, byAddress,
			program.getMemory(), TaskMonitor.DUMMY, name -> TYPES.get(name)));
	}

	private String comment(ProgramDB program, int offset) {
		return program.getListing().getComment(CommentType.EOL, at(offset));
	}

	@Test
	public void namesCallsByTheNumberLoadedBefore() throws Exception {
		// LDX #$0902 / JSL $E10000 ; LDX #$FF7F / JSL $E10000 ; PEA $2010 / JSL $E100B0 ; RTL
		ProgramDB program = program(
			"a2 02 09 22 00 00 e1 a2 7f ff 22 00 00 e1 f4 10 20 22 b0 00 e1 6b", 0x20000);
		name(program);
		assertEquals("Toolbox NewHandle", comment(program, 0x20003));
		assertEquals("Toolbox $FF7F", comment(program, 0x2000A));
		assertEquals("GSOS OpenGS", comment(program, 0x20011));
	}

	@Test
	public void namesTheJumpToASharedCallAndNotTheCall() throws Exception {
		// LDX #$0902 / JMP $0010 ; $0010: JSL $E10000 / RTL
		ProgramDB program = program(
			"a2 02 09 4c 10 00 00 00 00 00 00 00 00 00 00 00 22 00 00 e1 6b", 0x20000);
		name(program);
		assertEquals("Toolbox NewHandle", comment(program, 0x20003));
		assertNull(comment(program, 0x20010));
	}

	@Test
	public void anUnrelatedInstructionBeforeTheCallNamesNothing() throws Exception {
		// LDX #$0902 / PHA / JSL $E10000 / RTL
		ProgramDB program = program("a2 02 09 48 22 00 00 e1 6b", 0x20000);
		name(program);
		assertNull(comment(program, 0x20004));
	}

	/** The function each call goes to, with the purge that says how many argument bytes it takes. */
	@Test
	public void aCallWithAKnownSizeGoesToItsOwnFunction() throws Exception {
		// LDX #$0902 / JSL $E10000 ; LDX #$FF7F / JSL $E10000 ; PEA $2010 / JSL $E100B0 ; RTL
		ProgramDB program = program(
			"a2 02 09 22 00 00 e1 a2 7f ff 22 00 00 e1 f4 10 20 22 b0 00 e1 6b", 0x20000);
		name(program);
		name(program);   // a second run changes nothing
		Function handle = callee(program, 0x20003);
		assertEquals("NewHandle", handle.getName());
		assertEquals("TOOLBOX", handle.getEntryPoint().getAddressSpace().getName());
		assertEquals(3 + 12, handle.getStackPurgeSize());
		assertEquals(12, W65816DeclaredCall.argumentBytes(program, handle.getEntryPoint()));
		assertEquals(3 + 6, callee(program, 0x20011).getStackPurgeSize());
		// The list does not know $FF7F: the call still goes to the dispatcher.
		assertEquals(at(0xE10000),
			program.getListing().getInstructionAt(at(0x2000A)).getFlows()[0]);
	}

	/** The text after the first call was decoded; the second is followed by code that a branch reaches. */
	@Test
	public void aCallThatDoesNotReturnEndsTheFlow() throws Exception {
		// LDX #$1503 / JSL $E10000 / .byte 2,"OK" / RTL
		ProgramDB text = program("a2 03 15 22 00 00 e1 02 4f 4b 6b", 0x20000);
		assertNotNull(text.getListing().getInstructionAt(at(0x20007)));
		name(text);
		Function dead = callee(text, 0x20003);
		assertTrue(dead.hasNoReturn());
		assertNull(text.getListing().getInstructionAt(at(0x20003)).getFallThrough());
		assertNull(text.getListing().getInstructionAt(at(0x20007)));

		// BCC +7 / LDX #$1503 / JSL $E10000 / RTL
		ProgramDB code = program("90 07 a2 03 15 22 00 00 e1 6b", 0x20000);
		name(code);
		assertNull(code.getListing().getInstructionAt(at(0x20005)).getFallThrough());
		assertNotNull(code.getListing().getInstructionAt(at(0x20009)));
		assertEquals("SysFailMgr", callee(code, 0x20005).getName());
		assertEquals(RefType.CALL_OVERRIDE_UNCONDITIONAL, code.getReferenceManager()
				.getFlowReferencesFrom(at(0x20005))[0].getReferenceType());
	}

	/** The way that ends in the system does not count against the one that returns. */
	@Test
	public void aRoutineThatMayFailInTheSystemStillProvablyReturns() throws Exception {
		// BCC +13 / PEA 1 / PEA 2 / PEA 3 / LDX #$1503 / JSL $E10000 / RTL
		ProgramDB program =
			program("90 10 f4 01 00 f4 02 00 f4 03 00 a2 03 15 22 00 00 e1 6b", 0x20000);
		name(program);
		assertEquals("RTL", W65816ReturnProof.provenReturn(program, at(0x20000)));
	}

	/** The one function the call at {@code offset} goes to. */
	private Function callee(ProgramDB program, int offset) {
		Address[] flows = program.getListing().getInstructionAt(at(offset)).getFlows();
		assertEquals(1, flows.length);
		return program.getFunctionManager().getFunctionAt(flows[0]);
	}

	@Test
	public void anInlineCallDeclaresItsSharedAddress() throws Exception {
		// JSL $E100A8 / RTL
		ProgramDB program = program("22 a8 00 e1 6b", 0x20000);
		name(program);
		assertEquals(0, W65816DeclaredCall.argumentBytes(program, at(0xE100A8)));
	}

	@Test
	public void aRoutineThatPassesArgumentsProvablyReturns() throws Exception {
		// PHB / PHB / PEA 1 / PEA 2 / PEA 3 / PEA 4 / PEA 5 / PEA 6 (12 argument bytes) /
		// LDX #$0902 / JSL $E10000 / PLB / PLB / RTL
		ProgramDB program = program("8b 8b f4 01 00 f4 02 00 f4 03 00 f4 04 00 f4 05 00 f4 06 00 " +
			"a2 02 09 22 00 00 e1 ab ab 6b", 0x20000);
		assertNull(W65816ReturnProof.provenReturn(program, at(0x20000)));
		name(program);
		assertEquals("RTL", W65816ReturnProof.provenReturn(program, at(0x20000)));
	}

	@Test
	public void theBankPulledAfterACallIsTheOnePushedBeforeItsArguments() throws Exception {
		// PHB / PEA $0101 x6 / LDX #$0902 / JSL $E10000 / PLB / RTL: DBR is what it was, not $01
		ProgramDB program = program("8b f4 01 01 f4 01 01 f4 01 01 f4 01 01 f4 01 01 f4 01 01 " +
			"a2 02 09 22 00 00 e1 ab 6b", 0x20000);
		builder.createFunction("0x20000");
		W65816DataBankAnalyzer.Engine before = new W65816DataBankAnalyzer.Engine(program);
		before.solveSummaries(TaskMonitor.DUMMY);
		assertFalse(before.preserves(at(0x20000)));
		name(program);
		W65816DataBankAnalyzer.Engine after = new W65816DataBankAnalyzer.Engine(program);
		after.solveSummaries(TaskMonitor.DUMMY);
		assertTrue(after.preserves(at(0x20000)));
	}

	/** The result replaces the placeholder the caller pushed; only the arguments leave the stack. */
	@Test
	public void theResultOfACallIsNotThePlaceholderPushedForIt() throws Exception {
		// PEA 0 / PEA 1 / PEA 2 / PEA 3 / LDX #$0F05 / JSL $E10000 / PLA / STA $10 / RTL
		ProgramDB program = program("f4 00 00 f4 01 00 f4 02 00 f4 03 00 a2 05 0f 22 00 00 e1 " +
			"68 85 10 6b", 0x20000);
		name(program);
		Function caller = builder.createFunction("0x20000");
		Function tool = callee(program, 0x2000F);
		assertEquals("__system_call_r2", tool.getCallingConventionName());
		assertEquals(2, tool.getReturn().getLength());
		assertEquals("Stack[0xa]:2", tool.getReturn().getVariableStorage().toString());
		// Pushed first, so highest: the first argument is just below the room for the result.
		assertEquals("filter Stack[0x6]:4", argument(tool, 0));
		assertEquals("flag Stack[0x4]:2", argument(tool, 1));
		SymbolicPropogator prop = new SymbolicPropogator(program);
		prop.flowConstants(at(0x20000), new AddressSet(at(0x20000), at(0x20016)),
			new ConstantPropagationContextEvaluator(TaskMonitor.DUMMY, true), true,
			TaskMonitor.DUMMY);
		SymbolicPropogator.Value v =
			prop.getRegisterValue(at(0x20014), program.getRegister("C"));
		assertTrue("" + v, v == null || v.isRegisterRelativeValue());
		DecompInterface ifc = new DecompInterface();
		try {
			assertTrue(ifc.openProgram(program));
			String c = ifc.decompileFunction(caller, 30, TaskMonitor.DUMMY)
					.getDecompiledFunction()
					.getC();
			// Not the 3 itself: in a unit test the decompiler has no ids for the built-in types and
			// takes undefined2 for a bool. SystemCallArgProbe checks the sizes on real programs.
			assertTrue(c, c.matches("(?s).*= (TOOLBOX::)?MenuSelect\\([^,]*0x10002,\\s*\\w+\\).*"));
			assertFalse(c, c.contains("popcount") || c.contains("POPCOUNT"));
		}
		finally {
			ifc.dispose();
		}
	}

	private static String argument(Function f, int i) {
		return f.getParameter(i).getName() + " " + f.getParameter(i).getVariableStorage();
	}

	/** Types from the descriptor, and sizes where a type is unknown or has another size. */
	@Test
	public void aCallsArgumentsAndResultHaveTheDeclaredTypes() throws Exception {
		String map = """
			{ "register_calls": [ { "addr": 14745600, "name": "Toolbox", "argument": "x",
			    "names": { "5891": "ReadMouse" }, "pops": { "5891": 22 }, "results": { "5891": 6 },
			    "result_types": { "5891": "Mouse" }, "stack_args": { "5891": [
			      { "name": "box", "size": 4, "type": "Rect *" },
			      { "name": "box2", "size": 4, "type": "Rect **" },
			      { "name": "title", "size": 4, "type": "PascalString255 *" },
			      { "name": "lost", "size": 4, "type": "Unknown *" },
			      { "name": "mask", "size": 2, "type": "Mask" },
			      { "name": "wide", "size": 2, "type": "Rect" },
			      { "name": "gone", "size": 2, "type": "Unknown" } ] } } ] }
			""";
		// LDX #$1703 / JSL $E10000 / RTL
		ProgramDB program = program("a2 03 17 22 00 00 e1 6b", 0x20000);
		inTx(program, "name", () -> W65816SystemCallAnalyzer.analyze(program,
			W65816SystemCallAnalyzer.byAddress(program,
				W65816SystemCallAnalyzer.parse(JsonParser.parseString(map).getAsJsonObject())),
			program.getMemory(), TaskMonitor.DUMMY, name -> TYPES.get(name)));
		Function f = callee(program, 0x20003);
		assertEquals("Mouse", f.getReturnType().getName());
		assertEquals(List.of("Rect *32", "Rect *32 *32", "PascalString255 *32", "undefined *32", "Mask", "word", "word"),
			Stream.of(f.getParameters()).map(p -> p.getDataType().getName()).toList());
	}

	/** PEA 0 / PEA x3 / a tool with a result / PLB / PLB / RTL: DBR is the result, not 0. */
	@Test
	public void aBankPulledFromAResultIsUnknown() throws Exception {
		ProgramDB program = program("f4 00 00 f4 01 00 f4 02 00 f4 03 00 a2 05 0f 22 00 00 e1 " +
			"ab ab 6b", 0x20000);
		builder.createFunction("0x20000");
		name(program);
		W65816DataBankAnalyzer.Engine e = new W65816DataBankAnalyzer.Engine(program);
		e.solveSummaries(TaskMonitor.DUMMY);
		assertEquals("UNKNOWN", e.verdict(at(0x20000)));
	}

	/** INX / JSL $020020 / RTL, the call's operand typed as data before flow reaches it. */
	private ProgramDB patched(boolean relocated, boolean typedByUser) throws Exception {
		ProgramDB program = program("e8 22 20 00 02 6b");
		inTx(program, "data", () -> {
			if (typedByUser) {
				program.getListing().createData(at(0x20002), WordDataType.dataType);
			}
			else {
				program.getListing().createData(at(0x20001), Undefined1DataType.dataType);
				program.getListing().createData(at(0x20002), Undefined1DataType.dataType);
			}
			if (relocated) {
				program.getRelocationTable().add(at(0x20002), Relocation.Status.APPLIED, 0,
					new long[] { 0x20020 }, new byte[3], null);
			}
		});
		builder.disassemble("0x20000", 1, true);
		assertNull(program.getListing().getInstructionAt(at(0x20001)));
		inTx(program, "resume", () -> W65816PatchedCallAnalyzer.resume(program,
			program.getMemory(), TaskMonitor.DUMMY));
		return program;
	}

	@Test
	public void aPatchedCallIsAnInstructionAgain() throws Exception {
		ProgramDB program = patched(true, false);
		assertEquals("JSL", program.getListing().getInstructionAt(at(0x20001)).getMnemonicString());
		assertNotNull("code goes on after it",
			program.getListing().getInstructionAt(at(0x20005)));
		assertEquals(0, program.getBookmarkManager().getBookmarkCount("Error"));
	}

	@Test
	public void dataWithNoRelocationOrWithARealTypeStays() throws Exception {
		assertNull(patched(false, false).getListing().getInstructionAt(at(0x20001)));
		assertNull(patched(true, true).getListing().getInstructionAt(at(0x20001)));
	}

	/**
	 * LDA #$0040 / STA $1E0D / LDA #$0200 / STA {@code second} / RTL, and at $020040 a routine whose
	 * address the two immediates are, by their relocations.
	 */
	private ProgramDB hook(int second, boolean relocated) throws Exception {
		ProgramDB program = program(String.format("a9 40 00 8d 0d 1e a9 00 02 8d %02x 1e 6b", second));
		builder.setBytes("0x20040", "e8 6b", false);
		inTx(program, "execute",
			() -> program.getMemory().getBlock(at(0x20000)).setExecute(true));
		if (relocated) {
			inTx(program, "relocations", () -> {
				program.getRelocationTable().add(at(0x20001), Relocation.Status.APPLIED, 0,
					new long[] { 0x20040 }, new byte[2], null);
				program.getRelocationTable().add(at(0x20007), Relocation.Status.APPLIED, -8,
					new long[] { 0x20040 }, new byte[2], null);
			});
		}
		builder.disassemble("0x20000", 0x20, true);
		inTx(program, "install", () -> W65816InstalledHookAnalyzer.install(program,
			program.getMemory(), TaskMonitor.DUMMY));
		return program;
	}

	@Test
	public void aRoutineStoredOverAJumpOperandIsAFunction() throws Exception {
		assertNotNull(hook(0x0E, true).getFunctionManager().getFunctionAt(at(0x20040)));
	}

	/** Words two bytes apart are a pointer, which may be to data. */
	@Test
	public void aPointerInTwoSeparateWordsMakesNoFunction() throws Exception {
		assertNull(hook(0x0F, true).getFunctionManager().getFunctionAt(at(0x20040)));
	}

	@Test
	public void aHookWithoutRelocationsIsNotTaken() throws Exception {
		assertNull(hook(0x0E, false).getFunctionManager().getFunctionAt(at(0x20040)));
	}
}
