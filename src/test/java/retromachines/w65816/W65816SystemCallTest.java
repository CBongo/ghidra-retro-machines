package retromachines.w65816;

import static org.junit.Assert.*;

import java.util.List;
import java.util.Map;

import org.junit.Test;

import com.google.gson.JsonParser;

import ghidra.program.database.ProgramBuilder;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.Undefined1DataType;
import ghidra.program.model.data.WordDataType;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.reloc.Relocation;
import ghidra.util.task.TaskMonitor;

import retromachines.support.AbstractBundledLanguageTest;

/** Apple IIgs system calls (grm-1.10.48) and calls that a program patches (grm-1.10.47). */
public class W65816SystemCallTest extends AbstractBundledLanguageTest {

	private static final String MAP = """
		{ "register_calls": [
		  { "addr": 14745600, "name": "Toolbox", "argument": "x", "names": { "2306": "NewHandle" } },
		  { "addr": 14745776, "name": "GSOS", "argument": "stack", "names": { "8208": "OpenGS" } } ] }
		""";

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
			program.getMemory(), TaskMonitor.DUMMY));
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
}
