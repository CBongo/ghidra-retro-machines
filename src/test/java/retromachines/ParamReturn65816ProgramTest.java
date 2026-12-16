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
package retromachines;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

import java.math.BigInteger;
import java.util.List;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.task.TaskMonitor;

/**
 * Bead grm-etbh (stage E3): {@link ParamReturnAnalyzer} on the 65816, where register storage and
 * the return follow the M/X flag widths the disassembler used.
 */
public class ParamReturn65816ProgramTest extends AbstractProgramTest {

	@Before
	public void setUp() throws Exception {
		builder = newBuilder("Test", "65816:LE:24:retro");
		MemoryBlock rom = builder.createMemory(".rom", "0x8000", 0x1000);
		program = builder.getProgram();
		inTx(program, "format", () -> program.setExecutableFormat(SnesRomLoader.NAME));
		setWritable(rom, false);
		inTx(program, "rom executable", () -> rom.setExecute(true));
		ctx("ctx_EF", 0x8000, 0x8fff, 0);
		ctx("ctx_MF", 0x8000, 0x8fff, 1);
		ctx("ctx_XF", 0x8000, 0x8fff, 1);
	}

	@After
	public void dispose() {
		if (builder != null) {
			builder.dispose();
			builder = null;
		}
	}

	private void ctx(String name, long from, long to, int v) {
		Register r = program.getLanguage().getRegister(name);
		inTx(program, "set " + name, () -> {
			try {
				program.getProgramContext().setValue(r, addr(from), addr(to),
					BigInteger.valueOf(v));
			}
			catch (Exception e) {
				throw new AssertionError(e);
			}
		});
	}

	private Function fn(String addr, String hex) throws Exception {
		int len = hex.replace(" ", "").length() / 2;
		builder.setBytes(addr, hex, false);
		builder.disassemble(addr, len, false);
		Function[] out = new Function[1];
		inTx(program, "create function", () -> {
			try {
				Address a = builder.addr(addr);
				out[0] = program.getFunctionManager().createFunction(null, a,
					new AddressSet(a, a.add(len - 1)), SourceType.DEFAULT);
			}
			catch (Exception e) {
				throw new AssertionError(e);
			}
		});
		return out[0];
	}

	private int run() {
		int[] n = new int[1];
		inTx(program, "param return", () -> {
			try {
				n[0] = ParamReturnAnalyzer.apply(program, ParamReturnEvidence.analyze(program),
					TaskMonitor.DUMMY);
			}
			catch (Exception e) {
				throw new AssertionError(e);
			}
		});
		return n[0];
	}

	@Test
	public void gateAcceptsThe65816() {
		assertTrue(new ParamReturnAnalyzer().canAnalyze(program));
	}

	@Test
	public void eightBitAInputIsA() throws Exception {
		Function f = fn("0x8000", "8d 00 02 60"); // STA $0200 / RTS, M=1
		assertEquals(1, run());
		assertEquals(List.of("A"), ParamReturnAnalyzer.parameterRegisters(f));
		assertEquals(1, f.getParameter(0).getLength());
		assertTrue(f.hasCustomVariableStorage());
		assertEquals(SourceType.ANALYSIS, f.getSignatureSource());
	}

	@Test
	public void sixteenBitAInputIsC() throws Exception {
		ctx("ctx_MF", 0x8000, 0x8fff, 0);
		Function f = fn("0x8000", "8d 00 02 60"); // STA $0200 / RTS, M=0
		assertEquals(1, run());
		assertEquals(List.of("C"), ParamReturnAnalyzer.parameterRegisters(f));
		assertEquals(2, f.getParameter(0).getLength());
	}

	@Test
	public void sixteenBitXInputIsX() throws Exception {
		ctx("ctx_XF", 0x8000, 0x8fff, 0);
		Function f = fn("0x8000", "8e 00 02 60"); // STX $0200 / RTS, X=0
		assertEquals(1, run());
		assertEquals(List.of("X"), ParamReturnAnalyzer.parameterRegisters(f));
		assertEquals(2, f.getParameter(0).getLength());
	}

	@Test
	public void eightBitXInputIsXLow() throws Exception {
		Function f = fn("0x8000", "8e 00 02 60"); // STX $0200 / RTS, X=1
		assertEquals(1, run());
		assertEquals(List.of("XLow"), ParamReturnAnalyzer.parameterRegisters(f));
		assertEquals(1, f.getParameter(0).getLength());
	}

	@Test
	public void eightBitAReturnWhenMIsOneAtEveryReturn() throws Exception {
		Function f = fn("0x8000", "a9 05 60"); // LDA #5 / RTS
		fn("0x8100", "20 00 80 8d 00 02 60"); // JSR / STA $0200 / RTS
		run();
		assertEquals("A", f.getReturn().getRegister().getName());
		assertEquals(1, f.getReturn().getLength());
	}

	@Test
	public void sixteenBitAReturnIsC() throws Exception {
		ctx("ctx_MF", 0x8000, 0x8fff, 0);
		Function f = fn("0x8000", "a9 05 00 60"); // LDA #5 / RTS
		fn("0x8100", "20 00 80 8d 00 02 60");
		run();
		assertEquals("C", f.getReturn().getRegister().getName());
		assertEquals(2, f.getReturn().getLength());
	}

	/** BEQ / LDA #5 / RTS / REP #$20 / LDA #7 / RTS: one 8-bit and one 16-bit return. */
	private Function mixedReturns() throws Exception {
		return fn("0x8000", "f0 03 a9 05 60 c2 20 a9 07 00 60");
	}

	@Test
	public void returnsDisagreeingOnMAreNarrowWhenCallersReadOnlyA() throws Exception {
		Function f = mixedReturns();
		fn("0x8100", "20 00 80 8d 00 02 60"); // JSR / STA $0200 (M=1) / RTS
		run();
		assertEquals("A", f.getReturn().getRegister().getName());
	}

	@Test
	public void returnsDisagreeingOnMAreWideWhenACallerReadsB() throws Exception {
		Function f = mixedReturns();
		fn("0x8100", "20 00 80 c2 20 8d 00 02 60"); // JSR / REP #$20 / STA $0200 / RTS
		run();
		assertEquals("C", f.getReturn().getRegister().getName());
	}

	/**
	 * The return register of an 8-bit-returning {@code callee} given what its caller does next. The
	 * caller switches widths with REP: the disassembler carries M/X through the JSR, so a width
	 * set only as context there would be overridden.
	 */
	private String returnOf(String callee, String afterCall) throws Exception {
		Function f = fn("0x8000", callee);
		fn("0x8100", "20 00 80 " + afterCall);
		run();
		Register r = f.getReturn().getRegister();
		return r == null ? null : r.getName();
	}

	private static final String WRITES_B = "a9 01 eb a9 05 60"; // LDA #1 / XBA / LDA #5 / RTS
	private static final String KEEPS_B = "a9 05 60"; // LDA #5 / RTS

	@Test
	public void eightBitReturnIsWideWhenTheCallerReadsAWrittenB() throws Exception {
		assertEquals("C", returnOf(WRITES_B, "c2 20 8d 00 02 60")); // REP #$20 / STA
	}

	@Test
	public void aTransferToA16BitIndexReadsB() throws Exception {
		assertEquals("C", returnOf(WRITES_B, "c2 10 aa 8e 00 02 60")); // REP #$10 / TAX
	}

	@Test
	public void aPassedThroughBIsNotAResult() throws Exception {
		assertEquals("A", returnOf(KEEPS_B, "c2 20 8d 00 02 60"));
	}

	@Test
	public void maskingOffBKeepsTheReturnNarrow() throws Exception {
		assertEquals("A", returnOf(WRITES_B, "c2 20 29 ff 00 8d 00 02 60")); // REP / AND #$00FF
	}

	@Test
	public void swappingBInAndReadingItIsWide() throws Exception {
		assertEquals("C", returnOf(WRITES_B, "eb 8d 00 02 60")); // XBA / STA
	}

	@Test
	public void swappingOnlyToClearBKeepsTheReturnNarrow() throws Exception {
		// XBA / LDA #0 / XBA / STA $0200
		assertEquals("A", returnOf(WRITES_B, "eb a9 00 eb 8d 00 02 60"));
	}

	@Test
	public void namedConventionSurvivesTheCommit() throws Exception {
		Function f = fn("0x8000", "8d 00 02 60");
		inTx(program, "convention", () -> {
			try {
				f.setCallingConvention("__dp_preserved");
				f.setStackPurgeSize(0);
			}
			catch (Exception e) {
				throw new AssertionError(e);
			}
		});
		assertEquals(1, run());
		assertEquals("__dp_preserved", f.getCallingConventionName());
		assertEquals(List.of("A"), ParamReturnAnalyzer.parameterRegisters(f));
		assertEquals(SourceType.ANALYSIS, f.getSignatureSource());
		long mod = program.getModificationNumber();
		assertEquals(1, run());
		assertEquals("a settled rerun mutates nothing", mod, program.getModificationNumber());
		// a later convention re-set (the DP/DBR analyzers do this) keeps the custom storage
		inTx(program, "reset", () -> {
			try {
				f.setCallingConvention("__dp_dbr_preserved");
			}
			catch (Exception e) {
				throw new AssertionError(e);
			}
		});
		assertEquals(List.of("A"), ParamReturnAnalyzer.parameterRegisters(f));
		assertEquals(SourceType.ANALYSIS, f.getSignatureSource());
	}

	@Test
	public void unknownConventionGetsTheDefault() throws Exception {
		Function f = fn("0x8000", "8d 00 02 60");
		assertEquals(1, run());
		assertEquals(program.getCompilerSpec().getDefaultCallingConvention().getName(),
			f.getCallingConventionName());
		assertFalse(f.getParameters().length == 0);
	}
}
