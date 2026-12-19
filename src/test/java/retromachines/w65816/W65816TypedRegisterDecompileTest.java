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

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

import java.math.BigInteger;

import org.junit.Before;
import org.junit.Test;

import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeConflictHandler;
import ghidra.program.model.data.FileDataTypeManager;
import ghidra.program.model.lang.Register;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.listing.CodeUnitFormat;
import ghidra.program.model.listing.CodeUnitFormatOptions;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.util.task.TaskMonitor;

import retromachines.descriptor.DescriptorHints;
import retromachines.descriptor.DescriptorResources;
import retromachines.support.AbstractProgramTest;

/**
 * grm-9nxj.88 follow-up: a register pair typed as a word/byte-pair union reads well in both
 * widths. A 16-bit {@code STA $4302} is one word store at the union's word member (the A1T of the
 * descriptor's SNES_DMA_CHANNEL struct); 8-bit stores to {@code $4302} and {@code $4303} resolve
 * to the byte members A1TL and A1TH. Runs the real decompiler against the shipped
 * {@code machines/snes.map}/{@code snes.gdt}.
 */
public class W65816TypedRegisterDecompileTest extends AbstractProgramTest {

	@Before
	public void setUp() throws Exception {
		builder = newBuilder("Test", "65816:LE:24:retro");
		builder.createMemory(".rom", "0x8000", 0x1000);
		builder.createMemory(".cpuio", "0x4200", 0x200);
		builder.createMemory(".low", "0x0", 0x2000);
		program = builder.getProgram();
		ctx("ctx_EF", 0);
		ctx("ctx_XF", 1);
		ctx("DBR", 0);
		ctx("DP", 0);
		inTx(program, "descriptor", () -> program.getOptions(Program.PROGRAM_INFO)
				.setString(DescriptorHints.MAP_PATH_PROPERTY, "machines/snes.map"));
		FileDataTypeManager gdt = DescriptorResources.openGdt("machines/snes.gdt");
		try {
			DataType t = gdt.getDataType("/SNES_DMA_CHANNEL");
			assertNotNull("SNES_DMA_CHANNEL in the archive", t);
			inTx(program, "type", () -> {
				DataType resolved = program.getDataTypeManager().resolve(t,
					DataTypeConflictHandler.DEFAULT_HANDLER);
				program.getListing().createData(addr(0x4300), resolved);
			});
		}
		finally {
			gdt.close();
		}
	}

	private void ctx(String name, int v) throws Exception {
		Register r = program.getLanguage().getRegister(name);
		inTx(program, "set " + name, () -> program.getProgramContext()
				.setValue(r, addr(0x8000), addr(0x8fff), BigInteger.valueOf(v)));
	}

	/** The operand as the listing shows it: resolved through its reference by CodeUnitFormat. */
	private static String listingOperand(Instruction ins) {
		return new CodeUnitFormat(CodeUnitFormatOptions.ShowBlockName.NEVER,
			CodeUnitFormatOptions.ShowNamespace.NEVER).getOperandRepresentationString(ins, 0);
	}

	/** What constant propagation records for an absolute operand: a data reference to it. */
	private void refTo(long from, long to) throws Exception {
		inTx(program, "ref", () -> program.getReferenceManager().addMemoryReference(addr(from),
			addr(to), RefType.WRITE, SourceType.ANALYSIS, 0));
	}

	/** Lays the code at $8000 as a function, runs the no-wrap analyzer over it, decompiles it. */
	private String compile(int m, String bytes) throws Exception {
		ctx("ctx_MF", m);
		builder.setBytes("0x8000", bytes, true);
		builder.disassemble("0x8000", bytes.split(" ").length, false);
		refTo(0x8002, 0x4302);
		if (m == 1) {
			refTo(0x8007, 0x4303);
		}
		int n = bytes.split(" ").length;
		inTx(program, "fn", () -> new CreateFunctionCmd(addr(0x8000)).applyTo(program));
		Function fn = program.getFunctionManager().getFunctionAt(addr(0x8000));
		assertNotNull(fn);
		AddressSet set = new AddressSet(addr(0x8000), addr(0x8000 + n));
		inTx(program, "nowrap", () -> new W65816NoWrapAnalyzer().added(program, set,
			TaskMonitor.DUMMY, new MessageLog()));
		DecompInterface ifc = new DecompInterface();
		try {
			assertTrue(ifc.getLastMessage(), ifc.openProgram(program));
			DecompileResults r = ifc.decompileFunction(fn, 60, TaskMonitor.DUMMY);
			assertTrue(r.getErrorMessage(), r.decompileCompleted());
			return r.getDecompiledFunction().getC();
		}
		finally {
			ifc.dispose();
		}
	}

	@Test
	public void sixteenBitStoreResolvesToTheWordMember() throws Exception {
		// LDA $10 ; STA $4302 ; RTS, M=0
		String c = compile(0, "a5 10 8d 02 43 60");
		Instruction sta = program.getListing().getInstructionAt(addr(0x8002));
		BigInteger nw = sta.getValue(program.getLanguage().getRegister("ctx_NW"), false);
		assertTrue("typed union word takes the word form", nw != null && nw.signum() != 0);
		assertTrue(c, c.contains(".A1T.w = ") && !c.contains("A1TL") && !c.contains("A1TH"));
		// the listing reads the operand through the struct field
		assertEquals("!$SNES_DMA_CHANNEL_004300.A1T", listingOperand(sta));
	}

	@Test
	public void eightBitStoresResolveToTheByteMembers() throws Exception {
		// LDA $10 ; STA $4302 ; LDA $11 ; STA $4303 ; RTS, M=1
		String c = compile(1, "a5 10 8d 02 43 a5 11 8d 03 43 60");
		Instruction lo = program.getListing().getInstructionAt(addr(0x8002));
		Instruction hi = program.getListing().getInstructionAt(addr(0x8007));
		assertTrue(c, c.contains(".A1T.b.A1TL = ") && c.contains(".A1T.b.A1TH = "));
		// the listing names the low byte by its field; the high byte is shown as the field + 1
		assertEquals("!$SNES_DMA_CHANNEL_004300.A1T", listingOperand(lo));
		assertEquals("!$SNES_DMA_CHANNEL_004300.A1T+1", listingOperand(hi));
	}
}
