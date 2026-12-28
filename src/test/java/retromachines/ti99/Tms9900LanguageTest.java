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
package retromachines.ti99;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;

import java.util.Set;
import java.util.TreeSet;

import org.junit.Before;
import org.junit.Test;

import ghidra.app.util.PseudoInstruction;
import ghidra.program.model.address.Address;
import ghidra.program.model.lang.InsufficientBytesException;
import ghidra.program.model.lang.InstructionPrototype;
import ghidra.program.model.lang.Language;
import ghidra.program.model.lang.ProcessorContextImpl;
import ghidra.program.model.lang.UnknownInstructionException;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.mem.ByteMemBufferImpl;
import ghidra.program.model.mem.MemBuffer;
import ghidra.program.model.symbol.FlowType;
import ghidra.program.model.symbol.RefType;

import retromachines.support.AbstractProgramTest;

/** Decoding, operand text and flow of the TMS9900 language (bead grm-1.12.2). */
public class Tms9900LanguageTest extends AbstractProgramTest {

	public static final String LANGUAGE_ID = "TMS9900:BE:16:retro";

	@Before
	public void setUp() throws Exception {
		builder = newBuilder("Test", LANGUAGE_ID);
		builder.createMemory("ram", "0x0", 0x10000);
		program = builder.getProgram();
	}

	private Instruction decode(String bytes) throws Exception {
		put(0xa000, bytes);
		builder.disassemble("0xa000", 2, false);
		return instructionAt("0xa000");
	}

	private void check(String bytes, String text) throws Exception {
		builder.clearCodeUnits("0xa000", "0xa00f", true);
		Instruction ins = decode(bytes);
		assertEquals(text, ins.toString());
		assertEquals(text, bytes.split(" ").length, ins.getLength());
	}

	/** The length the data manual's formats give a first word, or 0 if it is not an instruction. */
	private static int documentedLength(int w) {
		int source = (w & 0x3f) >= 0x20 && (w & 0x3f) < 0x30 ? 2 : 0;
		int dest = (w & 0xc00) == 0x800 ? 2 : 0;
		if (w >= 0x4000) {
			return 2 + source + dest; // two general operands
		}
		if (w >= 0x2000) {
			return 2 + source; // COC, CZC, XOR, XOP, LDCR, STCR, MPY, DIV
		}
		if (w >= 0x1000) {
			return 2; // jumps and single-bit CRU
		}
		if (w >= 0x0800) {
			return w < 0x0c00 ? 2 : 0; // shifts
		}
		if (w >= 0x0400) {
			return w < 0x0780 ? 2 + source : 0; // one general operand
		}
		if (w >= 0x0200 && w < 0x02e0) {
			return (w & 0x10) != 0 ? 0 : w < 0x02a0 ? 4 : 2; // immediates; STWP, STST
		}
		return switch (w) {
			case 0x02e0, 0x0300 -> 4; // LWPI, LIMI
			case 0x0340, 0x0360, 0x0380, 0x03a0, 0x03c0, 0x03e0 -> 2;
			default -> 0;
		};
	}

	@Test
	public void everyWordDecodesExactlyAsTheManualSays() throws Exception {
		Language lang = program.getLanguage();
		Address at = addr(0xa000);
		Set<String> mnemonics = new TreeSet<>();
		StringBuilder bad = new StringBuilder();
		for (int w = 0; w < 0x10000; w++) {
			byte[] bytes = { (byte) (w >> 8), (byte) w, 0x20, 0x00, 0x21, 0x00 };
			int length;
			try {
				MemBuffer mem = new ByteMemBufferImpl(at, bytes, true);
				ProcessorContextImpl context = new ProcessorContextImpl(lang);
				InstructionPrototype proto = lang.parse(mem, context, false);
				length = proto.getLength();
				mnemonics.add(
					new PseudoInstruction(program, at, proto, mem, context).getMnemonicString());
			}
			catch (UnknownInstructionException | InsufficientBytesException e) {
				length = 0;
			}
			if (length != documentedLength(w) && bad.length() < 500) {
				bad.append(String.format(" %04X:%d,want %d", w, length, documentedLength(w)));
			}
		}
		assertEquals("", bad.toString());
		assertEquals(mnemonics.toString(), 69, mnemonics.size());
	}

	@Test
	public void operandText() throws Exception {
		check("c0 41", "MOV R1,R1");
		check("d0 91", "MOVB *R1,R2");
		check("dc 70", "MOVB *R0+,*R1+");
		check("c8 01 83 04", "MOV R1,@0x8304");
		check("c8 20 83 02 22 02", "MOV @0x8302,@0x2202");
		check("c8 a1 00 02 00 04", "MOV @0x2(R1),@0x4(R2)");
		check("c0 60 83 03", "MOV @0x8303,R1"); // odd: shown as written
		check("38 81", "MPY R1,R2");
		check("0a 11", "SLA R1,0x1");
		check("0a 01", "SLA R1,0x0");
		check("02 01 12 34", "LI R1,0x1234");
		check("02 e0 83 00", "LWPI 0x8300");
		check("1d ff", "SBO -0x1");
		check("30 c1", "LDCR R1,0x3");
		check("34 01", "STCR R1,0x0");
		check("2c 51", "XOP *R1,0x1");
		check("04 5b", "B *R11");
		check("04 20 21 00", "BLWP @0x2100");
		check("03 80", "RTWP");
	}

	private FlowType flow(String bytes) throws Exception {
		builder.clearCodeUnits("0xa000", "0xa00f", true);
		return decode(bytes).getFlowType();
	}

	@Test
	public void flowTypes() throws Exception {
		assertEquals(RefType.UNCONDITIONAL_CALL, flow("06 a0 b0 00")); // BL @>B000
		assertEquals(RefType.COMPUTED_CALL, flow("06 91")); // BL *R1
		assertEquals(RefType.COMPUTED_CALL, flow("04 20 21 00")); // BLWP @>2100
		assertEquals(RefType.UNCONDITIONAL_JUMP, flow("04 60 b0 00")); // B @>B000
		assertEquals(RefType.COMPUTED_JUMP, flow("04 52")); // B *R2
		assertEquals(RefType.TERMINATOR, flow("04 5b")); // B *R11
		assertEquals(RefType.TERMINATOR, flow("03 80")); // RTWP
		assertEquals(RefType.CONDITIONAL_JUMP, flow("13 04")); // JEQ
		assertEquals(RefType.FALL_THROUGH, flow("3c 81")); // DIV jumps only to the next instruction
	}

	@Test
	public void targets() throws Exception {
		assertEquals(addr(0xa000), decode("10 ff").getFlows()[0]); // JMP $
		builder.clearCodeUnits("0xa000", "0xa00f", true);
		assertEquals(addr(0xb000), decode("06 a0 b0 00").getFlows()[0]);
	}

	@Test
	public void lwpiSetsTheKnownWorkspaceForWhatFollows() throws Exception {
		put(0xa000, "02 e0 83 00 c0 41 04 5b");
		builder.disassemble("0xa000", 8, true);
		var cwp = program.getLanguage().getRegister("cwp");
		assertNotNull(cwp);
		assertEquals(0x8300,
			program.getProgramContext().getValue(cwp, addr(0xa006), false).intValue());
	}
}
