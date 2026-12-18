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
package retromachines.dataflow;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;

import java.util.Set;

import org.junit.Test;

import ghidra.program.database.ProgramBuilder;
import ghidra.program.database.ProgramDB;

import retromachines.support.AbstractBundledLanguageTest;
/**
 * {@link CellValueSet} (bead grm-gipk.34.5) on small synthetic programs. Code sits at
 * {@code $9000}; the probe is the final {@code NOP} (at the address the tests name).
 */
public class CellValueSetTest extends AbstractBundledLanguageTest {

	private static final String LANG = "6502:LE:16:default";

	private ProgramBuilder builder;

	private ProgramDB build(String hex) throws Exception {
		builder = newBuilder("Test", LANG);
		uninitializedRam(builder, ".ram", "0x0", 0x800);
		builder.createMemory(".text", "0x8000", 0x8000);
		builder.setBytes("0x9000", hex, true);
		builder.setBytes("0x9100", "60", true);
		return builder.getProgram();
	}

	private Set<Integer> at(ProgramDB program, long addr, long cell) {
		return CellValueSet.valuesBefore(program,
			program.getListing().getInstructionAt(builder.addr(String.format("0x%x", addr))), cell);
	}

	/** {@code LDA #5 / STA $e0 / NOP}: one definition. */
	@Test
	public void straightLineConstant() throws Exception {
		ProgramDB p = build("a9 05 85 e0 ea");
		assertEquals(Set.of(5), at(p, 0x9004, 0xe0));
	}

	/** The value moves through {@code TAY}/{@code TYA}, and a store elsewhere is stepped over. */
	@Test
	public void throughTransfersAndOtherStores() throws Exception {
		ProgramDB p = build("a9 07 a8 a9 01 98 85 e0 85 e1 8d 00 03 ea");
		assertEquals(Set.of(7), at(p, 0x900d, 0xe0));
	}

	/** Two paths into a join define different values: the union. */
	@Test
	public void joinIsTheUnion() throws Exception {
		// 9000 LDA #1 / 9002 BEQ 9008 ... the path skipping the second definition keeps 1
		ProgramDB p = build("a9 01 f0 04 a9 02 85 e0 ea");
		// the store at 9006 is only on the fall-through path; the branch lands on the NOP at 9008
		assertNull("no store on the branch path", at(p, 0x9008, 0xe0));
		ProgramDB q = build("a9 01 85 e0 f0 04 a9 02 85 e0 ea");
		assertEquals(Set.of(1, 2), at(q, 0x900a, 0xe0));
	}

	/** A read-modify-write or an indexed store of the cell cannot be placed: decline. */
	@Test
	public void declinesWhenTheCellMayBeWrittenElsewhere() throws Exception {
		assertNull(at(build("a9 01 85 e0 e6 e0 ea"), 0x9006, 0xe0));
		assertNull(at(build("a9 01 85 e0 95 e0 ea"), 0x9006, 0xe0));
		assertNull(at(build("a9 01 85 e0 91 e2 ea"), 0x9006, 0xe0));
	}

	/** A call between the definition and the use may write the cell. */
	@Test
	public void declinesAcrossACall() throws Exception {
		assertNull(at(build("a9 01 85 e0 20 00 91 ea"), 0x9007, 0xe0));
	}

	/** The register is overwritten by something that is not a constant. */
	@Test
	public void declinesAnUnknownRegisterWrite() throws Exception {
		assertNull(at(build("a5 10 85 e0 ea"), 0x9004, 0xe0));
		assertNull(at(build("a9 01 69 01 85 e0 ea"), 0x9006, 0xe0));
	}

	/** A loop that passes through the definition contributes nothing extra. */
	@Test
	public void aLoopThroughTheDefinitionIsFine() throws Exception {
		// 9000 LDA #3 / 9002 STA $e0 / 9004 DEX / 9005 BNE 9004 / 9007 NOP
		ProgramDB p = build("a9 03 85 e0 ca d0 fd ea");
		assertEquals(Set.of(3), at(p, 0x9007, 0xe0));
	}

	/** A function entry can be reached from anywhere. */
	@Test
	public void declinesAtAFunctionEntry() throws Exception {
		ProgramDB p = build("a9 01 85 e0 ea");
		inTx(p, "fn", () -> {
			p.getFunctionManager().createFunction(null, builder.addr("0x9004"),
				new ghidra.program.model.address.AddressSet(builder.addr("0x9004"),
					builder.addr("0x9004")),
				ghidra.program.model.symbol.SourceType.USER_DEFINED);
		});
		assertNull(at(p, 0x9004, 0xe0));
	}
}
