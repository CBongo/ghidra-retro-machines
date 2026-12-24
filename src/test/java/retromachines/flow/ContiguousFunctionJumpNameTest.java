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

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import java.util.ArrayList;
import java.util.List;

import org.junit.Test;

import ghidra.program.database.ProgramBuilder;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.pcode.EquateSymbol;
import ghidra.program.model.pcode.JumpTable;
import ghidra.program.model.symbol.SourceType;

import retromachines.support.AbstractBundledLanguageTest;

/** Where {@link ContiguousFunctionJumpAnalyzer} must not start to make a function (grm-1.12.37). */
public class ContiguousFunctionJumpNameTest extends AbstractBundledLanguageTest {

	@Test
	public void aCaseOfAnOverrideCannotNameAFunction() throws Exception {
		ProgramBuilder builder = newBuilder("contiguous", "TMS9900:BE:16:retro");
		builder.createMemory("ROM", "0x6000", 0x100);
		Function f = builder.createEmptyFunction("switcher", "0x6000", 0x40, null);
		ProgramDB program = builder.getProgram();
		Address one = builder.addr("0x6010");
		Address local = builder.addr("0x6020");
		Address global = builder.addr("0x6030");
		int tx = program.startTransaction("labels");
		new JumpTable(builder.addr("0x6004"), new ArrayList<>(List.of(one)), true, EquateSymbol.FORMAT_DEFAULT)
				.writeOverride(f);
		program.getSymbolTable().createLabel(local, "loop", f, SourceType.USER_DEFINED);
		program.getSymbolTable().createLabel(global, "shared", SourceType.USER_DEFINED);
		program.endTransaction(tx, true);

		assertTrue(ContiguousFunctionJumpAnalyzer.isNamedInsideAFunction(program, one));
		assertFalse(ContiguousFunctionJumpAnalyzer.isNamedInsideAFunction(program, local));
		assertFalse(ContiguousFunctionJumpAnalyzer.isNamedInsideAFunction(program, global));
		assertFalse("no label", ContiguousFunctionJumpAnalyzer.isNamedInsideAFunction(program, builder.addr("0x6038")));
	}
}
