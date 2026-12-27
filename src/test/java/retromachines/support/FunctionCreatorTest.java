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
package retromachines.support;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import java.util.ArrayList;
import java.util.List;

import org.junit.Before;
import org.junit.Test;

import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.program.database.ProgramBuilder;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.pcode.EquateSymbol;
import ghidra.program.model.pcode.JumpTable;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.util.task.TaskMonitor;

/** Functions at the cases of a switch (grm-jil9, grm-1.12.37). */
public class FunctionCreatorTest extends AbstractBundledLanguageTest {

	private ProgramBuilder builder;
	private ProgramDB program;
	private Function switcher;

	/** CLR R1 / CLR R2 / JMP >6008 / RT / CLR R3 / RT at >6000, with cases >6004 and >6008. */
	@Before
	public void aFunctionWithASwitch() throws Exception {
		builder = newBuilder("creator", "TMS9900:BE:16:retro");
		builder.createMemory("ROM", "0x6000", 0x100);
		builder.setBytes("0x6000", "04 c1 04 c2 10 01 04 5b 04 c3 04 5b");
		builder.setBytes("0x6040", "04 c1 04 5b");
		builder.disassemble("0x6000", 12);
		builder.disassemble("0x6040", 4);
		switcher = builder.createEmptyFunction("switcher", "0x6000", 12, null);
		program = builder.getProgram();
		inTx(program, "switch",
			() -> new JumpTable(at(0x6002), new ArrayList<>(List.of(at(0x6004), at(0x6008))), true,
				EquateSymbol.FORMAT_DEFAULT).writeOverride(switcher));
	}

	@Test
	public void onlyACaseLabelIsNamedInsideAFunction() throws Exception {
		inTx(program, "labels", () -> {
			program.getSymbolTable()
					.createLabel(at(0x6006), "loop", switcher, SourceType.USER_DEFINED);
			program.getSymbolTable().createLabel(at(0x6040), "shared", SourceType.USER_DEFINED);
		});
		assertTrue(FunctionCreator.isNamedInsideAFunction(program, at(0x6008)));
		assertFalse(FunctionCreator.isNamedInsideAFunction(program, at(0x6006)));
		assertFalse(FunctionCreator.isNamedInsideAFunction(program, at(0x6040)));
		assertFalse("no label", FunctionCreator.isNamedInsideAFunction(program, at(0x600a)));
	}

	/** If this fails, Ghidra may have fixed its command, and the helper may not be needed. */
	@Test
	public void theStockCommandCutsTheSwitchAndFails() {
		inTx(program, "stock", () -> assertFalse(
			new CreateFunctionCmd(at(0x6008)).applyTo(program, TaskMonitor.DUMMY)));
		assertNull(function(0x6008));
		assertFalse("cut", switcher.getBody().contains(at(0x6008)));
	}

	@Test
	public void aCaseBecomesAFunctionAndKeepsItsLabel() {
		create(0x6008, null);
		checkCase(0x6008, "CASE_6008");
		assertFalse(switcher.getBody().contains(at(0x6008)));
	}

	@Test
	public void aGivenNameIsUsed() {
		create(0x6008, "handler");
		checkCase(0x6008, "handler");
	}

	@Test
	public void aDefaultNameIsNotAName() {
		create(0x6008, "FUN_6008");
		checkCase(0x6008, "CASE_6008");
	}

	/** The stock command makes a thunk by another path, which reads the label again. */
	@Test
	public void aCaseThatIsAJumpBecomesAThunk() {
		create(0x6008, null);
		create(0x6004, null);
		checkCase(0x6004, "CASE_6004");
		assertTrue(function(0x6004).isThunk());
	}

	@Test
	public void aScheduledOne() {
		inTx(program, "schedule", () -> {
			FunctionCreator.schedule(program, at(0x6008));
			AutoAnalysisManager.getAnalysisManager(program).startAnalysis(TaskMonitor.DUMMY);
		});
		checkCase(0x6008, "CASE_6008");
	}

	/** Nothing is there to make a function of, so the global label goes away again. */
	@Test
	public void aFailureLeavesNoLabel() throws Exception {
		inTx(program, "far case",
			() -> new JumpTable(at(0x6002), new ArrayList<>(List.of(at(0x7000))), true,
				EquateSymbol.FORMAT_DEFAULT).writeOverride(switcher));
		inTx(program, "create", () -> assertFalse(
			FunctionCreator.create(program, at(0x7000), TaskMonitor.DUMMY)));
		assertNull(function(0x7000));
		assertFalse(program.getSymbolTable().getSymbols("CASE_7000").hasNext());
	}

	@Test
	public void anOrdinaryEntryIsAsInStock() {
		create(0x6040, null);
		assertEquals("FUN_6040", function(0x6040).getName());
		assertEquals(SourceType.DEFAULT, function(0x6040).getSymbol().getSource());
	}

	private void create(long entry, String name) {
		inTx(program, "create", () -> assertTrue(FunctionCreator.create(program, name, at(entry),
			SourceType.ANALYSIS, TaskMonitor.DUMMY)));
	}

	private void checkCase(long entry, String name) {
		assertEquals(name, function(entry).getName());
		assertTrue(function(entry).getParentNamespace().isGlobal());
		int cases = 0;
		for (Symbol s : program.getSymbolTable().getSymbols(at(entry))) {
			cases += s.getName().startsWith("case_") ? 1 : 0;
		}
		assertEquals("the switch keeps its case", 1, cases);
	}

	private Function function(long entry) {
		return program.getFunctionManager().getFunctionAt(at(entry));
	}

	private Address at(long offset) {
		return builder.addr(offset);
	}
}
