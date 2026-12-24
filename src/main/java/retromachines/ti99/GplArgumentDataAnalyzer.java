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

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.data.ByteDataType;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.ContextChangeException;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Program;
import ghidra.program.model.util.CodeUnitInsertionException;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

import retromachines.support.AnalyzerGates;
import retromachines.support.AnalyzerLog;

/**
 * Makes the argument bytes after each GPL {@code CALL} data before anything is disassembled (bead
 * grm-1.12.27). The disassembler then stops at them, and {@link GplInlineBytesAnalyzer} goes on after
 * them. Decoding them first and clearing them later leaves the code behind that they seemed to branch to.
 */
public class GplArgumentDataAnalyzer extends AbstractAnalyzer {

	private static final String NAME = "TI-99/4A GPL Argument Data";
	private static final String DESCRIPTION =
		"Marks the argument bytes after GPL CALLs as data before disassembly, following the code from the " +
			"program's entry points (grm-1.12.27).";

	public GplArgumentDataAnalyzer() {
		super(NAME, DESCRIPTION, AnalyzerType.BYTE_ANALYZER);
		setPriority(AnalysisPriority.BLOCK_ANALYSIS.before());
		setDefaultEnablement(true);
	}

	@Override
	public boolean canAnalyze(Program program) {
		return AnalyzerGates.isGpl(program);
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
			throws CancelledException {
		List<Address> entries = new ArrayList<>();
		program.getSymbolTable().getExternalEntryPointIterator().forEachRemaining(a -> {
			if (a.getAddressSpace().equals(program.getAddressFactory().getDefaultAddressSpace())) {
				entries.add(a);
			}
		});
		GplInlineBytes counter = new GplInlineBytes(program);
		Map<Address, Integer> sites = counter.sites(entries);
		// The disassembler can meet such a BR as a function's start before it meets the BR in front of it,
		// and would then have two readings of it.
		Register clear = program.getRegister("clear");
		for (Address br : counter.unconditional()) {
			if (program.getListing().getInstructionContaining(br) != null) {
				continue;
			}
			try {
				program.getProgramContext().setValue(clear, br, br, BigInteger.ONE);
			}
			catch (ContextChangeException e) {
				throw new AssertionError(e); // only where there is an instruction
			}
		}
		int laid = 0;
		for (Map.Entry<Address, Integer> site : sites.entrySet()) {
			monitor.checkCancelled();
			for (int i = 0; i < site.getValue(); i++) {
				Address at = site.getKey().add(i);
				Data there = program.getListing().getDataAt(at);
				if (there == null || there.isDefined()) {
					continue; // code, or somebody's data
				}
				try {
					program.getListing().createData(at, ByteDataType.dataType);
					laid++;
				}
				catch (CodeUnitInsertionException e) {
					break;
				}
			}
		}
		if (laid > 0) {
			AnalyzerLog.info(this, "marked the arguments of " + sites.size() + " call(s), " + laid +
				" bytes");
		}
		return true;
	}
}
