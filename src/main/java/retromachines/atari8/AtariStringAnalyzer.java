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
package retromachines.atari8;

import java.util.List;
import java.util.function.IntUnaryOperator;

import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressRange;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataUtilities;
import ghidra.program.model.data.DataUtilities.ClearDataMode;
import ghidra.program.model.data.Undefined;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.util.CodeUnitInsertionException;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

import retromachines.data.AtasciiStringDataType;
import retromachines.support.AnalyzerLog;

/**
 * Types Atari text (bead grm-1.11.10): lines that end in {@code $9B}, CIO device names, and tables of
 * words whose last character is inverse. {@link AtariText} has the rules. Text in screen code is found
 * by {@link AtariDisplayListAnalyzer} instead, and plain ASCII by Ghidra's own string analyzer.
 */
public class AtariStringAnalyzer extends AbstractAnalyzer {

	private static final String NAME = "Atari Strings";
	private static final String DESCRIPTION =
		"Types ATASCII text: lines that end in $9B, CIO device names such as \"E:\", and tables of " +
			"words whose last character has bit 7 set.";

	/** Creates the analyzer. */
	public AtariStringAnalyzer() {
		super(NAME, DESCRIPTION, AnalyzerType.BYTE_ANALYZER);
		// After code discovery, and ahead of Ghidra's ASCII string analyzer, which would leave out the
		// end-of-line character.
		setPriority(AnalysisPriority.DATA_TYPE_PROPOGATION.after());
		setDefaultEnablement(true);
		setSupportsOneTimeAnalysis();
	}

	@Override
	public boolean canAnalyze(Program program) {
		return AtariProgramLoader.NAME.equals(program.getExecutableFormat());
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
			throws CancelledException {
		AddressSet search = new AddressSet();
		for (MemoryBlock block : program.getMemory().getBlocks()) {
			if (block.isInitialized() && !block.isMapped()) {
				search.add(block.getStart(), block.getEnd());
			}
		}
		int count = 0;
		for (AddressRange range : search.intersect(set).getAddressRanges()) {
			AddressSpace space = range.getAddressSpace();
			IntUnaryOperator read = a -> undefinedByte(program, space, range, a);
			int last = (int) range.getMaxAddress().getOffset();
			int at = (int) range.getMinAddress().getOffset();
			while (at <= last) {
				monitor.checkCancelled();
				int line = AtariText.lineLength(at, read);
				List<Integer> lengths = line > 0 ? List.of(line) : AtariText.tableLengths(at, read);
				if (lengths.isEmpty()) {
					at++;
				}
				for (int length : lengths) {
					if (create(program, space.getAddress(at), AtasciiStringDataType.dataType, length,
						log)) {
						count++;
					}
					at += length;
				}
			}
		}
		if (count > 0) {
			AnalyzerLog.info(this, "typed " + count + " ATASCII strings");
		}
		return true;
	}

	/** The byte at {@code offset}, or -1 outside {@code range} or where something is defined. */
	private static int undefinedByte(Program program, AddressSpace space, AddressRange range,
			int offset) {
		if (offset > range.getMaxAddress().getOffset()) {
			return -1;
		}
		Address a = space.getAddress(offset);
		CodeUnit there = program.getListing().getCodeUnitContaining(a);
		if (!(there instanceof Data d) ||
			(d.isDefined() && !Undefined.isUndefined(d.getDataType()))) {
			return -1;
		}
		try {
			return program.getMemory().getByte(a) & 0xFF;
		}
		catch (MemoryAccessException e) {
			return -1;
		}
	}

	/**
	 * Types text at {@code at}. Ghidra leaves an {@code undefined1} on a byte that code refers to, as
	 * the start of a string usually is; that is replaced.
	 */
	static boolean create(Program program, Address at, DataType type, int length, MessageLog log) {
		try {
			DataUtilities.createData(program, at, type, length,
				ClearDataMode.CLEAR_ALL_UNDEFINED_CONFLICT_DATA);
			return true;
		}
		catch (CodeUnitInsertionException e) {
			log.appendMsg(NAME + ": could not type the text at " + at + ": " + e.getMessage());
			return false;
		}
	}
}
