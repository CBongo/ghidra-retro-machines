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

import java.util.function.IntUnaryOperator;

import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressRange;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataUtilities;
import ghidra.program.model.data.DataUtilities.ClearDataMode;
import ghidra.program.model.data.PascalString255DataType;
import ghidra.program.model.data.StringDataType;
import ghidra.program.model.data.Undefined;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.util.CodeUnitInsertionException;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

import retromachines.data.TiScreenPascalStringDataType;
import retromachines.data.TiScreenStringDataType;
import retromachines.support.AnalyzerGates;
import retromachines.support.AnalyzerLog;

/**
 * Types the text of TI-99/4A programs whose length something gives (bead grm-1.12.16): the text of a GPL {@code FMT}, the
 * bytes that a GPL {@code MOVE} copies out of GROM, and text after a byte with its length. {@link TmsPortsAnalyzer} adds
 * the text that machine code passes to a routine. {@link TiText} has the rules.
 */
public class TiStringAnalyzer extends AbstractAnalyzer {

	private static final String NAME = "TI-99/4A Strings";
	private static final String DESCRIPTION =
		"Types text whose length is given by a GPL FMT or MOVE or by the byte before it, in ASCII or as " +
			"BASIC keeps it on the screen, >60 higher (grm-1.12.16).";
	/** GPL MOVE of a constant number of bytes from a constant GROM address. */
	private static final int MOVE_MASK = 0xE7;
	private static final int MOVE = 0x21;

	/** Creates the analyzer. */
	public TiStringAnalyzer() {
		super(NAME, DESCRIPTION, AnalyzerType.BYTE_ANALYZER);
		// After code discovery and TiPabAnalyzer, and ahead of Ghidra's ASCII string analyzer.
		setPriority(AnalysisPriority.DATA_TYPE_PROPOGATION.after());
		setDefaultEnablement(true);
		setSupportsOneTimeAnalysis();
	}

	@Override
	public boolean canAnalyze(Program program) {
		return AnalyzerGates.isTms9900(program) || AnalyzerGates.isGpl(program);
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
			throws CancelledException {
		int count = 0;
		if (AnalyzerGates.isGpl(program)) {
			for (Instruction ins : program.getListing().getInstructions(set, true)) {
				monitor.checkCancelled();
				count += ofInstruction(program, ins) ? 1 : 0;
			}
		}
		AddressSet search = new AddressSet();
		for (MemoryBlock block : program.getMemory().getBlocks()) {
			if (block.isInitialized() && !block.isMapped()) {
				search.add(block.getStart(), block.getEnd());
			}
		}
		for (AddressRange range : search.intersect(set).getAddressRanges()) {
			Address base = range.getMinAddress();
			IntUnaryOperator read = undefined(program, base);
			int length = (int) range.getLength();
			for (int at = 0; at < length; at++) {
				monitor.checkCancelled();
				TiText.Form form = TiText.counted(at, read);
				if (form != null) {
					int size = 1 + read.applyAsInt(at);
					if (create(program, base.add(at), form == TiText.Form.ASCII ? PascalString255DataType.dataType
							: TiScreenPascalStringDataType.dataType, size)) {
						count++;
						at += size - 1;
					}
				}
			}
		}
		if (count > 0) {
			AnalyzerLog.info(this, "typed " + count + " text(s)");
		}
		return true;
	}

	/** Types the text of an FMT item, or what a MOVE copies. */
	private static boolean ofInstruction(Program program, Instruction ins) {
		try {
			String name = ins.getMnemonicString();
			if (name.equals("HTEXT") || name.equals("VTEXT")) {
				Address at = ins.getMaxAddress().next();
				int length = (ins.getByte(0) & 0x1F) + 1;
				if (at == null) {
					return false;
				}
				IntUnaryOperator read = undefined(program, at);
				// ASCII needs no proof here; higher codes can be the program's own characters.
				TiText.Form form = TiText.form(0, length, read) == TiText.Form.ASCII ? TiText.Form.ASCII
						: TiText.words(0, length, read);
				return create(program, at, form, length);
			}
			if (name.equals("MOVE") && (ins.getByte(0) & MOVE_MASK) == MOVE) {
				byte[] bytes = ins.getBytes();
				return ofLength(program, ins.getAddress().getNewAddress(TiFile.word(bytes, bytes.length - 2)),
					TiFile.word(bytes, 1));
			}
		}
		catch (MemoryAccessException e) {
			// no such bytes: no text
		}
		return false;
	}

	/** Types {@code length} bytes if they read as words, and nobody has typed them. */
	static boolean ofLength(Program program, Address at, int length) {
		return create(program, at, TiText.words(0, length, undefined(program, at)), length);
	}

	private static boolean create(Program program, Address at, TiText.Form form, int length) {
		return form != null && create(program, at,
			form == TiText.Form.ASCII ? StringDataType.dataType : TiScreenStringDataType.dataType, length);
	}

	private static boolean create(Program program, Address at, DataType type, int length) {
		try {
			DataUtilities.createData(program, at, type, length,
				ClearDataMode.CLEAR_ALL_UNDEFINED_CONFLICT_DATA);
			return true;
		}
		catch (CodeUnitInsertionException e) {
			return false;
		}
	}

	/** Reads bytes from {@code base} on; -1 where there is none, or where something is defined. */
	private static IntUnaryOperator undefined(Program program, Address base) {
		return offset -> {
			Address a = base.addWrap(offset);
			CodeUnit there = program.getListing().getCodeUnitContaining(a);
			if (!(there instanceof Data d) || (d.isDefined() && !Undefined.isUndefined(d.getDataType()))) {
				return -1;
			}
			try {
				return program.getMemory().getByte(a) & 0xFF;
			}
			catch (MemoryAccessException e) {
				return -1;
			}
		};
	}
}
