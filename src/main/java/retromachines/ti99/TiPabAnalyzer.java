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

import java.io.IOException;

import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.data.CategoryPath;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataUtilities;
import ghidra.program.model.data.FileDataTypeManager;
import ghidra.program.model.data.StringDataType;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.util.CodeUnitInsertionException;
import ghidra.util.exception.CancelledException;
import ghidra.util.exception.InvalidInputException;
import ghidra.util.task.TaskMonitor;

import retromachines.descriptor.DescriptorResources;
import retromachines.support.AnalyzerCommentRecord;
import retromachines.support.AnalyzerGates;
import retromachines.support.AnalyzerLog;
import retromachines.support.AnnotationGuard;

/**
 * Types the constant file control blocks in a program or GROM and says what they ask for (bead grm-1.12.14). They are
 * found by their bytes, see {@link TiPab}: a program copies them to video RAM through a port, so no pointer leads to them.
 */
public class TiPabAnalyzer extends AbstractAnalyzer {

	private static final String NAME = "TI-99/4A File Control Blocks";
	private static final String DESCRIPTION =
		"Types constant file control blocks (PABs), with the name of the device and file (grm-1.12.14).";
	static final String MARKER = "PAB: ";
	private static final String ARCHIVE = "machines/ti994a.gdt";
	private static final String TYPE = "TI_PAB";

	/** Creates the analyzer. */
	public TiPabAnalyzer() {
		super(NAME, DESCRIPTION, AnalyzerType.BYTE_ANALYZER);
		// After the code is found, and before stock Ghidra makes strings of the names.
		setPriority(AnalysisPriority.REFERENCE_ANALYSIS.after());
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
		int found = 0;
		FileDataTypeManager archive = null;
		try {
			for (MemoryBlock block : program.getMemory().getBlocks()) {
				if (!block.isInitialized() || !set.intersects(block.getStart(), block.getEnd())) {
					continue;
				}
				byte[] bytes = new byte[(int) block.getSize()];
				block.getBytes(block.getStart(), bytes);
				for (int i = 0; i < bytes.length; i++) {
					monitor.checkCancelled();
					TiPab pab = TiPab.at(bytes, i);
					if (pab == null) {
						continue;
					}
					if (archive == null) {
						archive = DescriptorResources.openGdt(ARCHIVE);
					}
					if (apply(program, block.getStart().add(i), pab, archive.getDataType(CategoryPath.ROOT, TYPE))) {
						found++;
					}
					i += pab.length() - 1;
				}
			}
		}
		catch (IOException | MemoryAccessException e) {
			AnalyzerLog.warn(this, log, "File control blocks are not typed: " + e.getMessage());
		}
		finally {
			if (archive != null) {
				archive.close();
			}
		}
		if (found > 0) {
			AnalyzerLog.info(this, "typed " + found + " file control block(s)");
		}
		return true;
	}

	/** Leaves bytes alone that are code or have a type. */
	private static boolean apply(Program program, Address at, TiPab pab, DataType type) {
		Listing listing = program.getListing();
		Address name = at.add(TiPab.HEADER);
		if (type == null || !DataUtilities.isUndefinedRange(program, at, at.add(pab.length() - 1L))) {
			return false;
		}
		try {
			listing.clearCodeUnits(at, at.add(pab.length() - 1L), false);
			listing.createData(at, type);
			listing.createData(name, StringDataType.dataType, pab.name().length());
			AnnotationGuard.applyLabel(program, at, pab.label(), SourceType.ANALYSIS);
		}
		catch (CodeUnitInsertionException | InvalidInputException e) {
			return false;
		}
		AnalyzerCommentRecord.append(program, at, CommentType.EOL, MARKER + pab.describe(), MARKER);
		return true;
	}
}
