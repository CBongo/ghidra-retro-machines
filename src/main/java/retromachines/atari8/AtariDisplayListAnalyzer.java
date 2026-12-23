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

import java.util.ArrayList;
import java.util.List;

import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressOverflowException;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.data.AbstractStringDataType;
import ghidra.program.model.data.ArrayDataType;
import ghidra.program.model.data.ByteDataType;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataUtilities;
import ghidra.program.model.data.StructureDataType;
import ghidra.program.model.data.WordDataType;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.ByteMemBufferImpl;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.util.CodeUnitInsertionException;
import ghidra.util.exception.CancelledException;
import ghidra.util.exception.InvalidInputException;
import ghidra.util.task.TaskMonitor;

import retromachines.banking.BankContext;
import retromachines.banking.BankState;
import retromachines.data.AtariColorScreenStringDataType;
import retromachines.data.AtariScreenStringDataType;
import retromachines.descriptor.DescriptorHints;
import retromachines.support.AnalyzerCommentRecord;
import retromachines.support.AnalyzerLog;

/**
 * Types the ANTIC display lists a program shows (bead grm-1.11.12). A list is found from constants
 * stored in the OS's pointer, {@code SDLSTL/SDLSTH $0230}, or the chip's own, {@code DLISTL/DLISTH
 * $D402}, and taken only if {@link AnticDisplayList} accepts its bytes. Each instruction gets a type
 * and a comment, and screen memory and jump targets get references.
 */
public class AtariDisplayListAnalyzer extends AbstractAnalyzer {

	private static final String NAME = "Atari Display Lists";
	private static final String DESCRIPTION =
		"Types and comments the ANTIC display lists whose address a program stores as constants in " +
			"SDLSTL ($0230) or DLISTL ($D402), and refers to the screen memory they show.";

	private static final int[] POINTERS = { 0x0230, 0xD402 };

	private static final String XE_MAP = AtariProgramLoader.Machine.XE.mapPath();
	/** Port B bits on a 130XE: 0 = ANTIC sees extended memory at $4000-$7FFF, in the bank of bits 2-3. */
	private static final int ANTIC_MAIN = 0x20;
	private static final int BANK = 0x0C;

	/** Creates the analyzer. */
	public AtariDisplayListAnalyzer() {
		super(NAME, DESCRIPTION, AnalyzerType.INSTRUCTION_ANALYZER);
		setPriority(AnalysisPriority.REFERENCE_ANALYSIS.after().after());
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
		for (Instruction in : program.getListing().getInstructions(set, true)) {
			monitor.checkCancelled();
			for (int cell : POINTERS) {
				if (StoredPointer.isWrite(in, cell)) {
					int target = StoredPointer.completedBy(program, cell, in, monitor);
					Address start = target < 0 ? null : StoredPointer.locate(program, target, in);
					if (start != null) {
						mark(program, start, in, log);
					}
				}
			}
		}
		return true;
	}

	private void mark(Program program, Address start, Instruction site, MessageLog log) {
		AddressSpace space = start.getAddressSpace();
		List<AnticDisplayList.Instruction> list =
			AnticDisplayList.decode((int) start.getOffset(), a -> byteAt(program, space.getAddress(a)));
		if (list == null) {
			return;
		}
		Listing listing = program.getListing();
		Data there = listing.getDefinedDataAt(start);
		boolean done = there != null && 
			!AnalyzerCommentRecord.recorded(program, start, CommentType.PRE).isEmpty();
		if (!done) {
			for (AnticDisplayList.Instruction in : list) {
				for (int i = 0; i < in.length(); i++) {
					Address a = space.getAddress(in.address() + i);
					if (listing.getInstructionContaining(a) != null ||
						listing.getDefinedDataContaining(a) != null) {
						AnalyzerLog.info(this, "display list " + start + " set at " +
							site.getMinAddress() + " overlaps something already defined at " + a);
						return;
					}
				}
			}
			try {
				AddressSpace antic = anticSpace(program, site);
				type(program, space, list, antic);
				typeText(program, list, antic, log);
			}
			catch (CodeUnitInsertionException e) {
				log.appendMsg(NAME + ": could not type the list at " + start + ": " + e.getMessage());
				return;
			}
			label(program, start, log);
			AnalyzerCommentRecord.set(program, start, CommentType.PRE,
				"ANTIC display list, set at " + site.getMinAddress() + " (grm-1.11.12)");
			AnalyzerLog.info(this, "display list " + start + ", " + list.size() +
				" instructions (set at " + site.getMinAddress() + ")");
		}
		program.getReferenceManager().addMemoryReference(site.getMinAddress(), start, RefType.DATA,
			SourceType.ANALYSIS, -1);
	}

	/** Types each instruction, a run of equal one-byte instructions as one array. */
	private static void type(Program program, AddressSpace space,
			List<AnticDisplayList.Instruction> list, AddressSpace antic)
			throws CodeUnitInsertionException {
		Listing listing = program.getListing();
		for (int i = 0; i < list.size(); i++) {
			AnticDisplayList.Instruction in = list.get(i);
			Address at = space.getAddress(in.address());
			if (in.operand() >= 0) {
				listing.createData(at, operandType());
				comment(program, at, in.describe());
				Address target = target(program, in.isJump() ? space : antic, in.operand());
				if (target != null) {
					program.getReferenceManager().addMemoryReference(at.add(1), target, RefType.DATA,
						SourceType.ANALYSIS, 0);
				}
				continue;
			}
			int run = 1;
			while (i + run < list.size() && list.get(i + run).opcode() == in.opcode() &&
				list.get(i + run).address() == in.address() + run) {
				run++;
			}
			DataType one = ByteDataType.dataType;
			listing.createData(at, run == 1 ? one : new ArrayDataType(one, run, 1));
			comment(program, at, (run == 1 ? "" : run + " x ") + in.describe());
			i += run - 1;
		}
	}

	/** Types the lines of screen memory that a text mode shows and that read as words (grm-1.11.10). */
	private static void typeText(Program program, List<AnticDisplayList.Instruction> list,
			AddressSpace antic, MessageLog log) {
		for (AnticDisplayList.Line line : AnticDisplayList.screenLines(list)) {
			Address at = line.isText() ? target(program, antic, line.address()) : null;
			if (at == null) {
				continue;
			}
			byte[] bytes = new byte[line.length()];
			Address end;
			try {
				end = at.addNoWrap(bytes.length - 1);
				if (program.getMemory().getBytes(at, bytes) != bytes.length) {
					continue;
				}
			}
			catch (MemoryAccessException | AddressOverflowException e) {
				continue; // the program fills this line when it runs
			}
			AbstractStringDataType type = line.isColorText() ? AtariColorScreenStringDataType.dataType
					: AtariScreenStringDataType.dataType;
			String text = type.getStringDataInstance(
				new ByteMemBufferImpl(at, bytes, false), type.getDefaultSettings(), bytes.length)
					.getStringValue();
			if (text != null && AtariText.isWords(text) &&
				DataUtilities.isUndefinedRange(program, at, end)) {
				AtariStringAnalyzer.create(program, at, type, bytes.length, log);
			}
		}
	}

	private static void comment(Program program, Address at, String text) {
		AnalyzerCommentRecord.set(program, at, CommentType.EOL, text);
	}

	private static DataType operandType() {
		StructureDataType t = new StructureDataType("ANTIC_INSTRUCTION", 0);
		t.add(ByteDataType.dataType, "opcode", null);
		t.add(WordDataType.dataType, "address", null);
		return t;
	}

	/** {@code offset} in {@code preferred} if memory is there, else in the base space, else null. */
	private static Address target(Program program, AddressSpace preferred, int offset) {
		List<AddressSpace> spaces = new ArrayList<>();
		if (preferred != null) {
			spaces.add(preferred);
		}
		spaces.add(program.getAddressFactory().getDefaultAddressSpace());
		for (AddressSpace s : spaces) {
			Address a = s.getAddress(offset);
			if (program.getMemory().contains(a)) {
				return a;
			}
		}
		return null;
	}

	/**
	 * The extended bank ANTIC sees on a 130XE when the list is set up, or null for main memory or
	 * when port B is not known there. ANTIC has its own switch, so the CPU's view does not say.
	 */
	private static AddressSpace anticSpace(Program program, Instruction site) {
		if (!XE_MAP.equals(DescriptorHints.programInfoString(program,
			DescriptorHints.MAP_PATH_PROPERTY))) {
			return null;
		}
		BankContext context = BankContext.forProgram(program);
		BankState state = context == null ? null : context.stateBefore(site);
		int needed = ANTIC_MAIN | BANK;
		if (state == null || (state.knownMask() & needed) != needed ||
			(state.bits() & ANTIC_MAIN) != 0) {
			return null;
		}
		MemoryBlock bank = program.getMemory().getBlock("XRAM_" + ((state.bits() & BANK) >> 2));
		return bank == null ? null : bank.getStart().getAddressSpace();
	}

	private static int byteAt(Program program, Address a) {
		try {
			return program.getMemory().getByte(a) & 0xFF;
		}
		catch (MemoryAccessException e) {
			return -1;
		}
	}

	private static void label(Program program, Address start, MessageLog log) {
		Symbol existing = program.getSymbolTable().getPrimarySymbol(start);
		if (existing != null && existing.getSource() != SourceType.DEFAULT) {
			return;
		}
		try {
			boolean taken = program.getSymbolTable().getSymbols("display_list").hasNext();
			program.getSymbolTable().createLabel(start,
				taken ? String.format("display_list_%04x", start.getOffset()) : "display_list",
				SourceType.ANALYSIS);
		}
		catch (InvalidInputException e) {
			log.appendMsg(NAME + ": could not label " + start + ": " + e.getMessage());
		}
	}
}
