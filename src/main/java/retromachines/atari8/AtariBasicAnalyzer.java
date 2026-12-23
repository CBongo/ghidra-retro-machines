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

import java.io.IOException;
import java.util.List;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.docking.settings.FormatSettingsDefinition;
import ghidra.framework.options.Options;
import ghidra.program.database.mem.FileBytes;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.data.ArrayDataType;
import ghidra.program.model.data.ByteDataType;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataUtilities;
import ghidra.program.model.data.WordDataType;
import ghidra.program.model.listing.BookmarkType;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.CancelledException;
import ghidra.util.exception.InvalidInputException;
import ghidra.util.task.TaskMonitor;

import retromachines.data.AtasciiStringDataType;
import retromachines.support.AnalyzerCommentRecord;
import retromachines.support.AnalyzerLog;

/**
 * Lists a SAVEd Atari BASIC program and marks the machine code it calls with USR (bead grm-1.11.9).
 * {@link AtariBasicProgram} reads the format; {@link AtariProgramLoader} placed it and recorded where.
 */
public class AtariBasicAnalyzer extends AbstractAnalyzer {

	private static final String NAME = "Atari BASIC Lister";
	private static final String DESCRIPTION =
		"Writes each line of a SAVEd Atari BASIC program as a comment, types its tables and text, and " +
			"marks machine code that USR calls, at a constant address or in a string.";
	private static final String CATEGORY = "Atari BASIC";

	/** Creates the analyzer. */
	public AtariBasicAnalyzer() {
		super(NAME, DESCRIPTION, AnalyzerType.BYTE_ANALYZER);
		// Early, so that code found here is what later analysis starts from, as for Microsoft BASIC.
		setPriority(AnalysisPriority.FORMAT_ANALYSIS.after());
		setDefaultEnablement(true);
		setSupportsOneTimeAnalysis();
	}

	@Override
	public boolean canAnalyze(Program program) {
		return lomem(program) >= 0;
	}

	/** Where the loader took LOMEM to be, or -1 when this is not a BASIC program. */
	private static int lomem(Program program) {
		Options info = program.getOptions(Program.PROGRAM_INFO);
		// contains() first: reading with a default would add the option.
		return info.contains(AtariProgramLoader.LOMEM_PROPERTY)
				? info.getInt(AtariProgramLoader.LOMEM_PROPERTY, -1) : -1;
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
			throws CancelledException {
		int lomem = lomem(program);
		AtariBasicProgram basic;
		try {
			// The loader stores the program file before any ROM image.
			FileBytes file = program.getMemory().getAllFileBytes().get(0);
			byte[] bytes = new byte[(int) file.getSize()];
			file.getOriginalBytes(0, bytes);
			basic = AtariBasicProgram.parse(bytes);
		}
		catch (IOException e) {
			log.appendMsg(NAME + ": could not read the program file: " + e.getMessage());
			return false;
		}
		if (basic == null) {
			return true;
		}
		Marker marker = new Marker(program, basic, lomem, log);
		marker.tables();
		for (AtariBasicProgram.Usr usr : basic.usrs()) {
			marker.call(usr, monitor);
		}
		for (AtariBasicProgram.Line line : basic.lines()) {
			monitor.checkCancelled();
			marker.line(line);
		}
		if (basic.problem() != null) {
			Address at = marker.address(basic.lines().get(basic.lines().size() - 1).all().offset());
			program.getBookmarkManager().setBookmark(at, BookmarkType.WARNING, CATEGORY,
				"The listing stops after this line: " + basic.problem());
		}
		AnalyzerLog.info(this, basic.lines().size() + " BASIC lines, " + basic.usrs().size() +
			" USR calls");
		return true;
	}

	/** Writes one program's facts into the listing, never over something already defined. */
	private record Marker(Program program, AtariBasicProgram basic, int lomem, MessageLog log) {

		Address address(int offset) {
			return base(basic.address(offset, lomem));
		}

		private Address base(int offset) {
			return program.getAddressFactory().getDefaultAddressSpace().getAddress(offset);
		}

		void tables() {
			List<AtariBasicProgram.Span> values = basic.values();
			for (int i = 0; i < basic.names().size(); i++) {
				AtariBasicProgram.Span name = basic.names().get(i);
				type(name, AtasciiStringDataType.dataType);
			}
			for (int i = 0; i < values.size(); i++) {
				if (type(values.get(i), bytes(values.get(i).length())) != null) {
					comment(values.get(i), CommentType.EOL, "variable " + basic.name(i));
				}
			}
			if (!basic.names().isEmpty()) {
				label(address(basic.names().get(0).offset()), "basic_names");
			}
			if (!values.isEmpty()) {
				label(address(values.get(0).offset()), "basic_values");
			}
			label(address(basic.lines().get(0).all().offset()), "basic_program");
		}

		void line(AtariBasicProgram.Line line) {
			int at = line.all().offset();
			comment(line.all(), CommentType.PRE, line.listing());
			Data number = type(new AtariBasicProgram.Span(at, 2), WordDataType.dataType);
			if (number != null) {
				FormatSettingsDefinition.DEF.setChoice(number, FormatSettingsDefinition.DECIMAL);
				comment(line.all(), CommentType.EOL, "line number");
			}
			for (AtariBasicProgram.Span text : line.text()) {
				type(text, AtasciiStringDataType.dataType);
			}
			// What is left of the line is lengths, tokens and numbers.
			int end = at + line.all().length();
			for (int from = at + 2; from < end;) {
				int to = from;
				while (to < end && isUndefined(to)) {
					to++;
				}
				if (to > from) {
					type(new AtariBasicProgram.Span(from, to - from), bytes(to - from));
				}
				from = Math.max(to, from + 1);
			}
		}

		private boolean isUndefined(int offset) {
			Address a = address(offset);
			return DataUtilities.isUndefinedRange(program, a, a);
		}

		void call(AtariBasicProgram.Usr usr, TaskMonitor monitor) {
			String where = "USR on line " + usr.line().number();
			if (usr.code() != null) {
				markCode(address(usr.code().offset()), "usr_line_" + usr.line().number(),
					"Machine code in a string, run by " + where, monitor);
				return;
			}
			if (usr.address() < 0) {
				note(usr, where + " calls an address that the program works out");
				return;
			}
			Address target = base(usr.address());
			MemoryBlock block = program.getMemory().getBlock(target);
			if (block != null && block.isInitialized()) {
				markCode(target, String.format("usr_%04x", usr.address()), "Called by " + where, monitor);
				return;
			}
			if (block != null) {
				label(target, String.format("usr_%04x", usr.address()));
				program.getSymbolTable().addExternalEntryPoint(target);
			}
			note(usr, String.format("%s calls $%04X, which is not in the file: the program or the OS puts " +
				"code there", where, usr.address()));
		}

		private void note(AtariBasicProgram.Usr usr, String text) {
			program.getBookmarkManager().setBookmark(address(usr.line().all().offset()),
				BookmarkType.NOTE, CATEGORY, text);
		}

		private void markCode(Address at, String name, String text, TaskMonitor monitor) {
			label(at, name);
			program.getSymbolTable().addExternalEntryPoint(at);
			new DisassembleCommand(at, null, true).applyTo(program, monitor);
			new CreateFunctionCmd(at).applyTo(program, monitor);
			AnalyzerCommentRecord.set(program, at, CommentType.PLATE, text);
		}

		private void label(Address at, String name) {
			if (program.getSymbolTable().getPrimarySymbol(at) != null) {
				return;
			}
			try {
				program.getSymbolTable().createLabel(at, name, SourceType.ANALYSIS);
			}
			catch (InvalidInputException e) {
				log.appendMsg(NAME + ": could not label " + at + ": " + e.getMessage());
			}
		}

		private void comment(AtariBasicProgram.Span at, CommentType type, String text) {
			AnalyzerCommentRecord.set(program, address(at.offset()), type, text);
		}

		private static DataType bytes(int length) {
			return length == 1 ? ByteDataType.dataType
					: new ArrayDataType(ByteDataType.dataType, length, 1);
		}

		/** The new data, or null when something is there already. */
		private Data type(AtariBasicProgram.Span span, DataType type) {
			Address at = address(span.offset());
			if (!DataUtilities.isUndefinedRange(program, at, at.add(span.length() - 1L)) ||
				!AtariStringAnalyzer.create(program, at, type, span.length(), log)) {
				return null;
			}
			return program.getListing().getDataAt(at);
		}
	}
}
