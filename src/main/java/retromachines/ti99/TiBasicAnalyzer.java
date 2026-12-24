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

import java.util.HashMap;
import java.util.Locale;
import java.util.Map;
import java.util.function.IntUnaryOperator;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.docking.settings.FormatSettingsDefinition;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.data.ArrayDataType;
import ghidra.program.model.data.ByteDataType;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataUtilities;
import ghidra.program.model.data.PointerDataType;
import ghidra.program.model.data.StringDataType;
import ghidra.program.model.data.WordDataType;
import ghidra.program.model.listing.BookmarkType;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.util.CodeUnitInsertionException;
import ghidra.util.exception.CancelledException;
import ghidra.util.exception.InvalidInputException;
import ghidra.util.task.TaskMonitor;

import retromachines.descriptor.DescriptorHints;
import retromachines.support.AnalyzerCommentRecord;
import retromachines.support.AnalyzerLog;

/**
 * Lists a program in TI BASIC or Extended BASIC and marks the machine code that it starts with CALL
 * LINK or hangs in the console's interrupt (bead grm-1.12.17). {@link TiBasicProgram} reads the
 * format; {@link TiProgramLoader} placed it and recorded where.
 */
public class TiBasicAnalyzer extends AbstractAnalyzer {

	private static final String NAME = "TI BASIC Lister";
	private static final String DESCRIPTION =
		"Writes each line of a TI BASIC or Extended BASIC program as a comment, types its line table and " +
			"text, and marks the machine code that CALL LINK starts (grm-1.12.17).";
	private static final String CATEGORY = "TI BASIC";
	/** A gap up to this long is what editing leaves. */
	private static final int SMALL_GAP = 7;

	/** Creates the analyzer. */
	public TiBasicAnalyzer() {
		super(NAME, DESCRIPTION, AnalyzerType.BYTE_ANALYZER);
		// Early, so that code found here is what later analysis starts from, as for the other BASICs.
		setPriority(AnalysisPriority.FORMAT_ANALYSIS.after());
		setDefaultEnablement(true);
		setSupportsOneTimeAnalysis();
	}

	@Override
	public boolean canAnalyze(Program program) {
		return table(program) != null;
	}

	/** The first and the last address of the line table, or null when this is not a BASIC program. */
	private static int[] table(Program program) {
		String s = DescriptorHints.programInfoString(program, TiProgramLoader.BASIC_PROPERTY);
		return s == null || !s.matches("[0-9A-F]{4}-[0-9A-F]{4}") ? null
				: new int[] { Integer.parseInt(s.substring(0, 4), 16), Integer.parseInt(s.substring(5), 16) };
	}

	/** What the loader put there: also the files that the program loads. */
	private static Map<Integer, Integer> lowRam(Program program) {
		Map<Integer, Integer> ram = new HashMap<>();
		IntUnaryOperator words = TiPages.words(program, program.getAddressFactory().getDefaultAddressSpace());
		for (int at = 0x2000; at < 0x4000; at += 2) {
			int word = words.applyAsInt(at);
			if (word >= 0) {
				ram.put(at, word >> 8);
				ram.put(at + 1, word & 0xFF);
			}
		}
		return ram;
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
			throws CancelledException {
		int[] table = table(program);
		if (table == null) {
			return false;
		}
		byte[] image = new byte[TiBasicProgram.TOP + 1 - table[0]];
		try {
			program.getMemory()
					.getBytes(program.getAddressFactory().getDefaultAddressSpace().getAddress(table[0]), image);
		}
		catch (MemoryAccessException e) {
			log.appendMsg(NAME + ": the program is not in memory: " + e.getMessage());
			return false;
		}
		TiBasicProgram basic = TiBasicProgram.read(image, table[0], table[1], lowRam(program));
		Marker marker = new Marker(program, log);
		marker.label(marker.address(table[0]), "basic_line_table");
		for (TiBasicProgram.Link link : basic.links()) {
			marker.link(link, monitor);
		}
		for (TiBasicProgram.Line line : basic.lines()) {
			monitor.checkCancelled();
			marker.line(line);
		}
		for (TiBasicProgram.Span gap : basic.unused(SMALL_GAP)) {
			marker.note(marker.address(gap.address()), gap.length() + " bytes that no BASIC line uses");
		}
		for (String problem : basic.problems()) {
			program.getBookmarkManager()
					.setBookmark(marker.address(table[0]), BookmarkType.WARNING, CATEGORY,
						basic.problems().size() == 1 ? problem
								: basic.problems().size() + " lines cannot be read; the first: " + problem);
			break;
		}
		AnalyzerLog.info(this, basic.lines().size() + " BASIC lines, " + basic.links().size() +
			" starts of machine code");
		return true;
	}

	/** Writes facts into the listing, never over something already defined. */
	private record Marker(Program program, MessageLog log) {

		Address address(int offset) {
			return program.getAddressFactory().getDefaultAddressSpace().getAddress(offset);
		}

		void line(TiBasicProgram.Line line) {
			Address at = address(line.all().address());
			AnalyzerCommentRecord.set(program, at, CommentType.PRE, line.listing());
			Data number = type(address(line.entry()), WordDataType.dataType, 2);
			if (number != null) {
				FormatSettingsDefinition.DEF.setChoice(number, FormatSettingsDefinition.DECIMAL);
				AnalyzerCommentRecord.set(program, address(line.entry()), CommentType.EOL, "line number");
			}
			type(address(line.entry() + 2), PointerDataType.dataType, 2);
			label(at.add(1), "line_" + line.number());
			type(at, ByteDataType.dataType, 1);
			for (TiBasicProgram.Span text : line.text()) {
				type(address(text.address()), StringDataType.dataType, text.length());
			}
			// What is left of the line is tokens and the lengths of texts.
			int end = line.all().address() + line.all().length();
			for (int from = line.all().address() + 1; from < end;) {
				int to = from;
				while (to < end && DataUtilities.isUndefinedRange(program, address(to), address(to))) {
					to++;
				}
				if (to > from) {
					int length = to - from;
					type(address(from), length == 1 ? ByteDataType.dataType
							: new ArrayDataType(ByteDataType.dataType, length, 1), length);
				}
				from = Math.max(to, from + 1);
			}
		}

		void link(TiBasicProgram.Link link, TaskMonitor monitor) {
			String who = link.name() == null ? "the console's interrupt"
					: link.line() == 0 ? String.format(Locale.ROOT, "CALL LINK(\"%s\")", link.name())
					: String.format(Locale.ROOT, "CALL LINK(\"%s\") on line %d", link.name(), link.line());
			if (link.address() < 0) {
				note(address(table(program)[0]), who + ": the program does not say where that is. Code that " +
					"it starts before, or a file that it loads, defines the name");
				return;
			}
			Address at = address(link.address() & 0xFFFE);
			MemoryBlock block = program.getMemory().getBlock(at);
			if (block == null || !block.isInitialized() ||
				TmsCode.at(TiPages.words(program, at.getAddressSpace()), (int) at.getOffset()) == null) {
				note(address(table(program)[0]), who + String.format(Locale.ROOT, " starts >%04X, which is not in the file",
					link.address()));
				return;
			}
			label(at, link.name() == null ? "interrupt_routine" : "link_" + link.name().trim());
			program.getSymbolTable().addExternalEntryPoint(at);
			new DisassembleCommand(at, null, true).applyTo(program, monitor);
			new CreateFunctionCmd(at).applyTo(program, monitor);
			AnalyzerCommentRecord.set(program, at, CommentType.PLATE, "Started by " + who);
		}

		void note(Address at, String text) {
			// One bookmark of a category at an address: add to it.
			var old = program.getBookmarkManager().getBookmark(at, BookmarkType.NOTE, CATEGORY);
			String all = old == null || old.getComment().contains(text) ? text : old.getComment() + "; " + text;
			program.getBookmarkManager().setBookmark(at, BookmarkType.NOTE, CATEGORY, all);
		}

		void label(Address at, String name) {
			if (program.getSymbolTable().getPrimarySymbol(at) != null &&
				program.getSymbolTable().getPrimarySymbol(at).getSource() != SourceType.DEFAULT) {
				return;
			}
			try {
				program.getSymbolTable().createLabel(at, name.replace(' ', '_'), SourceType.ANALYSIS);
			}
			catch (InvalidInputException e) {
				log.appendMsg(NAME + ": could not label " + at + ": " + e.getMessage());
			}
		}

		/** The new data, or null when something is there already. */
		private Data type(Address at, DataType type, int length) {
			if (!DataUtilities.isUndefinedRange(program, at, at.add(length - 1L))) {
				return null;
			}
			try {
				return program.getListing().createData(at, type, length);
			}
			catch (CodeUnitInsertionException e) {
				log.appendMsg(NAME + ": " + at + ": " + e.getMessage());
				return null;
			}
		}
	}
}
