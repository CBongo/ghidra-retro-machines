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
import java.util.Map;

import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

import retromachines.support.AnalyzerCommentRecord;
import retromachines.support.AnalyzerGates;
import retromachines.support.AnalyzerLog;

/**
 * Says which routine the word after a {@code BLWP @GPLLNK}, {@code @XMLLNK} or {@code @DSRLNK} picks (bead
 * grm-1.12.14). {@link TmsInlineWordsAnalyzer} finds the word. Many programs have copies of these routines. They
 * are told by what they do: DSRLNK goes through the cards with {@code AI R12,>0100}, or lets the console do that
 * and gives it the word in >836D; GPLLNK leaves through the
 * console's GPL interpreter at >0060, and XMLLNK reads the console's table at >0CFA.
 */
public class TmsLinkedCallsAnalyzer extends AbstractAnalyzer {

	private static final String NAME = "TI-99/4A Linked Routines";
	private static final String DESCRIPTION =
		"Comments each call through GPLLNK, XMLLNK or DSRLNK, also a program's own copy of them, with the " +
			"routine that it runs (grm-1.12.14).";
	static final String MARKER = "link: ";
	private static final int BLWP = 0x0420;
	private static final int RTWP = 0x0380;
	private static final int B = 0x0460;
	private static final int AI_R12 = 0x022C;
	private static final int NEXT_CARD = 0x0100;
	/** {@code MOVB *R14+,@>836D}: where the console's search for a device has the kind of list. */
	private static final int MOVB_WORD = 0xD83E;
	private static final int LIST_KIND = 0x836D;
	private static final int INTERPRETER = 0x0060;
	private static final int XML_TABLES = 0x0CFA;
	private static final int LONGEST = 0x180;
	private static final int DEVICE = 8;
	private static final int SUBPROGRAM = 10;

	private enum Link {
		GPLLNK, XMLLNK, DSRLNK
	}

	private static final Map<Integer, Link> UTILITIES =
		Map.of(0x2100, Link.GPLLNK, 0x2104, Link.XMLLNK, 0x2120, Link.DSRLNK);
	private static final Map<Integer, Link> BASIC_UTILITIES = Map.of(0x2018, Link.XMLLNK);

	/** Creates the analyzer. */
	public TmsLinkedCallsAnalyzer() {
		super(NAME, DESCRIPTION, AnalyzerType.INSTRUCTION_ANALYZER);
		setPriority(AnalysisPriority.DISASSEMBLY.after().after());
		setDefaultEnablement(true);
		setSupportsOneTimeAnalysis();
	}

	@Override
	public boolean canAnalyze(Program program) {
		return AnalyzerGates.isTms9900(program);
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
			throws CancelledException {
		TiConsoleRoutines console = null;
		for (Instruction call : program.getListing().getInstructions(set, true)) {
			monitor.checkCancelled();
			AddressSpace space = call.getAddress().getAddressSpace();
			int at = (int) call.getAddress().getOffset();
			if (word(program, space, at) != BLWP || !call.isFallThroughOverridden() || call.getFallThrough() == null ||
				call.getFallThrough().getOffset() != at + 6) {
				continue;
			}
			Link link = link(program, space, word(program, space, at + 2) & 0xFFFE);
			int word = word(program, space, at + 4);
			if (link == null || word < 0) {
				continue;
			}
			try {
				console = console == null ? new TiConsoleRoutines() : console;
			}
			catch (IOException e) {
				AnalyzerLog.warn(this, log, "The console's routines have no names: " + e.getMessage());
				return true;
			}
			String text = describe(link, word, console);
			if (text != null) {
				AnalyzerCommentRecord.append(program, call.getAddress(), CommentType.EOL, MARKER + text, MARKER);
			}
		}
		return true;
	}

	private static String describe(Link link, int word, TiConsoleRoutines console) {
		String known = null;
		switch (link) {
			case DSRLNK -> {
				return word == DEVICE ? "DSRLNK, call the device named in the PAB"
						: word == SUBPROGRAM ? "DSRLNK, call a subprogram of a card" : null;
			}
			case GPLLNK -> known = console.grom(word);
			case XMLLNK -> {
				if (word >= 0x8000) {
					return "XMLLNK, code at " + TiConsoleRoutines.hex(word);
				}
				known = (word & 0xFF) == 0 ? console.xml(word >> 8) : null;
			}
		}
		return link + " " + TiConsoleRoutines.hex(word) + (known == null ? "" : ": " + known);
	}

	/** Which of the three the routine with this vector is, or null. */
	private static Link link(Program program, AddressSpace space, int vector) {
		if (word(program, space, vector) < 0) {
			return TiProgramLoader.hasUtilities(program) ? UTILITIES.get(vector)
					: TiProgramLoader.isBasic(program) ? BASIC_UTILITIES.get(vector) : null;
		}
		int entry = word(program, space, vector + 2);
		if (entry < 0 || (entry & 1) != 0) {
			return null;
		}
		for (int at = entry; at < entry + LONGEST; at += 2) {
			int op = word(program, space, at);
			int next = word(program, space, at + 2);
			if (op < 0) {
				return null;
			}
			if ((op == AI_R12 && next == NEXT_CARD) || (op == MOVB_WORD && next == LIST_KIND)) {
				return Link.DSRLNK;
			}
			if (op == B && next == INTERPRETER) {
				return Link.GPLLNK;
			}
			if (op == XML_TABLES) {
				return Link.XMLLNK;
			}
			if (op == RTWP) {
				return null; // what follows is another routine
			}
		}
		return null;
	}

	/** The word at {@code at}, or -1. */
	private static int word(Program program, AddressSpace space, int at) {
		if (at < 0 || at > 0xFFFE) {
			return -1;
		}
		Address address = space.getAddress(at);
		try {
			return program.getMemory().getShort(address) & 0xFFFF;
		}
		catch (MemoryAccessException e) {
			return -1;
		}
	}
}
