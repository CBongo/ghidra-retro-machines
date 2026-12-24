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

import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Set;

import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.data.WordDataType;
import ghidra.program.model.listing.BookmarkType;
import ghidra.program.model.listing.FlowOverride;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

import retromachines.flow.PopReturnHelperAnalyzer;
import retromachines.support.AnalyzerGates;
import retromachines.support.AnalyzerLog;

/**
 * Continues disassembly past the argument words that follow a {@code BL} or {@code BLWP} (bead
 * grm-1.12.23): {@code BL @>7E58 / DATA >3FF0,>0002,>8300}. {@link TmsInlineWords} finds how many the
 * called routine takes. In 284 cartridge titles that gave 4733 such calls, and in all but two the
 * bytes after the words decode as code.
 * <p>
 * The words become data, and the call's fall-through goes past them, with the fix-up that the 6502
 * analyzer uses. It runs right after disassembly, so that nothing reads the words decoded as code.
 */
public class TmsInlineWordsAnalyzer extends AbstractAnalyzer {

	private static final String NAME = "TI-99/4A Inline Call Arguments";
	private static final String DESCRIPTION =
		"Finds how many argument words follow a BL or BLWP from the code of the called routine, makes " +
			"them data, and continues disassembly after them (grm-1.12.23).";
	private static final int BL = 0x06A0;
	private static final int BLWP = 0x0420;

	/**
	 * Console ROM routines that cartridges call and that take one word, for a program without the
	 * console ROM. Counted by {@link TmsInlineWords} in a console ROM; the other nine tenths of the
	 * routines that cartridges call there take none.
	 */
	private static final Map<Integer, Integer> CONSOLE = Map.of(0x15E0, 2, 0x15E6, 2, 0x187C, 2);

	/**
	 * Vectors of Editor/Assembler routines that take one word: GPLLNK, XMLLNK and DSRLNK. The word is 8 after
	 * 219 of about 250 calls to DSRLNK in the memory images of a disk collection.
	 */
	private static final Map<Integer, Integer> UTILITIES = Map.of(0x2100, 2, 0x2104, 2, 0x2120, 2);

	public TmsInlineWordsAnalyzer() {
		super(NAME, DESCRIPTION, AnalyzerType.INSTRUCTION_ANALYZER);
		setPriority(AnalysisPriority.DISASSEMBLY.after());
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
		Map<AddressSpace, TmsInlineWords> counters = new HashMap<>();
		PopReturnHelperAnalyzer.Resume resume = new PopReturnHelperAnalyzer.Resume();
		Set<Function> callers = new LinkedHashSet<>();
		AddressSet words = new AddressSet();
		boolean utilities = TiProgramLoader.hasUtilities(program);
		for (Instruction call : program.getListing().getInstructions(set, true)) {
			monitor.checkCancelled();
			AddressSpace space = call.getAddress().getAddressSpace();
			int op = word(program, space, (int) call.getAddress().getOffset());
			if (op != BL && op != BLWP) {
				continue;
			}
			TmsInlineWords counter = counters.computeIfAbsent(space,
				s -> new TmsInlineWords(at -> word(program, s, at),
					entry -> CONSOLE.getOrDefault(entry, TmsInlineWords.UNKNOWN)));
			int operand = word(program, space, (int) call.getAddress().getOffset() + 2) & 0xFFFE;
			int bytes = op == BL ? counter.afterBl(operand)
					: utilities && word(program, space, operand) < 0 ? UTILITIES.getOrDefault(operand, 0)
							: counter.afterBlwp(operand);
			if (bytes <= 0 || isNonReturning(program, call)) {
				continue;
			}
			resume.plan(program, call, bytes,
				Collections.nCopies(bytes / 2, WordDataType.dataType));
			Address first = call.getMaxAddress().next();
			words.add(first, first.add(bytes - 1));
			Function caller = program.getFunctionManager().getFunctionContaining(call.getAddress());
			if (caller != null) {
				callers.add(caller);
			}
		}
		int sites = resume.apply(program, monitor);
		for (Address a : words.getAddresses(true)) {
			if (program.getListing().getDefinedDataContaining(a) != null) {
				// Left by the disassembler, which took the word for an instruction.
				program.getBookmarkManager().removeBookmarks(new AddressSet(a), BookmarkType.ERROR, monitor);
			}
		}
		if (sites > 0) {
			PopReturnHelperAnalyzer.fixBodies(program, callers, monitor);
			AnalyzerLog.info(this, "continued after the argument words of " + sites + " call(s)");
		}
		return true;
	}

	/**
	 * Whether the called function has the non-returning flag. Then the code after the call was cut off
	 * on purpose, by the user or by stock Ghidra's discovery. Putting it back would make that analyzer
	 * cut it off again, without an end (grm-1.12.8).
	 */
	private static boolean isNonReturning(Program program, Instruction call) {
		if (call.getFlowOverride() != FlowOverride.CALL_RETURN) {
			return false;
		}
		for (Address to : call.getFlows()) {
			Function f = program.getFunctionManager().getFunctionAt(to);
			if (f != null && f.hasNoReturn()) {
				return true;
			}
		}
		return false;
	}

	/** The word at {@code at}, or -1. An overlay's space reads the memory under it where it has no block. */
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
