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

import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.disassemble.Disassembler;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Bookmark;
import ghidra.program.model.listing.BookmarkManager;
import ghidra.program.model.listing.BookmarkType;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

import retromachines.support.AnalyzerGates;
import retromachines.support.AnalyzerLog;

/**
 * Removes the disassembler's error marks that are out of date (bead grm-1.12.43).
 * <p>
 * The words or bytes after a call are disassembled as code first, and that goes on into whatever they lead to.
 * When the analyzers for such arguments put it right, the marks far from the call stay. They
 * are wrong, and stock Ghidra takes them as a sign that a called function does not return. A mark names the
 * instruction that the flow came from. It is out of date when that one is gone, or does not lead there.
 */
public class TiStaleErrorsAnalyzer extends AbstractAnalyzer {

	private static final String NAME = "TI-99/4A Out-of-date Disassembly Errors";
	private static final String DESCRIPTION =
		"Removes error bookmarks of the disassembler for code that has been cleared or corrected since " +
			"(grm-1.12.43).";
	private static final Pattern FLOW = Pattern.compile("\\(flow from ([^)]+)\\)");

	/** Creates the analyzer. */
	public TiStaleErrorsAnalyzer() {
		super(NAME, DESCRIPTION, AnalyzerType.INSTRUCTION_ANALYZER);
		// Right after the analyzers for the arguments of calls, and before stock Ghidra looks at the marks.
		setPriority(AnalysisPriority.DISASSEMBLY.after().after());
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
		BookmarkManager bookmarks = program.getBookmarkManager();
		List<Bookmark> stale = new ArrayList<>();
		for (Iterator<Bookmark> i = bookmarks.getBookmarksIterator(BookmarkType.ERROR); i.hasNext();) {
			monitor.checkCancelled();
			Bookmark b = i.next();
			if (Disassembler.ERROR_BOOKMARK_CATEGORY.equals(b.getCategory()) && isStale(program, b)) {
				stale.add(b);
			}
		}
		stale.forEach(bookmarks::removeBookmark);
		if (!stale.isEmpty()) {
			AnalyzerLog.info(this, "removed " + stale.size() + " error mark(s) that were out of date");
		}
		return true;
	}

	static boolean isStale(Program program, Bookmark mark) {
		Matcher m = FLOW.matcher(mark.getComment());
		if (!m.find()) {
			return false; // a start that was asked for
		}
		Address from = program.getAddressFactory().getAddress(m.group(1));
		if (from == null) {
			return false;
		}
		Instruction source = program.getListing().getInstructionAt(from);
		if (source == null) {
			return true;
		}
		Address at = mark.getAddress();
		if (from.equals(at)) {
			return !leadsNowhere(program, source); // the mark is on the instruction, not where it leads to
		}
		if (program.getListing().getInstructionAt(at) != null) {
			return true;
		}
		if (at.equals(source.getFallThrough())) {
			return false;
		}
		for (Address to : source.getFlows()) {
			if (at.equals(to)) {
				return false;
			}
		}
		return true;
	}

	/** Whether {@code i} goes to a place that has no bytes. */
	private static boolean leadsNowhere(Program program, Instruction i) {
		if (i.getFallThrough() != null && !hasBytes(program, i.getFallThrough())) {
			return true;
		}
		for (Address to : i.getFlows()) {
			if (!hasBytes(program, to)) {
				return true;
			}
		}
		return false;
	}

	private static boolean hasBytes(Program program, Address a) {
		MemoryBlock block = program.getMemory().getBlock(a);
		return block != null && block.isInitialized();
	}
}
