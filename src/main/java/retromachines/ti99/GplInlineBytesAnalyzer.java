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
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.data.ByteDataType;
import ghidra.program.model.data.DataType;
import ghidra.program.model.listing.Bookmark;
import ghidra.program.model.listing.BookmarkType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

import retromachines.flow.PopReturnHelperAnalyzer;
import retromachines.support.AnalyzerGates;
import retromachines.support.AnalyzerLog;

/**
 * Continues disassembly past the argument bytes that follow a GPL {@code CALL} (bead grm-1.12.27), as
 * {@link TmsInlineWordsAnalyzer} does for machine code. {@link GplInlineBytes} counts them. The same goes
 * for the {@code XML}s of Extended BASIC (grm-1.12.30).
 */
public class GplInlineBytesAnalyzer extends AbstractAnalyzer {

	private static final String NAME = "TI-99/4A GPL Inline Call Arguments";
	private static final String DESCRIPTION =
		"Finds how many argument bytes follow a GPL CALL from the FETCH instructions of the called " +
			"routine, makes them data, and continues disassembly after them (grm-1.12.27).";

	/** How the disassembler ends the text of its errors. */
	private static final Pattern FLOW_FROM = Pattern.compile("\\(flow from (\\S+)\\)$");

	public GplInlineBytesAnalyzer() {
		super(NAME, DESCRIPTION, AnalyzerType.INSTRUCTION_ANALYZER);
		setPriority(AnalysisPriority.DISASSEMBLY.after());
		setDefaultEnablement(true);
		setSupportsOneTimeAnalysis();
	}

	@Override
	public boolean canAnalyze(Program program) {
		return AnalyzerGates.isGpl(program);
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
			throws CancelledException {
		GplCaseAnalyzer.addTargets(program, set, monitor);
		GplInlineBytes counter = new GplInlineBytes(program);
		PopReturnHelperAnalyzer.Resume resume = new PopReturnHelperAnalyzer.Resume();
		Set<Function> callers = new LinkedHashSet<>();
		AddressSet arguments = new AddressSet();
		Map<Instruction, List<Address>> rows = new LinkedHashMap<>();
		for (Instruction call : program.getListing().getInstructions(set, true)) {
			monitor.checkCancelled();
			String mnemonic = call.getMnemonicString();
			if (!(mnemonic.equals("CALL") || mnemonic.equals("XML")) || call.isFallThroughOverridden()) {
				continue;
			}
			boolean stops = counter.neverReturns(call);
			int bytes = Math.max(0, counter.after(call));
			if (bytes == 0 && !stops) {
				continue;
			}
			Address first = call.getMaxAddress().next();
			if (first == null || !program.getMemory().contains(first, first.add(bytes))) {
				continue;
			}
			List<DataType> layout = Collections.nCopies(bytes, ByteDataType.dataType);
			if (stops) {
				resume.planStop(program, call, layout);
			}
			else {
				resume.plan(program, call, bytes, layout);
			}
			if (counter.isCase(call)) {
				rows.put(call, GplCaseAnalyzer.row(program, first.add(bytes)));
			}
			if (bytes > 0) {
				arguments.add(first, first.add(bytes - 1));
			}
			Function caller = program.getFunctionManager().getFunctionContaining(call.getMinAddress());
			if (caller != null) {
				callers.add(caller);
			}
		}
		int sites = resume.apply(program, monitor);
		GplCaseAnalyzer.addTargets(program, rows, monitor);
		if (sites > 0) {
			// Left by the disassembler, which took the bytes for instructions.
			removeErrors(program, arguments, monitor);
			PopReturnHelperAnalyzer.fixBodies(program, callers, monitor);
			AnalyzerLog.info(this, "laid out the argument bytes after " + sites + " call(s)");
		}
		return true;
	}

	/** Errors on the bytes, and those further on that a flow from the bytes ran into. */
	private static void removeErrors(Program program, AddressSet arguments, TaskMonitor monitor)
			throws CancelledException {
		var bookmarks = program.getBookmarkManager();
		bookmarks.removeBookmarks(arguments, BookmarkType.ERROR, monitor);
		List<Bookmark> stale = new ArrayList<>();
		var errors = bookmarks.getBookmarksIterator(BookmarkType.ERROR);
		while (errors.hasNext()) {
			Bookmark b = errors.next();
			Matcher from = FLOW_FROM.matcher(b.getComment());
			if (from.find()) {
				Address source = program.getAddressFactory().getAddress(from.group(1));
				if (source != null && program.getListing().getInstructionAt(source) == null) {
					stale.add(b);
				}
			}
		}
		stale.forEach(bookmarks::removeBookmark);
	}
}
