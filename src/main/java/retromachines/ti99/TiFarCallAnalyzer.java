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
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.data.WordDataType;
import ghidra.program.model.listing.BookmarkType;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceManager;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

import retromachines.flow.PopReturnHelperAnalyzer;
import retromachines.support.AnalyzerCommentRecord;
import retromachines.support.AnalyzerGates;
import retromachines.support.AnalyzerLog;

/**
 * Gives a call through a cartridge's far-call routine the routine in the other ROM page as its target
 * (bead grm-1.12.33), makes the words after it data, and goes on after them. {@link TiFarCall} finds
 * the target.
 */
public class TiFarCallAnalyzer extends AbstractAnalyzer {

	private static final String NAME = "TI-99/4A Cartridge Far Calls";
	private static final String DESCRIPTION =
		"Finds the routine in another cartridge ROM page that a call through a far-call routine " +
			"reaches (grm-1.12.33).";
	private static final String PREFIX = "far call: ";
	private static final int BL = 0x06A0;

	public TiFarCallAnalyzer() {
		super(NAME, DESCRIPTION, AnalyzerType.INSTRUCTION_ANALYZER);
		setPriority(AnalysisPriority.DISASSEMBLY.after());
		setDefaultEnablement(true);
		setSupportsOneTimeAnalysis();
	}

	@Override
	public boolean canAnalyze(Program program) {
		return AnalyzerGates.isTms9900(program) && TiPages.of(program) != null;
	}

	/** The ROM of a program. Without a page, it has only the half that all pages share. */
	static TiFarCall.Rom rom(Program program, TiPages pages) {
		return (page, address) -> page < 0 && pages.switched(address) ? -1
				: TiPages.words(program, TiPages.space(program, Math.max(page, 0))).applyAsInt(address);
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
			throws CancelledException {
		TiPages pages = TiPages.of(program);
		if (pages == null) {
			return false;
		}
		Listing listing = program.getListing();
		TiFarCall.Rom rom = rom(program, pages);
		Map<Instruction, TiFarCall.Result> calls = new LinkedHashMap<>();
		Map<Integer, Map<Integer, Integer>> cells = new HashMap<>();
		for (Instruction call : listing.getInstructions(set, true)) {
			monitor.checkCancelled();
			int at = (int) call.getAddress().getOffset();
			int page = pages.pageOf(call.getAddress());
			// In the half that all pages share, the page is not known until the routine selects one.
			if (!TiFarCall.isRom(at) || (page < 0 && call.getAddress().getAddressSpace().isOverlaySpace()) ||
				rom.word(page, at) != BL || TmsInlineWordsAnalyzer.isNonReturning(program, call)) {
				continue;
			}
			int routine = rom.word(page, at + 2);
			if (routine < 0 || !TiFarCall.isRom(routine)) {
				continue;
			}
			TiFarCall.Result r = TiFarCall.of(pages, rom, page, at + 4, routine & 0xFFFE,
				cells.computeIfAbsent(page, p -> TiFarCall.pageCells(pages, rom, p)));
			if (r != null && TmsCode.at(TiPages.words(program, TiPages.space(program, r.page())), r.target()) != null) {
				calls.put(call, r);
			}
		}
		if (calls.isEmpty()) {
			return true;
		}

		PopReturnHelperAnalyzer.Resume resume = new PopReturnHelperAnalyzer.Resume();
		ReferenceManager references = program.getReferenceManager();
		AddressSet words = new AddressSet();
		AddressSet stops = new AddressSet();
		AddressSet starts = new AddressSet();
		Set<Function> callers = new LinkedHashSet<>();
		calls.forEach((call, r) -> {
			Address at = call.getAddress();
			Address target = TiPages.space(program, r.page()).getAddress(r.target());
			int after = rom.word(pages.pageOf(at), (int) at.getOffset() + 4 + r.bytes());
			if (after >= 0 && after < TmsInlineWordsAnalyzer.NO_INSTRUCTION) {
				// Ms. Pac-Man, page 1 >73D4: filled up with a 0, because the routine does not come back.
				if (call.getFallThrough() != null) {
					resume.planStop(program, call, Collections.nCopies(r.bytes() / 2, WordDataType.dataType));
					stops.add(call.getMaxAddress().next(), call.getMaxAddress().add(r.bytes() + 1L));
				}
			}
			else if (r.bytes() > 0) {
				resume.plan(program, call, r.bytes(), Collections.nCopies(r.bytes() / 2, WordDataType.dataType));
				Address first = call.getMaxAddress().next();
				words.add(first, first.add(r.bytes() - 1));
			}
			if (references.getReference(at, target, Reference.MNEMONIC) == null) {
				Reference ref = references.addMemoryReference(at, target, RefType.CALL_OVERRIDE_UNCONDITIONAL,
					SourceType.ANALYSIS, Reference.MNEMONIC);
				references.setPrimary(ref, true);
			}
			AnalyzerCommentRecord.replaceOwn(program, at, CommentType.EOL,
				PREFIX + String.format(Locale.ROOT, ">%04X in page %d", r.target(), r.page()), PREFIX);
			starts.add(target);
			Function f = program.getFunctionManager().getFunctionContaining(at);
			if (f != null) {
				callers.add(f);
			}
		});
		int moved = resume.apply(program, monitor);
		program.getBookmarkManager().removeBookmarks(stops, BookmarkType.ERROR, monitor);
		for (Address a : words.getAddresses(true)) {
			if (listing.getDefinedDataContaining(a) != null) {
				// Left by the disassembler, which took the word for an instruction.
				program.getBookmarkManager().removeBookmarks(new AddressSet(a), BookmarkType.ERROR, monitor);
			}
		}
		for (Address start : starts.getAddresses(true)) {
			monitor.checkCancelled();
			if (listing.getInstructionAt(start) == null) {
				new DisassembleCommand(start, null, true).applyTo(program, monitor);
			}
			if (listing.getInstructionAt(start) != null &&
				program.getFunctionManager().getFunctionAt(start) == null) {
				new CreateFunctionCmd(start).applyTo(program, monitor);
			}
		}
		if (moved > 0) {
			PopReturnHelperAnalyzer.fixBodies(program, callers, monitor);
			AnalyzerLog.info(this, "followed " + calls.size() + " far call(s)");
		}
		return true;
	}
}
