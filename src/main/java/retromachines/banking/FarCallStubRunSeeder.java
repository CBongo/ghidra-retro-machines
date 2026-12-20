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
package retromachines.banking;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.IntPredicate;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.BookmarkType;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Applies {@link FarCallStubRun} to a program (bead grm-m06g): finds the far-call stubs of the
 * fixed bank, groups them into regions, and for every region that is anchored by an already
 * reached stub disassembles each unreached member and schedules its function. The slot the stub
 * calls in the switched window is NOT resolved here: the new code is handed to the banking
 * analyzers like any other, which resolve {@code JSR sel / JSR slot} into the selected bank's
 * overlay exactly as they do for the reached stubs of the same region.
 *
 * <p>Guards, beyond the recognition rules in {@link FarCallStubRun}: the selector must be an
 * already-disassembled bank-select routine per {@link BankContext#isBankSwitchSelector} (a leaf
 * helper, or one that branches only after its bank write; shape alone never confirms it); the bank immediate must name a bank the program has an overlay
 * for; the stub's bytes must be undefined or exactly the linear decode (no instruction straddles
 * a boundary, no defined data); and an entry inside an existing function body is never seeded.
 */
final class FarCallStubRunSeeder {

	static final String BOOKMARK_CATEGORY = "Far-call stub run";

	/** The switched window a far-call stub calls into. */
	static final int WINDOW_LO = 0x8000;
	static final int WINDOW_HI = 0xbfff;

	private FarCallStubRunSeeder() {
	}

	/** Seeds every unreached member of every anchored region; returns how many entries it made. */
	static int seed(Program program, BankContext ctx, TaskMonitor monitor)
			throws CancelledException {
		AddressSpace space = program.getAddressFactory().getDefaultAddressSpace();
		int[] image = new int[0x10000];
		Arrays.fill(image, -1);
		int overlays = 0;
		for (MemoryBlock block : program.getMemory().getBlocks()) {
			if (block.isOverlay()) {
				overlays++;
				continue;
			}
			if (!block.isInitialized() || !block.getStart().getAddressSpace().equals(space)) {
				continue;
			}
			long start = block.getStart().getOffset();
			long end = Math.min(block.getEnd().getOffset(), 0xffff);
			if (start > end) {
				continue;
			}
			byte[] bytes = new byte[(int) (end - start + 1)];
			try {
				block.getBytes(block.getStart(), bytes);
			}
			catch (MemoryAccessException e) {
				continue;
			}
			for (int i = 0; i < bytes.length; i++) {
				image[(int) start + i] = bytes[i] & 0xff;
			}
		}
		FarCallStubRun.Mem mem = a -> a < 0 || a > 0xffff ? -1 : image[a];
		Listing listing = program.getListing();
		Map<Integer, Boolean> selectors = new HashMap<>();
		IntPredicate isSelector = sel -> selectors.computeIfAbsent(sel, s -> {
			Address a = space.getAddress(s);
			return listing.getInstructionAt(a) != null && ctx.isBankSwitchSelector(a);
		});

		List<FarCallStubRun.Stub> stubs = new ArrayList<>();
		for (int a = 0; a < 0xfff0; a++) {
			if (a >= WINDOW_LO && a <= WINDOW_HI) {
				a = WINDOW_HI;
				continue;
			}
			if (image[a] != 0xa9 || image[a + 2] != 0x20) {
				continue;
			}
			monitor.checkCancelled();
			FarCallStubRun.Stub s =
				FarCallStubRun.recognise(mem, a, isSelector, WINDOW_LO, WINDOW_HI, overlays);
			if (s != null) {
				stubs.add(s);
			}
		}
		if (stubs.isEmpty()) {
			return 0;
		}
		int seeded = 0;
		AutoAnalysisManager mgr = AutoAnalysisManager.getAnalysisManager(program);
		for (FarCallStubRun.Region region : FarCallStubRun.regions(stubs,
			load -> listing.getInstructionAt(space.getAddress(load)) != null)) {
			for (FarCallStubRun.Stub stub : region.stubs()) {
				monitor.checkCancelled();
				Address entry = space.getAddress(stub.entry());
				if (listing.getInstructionAt(entry) != null || !clear(listing, space,
					mem, stub)) {
					continue;
				}
				new DisassembleCommand(new AddressSet(entry), null, true).applyTo(program);
				if (listing.getInstructionAt(entry) == null) {
					continue;
				}
				mgr.createFunction(entry, false);
				program.getBookmarkManager().setBookmark(entry, BookmarkType.NOTE,
					BOOKMARK_CATEGORY, "far-call stub of a run (bank $" +
						Integer.toHexString(stub.bank()) + ", slot $" +
						Integer.toHexString(stub.slot()) + ", selector $" +
						Integer.toHexString(stub.sel()) + ")");
				seeded++;
			}
		}
		return seeded;
	}

	/**
	 * Whether the stub's bytes [entry, callEnd) are free for the linear decode: undefined, or
	 * instructions that start exactly on a boundary of that decode; never defined data, never the
	 * body of an existing function that does not itself start at the entry.
	 */
	private static boolean clear(Listing listing, AddressSpace space,
			FarCallStubRun.Mem mem, FarCallStubRun.Stub stub) {
		if (listing.getFunctionContaining(space.getAddress(stub.entry())) != null) {
			return false;
		}
		Set<Integer> boundaries = new HashSet<>();
		int pos = stub.entry();
		while (pos < stub.callEnd()) {
			boundaries.add(pos);
			int len = FarCallStubRun.length(mem.at(pos));
			if (len == 0) {
				return false;
			}
			pos += len;
		}
		if (pos != stub.callEnd()) {
			return false;
		}
		for (int b = stub.entry(); b < stub.callEnd(); b++) {
			CodeUnit cu = listing.getCodeUnitContaining(space.getAddress(b));
			if (cu == null) {
				return false;
			}
			if (cu instanceof Data d && d.isDefined()) {
				return false;
			}
			if (cu instanceof Instruction &&
				!boundaries.contains((int) cu.getMinAddress().getOffset())) {
				return false;
			}
		}
		return true;
	}
}
