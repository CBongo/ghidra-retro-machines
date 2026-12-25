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
package retromachines.dispatch;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Deque;
import java.util.Iterator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.WeakHashMap;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.util.PseudoDisassembler;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.disassemble.Disassembler;
import ghidra.program.model.listing.Bookmark;
import ghidra.program.model.listing.BookmarkType;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Clears code that was disassembled only because of pointers that are none (grm-c9d.13): stock reads
 * a jump table with no known end as 128 pointers and disassembles at each. Lufia's SPC700 driver had
 * 1500 instructions of music data from four such tables.
 * <p>
 * The wrong code runs on into real code, so clearing along its flow takes real routines too. Two
 * sets are compared instead: what the seeds reach, and what is reached from everything else (code
 * the seeds do not reach, entry points, the kept cases, named labels, other pointers). The second
 * set is decoded from the bytes, starting at the kept cases, where the listing has no instruction, or
 * has one that starts earlier: data in front of a case can decode into its first byte. Only code of the first set that is
 * not in the second is cleared; then the kept cases are disassembled.
 * <p>
 * The seeds of all tables of a program are kept and used together. Wrong code of one table calls
 * wrong code of another, so with the seeds of one table alone each would hold the other in place.
 * What a pass leaves is a seed for the next one: the wrong call that led there may be gone by then.
 */
final class SeededCodeRetraction {

	/** The seeds so far, by program. Only a help: without them less is cleared. */
	private static final Map<Program, Set<Address>> SEEDS = new WeakHashMap<>();

	private final Program program;
	private final Listing listing;
	private final TaskMonitor monitor;

	private SeededCodeRetraction(Program program, TaskMonitor monitor) {
		this.program = program;
		this.listing = program.getListing();
		this.monitor = monitor;
	}

	/** Returns the number of instructions cleared; 0 also when cancelled before the clear. */
	static int apply(Program program, List<Address> seeds, List<Address> kept,
			TaskMonitor monitor) {
		Set<Address> all;
		synchronized (SEEDS) {
			Set<Address> known = SEEDS.computeIfAbsent(program, p -> new LinkedHashSet<>());
			known.addAll(seeds);
			all = new LinkedHashSet<>(known);
		}
		if (all.isEmpty()) {
			return 0;
		}
		try {
			return new SeededCodeRetraction(program, monitor).run(all, kept);
		}
		catch (CancelledException e) {
			return 0;
		}
	}

	private int run(Set<Address> seeds, List<Address> kept) throws CancelledException {
		Set<Address> seeded = seededCode(seeds);
		if (seeded.isEmpty()) {
			return 0;
		}
		synchronized (SEEDS) {
			SEEDS.get(program).addAll(seeded);
		}
		Set<Address> live = liveCode(seeded, kept);
		List<Instruction> dead = new ArrayList<>();
		for (Address a : seeded) {
			if (!live.contains(a)) {
				dead.add(listing.getInstructionAt(a));
			}
		}
		if (dead.isEmpty()) {
			return 0;
		}
		Set<Function> touched = new LinkedHashSet<>();
		AddressSet clear = new AddressSet();
		for (Instruction i : dead) {
			clear.add(i.getMinAddress(), i.getMaxAddress());
			Function f = program.getFunctionManager().getFunctionContaining(i.getMinAddress());
			if (f != null) {
				touched.add(f);
			}
		}
		for (var range : clear) {
			listing.clearCodeUnits(range.getMinAddress(), range.getMaxAddress(), false);
		}
		program.getBookmarkManager().removeBookmarks(clear, BookmarkType.ERROR, monitor);
		AddressSet missing = new AddressSet();
		for (Address a : live) {
			if (listing.getUndefinedDataAt(a) != null) {
				missing.add(a);
			}
		}
		for (Bookmark b : conflictErrors()) {
			Address a = b.getAddress();
			if (listing.getUndefinedDataAt(a) != null && isFlowedTo(a)) {
				missing.add(a); // code that stays ran into code that is gone now
			}
		}
		if (!missing.isEmpty()) {
			new DisassembleCommand(missing, null, true).applyTo(program, monitor);
		}
		for (Function f : touched) {
			if (listing.getInstructionAt(f.getEntryPoint()) == null) {
				program.getFunctionManager().removeFunction(f.getEntryPoint());
			}
			else {
				CreateFunctionCmd.fixupFunctionBody(program, f, monitor);
			}
		}
		removeSettledErrors();
		return dead.size();
	}

	/**
	 * Removes the disassembler's conflict errors that no longer hold: the address has its instruction
	 * now, or nothing flows there any more.
	 */
	private void removeSettledErrors() {
		for (Bookmark b : conflictErrors()) {
			Address a = b.getAddress();
			if (listing.getInstructionAt(a) != null || !isFlowedTo(a)) {
				program.getBookmarkManager().removeBookmark(b);
			}
		}
	}

	private List<Bookmark> conflictErrors() {
		List<Bookmark> out = new ArrayList<>();
		Iterator<Bookmark> it =
			program.getBookmarkManager().getBookmarksIterator(BookmarkType.ERROR);
		while (it.hasNext()) {
			Bookmark b = it.next();
			if (Disassembler.ERROR_BOOKMARK_CATEGORY.equals(b.getCategory()) && b.getComment()
					.startsWith("Failed to disassemble at " + b.getAddress() + " due to conflicting")) {
				out.add(b);
			}
		}
		return out;
	}

	private boolean isFlowedTo(Address a) {
		for (Reference r : program.getReferenceManager().getReferencesTo(a)) {
			if (r.getReferenceType().isFlow()) {
				return true;
			}
		}
		Instruction before = listing.getInstructionBefore(a);
		return before != null && a.equals(before.getFallThrough());
	}

	/** The instructions of the listing that flow, calls included, reaches from {@code seeds}. */
	private Set<Address> seededCode(Collection<Address> seeds) throws CancelledException {
		Set<Address> out = new LinkedHashSet<>();
		Deque<Address> work = new ArrayDeque<>(seeds);
		while (!work.isEmpty()) {
			monitor.checkCancelled();
			Address a = work.pop();
			Instruction i = listing.getInstructionAt(a);
			if (i != null && out.add(a)) {
				addSuccessors(i, work);
			}
		}
		return out;
	}

	/** What is reached without the seeds, inside {@code seeded} or where nothing is decoded. */
	private Set<Address> liveCode(Set<Address> seeded, List<Address> kept)
			throws CancelledException {
		Set<Address> live = new LinkedHashSet<>();
		Deque<Address> roots = new ArrayDeque<>();
		follow(new ArrayDeque<>(kept), seeded, live, new PseudoDisassembler(program), roots);
		for (Address a : seeded) {
			if (isReachedFromOutside(a, seeded)) {
				roots.add(a);
			}
		}
		// Not from the bytes: a root can be wrong too, held by a pointer of a table still to be read.
		follow(roots, seeded, live, null, roots);
		return live;
	}

	/**
	 * Adds what {@code work} flows to; decodes with {@code pseudo}, when given, what is undefined.
	 * The targets of a computed jump go to {@code cases}: another table can still be over-read.
	 */
	private void follow(Deque<Address> work, Set<Address> seeded, Set<Address> live,
			PseudoDisassembler pseudo, Deque<Address> cases) throws CancelledException {
		while (!work.isEmpty()) {
			monitor.checkCancelled();
			Address a = work.pop();
			Instruction i = listing.getInstructionAt(a);
			if (live.contains(a) || (i != null && !seeded.contains(a))) {
				continue; // done, or code that stays anyway
			}
			if (i == null && pseudo != null && listing.getDefinedDataContaining(a) == null &&
				!isInsideCodeThatStays(a, seeded) && program.getMemory().getLoadedAndInitializedAddressSet().contains(a)) {
				i = decode(pseudo, a);
			}
			if (i != null) {
				live.add(a);
				addSuccessors(i, i.getFlowType().isComputed() ? cases : work);
			}
		}
	}

	private boolean isInsideCodeThatStays(Address a, Set<Address> seeded) {
		Instruction i = listing.getInstructionContaining(a);
		return i != null && !seeded.contains(i.getMinAddress());
	}

	private static Instruction decode(PseudoDisassembler pseudo, Address a) {
		try {
			return pseudo.disassemble(a);
		}
		catch (Exception e) {
			return null; // bytes that are no instruction
		}
	}

	private static void addSuccessors(Instruction i, Deque<Address> work) {
		if (i.getFallThrough() != null) {
			work.add(i.getFallThrough());
		}
		for (Address flow : i.getFlows()) {
			work.add(flow);
		}
	}

	private boolean isReachedFromOutside(Address a, Set<Address> seeded) {
		if (program.getSymbolTable().isExternalEntryPoint(a)) {
			return true;
		}
		for (Symbol s : program.getSymbolTable().getSymbols(a)) {
			if (s.getSource() == SourceType.USER_DEFINED || s.getSource() == SourceType.IMPORTED) {
				return true;
			}
		}
		Address from = listing.getInstructionAt(a).getFallFrom();
		if (from != null && !seeded.contains(from)) {
			return true;
		}
		for (Reference r : program.getReferenceManager().getReferencesTo(a)) {
			if (r.getReferenceType().isFlow()) {
				if (!seeded.contains(r.getFromAddress())) {
					return true;
				}
			}
			else {
				Data d = listing.getDefinedDataContaining(r.getFromAddress());
				if (d != null && r.isMemoryReference()) {
					return true;
				}
			}
		}
		return false;
	}
}
