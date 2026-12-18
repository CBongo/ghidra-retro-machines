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
package retromachines.snes;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Deque;
import java.util.List;

import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.BookmarkType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionTag;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.symbol.OffsetReference;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceManager;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

import retromachines.recovery.RuntimeCode;
import retromachines.w65816.W65816OperandReferenceAnalyzer;
/**
 * Works out which code of an SA-1 cartridge only the SA-1 runs, and points its low-memory
 * references at I-RAM (bead grm-9nxj.80). Both CPUs' code is in one Program and routines may be
 * shared; the one difference that matters to a reference is that {@code $0000-$07FF} is I-RAM to
 * the SA-1 and work RAM to the main CPU.
 *
 * <p>Code is SA-1-only when it is reached by flow from an SA-1 entry
 * ({@link SnesSa1EntryAnalyzer}) and from no other decoded code: the main CPU's entries, and
 * anything not reached from an SA-1 entry, whose CPU is then unknown. What that cannot see is a
 * main CPU routine that calls into the ROM but was never decoded, such as code it runs from RAM.
 * Functions are tagged {@value #TAG_ONLY} or, when the other code reaches them too,
 * {@value #TAG_BOTH}; shared code keeps its work RAM references.
 *
 * <p>Flow is folded the same way (grm-9nxj.82): a {@code JSL $00:0026} in SA-1-only code calls
 * code in I-RAM ({@code $3026}), copied there at run time. The disassembler followed it into the
 * main CPU's view, where {@code $00:0026} is the byte-mapped work RAM mirror, and refused it with
 * an Error bookmark. The flow reference moves to I-RAM, and when the code turns out to be shared
 * it moves back. Either way it reaches memory the image does not fill, so on a machine that
 * expects run-time code the Error becomes a {@link RuntimeCode} note naming the current target.
 */
public class SnesSa1CodeAnalyzer extends AbstractAnalyzer {

	private static final String NAME = "SNES SA-1 Code";
	private static final String DESCRIPTION =
		"Tags the functions the SA-1 runs, and in those only it runs points references to " +
			"$0000-$07FF at the SA-1's I-RAM (grm-9nxj.80).";

	/** Function tag: only the SA-1 runs it. */
	static final String TAG_ONLY = "SA1_ONLY";
	/** Function tag: the SA-1 runs it and so may the main CPU. */
	static final String TAG_BOTH = "SA1_SHARED";

	public SnesSa1CodeAnalyzer() {
		super(NAME, DESCRIPTION, AnalyzerType.INSTRUCTION_ANALYZER);
		setPriority(AnalysisPriority.LOW_PRIORITY.after());
		setDefaultEnablement(true);
		setSupportsOneTimeAnalysis();
	}

	@Override
	public boolean canAnalyze(Program program) {
		return SnesSa1.isSa1(program);
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
			throws CancelledException {
		update(program, monitor);
		return true;
	}

	/** Recomputes the SA-1-only code and brings references and tags in line with it. */
	static void update(Program program, TaskMonitor monitor) throws CancelledException {
		AddressSetView entries = SnesSa1.entries(program);
		AddressSetView before = SnesSa1.onlyCode(program);
		if (entries.isEmpty() && before.isEmpty()) {
			return;
		}
		AddressSet sa1 = reach(program, starts(entries), monitor);
		List<Address> others = new ArrayList<>();
		for (Address a : starts(program.getSymbolTable().getExternalEntryPointIterator())) {
			if (!entries.contains(a)) {
				others.add(a);
			}
		}
		Listing listing = program.getListing();
		for (Instruction in : listing.getInstructions(true)) {
			if (!sa1.contains(in.getMinAddress())) {
				others.add(in.getMinAddress());
			}
		}
		AddressSet only = sa1.subtract(reach(program, others, monitor));
		if (!only.hasSameAddresses(before)) {
			SnesSa1.setOnlyCode(program, only);
		}
		boolean runtimeCode = RuntimeCode.expected(program);
		for (Instruction in : listing.getInstructions(only, true)) {
			monitor.checkCancelled();
			retarget(program, in, runtimeCode);
		}
		// Code that turned out to be shared: its references go back to work RAM.
		for (Instruction in : listing.getInstructions(before.subtract(only), true)) {
			W65816OperandReferenceAnalyzer.normalize(in);
			unfoldFlows(program, in, runtimeCode);
		}
		for (Function f : program.getFunctionManager().getFunctions(true)) {
			monitor.checkCancelled();
			Address e = f.getEntryPoint();
			tag(f, TAG_ONLY, only.contains(e));
			tag(f, TAG_BOTH, sa1.contains(e) && !only.contains(e));
		}
	}

	private static List<Address> starts(AddressSetView set) {
		return starts(set.getAddresses(true));
	}

	private static List<Address> starts(Iterable<Address> addresses) {
		List<Address> out = new ArrayList<>();
		addresses.forEach(out::add);
		return out;
	}

	/** Every instruction flow reaches from {@code roots}: calls, jumps and fall-through. */
	private static AddressSet reach(Program program, Collection<Address> roots,
			TaskMonitor monitor) throws CancelledException {
		Listing listing = program.getListing();
		AddressSet seen = new AddressSet();
		Deque<Address> work = new ArrayDeque<>(roots);
		while (!work.isEmpty()) {
			monitor.checkCancelled();
			Address a = work.pop();
			if (seen.contains(a)) {
				continue;
			}
			Instruction in = listing.getInstructionAt(a);
			if (in == null) {
				continue;
			}
			seen.add(in.getMinAddress(), in.getMaxAddress());
			for (Reference r : in.getReferencesFrom()) {
				if (r.getReferenceType().isFlow()) {
					work.push(r.getToAddress());
				}
			}
			Address next = in.getFallThrough();
			if (next != null) {
				work.push(next);
			}
		}
		return seen;
	}

	private static void retarget(Program program, Instruction in, boolean runtimeCode) {
		ReferenceManager rm = program.getReferenceManager();
		for (Reference r : in.getReferencesFrom()) {
			if (r.getReferenceType().isFlow()) {
				foldFlow(program, in, r, runtimeCode);
				continue;
			}
			if (r.getSource() != SourceType.ANALYSIS || r instanceof OffsetReference) {
				continue;
			}
			Address to = SnesSa1.foldIram(program, in.getMinAddress(), r.getToAddress());
			if (to.equals(r.getToAddress())) {
				// A canonical $7E reference placed before the code was known to be SA-1-only
				// (grm-9nxj.64); the SA-1 sees I-RAM there.
				to = SnesCanonical.sa1Iram(program, in, r.getToAddress());
			}
			if (to.equals(r.getToAddress())) {
				continue;
			}
			boolean primary = r.isPrimary();
			rm.delete(r);
			Reference moved = rm.addMemoryReference(in.getMinAddress(), to, r.getReferenceType(),
				SourceType.ANALYSIS, r.getOperandIndex());
			if (primary) {
				rm.setPrimary(moved, true);
			}
		}
	}

	/** Moves a flow reference from SA-1-only code into low memory to I-RAM. */
	private static void foldFlow(Program program, Instruction in, Reference r,
			boolean runtimeCode) {
		if (r.getReferenceType().isFallthrough() || r.getSource() == SourceType.USER_DEFINED) {
			return;
		}
		Address to = SnesSa1.foldIram(program, in.getMinAddress(), r.getToAddress());
		if (to.equals(r.getToAddress())) {
			return;
		}
		move(program, in, r, to);
		if (runtimeCode) {
			RuntimeCode.note(program, in.getMinAddress(), to);
		}
	}

	/**
	 * Undoes {@link #foldFlow} for code no longer SA-1-only: a flow reference into I-RAM whose
	 * operand names the low-memory address goes back there. The note follows it; without one
	 * the disassembler's Error is put back.
	 */
	private static void unfoldFlows(Program program, Instruction in, boolean runtimeCode) {
		for (Reference r : in.getReferencesFrom()) {
			if (!r.getReferenceType().isFlow() || r.getReferenceType().isFallthrough() ||
				r.getSource() == SourceType.USER_DEFINED) {
				continue;
			}
			Address named = operandAddress(in, r.getToAddress());
			if (named == null || named.equals(r.getToAddress()) ||
				!r.getToAddress().equals(SnesSa1.foldIramUnconditionally(program, named))) {
				continue;
			}
			move(program, in, r, named);
			if (runtimeCode) {
				RuntimeCode.note(program, in.getMinAddress(), named);
			}
			else {
				RuntimeCode.unnote(program, in.getMinAddress());
				program.getBookmarkManager().setBookmark(in.getMinAddress(), BookmarkType.ERROR,
					RuntimeCode.BAD_CATEGORY, RuntimeCode.REFUSALS.get(0) + " (flow from " +
						in.getMinAddress() + ")");
			}
		}
	}

	/**
	 * The low-memory address the instruction's operand bytes name, in the bank of {@code to}:
	 * the 16-bit operand of a {@code JSR}/{@code JMP abs} or {@code JSL}/{@code JML long}. Read
	 * from the bytes because {@link Instruction#getAddress(int)} answers with the operand's
	 * primary reference, which after a fold is the I-RAM address itself.
	 */
	private static Address operandAddress(Instruction in, Address to) {
		try {
			int op = in.getByte(0) & 0xff;
			if (op != 0x20 && op != 0x4c && op != 0x22 && op != 0x5c) {
				return null;
			}
			int off = (in.getByte(1) & 0xff) | (in.getByte(2) & 0xff) << 8;
			return to.getNewAddress((to.getOffset() & 0xff0000) | off);
		}
		catch (MemoryAccessException e) {
			return null;
		}
	}

	private static void move(Program program, Instruction in, Reference r, Address to) {
		ReferenceManager rm = program.getReferenceManager();
		rm.delete(r);
		rm.addMemoryReference(in.getMinAddress(), to, r.getReferenceType(), r.getSource(),
			r.getOperandIndex());
	}

	private static void tag(Function f, String name, boolean want) {
		boolean has = false;
		for (FunctionTag t : f.getTags()) {
			has |= t.getName().equals(name);
		}
		if (want && !has) {
			f.addTag(name);
		}
		else if (!want && has) {
			f.removeTag(name);
		}
	}
}
