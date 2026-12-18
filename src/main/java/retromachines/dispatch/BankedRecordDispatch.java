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

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Reference;

import retromachines.banking.BankContext;
import retromachines.banking.BankState;
import retromachines.banking.FarCallTrampoline;
import retromachines.flow.FlowEdges;
import retromachines.dataflow.PcodeShapes;
/**
 * Pure logic for grm-gipk.45: a game-state dispatch through 3-byte {@code (bank, lo, hi)}
 * records, where a bank-switch HELPER reads the bank from a RAM cell. Astyanax (MMC3), fixed
 * bank:
 *
 * <pre>
 *   e07f  LDA $f2 / TAX                     ; index, premultiplied by 3
 *   e082  LDA $e098,X / STA $18             ; target lo
 *   e087  LDA $e099,X / STA $19             ; target hi
 *   e08c  LDA $e097,X / STA $08             ; bank byte, into RAM cell $08
 *   e091  JSR $e3e7                         ; R6 = [$08], R7 = [$08] + 1 (two select/data pairs)
 *   e094  JMP ($0018)
 * </pre>
 *
 * Twenty records live at {@code $e097}; some targets sit in the fixed range, where the bank
 * byte is irrelevant. Ghidra's own switch recovery sees a pointer written from an indexed load
 * and gives up, and the targets lie in the overlay the record's bank selects.
 *
 * <p><b>Recognition</b> ({@link #match}): on the straight-line run ending at the {@code JMP
 * (P)} (backed up through fall-through, stopping at a join), the last writes of {@code P} and
 * {@code P+1} are {@code STA} of {@code LDA T+i,R} / {@code LDA T+j,R}; some other cell
 * {@code C} is last written by {@code STA} of {@code LDA T+k,R}; {@code {i,j,k} = {0,1,2}} (stride
 * 3, any field order); {@code R} is one index register that nothing in the run changes between
 * the three loads; the three stores come before the last {@code JSR H}, and nothing after it
 * writes them. Declined silently (not this idiom) otherwise.
 *
 * <p><b>Bank state</b> ({@link #resolve}): per record, {@link BankContext#stateAfterHelper}
 * runs the helper with {@code C} seeded to the record's bank byte, from the bank state in force
 * before the {@code JSR}; the target word is then placed with {@link BankContext#resolveUnder},
 * or, in a block no overlay covers (a fixed range), taken as it is.
 * No single-field shortcut is taken, because MMC3 commits one bank through several mechanism
 * writes.
 *
 * <p><b>Bounds.</b> Nothing in the bytes says how many records there are (the index cell's
 * writers cannot bound it: Astyanax has exactly one, a constant store). The walk ends at the
 * first record for which any of these holds: the helper does not run straight to {@code RTS}
 * under it, or the state does not determine the target's occupant (a bank the cart does not
 * have); the target is not plausible code ({@link InlineJumpTableDispatch#plausibleTarget});
 * any record byte is already an instruction, or is referenced from outside the dispatch's own
 * instructions. Ended by none of them within {@link #MAX_RECORDS} records, or at record zero,
 * the site is declined with the reason.
 *
 * <p><b>Both ends</b> (table-trim-rules-apply-to-both-ends): the START is the address the code
 * itself names ({@code T}, the lowest of the three load operands), not a bound inferred from
 * the bytes, so no rule trims it; a start cut could only drop real low records. Every end rule
 * above applies at the end only, for that reason.
 *
 * @see <a href="urn:bead:grm-gipk.45">grm-gipk.45</a>
 */
final class BankedRecordDispatch {

	/** Bytes per record. */
	static final int STRIDE = 3;

	/** The record cap: a table nothing ends within this many records is declined. */
	static final int MAX_RECORDS = 64;

	/** How far back the straight-line run is read. */
	private static final int MAX_RUN = 64;

	private BankedRecordDispatch() {
	}

	/**
	 * A recognized dispatch. {@code bankOff}/{@code loOff}/{@code hiOff} are the byte offsets
	 * of the three fields within a record; {@code own} are the run's instructions, whose own
	 * operand references to the table never count as references from elsewhere.
	 */
	record Shape(Address jmp, Address jsr, Address helper, Address table, long cell, int bankOff,
			int loOff, int hiOff, Set<Address> own) {
	}

	/** One accepted record: its position, bank byte, and the placed target. */
	record Placed(int index, int bank, Address target) {
	}

	/**
	 * The outcome of {@link #resolve}: the accepted records, why the site was declined (null
	 * unless declined), and whether the helper is simply not disassembled yet (try again later,
	 * no verdict).
	 */
	record Resolution(List<Placed> records, String declined, boolean pending, String endNote) {
	}

	/** Where an accumulator value came from: {@code LDA base,reg} at run position {@code pos}. */
	private record Source(long base, char reg, int pos) {
	}

	/** The idiom ending at {@code jmp}, or {@code null} when it is not this one. */
	static Shape match(Program program, Instruction jmp) {
		if (!IndirectJumpConstantPointer.isIndirectJumpSite(jmp)) {
			return null;
		}
		Address pAddr = IndirectJumpConstantPointer.pointerCell(jmp);
		if (pAddr == null) {
			return null;
		}
		long p = pAddr.getOffset();
		Listing listing = program.getListing();
		List<Instruction> run = new ArrayList<>();
		run.add(jmp);
		Instruction cur = jmp;
		while (run.size() < MAX_RUN) {
			Instruction prev = FlowEdges.fallThroughPredecessor(listing, cur);
			if (prev == null) {
				break;
			}
			run.add(0, prev);
			cur = prev;
			if (hasJoin(prev)) {
				break;
			}
		}
		Map<Long, Source> cells = new HashMap<>();
		Map<Long, Integer> writePos = new HashMap<>();
		Map<Integer, Instruction> loadAt = new HashMap<>();
		Source acc = null;
		Instruction jsr = null;
		int jsrPos = -1;
		int last = run.size() - 1;
		for (int pos = 0; pos < last; pos++) {
			Instruction i = run.get(pos);
			int op = byteAt(i, 0);
			if (op == 0xbd || op == 0xb9) {
				int w = word(i);
				acc = w < 0 ? null : new Source(w, op == 0xbd ? 'X' : 'Y', pos);
				loadAt.put(pos, i);
				continue;
			}
			if (op == 0x85 || op == 0x8d) {
				long cell = op == 0x85 ? byteAt(i, 1) : word(i);
				if (cell < 0) {
					return null;
				}
				cells.put(cell, acc);
				writePos.put(cell, pos);
				continue;
			}
			if (i.getFlowType().isCall()) {
				if (op == 0x20) {
					jsr = i;
					jsrPos = pos;
				}
				acc = null;
				continue;
			}
			if (FarCallTrampoline.writesRegister(program, i, 'A')) {
				acc = null;
			}
			if (PcodeShapes.hasComputedStore(i)) {
				cells.clear();
			}
			for (Address w : PcodeShapes.memoryWrites(i)) {
				cells.remove(w.getOffset());
				writePos.put(w.getOffset(), pos);
			}
		}
		if (jsr == null || jsr.getFlows().length != 1) {
			return null;
		}
		Source lo = cells.get(p);
		Source hi = cells.get(p + 1);
		if (lo == null || hi == null || lo.reg() != hi.reg() || lo.base() == hi.base() ||
			writePos.get(p) >= jsrPos || writePos.get(p + 1) >= jsrPos) {
			return null;
		}
		long cellC = -1;
		Source bank = null;
		for (Map.Entry<Long, Source> e : cells.entrySet()) {
			Source s = e.getValue();
			if (e.getKey() == p || e.getKey() == p + 1 || s == null || s.reg() != lo.reg() ||
				s.pos() >= jsrPos || writePos.get(e.getKey()) >= jsrPos || !isStride(lo, hi, s)) {
				continue;
			}
			if (bank != null) {
				return null; // two candidate bank cells: not sure which one the helper reads
			}
			cellC = e.getKey();
			bank = s;
		}
		if (bank == null) {
			return null;
		}
		int first = Math.min(lo.pos(), Math.min(hi.pos(), bank.pos()));
		int lastLoad = Math.max(lo.pos(), Math.max(hi.pos(), bank.pos()));
		for (int pos = first; pos <= lastLoad; pos++) {
			Instruction i = run.get(pos);
			if (!loadAt.containsKey(pos) && (i.getFlowType().isCall() ||
				FarCallTrampoline.writesRegister(program, i, lo.reg()))) {
				return null; // the index register is not one value across the loads
			}
		}
		long t = Math.min(lo.base(), Math.min(hi.base(), bank.base()));
		Address table = loadAt.get(lo.pos()).getMinAddress().getAddressSpace().getAddress(t);
		Set<Address> own = new HashSet<>();
		for (Instruction i : run) {
			own.add(i.getMinAddress());
		}
		return new Shape(jmp.getMinAddress(), jsr.getMinAddress(), jsr.getFlows()[0], table,
			cellC, (int) (bank.base() - t), (int) (lo.base() - t), (int) (hi.base() - t), own);
	}

	private static boolean isStride(Source a, Source b, Source c) {
		long t = Math.min(a.base(), Math.min(b.base(), c.base()));
		Set<Long> offs = new HashSet<>(List.of(a.base() - t, b.base() - t, c.base() - t));
		return offs.equals(Set.of(0L, 1L, 2L));
	}

	/**
	 * Reads the records of {@code shape}, placing each target under the bank state its bank
	 * byte gives (see the class javadoc for the end rules).
	 */
	static Resolution resolve(Program program, BankContext ctx, Shape shape) {
		Listing listing = program.getListing();
		Instruction jsr = listing.getInstructionAt(shape.jsr());
		if (jsr == null || listing.getInstructionAt(shape.helper()) == null) {
			return new Resolution(List.of(), null, true, null);
		}
		BankState before = ctx.stateBefore(jsr);
		AddressSpace home = program.getAddressFactory().getDefaultAddressSpace();
		Memory memory = program.getMemory();
		List<Placed> records = new ArrayList<>();
		String end = null;
		for (int n = 0; n < MAX_RECORDS && end == null; n++) {
			Address rec;
			try {
				rec = shape.table().add((long) STRIDE * n);
			}
			catch (RuntimeException e) {
				end = "table runs off the address space";
				break;
			}
			int[] b = new int[STRIDE];
			try {
				for (int k = 0; k < STRIDE; k++) {
					b[k] = memory.getByte(rec.add(k)) & 0xff;
				}
			}
			catch (MemoryAccessException | RuntimeException e) {
				end = "record " + n + " is not readable";
				break;
			}
			String used = bytesInUse(program, shape, rec);
			if (used != null) {
				end = "record " + n + " " + used;
				break;
			}
			int bank = b[shape.bankOff()];
			BankState after = ctx.stateAfterHelper(shape.helper(), before,
				Map.of(shape.cell(), bank));
			if (after == null) {
				end = "record " + n + ": helper " + shape.helper() +
					" does not run straight to RTS under bank byte $" + Integer.toHexString(bank);
				break;
			}
			long word = ((long) b[shape.hiOff()] << 8) | b[shape.loOff()];
			Address target = ctx.resolveUnder(after, home.getAddress(word));
			if (target == null && realizesSomeBank(program, ctx, after)) {
				target = fixedHomeTarget(program, home.getAddress(word));
			}
			if (target == null) {
				end = "record " + n + ": bank byte $" + Integer.toHexString(bank) +
					" does not determine where $" + Long.toHexString(word) + " lies";
				break;
			}
			if (!InlineJumpTableDispatch.plausibleTarget(program, target)) {
				end = "record " + n + ": target " + target + " is not plausible code";
				break;
			}
			records.add(new Placed(n, bank, target));
		}
		if (records.isEmpty()) {
			return new Resolution(List.of(), end == null ? "no records" : end, false, end);
		}
		if (end == null) {
			return new Resolution(List.of(), "nothing ended the table within " + MAX_RECORDS +
				" records", false, null);
		}
		return new Resolution(records, null, false, end);
	}

	/**
	 * {@code word} itself when it lies in a block no overlay covers: a FIXED range ($C000 and up
	 * on MMC3), which every bank state reads as the same bytes, so the record's bank byte is
	 * irrelevant to it. The bank state names no occupant for such an offset, which is why it is
	 * asked here and not of {@link BankContext#resolveUnder}. {@code null} for a banked or
	 * unmapped offset.
	 */
	private static Address fixedHomeTarget(Program program, Address word) {
		MemoryBlock block = program.getMemory().getBlock(word);
		return block != null && !block.isOverlay() &&
			!SplitDispatchTableAnalyzer.isBanked(program, block) ? word : null;
	}

	/**
	 * Whether {@code state} places a real bank in at least one banked window. A fixed-range target
	 * ignores the record's bank byte, so without this a junk record past the table's end (bank byte
	 * $48 on a 16-bank cart) whose word happens to land at $C000+ would be accepted; requiring the
	 * byte to name a bank the cartridge has keeps the bank rule as an end signal for every record.
	 */
	private static boolean realizesSomeBank(Program program, BankContext ctx, BankState state) {
		for (MemoryBlock block : program.getMemory().getBlocks()) {
			if (!block.isOverlay() && SplitDispatchTableAnalyzer.isBanked(program, block) &&
				ctx.resolveUnder(state, block.getStart()) != null) {
				return true;
			}
		}
		return false;
	}

	/** The distinct targets of {@code records}, in record order. */
	static Set<Address> targets(List<Placed> records) {
		Set<Address> out = new LinkedHashSet<>();
		for (Placed r : records) {
			out.add(r.target());
		}
		return out;
	}

	/** Why the record at {@code rec} cannot be table data (code, or referenced), else null. */
	private static String bytesInUse(Program program, Shape shape, Address rec) {
		Listing listing = program.getListing();
		for (int k = 0; k < STRIDE; k++) {
			Address a = rec.add(k);
			if (listing.getInstructionContaining(a) != null) {
				return "is already code at " + a;
			}
			for (Reference ref : program.getReferenceManager().getReferencesTo(a)) {
				if (!shape.own().contains(ref.getFromAddress())) {
					return "is referenced from " + ref.getFromAddress();
				}
			}
		}
		return null;
	}

	private static boolean hasJoin(Instruction i) {
		for (Reference ref : i.getProgram().getReferenceManager()
				.getReferencesTo(i.getMinAddress())) {
			if (ref.getReferenceType().isFlow() && !ref.getReferenceType().isFallthrough()) {
				return true;
			}
		}
		return false;
	}

	private static int byteAt(Instruction i, int k) {
		try {
			return i.getByte(k) & 0xff;
		}
		catch (MemoryAccessException e) {
			return -1;
		}
	}

	private static int word(Instruction i) {
		return i.getLength() == 3 ? (byteAt(i, 2) << 8) | byteAt(i, 1) : -1;
	}
}
