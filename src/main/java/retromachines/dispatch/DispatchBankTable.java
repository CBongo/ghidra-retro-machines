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
import java.util.List;
import java.util.SortedSet;
import java.util.TreeSet;

import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressIterator;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.util.StringPropertyMap;
import ghidra.util.exception.DuplicateNameException;

import retromachines.dataflow.LoopIdioms;
import retromachines.flow.FlowEdges;
import retromachines.flow.MosOperands;

/**
 * The per-slot BANK TABLE of a split dispatch {@link SplitDispatchTableAnalyzer} resolved, left
 * in the program for later passes (bead grm-x2mu).
 * <p>
 * rygar's {@code c190 JMP ($0000)} dispatches over eleven live slots; slot {@code i}'s handler
 * runs in the bank {@code $C193[i]} names, which the dispatch's own helper call switches in. The
 * analyzer proves the slot extent by its walk. A bank-table read elsewhere ({@code c549}'s
 * restore: {@code LDY $12 / LDX $C193,Y / JSR $C0EC}) is then known to name one of the bytes of
 * that extent, if its index is the dispatch's. This record carries exactly that: the table, the
 * {@code LDX} that reads it, the cell its index register came from, and the banks of the accepted
 * slots.
 * <p>
 * <b>Persistence.</b> A user property map keyed by the dispatch jump, namespaced like
 * {@code OverlayRefProvenance}'s. The analyzer rewrites the same value each time it re-resolves
 * the site (writing nothing when it is unchanged), and a reader trusts an entry only while the
 * program still shows what it was made from ({@link #entriesFor}): the jump is still a computed
 * jump and the {@code LDX} is still an indexed load of the table. Nothing here infers an extent
 * from typed data or from the table's bytes.
 */
public final class DispatchBankTable {

	/** The user-property-map name. */
	public static final String PROPERTY_MAP = "Retro Machines.Dispatch Bank Table";

	/** How far back {@link #indexCell} looks for the index register's load. */
	private static final int MAX_BACK = 24;

	private DispatchBankTable() {
	}

	/**
	 * One resolved dispatch's bank table. {@code indexCell} is the offset of the cell the index
	 * register was loaded from (null when it could not be traced), {@code slots} the count of
	 * accepted slots and {@code banks} the bank bytes of exactly those slots.
	 */
	public record Entry(Address jump, Address load, Address table, Long indexCell, int slots,
			SortedSet<Integer> banks) {

		/** The entry for an index cell given as an address (null: untraced). */
		public Entry(Address jump, Address load, Address table, Address indexCell, int slots,
				SortedSet<Integer> banks) {
			this(jump, load, table, indexCell == null ? null : indexCell.getOffset(), slots, banks);
		}

		String encode() {
			List<String> banksText = new ArrayList<>();
			for (int b : banks) {
				banksText.add(Integer.toHexString(b));
			}
			return "L=" + Long.toHexString(load.getOffset()) + ";T=" +
				Long.toHexString(table.getOffset()) + ";C=" +
				(indexCell == null ? "-" : Long.toHexString(indexCell)) + ";N=" + slots + ";B=" +
				String.join(",", banksText);
		}

		/** The decoded entry for the jump at {@code jump}, or null for a malformed value. */
		static Entry decode(Address jump, String value) {
			try {
				AddressSpace space = jump.getAddressSpace();
				Address load = null;
				Address table = null;
				Long cell = null;
				int slots = -1;
				SortedSet<Integer> banks = new TreeSet<>();
				for (String field : value.split(";")) {
					String v = field.substring(2);
					switch (field.substring(0, 2)) {
						case "L=" -> load = space.getAddress(Long.parseLong(v, 16));
						case "T=" -> table = space.getAddress(Long.parseLong(v, 16));
						case "C=" -> cell = "-".equals(v) ? null : Long.parseLong(v, 16);
						case "N=" -> slots = Integer.parseInt(v);
						case "B=" -> {
							if (!v.isEmpty()) {
								for (String b : v.split(",")) {
									banks.add(Integer.parseInt(b, 16));
								}
							}
						}
						default -> {
							return null;
						}
					}
				}
				return load == null || table == null || slots < 1 || banks.isEmpty() ? null
						: new Entry(jump, load, table, cell, slots, banks);
			}
			catch (RuntimeException e) {
				return null;
			}
		}
	}

	/**
	 * Records {@code entry}, creating the map if need be. Must run inside a transaction; writes
	 * nothing when the record is already there.
	 */
	public static void record(Program program, Entry entry) {
		StringPropertyMap map = open(program, true);
		if (map == null) {
			return;
		}
		String value = entry.encode();
		if (!value.equals(map.getString(entry.jump()))) {
			map.add(entry.jump(), value);
		}
	}

	private static StringPropertyMap open(Program program, boolean create) {
		StringPropertyMap map = program.getUsrPropertyManager().getStringPropertyMap(PROPERTY_MAP);
		if (map != null || !create) {
			return map;
		}
		try {
			return program.getUsrPropertyManager().createStringPropertyMap(PROPERTY_MAP);
		}
		catch (DuplicateNameException e) {
			return null;
		}
	}

	/**
	 * The records for the bank table at {@code table} that the program still supports: the
	 * recorded jump is still a computed jump and the recorded load is still an indexed
	 * {@code LDX}/{@code LDY} of {@code table}.
	 */
	public static List<Entry> entriesFor(Program program, Address table) {
		List<Entry> out = new ArrayList<>();
		StringPropertyMap map = open(program, false);
		if (map == null) {
			return out;
		}
		Listing listing = program.getListing();
		AddressIterator it = map.getPropertyIterator();
		while (it.hasNext()) {
			Address jump = it.next();
			String value = map.getString(jump);
			Entry e = value == null ? null : Entry.decode(jump, value);
			if (e == null || !e.table().equals(table)) {
				continue;
			}
			Instruction jumpInstr = listing.getInstructionAt(jump);
			Instruction load = listing.getInstructionAt(e.load());
			if (jumpInstr != null && jumpInstr.getFlowType().isComputed() && load != null &&
				table.equals(LoopIdioms.indexedBase(load))) {
				out.add(e);
			}
		}
		return out;
	}

	/**
	 * The cell the index register of the indexed load {@code load} was loaded from, or null:
	 * walking back over straight-line code (a fall-through predecessor, or the one incoming
	 * branch), to the plain load of that register from a fixed cell, with no call, no join and
	 * no other write to the register in between. The cell's own contents are not followed; only
	 * which cell is named.
	 */
	public static Long indexCellOffset(Instruction load) {
		Register indexReg = LoopIdioms.indexReg(load);
		if (indexReg == null || LoopIdioms.indexedBase(load) == null) {
			return null;
		}
		char reg = indexReg.getName().toUpperCase(java.util.Locale.ROOT).charAt(0);
		Program program = load.getProgram();
		Listing listing = program.getListing();
		Instruction cur = load;
		for (int i = 0; i < MAX_BACK; i++) {
			Instruction prev = FlowEdges.fallThroughPredecessor(listing, cur);
			if (prev == null) {
				prev = onlyFlowPredecessor(program, cur);
			}
			else if (FlowEdges.isControlFlowJoin(program, cur, prev)) {
				return null;
			}
			if (prev == null || prev.getFlowType().isCall()) {
				return null;
			}
			if (MosOperands.modifiesRegister(prev, reg)) {
				return plainCell(prev);
			}
			cur = prev;
		}
		return null;
	}

	/** {@link #indexCellOffset} as an address in the load's space, or null. */
	public static Address indexCell(Instruction load) {
		Long offset = indexCellOffset(load);
		return offset == null ? null : load.getMinAddress().getAddressSpace().getAddress(offset);
	}

	/** The single instruction that branches or jumps to {@code cur}, when nothing else reaches it. */
	private static Instruction onlyFlowPredecessor(Program program, Instruction cur) {
		Address from = null;
		for (Reference ref : program.getReferenceManager().getReferencesTo(cur.getMinAddress())) {
			if (!ref.getReferenceType().isFlow() || ref.getReferenceType().isCall()) {
				continue;
			}
			if (from != null && !from.equals(ref.getFromAddress())) {
				return null;
			}
			from = ref.getFromAddress();
		}
		return from == null ? null : program.getListing().getInstructionAt(from);
	}

	/** The offset {@code instr}, which writes the index register, names when it is a plain load
	 *  of one fixed cell. An immediate, a transfer, an increment and an indexed mode name no address
	 *  operand (an indexed operand is a scalar and a register), so they answer null. */
	private static Long plainCell(Instruction instr) {
		Address cell = null;
		for (Object o : instr.getOpObjects(0)) {
			if (o instanceof Address a) {
				cell = a;
			}
		}
		return cell == null ? null : cell.getOffset();
	}
}
