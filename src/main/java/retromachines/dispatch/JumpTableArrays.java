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

import ghidra.docking.settings.SettingsDefinition;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressOutOfBoundsException;
import ghidra.program.model.address.AddressRange;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.data.AbstractIntegerDataType;
import ghidra.program.model.data.Array;
import ghidra.program.model.data.ArrayDataType;
import ghidra.program.model.data.ByteDataType;
import ghidra.program.model.data.CharDataType;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.MutabilitySettingsDefinition;
import ghidra.program.model.data.Pointer;
import ghidra.program.model.data.StructureDataType;
import ghidra.program.model.data.Undefined1DataType;
import ghidra.program.model.data.Undefined;
import ghidra.program.model.data.WordDataType;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceManager;
import ghidra.program.model.symbol.SourceType;

/**
 * grm-deve: lays a bounded jump table as a {@code word[n]} array whose every entry carries a
 * {@link RefType#DATA} reference to its case target, replacing the byte array stock
 * {@code DecompilerSwitchAnalysisCmd.labelLoadTable} lays by the decompiler's load size (over its
 * own over-read length). The element type is deliberately a word, not a pointer: pointer data
 * resolves in the pointer's own space, which breaks cross-bank and RTS-trick tables; the explicit
 * reference carries the case's own {@link Address}, overlay space included.
 *
 * <p>Only ever called with kept entries, after the bound landed: a reference to an over-read
 * target would count as an incoming reference and stop the grm-vrkk.11 retraction clearing that
 * junk code. Clears data only, never instructions. The per-entry reference sources are all
 * {@link SourceType#ANALYSIS}, which is also how a previous array of ours is recognised.
 */
public final class JumpTableArrays {

	private JumpTableArrays() {}

	/** Whether {@code start} already holds exactly the array {@link #layWords} would lay. */
	static boolean isLaid(Program program, Address start, List<Address> targets) {
		Data d = program.getListing().getDefinedDataAt(start);
		if (d == null || !isWordArray(d.getDataType()) ||
			((Array) d.getDataType()).getNumElements() != targets.size()) {
			return false;
		}
		for (int i = 0; i < targets.size(); i++) {
			if (targets.get(i) != null && !hasRef(program, start.add(2L * i), targets.get(i))) {
				return false;
			}
		}
		return true;
	}

	/**
	 * Removes a previous array of ours at {@code start} (a word array whose first entry carries an
	 * {@code ANALYSIS} data reference), its references first. Done before a re-bound so the old
	 * entries' references cannot shield stale targets from the retraction. Returns whether it did.
	 */
	public static boolean unlay(Program program, Address start) {
		Listing listing = program.getListing();
		Data d = listing.getDefinedDataAt(start);
		if (d == null || !(isWordArray(d.getDataType()) || isLongArray(d.getDataType())) ||
			!hasAnyRef(program, start)) {
			return false;
		}
		removeAnalysisDataRefs(program, new AddressSet(d.getMinAddress(), d.getMaxAddress()));
		listing.clearCodeUnits(d.getMinAddress(), d.getMaxAddress(), false);
		return true;
	}

	/**
	 * Lays {@code word[targets.size()]} at {@code start} and one data reference per entry (a null
	 * target is a placeholder: no reference, which is how a re-read tells it apart). Clears
	 * stock's byte array at {@code start} (the whole of it, so its over-read tail goes too) and any
	 * undefined or byte data in the extent. Declines, changing nothing, when an instruction or any
	 * other defined data overlaps the extent, or the extent is not addressable. Returns whether the
	 * array was laid.
	 */
	public static boolean layWords(Program program, Address start, List<Address> targets) {
		return layWords(program, start, targets, false);
	}

	/** {@link #layWords(Program, Address, List)}; with {@code overJunkCode} (grm-mav1) instructions
	 *  that only fall-through reaches are cleared rather than declining (see {@link #onlyFallThroughCode}). */
	public static boolean layWords(Program program, Address start, List<Address> targets,
			boolean overJunkCode) {
		int n = targets.size();
		if (!layRuns(program, List.of(new Run(start, n, 2, WordDataType.dataType)), overJunkCode)) {
			return false;
		}
		ReferenceManager refs = program.getReferenceManager();
		for (int i = 0; i < n; i++) {
			if (targets.get(i) != null) {
				refs.addMemoryReference(start.add(2L * i), targets.get(i), RefType.DATA,
					SourceType.ANALYSIS, 0);
			}
		}
		return true;
	}

	/** The long-entry struct's name: a 3-byte (word, bank) element (grm-9nxj.23). */
	static final String LONG_NAME = "long_ptr3";

	/**
	 * grm-9nxj.23: the 3-byte element of a long-pointer table, a {@code word} offset then a
	 * {@code byte} bank. A struct, not a Ghidra pointer: a pointer resolves in the pointer's own
	 * space, and each entry names its own bank.
	 */
	private static StructureDataType longType() {
		StructureDataType st = new StructureDataType(LONG_NAME, 0);
		st.add(WordDataType.dataType, "offset", null);
		st.add(ByteDataType.dataType, "bank", null);
		return st;
	}

	/** Whether {@code dt} is an array of {@link #longType} elements. */
	public static boolean isLongArray(DataType dt) {
		return dt instanceof Array a && a.getDataType().getName().equals(LONG_NAME) &&
			a.getElementLength() == 3;
	}

	/**
	 * grm-9nxj.23: lays {@code long_ptr3[targets.size()]} at {@code start} with one DATA reference
	 * per entry, from the entry's first byte to its own bank:word target. Same constraints as
	 * {@link #layWords}.
	 */
	public static boolean layLongs(Program program, Address start, List<Address> targets) {
		int n = targets.size();
		if (!layRuns(program, List.of(new Run(start, n, 3, longType())), false)) {
			return false;
		}
		ReferenceManager refs = program.getReferenceManager();
		for (int i = 0; i < n; i++) {
			if (targets.get(i) != null) {
				refs.addMemoryReference(start.add(3L * i), targets.get(i), RefType.DATA,
					SourceType.ANALYSIS, 0);
			}
		}
		return true;
	}

	/**
	 * grm-gipk.45: lays {@code byte[count]} at {@code start}, constant, with the same clearing
	 * and declines as {@link #layWords}. For a record table whose field order is code-defined
	 * (no struct to name), so the bytes are only kept from being disassembled.
	 */
	static boolean layBytes(Program program, Address start, int count) {
		return layRuns(program, List.of(new Run(start, count, 1, ByteDataType.dataType)), false);
	}

	/** The record struct's name: it carries stride and field order, so a laid table is recognizable. */
	static String recordName(int stride, boolean bankFirst) {
		return "rtl_record" + stride + (bankFirst ? "_bank_first" : "_word_first");
	}

	/**
	 * grm-gipk.14: the record struct, {@code stride} bytes: a {@code byte} bank and a {@code word}
	 * (in {@code bankFirst} order or word then bank), plus one pad byte at stride 4.
	 */
	private static StructureDataType recordType(int stride, boolean bankFirst) {
		StructureDataType st = new StructureDataType(recordName(stride, bankFirst), 0);
		if (bankFirst) {
			st.add(ByteDataType.dataType, "bank", null);
			st.add(WordDataType.dataType, "target_minus_1", null);
		}
		else {
			st.add(WordDataType.dataType, "target_minus_1", null);
			st.add(ByteDataType.dataType, "bank", null);
		}
		if (stride == 4) {
			st.add(Undefined1DataType.dataType, "pad", null);
		}
		return st;
	}

	/** The record count when {@code start} already holds an array of our record struct, else 0. */
	public static int laidRecords(Program program, Address start, int stride, boolean bankFirst) {
		Data d = program.getListing().getDefinedDataAt(start);
		if (d != null && d.getDataType() instanceof Array a &&
			a.getDataType().getName().equals(recordName(stride, bankFirst)) &&
			a.getElementLength() == stride) {
			return a.getNumElements();
		}
		return 0;
	}

	/**
	 * grm-gipk.14: lays {@code record[targets.size()]} at {@code start} (RTL-trick bank:word
	 * records, see {@link #recordType}) with one data reference per record, from its word field to
	 * the case target. A struct array, not two byte/word arrays, because the bank byte and the word
	 * interleave at the record stride and an array element cannot be shorter than its stride.
	 * Same constraints as {@link #layWords}. A null target is an unused slot: it gets no reference.
	 */
	public static boolean layRecords(Program program, Address start, int stride, boolean bankFirst,
			List<Address> targets) {
		int n = targets.size();
		if (!layRuns(program, List.of(new Run(start, n, stride, recordType(stride, bankFirst))), false)) {
			return false;
		}
		ReferenceManager refs = program.getReferenceManager();
		int wordOff = bankFirst ? 1 : 0;
		for (int i = 0; i < n; i++) {
			if (targets.get(i) != null) {
				refs.addMemoryReference(start.add((long) stride * i + wordOff), targets.get(i),
					RefType.DATA, SourceType.ANALYSIS, 0);
			}
		}
		return true;
	}

	/**
	 * grm-d3tu: whether {@code lo} and {@code lo+gap} already hold exactly the pair of byte arrays
	 * {@link #layPlanar} would lay, with the reference from each low-byte entry.
	 */
	static boolean isLaidPlanar(Program program, Address lo, int gap, List<Address> targets) {
		int n = targets.size();
		Address hi;
		try {
			hi = lo.add(gap);
		}
		catch (AddressOutOfBoundsException e) {
			return false;
		}
		if (!isByteArray(program.getListing().getDefinedDataAt(lo), n) ||
			!isByteArray(program.getListing().getDefinedDataAt(hi), n)) {
			return false;
		}
		for (int i = 0; i < n; i++) {
			if (!hasRef(program, lo.add(i), targets.get(i))) {
				return false;
			}
		}
		return true;
	}

	/**
	 * grm-d3tu: lays a split lo/hi table as {@code byte[n]} at {@code lo} (low bytes) and at
	 * {@code lo+gap} (high bytes), with one data reference from each LOW entry to its case target
	 * (the high bytes carry none: an entry's target is the pair). Same constraints as
	 * {@link #layWords}, decided for both halves before anything changes; declines when the halves
	 * would overlap ({@code n > gap}). Stock's byte arrays over either half, or one merged array
	 * spanning both, are absorbed. {@code gap} may be NEGATIVE (grm-gipk.7: an RTS-trick table whose
	 * high half sits at the LOWER address, adventure_island bd50); the halves still must not overlap,
	 * {@code n <= |gap|}.
	 */
	static boolean layPlanar(Program program, Address lo, int gap, List<Address> targets) {
		int n = targets.size();
		if (gap == 0 || n < 1 || n > Math.abs(gap)) {
			return false;
		}
		Address hi;
		try {
			hi = lo.add(gap);
		}
		catch (AddressOutOfBoundsException e) {
			return false;
		}
		if (!layRuns(program, List.of(new Run(lo, n, 1, ByteDataType.dataType),
			new Run(hi, n, 1, ByteDataType.dataType)), false)) {
			return false;
		}
		ReferenceManager refs = program.getReferenceManager();
		for (int i = 0; i < n; i++) {
			refs.addMemoryReference(lo.add(i), targets.get(i), RefType.DATA, SourceType.ANALYSIS, 0);
		}
		return true;
	}

	/**
	 * grm-d3tu: removes a previous planar pair of ours ({@code byte[n]} at {@code lo} whose EVERY
	 * entry carries an {@code ANALYSIS} data reference, and the same-length byte array at
	 * {@code lo+gap}), references first. Returns whether it did. Every entry, not just the first:
	 * stock's own byte load table carries an {@code ANALYSIS} data reference on its first byte (its
	 * pointer-table fallback), and that one must survive a switch we do not lay.
	 */
	static boolean unlayPlanar(Program program, Address lo, int gap) {
		Listing listing = program.getListing();
		Data d = listing.getDefinedDataAt(lo);
		if (d == null || !(d.getDataType() instanceof Array a) || !isByteLike(a.getDataType()) ||
			a.getNumElements() < 2) {
			return false;
		}
		for (int i = 0; i < a.getNumElements(); i++) {
			if (!hasAnyRef(program, lo.add(i))) {
				return false;
			}
		}
		removeAnalysisDataRefs(program, new AddressSet(d.getMinAddress(), d.getMaxAddress()));
		listing.clearCodeUnits(d.getMinAddress(), d.getMaxAddress(), false);
		try {
			Data h = listing.getDefinedDataAt(lo.add(gap));
			if (h != null && h.getDataType() instanceof Array ha && isByteLike(ha.getDataType()) &&
				ha.getNumElements() == a.getNumElements()) {
				listing.clearCodeUnits(h.getMinAddress(), h.getMaxAddress(), false);
			}
		}
		catch (AddressOutOfBoundsException e) {
			// no high half
		}
		return true;
	}

	/**
	 * grm-mav1: whether {@code extent} holds no instruction, or only instructions lying wholly
	 * inside it that nothing but fall-through flow reaches. The latter is the table's own bytes
	 * decoded as junk code by a conditional branch that never falls through at run time (megaman
	 * {@code c89e}: the last case ends {@code BMI}, whose fall-through is the table). Nothing
	 * jumps, calls or branches into such code, so it is not a handler; the caller clears it when
	 * it lays the array. An instruction straddling either edge, or any flow reference into one
	 * (a handler overlapping its table, deadly_towers ddd0), declines.
	 */
	private static boolean onlyFallThroughCode(Program program, AddressSet extent) {
		Listing listing = program.getListing();
		Address start = extent.getMinAddress();
		Instruction first = listing.getInstructionContaining(start);
		if (first != null && !first.getMinAddress().equals(start)) {
			return false;
		}
		Instruction last = listing.getInstructionContaining(extent.getMaxAddress());
		if (last != null && last.getMaxAddress().compareTo(extent.getMaxAddress()) > 0) {
			return false;
		}
		ReferenceManager refs = program.getReferenceManager();
		for (Instruction instr : listing.getInstructions(extent, true)) {
			for (Reference ref : refs.getReferencesTo(instr.getMinAddress())) {
				RefType type = ref.getReferenceType();
				if (type.isFlow() && !type.isFallthrough()) {
					return false;
				}
			}
		}
		return true;
	}

	/** One array to lay: {@code count} elements of {@code type} spaced {@code elemLen} apart. */
	private record Run(Address start, int count, int elemLen, DataType type) {}

	/**
	 * Lays every run or none (up to the final data creation): the checks of all runs come first, a
	 * later run seeing the earlier runs' extents as already cleared, so one stock byte array
	 * spanning two runs is absorbed once.
	 */
	private static boolean layRuns(Program program, List<Run> runs, boolean overJunkCode) {
		Listing listing = program.getListing();
		AddressSet willClear = new AddressSet();
		for (Run run : runs) {
			Address start = run.start();
			Address end;
			try {
				end = start.add((long) run.elemLen() * run.count() - 1);
			}
			catch (AddressOutOfBoundsException e) {
				return false;
			}
			AddressSet extent = new AddressSet(start, end);
			boolean blocked = overJunkCode ? !onlyFallThroughCode(program, extent)
					: listing.getInstructions(extent, true).hasNext() ||
						listing.getInstructionContaining(start) != null;
			if (blocked) {
				return false;
			}
			Address clearEnd = end;
			Data atStart = listing.getDefinedDataAt(start);
			Data containing = listing.getDataContaining(start);
			if (containing != null && atStart == null && !willClear.contains(start) &&
				!Undefined.isUndefined(containing.getDataType())) {
				return false; // starts inside someone else's data
			}
			if (atStart != null) {
				DataType dt = atStart.getDataType();
				if (dt instanceof Array a) {
					if (!isByteLike(a.getDataType())) {
						return false;
					}
					if (atStart.getMaxAddress().compareTo(clearEnd) > 0) {
						clearEnd = atStart.getMaxAddress(); // stock's over-read tail
					}
				}
				else if (!isByteLike(dt)) {
					return false;
				}
			}
			for (Data d : listing.getDefinedData(extent, true)) {
				if (d.getMinAddress().equals(start) || willClear.contains(d.getMinAddress())) {
					continue;
				}
				if (d.getDataType() instanceof Array || !isByteLike(d.getDataType())) {
					return false;
				}
			}
			willClear.add(start, clearEnd);
		}
		// Stock's reference from the table's first byte (its pointer-table fallback) goes with its data.
		removeAnalysisDataRefs(program, willClear);
		for (AddressRange r : willClear) {
			listing.clearCodeUnits(r.getMinAddress(), r.getMaxAddress(), false);
		}
		try {
			for (Run run : runs) {
				Data laid = listing.createData(run.start(),
					new ArrayDataType(run.type(), run.count(), run.elemLen()));
				// As stock's markDataAsConstant does: the decompiler folds loads from constant data, and
				// bank-value recovery reads dispatch tables that way.
				for (SettingsDefinition def : laid.getDataType().getSettingsDefinitions()) {
					if (def instanceof MutabilitySettingsDefinition m) {
						m.setChoice(laid, MutabilitySettingsDefinition.CONSTANT);
					}
				}
			}
		}
		catch (Exception e) {
			return false;
		}
		return true;
	}

	/**
	 * grm-gipk.21: clears what is left of stock's OVER-READ load-table data after a bound, outside
	 * {@code keep} (the array just laid over the kept entries). Stock
	 * {@code DecompilerSwitchAnalysisCmd.labelLoadTable} lays one unsigned-integer unit per load
	 * entry, marked constant, over its own read length, and when it cannot lay an array those are
	 * single units that {@link #layRuns}' array-tail absorption never sees. ff1 B14 {@code a354}:
	 * the 2x128 one-byte loads from {@code a320}/{@code a321} left single bytes over the shop code
	 * at {@code a35c..a41f}, so the kept entries {@code a360}/{@code a3b4} could never be
	 * disassembled. A unit is cleared only when it is exactly stock's shape: not an array, an
	 * integer or undefined type of the load size, constant mutability, starting inside the extent.
	 * Data refs from it go with it. Returns the number of units cleared.
	 *
	 * @param extents stock's load tables as {start offset, entry size, count}, in {@code space}
	 */
	static int clearStaleLoadTableData(Program program, AddressSpace space,
			List<long[]> extents, AddressSet keep) {
		return clearStaleLoadTableData(program, space, extents, keep, new ArrayList<>());
	}

	/**
	 * As {@link #clearStaleLoadTableData(Program, AddressSpace, List, AddressSet)}; adds the target
	 * of each cleared POINTER unit to {@code seeds}. Stock's pointer unit has its target
	 * disassembled, and that code outlives the unit (grm-c9d.13).
	 */
	static int clearStaleLoadTableData(Program program, AddressSpace space,
			List<long[]> extents, AddressSet keep, List<Address> seeds) {
		Listing listing = program.getListing();
		AddressSet clear = new AddressSet();
		for (long[] e : extents) {
			long start = e[0];
			int size = (int) e[1];
			long num = e[2];
			if (num < 2 || size < 1) {
				continue;
			}
			Address lo;
			Address hi;
			try {
				lo = space.getAddress(start);
				hi = lo.add(size * num - 1);
			}
			catch (AddressOutOfBoundsException ex) {
				continue;
			}
			for (Data d : listing.getDefinedData(new AddressSet(lo, hi), true)) {
				if (keep.contains(d.getMinAddress()) || d.getDataType() instanceof Array ||
					d.getLength() != size || !isStockLoadUnit(d)) {
					continue;
				}
				clear.add(d.getMinAddress(), d.getMaxAddress());
				if (d.isPointer() && d.getValue() instanceof Address target) {
					seeds.add(target);
				}
			}
		}
		if (clear.isEmpty()) {
			return 0;
		}
		removeAnalysisDataRefs(program, clear);
		int n = 0;
		for (AddressRange r : clear) {
			listing.clearCodeUnits(r.getMinAddress(), r.getMaxAddress(), false);
			n += (int) r.getLength();
		}
		return n;
	}

	/**
	 * Stock's load-table unit: an integer (or undefined) type, marked constant. Also a pointer,
	 * which {@code labelLoadTable} lays instead of an integer when the load size equals the default
	 * pointer size (2 on SPC700, grm-gipk.44: 128 over-read pointer units per Lufia table, each with
	 * a DATA reference seeding a garbage decode). A pointer is only stock's if it is constant too,
	 * so a pointer a user or another analyzer typed stays.
	 */
	private static boolean isStockLoadUnit(Data d) {
		DataType dt = d.getDataType();
		if (!(dt instanceof AbstractIntegerDataType) && !(dt instanceof Pointer) &&
			!Undefined.isUndefined(dt)) {
			return false;
		}
		for (SettingsDefinition def : dt.getSettingsDefinitions()) {
			if (def instanceof MutabilitySettingsDefinition m) {
				return m.getChoice(d) == MutabilitySettingsDefinition.CONSTANT;
			}
		}
		return false;
	}

	private static boolean isByteArray(Data d, int count) {
		return d != null && d.getDataType() instanceof Array a && isByteLike(a.getDataType()) &&
			a.getNumElements() == count;
	}

	private static boolean isWordArray(DataType dt) {
		return dt instanceof Array a && a.getDataType() instanceof WordDataType &&
			a.getElementLength() == 2;
	}

	/** What stock lays by load size 1: an unsigned-byte (or undefined) element, never a string. */
	private static boolean isByteLike(DataType dt) {
		if (dt == null || dt.getLength() != 1 || dt instanceof CharDataType) {
			return false;
		}
		return dt instanceof AbstractIntegerDataType || Undefined.isUndefined(dt);
	}

	private static boolean hasRef(Program program, Address from, Address to) {
		for (Reference r : program.getReferenceManager().getReferencesFrom(from)) {
			if (RefType.DATA.equals(r.getReferenceType()) && r.getSource() == SourceType.ANALYSIS &&
				r.getToAddress().equals(to)) {
				return true;
			}
		}
		return false;
	}

	private static boolean hasAnyRef(Program program, Address from) {
		for (Reference r : program.getReferenceManager().getReferencesFrom(from)) {
			if (RefType.DATA.equals(r.getReferenceType()) && r.getSource() == SourceType.ANALYSIS) {
				return true;
			}
		}
		return false;
	}

	private static void removeAnalysisDataRefs(Program program, AddressSet range) {
		ReferenceManager refs = program.getReferenceManager();
		List<Reference> doomed = new ArrayList<>();
		var sources = refs.getReferenceSourceIterator(range, true);
		while (sources.hasNext()) {
			for (Reference r : refs.getReferencesFrom(sources.next())) {
				if (RefType.DATA.equals(r.getReferenceType()) && r.getSource() == SourceType.ANALYSIS) {
					doomed.add(r);
				}
			}
		}
		for (Reference r : doomed) {
			refs.delete(r);
		}
	}
}
