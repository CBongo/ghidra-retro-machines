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
package retromachines.descriptor;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.data.Array;
import ghidra.program.model.data.ByteDataType;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.Undefined;
import ghidra.program.model.data.WordDataType;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.task.TaskMonitor;

import retromachines.support.AnalyzerLog;
import retromachines.support.FunctionCreator;

/**
 * Applies a game descriptor's {@code pointer_tables} hint (bead grm-hb6.29): each entry names a
 * run of code-pointer words in the program's byte order, {@code count} of them at
 * {@code start + i*stride}. For every element the analyzer lays a {@code word}, adds a {@link RefType#DATA} reference to the
 * target (resolved in the entry's block when the target falls in that block's range, else in the
 * base space), disassembles the target and creates a function there unless one exists.
 *
 * <p>The hint wins over earlier analysis: instructions overlapping a table element are cleared
 * (and logged), since the owner stated those bytes are data. An unresolvable block or unmapped
 * target is logged once and skipped; nothing here throws. Idempotent, so it re-applies on
 * re-analysis. Priority sits just after DISASSEMBLY (measured on kicarus: running after the
 * dispatch resolvers instead changes nothing); a word or word array already laid over an element
 * by another analyzer is accepted as is.
 */
public class PointerTableAnalyzer extends AbstractAnalyzer {

	private static final String NAME = "Descriptor Pointer Tables";
	private static final String DESCRIPTION =
		"Lays the game descriptor's pointer_tables (code-pointer word tables) as words with data " +
			"references and disassembles and creates functions at their targets.";

	/** Creates the analyzer. */
	public PointerTableAnalyzer() {
		super(NAME, DESCRIPTION, AnalyzerType.BYTE_ANALYZER);
		setPriority(AnalysisPriority.DISASSEMBLY.after());
		setDefaultEnablement(true);
		setSupportsOneTimeAnalysis();
	}

	@Override
	public boolean canAnalyze(Program program) {
		String spec = DescriptorHints.programInfoString(program,
			DescriptorHints.POINTER_TABLES_PROPERTY);
		return spec != null && !spec.isBlank();
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor,
			MessageLog log) {
		List<String> problems = new ArrayList<>();
		List<DescriptorHints.PointerTable> tables = DescriptorHints.parsePointerTables(program,
			problems);
		for (String p : problems) {
			AnalyzerLog.warn(this, log, p);
		}
		apply(program, tables, monitor, log);
		return !monitor.isCancelled();
	}

	/** The testable seam: applies {@code tables}; the caller owns the transaction. */
	void apply(Program program, List<DescriptorHints.PointerTable> tables, TaskMonitor monitor,
			MessageLog log) {
		Set<String> reported = new LinkedHashSet<>();
		for (DescriptorHints.PointerTable t : tables) {
			if (t.block() != null && program.getMemory().getBlock(t.block()) == null) {
				warnOnce(reported, log, "pointer table at 0x" + Long.toHexString(t.start()) +
					" names block '" + t.block() + "', which does not exist; skipped");
				continue;
			}
			for (int i = 0; i < t.count(); i++) {
				if (monitor.isCancelled()) {
					return;
				}
				try {
					applyElement(program, t, i, monitor, log, reported);
				}
				catch (RuntimeException e) {
					warnOnce(reported, log, "pointer table at 0x" + Long.toHexString(t.start()) +
						" element " + i + " skipped: " + e);
				}
			}
		}
	}

	/**
	 * The addresses of the words the game descriptor's {@code pointer_tables} states. The data
	 * reference this analyzer adds from such a word marks its target as an entry point a person
	 * vouches for (bead grm-n646).
	 */
	public static Set<Address> statedWords(Program program) {
		Set<Address> out = new HashSet<>();
		for (DescriptorHints.PointerTable t : DescriptorHints.parsePointerTables(program,
			new ArrayList<>())) {
			for (int i = 0; i < t.count(); i++) {
				Address at = resolve(program, t.block(), t.start() + (long) i * t.stride());
				if (at != null) {
					out.add(at);
				}
			}
		}
		return out;
	}

	/**
	 * The number of words in the table of code addresses that the game descriptor states at
	 * {@code start}, or 0 if it states none there (bead grm-oua7).
	 */
	public static int statedCodeWords(Program program, Address start) {
		for (DescriptorHints.PointerTable t : DescriptorHints.parsePointerTables(program,
			new ArrayList<>())) {
			if (t.stride() == 2 && t.width() == 2 && "code".equals(t.kind()) &&
				start.equals(resolve(program, t.block(), t.start()))) {
				return t.count();
			}
		}
		return 0;
	}

	private void warnOnce(Set<String> reported, MessageLog log, String msg) {
		if (reported.add(msg)) {
			AnalyzerLog.warn(this, log, msg);
		}
	}

	private static Address resolve(Program program, String block, long offset) {
		if (block != null) {
			return DescriptorApply.blockAddress(program, block, offset);
		}
		try {
			Address a = program.getAddressFactory().getDefaultAddressSpace().getAddress(offset);
			return program.getMemory().contains(a) ? a : null;
		}
		catch (RuntimeException e) {
			return null;
		}
	}

	private void applyElement(Program program, DescriptorHints.PointerTable t, int i,
			TaskMonitor monitor, MessageLog log, Set<String> reported) {
		long off = t.start() + (long) i * t.stride();
		String where = "pointer table at 0x" + Long.toHexString(t.start()) + " element " + i;
		Address at = resolve(program, t.block(), off);
		Address end = resolve(program, t.block(), off + t.width() - 1);
		if (at == null || end == null) {
			warnOnce(reported, log, where + " (0x" + Long.toHexString(off) +
				") is outside its block; skipped");
			return;
		}
		int word;
		try {
			int first = program.getMemory().getByte(at) & 0xFF;
			int second = program.getMemory().getByte(end) & 0xFF;
			word = program.getLanguage().isBigEndian() ? first << 8 | second : second << 8 | first;
		}
		catch (MemoryAccessException e) {
			warnOnce(reported, log, where + " has no readable bytes; skipped");
			return;
		}
		Address target = resolve(program, t.block(), word);
		if (target == null) {
			target = resolve(program, null, word);
		}
		if (target == null) {
			warnOnce(reported, log, where + " holds 0x" + Integer.toHexString(word) +
				", which is not mapped; skipped");
			return;
		}

		Listing listing = program.getListing();
		if (!layWord(listing, at, end, log, where)) {
			warnOnce(reported, log, where + " overlaps other defined data; skipped");
			return;
		}
		boolean have = false;
		for (Reference r : program.getReferenceManager().getReferencesFrom(at)) {
			have |= r.getToAddress().equals(target);
		}
		if (!have) {
			program.getReferenceManager().addMemoryReference(at, target, RefType.DATA,
				SourceType.ANALYSIS, 0);
		}
		if (listing.getInstructionAt(target) == null) {
			if (listing.getInstructionContaining(target) != null) {
				warnOnce(reported, log, where + " target " + target +
					" is inside another instruction; not disassembled");
				return;
			}
			new DisassembleCommand(new AddressSet(target), null, true).applyTo(program, monitor);
		}
		if (listing.getInstructionAt(target) != null &&
			program.getFunctionManager().getFunctionAt(target) == null) {
			FunctionCreator.create(program, target, monitor);
		}
	}

	/** Lays a word at {@code at}, clearing conflicting code; false when other data is in the way. */
	private boolean layWord(Listing listing, Address at, Address end, MessageLog log,
			String where) {
		Data existing = listing.getDefinedDataAt(at);
		if (existing != null && existing.getDataType() instanceof WordDataType &&
			existing.getLength() == 2) {
			return true;
		}
		// an element of a word array another analyzer laid (a dispatch resolver's table)
		Data containing0 = listing.getDataContaining(at);
		if (containing0 != null && containing0.getDataType() instanceof Array arr &&
			arr.getDataType() instanceof WordDataType &&
			at.subtract(containing0.getMinAddress()) % 2 == 0) {
			return true;
		}
		AddressSet extent = new AddressSet(at, end);
		for (Data d : listing.getDefinedData(extent, true)) {
			if (!clearable(d.getDataType())) {
				return false;
			}
		}
		Data containing = listing.getDataContaining(at);
		if (containing != null && containing.isDefined() && !clearable(containing.getDataType())) {
			return false;
		}
		if (listing.getInstructions(extent, true).hasNext() ||
			listing.getInstructionContaining(at) != null) {
			AnalyzerLog.warn(this, log, where + ": clearing code over the table bytes at " + at);
		}
		listing.clearCodeUnits(at, end, false);
		try {
			listing.createData(at, WordDataType.dataType);
		}
		catch (Exception e) {
			return false;
		}
		return true;
	}

	private static boolean clearable(DataType dt) {
		if (dt instanceof Array a) {
			dt = a.getDataType();
		}
		return Undefined.isUndefined(dt) || dt instanceof ByteDataType;
	}
}
