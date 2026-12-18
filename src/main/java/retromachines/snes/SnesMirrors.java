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

import java.util.ArrayList;
import java.util.Collection;
import java.util.HashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;

import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressRange;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.Pointer;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.mem.MemoryBlockSourceInfo;
import ghidra.program.model.mem.MemoryBlockType;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolTable;
import ghidra.program.model.symbol.SymbolType;
import ghidra.program.model.util.AddressSetPropertyMap;
import ghidra.util.exception.DuplicateNameException;
import ghidra.util.task.TaskMonitor;

/**
 * Keeps a name and a data type put on one address of a SNES memory visible at every other address
 * that shows the same bytes (grm-9nxj.64). {@link SnesCanonical} sends references to one canonical
 * address (work RAM on {@code $7E}, ROM on its speed class's home, I-RAM, BW-RAM), but the
 * decompiler names a global by the address the p-code reads, which is the as-written one:
 * a direct-page access reads bank $00, an absolute one {@code DBR:operand}. Measured on w_fzero and
 * w_smw: a label on {@code $7E:00F2} does not print for {@code LDA $F2}, a label on
 * {@code $00:00F2} does, and so does the data type (a {@code char} at {@code $00:0D9F} prints
 * {@code '\0'}). So a user or analyzer label on the canonical address is copied to every
 * materialized byte-mapped view of the same byte.
 *
 * <p><b>Views.</b> The views of a byte are its home address (the one not in a byte-mapped block)
 * plus the address in each byte-mapped block whose source range covers it: {@code LOWRAM_00/80}
 * over {@code $7E:0000-1FFF}, {@code SA1_IRAM_80}, the {@code SA1_BWRAM_xx} windows, and the ROM
 * mirror blocks. Nothing is hardcoded about which memory it is.
 *
 * <p><b>Authority.</b> Per group the authority is a primary, non-default, global-namespace label
 * at an address with no instruction, not a function, not volatile (IO is never touched), and not
 * itself a mirror; a user-defined one wins over an analysis one, then the home address wins. A view
 * that already has its own authority-grade symbol is left alone (the user's own label there is
 * not overwritten, and not mirrored back). Every other view gets a copy: the same name in the
 * global namespace, source {@code ANALYSIS}, recorded in the address set {@link #MIRROR_SYMBOLS}
 * so it is never taken for user work, and so it can be renamed or removed when the authority is.
 * The same name at several addresses is legal in Ghidra's global namespace; the decompiler prints
 * the name of the address it reads.
 *
 * <p><b>Data.</b> The authority's defined data type is created at each view with no code unit
 * (recorded in {@link #MIRROR_DATA}), except pointers, which would add references (mirrors must not
 * create xrefs). A data type that cannot be placed (does not fit the mirror block) is skipped.
 *
 * <p>Idempotent: {@link #syncAt} on an unchanged group changes nothing, which is what lets a
 * change listener react to its own edits without looping.
 */
final class SnesMirrors {

	/** Addresses holding a mirrored symbol this class created. */
	static final String MIRROR_SYMBOLS = "SNES_MIRROR_SYMBOLS";
	/** Addresses holding mirrored data this class created. */
	static final String MIRROR_DATA = "SNES_MIRROR_DATA";

	private SnesMirrors() {
	}

	/** Whether mirroring applies: a SNES program with canonicalization on. */
	static boolean applies(Program program) {
		return SnesRomLoader.NAME.equals(program.getExecutableFormat()) &&
			SnesCanonical.enabled(program);
	}

	/** One byte-mapped block: {@code size} bytes at {@code at}, showing those from {@code from}. */
	private record Mapped(long at, long from, long size) {}

	/** The program's byte-mapped blocks, indexed once per pass. */
	static final class Views {
		private final List<Mapped> mapped = new ArrayList<>();

		Views(Program program) {
			for (MemoryBlock b : program.getMemory().getBlocks()) {
				if (b.getType() != MemoryBlockType.BYTE_MAPPED) {
					continue;
				}
				for (MemoryBlockSourceInfo info : b.getSourceInfos()) {
					Optional<AddressRange> r = info.getMappedRange();
					if (r.isPresent()) {
						mapped.add(new Mapped(b.getStart().getOffset(),
							r.get().getMinAddress().getOffset(), b.getSize()));
					}
				}
			}
		}

		/** All addresses showing the byte at {@code a}, home first; just {@code a} if none. */
		List<Address> viewsOf(Address a) {
			long v = a.getOffset();
			long home = v;
			for (Mapped m : mapped) {
				if (v >= m.at && v < m.at + m.size) {
					home = m.from + (v - m.at);
					break;
				}
			}
			List<Address> out = new ArrayList<>();
			out.add(a.getNewAddress(home));
			for (Mapped m : mapped) {
				if (home >= m.from && home < m.from + m.size) {
					Address alias = a.getNewAddress(m.at + (home - m.from));
					if (!out.contains(alias)) {
						out.add(alias);
					}
				}
			}
			return out;
		}
	}

	/** Mirrors every group in the program; call inside a transaction. */
	static void syncAll(Program program, TaskMonitor monitor)
			throws ghidra.util.exception.CancelledException {
		if (!applies(program)) {
			return;
		}
		Views views = new Views(program);
		Set<Address> seen = new HashSet<>();
		SymbolTable st = program.getSymbolTable();
		List<Address> starts = new ArrayList<>();
		for (Symbol s : st.getAllSymbols(false)) {
			monitor.checkCancelled();
			if (s.getSource() != SourceType.DEFAULT && s.getAddress().isMemoryAddress()) {
				starts.add(s.getAddress());
			}
		}
		AddressSetView marked = read(program, MIRROR_SYMBOLS);
		for (Address a : marked.getAddresses(true)) {
			starts.add(a);
		}
		for (Address a : starts) {
			monitor.checkCancelled();
			if (seen.contains(a)) {
				continue;
			}
			List<Address> group = views.viewsOf(a);
			seen.addAll(group);
			if (group.size() > 1) {
				syncGroup(program, group);
			}
		}
	}

	/** Re-syncs the groups of {@code addresses} (a change listener's batch); inside a transaction. */
	static void syncAt(Program program, Collection<Address> addresses) {
		if (!applies(program)) {
			return;
		}
		Views views = new Views(program);
		Set<Address> seen = new HashSet<>();
		for (Address a : addresses) {
			if (a == null || !a.isMemoryAddress() || seen.contains(a)) {
				continue;
			}
			List<Address> group = views.viewsOf(a);
			seen.addAll(group);
			if (group.size() > 1) {
				syncGroup(program, group);
			}
		}
	}

	private static void syncGroup(Program program, List<Address> group) {
		SymbolTable st = program.getSymbolTable();
		Listing listing = program.getListing();
		AddressSetPropertyMap symMap = map(program, MIRROR_SYMBOLS);
		AddressSetPropertyMap dataMap = map(program, MIRROR_DATA);

		for (Address a : group) {
			if (symMap.contains(a)) {
				Symbol own = st.getPrimarySymbol(a);
				if (own != null && own.getSource() == SourceType.USER_DEFINED) {
					symMap.remove(a, a);   // the user renamed our copy: it is theirs now
					dataMap.remove(a, a);
				}
			}
		}
		Symbol authority = null;
		for (Address a : group) {
			Symbol s = candidate(program, a, symMap);
			if (s == null) {
				continue;
			}
			if (authority == null || (s.getSource() == SourceType.USER_DEFINED &&
				authority.getSource() != SourceType.USER_DEFINED)) {
				authority = s;
			}
		}
		for (Address a : group) {
			if (authority != null && a.equals(authority.getAddress())) {
				continue;
			}
			boolean ours = symMap.contains(a);
			Symbol existing = st.getPrimarySymbol(a);
			if (authority == null) {
				if (ours) {
					removeMirror(program, a, symMap, dataMap);
				}
				continue;
			}
			if (!ours && candidate(program, a, symMap) != null) {
				continue;   // the user's own label there
			}
			if (!ours && existing != null && existing.getSource() != SourceType.DEFAULT) {
				continue;   // a function, a code label or something we do not replace
			}
			if (listing.getInstructionAt(a) != null) {
				continue;
			}
			try {
				String name = authority.getName();
				if (ours && existing != null && existing.getName().equals(name)) {
					// already right
				}
				else {
					if (ours && existing != null) {
						existing.delete();
					}
					st.createLabel(a, name, SourceType.ANALYSIS);
					symMap.add(a, a);
				}
			}
			catch (Exception e) {
				continue;   // an invalid or conflicting name: leave this view alone
			}
			syncData(program, authority.getAddress(), a, dataMap);
		}
		if (authority != null) {
			return;
		}
		// No authority: nothing of ours should linger in the group.
		for (Address a : group) {
			if (dataMap.contains(a)) {
				clearMirrorData(program, a, dataMap);
			}
		}
	}

	/** A symbol at {@code a} that can be the authority for its group, or null. */
	private static Symbol candidate(Program program, Address a, AddressSetPropertyMap symMap) {
		if (symMap.contains(a)) {
			return null;
		}
		MemoryBlock block = program.getMemory().getBlock(a);
		if (block == null || block.isVolatile()) {
			return null;
		}
		Symbol s = program.getSymbolTable().getPrimarySymbol(a);
		if (s == null || s.getSource() == SourceType.DEFAULT || s.isExternal() ||
			!SymbolType.LABEL.equals(s.getSymbolType()) || !s.getParentNamespace().isGlobal()) {
			return null;
		}
		if (program.getListing().getInstructionAt(a) != null) {
			return null;
		}
		return s;
	}

	private static void removeMirror(Program program, Address a, AddressSetPropertyMap symMap,
			AddressSetPropertyMap dataMap) {
		Symbol s = program.getSymbolTable().getPrimarySymbol(a);
		if (s != null && s.getSource() != SourceType.DEFAULT) {
			s.delete();
		}
		symMap.remove(a, a);
		clearMirrorData(program, a, dataMap);
	}

	private static void clearMirrorData(Program program, Address a, AddressSetPropertyMap dataMap) {
		if (!dataMap.contains(a)) {
			return;
		}
		Data d = program.getListing().getDefinedDataAt(a);
		if (d != null) {
			program.getListing().clearCodeUnits(d.getMinAddress(), d.getMaxAddress(), false);
		}
		dataMap.remove(a, a);
	}

	/** Gives {@code mirror} the data type defined at {@code authority}, if it can. */
	private static void syncData(Program program, Address authority, Address mirror,
			AddressSetPropertyMap dataMap) {
		Listing listing = program.getListing();
		Data src = listing.getDefinedDataAt(authority);
		Data cur = listing.getDefinedDataAt(mirror);
		boolean ours = dataMap.contains(mirror);
		DataType want = src == null || src.getDataType() instanceof Pointer ? null
				: src.getDataType();
		if (want == null) {
			if (ours) {
				clearMirrorData(program, mirror, dataMap);
			}
			return;
		}
		if (cur != null && !ours) {
			return;   // someone else's data
		}
		if (cur != null && cur.getDataType().isEquivalent(want)) {
			return;
		}
		try {
			if (cur != null) {
				listing.clearCodeUnits(cur.getMinAddress(), cur.getMaxAddress(), false);
			}
			else if (listing.getCodeUnitAt(mirror) instanceof Data d && d.isDefined()) {
				return;
			}
			Data made = listing.createData(mirror, want);
			if (made.getReferencesFrom().length > 0) {
				listing.clearCodeUnits(made.getMinAddress(), made.getMaxAddress(), false);
				dataMap.remove(mirror, mirror);
				return;
			}
			dataMap.add(mirror, mirror);
		}
		catch (Exception e) {
			dataMap.remove(mirror, mirror);   // does not fit or conflicts: no mirror data
		}
	}

	private static AddressSetView read(Program program, String name) {
		AddressSetPropertyMap m = program.getAddressSetPropertyMap(name);
		return m == null ? new AddressSet() : m.getAddressSet();
	}

	private static AddressSetPropertyMap map(Program program, String name) {
		AddressSetPropertyMap m = program.getAddressSetPropertyMap(name);
		if (m != null) {
			return m;
		}
		try {
			return program.createAddressSetPropertyMap(name);
		}
		catch (DuplicateNameException e) {
			throw new IllegalStateException(e);   // just looked: it is not there
		}
	}

	/** The addresses a program-change record concerns, for {@link #syncAt}. */
	static boolean isRelevant(ghidra.program.util.ProgramEvent type) {
		return switch (type) {
			case SYMBOL_ADDED, SYMBOL_REMOVED, SYMBOL_RENAMED, SYMBOL_PRIMARY_STATE_CHANGED,
				SYMBOL_SOURCE_CHANGED, CODE_ADDED, CODE_REMOVED, CODE_REPLACED -> true;
			default -> false;
		};
	}

	/** Used by tests: the symbols this class created. */
	static AddressSetView mirrorSymbols(Program program) {
		return read(program, MIRROR_SYMBOLS);
	}
}
