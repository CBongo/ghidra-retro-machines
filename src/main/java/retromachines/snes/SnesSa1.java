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

import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Program;
import ghidra.program.model.util.AddressSetPropertyMap;
import ghidra.util.exception.DuplicateNameException;

import retromachines.descriptor.DescriptorHints;
/**
 * What the analyzers share about a SNES program with an SA-1, whose one Program holds the code of
 * both CPUs (owner ruling on grm-9nxj.80): where the SA-1 enters, and which instructions only it
 * runs. Both are kept in the program as address-set property maps, so they survive a save.
 */
final class SnesSa1 {

	/** The SA-1's own entry points, as {@link SnesSa1EntryAnalyzer} found them. */
	private static final String ENTRIES = "SNES_SA1_ENTRY_POINTS";
	/** The instructions only the SA-1 runs, as {@link SnesSa1CodeAnalyzer} worked them out. */
	private static final String ONLY = "SNES_SA1_ONLY_CODE";

	/** I-RAM: $0000-$07FF to the SA-1, $3000-$37FF to both CPUs. */
	static final int IRAM_SIZE = 0x800;
	static final int IRAM_AT = 0x3000;

	private SnesSa1() {
	}

	/** Whether the program is a SNES cartridge whose header names an SA-1. */
	static boolean isSa1(Program program) {
		if (!SnesRomLoader.NAME.equals(program.getExecutableFormat())) {
			return false;
		}
		String chip =
			DescriptorHints.programInfoString(program, DescriptorHints.SNES_CHIPSET_PROPERTY);
		return chip != null && chip.endsWith("(SA-1)");
	}

	static void addEntry(Program program, Address entry) {
		map(program, ENTRIES).add(entry, entry);
	}

	static AddressSetView entries(Program program) {
		return read(program, ENTRIES);
	}

	static AddressSetView onlyCode(Program program) {
		return read(program, ONLY);
	}

	static void setOnlyCode(Program program, AddressSetView code) {
		AddressSetPropertyMap m = map(program, ONLY);
		m.clear();
		m.add(code);
	}

	/**
	 * The address a data access at {@code from} really reaches: in code only the SA-1 runs,
	 * {@code $0000-$07FF} of bank $00 or $80 is I-RAM, which is shown at {@code $3000} of the same
	 * bank. Everything else comes back unchanged.
	 *
	 * @param program the program
	 * @param from the accessing instruction
	 * @param to the address it names
	 * @return {@code to}, or its I-RAM equivalent
	 */
	static Address foldIram(Program program, Address from, Address to) {
		if (to == null || !to.isMemoryAddress() || !isLowRam(to)) {
			return to;
		}
		AddressSetPropertyMap m = program.getAddressSetPropertyMap(ONLY);
		if (m == null || !m.contains(from)) {
			return to;
		}
		Address iram = to.add(IRAM_AT);
		return program.getMemory().contains(iram) ? iram : to;
	}

	/** Whether {@code at} is an instruction only the SA-1 runs. */
	static boolean isOnlyCode(Program program, Address at) {
		AddressSetPropertyMap m = program.getAddressSetPropertyMap(ONLY);
		return m != null && m.contains(at);
	}

	/**
	 * {@code to}'s I-RAM equivalent whatever code names it, or null when it is not SA-1 low
	 * memory or the program has no I-RAM there (grm-9nxj.82, undoing a fold).
	 */
	static Address foldIramUnconditionally(Program program, Address to) {
		if (to == null || !to.isMemoryAddress() || !isLowRam(to)) {
			return null;
		}
		Address iram = to.add(IRAM_AT);
		return program.getMemory().contains(iram) ? iram : null;
	}

	private static boolean isLowRam(Address a) {
		long bank = a.getOffset() >> 16;
		return (bank == 0 || bank == 0x80) && (a.getOffset() & 0xffff) < IRAM_SIZE;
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
}
