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

import java.util.ArrayDeque;
import java.util.Deque;
import java.util.HashSet;
import java.util.Set;
import java.util.function.IntUnaryOperator;

import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;

import retromachines.descriptor.DescriptorHints;
import retromachines.descriptor.OverlayNaming;

/**
 * The switched ROM pages of a loaded cartridge (bead grm-1.12.10).
 *
 * @param mapPath the machine descriptor
 * @param start the lowest address that is switched, &gt;6000 or &gt;7000
 * @param count the number of pages
 */
record TiPages(String mapPath, int start, int count) {

	static final String MAP_16K = "machines/ti994a-paged16k.map";
	static final String MAP_12K = "machines/ti994a-paged12k.map";
	/** The window in both descriptors. */
	static final String WINDOW = "CART_PAGE";
	/** More equal instructions than this after a switch are a copy of the whole routine. */
	private static final int ENOUGH = 200;

	/** The pages of {@code program}, or null when nothing is switched. */
	static TiPages of(Program program) {
		String path = DescriptorHints.programInfoString(program, DescriptorHints.MAP_PATH_PROPERTY);
		boolean half = MAP_12K.equals(path);
		if (!half && !MAP_16K.equals(path)) {
			return null;
		}
		int count = 1;
		while (space(program, count) != null) {
			count++;
		}
		return new TiPages(path, half ? TiCartridge.BASE + TiCartridge.PAGE / 2 : TiCartridge.BASE, count);
	}

	static String overlay(int page) {
		return OverlayNaming.bankBlockName(WINDOW, page);
	}

	/** The address space of a page: page 0 is in the default one. Null when there is no such page. */
	static AddressSpace space(Program program, int page) {
		return page == 0 ? program.getAddressFactory().getDefaultAddressSpace()
				: program.getAddressFactory().getAddressSpace(overlay(page));
	}

	boolean switched(int address) {
		return address >= start && address < TiCartridge.BASE + TiCartridge.PAGE;
	}

	/** The page that code at {@code a} is in, or -1 when it stays where it is. */
	int pageOf(Address a) {
		if (!switched((int) a.getOffset())) {
			return -1;
		}
		Integer page = OverlayNaming.parseBankValue(WINDOW, a.getAddressSpace().getName());
		return page != null ? page : a.getAddressSpace().isOverlaySpace() ? -1 : 0;
	}

	/** The page that a write to {@code address} selects, or -1. */
	int selectedBy(int address) {
		if (address < TiCartridge.BASE || address >= TiCartridge.BASE + TiCartridge.PAGE) {
			return -1;
		}
		int page = address >> 1 & TiCartridge.MAX_PAGES - 1;
		if (Integer.bitCount(count) == 1) {
			return page & count - 1; // the higher address lines are not connected
		}
		return page < count ? page : -1;
	}

	/** The fixed address that {@code c} writes, or -1. */
	static int written(TmsCode c) {
		for (TmsCode.Operand o : new TmsCode.Operand[] { c.dest(), c.source() }) {
			if (o != null && o.write() && o.isFixed()) {
				return o.address();
			}
		}
		return -1;
	}

	static IntUnaryOperator words(Program program, AddressSpace space) {
		return at -> {
			if (at < 0 || at > 0xFFFE) {
				return -1;
			}
			try {
				return program.getMemory().getShort(space.getAddress(at)) & 0xFFFF;
			}
			catch (MemoryAccessException e) {
				return -1;
			}
		};
	}

	/**
	 * Whether two pages hold the same code from {@code pc} on, as far as fixed jumps and calls lead
	 * within the switched addresses. Many cartridges keep the routine that switches in every page;
	 * then it makes no difference which copy goes on.
	 */
	boolean sameCode(IntUnaryOperator one, IntUnaryOperator other, int pc) {
		Deque<Integer> todo = new ArrayDeque<>();
		Set<Integer> seen = new HashSet<>();
		todo.add(pc);
		while (!todo.isEmpty() && seen.size() < ENOUGH) {
			int at = todo.pop();
			if (!switched(at) || !seen.add(at)) {
				continue;
			}
			TmsCode c = TmsCode.at(one, at);
			for (int i = 0; i < (c == null ? 2 : c.length()); i += 2) {
				if (one.applyAsInt(at + i) != other.applyAsInt(at + i)) {
					return false;
				}
			}
			if (c == null || c.isRtwp() || selectedBy(written(c)) >= 0) {
				continue;
			}
			if (c.isBlwp() && switched(c.target())) {
				for (int i = 0; i < 4; i += 2) {
					if (one.applyAsInt(c.target() + i) != other.applyAsInt(c.target() + i)) {
						return false;
					}
				}
				todo.add(one.applyAsInt(c.target() + 2) & 0xFFFE);
			}
			else if (c.target() >= 0) {
				todo.add(c.target());
			}
			int next = at + c.length();
			if (c.isJump()) {
				todo.add(next + 2 * (byte) c.op());
			}
			if (!c.isB() && (c.op() & 0xFF00) != 0x1000) {
				todo.add(next);
			}
		}
		return true;
	}
}
