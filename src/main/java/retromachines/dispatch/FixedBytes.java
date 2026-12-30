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

import java.util.BitSet;
import java.util.TreeMap;

import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressIterator;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.symbol.Reference;

import retromachines.dataflow.PcodeShapes;

/**
 * Which loaded bytes the program does not change (bead grm-m36q.7).
 *
 * <p>With a ROM the memory map says so. An SPC700 driver is loaded into RAM, tables and all, and a
 * snapshot has all 64K loaded, work areas included. There, the bytes of an instruction are fixed,
 * and so are those from an address that code reads up to the next address that code writes. (A
 * table's base can be far before its first entry, with code between.) A table that is written only
 * through a pointer is taken for fixed.
 */
final class FixedBytes {

	/** The direct pages and the stack hold no tables. */
	private static final int FIRST = 0x200;
	/** An index reaches this far. */
	private static final int TABLE = 0x100;

	private final Program program;
	/** The fixed bytes of a program that is all in RAM, or null. */
	private final AddressSet inRam;
	private final BitSet inUse = new BitSet();

	FixedBytes(Program program) {
		this.program = program;
		inRam = StreamWalker.isSpc700(program) ? find() : null;
	}

	/** {@return whether {@code at} is loaded, and stays as it is} */
	boolean contains(Address at) {
		if (inRam != null) {
			return inRam.contains(at);
		}
		MemoryBlock block = program.getMemory().getBlock(at);
		return block != null && block.isInitialized() && !block.isWrite() && !block.isVolatile();
	}

	/** {@return whether one of the {@code n} bytes from {@code at} on is} */
	boolean anyIn(Address at, int n) {
		return inRam == null ? contains(at) : inRam.intersects(at, at.add(n - 1L));
	}

	/** {@return whether code names an address in this page of a program that is all in RAM} */
	boolean isUsed(int page) {
		return inUse.get(page);
	}

	/** Whether {@code i} writes memory: the reference of an indexed store does not say so. */
	private static boolean stores(Instruction i) {
		for (PcodeOp op : i.getPcode()) {
			if (op.getOpcode() == PcodeOp.STORE) {
				return true;
			}
		}
		return false;
	}

	private AddressSet find() {
		AddressSet out = new AddressSet();
		// the addresses that code uses as data: whether it writes there
		TreeMap<Address, Boolean> used = new TreeMap<>();
		Address first =
			program.getAddressFactory().getDefaultAddressSpace().getAddress(FIRST);
		AddressIterator it =
			program.getReferenceManager().getReferenceDestinationIterator(first, true);
		for (Address to : it) {
			boolean data = false;
			boolean written = false;
			for (Reference r : program.getReferenceManager().getReferencesTo(to)) {
				Instruction user = !r.getReferenceType().isData() ? null
						: program.getListing().getInstructionAt(r.getFromAddress());
				if (user != null) {
					data = true;
					written |= r.getReferenceType().isWrite() || stores(user);
				}
			}
			if (data) {
				used.put(to, written);
			}
		}
		for (Instruction i : program.getListing().getInstructions(true)) {
			out.add(i.getMinAddress(), i.getMaxAddress());
			// the base of a table has no reference when it is far before the first entry
			PcodeShapes.IndexedLoad load = PcodeShapes.indexedLoad(i);
			if (load != null && load.base() >= FIRST && load.base() <= 0xffff) {
				used.putIfAbsent(first.getNewAddress(load.base()), false);
			}
		}
		used.keySet().forEach(a -> inUse.set((int) (a.getOffset() >> 8) & 0xff));
		used.forEach((from, written) -> {
			if (written) {
				out.delete(from, from);
				return;
			}
			Address next = used.tailMap(from, false).entrySet().stream()
					.filter(e -> e.getValue()).map(e -> e.getKey()).findFirst().orElse(null);
			MemoryBlock block = program.getMemory().getBlock(from);
			if (block == null || !block.isInitialized() || block.isVolatile()) {
				return;
			}
			Address end = from;
			for (int n = 1; n < TABLE && !end.equals(block.getEnd()); n++) {
				Address after = end.next();
				if (after == null || after.equals(next)) {
					break;
				}
				end = after;
			}
			out.add(from, end);
		});
		return out;
	}
}
