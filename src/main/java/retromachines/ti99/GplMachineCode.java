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

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.SortedMap;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.SourceType;

/**
 * Machine code that a GROM copies to RAM and starts (bead grm-1.12.29). GPL copies with {@code MOVE}, and
 * {@code XML >F0} to {@code >FF} jump to the address in the word at >8300 + 2n. When both are constants the
 * code can be placed at import. Of 197 GROM dumps, 24 have such an {@code XML}, 46 in all, and 17 of those
 * are solved this way. The others compute the address, or start code that is not from the GROM.
 * <p>
 * The write that counts is the last one before the {@code XML} by address. That is a guess about the
 * order in which the code runs; it held for the dumps that were looked at.
 */
final class GplMachineCode {

	/** The first of the sixteen numbers whose table is in the scratchpad. */
	private static final int FIRST_XML = 0xF0;
	private static final int SCRATCHPAD = 0x8300;
	private static final Pattern NUMBER = Pattern.compile("0x([0-9a-f]+)");
	private static final Pattern IN_GROM = Pattern.compile("G@0x([0-9a-f]+)");
	private static final Pattern IN_CPU = Pattern.compile("@0x([0-9a-f]+)");

	/**
	 * A piece of code.
	 *
	 * @param grom where it is in the GROM
	 * @param to where it runs
	 * @param length the number of bytes
	 * @param starts the addresses that an {@code XML} jumps to
	 */
	record Piece(int grom, int to, int length, TreeSet<Integer> starts) {

		private int end() {
			return to + length;
		}

		private boolean has(int address) {
			return address >= to && address < end();
		}
	}

	private GplMachineCode() {
	}

	/**
	 * The pieces that the code of {@code program}, a GROM's, copies and starts.
	 *
	 * @param grom the GROM's bytes, from >6000
	 */
	static List<Piece> find(Program program, byte[] grom) {
		AddressSpace space = program.getAddressFactory().getDefaultAddressSpace();
		GplInlineBytes flow = new GplInlineBytes(program);
		flow.sites(TiGrom.entries(grom).stream().map(e -> space.getAddress(e.start())).toList());

		List<Piece> copies = new ArrayList<>();
		Map<Integer, Integer> cells = new TreeMap<>();
		Map<Integer, List<Integer>> calls = new TreeMap<>(); // start address, and the copies before the XML
		SortedMap<Address, Instruction> code = flow.reached();
		for (Instruction instr : code.values()) {
			switch (instr.getMnemonicString()) {
				case "MOVE" -> {
					Piece copy = copy(instr, grom);
					if (copy != null) {
						copies.add(copy);
						for (int cell = SCRATCHPAD; cell < SCRATCHPAD + 32; cell += 2) {
							if (copy.has(cell) && copy.has(cell + 1)) {
								cells.put(cell, TiFile.word(grom, copy.grom() - TiGrom.BASE + cell - copy.to()));
							}
						}
					}
				}
				case "DST" -> {
					int cell = operand(instr, 0, IN_CPU);
					int value = operand(instr, 1, NUMBER);
					if (cell >= 0 && value >= 0) {
						cells.put(cell, value);
					}
				}
				case "XML" -> {
					int number = operand(instr, 0, NUMBER);
					Integer start = number < FIRST_XML ? null : cells.get(TiGrom.xmlCell(number));
					if (start != null) {
						calls.computeIfAbsent(start, k -> new ArrayList<>()).add(copies.size());
					}
				}
				default -> {
					// The others give no constants.
				}
			}
		}

		Map<Long, Piece> found = new TreeMap<>();
		calls.forEach((start, befores) -> befores.forEach(before -> {
			Piece copy = lastWith(copies, before, start);
			if (copy == null || (start & 1) != 0) {
				return;
			}
			found.merge((long) copy.grom() << 16 | copy.to(), copy,
				(a, b) -> a.length() >= b.length() ? a : new Piece(b.grom(), b.to(), b.length(), a.starts()))
					.starts()
					.add(start);
		}));
		return List.copyOf(found.values());
	}

	private static Piece lastWith(List<Piece> copies, int before, int start) {
		for (int i = before - 1; i >= 0; i--) {
			if (copies.get(i).has(start)) {
				return copies.get(i);
			}
		}
		return copies.stream().filter(c -> c.has(start)).findFirst().orElse(null);
	}

	/** The constant copy to RAM that {@code move} makes, or null. */
	private static Piece copy(Instruction move, byte[] grom) {
		int length = operand(move, 0, NUMBER);
		int from = operand(move, 1, IN_GROM);
		int to = operand(move, 2, IN_CPU);
		if (length < 2 || from < TiGrom.BASE || from - TiGrom.BASE + length > grom.length || (to & 1) != 0) {
			return null;
		}
		int end = to + length;
		boolean ram = (to >= 0x2000 && end <= 0x4000) || inScratchpad(to, end) ||
			(to >= 0xA000 && end <= 0x10000);
		return ram ? new Piece(from, to, length, new TreeSet<>()) : null;
	}

	private static boolean inScratchpad(int from, int end) {
		return from >= SCRATCHPAD && end <= SCRATCHPAD + 0x100;
	}

	private static int operand(Instruction instr, int index, Pattern form) {
		Matcher m = form.matcher(instr.getDefaultOperandRepresentation(index));
		return m.matches() ? Integer.parseInt(m.group(1), 16) : -1;
	}

	/**
	 * Puts the pieces into {@code program}, a TMS9900 one. Code in the scratchpad gets an overlay, because
	 * the same bytes are variables, or other code, at other times; so does code whose place is taken.
	 */
	static void place(Program program, byte[] grom, List<Piece> pieces, MessageLog log) throws Exception {
		AddressSpace base = program.getAddressFactory().getDefaultAddressSpace();
		Memory memory = program.getMemory();
		for (Piece p : pieces) {
			int from = p.grom() - TiGrom.BASE;
			byte[] bytes = Arrays.copyOfRange(grom, from, from + p.length());
			Address at = base.getAddress(p.to());
			String name = String.format(Locale.ROOT, "GROM_CODE_%04X", p.grom());
			MemoryBlock block;
			boolean overlay = inScratchpad(p.to(), p.end()) || !free(memory, at, p.length());
			if (overlay) {
				AddressSpace space = program.createOverlaySpace(name, base);
				at = space.getAddressInThisSpaceOnly(p.to());
				block = memory.createUninitializedBlock(name, at, p.length(), false);
			}
			else {
				block = carve(memory, at, p.length());
				block.setName(name);
			}
			memory.convertToInitialized(block, (byte) 0).setPermissions(true, true, true);
			memory.setBytes(at, bytes);
			memory.getBlock(at).setComment(
				String.format(Locale.ROOT, "machine code that GPL copies here from GROM >%04X", p.grom()));
			for (int start : p.starts()) {
				Address entry = at.getAddressSpace().getAddress(start);
				String label = String.format(Locale.ROOT, "xml_%04X", start);
				program.getSymbolTable().createLabel(entry, label, SourceType.IMPORTED);
				program.getSymbolTable().addExternalEntryPoint(entry);
				TiGromLoader.markCode(program, label, entry);
			}
			log.appendMsg(String.format(Locale.ROOT,
				"Machine code from GROM >%04X, %d bytes, is at >%04X%s", p.grom(), p.length(), p.to(),
				overlay ? " in overlay " + name : ""));
		}
	}

	/** Whether the piece fits into one block that has no bytes yet. */
	private static boolean free(Memory memory, Address at, int length) {
		MemoryBlock block = memory.getBlock(at);
		return block != null && !block.isInitialized() && !block.isMapped() &&
			block.contains(at.add(length - 1L));
	}

	private static MemoryBlock carve(Memory memory, Address at, int length) throws Exception {
		MemoryBlock block = memory.getBlock(at);
		if (!block.getStart().equals(at)) {
			memory.split(block, at);
			block = memory.getBlock(at);
		}
		if (block.getSize() > length) {
			String name = block.getName();
			memory.split(block, at.add(length));
			memory.getBlock(at.add(length)).setName(
				String.format(Locale.ROOT, "%s_%04X", name.split("\\.")[0], at.getOffset() + length));
		}
		return memory.getBlock(at);
	}
}
