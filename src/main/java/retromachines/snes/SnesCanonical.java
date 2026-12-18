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
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import retromachines.snes.SnesRomHeader.MapType;

import retromachines.descriptor.DescriptorHints;
import retromachines.w65816.W65816AbsLongRefAnalyzer;
import retromachines.w65816.W65816DataBankAnalyzer;
import retromachines.w65816.W65816DirectPageAnalyzer;
import retromachines.w65816.W65816OperandReferenceAnalyzer;
/**
 * The ONE place that decides which address a 65816 data reference lands on (grm-9nxj.64). Every
 * reference-creating analyzer ({@link W65816AbsLongRefAnalyzer}, {@link W65816DataBankAnalyzer},
 * {@link W65816DirectPageAnalyzer}, {@link W65816OperandReferenceAnalyzer}) calls
 * {@link #resolve} so the paths cannot drift.
 *
 * <p><b>Two policies, one switch.</b> With {@link #enabled} off, the old rule holds: the
 * reference is placed as written, and only an address with NO block folds
 * ({@link SnesRomLoader#foldSystemMirror}, then {@link SnesSa1#foldIram}). With it on (the
 * default; loader option {@link SnesRomLoader#OPTION_CANONICAL_REFS}, recorded as the Program
 * Info property {@link DescriptorHints#SNES_CANONICAL_REFS_PROPERTY}), the reference is moved to
 * the canonical address of the memory it touches, so that one variable or one table has one
 * set of cross-references (two for ROM, see below) however the code spelled the address.
 * grm-8v6y.1's analysis posture may flip the default later; the explicit option always wins.
 *
 * <p><b>Canonical addresses.</b> I/O registers are never touched (they stay on their bank
 * $00/$80 addresses; an I/O mirror in another bank still folds there when it has no block).
 * <ul>
 * <li><b>Work RAM:</b> {@code $00-$3F/$80-$BF:0000-1FFF} lands on {@code $7E:0000-1FFF}. Exception:
 * in code only the SA-1 runs, {@code $0000-$07FF} is I-RAM (shown at {@code $3000}), and
 * {@code $0800-$1FFF} is not S-CPU RAM at all, so it stays as written.</li>
 * <li><b>SA-1 I-RAM</b> ({@code $3000-$37FF} of any system bank) lands on {@code $00:3000}.</li>
 * <li><b>SA-1 BW-RAM</b> (the {@code $6000-$7FFF} window of any system bank, and the
 * {@code $40-$4F} linear view beyond the RAM's size) lands on {@code $40:0000+}.</li>
 * <li><b>Cartridge SRAM / Game Pak RAM</b> mirrors land on the canonical block (the placement
 * table in {@link SnesRomLoader.SramPlacement}), as the old fold already did for an unmapped
 * mirror.</li>
 * <li><b>ROM:</b> the speed class decides. An address in banks {@code $00-$7D} is SlowROM, in
 * {@code $80-$FF} FastROM. Within a class every view of the same file byte folds onto that
 * class's canonical address, so a ROM byte has at most two reference sets (slow, fast). The
 * class canonical is the map's HOME block when the home lies in that class
 * ({@link SnesAddressMap#homeAddressOf}), otherwise the one materialized mirror in the class.
 * Per map: <b>LoROM</b> slow = {@code $00-$7D:8000+} (home), fast = {@code $80-$FF} (the
 * {@code +$800000} mirror); <b>HiROM</b> fast = {@code $C0-$FF} (home; the {@code $80-$BF:8000+}
 * system-bank views fold onto it), slow = {@code $00-$3F:8000+} (the system-bank mirror; the
 * {@code $40-$7D} view is not materialized, so a lower-half address there stays as written);
 * <b>ExHiROM</b> fast = {@code $C0-$FF} (first chunk, with {@code $80-$BF:8000+} folding onto it),
 * slow = {@code $40-$7D} (second chunk, with {@code $00-$3F:8000+} folding onto it), and each byte
 * has only one class; <b>SA-1</b> chunks 0-1 slow = the {@code $00-$3F} windows, fast = the
 * {@code $C0-$FF} linear view, chunks 2-3 fast = the {@code $80-$BF} windows (the home), with the
 * {@code $C0-$FF} view folding onto them. A canonical address that is not in memory (mirrors
 * switched off, past the image) leaves the reference as written. Not folded: the power-of-two
 * wrap that repeats a small image over a larger window, which the loader does not materialize.</li>
 * </ul>
 * Only data references are canonicalized; flow references (calls, jumps) keep the target the
 * disassembler gave them.
 */
public final class SnesCanonical {

	private static final long WRAM = 0x7E0000L;
	private static final long LOW_RAM_SIZE = 0x2000L;
	private static final long IRAM_BASE = SnesSa1.IRAM_AT;
	private static final long BWRAM_WINDOW = 0x6000L;
	private static final long BWRAM_WINDOW_SIZE = 0x2000L;
	private static final long BWRAM_BASE = 0x400000L;

	private SnesCanonical() {
	}

	/**
	 * Whether canonicalization is on for this program: the loader's option, default on, and on
	 * for a program that never recorded one.
	 */
	public static boolean enabled(Program program) {
		String v = DescriptorHints.programInfoString(program,
			DescriptorHints.SNES_CANONICAL_REFS_PROPERTY);
		return v == null || !"No".equalsIgnoreCase(v);
	}

	/**
	 * The address a data reference from {@code from} to {@code to} should be placed at.
	 *
	 * @param program the program
	 * @param from the referencing instruction
	 * @param to the address the analyzer computed
	 * @return the address to reference; {@code to} itself for a non-SNES program
	 */
	public static Address resolve(Program program, Address from, Address to) {
		if (to == null || !SnesRomLoader.NAME.equals(program.getExecutableFormat())) {
			return to;
		}
		Address a = SnesRomLoader.foldSystemMirror(program, to);
		a = SnesSa1.foldIram(program, from, a);
		if (!enabled(program)) {
			return a;
		}
		return canonicalize(program, from, a);
	}

	/** Canonicalizes {@code a}, assuming the old no-block folds already ran. */
	static Address canonicalize(Program program, Address from, Address a) {
		if (a == null || !a.isMemoryAddress()) {
			return a;
		}
		Memory mem = program.getMemory();
		long v = a.getOffset();
		long bank = (v >> 16) & 0xff;
		long off = v & 0xffff;
		boolean system = bank <= 0x3f || (bank >= 0x80 && bank <= 0xbf);
		boolean sa1 = SnesSa1.isSa1(program);
		if (system && off < LOW_RAM_SIZE) {
			if (sa1 && off >= SnesSa1.IRAM_SIZE && SnesSa1.isOnlyCode(program, from)) {
				return a;   // not S-CPU RAM: the SA-1 sees nothing mapped here
			}
			return ifMapped(mem, a, WRAM + off);
		}
		if (system && sa1 && off >= IRAM_BASE && off < IRAM_BASE + SnesSa1.IRAM_SIZE) {
			return ifMapped(mem, a, off);
		}
		if (sa1 && system && off >= BWRAM_WINDOW && off < BWRAM_WINDOW + BWRAM_WINDOW_SIZE) {
			return ifMapped(mem, a, BWRAM_BASE + off - BWRAM_WINDOW);
		}
		if (sa1 && bank >= 0x40 && bank <= 0x4f) {
			MemoryBlock bw = mem.getBlock("SA1_BWRAM");
			long lin = ((bank - 0x40) << 16) | off;
			if (bw != null && bw.getSize() > 0 && lin >= bw.getSize()) {
				return ifMapped(mem, a, BWRAM_BASE + lin % bw.getSize());
			}
			return a;
		}
		MapType type = mapType(program);
		if (type == null) {
			return a;
		}
		long rom = canonicalRom(new SnesAddressMap(type, Long.MAX_VALUE), v);
		return rom == v ? a : ifMapped(mem, a, rom);
	}

	/**
	 * Undoes the work-RAM canonicalization for a data operand in SA-1-only code: a reference at
	 * {@code $7E:0000-07FF} that came from a direct-page or 16-bit absolute operand, or a long one
	 * naming a system bank (not one naming {@code $7E} itself), is the SA-1's I-RAM, at
	 * {@code $00:3000}.
	 *
	 * @return the I-RAM address, or {@code to} when this does not apply
	 */
	static Address sa1Iram(Program program, Instruction in, Address to) {
		long v = to.getOffset();
		if (v >= WRAM + SnesSa1.IRAM_SIZE || v < WRAM || !SnesSa1.isSa1(program) ||
			!SnesSa1.isOnlyCode(program, in.getMinAddress())) {
			return to;
		}
		var mode = W65816OperandReferenceAnalyzer.mode(in);
		if (mode == null || mode == W65816OperandReferenceAnalyzer.Mode.STACK) {
			return to;
		}
		if (mode == W65816OperandReferenceAnalyzer.Mode.LONG) {
			try {
				if ((in.getByte(3) & 0x7e) == 0x7e) {
					return to;   // the operand names $7E/$7F itself
				}
			}
			catch (MemoryAccessException e) {
				return to;
			}
		}
		return ifMapped(program.getMemory(), to, IRAM_BASE + (v - WRAM));
	}

	private static Address ifMapped(Memory mem, Address as, long target) {
		Address t = as.getNewAddress(target);
		return mem.contains(t) ? t : as;
	}

	/**
	 * The canonical address of a ROM address for its speed class (see the class comment), or
	 * {@code address} itself when it is not ROM or already canonical. Pure arithmetic: the caller
	 * checks that the answer is mapped.
	 *
	 * @param map the cartridge's mapping (its ROM size is not consulted)
	 * @param address the raw 24-bit address
	 * @return the class-canonical address of the same file byte
	 */
	static long canonicalRom(SnesAddressMap map, long address) {
		Long f = map.fileOffsetOf(address);
		if (f == null) {
			return address;
		}
		long home = map.homeAddressOf(f);
		boolean fast = ((address >> 16) & 0xff) >= 0x80;
		if (fast == (((home >> 16) & 0xff) >= 0x80)) {
			return home;
		}
		// The home is in the other class: the class's own canonical is its one mirror.
		switch (map.mapType()) {
			case LOROM:
				return home + 0x800000L;   // slow home, fast mirror
			case HIROM:
				// fast home, slow mirror in the system banks (upper half only)
				return (f & 0xffff) >= 0x8000 ? (((f >> 16) & 0x3f) << 16) | (f & 0xffff) : address;
			case SA1:
				return 0xC00000L + f;      // slow window home, fast linear view
			default:
				return address;
		}
	}

	/** The map type recorded as the Program Info display text's leading word, or null. */
	static MapType mapType(Program program) {
		String text = DescriptorHints.programInfoString(program,
			DescriptorHints.SNES_MAPPING_PROPERTY);
		if (text == null) {
			return null;
		}
		if (text.startsWith("LoROM")) {
			return MapType.LOROM;
		}
		if (text.startsWith("HiROM")) {
			return MapType.HIROM;
		}
		if (text.startsWith("ExHiROM")) {
			return MapType.EXHIROM;
		}
		if (text.startsWith("SA-1")) {
			return MapType.SA1;
		}
		return null;
	}
}
