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
package retromachines.banking;

import java.util.ArrayList;
import java.util.List;
import java.util.function.IntPredicate;

/**
 * Pure byte-level recognition of a RUN of far-call stubs (bead grm-m06g, "recipe C"): the
 * fixed-bank idiom of Super Dodge Ball ($FA00-$FBF1), River City Ransom, Zelda and others,
 *
 * <pre>
 *   [save the bank shadow / push registers]      0..16 bytes of straight-line code
 *   LDA #bank
 *   JSR sel                                      sel = a bank-select routine
 *   [setup]                                      0..10 bytes of straight-line code
 *   JSR/JMP slot                                 slot in the switched window
 *   [restore ... RTS, or JMP to a shared epilogue]
 * </pre>
 *
 * Stubs vary in length and body, so no fixed stride exists; a stub is recognised by its
 * {@code LDA #imm / JSR sel} pair followed shortly by a transfer into the switched window, and its
 * ENTRY is the byte after the preceding RTS/RTI/JMP. Whether {@code sel} really is a bank-select
 * routine is the CALLER's question ({@code isSelector}, answered from {@link BankContext}); this
 * class never decides it from shape. Several such stubs close together, at least one of them
 * already reached, make a {@link Region}: every member is an entry even without a static caller.
 *
 * <p>No Ghidra types: memory is an {@link Mem}, so the logic is JUnit-testable on plain bytes.
 */
final class FarCallStubRun {

	/** Most bytes of straight-line code before the {@code LDA #bank}. */
	static final int MAX_PREFIX = 16;
	/** Most bytes of straight-line code between {@code JSR sel} and the call into the window. */
	static final int MAX_GAP = 10;
	/** Stubs whose {@code LDA} sites are at most this far apart share a region. */
	static final int MAX_CLUSTER_SPAN = 96;
	/** Fewest stubs in a region. */
	static final int MIN_STUBS = 3;

	private FarCallStubRun() {
	}

	/** Byte at a 16-bit address, or -1 when unreadable. */
	interface Mem {
		int at(int addr);
	}

	/**
	 * One recognised stub: {@code entry} is its first byte, {@code load} the {@code LDA #bank},
	 * {@code call} the JSR/JMP into the window (whose operand is {@code slot}) and
	 * {@code callEnd} the address after that instruction.
	 */
	record Stub(int entry, int load, int sel, int bank, int call, int slot, int callEnd) {
	}

	/** Stubs of one selector, close together. */
	record Region(int sel, List<Stub> stubs) {
	}

	/**
	 * Recognises a stub whose {@code LDA #imm} is at {@code load}, or null.
	 *
	 * @param isSelector whether a JSR target is a confirmed bank-select routine
	 * @param windowLo first address of the switched window the stub calls into
	 * @param windowHi last address of that window
	 * @param maxBank largest valid bank immediate
	 */
	static Stub recognise(Mem m, int load, IntPredicate isSelector, int windowLo, int windowHi,
			int maxBank) {
		if (m.at(load) != 0xa9 || m.at(load + 2) != 0x20) {
			return null;
		}
		int bank = m.at(load + 1);
		int sel = word(m, load + 3);
		if (bank < 0 || bank > maxBank || sel < 0 || !isSelector.test(sel)) {
			return null;
		}
		// The call into the switched window, after a short straight-line gap.
		int after = load + 5;
		int pos = after;
		int call = -1;
		int slot = -1;
		while (pos - after <= MAX_GAP) {
			int op = m.at(pos);
			if (op == 0x20 || op == 0x4c) {
				slot = word(m, pos + 1);
				if (slot < windowLo || slot > windowHi) {
					return null;
				}
				call = pos;
				break;
			}
			int len = length(op);
			if (len == 0 || isFlow(op)) {
				return null;
			}
			pos += len;
		}
		if (call < 0) {
			return null;
		}
		int entry = entryBefore(m, load);
		if (entry < 0) {
			return null;
		}
		return new Stub(entry, load, sel, bank, call, slot, call + 3);
	}

	/**
	 * The stub entry: the NEAREST address {@code e <= load} such that the bytes before it end a
	 * flow (RTS, RTI, or JMP abs) and a linear decode from {@code e} lands exactly on
	 * {@code load} through straight-line instructions only. -1 when there is none.
	 */
	static int entryBefore(Mem m, int load) {
		for (int back = 0; back <= MAX_PREFIX; back++) {
			int e = load - back;
			if (e < 3 || !endsFlow(m, e)) {
				continue;
			}
			int pos = e;
			boolean clean = true;
			while (pos < load) {
				int op = m.at(pos);
				int len = length(op);
				if (len == 0 || isFlow(op)) {
					clean = false;
					break;
				}
				pos += len;
			}
			if (clean && pos == load) {
				return e;
			}
		}
		return -1;
	}

	/** Whether the bytes just before {@code e} look like the end of an RTS/RTI/JMP abs. */
	static boolean endsFlow(Mem m, int e) {
		int b = m.at(e - 1);
		return b == 0x60 || b == 0x40 || m.at(e - 3) == 0x4c;
	}

	/**
	 * Groups stubs into regions: per selector, ascending by {@code load}, split where two
	 * neighbours are more than {@link #MAX_CLUSTER_SPAN} apart. Keeps a region only when it has at
	 * least {@link #MIN_STUBS} stubs with distinct entries and at least one {@code known} one (a
	 * stub already reached, so the region is anchored by evidence outside this heuristic).
	 */
	static List<Region> regions(List<Stub> stubs, IntPredicate knownLoad) {
		List<Stub> sorted = new ArrayList<>(stubs);
		sorted.sort((a, b) -> a.sel() != b.sel() ? Integer.compare(a.sel(), b.sel())
				: Integer.compare(a.load(), b.load()));
		List<Region> out = new ArrayList<>();
		List<Stub> cur = new ArrayList<>();
		for (Stub s : sorted) {
			if (!cur.isEmpty() && (cur.get(0).sel() != s.sel() ||
				s.load() - cur.get(cur.size() - 1).load() > MAX_CLUSTER_SPAN)) {
				close(cur, knownLoad, out);
				cur = new ArrayList<>();
			}
			cur.add(s);
		}
		close(cur, knownLoad, out);
		return out;
	}

	private static void close(List<Stub> cur, IntPredicate knownLoad, List<Region> out) {
		if (cur.isEmpty()) {
			return;
		}
		List<Stub> distinct = new ArrayList<>();
		for (Stub s : cur) {
			if (distinct.stream().noneMatch(d -> d.entry() == s.entry())) {
				distinct.add(s);
			}
		}
		if (distinct.size() >= MIN_STUBS && distinct.stream().anyMatch(s -> knownLoad.test(s.load()))) {
			out.add(new Region(distinct.get(0).sel(), distinct));
		}
	}

	private static int word(Mem m, int addr) {
		int lo = m.at(addr);
		int hi = m.at(addr + 1);
		return lo < 0 || hi < 0 ? -1 : (hi << 8) | lo;
	}

	/** Branches, jumps, calls, returns and BRK: anything that leaves a straight-line run. */
	static boolean isFlow(int op) {
		return (op & 0x1f) == 0x10 || op == 0x00 || op == 0x20 || op == 0x40 || op == 0x4c ||
			op == 0x60 || op == 0x6c;
	}

	/** Length of a documented NMOS 6502 opcode, 0 for an undocumented one. */
	static int length(int op) {
		if (op < 0 || op > 0xff) {
			return 0;
		}
		return LENGTHS.charAt(op) - '0';
	}

	// 256 entries, row-major by high nibble. Undocumented opcodes are 0.
	private static final String LENGTHS = String.join("",
		"1200" + "0220" + "1210" + "0330", // 0x
		"2200" + "0220" + "1300" + "0330", // 1x
		"3200" + "2220" + "1210" + "3330", // 2x
		"2200" + "0220" + "1300" + "0330", // 3x
		"1200" + "0220" + "1210" + "3330", // 4x
		"2200" + "0220" + "1300" + "0330", // 5x
		"1200" + "0220" + "1210" + "3330", // 6x
		"2200" + "0220" + "1300" + "0330", // 7x
		"0200" + "2220" + "1010" + "3330", // 8x
		"2200" + "2220" + "1310" + "0300", // 9x
		"2220" + "2220" + "1210" + "3330", // ax
		"2200" + "2220" + "1310" + "3330", // bx
		"2200" + "2220" + "1210" + "3330", // cx
		"2200" + "0220" + "1300" + "0330", // dx
		"2200" + "2220" + "1210" + "3330", // ex
		"2200" + "0220" + "1300" + "0330"); // fx
}
