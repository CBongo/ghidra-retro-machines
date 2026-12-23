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
package retromachines.atari8;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.BitSet;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

import retromachines.atari8.AtariLoadPlan.Init;
import retromachines.atari8.AtariLoadPlan.Run;
import retromachines.cpu.Nmos6502;

/**
 * Picks the default Atari machine for a binary load file (bead grm-1.11.3; rules in
 * docs/atari8-memory-map.md section 7). Pure logic, no Ghidra types.
 * <p>
 * The default is the 800XL (owner ruling 2026-12-22). It moves to the 130XE when the program puts a
 * constant $E0-$EF in {@code $D301}, the 130XE's way of showing an extended bank at $4000-$7FFF:
 * window on, OS on, high bits left at 1. The store must be reached by flow from an INIT routine or
 * the run address, or be a segment that loads into {@code $D301} itself. The 400/800 is never chosen
 * from evidence.
 * <p>
 * <b>The scan</b> follows fall-through, both sides of a branch, JMP and JSR, and tracks constants in
 * A, X and Y along each path. A path ends at RTS, RTI, BRK, an indirect JMP, an undocumented opcode
 * or memory the file did not fill. Each address is decoded once, with the constants of the first
 * path to reach it. A store to {@code $D301} after the path has cleared bit 2 of {@code $D303} sets
 * the port's direction, usually to read joysticks on a 400/800, and does not count.
 */
final class AtariMachineEvidence {

	/** Decoding budget for one entry point. */
	static final int MAX_INSTRUCTIONS = 4096;
	private static final int PORTB = 0xD301;
	private static final int PBCTL = 0xD303;

	private AtariMachineEvidence() {
	}

	/** The decision and the rule that made it, for Program Info. */
	record Result(AtariProgramLoader.Machine machine, String rule) {
	}

	/** A constant stored to PORTB, and where. */
	record PortStore(int address, int value) {
		/** True for the 130XE's extended-bank pattern. */
		boolean showsExtendedBank() {
			return (value & 0xF0) == 0xE0;
		}
	}

	static Result classify(AtariLoadPlan plan, byte[] file) {
		for (Run r : plan.registerWrites()) {
			int value = portByte(r, file);
			if (value >= 0 && new PortStore(PORTB, value).showsExtendedBank()) {
				return xe(String.format(Locale.ROOT, "segment %d loads $%02X into $D301", r.segment(), value));
			}
		}
		for (Init init : plan.inits()) {
			Result r = extended(portStores(init.memory(), init.address()));
			if (r != null) {
				return r;
			}
		}
		if (plan.run() >= 0) {
			Result r = extended(portStores(finalMemory(plan, file), plan.run()));
			if (r != null) {
				return r;
			}
		}
		return new Result(AtariProgramLoader.Machine.XL, "the default; no 130XE bank switching found");
	}

	/** What a register-write run loads into PORTB, or -1 when it does not cover it. */
	static int portByte(Run r, byte[] file) {
		return r.contains(PORTB) ? file[r.offset() + PORTB - r.start()] & 0xFF : -1;
	}

	private static Result extended(List<PortStore> stores) {
		for (PortStore s : stores) {
			if (s.showsExtendedBank()) {
				return xe(String.format(Locale.ROOT, "code at $%04X stores $%02X to $D301", s.address(), s.value()));
			}
		}
		return null;
	}

	private static Result xe(String why) {
		return new Result(AtariProgramLoader.Machine.XE,
			why + ", which shows a 130XE extended bank at $4000-$7FFF");
	}

	/** Memory when the file has loaded: a byte value, or -1 where nothing was. */
	static short[] finalMemory(AtariLoadPlan plan, byte[] file) {
		short[] memory = new short[0x10000];
		Arrays.fill(memory, (short) -1);
		for (Run r : plan.resident()) {
			for (int a = r.start(); a <= r.end(); a++) {
				memory[a] = (short) (file[r.offset() + a - r.start()] & 0xFF);
			}
		}
		return memory;
	}

	/** How far {@link #startsWithCode} looks. */
	private static final int OPENING = 16;

	private record Path(int pc, int a, int x, int y, boolean direction) {
	}

	/** Every constant stored to PORTB by code reached from {@code entry}. */
	static List<PortStore> portStores(short[] memory, int entry) {
		return walk(memory, entry, new HashMap<>());
	}

	/**
	 * The address that code reached from {@code entry} puts in a zero-page vector, as boot code does
	 * with DOSVEC.
	 *
	 * @param vector the address of its low byte
	 * @return the address, or -1 unless each byte is only ever given one constant
	 */
	static int vectorSetTo(short[] memory, int entry, int vector) {
		Map<Integer, Set<Integer>> zeroPage = new HashMap<>();
		walk(memory, entry, zeroPage);
		Set<Integer> low = zeroPage.getOrDefault(vector, Set.of());
		Set<Integer> high = zeroPage.getOrDefault(vector + 1, Set.of());
		if (low.size() != 1 || high.size() != 1) {
			return -1;
		}
		int lo = low.iterator().next();
		int hi = high.iterator().next();
		return lo < 0 || hi < 0 ? -1 : lo | hi << 8;
	}

	/**
	 * Whether the bytes at {@code entry} can be a program: no BRK, undocumented opcode or end of the
	 * loaded bytes on the straight path up to the first call, return or indirect jump, within
	 * {@value #OPENING} instructions.
	 */
	static boolean startsWithCode(short[] memory, int entry) {
		int pc = entry;
		for (int i = 0; i < OPENING; i++) {
			int op = memory[pc];
			int length = op <= 0 ? 0 : Nmos6502.length(op);
			if (length == 0 || !Nmos6502.isDocumented(op)) {
				return false;
			}
			if (op == 0x60 || op == 0x40 || op == 0x6C || op == 0x20) {
				return true;
			}
			if (op == 0x4C) {
				int lo = memory[pc + 1 & 0xFFFF];
				int hi = memory[pc + 2 & 0xFFFF];
				if (lo < 0 || hi < 0) {
					return false;
				}
				pc = lo | hi << 8;
				if (memory[pc] < 0) {
					return true; // into the OS, or something loaded separately
				}
				continue;
			}
			pc = pc + length & 0xFFFF;
		}
		return true;
	}

	/**
	 * Follows direct flow from {@code entry}. Returns the constants stored to PORTB and adds every
	 * value stored to a zero-page address to {@code zeroPage}, -1 for one that is not a constant.
	 */
	private static List<PortStore> walk(short[] memory, int entry,
			Map<Integer, Set<Integer>> zeroPage) {
		List<PortStore> found = new ArrayList<>();
		BitSet seen = new BitSet(0x10000);
		Deque<Path> work = new ArrayDeque<>();
		work.push(new Path(entry, -1, -1, -1, false));
		int budget = MAX_INSTRUCTIONS;
		while (!work.isEmpty()) {
			Path p = work.pop();
			int pc = p.pc();
			int a = p.a();
			int x = p.x();
			int y = p.y();
			boolean direction = p.direction();
			while (budget-- > 0 && !seen.get(pc) && memory[pc] >= 0) {
				int op = memory[pc];
				int length = Nmos6502.length(op);
				int b1 = length > 1 ? memory[pc + 1 & 0xFFFF] : 0;
				int b2 = length > 2 ? memory[pc + 2 & 0xFFFF] : 0;
				if (length == 0 || b1 < 0 || b2 < 0) {
					break;
				}
				seen.set(pc);
				int operand = b1 | b2 << 8;
				int next = pc + length & 0xFFFF;
				if (op == 0x60 || op == 0x40 || op == 0x6C) { // RTS, RTI, JMP ()
					break;
				}
				if (op == 0x4C) { // JMP
					pc = operand;
					continue;
				}
				if (op == 0x20) { // JSR: the callee may change every register
					work.push(new Path(next, -1, -1, -1, direction));
					pc = operand;
					continue;
				}
				if (Nmos6502.isBranch(op)) {
					work.push(new Path(next + (byte) b1 & 0xFFFF, a, x, y, direction));
					pc = next;
					continue;
				}
				if (op == 0x8D || op == 0x8E || op == 0x8C) { // STA, STX, STY absolute
					int value = op == 0x8D ? a : op == 0x8E ? x : y;
					if (operand == PBCTL && value >= 0) {
						direction = (value & 4) == 0;
					}
					if (operand == PORTB && value >= 0 && !direction) {
						found.add(new PortStore(pc, value));
					}
				}
				if (op == 0x85 || op == 0x86 || op == 0x84) { // STA, STX, STY zero page
					zeroPage.computeIfAbsent(b1, k -> new HashSet<>())
							.add(op == 0x85 ? a : op == 0x86 ? x : y);
				}
				switch (op) {
					case 0xA9 -> a = b1;
					case 0xA2 -> x = b1;
					case 0xA0 -> y = b1;
					case 0xAA -> x = a;
					case 0xA8 -> y = a;
					case 0x8A -> a = x;
					case 0x98 -> a = y;
					case 0x29 -> a = a < 0 ? -1 : a & b1;
					case 0x09 -> a = a < 0 ? -1 : a | b1;
					case 0x49 -> a = a < 0 ? -1 : a ^ b1;
					default -> {
						a = writesA(op) ? -1 : a;
						x = writesX(op) ? -1 : x;
						y = writesY(op) ? -1 : y;
					}
				}
				pc = next;
			}
		}
		return found;
	}

	private static boolean writesA(int op) {
		// Column 1 is the ALU group: all but STA (row 4) and CMP (row 6) write A.
		if ((op & 3) == 1) {
			return op >> 5 != 4 && op >> 5 != 6;
		}
		return op == 0x0A || op == 0x2A || op == 0x4A || op == 0x6A || op == 0x68;
	}

	private static boolean writesX(int op) {
		return op == 0xA6 || op == 0xB6 || op == 0xAE || op == 0xBE || op == 0xBA || op == 0xCA ||
			op == 0xE8;
	}

	private static boolean writesY(int op) {
		return op == 0xA4 || op == 0xB4 || op == 0xAC || op == 0xBC || op == 0x88 || op == 0xC8;
	}
}
