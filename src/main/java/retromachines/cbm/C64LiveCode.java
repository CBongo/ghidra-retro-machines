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
package retromachines.cbm;

import java.util.ArrayList;
import java.util.List;
import java.util.function.IntUnaryOperator;

import retromachines.cpu.Nmos6502;

/**
 * Finds code that a stopped 6502 was using besides the instruction it stopped at (bead
 * grm-5c93.13): the interrupt handlers and the calls in flight. A snapshot is mostly taken in a small
 * wait loop, and flow from there alone finds almost nothing. Pure logic, no Ghidra types.
 * <p>
 * <b>Calls.</b> {@code JSR} pushes the address of its own last byte. A word on the stack is taken
 * for one when a {@code JSR} is where that says, and both the code after it and its target look like
 * code. Pushed registers and interrupt frames between two calls are stepped over. The values above
 * the stack pointer can be stale (a loader that never returned, or a program that reset the pointer);
 * the target of a stale call has usually been overwritten, which is what the last test catches.
 * <p>
 * <b>Handlers.</b> {@code $0314} and {@code $0318} are what the KERNAL jumps through, {@code $FFFE}
 * and {@code $FFFA} what the CPU uses when RAM is banked in there. A program may switch between the
 * two, so all are reported.
 * <p>
 * Looking like code means that {@value #LOOK_AHEAD} instructions in a row are documented ones and not
 * {@code BRK}. Code that uses undocumented opcodes early on is therefore missed.
 */
final class C64LiveCode {

	private C64LiveCode() {
	}

	/**
	 * A place where code runs.
	 *
	 * @param address the address as the CPU sees it
	 * @param label a name that says how it was found
	 * @param function whether it is the start of a routine; a return address is inside one
	 * @param comment how it was found, one line
	 */
	record Place(int address, String label, boolean function, String comment) {
	}

	private static final int LOOK_AHEAD = 16;
	private static final int STACK = 0x100;
	private static final int JSR = 0x20, RTI = 0x40, JMP = 0x4C, RTS = 0x60, JMP_INDIRECT = 0x6C;
	/** Address, label, and the KERNAL's own handler, which is not the program's code; -1 for none. */
	private static final Object[][] VECTORS = { { 0x314, "irq_0314", 0xEA31 },
		{ 0x318, "nmi_0318", 0xFE47 }, { 0xFFFE, "irq_fffe", -1 }, { 0xFFFA, "nmi_fffa", -1 } };

	/** The handlers a C64's interrupt vectors name. */
	static List<Place> handlers(IntUnaryOperator memory) {
		List<Place> places = new ArrayList<>();
		for (Object[] v : VECTORS) {
			int vector = (Integer) v[0];
			int target = word(memory, vector);
			if (target != (Integer) v[2] && looksLikeCode(memory, target)) {
				add(places, new Place(target, (String) v[1], true,
					String.format("Interrupt handler: the vector at $%04X names it.", vector)));
			}
		}
		return places;
	}

	/**
	 * The calls in flight, innermost first: for each its return address and then its target.
	 *
	 * @param memory the byte the CPU sees at an address, or -1 where it is not known
	 * @param sp the stack pointer
	 */
	static List<Place> calls(IntUnaryOperator memory, int sp) {
		List<Place> places = new ArrayList<>();
		int n = 0;
		int slot = (sp & 0xFF) + 1;
		while (slot < 0xFF) {
			int back = word(memory, STACK + slot) + 1;
			int site = back - 3;
			int target = site < 0 || memory.applyAsInt(site) != JSR ? -1 : word(memory, site + 1);
			// A target that cannot be read (ROM) cannot speak against the call.
			if (target < 0 || !looksLikeCode(memory, back) ||
				(memory.applyAsInt(target) >= 0 && !looksLikeCode(memory, target))) {
				slot++;
				continue;
			}
			n++;
			add(places, new Place(back, "stack_ret_" + n, false, String.format(
				"Return address of a call in flight, from the stack at $%04X: JSR $%04X at $%04X.",
				STACK + slot, target, site)));
			if (memory.applyAsInt(target) >= 0) {
				add(places, new Place(target, "stack_callee_" + n, true,
					String.format("Target of a call in flight, from the stack at $%04X: JSR at $%04X.",
						STACK + slot, site)));
			}
			slot += 2;
		}
		return places;
	}

	/** Keeps the first finding of an address, but lets a later one make it a routine. */
	private static void add(List<Place> places, Place p) {
		for (int i = 0; i < places.size(); i++) {
			Place old = places.get(i);
			if (old.address() == p.address()) {
				if (p.function() && !old.function()) {
					places.set(i, p);
				}
				return;
			}
		}
		places.add(p);
	}

	private static int word(IntUnaryOperator memory, int at) {
		int lo = memory.applyAsInt(at);
		int hi = memory.applyAsInt(at + 1);
		return lo < 0 || hi < 0 ? -1 : lo | hi << 8;
	}

	private static boolean looksLikeCode(IntUnaryOperator memory, int start) {
		int at = start;
		for (int i = 0; i < LOOK_AHEAD; i++) {
			// Nothing runs in the port registers or, but for tricks, in the stack.
			int opcode = at < 2 || at > 0xFFFF || at >> 8 == STACK >> 8 ? -1 : memory.applyAsInt(at);
			int length = opcode < 0 ? 0 : Nmos6502.length(opcode);
			if (length == 0) {
				return false;
			}
			if (opcode == RTS || opcode == RTI || opcode == JMP || opcode == JMP_INDIRECT) {
				return true;
			}
			at += length;
		}
		return true;
	}
}
