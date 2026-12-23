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

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.function.IntUnaryOperator;

/**
 * Decodes an ANTIC display list, the program the Atari's display chip runs once a frame (bead
 * grm-1.11.12; Hardware Manual section II).
 * <p>
 * Bytes are taken as a list only if they behave like one: every path is followed to a jump-and-wait
 * ({@code $41}), at least one mode line is shown, and the picture is no taller than ANTIC draws. Random
 * bytes and lists a program builds at run time fail one of these.
 */
final class AnticDisplayList {

	/** ANTIC shows 240 lines; the last instruction may run past them. */
	private static final int MAX_SCAN_LINES = 240;
	private static final int MAX_INSTRUCTIONS = 512;

	/** Scan lines of one mode line, for modes 2 to 15. */
	private static final int[] HEIGHT = { 0, 0, 8, 10, 8, 16, 8, 16, 8, 4, 4, 2, 1, 2, 1, 1 };
	private static final String[] KIND = { "", "", "40-column text", "40-column text, 10 lines high",
		"40-column 5-color text", "40-column 5-color text, 16 lines high", "20-column text",
		"20-column text, 16 lines high", "40 x 4 colors", "80 x 2 colors", "80 x 4 colors",
		"160 x 2 colors", "160 x 2 colors, 1 line high", "160 x 4 colors",
		"160 x 4 colors, 1 line high", "320 x 2 colors" };

	/** One instruction; {@code operand} is -1 for a one-byte instruction. */
	record Instruction(int address, int opcode, int operand) {

		int length() {
			return operand < 0 ? 1 : 3;
		}

		boolean isJump() {
			return (opcode & 0x0F) == 1;
		}

		/** A jump that waits for the vertical blank: the end of the list. */
		boolean isEnd() {
			return isJump() && (opcode & 0x40) != 0;
		}

		/** Whether the operand is where screen memory continues. */
		boolean loadsScreen() {
			return (opcode & 0x0F) > 1 && operand >= 0;
		}

		int scanLines() {
			int mode = opcode & 0x0F;
			return mode == 0 ? (opcode >> 4 & 7) + 1 : mode == 1 ? 1 : HEIGHT[mode];
		}

		String describe() {
			int mode = opcode & 0x0F;
			StringBuilder s = new StringBuilder();
			if (mode == 0) {
				s.append(scanLines()).append(scanLines() == 1 ? " blank line" : " blank lines");
			}
			else if (mode == 1) {
				s.append(isEnd() ? "wait for vertical blank, then jump" : "jump");
			}
			else {
				s.append(String.format("mode %X: %s", mode, KIND[mode]));
				s.append((opcode & 0x10) != 0 ? ", horizontal scroll" : "");
				s.append((opcode & 0x20) != 0 ? ", vertical scroll" : "");
				s.append(loadsScreen() ? String.format(", screen memory at $%04X", operand) : "");
			}
			return s.append((opcode & 0x80) != 0 ? ", interrupt" : "").toString();
		}
	}

	/** Bytes of screen memory one mode line reads at normal width, for modes 2 to 15. */
	private static final int[] BYTES = { 0, 0, 40, 40, 40, 40, 20, 20, 10, 10, 20, 20, 20, 40, 40, 40 };

	/** Screen memory of one mode line. */
	record Line(int mode, int address, int length) {

		/** Modes 2 and 3 show plain characters; 4 and 5 usually show drawn ones. */
		boolean isText() {
			return mode == 2 || mode == 3 || isColorText();
		}

		boolean isColorText() {
			return mode == 6 || mode == 7;
		}
	}

	private AnticDisplayList() {
	}

	/**
	 * The list at {@code start}, in the order ANTIC runs it, or null when the bytes are not one.
	 * {@code read} gives the byte at an address, or -1 where there is none.
	 */
	static List<Instruction> decode(int start, IntUnaryOperator read) {
		List<Instruction> list = new ArrayList<>();
		Set<Integer> seen = new HashSet<>();
		int at = start;
		int lines = 0;
		boolean shows = false;
		while (list.size() < MAX_INSTRUCTIONS && lines < MAX_SCAN_LINES + 16) {
			int opcode = read.applyAsInt(at);
			if (opcode < 0 || !seen.add(at)) {
				return null;
			}
			int mode = opcode & 0x0F;
			int operand = -1;
			if (mode == 1 || (mode > 1 && (opcode & 0x40) != 0)) {
				int low = read.applyAsInt(next(at, 1));
				int high = read.applyAsInt(next(at, 2));
				if (low < 0 || high < 0 || next(at, 2) != at + 2) {
					return null;
				}
				operand = high << 8 | low;
			}
			Instruction in = new Instruction(at, opcode, operand);
			list.add(in);
			if (in.isEnd()) {
				return shows ? list : null;
			}
			lines += in.scanLines();
			shows |= mode > 1;
			at = in.isJump() ? operand : next(at, in.length());
		}
		return null;
	}

	/**
	 * Where each mode line reads screen memory, at normal playfield width (the width is in DMACTL, not
	 * in the list). A line that scrolls sideways reads a fifth more. Lines before the first address are
	 * left out.
	 */
	static List<Line> screenLines(List<Instruction> list) {
		List<Line> lines = new ArrayList<>();
		int at = -1;
		for (Instruction in : list) {
			int mode = in.opcode() & 0x0F;
			if (mode < 2) {
				continue;
			}
			at = in.loadsScreen() ? in.operand() : at;
			if (at >= 0) {
				int length = (in.opcode() & 0x10) != 0 ? BYTES[mode] * 6 / 5 : BYTES[mode];
				lines.add(new Line(mode, at, length));
				// The memory counter has twelve bits: only a new address leaves a 4K block.
				at = (at & 0xF000) | ((at + length) & 0xFFF);
			}
		}
		return lines;
	}

	/** The list counter has ten bits: only a jump leaves a 1K block. */
	private static int next(int at, int step) {
		return (at & 0xFC00) | ((at + step) & 0x3FF);
	}
}
