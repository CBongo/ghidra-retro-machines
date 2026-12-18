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
package retromachines.dataflow;

import java.math.BigInteger;

import ghidra.program.model.lang.Language;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Instruction;

/**
 * grm-9nxj.41.5 / .7: the index-width gate of the index proofs ({@link IndexGuardRecovery},
 * {@link IndexLoopRange}) on the 65816. A proof models an index register of {@code w} bits (8 or 16)
 * with wrap mod {@code 2^w}: with the X flag set ({@code ctx_XF = 1}) X/Y are {@code XLow}/{@code
 * YLow} (w = 8, the high byte is zero), with it clear they are the 16-bit {@code X}/{@code Y}
 * (w = 16). Every instruction a proof relies on (the read, the guard path, the loop body, the init
 * chain) must be decoded with the SAME width ({@link #matches}); a different one is a mixed-width
 * decline. The 6502 family has no such context and is always 8.
 */
public final class IndexWidth {

	private IndexWidth() {
	}

	/** Whether {@code language} is a 65816 (it has the X/Y low halves). */
	public static boolean is65816(Language language) {
		return language.getRegister("XLow") != null && language.getRegister("ctx_XF") != null;
	}

	/**
	 * The index letter ({@code 'X'} or {@code 'Y'}) of a 65816 absolute indexed operand
	 * ({@code LDA !$9000,X}), else 0. The 65816 spells the index inside the operand text, so
	 * there is no {@code Register} operand object to find (the 6502 has one).
	 */
	public static char indexLetter(Instruction instr) {
		if (instr.getLength() != 3 || instr.getNumOperands() != 1 ||
			!is65816(instr.getProgram().getLanguage())) {
			return 0;
		}
		String t = instr.getDefaultOperandRepresentation(0);
		if (t.contains("(") || t.contains("[") || t.indexOf(',') != t.lastIndexOf(',')) {
			return 0;
		}
		return t.endsWith(",X") ? 'X' : t.endsWith(",Y") ? 'Y' : 0;
	}

	/** The 65816 flag context {@code name} at {@code instr}: 0, 1, or -1 when unknown. */
	public static int flag(Instruction instr, String name) {
		Register r = instr.getProgram().getRegister(name);
		BigInteger v = r == null ? null : instr.getValue(r, false);
		return v == null ? -1 : v.intValue();
	}

	/** The 65816 X-flag context at {@code instr}: 1 = 8-bit index registers; false otherwise. */
	static boolean xFlagSet(Instruction instr) {
		return flag(instr, "ctx_XF") == 1;
	}

	/**
	 * The width in bits of the index registers {@code instr} is decoded with (grm-9nxj.41.7): 8 off
	 * the 65816 and with X = 1, 16 with X = 0, and 0 when the X flag is unknown (nothing is
	 * claimed then).
	 */
	public static int bits(Instruction instr) {
		if (!is65816(instr.getProgram().getLanguage())) {
			return 8;
		}
		int x = flag(instr, "ctx_XF");
		return x == 1 ? 8 : x == 0 ? 16 : 0;
	}

	/** Whether {@code instr} is decoded with index registers of exactly {@code bits} bits. */
	static boolean matches(Instruction instr, int bits) {
		return bits(instr) == bits;
	}

	/**
	 * Whether the accumulator {@code instr} operates on is the 16-bit {@code C} (65816, M = 0). An
	 * unknown M flag answers false, which callers only use to pick which register a compare names.
	 */
	static boolean wideAccumulator(Instruction instr) {
		return is65816(instr.getProgram().getLanguage()) && flag(instr, "ctx_MF") == 0;
	}
}
