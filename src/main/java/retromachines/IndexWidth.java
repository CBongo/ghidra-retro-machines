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
package retromachines;

import java.math.BigInteger;

import ghidra.program.model.lang.Language;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Instruction;

/**
 * grm-9nxj.41.5: the index-width gate that lets the 8-bit index proofs ({@link IndexGuardRecovery},
 * {@link IndexLoopRange}) run on the 65816. They model an index register as one byte with wrap
 * mod 256; that is exact on the 65816 only for an instruction decoded with the X flag set
 * ({@code ctx_XF = 1}), where X/Y are {@code XLow}/{@code YLow} and the high byte is zero. Every
 * instruction a proof relies on (the guard path, the loop body, the init chain) must pass
 * {@link #is8}; the 6502 family has no such context and always passes.
 */
final class IndexWidth {

	private IndexWidth() {
	}

	/** Whether {@code language} is a 65816 (it has the X/Y low halves). */
	static boolean is65816(Language language) {
		return language.getRegister("XLow") != null && language.getRegister("ctx_XF") != null;
	}

	/**
	 * The index letter ({@code 'X'} or {@code 'Y'}) of a 65816 absolute indexed operand
	 * ({@code LDA !$9000,X}), else 0. The 65816 spells the index inside the operand text, so
	 * there is no {@code Register} operand object to find (the 6502 has one).
	 */
	static char indexLetter(Instruction instr) {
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

	/** The 65816 X-flag context at {@code instr}: 1 = 8-bit index registers; false otherwise. */
	static boolean xFlagSet(Instruction instr) {
		Register xf = instr.getProgram().getRegister("ctx_XF");
		BigInteger v = xf == null ? null : instr.getValue(xf, false);
		return v != null && v.intValue() == 1;
	}

	/** Whether the 8-bit index model is exact at {@code instr}: always off the 65816, else X = 1. */
	static boolean is8(Instruction instr) {
		return !is65816(instr.getProgram().getLanguage()) || xFlagSet(instr);
	}
}
