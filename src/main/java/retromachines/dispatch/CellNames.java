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

import java.util.Set;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;

import retromachines.dataflow.HardwareShadows;
import retromachines.descriptor.DescriptorHints.StatedOpcode;

/**
 * Writes the cells and operands in what an opcode does (bead grm-m36q.4). The user's names come
 * first: a label at the cell, or a name that the game descriptor gives an operand. The shadow of a
 * hardware register has its name too.
 */
final class CellNames implements Formula.Names {

	private final Program program;
	private final Set<Integer> words;
	private final StatedOpcode stated;

	/**
	 * Creates names for the opcodes of an interpreter.
	 *
	 * @param program the program
	 * @param words the cells that hold a word, by their low byte
	 */
	CellNames(Program program, Set<Integer> words) {
		this(program, words, null);
	}

	private CellNames(Program program, Set<Integer> words, StatedOpcode stated) {
		this.program = program;
		this.words = words;
		this.stated = stated;
	}

	/** {@return names for the operands of {@code opcode}} */
	CellNames of(BytecodeOpcode opcode) {
		return new CellNames(program, words, opcode.stated());
	}

	@Override
	public String cell(int addr, int size) {
		String name = String.format("$%02x", addr);
		Address at = StreamWalker.in(program.getAddressFactory().getDefaultAddressSpace(), addr);
		Symbol s = at == null ? null : program.getSymbolTable().getPrimarySymbol(at);
		if (s != null && (s.getSource() == SourceType.USER_DEFINED ||
			s.getSource() == SourceType.IMPORTED ||
			(s.getSource() == SourceType.ANALYSIS &&
				s.getName().endsWith(HardwareShadows.SUFFIX)))) {
			name = s.getName();
		}
		return size == 1 && words.contains(addr) ? "low(" + name + ")" : name;
	}

	@Override
	public String operand(int offset, int size, boolean signed) {
		String name = stated == null ? null : stated.operands().get(offset);
		String plain = offset == 0 ? "opcode"
				: "arg" + offset + (size == 2 ? "_" + (offset + 1) : "");
		return (signed ? "signed " : "") + (name == null ? plain : name);
	}
}
