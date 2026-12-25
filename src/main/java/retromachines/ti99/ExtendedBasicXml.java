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

import java.util.Set;

import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressOutOfBoundsException;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;

/**
 * What Extended BASIC's own {@code XML} routines do with the GPL after them (bead grm-1.12.30). Such a
 * routine can read bytes there, as {@code FETCH} does for a {@code CALL}, and need not come back. Only the
 * machine code says so, and that is in another Program or not there at all, so the numbers are listed.
 * They were read from the ROM of v110; v100, Tony Knerr's V2.5 and Triton's Super Extended Basic have
 * the same routines.
 */
final class ExtendedBasicXml {

	private static final Set<String> TITLES =
		Set.of("TI EXTENDED BASIC", "EXTENDED BASIC  V2.5", "SUPER X-BASIC");

	/** Continues the parser: goes to the GPL or machine code that called it, never on. */
	private static final int CONTINUE = 0x75;
	private static final int NEXT_TOKEN = 0x8f;

	private ExtendedBasicXml() {
	}

	static boolean applies(Program program) {
		String entries = program.getOptions(Program.PROGRAM_INFO).getString(TiGromLoader.GROM_PROPERTY, "");
		return TITLES.stream().anyMatch(t -> entries.contains('"' + t));
	}

	/** The number of bytes that the routine of {@code xml} reads after it, in a program that this applies to. */
	static int bytes(Program program, Instruction xml) {
		int first = byteAfter(program, xml);
		return switch (number(xml)) {
			case 0x74 -> 1; // the token that ends the expression
			case 0x7e -> first == 0 ? 2 : first == 2 ? 4 : 1; // a token; the least and most of a number
			case 0x7f, NEXT_TOKEN -> 1;
			case 0x84 -> first >= 3 ? 3 : 1; // two amounts to add to an address and a count
			default -> 0;
		};
	}

	/** Whether the GPL after {@code xml} is not where control goes next. */
	static boolean neverReturns(Program program, Instruction xml) {
		return number(xml) == CONTINUE ||
			(number(xml) == NEXT_TOKEN && byteAfter(program, xml) == 1); // to the row of the last >00 or >02
	}

	/**
	 * Whether {@code xml} is a {@code CASE} on the next token of the BASIC statement: with >02 it returns
	 * to one of the {@code BR}s after its byte. With >00 it does the same to the row three bytes further,
	 * where there is another one with >02.
	 */
	static boolean isCase(Program program, Instruction xml) {
		return number(xml) == NEXT_TOKEN && byteAfter(program, xml) == 2;
	}

	private static int number(Instruction xml) {
		return (int) xml.getScalar(0).getUnsignedValue();
	}

	private static int byteAfter(Program program, Instruction xml) {
		try {
			Address at = xml.getMinAddress().add(xml.getLength());
			return program.getMemory().getByte(at) & 0xFF;
		}
		catch (MemoryAccessException | AddressOutOfBoundsException e) {
			return 0;
		}
	}
}
