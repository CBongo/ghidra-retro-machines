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
package retromachines.support;

import java.util.Set;

import ghidra.program.model.listing.Program;

/** Shared {@code canAnalyze} gates for the analyzers. */
public final class AnalyzerGates {

	private AnalyzerGates() {
	}

	/**
	 * Processor names whose code the idiom analyzers are written for. {@code 65C02} is the stock
	 * Ghidra language's name; this extension's own 65C02 language is a {@code 6502}.
	 */
	private static final Set<String> PROCESSORS = Set.of("6502", "65C02", "6510", "SPC700");

	/**
	 * True for the 6502 family and the SPC700: little-endian, 8-bit registers, a byte stack that
	 * holds return addresses. The analyzers behind this gate match such code and join words low
	 * byte first, so an address width of 16 bits is not enough to run them (grm-1.12.22): the
	 * TMS9900, 6809 and Z80 have that too. The 65816 is not included; analyzers that handle it
	 * ask {@code W65816WidthEffects.applies} as well.
	 */
	public static boolean is6502OrSpc700(Program program) {
		return program.getLanguage().supportsPcode() &&
			PROCESSORS.contains(program.getLanguage().getProcessor().toString());
	}

	/** True for SPC700 programs, the SNES's sound CPU. */
	public static boolean isSpc700(Program program) {
		return "SPC700".equals(program.getLanguage().getProcessor().toString());
	}

	/** True for TMS9900 programs, the TI-99/4A's CPU. */
	public static boolean isTms9900(Program program) {
		return "TMS9900".equals(program.getLanguage().getProcessor().toString());
	}

	/** True for programs in GPL, the byte code of the TI-99/4A's GROMs. */
	public static boolean isGpl(Program program) {
		return "GPL".equals(program.getLanguage().getProcessor().toString());
	}
}
