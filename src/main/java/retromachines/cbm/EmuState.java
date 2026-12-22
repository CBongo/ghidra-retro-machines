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
import java.util.OptionalInt;

import ghidra.framework.options.Options;
import ghidra.program.model.listing.Program;

/**
 * Reads back the machine state an {@link AbstractC64StateLoader} recorded in a Program's
 * {@link Program#PROGRAM_INFO} (beads grm-pecl, grm-5c93.2), so an analyzer can use what a running
 * machine knew and a file import does not: the banking in force at capture, the cartridge lines,
 * the CPU registers. The keys are the same whatever emulated the machine; {@link #SOURCE} says
 * which it was. The key set and value formats are documented on {@link AbstractC64StateLoader};
 * every key starts with {@link #PREFIX}. Byte values are {@code $XX}, words {@code $XXXX} (uppercase hex),
 * clocks and counts decimal.
 */
public final class EmuState {

	/** Prefix of every key the loader writes. */
	public static final String PREFIX = "EMUSTATE.";

	/** What the state came from, e.g. {@code vice-snapshot}. */
	public static final String SOURCE = PREFIX + "Source";
	/** Key holding the comma-separated active drive units, e.g. {@code 8,9}. */
	public static final String DRIVES = PREFIX + "Drives";
	/** The CPU clock cycle count at capture (decimal). */
	public static final String CPU_CLK = PREFIX + "CPU.CLK";
	/** The program counter at capture ({@code $XXXX}). */
	public static final String CPU_PC = PREFIX + "CPU.PC";
	/** The 6510 port direction register {@code $00}. */
	public static final String PORT_DDR = PREFIX + "Port.DDR";
	/** The 6510 port data register {@code $01}. */
	public static final String PORT_DATA = PREFIX + "Port.Data";
	/** {@code (data | ~ddr) & 7}, the LORAM/HIRAM/CHAREN lines the CPU saw ({@code $0N}). */
	public static final String PORT_EFFECTIVE = PREFIX + "Port.Effective";
	/** Banking token {@code %<CHAREN><HIRAM><LORAM>/<NONE|8K|16K|ULTIMAX>}. */
	public static final String BANKING = PREFIX + "Banking";
	/** What the CPU saw per window, e.g. {@code $8000=RAM $A000=BASIC $D000=IO $E000=KERNAL}. */
	public static final String BANKING_WINDOWS = PREFIX + "Banking.Windows";
	/** EXROM asserted flag at capture, {@code 0} or {@code 1}. */
	public static final String CART_EXROM = PREFIX + "Cart.EXROM";
	/** GAME asserted flag at capture, {@code 0} or {@code 1}. */
	public static final String CART_GAME = PREFIX + "Cart.GAME";
	/** Cartridge type id (C64CART, signed decimal), or {@code none}. */
	public static final String CART_TYPE = PREFIX + "Cart.Type";
	/** The cartridge mapping the lines select: NONE, 8K, 16K or ULTIMAX. */
	public static final String CART_MODE = PREFIX + "Cart.Mode";
	/** The VIC-II bank base from {@code $DD00} ({@code $0000, $4000, $8000, $C000}). */
	public static final String VIC_BANK = PREFIX + "VIC.Bank";

	private EmuState() {
	}

	/**
	 * Whether the Program is the image of a stopped machine and has its state recorded.
	 *
	 * @param program the program
	 * @return whether capture state is recorded
	 */
	public static boolean isRecorded(Program program) {
		return program.getOptions(Program.PROGRAM_INFO).contains(SOURCE);
	}

	/**
	 * Returns a recorded value.
	 *
	 * @param program the program
	 * @param key the full key, e.g. {@link #BANKING}
	 * @return the value, or null when not recorded
	 */
	public static String get(Program program, String key) {
		Options info = program.getOptions(Program.PROGRAM_INFO);
		return info.contains(key) ? info.getString(key, null) : null;
	}

	/**
	 * Returns a recorded numeric value, parsing {@code $hex} or decimal.
	 *
	 * @param program the program
	 * @param key the full key
	 * @return the value, empty when not recorded or not numeric
	 */
	public static OptionalInt getInt(Program program, String key) {
		String v = get(program, key);
		if (v == null) {
			return OptionalInt.empty();
		}
		try {
			return OptionalInt.of(
				v.startsWith("$") ? Integer.parseInt(v.substring(1), 16) : Integer.parseInt(v));
		}
		catch (NumberFormatException e) {
			return OptionalInt.empty();
		}
	}

	/**
	 * The key of one drive value.
	 *
	 * @param unit the IEC unit number, 8 to 11
	 * @param field e.g. {@code PC}, {@code Model}
	 * @return {@code EMUSTATE.Drive<unit>.<field>}
	 */
	public static String driveKey(int unit, String field) {
		return PREFIX + "Drive" + unit + "." + field;
	}

	/**
	 * The active drive units recorded.
	 *
	 * @param program the program
	 * @return unit numbers in ascending order, empty when none
	 */
	public static List<Integer> driveUnits(Program program) {
		List<Integer> units = new ArrayList<>();
		String v = get(program, DRIVES);
		if (v != null && !v.isBlank()) {
			for (String u : v.split(",")) {
				units.add(Integer.parseInt(u.trim()));
			}
		}
		return units;
	}
}
