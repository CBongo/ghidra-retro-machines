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

import java.io.IOException;
import java.util.List;
import java.util.Map;

/**
 * A C64 and its drives, stopped at some instruction: what {@link AbstractC64StateLoader} turns into
 * Programs (bead grm-5c93.2). Where the machine ran does not matter to it; a VICE snapshot is
 * {@link VsfSnapshot}, a disk booted by the extension {@link C64BootState}.
 * <p>
 * A part the source should have but cannot be read throws an {@link IOException} naming it. For
 * the C64 itself that refuses the import; for a drive it only skips that drive.
 */
interface C64MachineState {

	/** The CPU registers of the C64 or of a drive; a value below 0 is not known. */
	record Cpu(long clk, int a, int x, int y, int sp, int pc, int p) {
	}

	/** CIA registers that matter for orientation. */
	record Cia(int ora, int orb, int ddra, int ddrb, int timerA, int timerB, int cra, int crb,
			int latchA, int latchB, int ier) {
	}

	/**
	 * What is in the expansion port. {@code typeId} and {@code romModule} are VICE's cartridge type
	 * id and ROM module name.
	 */
	@SuppressWarnings("ArrayRecordComponent") // immutable by use: the bytes are copied out once and only read
	record Cart(boolean present, int typeId, int game, int exrom, String romModule, byte[] rom) {
		/** An empty expansion port. */
		static final Cart NONE = new Cart(false, 0, 0, 0, null, null);
	}

	/** The value of {@link EmuState#SOURCE}: a short fixed word for the kind of source. */
	String source();

	/** The machine name, e.g. {@code C64SC}. */
	String machine();

	/** First line of the entry comment: what this is a picture of. */
	String title();

	/** Line of the entry comment that says what is in RAM and what is missing. */
	String memoryNote();

	/**
	 * Values only this kind of source has, by key without {@link EmuState#PREFIX}.
	 *
	 * @return the values, possibly empty
	 */
	Map<String, String> sourceInfo();

	/** The main CPU registers. */
	Cpu mainCpu() throws IOException;

	/** A copy of the 64 KiB of RAM, always the RAM, also where ROM or I/O is banked in. */
	byte[] ram() throws IOException;

	/** The 6510 port data register ($01 as written). */
	int portData() throws IOException;

	/** The 6510 port direction register ($00). */
	int portDdr() throws IOException;

	/** The EXROM asserted flag: 1 when a cartridge pulls the line low. */
	int exrom() throws IOException;

	/** The GAME asserted flag: 1 when a cartridge pulls the line low. */
	int game() throws IOException;

	/** The cartridge; never null. */
	Cart cart();

	/** The registers of {@code CIA1} or {@code CIA2}, or null when not known. */
	Cia cia(String name);

	/** The 47 VIC-II registers {@code $D000-$D02E}, or null when not known. */
	byte[] vicRegisters();

	/** Indices (0 for unit 8) of the drives that get a Program, ascending. */
	List<Integer> driveIndices();

	/** The CPU registers of a drive, or null when there is no such drive. */
	Cpu driveCpu(int index) throws IOException;

	/** The decimal model number of a drive (1541, 1571, 1542 for the 1541-II), or 0 if unknown. */
	int driveType(int index);

	/** A copy of a drive's RAM. */
	byte[] driveRam(int index) throws IOException;
}
