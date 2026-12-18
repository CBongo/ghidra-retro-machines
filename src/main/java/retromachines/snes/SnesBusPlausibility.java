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
package retromachines.snes;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.RefType;

import retromachines.descriptor.DescriptorHints;
import retromachines.spc700.SpcUploadRecovery;
/**
 * Hardware-plausibility of a 24-bit SNES data address (bead grm-2zlg, its first SNES consumer):
 * would an access there reach something, or only the open bus?
 *
 * <p>The question exists to break ties between candidate data banks. FF3's {@code $C3:CDEA}
 * (grm-9nxj.59) is entered with DBR {@code $00} by {@code JSR ($C406,X)} and with {@code $7E} by a
 * RAM callback table's {@code JMP ($2B)}, and its own operands ({@code INC $3649,X},
 * {@code STA $32C9,X}, ...) would land in bank {@code $00}'s unmapped {@code $2200-$3FFF} hole
 * but are ordinary WRAM under {@code $7E}.
 *
 * <p><b>What counts as open bus (IMPLAUSIBLE), exactly.</b> An address is open bus only when all
 * of these hold:
 * <ol>
 * <li>its bank is a system bank ({@code $00-$3F} or {@code $80-$BF});</li>
 * <li>its offset is in {@code $2200-$3FFF}: above the PPU/APU/WRAM-port registers
 *     ({@code $2100-$21FF}, plus {@code $2180-$2183} inside them) and below the CPU/joypad
 *     registers at {@code $4000+}, where the stock console decodes nothing;</li>
 * <li>the program has no memory block at the address (so a loader that deliberately modelled
 *     something there, or a user who added a block, wins).</li>
 * </ol>
 * Everything else is plausible: WRAM banks {@code $7E-$7F}, ROM, the registers, SRAM windows, and
 * every address this class has no opinion on. The test is conservative on purpose, because a
 * wrong "implausible" discards a true bank. An enhancement chip decodes part of that hole (SA-1:
 * registers at {@code $2200-$23FF}, I-RAM at {@code $3000-$37FF}; Super FX: {@code $3000-$34FF}),
 * in every system bank, so those ranges are plausible when the loader recorded such a chip
 * ({@link DescriptorHints#SNES_CHIPSET_PROPERTY}, grm-9nxj.67).
 *
 * <p><b>SNES cartridges only</b> (grm-1.10.15). Both tests are about the SNES bus, not the 65816:
 * on any other program ({@link SpcUploadRecovery#isSnesRom} false, e.g. an Apple IIgs, where
 * {@code $2200-$3FFF} of bank {@code $00} is ordinary RAM) nothing is open bus and no operand is
 * implausible, so the analyzers that ask fall back to their machine-neutral answer.
 *
 * @see <a href="urn:bead:grm-2zlg">grm-2zlg</a>
 * @see <a href="urn:bead:grm-9nxj.59">grm-9nxj.59</a>
 */
public final class SnesBusPlausibility {

	private static final int HOLE_START = 0x2200;
	private static final int HOLE_END = 0x3FFF;

	private SnesBusPlausibility() {
	}

	/**
	 * Whether {@code bank:offset} is open bus on a SNES.
	 *
	 * @param program the program whose memory blocks the loader built
	 * @param bank the data bank, 0-255
	 * @param offset the 16-bit operand
	 * @return true only for an address the class can positively call open bus
	 */
	public static boolean isOpenBus(Program program, int bank, int offset) {
		if (!SpcUploadRecovery.isSnesRom(program)) {
			return false;
		}
		int b = bank & 0xff;
		boolean system = b <= 0x3f || (b >= 0x80 && b <= 0xbf);
		if (!system || offset < HOLE_START || offset > HOLE_END) {
			return false;
		}
		Address a = program.getAddressFactory().getDefaultAddressSpace()
				.getAddress(((long) b << 16) | offset);
		return !program.getMemory().contains(a) && !chipDecodes(program, offset);
	}

	/** Whether the cartridge's enhancement chip answers at {@code offset} of a system bank. */
	private static boolean chipDecodes(Program program, int offset) {
		String text = DescriptorHints.programInfoString(program, DescriptorHints.SNES_CHIPSET_PROPERTY);
		if (text == null) {
			return false;
		}
		if (text.endsWith("(SA-1)")) {
			return offset <= 0x23ff || (offset >= 0x3000 && offset <= 0x37ff);
		}
		return text.endsWith("(Super FX)") && offset >= 0x3000 && offset <= 0x34ff;
	}

	/**
	 * Why a direct-page operand would be implausible with the direct page at {@code d}, or null
	 * when nothing is wrong (grm-2zlg, the DP tie-break in {@code W65816DirectPageAnalyzer}).
	 * A DP operand addresses bank $00 at {@code (d + dp) & 0xffff} (the 65816 wraps it). Two
	 * rules, both narrow:
	 * <ol>
	 * <li>open bus per {@link #isOpenBus} at bank 0;</li>
	 * <li>register direction (only for a non-indexed operand, whose address is exact): a READ of a
	 *     write-only register or a WRITE to a read-only one, per the SNES register map. A
	 *     read-modify-write counts as a read.</li>
	 * </ol>
	 * {@code D=$2100} with writes to {@code $21xx} (the PPU fast-page idiom) is plausible.
	 *
	 * @param d the candidate direct-page value
	 * @param dp the operand's direct-page byte
	 * @param kind the access: READ, WRITE or READ_WRITE
	 * @param indexed whether the operand is indexed (its base only is known)
	 */
	public static String dpImplausibility(Program program, int d, int dp, RefType kind, boolean indexed) {
		if (!SpcUploadRecovery.isSnesRom(program)) {
			return null;   // the register map below is the SNES's
		}
		int addr = (d + (dp & 0xff)) & 0xffff;
		if (isOpenBus(program, 0, addr)) {
			return String.format("open bus at $00:%04x", addr);
		}
		if (indexed) {
			return null;
		}
		boolean reads = RefType.READ.equals(kind) || RefType.READ_WRITE.equals(kind);
		boolean writes = RefType.WRITE.equals(kind);
		if (reads && isWriteOnlyRegister(addr)) {
			return String.format("read of write-only register $%04x", addr);
		}
		if (writes && isReadOnlyRegister(addr)) {
			return String.format("write to read-only register $%04x", addr);
		}
		return null;
	}

	/**
	 * Write-only registers (SNES register map): the PPU's {@code $2100-$2133} (INIDISP ..
	 * SETINI) and the CPU's {@code $4200-$420D} (NMITIMEN .. MEMSEL, incl. the DMA enables).
	 * Reading them returns open bus. {@code $2134-$213F} and {@code $4210-$421F} are read-only.
	 */
	static boolean isWriteOnlyRegister(int addr) {
		return (addr >= 0x2100 && addr <= 0x2133) || (addr >= 0x4200 && addr <= 0x420d);
	}

	/** Read-only registers: PPU {@code $2134-$213F} and CPU {@code $4210-$421F}. */
	static boolean isReadOnlyRegister(int addr) {
		return (addr >= 0x2134 && addr <= 0x213f) || (addr >= 0x4210 && addr <= 0x421f);
	}
}
