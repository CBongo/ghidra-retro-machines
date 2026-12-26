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

import java.util.List;

import ghidra.app.util.bin.ByteProvider;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.InvalidInputException;

/**
 * Loader for code that runs in a 1541 disk drive, kept as a PRG with its address in the drive (bead
 * grm-dnqs). It is a Program of its own, with the drive's memory map and DOS names.
 * <p>
 * A PRG does not say which computer it is for, so this takes only the members that a disk image names
 * {@code EA_DRIVE_*}: the protection stages of EA's PirateBusters loader ({@link EaFastLoader}).
 */
public class Cbm1541PrgLoader extends AbstractCbmPrgLoader {

	/** The loader name shown by Ghidra. */
	public static final String NAME = "Commodore 1541 Drive Code PRG";

	private static final int DRIVE_RAM_SIZE = 0x0800;
	private static final int SEEK = 0x0200;
	private static final int RUN_NEXT = 0x0203;

	/** Creates a loader for 1541 drive code. */
	public Cbm1541PrgLoader() {
	}

	@Override
	public String getName() {
		return NAME;
	}

	@Override
	protected String getMapPath() {
		return "machines/cbm-drive-1541.map";
	}

	@Override
	protected String getMachineId() {
		return "cbm1541";
	}

	/** Whether the file is a member that holds 1541 code. */
	static boolean isDriveCode(ByteProvider provider) {
		String name = provider.getName();
		return name != null && name.startsWith(EaFastLoader.DRIVE_PREFIX);
	}

	@Override
	protected boolean recognizesPrg(ByteProvider provider, long loadAddress, long payloadLength) {
		return isDriveCode(provider) && payloadLength > 0 &&
			loadAddress + payloadLength <= DRIVE_RAM_SIZE;
	}

	/** Names what a stage calls in the loader's resident drive code, which is not on the disk as such. */
	@Override
	protected void afterPrgPlacement(Program program, List<PrgSlice> slices, ByteProvider provider,
			String programName, MessageLog log) {
		AddressSpace space = program.getAddressFactory().getDefaultAddressSpace();
		try {
			program.getSymbolTable().createLabel(space.getAddress(SEEK), "EA_DRIVE_SEEK",
				SourceType.IMPORTED);
			program.getSymbolTable().createLabel(space.getAddress(RUN_NEXT), "EA_DRIVE_RUN",
				SourceType.IMPORTED);
		}
		catch (InvalidInputException e) {
			log.appendMsg("EA drive code entries not named: " + e.getMessage());
		}
		program.getListing().setComment(space.getAddress(SEEK), CommentType.PLATE,
			"EA loader, resident drive code (not in this file): move the head to track $18.");
		program.getListing().setComment(space.getAddress(RUN_NEXT), CommentType.PLATE,
			"EA loader, resident drive code (not in this file): read track $18, sector $19 to $0700,\n" +
				"XOR it with $AA and run it.");
		program.getListing().setComment(space.getAddress(EaFastLoader.STAGE_ADDRESS),
			CommentType.PLATE,
			"Copy protection stage of EA's PirateBusters loader. The resident drive code reads it from\n" +
				"the disk, XORs it with $AA and runs it here. It returns with a track in $18 and a sector\n" +
				"in $19, or goes on to the next stage at EA_DRIVE_RUN.");
	}
}
