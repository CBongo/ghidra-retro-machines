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
import java.util.Arrays;
import java.util.List;
import java.util.Map;

import ghidra.app.util.bin.ByteProvider;
import ghidra.app.util.importer.MessageLog;
import ghidra.formats.gfilesystem.FSRL;
import ghidra.formats.gfilesystem.FileSystemService;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.InvalidInputException;
import ghidra.util.task.TaskMonitor;

/** Commodore 64 instantiation of the shared descriptor-driven CBM PRG loader. */
public class C64PrgLoader extends AbstractCbmPrgLoader {
	/** Creates a loader for C64 PRG files. */
	public C64PrgLoader() {
	}

	/** The loader name shown by Ghidra for C64 PRG files. */
	public static final String NAME = "Commodore 64 PRG";

	/** Returns the display name registered for this loader. */
	@Override
	public String getName() {
		return NAME;
	}

	/** Returns the compiled C64 memory-map descriptor. */
	@Override
	protected String getMapPath() {
		return "machines/c64.map";
	}

	/** Returns the descriptor machine identifier for C64-specific policies. */
	@Override
	protected String getMachineId() {
		return "c64";
	}

	/** Leaves the 1541 code of an EA disk to {@link Cbm1541PrgLoader}. */
	@Override
	protected boolean recognizesPrg(ByteProvider provider, long loadAddress, long payloadLength) {
		return !Cbm1541PrgLoader.isDriveCode(provider);
	}

	/** Reports images touching the 6510 port, and marks the loader calls of an EA chain. */
	@Override
	protected void afterPrgPlacement(Program program, List<PrgSlice> slices, ByteProvider provider,
			String programName, MessageLog log) {
		// This used to also copy the four "Retro Machines.CBM PRG *" Program-Info
		// properties into a parallel "Retro Machines.C64 PRG *" set for older saved
		// Programs. Retired with the rest of grm-hap item 4: the CBM set itself is down to
		// the slice list, and the other three values are derived from it on demand.
		if (slices.stream().anyMatch(s -> s.target().name().equals("P6510"))) {
			log.appendMsg("PRG bytes were placed at the 6510 port registers $0000/$0001. " +
				"This is a static address image only: loader chronology, DDR effects, and bank " +
				"state changes from $01 are not simulated; descriptor initial banking is unchanged.");
		}
		if (programName.startsWith(EaFastLoader.MEMBER_PREFIX)) {
			markEaLoaderCalls(program, provider, log);
		}
	}

	/**
	 * grm-dnqs: says at each {@code JSR $0200} of an EA fast-loader chain what it loads. Where that
	 * goes is on the disk, so it is given only when this file was opened from inside the image.
	 */
	private static void markEaLoaderCalls(Program program, ByteProvider provider, MessageLog log) {
		try {
			byte[] prg = provider.readBytes(0, provider.length());
			int load = (prg[0] & 0xFF) | (prg[1] & 0xFF) << 8;
			byte[] data = Arrays.copyOfRange(prg, 2, prg.length);
			D64Image disk = containingDisk(provider);
			Map<Integer, String> calls = EaFastLoader.describeCalls(data, load,
				disk == null ? null : disk::rawSector);
			if (calls.isEmpty()) {
				return;
			}
			for (Map.Entry<Integer, String> call : calls.entrySet()) {
				Address at = resolvePrgAddress(program, call.getKey());
				if (at != null) {
					program.getListing().setComment(at, CommentType.EOL, call.getValue());
				}
			}
			Address entry = program.getAddressFactory().getDefaultAddressSpace()
					.getAddress(EaFastLoader.C64_ENTRY);
			program.getSymbolTable().createLabel(entry, EaFastLoader.C64_ENTRY_LABEL,
				SourceType.IMPORTED);
			program.getListing().setComment(entry, CommentType.PLATE, EaFastLoader.C64_ENTRY_NOTE);
		}
		catch (IOException | InvalidInputException e) {
			log.appendMsg("EA loader calls not marked: " + e.getMessage());
		}
	}

	/** The disk image the file was opened from, or null when it was not or cannot be read. */
	private static D64Image containingDisk(ByteProvider provider) {
		FSRL file = provider.getFSRL();
		FSRL container = file == null ? null : file.getFS().getContainer();
		if (container == null) {
			return null;
		}
		try (ByteProvider disk = FileSystemService.getInstance().getByteProvider(container, false,
			TaskMonitor.DUMMY)) {
			byte[] d64 = D64Image.asD64Bytes(disk.readBytes(0, disk.length()));
			return d64 == null ? null : D64Image.parse(d64);
		}
		catch (Exception e) {
			return null; // the calls are then described without load addresses
		}
	}
}
