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
package retromachines.apple2;

import static ghidra.formats.gfilesystem.fileinfo.FileAttributeType.*;

import java.io.IOException;
import java.util.Locale;

import ghidra.app.util.bin.ByteArrayProvider;
import ghidra.app.util.bin.ByteProvider;
import ghidra.formats.gfilesystem.AbstractFileSystem;
import ghidra.formats.gfilesystem.FSRLRoot;
import ghidra.formats.gfilesystem.FileSystemService;
import ghidra.formats.gfilesystem.GFile;
import ghidra.formats.gfilesystem.annotations.FileSystemInfo;
import ghidra.formats.gfilesystem.fileinfo.FileAttributes;
import ghidra.formats.gfilesystem.fileinfo.FileType;
import ghidra.util.task.TaskMonitor;

/**
 * Exposes the boot stage of an Apple II 140K disk that has no file system (bead grm-1.10.7), as
 * one member {@code BOOT0#060800}: the sectors the Disk II boot ROM loads at {@code $0800}, see
 * {@link AppleBootImage}. Most commercial games boot their own loader and have no catalog, so
 * {@code dos33} and {@code prodos} show nothing for them. The member is a BIN at {@code $0800};
 * the Apple program loader starts it at {@code $0801}. When the boot sectors are a loader that
 * {@link AppleBootStages} knows, the stage they read next is also a member, named
 * {@code BOOT1_<entry>#06<load>} (grm-1.10.41), and the pages that stage in turn loads before it
 * jumps into the game, found by running the loader's own code, are the members
 * {@code BOOT2[_<entry>]#06<load>} (grm-1.10.42).
 * <p>
 * The order is {@code .po} = ProDOS, anything else DOS, as {@code dos33} prefers. Track 0
 * sector 0 is the same sector in both orders, so a one-sector boot never depends on it.
 */
@FileSystemInfo(
	type = "apple2boot",
	description = "Apple II boot sectors (disk with no file system)",
	factory = AppleBootFileSystemFactory.class,
	priority = FileSystemInfo.PRIORITY_LOWEST
)
public class AppleBootFileSystem extends AbstractFileSystem<byte[]> {

	private ByteProvider provider;
	private final int sectors;

	public AppleBootFileSystem(FSRLRoot fsFSRL, ByteProvider provider, FileSystemService fsService)
			throws IOException {
		super(fsFSRL, fsService);
		this.provider = provider;
		AppleDskImage image = imageOf(provider);
		byte[] boot = AppleBootImage.recover(image);
		if (boot == null) {
			throw new IOException("No Disk II boot sector on track 0");
		}
		sectors = boot.length / AppleDskImage.SECTOR_SIZE;
		fsIndex.storeFile(AppleBootImage.MEMBER_NAME, 0, false, boot.length, boot);
		int index = 1;
		boolean later = false;
		for (AppleBootStages.Stage s : AppleBootStages.recover(image, boot)) {
			fsIndex.storeFile(s.name(), index++, false, s.data().length, s.data());
			later = true;
		}
		if (later) {
			for (AppleBootStages.Stage s : AppleBootStages.recoverBoot2(image, boot)) {
				fsIndex.storeFile(s.name(), index++, false, s.data().length, s.data());
			}
		}
	}

	/** The image under the order its name implies, or null when it is not 140K. */
	static AppleDskImage imageOf(ByteProvider provider) throws IOException {
		if (provider.length() != AppleDskImage.SIZE) {
			return null;
		}
		String name = provider.getName();
		boolean po = name != null && name.toLowerCase(Locale.ROOT).endsWith(".po");
		return AppleDskImage.of(provider.readBytes(0, AppleDskImage.SIZE),
			po ? AppleDskImage.Order.PRODOS : AppleDskImage.Order.DOS);
	}

	@Override
	public void close() throws IOException {
		refManager.onClose();
		fsIndex.clear();
		if (provider != null) {
			provider.close();
			provider = null;
		}
	}

	@Override
	public boolean isClosed() {
		return provider == null;
	}

	@Override
	public FileAttributes getFileAttributes(GFile file, TaskMonitor monitor) {
		FileAttributes result = new FileAttributes();
		byte[] data = fsIndex.getMetadata(file);
		if (data != null) {
			String name = file.getName();
			boolean stage = !AppleBootImage.MEMBER_NAME.equals(name);
			result.add(NAME_ATTR, name);
			result.add(SIZE_ATTR, (long) data.length);
			result.add(FILE_TYPE_ATTR, FileType.FILE);
			if (!stage) {
				result.add("Boot sectors",
					sectors + " (track 0, physical 0-" + (sectors - 1) + ")");
			}
			else {
				result.add("Boot stage", name.startsWith("BOOT2")
						? "loaded by the EA stage before it enters the game (found by running the loader)"
						: "read by the boot sectors' own loader (EA)");
			}
		}
		return result;
	}

	@Override
	public ByteProvider getByteProvider(GFile file, TaskMonitor monitor) throws IOException {
		byte[] data = fsIndex.getMetadata(file);
		return data == null ? null : new ByteArrayProvider(data, file.getFSRL());
	}
}
