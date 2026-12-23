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
package retromachines.atari8;

import static ghidra.formats.gfilesystem.fileinfo.FileAttributeType.*;

import java.io.IOException;

import ghidra.app.util.bin.ByteArrayProvider;
import ghidra.app.util.bin.ByteProvider;
import ghidra.formats.gfilesystem.AbstractFileSystem;
import ghidra.formats.gfilesystem.FSRLRoot;
import ghidra.formats.gfilesystem.FileSystemService;
import ghidra.formats.gfilesystem.GFile;
import ghidra.formats.gfilesystem.annotations.FileSystemInfo;
import ghidra.formats.gfilesystem.fileinfo.FileAttributes;
import ghidra.formats.gfilesystem.fileinfo.FileType;
import ghidra.util.Msg;
import ghidra.util.task.TaskMonitor;

/**
 * Exposes an Atari 8-bit disk image ({@code .atr}, {@code .xfd}, {@code .atx}) as a flat Ghidra container: the
 * files of an Atari DOS 2.0, DOS 2.5 or MyDOS disk (bead grm-1.11.4) under the name they have on the
 * disk, {@code NAME.EXT}, and the sectors the OS boots from (bead grm-1.11.5) as
 * {@value AtariBootSectors#MEMBER_NAME}. Many games are boot disks with no file system. When their
 * boot loader reads more through the OS, the program it starts is {@value AtariBootRun#MEMBER_NAME}
 * (bead grm-1.11.21). Binary load files, that one and the boot sectors all open in {@link AtariProgramLoader}. All
 * parsing is in {@link AtariDiskContents}; this class is the adapter.
 * <p>
 * A cassette image ({@code .cas}, bead grm-1.11.16) opens the same way: its files are {@code FILE01} and
 * so on, because a tape stores no names, and the last two members are what it boots.
 */
@FileSystemInfo(
	type = "ataridisk",
	description = "Atari 8-bit disk or tape image",
	factory = AtariDiskFileSystemFactory.class,
	priority = FileSystemInfo.PRIORITY_LOW
)
public class AtariDiskFileSystem extends AbstractFileSystem<AtariDosImage.Member> {

	private ByteProvider provider;

	public AtariDiskFileSystem(FSRLRoot fsFSRL, ByteProvider provider, FileSystemService fsService)
			throws IOException {
		super(fsFSRL, fsService);
		this.provider = provider;
		AtariDiskContents image =
			AtariDiskContents.read(provider.readBytes(0, provider.length()), provider.getName());
		if (image == null) {
			throw new IOException("Not an Atari disk or tape image with files or something to boot");
		}
		image = image.withLaterStage();
		AtrImage disk = image.disk();
		Msg.info(this, "ataridisk: " + (disk == null ? image.tape().records().size() + " tape records"
				: disk.sectorCount() + " sectors of " + disk.sectorSize() + " bytes, boot sectors " +
					disk.boot()) +
			", " + image.members().size() + " file(s)");
		if (disk != null && disk.truncated()) {
			Msg.warn(this, "ataridisk: the image is shorter than its header says");
		}
		for (String problem : image.problems()) {
			Msg.warn(this, "ataridisk: " + problem);
		}
		int fileNum = 0;
		for (AtariDosImage.Member m : image.members()) {
			fsIndex.storeFile(m.name(), fileNum++, false, m.data().length, m);
		}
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
		AtariDosImage.Member m = fsIndex.getMetadata(file);
		if (m != null) {
			result.add(NAME_ATTR, m.name());
			result.add(SIZE_ATTR, (long) m.data().length);
			result.add(FILE_TYPE_ATTR, FileType.FILE);
			result.add("First sector", m.firstSector());
			result.add("Sectors", m.sectors());
			result.add("Locked", m.locked());
		}
		return result;
	}

	@Override
	public ByteProvider getByteProvider(GFile file, TaskMonitor monitor) throws IOException {
		AtariDosImage.Member m = fsIndex.getMetadata(file);
		if (m == null) {
			return null;
		}
		return new ByteArrayProvider(m.data(), file.getFSRL());
	}
}
