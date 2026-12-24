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
 * Exposes a TI-99/4A disk image as a Ghidra container (bead grm-1.12.9): the files, each in a TIFILES
 * container that keeps its type. The programs among them open in {@link TiProgramLoader}, which also
 * finds the later files of a split program on the disk. All parsing is in {@link TiDiskImage}.
 */
@FileSystemInfo(
	type = "tidisk",
	description = "TI-99/4A disk image",
	factory = TiDiskFileSystemFactory.class,
	priority = FileSystemInfo.PRIORITY_LOW
)
public class TiDiskFileSystem extends AbstractFileSystem<TiDiskImage.Member> {

	private ByteProvider provider;

	public TiDiskFileSystem(FSRLRoot fsFSRL, ByteProvider provider, FileSystemService fsService)
			throws IOException {
		super(fsFSRL, fsService);
		this.provider = provider;
		TiDiskImage image = TiDiskImage.read(provider.readBytes(0, provider.length()));
		if (image == null) {
			throw new IOException("Not a TI-99/4A disk image");
		}
		Msg.info(this, "tidisk: \"" + image.name() + "\", " + image.sectors() + " sectors, " +
			image.members().size() + " file(s)");
		for (String problem : image.problems()) {
			Msg.warn(this, "tidisk: " + problem);
		}
		int number = 0;
		for (TiDiskImage.Member m : image.members()) {
			fsIndex.storeFile(m.name(), number++, false, m.container().length, m);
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
		TiDiskImage.Member m = fsIndex.getMetadata(file);
		if (m != null) {
			result.add(NAME_ATTR, m.name());
			result.add(SIZE_ATTR, (long) m.container().length);
			result.add(FILE_TYPE_ATTR, FileType.FILE);
			result.add("Name on the disk", m.title());
			result.add("Type", m.file().type());
			result.add("First sector", m.firstSector());
			result.add("Protected", m.locked());
		}
		return result;
	}

	@Override
	public ByteProvider getByteProvider(GFile file, TaskMonitor monitor) throws IOException {
		TiDiskImage.Member m = fsIndex.getMetadata(file);
		return m == null ? null : new ByteArrayProvider(m.container(), file.getFSRL());
	}
}
