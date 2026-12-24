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
import java.util.Map;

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
 * Exposes the files of a ProDOS volume (140K floppy in either sector order, raw .po/.hdv blocks,
 * or .2mg) as a Ghidra container with directories (bead grm-1.10.6). Members are named
 * {@code DIR/NAME#TTAAAA}; an extended file's resource fork is {@code NAME#TTAAAA.rsrc}. All
 * parsing lives in {@link ProdosImage}; this class is the adapter.
 */
@FileSystemInfo(
	type = "prodos",
	description = "Apple ProDOS volume image",
	factory = ProdosFileSystemFactory.class,
	priority = FileSystemInfo.PRIORITY_LOW
)
public class ProdosFileSystem extends AbstractFileSystem<ProdosImage.Member> {

	private ByteProvider provider;
	private final Map<String, byte[]> boot;

	public ProdosFileSystem(FSRLRoot fsFSRL, ByteProvider provider, FileSystemService fsService)
			throws IOException {
		super(fsFSRL, fsService);
		this.provider = provider;
		String name = provider.getName();
		boolean po = name != null && name.toLowerCase(Locale.ROOT).endsWith(".po");
		ProdosImage image = ProdosImage.parse(provider.readBytes(0, provider.length()), po);
		if (image == null) {
			throw new IOException("Not a valid ProDOS image");
		}
		Msg.info(this, "prodos: " + image.order() + " sector order, " + image.members().size() +
			" file(s)");
		for (String problem : image.problems()) {
			Msg.warn(this, "prodos: " + problem);
		}
		int fileNum = 0;
		for (String dir : image.directories()) {
			fsIndex.storeFile(dir, fileNum++, true, 0, null);
		}
		for (ProdosImage.Member m : image.members()) {
			fsIndex.storeFile(m.path(), fileNum++, false, m.data().length, m);
		}
		// null, so no boot entries, for anything but a 140K floppy: no Disk II boots it
		boot = AppleBootEntries.of(
			AppleDskImage.of(provider.readBytes(0, provider.length()), image.order()));
		for (Map.Entry<String, byte[]> b : boot.entrySet()) {
			fsIndex.storeFile(b.getKey(), fileNum++, false, b.getValue().length, null);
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
		byte[] data = boot.get(file.getName());
		if (data != null) {
			return AppleBootEntries.attributes(file.getName(), data);
		}
		FileAttributes result = new FileAttributes();
		ProdosImage.Member m = fsIndex.getMetadata(file);
		if (m != null) {
			result.add(NAME_ATTR, file.getName());
			result.add(SIZE_ATTR, (long) m.data().length);
			result.add(FILE_TYPE_ATTR, FileType.FILE);
			result.add("ProDOS type", String.format("$%02X", m.fileType()));
			result.add("Storage type", m.storageType());
			result.add("Fork", m.fork().name());
			result.add("Aux type", String.format("$%04X", m.auxType()));
			result.add("Locked", m.locked());
		}
		return result;
	}

	@Override
	public ByteProvider getByteProvider(GFile file, TaskMonitor monitor) throws IOException {
		ProdosImage.Member m = fsIndex.getMetadata(file);
		if (m == null) {
			byte[] data = boot.get(file.getName());
			return data == null ? null : new ByteArrayProvider(data, file.getFSRL());
		}
		return new ByteArrayProvider(m.data(), file.getFSRL());
	}
}
