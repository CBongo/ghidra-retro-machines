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
 * Exposes the files of an Apple DOS 3.3 140K disk image as a flat Ghidra container (bead
 * grm-1.10.5). Members are named {@code NAME#TTAAAA} (CiderPress convention: ProDOS type and aux
 * type in hex); B members carry the load address as aux type and have the 4-byte header stripped,
 * A and I members have their length word stripped. See {@link Dos33Image} for the full contract.
 * All parsing, including sector-order detection, lives there; this class is the adapter.
 */
@FileSystemInfo(
	type = "dos33",
	description = "Apple DOS 3.3 disk image",
	factory = Dos33FileSystemFactory.class,
	priority = FileSystemInfo.PRIORITY_LOW
)
public class Dos33FileSystem extends AbstractFileSystem<Dos33Image.Member> {

	private ByteProvider provider;
	private final Map<String, byte[]> boot;

	public Dos33FileSystem(FSRLRoot fsFSRL, ByteProvider provider, FileSystemService fsService)
			throws IOException {
		super(fsFSRL, fsService);
		this.provider = provider;
		String name = provider.getName();
		boolean po = name != null && name.toLowerCase(Locale.ROOT).endsWith(".po");
		Dos33Image image = Dos33Image.parse(provider.readBytes(0, provider.length()), po);
		if (image == null) {
			throw new IOException("Not a valid DOS 3.3 image");
		}
		Msg.info(this, "dos33: " + image.order() + " sector order, " + image.members().size() +
			" file(s)");
		for (String problem : image.problems()) {
			Msg.warn(this, "dos33: " + problem);
		}
		int fileNum = 0;
		for (Dos33Image.Member m : image.members()) {
			fsIndex.storeFile(m.fileName(), fileNum++, false, m.data().length, m);
		}
		boot = AppleBootEntries.of(image.image());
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
		Dos33Image.Member m = fsIndex.getMetadata(file);
		if (m != null) {
			result.add(NAME_ATTR, m.fileName());
			result.add(SIZE_ATTR, (long) m.data().length);
			result.add(FILE_TYPE_ATTR, FileType.FILE);
			result.add("DOS 3.3 type", m.kind().name());
			result.add("ProDOS type", String.format("$%02X", m.proDosType()));
			result.add("Aux type", String.format("$%04X", m.auxType()));
			result.add("Locked", m.locked());
		}
		return result;
	}

	@Override
	public ByteProvider getByteProvider(GFile file, TaskMonitor monitor) throws IOException {
		Dos33Image.Member m = fsIndex.getMetadata(file);
		if (m == null) {
			byte[] data = boot.get(file.getName());
			return data == null ? null : new ByteArrayProvider(data, file.getFSRL());
		}
		return new ByteArrayProvider(m.data(), file.getFSRL());
	}
}
