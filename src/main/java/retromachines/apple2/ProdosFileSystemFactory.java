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

import java.io.IOException;

import ghidra.app.util.bin.ByteProvider;
import ghidra.formats.gfilesystem.FSRLRoot;
import ghidra.formats.gfilesystem.FileSystemService;
import ghidra.formats.gfilesystem.factory.GFileSystemFactoryByteProvider;
import ghidra.formats.gfilesystem.factory.GFileSystemProbeByteProvider;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Factory and probe for {@link ProdosFileSystem} (bead grm-1.10.6). ProDOS volumes have no
 * magic number and no reliable extension, so the probe is content: a valid volume directory
 * header and a root directory that walks cleanly ({@link ProdosImage#looksLikeProdos}), in a
 * 140K image (either order), a raw multiple of 512 bytes, or a {@code 2IMG} wrapper. Headless
 * resolves probe conflicts with CHOOSEFIRST, so it must reject a DOS 3.3 disk and arbitrary files.
 */
public class ProdosFileSystemFactory implements GFileSystemFactoryByteProvider<ProdosFileSystem>,
		GFileSystemProbeByteProvider {

	@Override
	public ProdosFileSystem create(FSRLRoot targetFSRL, ByteProvider byteProvider,
			FileSystemService fsService, TaskMonitor monitor)
			throws IOException, CancelledException {
		return new ProdosFileSystem(targetFSRL, byteProvider, fsService);
	}

	@Override
	public boolean probe(ByteProvider byteProvider, FileSystemService fsService,
			TaskMonitor monitor) throws IOException, CancelledException {
		long length = byteProvider.length();
		if (length > (long) ProdosImage.MAX_BLOCKS * ProdosImage.BLOCK_SIZE + 4096) {
			return false;
		}
		if (length != AppleDskImage.SIZE) {
			byte[] magic = byteProvider.readBytes(0, Math.min(4L, length));
			if (!ProdosImage.isTwoImg(magic)) {
				if (length % ProdosImage.BLOCK_SIZE != 0 || length < 3 * ProdosImage.BLOCK_SIZE ||
					length > (long) ProdosImage.MAX_BLOCKS * ProdosImage.BLOCK_SIZE) {
					return false;
				}
				// Cheap reject for the common case: block 2 must be a volume header.
				if (!ProdosImage.plausibleRawHeader(
					byteProvider.readBytes(0, 3 * ProdosImage.BLOCK_SIZE), length)) {
					return false;
				}
			}
		}
		return ProdosImage.looksLikeProdos(byteProvider.readBytes(0, length));
	}
}
