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
 * Factory and probe for {@link AppleBootFileSystem} (bead grm-1.10.7). It claims a 140K image
 * only when neither {@code dos33} nor {@code prodos} would, so a disk with a file system never
 * opens as boot sectors alone whatever order headless resolves probes in, and only when track 0
 * sector 0 looks like a boot sector ({@link AppleBootImage#recover}).
 */
public class AppleBootFileSystemFactory
		implements GFileSystemFactoryByteProvider<AppleBootFileSystem>,
		GFileSystemProbeByteProvider {

	@Override
	public AppleBootFileSystem create(FSRLRoot targetFSRL, ByteProvider byteProvider,
			FileSystemService fsService, TaskMonitor monitor)
			throws IOException, CancelledException {
		return new AppleBootFileSystem(targetFSRL, byteProvider, fsService);
	}

	@Override
	public boolean probe(ByteProvider byteProvider, FileSystemService fsService,
			TaskMonitor monitor) throws IOException, CancelledException {
		return probe(byteProvider);
	}

	static boolean probe(ByteProvider byteProvider) throws IOException {
		AppleDskImage image = AppleBootFileSystem.imageOf(byteProvider);
		if (image == null) {
			return false;
		}
		byte[] bytes = byteProvider.readBytes(0, AppleDskImage.SIZE);
		if (Dos33Image.looksLikeDos33(bytes) || ProdosImage.looksLikeProdos(bytes)) {
			return false;
		}
		return AppleBootImage.recover(image) != null;
	}
}
