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
 * Factory and probe for {@link Dos33FileSystem} (bead grm-1.10.5). A 140K image has no magic
 * number and no reliable extension (two of the reference images are {@code .bin}), so the probe is
 * the exact size plus a strict content check ({@link Dos33Image#looksLikeDos33}): a sane VTOC and
 * a catalog and file chains that walk cleanly in at least one sector order, with a live file.
 * Headless resolves probe conflicts with CHOOSEFIRST, so it must not accept arbitrary files, nor
 * a ProDOS volume.
 */
public class Dos33FileSystemFactory implements GFileSystemFactoryByteProvider<Dos33FileSystem>,
		GFileSystemProbeByteProvider {

	@Override
	public Dos33FileSystem create(FSRLRoot targetFSRL, ByteProvider byteProvider,
			FileSystemService fsService, TaskMonitor monitor)
			throws IOException, CancelledException {
		return new Dos33FileSystem(targetFSRL, byteProvider, fsService);
	}

	@Override
	public boolean probe(ByteProvider byteProvider, FileSystemService fsService,
			TaskMonitor monitor) throws IOException, CancelledException {
		long length = byteProvider.length();
		if (length != AppleDskImage.SIZE) {
			return false;
		}
		return Dos33Image.looksLikeDos33(byteProvider.readBytes(0, length));
	}
}
