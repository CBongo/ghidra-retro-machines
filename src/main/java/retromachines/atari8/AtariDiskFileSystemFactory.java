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

import java.io.IOException;

import ghidra.app.util.bin.ByteProvider;
import ghidra.formats.gfilesystem.FSRLRoot;
import ghidra.formats.gfilesystem.FileSystemService;
import ghidra.formats.gfilesystem.factory.GFileSystemFactoryByteProvider;
import ghidra.formats.gfilesystem.factory.GFileSystemProbeByteProvider;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Factory and probe for {@link AtariDiskFileSystem} (beads grm-1.11.4 and grm-1.11.5). An
 * {@code .atr} or {@code .atx} has a magic number but may hold any file system or none, and an {@code .xfd} has only
 * its size, so the probe reads the contents ({@link AtariDiskContents#read}).
 */
public class AtariDiskFileSystemFactory implements GFileSystemFactoryByteProvider<AtariDiskFileSystem>,
		GFileSystemProbeByteProvider {

	/** One sector. */
	private static final long MIN_SIZE = 128;
	/** 65535 sectors of 256 bytes, the most a 16-bit sector number reaches. */
	private static final long MAX_SIZE = 16 + 65535 * 256L;

	@Override
	public AtariDiskFileSystem create(FSRLRoot targetFSRL, ByteProvider byteProvider,
			FileSystemService fsService, TaskMonitor monitor)
			throws IOException, CancelledException {
		return new AtariDiskFileSystem(targetFSRL, byteProvider, fsService);
	}

	@Override
	public boolean probe(ByteProvider byteProvider, FileSystemService fsService,
			TaskMonitor monitor) throws IOException, CancelledException {
		long length = byteProvider.length();
		if (length < MIN_SIZE || length > MAX_SIZE) {
			return false;
		}
		return AtariDiskContents.read(byteProvider.readBytes(0, length),
			byteProvider.getName()) != null;
	}
}
