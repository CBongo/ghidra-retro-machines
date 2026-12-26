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
// Real-ROM tier container rows (bead grm-t3n.3): writes ONE member of a container image to a
// file. Run by tools/banktest/realrom-test.sh as a program-less headless script (no -import),
// with three script args: <container path> <member name> <output path>.
//
// The container is mounted through D64FileSystem (the same adapter `analyzeHeadless -import
// x.d64 -recursive` uses), so the bytes are exactly what the loader would have been handed,
// including the synthetic EA_BOOT_<entry>.prg member (grm-t3n.6). The shell side then pins the
// extracted bytes by their own sha256 and imports them as a plain file named after the row id.
// Nested members (bead grm-1.10.18): a member of the form `outer::inner[::inner...]` walks Ghidra's
// FSRL nesting instead -- the container is opened with whatever file system probes it (a .zip),
// `outer` is looked up in it, that file is itself opened as a file system (a DOS 3.3 / ProDOS .dsk
// via Dos33FileSystemFactory/ProdosFileSystemFactory), and `inner` is looked up there. A final
// segment of `?` lists that level (names and sizes) instead of extracting, for choosing a member.
// A plain member of an Atari disk or tape image (.atr, .xfd, .atx, .cas; bead grm-1.11.14) or of a .zip
// (grm-1.12.19) or .2mg (grm-1.10.46) takes that second route too.
// Parentheses in the member travel as ~lp~ and ~rp~, and an ampersand as ~amp~ (the headless .bat launcher chokes on them).
// Prints `EXTRACT OK <size>` on success; any failure throws, which the runner reports.
//@category RetroMachines.Test

package setup;

import java.io.File;
import java.io.InputStream;
import java.nio.file.Files;

import ghidra.app.script.GhidraScript;
import ghidra.formats.gfilesystem.FSRL;
import ghidra.formats.gfilesystem.FileSystemService;
import ghidra.formats.gfilesystem.GFile;
import ghidra.formats.gfilesystem.GFileSystem;
import retromachines.cbm.D64FileSystem;
import retromachines.cbm.EaBootImage;
import retromachines.cbm.P00File;

public class ExtractContainerMember extends GhidraScript {

	@Override
	protected void run() throws Exception {
		String[] a = getScriptArgs();
		if (a.length != 3) {
			throw new IllegalArgumentException("usage: <container> <member> <output>");
		}
		// analyzeHeadless.bat breaks on a parenthesis in an argument, so the runner passes `~lp~`
		// and `~rp~` for them (extract_member in realrom-test.sh).
		a[1] = a[1].replace("~lp~", "(").replace("~rp~", ")").replace("~amp~", "&");
		FileSystemService fss = FileSystemService.getInstance();
		FSRL container = fss.getLocalFSRL(new File(a[0]));
		String kind = a[0].substring(a[0].lastIndexOf('.') + 1).toLowerCase(java.util.Locale.ROOT);
		if (a[1].indexOf("::") < 0 && !kind.equals("atr") && !kind.equals("xfd") &&
			!kind.equals("atx") && !kind.equals("cas") && !kind.equals("zip") && !kind.equals("2mg")) {
			try (D64FileSystem fs =
				fss.mountSpecificFileSystem(container, D64FileSystem.class, monitor)) {
				GFile f = fs.lookup(a[1]);
				if (f == null) {
					throw new IllegalArgumentException("no member '" + a[1] + "' in " + a[0]);
				}
				write(fs, f, a[2], a[1]);
			}
			return;
		}
		String[] parts = a[1].split("::");
		FSRL current = container;
		for (int i = 0; i < parts.length; i++) {
			try (GFileSystem fs = fss.openFileSystemContainer(current, monitor)) {
				if (fs == null) {
					throw new IllegalArgumentException("no file system in " + current);
				}
				if (parts[i].equals("?")) {
					for (GFile g : fs.getListing(null)) {
						println("MEMBER " + g.getName() + " " + g.getLength());
					}
					return;
				}
				GFile f = fs.lookup(parts[i]);
				if (f == null) {
					throw new IllegalArgumentException(
						"no member '" + parts[i] + "' in " + current);
				}
				if (i == parts.length - 1) {
					write(fs, f, a[2], parts[i]);
					return;
				}
				current = f.getFSRL();
			}
		}
	}

	/**
	 * Writes the member. When {@code name} ends {@code #TTAAAA} (a ProDOS type and aux type, as the
	 * Apple file systems here name their files) the bytes are wrapped as AppleSingle, because the
	 * runner imports a plain file named after the row id and the load address would otherwise be
	 * lost; the manifest's member_sha256 then pins that wrapped form. A member named
	 * {@code EA_BOOT_<XXXX>.prg} (the early EA boot image, entry XXXX, grm-z4va) is wrapped as a
	 * PC64 P00 named without the extension, for the same reason: the loader enters the image at the
	 * name's address.
	 */
	private void write(GFileSystem fs, GFile f, String out, String name) throws Exception {
		try (InputStream in = fs.getInputStream(f, monitor)) {
			byte[] data = in.readAllBytes();
			if (name != null && name.matches(".*#[0-9A-Fa-f]{6}$")) {
				int type = Integer.parseInt(name.substring(name.length() - 6, name.length() - 4), 16);
				int aux = Integer.parseInt(name.substring(name.length() - 4), 16);
				// Entries: ProDOS File Info (11), Real Name (3, grm-1.10.7: the loader keys the
				// boot member on its name), data fork (1). Header 26 + 3 * 12 = 62.
				byte[] real = name.substring(name.lastIndexOf('/') + 1)
						.getBytes(java.nio.charset.StandardCharsets.ISO_8859_1);
				int nameAt = 62 + 8;
				int dataAt = nameAt + real.length;
				java.nio.ByteBuffer b = java.nio.ByteBuffer.allocate(dataAt + data.length);
				b.putInt(0x00051600).putInt(0x00020000).put(new byte[16]).putShort((short) 3);
				b.putInt(11).putInt(62).putInt(8);
				b.putInt(3).putInt(nameAt).putInt(real.length);
				b.putInt(1).putInt(dataAt).putInt(data.length);
				b.putShort((short) 0xC3).putShort((short) type).putInt(aux).put(real).put(data);
				data = b.array();
			}
			else if (name != null && EaBootImage.entryOf(name) >= 0 &&
				name.toLowerCase(java.util.Locale.ROOT).endsWith(".prg")) {
				String base = name.substring(name.lastIndexOf('/') + 1);
				data = P00File.wrap(base.substring(0, base.length() - 4).toUpperCase(
					java.util.Locale.ROOT), data);
			}
			Files.write(new File(out).toPath(), data);
			println("EXTRACT OK " + data.length);
		}
	}
}
