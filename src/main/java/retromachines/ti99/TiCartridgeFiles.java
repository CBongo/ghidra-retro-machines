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

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.util.Arrays;
import java.util.Enumeration;
import java.util.Locale;
import java.util.regex.Pattern;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

import ghidra.app.util.bin.ByteProvider;
import ghidra.formats.gfilesystem.FSRL;
import ghidra.formats.gfilesystem.FileSystemService;

/**
 * Finds the other dumps of a cartridge (bead grm-1.12.5). A cartridge is dumped as up to three
 * files that differ in one letter: C for the ROM, D for its second 8K page and G for the GROM. The
 * letter is the extension ({@code Parsec.c}) or the end of the name ({@code PARSECC.BIN}).
 * <p>
 * The dumps are looked for beside the file, in the zip it is in, and in the zips beside that one,
 * because collections pack each dump in a zip of its own. Two names belong together when they are
 * equal without the letter and without a "(Part 1 of 2)" or "(File 1 of 3)".
 */
final class TiCartridgeFiles {

	/** Another dump of the same cartridge, and where it was. */
	@SuppressWarnings("ArrayRecordComponent") // never compared; the file's own bytes
	record Found(String where, byte[] bytes) {
	}

	private static final Pattern PART =
		Pattern.compile("\\s*\\((?:part|file) \\d+ of \\d+\\)", Pattern.CASE_INSENSITIVE);
	private static final long MAX_LENGTH = 1L << 20;

	private TiCartridgeFiles() {
	}

	/** 'c', 'd' or 'g', or 0 when the name says nothing. */
	static char letter(String name) {
		String n = name.toLowerCase(Locale.ROOT);
		int dot = n.lastIndexOf('.');
		String extension = dot < 0 ? "" : n.substring(dot + 1);
		char last = extension.equals("bin") && dot > 1 ? n.charAt(dot - 1)
				: extension.length() == 1 ? extension.charAt(0) : 0;
		return last == 'c' || last == 'd' || last == 'g' ? last : 0;
	}

	/** What the names of a cartridge's dumps have in common. */
	static String title(String name) {
		String n = name.toLowerCase(Locale.ROOT);
		int dot = n.lastIndexOf('.');
		String stem = dot < 0 ? n : n.substring(0, dot);
		if (n.endsWith(".bin") && letter(name) != 0) {
			stem = stem.substring(0, stem.length() - 1);
		}
		return PART.matcher(stem).replaceAll("").trim();
	}

	/** The dump {@code letter} of the cartridge that {@code provider} is a dump of, or null. */
	static Found find(ByteProvider provider, char letter) throws IOException {
		FSRL fsrl = provider.getFSRL();
		if (fsrl == null || provider.getName() == null || letter(provider.getName()) == 0) {
			return null;
		}
		FSRL container = fsrl.getFS().getContainer();
		FSRL outer = container == null ? fsrl : container;
		if (outer.getFS().getContainer() != null || !FileSystemService.getInstance().isLocal(outer)) {
			return null;
		}
		return find(FileSystemService.getInstance().getLocalFS().getLocalFile(outer), provider.getName(),
			letter);
	}

	/**
	 * As above.
	 *
	 * @param file the dump itself, or the zip it is in
	 * @param name the dump's own name
	 */
	static Found find(File file, String name, char letter) throws IOException {
		String title = title(name);
		if (isZip(file)) {
			Found same = inZip(file, title, letter);
			if (same != null) {
				return same;
			}
		}
		File[] beside = file.getAbsoluteFile().getParentFile().listFiles(File::isFile);
		if (beside == null) {
			return null;
		}
		Arrays.sort(beside);
		for (File f : beside) {
			if (letter(f.getName()) == letter && title(f.getName()).equals(title) &&
				f.length() <= MAX_LENGTH) {
				return new Found(f.getName(), Files.readAllBytes(f.toPath()));
			}
			// The names of zips in a collection are the names of the dumps in them.
			if (!f.equals(file) && isZip(f) && title(f.getName()).equals(title)) {
				Found found = inZip(f, title, letter);
				if (found != null) {
					return found;
				}
			}
		}
		return null;
	}

	private static boolean isZip(File f) {
		return f.getName().toLowerCase(Locale.ROOT).endsWith(".zip");
	}

	private static Found inZip(File file, String title, char letter) {
		try (ZipFile zip = new ZipFile(file)) {
			Enumeration<? extends ZipEntry> entries = zip.entries();
			while (entries.hasMoreElements()) {
				ZipEntry e = entries.nextElement();
				String name = e.getName().substring(e.getName().lastIndexOf('/') + 1);
				if (!e.isDirectory() && letter(name) == letter && title(name).equals(title)) {
					try (InputStream in = zip.getInputStream(e)) {
						byte[] bytes = in.readNBytes((int) MAX_LENGTH + 1);
						if (bytes.length <= MAX_LENGTH) {
							return new Found(file.getName() + "/" + name, bytes);
						}
					}
				}
			}
		}
		catch (IOException e) {
			// A damaged neighbour is not this import's problem.
		}
		return null;
	}
}
