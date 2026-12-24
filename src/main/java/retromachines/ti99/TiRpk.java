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

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.Locale;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

import org.jdom2.Element;
import org.jdom2.JDOMException;

import ghidra.util.xml.XmlUtilities;

/**
 * A {@code .rpk} cartridge package (bead grm-1.12.5): a zip of dumps and a {@code layout.xml} that
 * names the circuit board and which dump is in which socket. The layout follows the description in
 * MAME's {@code lib/formats/rpk.cpp}; no code was copied.
 *
 * @param board the board type, such as {@code standard} or {@code paged378}
 * @param rom the cartridge ROM as pages of 8K in order, empty when the cartridge has none
 * @param grom the GROM dump, or null
 * @param note something to log, or null
 * @param problem why {@link TiCartridgeLoader} cannot load it, or null
 */
@SuppressWarnings("ArrayRecordComponent") // never compared; the file's own bytes
record TiRpk(String board, byte[] rom, byte[] grom, String note, String problem) {

	/** Far above any cartridge; stops a hostile zip from filling memory. */
	private static final int MAX_TOTAL = 4 << 20;
	private static final int PAGE = TiCartridge.PAGE;

	static boolean isZip(byte[] first) {
		return first.length >= 4 && first[0] == 'P' && first[1] == 'K' && first[2] == 3 && first[3] == 4;
	}

	/** Reads a package, or returns null when {@code file} is a zip of something else. */
	static TiRpk parse(byte[] file) throws IOException {
		Map<String, byte[]> members = new HashMap<>();
		int room = MAX_TOTAL;
		try (ZipInputStream zip = new ZipInputStream(new ByteArrayInputStream(file))) {
			for (ZipEntry e = zip.getNextEntry(); e != null; e = zip.getNextEntry()) {
				if (e.isDirectory()) {
					continue;
				}
				byte[] bytes = zip.readNBytes(room + 1);
				room -= bytes.length;
				if (room < 0) {
					return null;
				}
				members.put(e.getName().toLowerCase(Locale.ROOT), bytes);
			}
		}
		byte[] layout = members.get("layout.xml");
		if (layout == null) {
			return null;
		}
		try {
			Element root = XmlUtilities.createSecureSAXBuilder(false, false)
					.build(new ByteArrayInputStream(layout))
					.getRootElement();
			return read(root, members);
		}
		catch (JDOMException e) {
			return broken("?", "layout.xml cannot be read: " + e.getMessage());
		}
	}

	private static TiRpk broken(String board, String problem) {
		return new TiRpk(board, new byte[0], null, null, problem);
	}

	private static TiRpk read(Element root, Map<String, byte[]> members) {
		Element resources = root.getChild("resources");
		Element configuration = root.getChild("configuration");
		Element pcb = configuration == null ? null : configuration.getChild("pcb");
		String board = pcb == null ? null : pcb.getAttributeValue("type");
		if (resources == null || board == null) {
			return broken("?", "layout.xml names no resources or no board type");
		}
		Map<String, byte[]> sockets = new HashMap<>();
		StringBuilder notes = new StringBuilder();
		for (Object s : pcb.getChildren("socket")) {
			String id = ((Element) s).getAttributeValue("id");
			String uses = ((Element) s).getAttributeValue("uses");
			for (Object r : resources.getChildren("rom")) {
				Element rom = (Element) r;
				if (id == null || uses == null || !uses.equals(rom.getAttributeValue("id"))) {
					continue;
				}
				String name = rom.getAttributeValue("file");
				byte[] bytes = name == null ? null : members.get(name.toLowerCase(Locale.ROOT));
				if (bytes == null) {
					return broken(board, "layout.xml names the file " + name + ", which is not in the package");
				}
				String sha1 = rom.getAttributeValue("sha1");
				if (sha1 != null && !sha1.equalsIgnoreCase(sha1(bytes))) {
					notes.append(name).append(" does not have the SHA-1 that layout.xml gives; ");
				}
				sockets.put(id, bytes);
			}
		}
		byte[] grom = sockets.get("grom_socket");
		byte[] first = sockets.get("rom_socket");
		if (first == null) {
			return grom == null ? broken(board, "the package has no ROM")
					: new TiRpk(board, new byte[0], grom, notes.isEmpty() ? null : notes.toString(),
						"the cartridge has only GROM; its loader is \"" + TiGromLoader.LOADER_NAME + '"');
		}
		byte[] second = sockets.get("rom2_socket");
		byte[] rom;
		switch (board) {
			case "standard", "paged", "paged16k", "gromemu", "paged377", "paged378" -> rom =
				second == null ? padded(first) : joined(first, second);
			case "paged379i" -> {
				rom = padded(first);
				notes.append("this board selects its pages in reverse order: a write to >6000 gives the last one; ");
			}
			case "paged12k" -> rom = second != null ? joined(first, second)
					: first.length == 0x3000 ? paged12k(first) : padded(first);
			case "minimem" -> {
				rom = first;
				notes.append("this board also has 4K of RAM at >7000-7FFF; ");
			}
			default -> {
				return broken(board,
					"cartridge board type \"" + board + "\" changes pages in a way that is not mapped yet");
			}
		}
		return new TiRpk(board, rom, grom,
			notes.length() == 0 ? null : notes.substring(0, notes.length() - 2), null);
	}

	/** A dump cut short inside its last page, filled up with zeros. A 4K ROM stays 4K. */
	private static byte[] padded(byte[] rom) {
		return rom.length == PAGE / 2 ? rom
				: java.util.Arrays.copyOf(rom, (rom.length + PAGE - 1) / PAGE * PAGE);
	}

	/** Two dumps as two pages, whichever of them is short. */
	static byte[] joined(byte[] first, byte[] second) {
		byte[] out = new byte[2 * PAGE];
		System.arraycopy(first, 0, out, 0, Math.min(first.length, PAGE));
		System.arraycopy(second, 0, out, PAGE, Math.min(second.length, PAGE));
		return out;
	}

	/** 4K that is always at &gt;6000 and two 4K pages at &gt;7000, written out as two 8K pages. */
	static byte[] paged12k(byte[] rom) {
		byte[] out = new byte[2 * PAGE];
		System.arraycopy(rom, 0, out, 0, PAGE);
		System.arraycopy(rom, 0, out, PAGE, PAGE / 2);
		System.arraycopy(rom, PAGE, out, PAGE + PAGE / 2, PAGE / 2);
		return out;
	}

	private static String sha1(byte[] bytes) {
		try {
			return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-1").digest(bytes));
		}
		catch (NoSuchAlgorithmException e) {
			throw new IllegalStateException(e); // every Java has SHA-1
		}
	}
}
