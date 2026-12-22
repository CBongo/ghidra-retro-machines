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
package retromachines.cbm;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Parser for the parts of a VICE 3.x {@code .vsf} snapshot of a Commodore 64 that
 * {@link C64VsfSnapshotLoader} needs (bead grm-hqa). The Python reference is
 * {@code tools/recon/c64/vsf.py}, whose docstring documents the layout.
 *
 * <p>A file is a 58-byte header ({@code "VICE Snapshot File\x1a"}, snapshot major/minor, a
 * 16-byte machine name, then {@code "VICE Version\x1a"}, four version bytes and a 4-byte svn
 * revision; the version block is absent in older files and detected by its magic) followed by
 * modules back to back. Each module is a 22-byte header (name[16], major, minor, size dword
 * including the header) and a body. Only modules whose layout this class knows are interpreted;
 * a module this loader needs at a version it does not know fails with a message naming the
 * module and version, never a guess.
 */
final class VsfSnapshot implements C64MachineState {

	static final byte[] MAGIC = "VICE Snapshot File\u001a".getBytes(StandardCharsets.ISO_8859_1);
	private static final byte[] VERSION_MAGIC =
		"VICE Version\u001a".getBytes(StandardCharsets.ISO_8859_1);
	private static final int MACHINE_OFFSET = 21;
	private static final int MACHINE_LENGTH = 16;
	private static final int MODULE_HEADER = 22;

	static final int RAM_SIZE = 0x10000;
	private static final int DRIVE_RAM_OFFSET = 92;
	private static final int DRIVE_TRAILER = 12;
	private static final int DRIVE_TYPE_OFFSET = 40;
	private static final int DRIVES = 4;

	/** One module: its version and the span of its body in the file. */
	record Module(String name, int major, int minor, int bodyOffset, int bodyLength) {
	}

	private final byte[] data;
	private final String machine;
	private final String viceVersion;
	private final Map<String, Module> modules;

	private VsfSnapshot(byte[] data, String machine, String viceVersion,
			Map<String, Module> modules) {
		this.data = data;
		this.machine = machine;
		this.viceVersion = viceVersion;
		this.modules = modules;
	}

	/**
	 * Whether the bytes start with the VICE snapshot magic and name a C64 machine
	 * ({@code C64SC} or {@code C64}); the cheap test {@code findSupportedLoadSpecs} uses.
	 *
	 * @param head the first bytes of the file (at least 37)
	 * @return whether this looks like a C64 snapshot
	 */
	static boolean looksLikeC64(byte[] head) {
		if (head.length < MACHINE_OFFSET + MACHINE_LENGTH || !startsWith(head, MAGIC)) {
			return false;
		}
		String name = machineName(head);
		return name.equals("C64SC") || name.equals("C64");
	}

	private static String machineName(byte[] d) {
		int end = MACHINE_OFFSET;
		while (end < MACHINE_OFFSET + MACHINE_LENGTH && d[end] != 0) {
			end++;
		}
		return new String(d, MACHINE_OFFSET, end - MACHINE_OFFSET, StandardCharsets.ISO_8859_1);
	}

	private static boolean startsWith(byte[] d, byte[] prefix) {
		if (d.length < prefix.length) {
			return false;
		}
		for (int i = 0; i < prefix.length; i++) {
			if (d[i] != prefix[i]) {
				return false;
			}
		}
		return true;
	}

	/**
	 * Parses the header and module table.
	 *
	 * @param data the whole file
	 * @return the snapshot
	 * @throws IOException with a descriptive message if it is not a well-formed C64 snapshot
	 */
	static VsfSnapshot parse(byte[] data) throws IOException {
		if (!looksLikeC64(data)) {
			throw new IOException("not a VICE C64 snapshot (bad magic or machine name)");
		}
		String viceVersion = null;
		int pos = MACHINE_OFFSET + MACHINE_LENGTH;
		if (data.length >= pos + VERSION_MAGIC.length + 8 &&
			regionEquals(data, pos, VERSION_MAGIC)) {
			int v = pos + VERSION_MAGIC.length;
			viceVersion = (data[v] & 0xFF) + "." + (data[v + 1] & 0xFF) + "." + (data[v + 2] & 0xFF);
			pos = v + 8;
		}
		Map<String, Module> modules = new LinkedHashMap<>();
		while (pos + MODULE_HEADER <= data.length) {
			int nameEnd = pos;
			while (nameEnd < pos + 16 && data[nameEnd] != 0) {
				nameEnd++;
			}
			String name = new String(data, pos, nameEnd - pos, StandardCharsets.ISO_8859_1);
			int major = data[pos + 16] & 0xFF;
			int minor = data[pos + 17] & 0xFF;
			long size = (data[pos + 18] & 0xFFL) | (data[pos + 19] & 0xFFL) << 8 |
				(data[pos + 20] & 0xFFL) << 16 | (data[pos + 21] & 0xFFL) << 24;
			if (size < MODULE_HEADER || pos + size > data.length) {
				throw new IOException("bad module '" + name + "' at offset " + pos + " (size " +
					size + " does not fit the file)");
			}
			modules.putIfAbsent(name, new Module(name, major, minor, pos + MODULE_HEADER,
				(int) size - MODULE_HEADER));
			pos += (int) size;
		}
		return new VsfSnapshot(data, machineName(data), viceVersion, modules);
	}

	private static boolean regionEquals(byte[] d, int at, byte[] expected) {
		for (int i = 0; i < expected.length; i++) {
			if (d[at + i] != expected[i]) {
				return false;
			}
		}
		return true;
	}

	@Override
	public String machine() {
		return machine;
	}

	@Override
	public String source() {
		return "vice-snapshot";
	}

	@Override
	public String title() {
		return "VICE snapshot of a " + machine +
			(viceVersion == null ? "" : " (VICE " + viceVersion + ")");
	}

	@Override
	public String memoryNote() {
		return "The RAM image below ROM and I/O is what the program wrote there; ROM " +
			"contents are not in a snapshot (supply ROM images to see them).";
	}

	@Override
	public Map<String, String> sourceInfo() {
		Map<String, String> info = new LinkedHashMap<>();
		info.put("VICE.Version", viceVersion == null ? "unknown" : viceVersion);
		info.put("Modules", String.join(",", modules.keySet()));
		byte[] glue = glue();
		if (glue != null) {
			info.put("Glue.Raw", AbstractC64StateLoader.hexDigits(glue));
		}
		return info;
	}

	/** Drives with an emulated CPU, that is a {@code DRIVECPU<n>} module. */
	@Override
	public List<Integer> driveIndices() {
		List<Integer> out = new ArrayList<>();
		for (int i = 0; i < DRIVES; i++) {
			if (has("DRIVECPU" + i)) {
				out.add(i);
			}
		}
		return out;
	}

	/** The VICE version that wrote the file, or null for a file without the version block. */
	String viceVersion() {
		return viceVersion;
	}

	boolean has(String module) {
		return modules.containsKey(module);
	}

	/** The first present module among {@code names} (a module renamed between VICE builds). */
	private Module find(String... names) {
		for (String n : names) {
			Module m = modules.get(n);
			if (m != null) {
				return m;
			}
		}
		return null;
	}

	private Module need(int major, int minMinor, int minBody, String... names) throws IOException {
		Module m = find(names);
		if (m == null) {
			throw new IOException("snapshot has no " + String.join(" or ", names) +
				" module (modules present: " + String.join(", ", modules.keySet()) + ")");
		}
		String name = m.name();
		if (m.major() != major || m.minor() < minMinor) {
			throw new IOException("unsupported " + name + " module version " + m.major() + "." +
				m.minor() + " (this loader knows " + major + "." + minMinor +
				(minMinor == 0 ? "" : " and later") + " of major " + major + ")");
		}
		if (m.bodyLength() < minBody) {
			throw new IOException(name + " module " + m.major() + "." + m.minor() + " is " +
				m.bodyLength() + " bytes; expected at least " + minBody);
		}
		return m;
	}

	private int u8(Module m, int off) {
		return data[m.bodyOffset() + off] & 0xFF;
	}

	private int u16(Module m, int off) {
		return u8(m, off) | u8(m, off + 1) << 8;
	}

	private long u64(Module m, int off) {
		long v = 0;
		for (int i = 7; i >= 0; i--) {
			v = v << 8 | u8(m, off + i);
		}
		return v;
	}

	private Cpu cpu(Module m) {
		return new Cpu(u64(m, 0), u8(m, 8), u8(m, 9), u8(m, 10), u8(m, 11), u16(m, 12),
			u8(m, 14));
	}

	/**
	 * The main CPU registers (MAINCPU 1.4 or later in major 1: an 8-byte clock; builds after VICE
	 * 3.10 name it MAINC64CPU, 1.5, with the same layout).
	 *
	 * @return the registers
	 * @throws IOException if the module is missing or of an unknown version
	 */
	@Override
	public Cpu mainCpu() throws IOException {
		return cpu(need(1, 4, 15, "MAINCPU", "MAINC64CPU"));
	}

	/**
	 * The 64 KiB of C64 RAM (C64MEM 0.x), always the RAM, also where ROM or I/O is banked in.
	 *
	 * @return 65536 bytes
	 * @throws IOException if the module is missing or of an unknown version
	 */
	@Override
	public byte[] ram() throws IOException {
		Module m = need(0, 0, 4 + RAM_SIZE, "C64MEM");
		byte[] ram = new byte[RAM_SIZE];
		System.arraycopy(data, m.bodyOffset() + 4, ram, 0, RAM_SIZE);
		return ram;
	}

	/** The 6510 port data register ($01 as written). */
	@Override
	public int portData() throws IOException {
		return u8(need(0, 0, 4 + RAM_SIZE, "C64MEM"), 0);
	}

	/** The 6510 port direction register ($00). */
	@Override
	public int portDdr() throws IOException {
		return u8(need(0, 0, 4 + RAM_SIZE, "C64MEM"), 1);
	}

	@Override
	public int exrom() throws IOException {
		return u8(need(0, 0, 4 + RAM_SIZE, "C64MEM"), 2);
	}

	@Override
	public int game() throws IOException {
		return u8(need(0, 0, 4 + RAM_SIZE, "C64MEM"), 3);
	}

	/**
	 * The drive CPU registers of drive {@code index} (DRIVECPU0 is unit 8).
	 *
	 * @param index the drive index, 0 for unit 8
	 * @return the registers, or null when the snapshot has no such drive module
	 * @throws IOException if the module is present but of an unknown version
	 */
	@Override
	public Cpu driveCpu(int index) throws IOException {
		String name = "DRIVECPU" + index;
		if (!has(name)) {
			return null;
		}
		return cpu(need(1, 3, DRIVE_RAM_OFFSET + DRIVE_TRAILER, name));
	}

	/**
	 * The VICE drive type of unit {@code 8 + index}: the decimal model number (1541, 1571, 1581,
	 * 1542 for the 1541-II), 0 for no drive or a drive without true emulation.
	 *
	 * @param index the drive index, 0 for unit 8
	 * @return the model number, or 0
	 */
	@Override
	public int driveType(int index) {
		Module m = modules.get("DRIVE" + (8 + index));
		if (m == null || m.major() != 2 || m.bodyLength() < DRIVE_TYPE_OFFSET + 4) {
			return 0;
		}
		return u8(m, DRIVE_TYPE_OFFSET) | u8(m, DRIVE_TYPE_OFFSET + 1) << 8 |
			u8(m, DRIVE_TYPE_OFFSET + 2) << 16 | u8(m, DRIVE_TYPE_OFFSET + 3) << 24;
	}

	/**
	 * The RAM of the drive CPU {@code index}: the body from offset 92, its length the body length
	 * less the 92 leading and 12 trailing state bytes (2 KiB for a 1541, 8 KiB for a 1581).
	 *
	 * @param index the drive index
	 * @return the RAM bytes
	 * @throws IOException if the module is missing or of an unknown version
	 */
	@Override
	public byte[] driveRam(int index) throws IOException {
		Module m = need(1, 3, DRIVE_RAM_OFFSET + DRIVE_TRAILER, "DRIVECPU" + index);
		int len = m.bodyLength() - DRIVE_RAM_OFFSET - DRIVE_TRAILER;
		byte[] ram = new byte[len];
		System.arraycopy(data, m.bodyOffset() + DRIVE_RAM_OFFSET, ram, 0, len);
		return ram;
	}

	/**
	 * The cartridge, if any: {@code C64CART} (1 byte 0 = none; else byte 0 = 1, the int32 type id
	 * at [1:5], GAME [5], EXROM [6]) and the body of the first other {@code CART*} module, which
	 * holds the ROM (raw for CARTGENERIC; register bytes first for CARTGS and CARTSUPERGAMES).
	 *
	 * @return the cartridge description (never null; {@code present} false for none)
	 */
	@Override
	public Cart cart() {
		Module c = modules.get("C64CART");
		if (c == null || c.bodyLength() < 7 || u8(c, 0) == 0) {
			return Cart.NONE;
		}
		int id = u8(c, 1) | u8(c, 2) << 8 | u8(c, 3) << 16 | u8(c, 4) << 24;
		for (Module m : modules.values()) {
			if (m.name().startsWith("CART") && !m.name().equals("C64CART")) {
				byte[] rom = new byte[m.bodyLength()];
				System.arraycopy(data, m.bodyOffset(), rom, 0, rom.length);
				return new Cart(true, id, u8(c, 5), u8(c, 6), m.name(), rom);
			}
		}
		return new Cart(true, id, u8(c, 5), u8(c, 6), null, null);
	}

	/** Names of the modules in file order. */
	Set<String> moduleNames() {
		return modules.keySet();
	}

	/**
	 * The raw body of the machine glue module ({@code GLUE}, named {@code C64GLUE} in newer
	 * builds), or null when absent.
	 */
	byte[] glue() {
		Module m = find("GLUE", "C64GLUE");
		if (m == null) {
			return null;
		}
		byte[] b = new byte[m.bodyLength()];
		System.arraycopy(data, m.bodyOffset(), b, 0, b.length);
		return b;
	}

	/**
	 * A CIA module (2.x layout), or null if absent or of an unknown major version (the CIA state
	 * is commentary only, so an unknown layout is skipped, not fatal).
	 *
	 * @param name {@code CIA1} or {@code CIA2}
	 * @return the registers or null
	 */
	@Override
	public Cia cia(String name) {
		Module m = modules.get(name);
		if (m == null || m.major() != 2 || m.bodyLength() < 21) {
			return null;
		}
		return new Cia(u8(m, 0), u8(m, 1), u8(m, 2), u8(m, 3), u16(m, 4), u16(m, 6), u8(m, 14),
			u8(m, 15), u16(m, 16), u16(m, 18), u8(m, 13));
	}

	/**
	 * VIC-II registers {@code $D000-$D02E} (module 1.x, body offset 1; builds after VICE 3.10 name
	 * it VIC-IISC, 1.4, with the same leading layout), or null if absent or of an
	 * unknown major version.
	 *
	 * @return 47 bytes or null
	 */
	@Override
	public byte[] vicRegisters() {
		Module m = find("VIC-II", "VIC-IISC");
		if (m == null || m.major() != 1 || m.bodyLength() < 48) {
			return null;
		}
		byte[] regs = new byte[47];
		System.arraycopy(data, m.bodyOffset() + 1, regs, 0, 47);
		return regs;
	}
}
