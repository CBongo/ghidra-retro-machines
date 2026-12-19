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
import java.util.LinkedHashMap;
import java.util.Map;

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
final class VsfSnapshot {

	static final byte[] MAGIC = "VICE Snapshot File\u001a".getBytes(StandardCharsets.ISO_8859_1);
	private static final byte[] VERSION_MAGIC =
		"VICE Version\u001a".getBytes(StandardCharsets.ISO_8859_1);
	private static final int MACHINE_OFFSET = 21;
	private static final int MACHINE_LENGTH = 16;
	private static final int MODULE_HEADER = 22;

	static final int RAM_SIZE = 0x10000;
	static final int DRIVE_RAM_SIZE = 0x800;
	private static final int DRIVE_RAM_OFFSET = 92;

	/** One module: its version and the span of its body in the file. */
	record Module(String name, int major, int minor, int bodyOffset, int bodyLength) {
	}

	/** The CPU registers of MAINCPU or a DRIVECPU module. */
	record Cpu(long clk, int a, int x, int y, int sp, int pc, int p) {
	}

	/** CIA registers that matter for orientation. */
	record Cia(int ora, int orb, int ddra, int ddrb, int timerA, int timerB, int cra, int crb,
			int latchA, int latchB, int ier) {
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

	String machine() {
		return machine;
	}

	/** The VICE version that wrote the file, or null for a file without the version block. */
	String viceVersion() {
		return viceVersion;
	}

	boolean has(String module) {
		return modules.containsKey(module);
	}

	private Module need(String name, int major, int minMinor, int minBody) throws IOException {
		Module m = modules.get(name);
		if (m == null) {
			throw new IOException("snapshot has no " + name + " module (modules present: " +
				String.join(", ", modules.keySet()) + ")");
		}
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
	 * The main CPU registers (MAINCPU 1.4 or later in major 1: an 8-byte clock).
	 *
	 * @return the registers
	 * @throws IOException if the module is missing or of an unknown version
	 */
	Cpu mainCpu() throws IOException {
		return cpu(need("MAINCPU", 1, 4, 15));
	}

	/**
	 * The 64 KiB of C64 RAM (C64MEM 0.x), always the RAM, also where ROM or I/O is banked in.
	 *
	 * @return 65536 bytes
	 * @throws IOException if the module is missing or of an unknown version
	 */
	byte[] ram() throws IOException {
		Module m = need("C64MEM", 0, 0, 4 + RAM_SIZE);
		byte[] ram = new byte[RAM_SIZE];
		System.arraycopy(data, m.bodyOffset() + 4, ram, 0, RAM_SIZE);
		return ram;
	}

	/** The 6510 port data register ($01 as written). */
	int portData() throws IOException {
		return u8(need("C64MEM", 0, 0, 4 + RAM_SIZE), 0);
	}

	/** The 6510 port direction register ($00). */
	int portDdr() throws IOException {
		return u8(need("C64MEM", 0, 0, 4 + RAM_SIZE), 1);
	}

	/** The EXROM line (1 = no cartridge pulling it low). */
	int exrom() throws IOException {
		return u8(need("C64MEM", 0, 0, 4 + RAM_SIZE), 2);
	}

	/** The GAME line. */
	int game() throws IOException {
		return u8(need("C64MEM", 0, 0, 4 + RAM_SIZE), 3);
	}

	/**
	 * The drive CPU registers of drive {@code unit} (DRIVECPU0 is drive 8).
	 *
	 * @param unit the drive index, 0 for drive 8
	 * @return the registers, or null when the snapshot has no such drive module
	 * @throws IOException if the module is present but of an unknown version
	 */
	Cpu driveCpu(int unit) throws IOException {
		String name = "DRIVECPU" + unit;
		if (!has(name)) {
			return null;
		}
		return cpu(need(name, 1, 3, DRIVE_RAM_OFFSET + DRIVE_RAM_SIZE));
	}

	/**
	 * The 2 KiB 1541 RAM of drive {@code unit}.
	 *
	 * @param unit the drive index
	 * @return 2048 bytes
	 * @throws IOException if the module is missing or of an unknown version
	 */
	byte[] driveRam(int unit) throws IOException {
		Module m = need("DRIVECPU" + unit, 1, 3, DRIVE_RAM_OFFSET + DRIVE_RAM_SIZE);
		byte[] ram = new byte[DRIVE_RAM_SIZE];
		System.arraycopy(data, m.bodyOffset() + DRIVE_RAM_OFFSET, ram, 0, DRIVE_RAM_SIZE);
		return ram;
	}

	/**
	 * A CIA module (2.x layout), or null if absent or of an unknown major version (the CIA state
	 * is commentary only, so an unknown layout is skipped, not fatal).
	 *
	 * @param name {@code CIA1} or {@code CIA2}
	 * @return the registers or null
	 */
	Cia cia(String name) {
		Module m = modules.get(name);
		if (m == null || m.major() != 2 || m.bodyLength() < 21) {
			return null;
		}
		return new Cia(u8(m, 0), u8(m, 1), u8(m, 2), u8(m, 3), u16(m, 4), u16(m, 6), u8(m, 14),
			u8(m, 15), u16(m, 16), u16(m, 18), u8(m, 13));
	}

	/**
	 * VIC-II registers {@code $D000-$D02E} (module 1.x, body offset 1), or null if absent or of an
	 * unknown major version.
	 *
	 * @return 47 bytes or null
	 */
	byte[] vicRegisters() {
		Module m = modules.get("VIC-II");
		if (m == null || m.major() != 1 || m.bodyLength() < 48) {
			return null;
		}
		byte[] regs = new byte[47];
		System.arraycopy(data, m.bodyOffset() + 1, regs, 0, 47);
		return regs;
	}
}
