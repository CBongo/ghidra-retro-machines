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
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import ghidra.app.util.bin.ByteProvider;

/**
 * What an Apple II program file says about itself (bead grm-1.10.4): its ProDOS file type, its
 * load address and where its bytes sit in the file. An Apple program file carries no load
 * address of its own, so the file system or container has to supply one. Two forms are
 * recognized:
 * <ul>
 * <li>a name ending {@code #TTAAAA} (two hex digits of ProDOS type, four of aux type), the
 * CiderPress convention that {@link Dos33FileSystem} also uses for its members; the whole file
 * is the data;</li>
 * <li>an AppleSingle file (magic {@code 0x00051600}, what cc65 emits): the ProDOS File Info
 * entry (id 11) holds type and aux type and the data fork (id 1) holds the bytes.</li>
 * </ul>
 * Only three types are claimed: {@code $06} BIN loads at its aux type, {@code $FF} SYS loads at
 * $2000, and {@code $FC} BAS loads at its aux type (normally $0801). Anything else, and any file
 * with neither form, yields {@code null}.
 *
 * @param kind which of the claimed types this is
 * @param proDosType the ProDOS file type byte
 * @param auxType the ProDOS aux type (for BIN and BAS the load address)
 * @param loadAddress where the data is placed: the aux type, or $2000 for SYS
 * @param dataOffset the offset of the first data byte in the file
 * @param dataLength the number of data bytes
 * @param appleSingle whether the file is AppleSingle rather than named {@code #TTAAAA}
 */
record AppleProgramFile(Kind kind, int proDosType, int auxType, long loadAddress,
		long dataOffset, long dataLength, boolean appleSingle) {

	/** The claimed ProDOS types. */
	enum Kind {
		/** Type $06: machine-code binary, loaded at its aux type. */
		BIN(0x06),
		/** Type $FF: ProDOS system program, loaded and started at $2000. */
		SYS(0xFF),
		/** Type $FC: Applesoft BASIC program, loaded at its aux type (normally $0801). */
		BAS(0xFC);

		private final int proDosType;

		Kind(int proDosType) {
			this.proDosType = proDosType;
		}

		static Kind of(int proDosType) {
			for (Kind k : values()) {
				if (k.proDosType == proDosType) {
					return k;
				}
			}
			return null;
		}
	}

	/** Where a SYS file loads and starts. */
	static final long SYS_ADDRESS = 0x2000;

	static final int APPLESINGLE_MAGIC = 0x00051600;
	private static final int ENTRY_DATA_FORK = 1;
	private static final int ENTRY_REAL_NAME = 3;
	private static final int ENTRY_PRODOS_FILE_INFO = 11;
	private static final int APPLESINGLE_MAX_ENTRIES = 64;

	private static final Pattern NAME_SUFFIX = Pattern.compile("#([0-9A-Fa-f]{2})([0-9A-Fa-f]{4})$");

	/**
	 * Parses a file as an Apple program of a claimed type.
	 *
	 * @param provider the candidate file
	 * @return the description, or null when the file is not a claimed Apple program
	 * @throws IOException if the file cannot be read
	 */
	static AppleProgramFile parse(ByteProvider provider) throws IOException {
		AppleProgramFile single = parseAppleSingle(provider);
		if (single != null) {
			return single;
		}
		return fromName(provider.getName(), provider.length());
	}

	/**
	 * The ProDOS file type the file declares, whether or not it is a claimed type: from an
	 * AppleSingle File Info entry or a {@code #TTAAAA} name suffix. Used for machine evidence (an
	 * S16 file is IIgs evidence; {@link AppleOmfLoader} imports it, grm-1.10.14).
	 *
	 * @return the type byte, or -1 when the file declares none
	 * @throws IOException if the file cannot be read
	 */
	static int declaredType(ByteProvider provider) throws IOException {
		long[] single = readAppleSingle(provider);
		if (single != null) {
			return (int) single[0];
		}
		String name = provider.getName();
		Matcher m = name == null ? null : NAME_SUFFIX.matcher(name);
		return m != null && m.find() ? Integer.parseInt(m.group(1), 16) : -1;
	}

	/**
	 * Parses the CiderPress {@code #TTAAAA} name suffix.
	 *
	 * @param name the file name, or null
	 * @param length the file length, which is the data length
	 * @return the description, or null when the name has no suffix or the type is not claimed
	 */
	static AppleProgramFile fromName(String name, long length) {
		if (name == null) {
			return null;
		}
		Matcher m = NAME_SUFFIX.matcher(name);
		if (!m.find()) {
			return null;
		}
		int type = Integer.parseInt(m.group(1), 16);
		int aux = Integer.parseInt(m.group(2), 16);
		return make(type, aux, 0, length, false);
	}

	private static AppleProgramFile make(int type, int aux, long dataOffset, long dataLength,
			boolean appleSingle) {
		Kind kind = Kind.of(type);
		if (kind == null) {
			return null;
		}
		long load = kind == Kind.SYS ? SYS_ADDRESS : aux;
		return new AppleProgramFile(kind, type, aux, load, dataOffset, dataLength, appleSingle);
	}

	private static AppleProgramFile parseAppleSingle(ByteProvider provider) throws IOException {
		long[] f = readAppleSingle(provider);
		return f == null ? null : make((int) f[0], (int) f[1], f[2], f[3], true);
	}

	/**
	 * The data fork of an AppleSingle file as {offset, length}, whatever its type, or null when
	 * the file is not AppleSingle.
	 *
	 * @throws IOException if the file cannot be read
	 */
	static long[] dataSpan(ByteProvider provider) throws IOException {
		long[] f = readAppleSingle(provider);
		return f == null ? null : new long[] { f[2], f[3] };
	}

	/** AppleSingle fields as {type, aux & $FFFF, data offset, data length}, or null. */
	private static long[] readAppleSingle(ByteProvider provider) throws IOException {
		long length = provider.length();
		if (length < 26 || be32(provider, 0) != APPLESINGLE_MAGIC) {
			return null;
		}
		long version = be32(provider, 4) & 0xFFFFFFFFL;
		if (version != 0x00010000L && version != 0x00020000L) {
			return null;
		}
		int count = be16(provider, 24);
		if (count == 0 || count > APPLESINGLE_MAX_ENTRIES || 26L + 12L * count > length) {
			return null;
		}
		long fileInfo = -1;
		long dataOffset = -1;
		long dataLength = -1;
		for (int i = 0; i < count; i++) {
			long at = 26L + 12L * i;
			long id = be32(provider, at) & 0xFFFFFFFFL;
			long offset = be32(provider, at + 4) & 0xFFFFFFFFL;
			long len = be32(provider, at + 8) & 0xFFFFFFFFL;
			if (offset > length || len > length - offset) {
				return null;
			}
			if (id == ENTRY_PRODOS_FILE_INFO && len >= 8) {
				fileInfo = offset;
			}
			else if (id == ENTRY_DATA_FORK) {
				dataOffset = offset;
				dataLength = len;
			}
		}
		if (fileInfo < 0 || dataOffset < 0) {
			return null;
		}
		// ProDOS File Info: access (2), file type (2), aux type (4), all big-endian.
		int type = be16(provider, fileInfo + 2) & 0xFF;
		long aux = be32(provider, fileInfo + 4) & 0xFFFFFFFFL;
		return new long[] { type, aux & 0xFFFF, dataOffset, dataLength };
	}

	/**
	 * The file's own name: an AppleSingle Real Name entry (id 3) when there is one, else the
	 * provider's name. The real-ROM tier imports container members as AppleSingle under a row
	 * name, and the Real Name keeps a name the loader keys on ({@link AppleBootImage#MEMBER_NAME},
	 * grm-1.10.7).
	 *
	 * @throws IOException if the file cannot be read
	 */
	static String nameOf(ByteProvider provider) throws IOException {
		long length = provider.length();
		if (length >= 26 && be32(provider, 0) == APPLESINGLE_MAGIC) {
			int count = be16(provider, 24);
			int entries = Math.min(count, APPLESINGLE_MAX_ENTRIES);
			for (int i = 0; i < entries && 26L + 12L * (i + 1) <= length; i++) {
				long at = 26L + 12L * i;
				long id = be32(provider, at) & 0xFFFFFFFFL;
				long offset = be32(provider, at + 4) & 0xFFFFFFFFL;
				long len = be32(provider, at + 8) & 0xFFFFFFFFL;
				if (id == ENTRY_REAL_NAME && len > 0 && len <= 255 && offset <= length - len) {
					return new String(provider.readBytes(offset, len),
						java.nio.charset.StandardCharsets.ISO_8859_1);
				}
			}
		}
		return provider.getName();
	}

	private static int be16(ByteProvider p, long at) throws IOException {
		return (p.readByte(at) & 0xFF) << 8 | (p.readByte(at + 1) & 0xFF);
	}

	private static int be32(ByteProvider p, long at) throws IOException {
		return be16(p, at) << 16 | be16(p, at + 2);
	}

	/**
	 * Parses a hexadecimal address as the load-address option takes it.
	 *
	 * @param text {@code 4000}, {@code $4000} or {@code 0x4000}, any case
	 * @return the address, or -1 when the text is not a hex number of at most 16 bits
	 */
	static long parseAddress(String text) {
		if (text == null) {
			return -1;
		}
		String t = text.trim().toLowerCase(Locale.ROOT);
		if (t.startsWith("$")) {
			t = t.substring(1);
		}
		else if (t.startsWith("0x")) {
			t = t.substring(2);
		}
		if (t.isEmpty() || t.length() > 4 || !t.chars().allMatch(c -> Character.digit(c, 16) >= 0)) {
			return -1;
		}
		return Long.parseLong(t, 16);
	}
}
