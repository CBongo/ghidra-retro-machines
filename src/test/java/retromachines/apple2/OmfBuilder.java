package retromachines.apple2;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;

/** Builds synthetic OMF load files for the tests (bead grm-1.10.14). */
final class OmfBuilder {

	private OmfBuilder() {
	}

	/** Concatenated byte values. */
	static byte[] bytes(int... values) {
		byte[] b = new byte[values.length];
		for (int i = 0; i < values.length; i++) {
			b[i] = (byte) values[i];
		}
		return b;
	}

	static byte[] cat(byte[]... parts) {
		ByteArrayOutputStream out = new ByteArrayOutputStream();
		for (byte[] p : parts) {
			out.writeBytes(p);
		}
		return out.toByteArray();
	}

	static byte[] le(long v, int n) {
		byte[] b = new byte[n];
		for (int i = 0; i < n; i++) {
			b[i] = (byte) (v >> (8 * i));
		}
		return b;
	}

	static byte[] lconst(byte[] data) {
		return cat(bytes(0xF2), le(data.length, 4), data);
	}

	/**
	 * A segment of the given header version; {@code records} excludes END. Versions 0 and 1
	 * count 512-byte blocks and are padded to one.
	 */
	static byte[] segment(int version, int number, int kind, int length, int entry,
			byte[] records) {
		return segment(version, number, kind, length, entry, records, "TESTSEG");
	}

	/** As above, with a segment name. */
	static byte[] segment(int version, int number, int kind, int length, int entry,
			byte[] records, String segmentName) {
		byte[] name = segmentName.getBytes(StandardCharsets.US_ASCII);
		byte[] header;
		byte[] body = cat(records, bytes(0));
		if (version == 0) {
			header = new byte[0x24 + name.length];
			System.arraycopy(name, 0, header, 0x24, name.length);
		}
		else {
			header = new byte[0x2C + 10 + name.length];
			System.arraycopy(name, 0, header, 0x36, name.length);
			put(header, 0x22, number, 2);
			put(header, 0x24, entry, 4);
			put(header, 0x28, 0x2C, 2);
			put(header, 0x2A, header.length, 2);
		}
		put(header, 8, length, 4);
		put(header, 0x0D, name.length, 1);
		put(header, 0x0E, 4, 1);
		put(header, 0x0F, version, 1);
		put(header, 0x10, 0x10000, 4);
		put(header, version == 2 ? 0x14 : 0x0C, kind, version == 2 ? 2 : 1);
		int size = header.length + body.length;
		if (version < 2) {
			size = (size + 511) / 512 * 512;
		}
		put(header, 0, version < 2 ? size / 512 : size, 4);
		byte[] out = new byte[size];
		System.arraycopy(header, 0, out, 0, header.length);
		System.arraycopy(body, 0, out, header.length, body.length);
		return out;
	}

	private static void put(byte[] b, int at, long v, int n) {
		System.arraycopy(le(v, n), 0, b, at, n);
	}
}
