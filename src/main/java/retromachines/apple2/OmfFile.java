package retromachines.apple2;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/**
 * Parser for Apple IIgs OMF load files (bead grm-1.10.14), header versions 0, 1 and 2. Facts only,
 * from: the Apple IIgs GS/OS Reference appendix on the Object Module Format; the CiderPress2 OMF
 * notes (https://ciderpress2.com/formatdoc/OMF-notes.html, header layouts and segment types);
 * 6502bench's OMF reader (OmfSegment.cs and OmfReloc.cs, read for the facts: header offsets, KIND
 * attribute bits, every relocation record's fields, SUPER types and patch lists). Checked on 136
 * load files of real IIgs disks, whose jump tables also confirm the entry layout
 * {@link OmfPlacement#throughJumpTable} reads. The input is untrusted: every read is
 * bounds checked and every fault is an {@link IOException}.
 */
public final class OmfFile {

	/** Segment types (low five bits of KIND). */
	static final int TYPE_CODE = 0x00;
	static final int TYPE_DATA = 0x01;
	static final int TYPE_JUMP_TABLE = 0x02;
	static final int TYPE_PATHNAME = 0x04;
	static final int TYPE_LIBRARY = 0x08;
	static final int TYPE_INIT = 0x10;
	static final int TYPE_ABSOLUTE_BANK = 0x11;
	static final int TYPE_DP_STACK = 0x12;

	private static final int MAX_SEGMENTS = 255;
	private static final int MAX_MEMORY = 0x1000000;
	private static final int MAX_RELOCS = 0x40000;

	/**
	 * One patch: {@code size} bytes at {@code offset} of the owning segment receive
	 * (address of segment {@code targetSegment} + {@code targetOffset}) shifted by {@code shift}
	 * (positive is left, negative is right). The offset is any 32-bit value: real files use negative
	 * ones, and ones with flag bits in the top byte of a 4-byte pointer.
	 */
	record Reloc(int size, int shift, int offset, int fileNumber, int targetSegment,
			int targetOffset) {
	}

	/** One segment with its memory image (LENGTH bytes, unrelocated) and patches. */
	@SuppressWarnings("ArrayRecordComponent") // parsed once, never compared
	record Segment(int version, int number, int type, boolean dynamic, int banksize, long org,
			int align, int entry, int bank, String loadName, String name, byte[] image,
			List<Reloc> relocs) {
	}

	private final List<Segment> segments;

	private OmfFile(List<Segment> segments) {
		this.segments = List.copyOf(segments);
	}

	List<Segment> segments() {
		return segments;
	}

	Segment segment(int number) {
		for (Segment s : segments) {
			if (s.number() == number) {
				return s;
			}
		}
		return null;
	}

	/** Cheap recognition: the first header looks like OMF version 0, 1 or 2. */
	static boolean looksLikeOmf(byte[] head, long fileLength) {
		if (head.length < 0x2C || (head[0x0E] & 0xFF) != 4) {
			return false;
		}
		int version = head[0x0F] & 0xFF;
		if (version > 2 || head[version == 0 ? 0x1C : 0x20] != 0) {
			return false;
		}
		long count = le(head, 0, 4);
		long length = le(head, 8, 4);
		long banksize = le(head, 0x10, 4);
		return count > 0 && count <= Math.max(fileLength, 1) && length <= MAX_MEMORY &&
			banksize <= 0x10000;
	}

	/** Parses every segment of a load file. */
	static OmfFile parse(byte[] file) throws IOException {
		List<Segment> segments = new ArrayList<>();
		int at = 0;
		long total = 0;
		while (at < file.length) {
			// trailing zero padding after the last segment
			if (!segments.isEmpty() && allZero(file, at)) {
				break;
			}
			if (segments.size() >= MAX_SEGMENTS) {
				throw new IOException("OMF: more than " + MAX_SEGMENTS + " segments");
			}
			if (file.length - at < 0x25) {
				throw new IOException("OMF: truncated segment header at offset " + at);
			}
			int version = file[at + 0x0F] & 0xFF;
			long count = le(file, at, 4);
			if (version > 2) {
				throw new IOException("OMF: unsupported header version " + version);
			}
			// Versions 0 and 1 count 512-byte blocks in a load file (only a version 1 library, which
			// is no load file, counts bytes); version 2 counts bytes.
			long size = version == 2 ? count : count * 512;
			Parsed parsed = segment(file, at, size, version, segments.size() + 1);
			total += parsed.segment.image().length;
			if (total > MAX_MEMORY) {
				throw new IOException("OMF: segments exceed 16MB of memory");
			}
			segments.add(parsed.segment);
			at = Math.max((int) Math.min(at + size, file.length), parsed.end);
		}
		if (segments.isEmpty()) {
			throw new IOException("OMF: no segments");
		}
		for (int i = 0; i < segments.size(); i++) {
			for (int j = i + 1; j < segments.size(); j++) {
				if (segments.get(i).number() == segments.get(j).number()) {
					throw new IOException(
						"OMF: duplicate segment number " + segments.get(i).number());
				}
			}
		}
		return new OmfFile(segments);
	}

	/** A segment and the offset just past its END record. */
	private record Parsed(Segment segment, int end) {
	}

	/** A bounds-checked cursor over one segment's bytes. */
	private static final class Cursor {
		private final byte[] data;
		private final int end;
		int at;

		Cursor(byte[] data, int at, int end) {
			this.data = data;
			this.at = at;
			this.end = end;
		}

		long le(int n) throws IOException {
			need(n);
			long v = OmfFile.le(data, at, n);
			at += n;
			return v;
		}

		int u8() throws IOException {
			return (int) le(1);
		}

		int u16() throws IOException {
			return (int) le(2);
		}

		void need(long n) throws IOException {
			if (n < 0 || n > end - at) {
				throw new IOException("OMF: record runs past the segment at offset " + at);
			}
		}
	}

	private static Parsed segment(byte[] file, int start, long size, int version, int ordinal)
			throws IOException {
		if (size < 0x25) {
			throw new IOException("OMF: bad segment size " + size);
		}
		// Block-counted segments may be unpadded at end of file.
		int end = (int) Math.min(start + size, file.length);
		if (version == 2 && start + size > file.length) {
			throw new IOException("OMF: segment runs past the end of the file");
		}
		Cursor c = new Cursor(file, start, end);
		c.need(0x25);
		long resspc = OmfFile.le(file, start + 4, 4);
		long length = OmfFile.le(file, start + 8, 4);
		int labLen = file[start + 0x0D] & 0xFF;
		int numLen = file[start + 0x0E] & 0xFF;
		long banksize = OmfFile.le(file, start + 0x10, 4);
		if (numLen != 4 || file[start + (version == 0 ? 0x1C : 0x20)] != 0) {
			throw new IOException("OMF: unsupported NUMLEN/NUMSEX");
		}
		if (length > MAX_MEMORY || resspc > length || banksize > 0x10000) {
			throw new IOException("OMF: implausible LENGTH/RESSPC/BANKSIZE");
		}
		int type;
		boolean dynamic;
		if (version == 2) {
			int kind = (int) OmfFile.le(file, start + 0x14, 2);
			type = kind & 0x1F;
			dynamic = (kind & 0x8000) != 0;
		}
		else {
			int kind = file[start + 0x0C] & 0xFF;
			type = kind & 0x1F;
			dynamic = (kind & 0x80) != 0;
		}
		long org;
		long align;
		int number = ordinal;
		long entry = 0;
		int bank = 0;
		String loadName = "";
		String name;
		int dispData;
		if (version == 0) {
			org = OmfFile.le(file, start + 0x14, 4);
			align = OmfFile.le(file, start + 0x18, 4);
			c.at = start + 0x24;
			name = label(c, labLen);
			dispData = c.at - start;
		}
		else {
			c.need(0x2C);
			org = OmfFile.le(file, start + 0x18, 4);
			align = OmfFile.le(file, start + 0x1C, 4);
			bank = version == 1 ? file[start + 0x21] & 0xFF : 0;
			number = (int) OmfFile.le(file, start + 0x22, 2);
			entry = OmfFile.le(file, start + 0x24, 4);
			int dispName = (int) OmfFile.le(file, start + 0x28, 2);
			dispData = (int) OmfFile.le(file, start + 0x2A, 2);
			if (dispName < 0x2C || start + (long) dispName + 10 > end) {
				throw new IOException("OMF: bad DISPNAME");
			}
			loadName = new String(file, start + dispName, 10, StandardCharsets.US_ASCII).trim();
			c.at = start + dispName + 10;
			name = label(c, labLen);
		}
		if (dispData < 0x24 || start + (long) dispData > end) {
			throw new IOException("OMF: bad DISPDATA");
		}
		if (align > 0x10000 || org >= MAX_MEMORY || entry > length) {
			throw new IOException("OMF: implausible ALIGN/ORG/ENTRY");
		}
		byte[] image = new byte[(int) length];
		List<Reloc> relocs = new ArrayList<>();
		c.at = start + dispData;
		// The records end at END, whatever the header's count says: ATROM of System 3.2 counts 5 too few.
		Cursor records = new Cursor(file, c.at, file.length);
		body(records, image, relocs, number);
		return new Parsed(new Segment(version, number, type, dynamic, (int) banksize, org,
			(int) align, (int) entry, bank, loadName, name, image, List.copyOf(relocs)), records.at);
	}

	private static String label(Cursor c, int labLen) throws IOException {
		int n = labLen != 0 ? labLen : c.u8();
		c.need(n);
		String s = new String(c.data, c.at, n, StandardCharsets.US_ASCII).trim();
		c.at += n;
		return s;
	}

	private static void body(Cursor c, byte[] image, List<Reloc> relocs, int self)
			throws IOException {
		int pc = 0;
		while (true) {
			int op = c.u8();
			if (op == 0x00) {
				return;
			}
			if (op <= 0xDF) {
				pc = copy(c, image, pc, op);
				continue;
			}
			switch (op) {
				case 0xF2 -> pc = copy(c, image, pc, c.le(4));
				case 0xF1 -> {
					long n = c.le(4);
					if (n > image.length - pc) {
						throw new IOException("OMF: DS runs past LENGTH");
					}
					pc += (int) n;
				}
				case 0xE2, 0xF5 -> {
					int w = op == 0xE2 ? 4 : 2;
					int size = c.u8();
					int shift = (byte) c.u8();
					long off = c.le(w);
					long value = c.le(w);
					add(relocs, image, size, shift, off, 1, self, value);
				}
				case 0xE3 -> {
					int size = c.u8();
					int shift = (byte) c.u8();
					long off = c.le(4);
					int fileNumber = c.u16();
					int segment = c.u16();
					long value = c.le(4);
					add(relocs, image, size, shift, off, fileNumber, segment, value);
				}
				case 0xF6 -> {
					int size = c.u8();
					int shift = (byte) c.u8();
					long off = c.le(2);
					int segment = c.u8();
					long value = c.le(2);
					add(relocs, image, size, shift, off, 1, segment, value);
				}
				case 0xF7 -> superRecord(c, image, relocs, self);
				default -> throw new IOException(String.format(
					"OMF: record $%02X is not supported in a load file (offset %d)", op, c.at - 1));
			}
		}
	}

	private static int copy(Cursor c, byte[] image, int pc, long n) throws IOException {
		c.need(n);
		if (n > image.length - pc) {
			throw new IOException("OMF: constant data runs past LENGTH");
		}
		System.arraycopy(c.data, c.at, image, pc, (int) n);
		c.at += (int) n;
		return pc + (int) n;
	}

	private static void add(List<Reloc> relocs, byte[] image, int size, int shift, long offset,
			int fileNumber, int segment, long value) throws IOException {
		if (size < 1 || size > 4 || shift < -31 || shift > 31) {
			throw new IOException("OMF: bad relocation size " + size + " or shift " + shift);
		}
		if (offset < 0 || offset > image.length - size) {
			throw new IOException("OMF: relocation offset " + offset + " is outside the segment");
		}
		if (relocs.size() >= MAX_RELOCS) {
			throw new IOException("OMF: too many relocations");
		}
		relocs.add(new Reloc(size, shift, (int) offset, fileNumber, segment, (int) value));
	}

	/**
	 * SUPER: a 4-byte length, a type byte, then a patch list. A count byte with bit 7 set skips
	 * that many 256-byte pages; otherwise count+1 page offsets follow and the page advances. The
	 * value being relocated is read from the constant data already loaded at the patch.
	 */
	private static void superRecord(Cursor c, byte[] image, List<Reloc> relocs, int self)
			throws IOException {
		long length = c.le(4);
		c.need(length);
		if (length < 1) {
			throw new IOException("OMF: empty SUPER record");
		}
		int end = c.at + (int) length;
		int type = c.u8();
		if (type > 37) {
			throw new IOException("OMF: unknown SUPER type " + type);
		}
		long page = 0;
		while (c.at < end) {
			int count = c.u8();
			if ((count & 0x80) != 0) {
				page += count & 0x7F;
				continue;
			}
			for (int i = 0; i <= count; i++) {
				if (c.at >= end) {
					throw new IOException("OMF: SUPER patch list is truncated");
				}
				superPatch(image, relocs, type, page * 256 + c.u8(), self);
			}
			page++;
		}
	}

	private static void superPatch(byte[] image, List<Reloc> relocs, int type, long at, int self)
			throws IOException {
		// type 0 RELOC2, 1 RELOC3, 2.. INTERSEG1..INTERSEG36
		int n = type - 1;
		int size = type == 0 || n > 12 ? 2 : 3;
		if (at > image.length - size) {
			throw new IOException("OMF: SUPER patch at " + at + " is outside the segment");
		}
		int p = (int) at;
		long low = le(image, p, 2);
		int fileNumber = 1;
		int segment = self;
		int shift = 0;
		if (type >= 2) {
			if (n <= 12) {
				segment = image[p + 2] & 0xFF;
				fileNumber = n == 1 ? 1 : n;
			}
			else if (n <= 24) {
				segment = n - 12;
			}
			else {
				segment = n - 24;
				shift = -16;
			}
		}
		add(relocs, image, size, shift, at, fileNumber, segment, low);
	}

	private static boolean allZero(byte[] b, int from) {
		for (int i = from; i < b.length; i++) {
			if (b[i] != 0) {
				return false;
			}
		}
		return true;
	}

	static long le(byte[] b, int at, int n) {
		long v = 0;
		for (int i = n - 1; i >= 0; i--) {
			v = v << 8 | (b[at + i] & 0xFF);
		}
		return v;
	}
}
