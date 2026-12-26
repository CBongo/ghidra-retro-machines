package retromachines.apple2;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/**
 * Where an OMF load file's segments go and what the System Loader would patch (grm-1.10.14). The
 * simple rule: one segment per 64K bank from bank {@value #FIRST_BANK} up. ORG is honoured when
 * non-zero; a segment longer than a bank takes consecutive banks. A bank start satisfies every
 * ALIGN and BANKSIZE an OMF load file may ask for (both at most $10000).
 */
final class OmfPlacement {

	static final int FIRST_BANK = 0x02;
	/** The segment Apple's Express tool adds: tables for the System Loader, not program bytes. */
	private static final String EXPRESS_LOAD = "~ExpressLoad";
	/** The machine descriptor declares fast RAM in banks $00-$0F only. */
	private static final int END_BANK = 0x10;

	/** A segment at a 24-bit address, with its image already patched. */
	@SuppressWarnings("ArrayRecordComponent") // a mutable image, patched in place
	record Placed(OmfFile.Segment segment, long address, byte[] image) {
	}

	/** One patch that was applied: where, and the unshifted address it refers to. */
	record Fixup(Placed source, int offset, int size, int shift, long target) {
	}

	record Result(List<Placed> segments, List<Fixup> fixups, List<String> notes) {
	}

	private OmfPlacement() {
	}

	static Result place(OmfFile file) throws IOException {
		List<String> notes = new ArrayList<>();
		boolean[] used = new boolean[END_BANK];
		Map<Integer, Placed> byNumber = new TreeMap<>();
		List<Placed> placed = new ArrayList<>();
		// ORG segments first so that relocatable ones go around them.
		for (boolean absolute : new boolean[] { true, false }) {
			for (OmfFile.Segment s : file.segments()) {
				if ((s.org() != 0) != absolute || s.image().length == 0) {
					continue;
				}
				if (s.name().equals(EXPRESS_LOAD) || s.type() == OmfFile.TYPE_DP_STACK || s.type() == OmfFile.TYPE_PATHNAME ||
					s.type() == OmfFile.TYPE_LIBRARY) {
					notes.add("segment " + s.number() + " (" + s.name() + ", type $" +
						Integer.toHexString(s.type()) + ") is not placed");
					continue;
				}
				long length = s.image().length;
				long address;
				if (absolute) {
					address = s.org();
				}
				else {
					int banks = (int) ((length + 0xFFFF) >> 16);
					int bank = FIRST_BANK;
					while (bank + banks <= END_BANK && !free(used, bank, banks)) {
						bank++;
					}
					address = (long) bank << 16;
				}
				int first = (int) (address >> 16);
				long last = (address + length - 1) >> 16;
				if (last >= END_BANK) {
					throw new IOException("OMF: no room for segment " + s.number() + " below bank $10");
				}
				for (Placed p : placed) {
					if (address < p.address() + p.image().length && p.address() < address + length) {
						throw new IOException("OMF: segments " + p.segment().number() + " and " +
							s.number() + " overlap");
					}
				}
				for (int b = first; b <= last; b++) {
					used[b] = true;
				}
				Placed p = new Placed(s, address, s.image().clone());
				placed.add(p);
				byNumber.put(s.number(), p);
			}
		}
		placed.sort((a, b) -> Integer.compare(a.segment().number(), b.segment().number()));
		List<Fixup> fixups = new ArrayList<>();
		for (Placed p : placed) {
			for (OmfFile.Reloc r : p.segment().relocs()) {
				Placed target = byNumber.get(r.targetSegment());
				if (r.fileNumber() != 1 || target == null) {
					notes.add(String.format("segment %d offset $%04X: unresolved reference to file " +
						"%d segment %d", p.segment().number(), r.offset(), r.fileNumber(),
						r.targetSegment()));
					continue;
				}
				long address = (target.address() + r.targetOffset()) & 0xFFFFFFFFL;
				long value = r.shift() >= 0 ? address << r.shift() : address >> -r.shift();
				for (int i = 0; i < r.size(); i++) {
					p.image()[r.offset() + i] = (byte) (value >> (8 * i));
				}
				fixups.add(new Fixup(p, r.offset(), r.size(), r.shift(), address));
			}
		}
		return new Result(List.copyOf(placed), fixups, notes);
	}

	private static boolean free(boolean[] used, int bank, int count) {
		for (int b = bank; b < bank + count; b++) {
			if (used[b]) {
				return false;
			}
		}
		return true;
	}

	/**
	 * The real target of a reference into a jump-table segment: when {@code target} is the JSL of
	 * an entry (user ID 0, load file 1, a dynamic segment's number, offset, JSL), that dynamic
	 * segment's placed address plus offset, else -1.
	 */
	static long throughJumpTable(Result result, long target) {
		for (Placed table : result.segments()) {
			long at = target - table.address();
			if (table.segment().type() != OmfFile.TYPE_JUMP_TABLE || at < 10 ||
				at >= table.image().length) {
				continue;
			}
			byte[] b = table.image();
			int jsl = (int) at;
			if ((b[jsl] & 0xFF) != 0x22 || OmfFile.le(b, jsl - 10, 2) != 0 ||
				OmfFile.le(b, jsl - 8, 2) != 1) {
				return -1;
			}
			long number = OmfFile.le(b, jsl - 6, 2);
			long offset = OmfFile.le(b, jsl - 4, 4);
			for (Placed p : result.segments()) {
				if (p.segment().number() == number && p.segment().dynamic() &&
					offset < p.image().length) {
					return p.address() + offset;
				}
			}
		}
		return -1;
	}
}
