package retromachines.apple2;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertThrows;
import static retromachines.apple2.OmfBuilder.bytes;
import static retromachines.apple2.OmfBuilder.cat;
import static retromachines.apple2.OmfBuilder.le;
import static retromachines.apple2.OmfBuilder.lconst;
import static retromachines.apple2.OmfBuilder.segment;

import java.io.IOException;
import java.util.Arrays;
import java.util.List;

import org.junit.Test;

/** The OMF parser and placement on synthetic files (bead grm-1.10.14). */
public class OmfFileTest {

	/** JSL seg2+1, then a 2-byte pointer to offset 0 of this segment, by every record form. */
	private static byte[] twoSegments(int version, byte[] relocation) {
		byte[] code = bytes(0x22, 0x01, 0x00, 0x00, 0x60, 0x00);
		return cat(segment(version, 1, 0, code.length, 0, cat(lconst(code), relocation)),
			segment(version, 2, 0, 2, 0, lconst(bytes(0xEA, 0x6B))));
	}

	/** INTERSEG: 3 bytes at offset 1 get segment 2 offset 1. */
	private static final byte[] INTERSEG =
		cat(bytes(0xE3, 3, 0), le(1, 4), le(1, 2), le(2, 2), le(1, 4));

	@Test
	public void headerVersionsPlaceAndRelocateAcrossSegments() throws IOException {
		for (int version = 0; version <= 2; version++) {
			OmfFile file = OmfFile.parse(twoSegments(version, INTERSEG));
			assertEquals("version " + version, 2, file.segments().size());
			OmfPlacement.Result result = OmfPlacement.place(file);
			assertEquals(0x020000, result.segments().get(0).address());
			assertEquals(0x030000, result.segments().get(1).address());
			assertArrayEquals(bytes(0x22, 0x01, 0x00, 0x03, 0x60, 0x00),
				result.segments().get(0).image());
			assertEquals(0x030001, result.fixups().get(0).target());
		}
	}

	@Test
	public void compactRecordsMatchTheLongForms() throws IOException {
		// cINTERSEG: size 3, shift 0, offset 1, segment 2, target 1.
		byte[] compact = cat(bytes(0xF6, 3, 0), le(1, 2), bytes(2), le(1, 2));
		// SUPER INTERSEG1 (type 2): one patch at page offset 1; the image holds target and segment.
		byte[] code = bytes(0x22, 0x01, 0x00, 0x02, 0x60, 0x00);
		byte[] viaSuper = cat(segment(2, 1, 0, 6, 0,
			cat(lconst(code), bytes(0xF7), le(3, 4), bytes(2, 0, 1))),
			segment(2, 2, 0, 2, 0, lconst(bytes(0xEA, 0x6B))));
		for (byte[] file : List.of(twoSegments(2, compact), viaSuper)) {
			assertArrayEquals(bytes(0x22, 0x01, 0x00, 0x03, 0x60, 0x00),
				OmfPlacement.place(OmfFile.parse(file)).segments().get(0).image());
		}
	}

	@Test
	public void relocShiftsAndSuperSubtypes() throws IOException {
		// RELOC: 1 byte at 0, shift -16 (the bank); cRELOC: 2 bytes at 1 of offset 5;
		// SUPER RELOC2 at 3, after skipping no page.
		byte[] records = cat(lconst(bytes(0, 0, 0, 4, 0, 0)),
			bytes(0xE2, 1, 0xF0), le(0, 4), le(0, 4),
			bytes(0xF5, 2, 0), le(1, 2), le(5, 2),
			bytes(0xF7), le(3, 4), bytes(0, 0, 3));
		OmfPlacement.Result result =
			OmfPlacement.place(OmfFile.parse(segment(2, 1, 0, 8, 0, records)));
		assertArrayEquals(bytes(0x02, 0x05, 0x00, 0x04, 0x00, 0, 0, 0),
			result.segments().get(0).image());
		// SUPER INTERSEG13 (type 14): 2 bytes, segment 1. INTERSEG25 (type 26): its bank.
		byte[] more = cat(lconst(bytes(3, 0, 3, 0)),
			bytes(0xF7), le(3, 4), bytes(14, 0, 0),
			bytes(0xF7), le(3, 4), bytes(26, 0, 2));
		assertArrayEquals(bytes(0x03, 0x00, 0x02, 0x00),
			OmfPlacement.place(OmfFile.parse(segment(2, 1, 0, 4, 0, more))).segments().get(0)
					.image());
	}

	@Test
	public void superPageSkipReachesLaterPages() throws IOException {
		byte[] records = cat(bytes(0xF1), le(0x300, 4),
			bytes(0xF7), le(4, 4), bytes(0, 0x82, 0, 0x10));
		OmfFile file = OmfFile.parse(segment(2, 1, 0, 0x300, 0, records));
		assertEquals(0x210, file.segments().get(0).relocs().get(0).offset());
	}

	@Test
	public void jumpTableEntryLeadsToTheDynamicSegment() throws IOException {
		// One entry: user ID 0, load file 1, segment 2, offset 1, JSL at entry+10.
		byte[] entry = cat(le(0, 2), le(1, 2), le(2, 2), le(1, 4), bytes(0x22, 0, 0, 0));
		OmfPlacement.Result result = OmfPlacement.place(OmfFile.parse(cat(
			segment(2, 1, 0x02, entry.length, 0, lconst(entry)),
			segment(2, 2, 0x8000, 2, 0, lconst(bytes(0xEA, 0x6B))))));
		long table = result.segments().get(0).address();
		assertEquals(result.segments().get(1).address() + 1,
			OmfPlacement.throughJumpTable(result, table + 10));
		assertEquals(-1, OmfPlacement.throughJumpTable(result, table + 11));
	}

	/** What files of real IIgs disks do and the first version of the parser refused (grm-1.10.14). */
	@Test
	public void realFilesUseFlagBitsNegativeOffsetsAndShortCounts() throws IOException {
		// RELOC, 4 bytes at 0, offset $80000002 (a flagged pointer); 4 bytes at 4, offset -1.
		byte[] records = cat(lconst(new byte[8]), bytes(0xE2, 4, 0), le(0, 4), le(0x80000002L, 4),
			bytes(0xE2, 4, 0), le(4, 4), le(0xFFFFFFFFL, 4));
		byte[] segment = segment(2, 1, 0, 8, 0, records);
		assertArrayEquals(bytes(0x02, 0x00, 0x02, 0x80, 0xFF, 0xFF, 0x01, 0x00),
			OmfPlacement.place(OmfFile.parse(segment)).segments().get(0).image());
		// The header counts 5 bytes too few; the records still end at END, and so does the segment.
		segment[0] = (byte) (segment[0] - 5);
		OmfFile file = OmfFile.parse(cat(segment, segment(2, 2, 0, 1, 0, lconst(bytes(0x6B)))));
		assertEquals(2, file.segments().size());
		assertEquals(2, file.segments().get(0).relocs().size());
	}

	@Test
	public void expressLoadTablesAreNotPlaced() throws IOException {
		byte[] express = segment(2, 1, 0x8001, 4, 0, lconst(new byte[4]), "~ExpressLoad");
		byte[] main = segment(2, 2, 0, 1, 0, lconst(bytes(0x6B)));
		OmfPlacement.Result result = OmfPlacement.place(OmfFile.parse(cat(express, main)));
		assertEquals(1, result.segments().size());
		assertEquals(0x020000, result.segments().get(0).address());
	}

	@Test
	public void badInputIsAnIoException() {
		for (byte[] records : List.of(
			bytes(0xEB),
			cat(bytes(0xF2), le(0x7FFFFFFF, 4)),
			cat(bytes(0xF1), le(100, 4)),
			cat(bytes(0xF5, 2, 0), le(3, 2), le(0, 2)),
			cat(bytes(0xF7), le(3, 4), bytes(38, 0, 0)),
			cat(bytes(0xF7), le(2, 4), bytes(0, 5)))) {
			assertThrows(IOException.class,
				() -> OmfFile.parse(segment(2, 1, 0, 4, 0, records)));
		}
		byte[] whole = segment(2, 1, 0, 4, 0, lconst(bytes(1, 2, 3, 4)));
		for (int n = 0; n < whole.length; n++) {
			byte[] cut = Arrays.copyOf(whole, n);
			assertThrows(IOException.class, () -> OmfFile.parse(cut));
		}
	}
}
