package retromachines.apple2;

import static java.nio.charset.StandardCharsets.US_ASCII;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;
import static retromachines.apple2.OmfBuilder.bytes;
import static retromachines.apple2.OmfBuilder.cat;
import static retromachines.apple2.OmfBuilder.lconst;
import static retromachines.apple2.OmfBuilder.le;
import static retromachines.apple2.OmfBuilder.segment;

import java.io.IOException;
import java.util.List;

import org.junit.Test;

/** The tables tool sets, accessories and drivers start with (bead grm-1.10.46). */
public class OmfTablesTest {

	private static final int BASE = 0x020000;

	/** A 4-byte RELOC: the field at {@code at} points to {@code target} of the same segment. */
	static byte[] pointer(int at, int target) {
		return cat(bytes(0xE2, 4, 0), le(at, 4), le(target, 4));
	}

	/** A file of one segment holding {@code image}, with {@code relocations}. */
	static byte[] file(byte[] image, byte[]... relocations) {
		return segment(2, 1, 0, image.length, 0, cat(lconst(image), cat(relocations)));
	}

	private static OmfTables.Table read(int type, byte[] file) throws IOException {
		OmfPlacement.Result result = OmfPlacement.place(OmfFile.parse(file));
		return OmfTables.read(type, result.segments().get(0), result, n -> null);
	}

	private static List<String> entries(OmfTables.Table table) {
		return table.entries()
				.stream()
				.map(e -> String.format("%s@%X", e.name(), e.address() - BASE))
				.toList();
	}

	/** Pointers at 4, 8, ... to the given targets. */
	private static byte[] pointers(int at, int... targets) {
		byte[] all = {};
		for (int i = 0; i < targets.length; i++) {
			all = cat(all, pointer(at + i * 4, targets[i]));
		}
		return all;
	}

	/** Ten functions: a shared stub, two spares into nowhere good, and two that are not there. */
	static byte[] toolSet() {
		byte[] image = new byte[0x60];
		image[0] = 11;
		image[4 * 9] = image[4 * 9 + 1] = image[4 * 9 + 2] = image[4 * 9 + 3] = (byte) 0xFF;
		image[0x30] = 0x6B;
		image[0x40] = 0x6B;
		return file(image, pointers(4, 0x2F, 0x3F, 0x2F, 0x2F, 0x2F, 0x2F, 0x41, 0x41),
			pointer(40, 0x5F));
	}

	@Test
	public void toolSetFunctionsAreOnePastTheirPointers() throws IOException {
		OmfTables.Table table = read(OmfTables.TYPE_TOOL_SET, toolSet());
		assertEquals(List.of("BootInit@30", "StartUp@40", "ShutDown@30", "Version@30", "Reset@30",
			"Status@30"), entries(table));
		assertEquals(11, table.fields().size());
		assertEquals("function $09 (none)", table.fields().get(9).comment());
		assertEquals(OmfTables.Kind.LONG, table.fields().get(10).kind());
	}

	@Test
	public void toolSetFunctionsTakeKnownNames() throws IOException {
		OmfPlacement.Result result = OmfPlacement.place(OmfFile.parse(toolSet()));
		OmfTables.Table table = OmfTables.read(OmfTables.TYPE_TOOL_SET, result.segments().get(0),
			result, n -> n == 2 ? "WindStartUp" : null);
		assertEquals("WindStartUp@40", entries(table).get(1));
		assertEquals("function $02 WindStartUp", table.fields().get(2).comment());
	}

	@Test
	public void deskAccessories() throws IOException {
		byte[] image = cat(new byte[0x10], le(60, 2), le(0xFFFF, 2), "  Clock\\H**".getBytes(US_ASCII),
			bytes(0), new byte[0x20]);
		OmfTables.Table table = read(OmfTables.TYPE_NEW_DESK_ACCESSORY,
			file(image, pointers(0, 0x20, 0x24, 0x28, 0x2C)));
		assertEquals(List.of("open@20", "close@24", "action@28", "init@2C"), entries(table));
		assertEquals(12, table.fields().get(6).size());

		image = cat(bytes(5), "Panel".getBytes(US_ASCII), new byte[0x20]);
		table = read(OmfTables.TYPE_CLASSIC_DESK_ACCESSORY, file(image, pointers(6, 0x10, 0x18)));
		assertEquals(List.of("startup@10", "shutdown@18"), entries(table));
	}

	@Test
	public void fileSystemTranslator() throws IOException {
		byte[] image = cat("FST ".getBytes(US_ASCII), new byte[0x20]);
		assertEquals(List.of("app_entry@10", "sys_entry@18"),
			entries(read(OmfTables.TYPE_FILE_SYSTEM, file(image, pointers(4, 0x10, 0x18)))));
	}

	@Test
	public void deviceBlocksAreFollowedToTheLast() throws IOException {
		byte[] image = new byte[0xA0];
		image[0] = 8;
		for (int at : new int[] { 8, 0x48 }) {
			image[at + 0x0E] = 2;
			image[at + 0x0F] = 'D';
			image[at + 0x10] = (byte) (at == 8 ? '1' : '2');
		}
		OmfTables.Table table = read(OmfTables.TYPE_DRIVER,
			file(image, pointers(8, 0x48, 0x90), pointer(0x4C, 0x90)));
		assertEquals(List.of("driver_entry@90"), entries(table));
		assertEquals(List.of("device D1", "device D2", "offset of the first device block"),
			table.fields().stream().map(OmfTables.Field::comment).toList());
	}

	@Test
	public void driversWithACallTable() throws IOException {
		// JMP (3,X); a 2-byte relocation on the operand.
		byte[] image = cat(bytes(0x7C), new byte[0x1F]);
		byte[] operand = cat(bytes(0xE2, 2, 0), le(1, 4), le(3, 4));
		assertEquals(List.of("driver_entry@0", "call_00@10", "call_01@14"),
			entries(read(OmfTables.TYPE_DRIVER, file(image, operand, pointers(3, 0x10, 0x14)))));
		// The lowest pointer names the table's last byte, so all are less one.
		assertEquals(List.of("call_00@8", "call_01@C"),
			entries(read(OmfTables.TYPE_DRIVER, file(new byte[0x10], pointers(0, 7, 0x0B)))));
		// This one does not, so it is exact.
		assertEquals(List.of("call_00@C"),
			entries(read(OmfTables.TYPE_DRIVER, file(new byte[0x10], pointers(0, 0x0C)))));
	}

	@Test
	public void entryJumps() throws IOException {
		byte[] operand5 = cat(bytes(0xE2, 2, 0), le(5, 4), le(8, 4));
		assertEquals(List.of("driver_entry@4"), entries(read(OmfTables.TYPE_DRIVER,
			file(bytes(0, 0, 0x1B, 0, 0x4C, 0, 0, 0, 0x6B), operand5))));
		byte[] operand3 = cat(bytes(0xE2, 2, 0), le(3, 4), le(8, 4));
		byte[] operand6 = cat(bytes(0xE2, 2, 0), le(6, 4), le(8, 4));
		assertEquals(List.of("call_0@2", "call_1@5"), entries(read(OmfTables.TYPE_LIBRARY,
			file(bytes('C', '2', 0x4C, 0, 0, 0x4C, 0, 0, 0x6B), operand3, operand6))));
	}

	/** Bytes that look right but carry no relocation name no routine. */
	@Test
	public void withoutRelocationsThereIsNoTable() throws IOException {
		byte[] tools = new byte[0x40];
		tools[0] = 8;
		for (int type = 0xB4; type <= 0xBD; type++) {
			for (byte[] image : List.of(tools, new byte[1], cat("FST ".getBytes(US_ASCII), new byte[40]),
				bytes(0x7C, 3, 0, 0, 0, 0, 0))) {
				OmfTables.Table table = read(type, file(image));
				assertTrue(Integer.toHexString(type), table.entries().isEmpty());
				assertTrue(Integer.toHexString(type), table.fields().isEmpty());
			}
		}
	}
}
