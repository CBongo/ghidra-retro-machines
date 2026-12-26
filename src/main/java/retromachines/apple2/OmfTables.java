package retromachines.apple2;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.IntFunction;

/**
 * The tables that Apple IIgs tool sets, desk accessories, drivers and file system translators start
 * with, and the routines they name (grm-1.10.46). A pointer counts only when the file relocates
 * that field and it lands inside a placed segment, so a file laid out some other way yields
 * nothing instead of a wrong routine.
 * <p>
 * Checked on the files of four system disks and two games. The classic desk accessory layout is
 * the one exception: no such file was at hand.
 */
final class OmfTables {

	static final int TYPE_LIBRARY = 0xB4;
	static final int TYPE_NEW_DESK_ACCESSORY = 0xB8;
	static final int TYPE_CLASSIC_DESK_ACCESSORY = 0xB9;
	static final int TYPE_TOOL_SET = 0xBA;
	static final int TYPE_DRIVER = 0xBB;
	static final int TYPE_FILE_SYSTEM = 0xBD;

	/** Bytes of a driver's device information block that every device has. */
	static final int DIB_SIZE = 0x36;
	private static final int DIB_NAME = 0x0E;
	private static final int DIB_NAME_MAX = 31;

	private static final int JMP = 0x4C;
	private static final int JMP_INDEXED = 0x7C;
	/** Every tool set's first functions; 7 and 8 are spare. */
	private static final String[] STANDARD_CALLS =
		{ "BootInit", "StartUp", "ShutDown", "Version", "Reset", "Status" };

	/** What a field of a table holds. */
	enum Kind {
		/** A 4-byte pointer to a routine or another table. */
		POINTER,
		/** A 4-byte pointer to the byte before a routine, as the tool dispatcher wants it. */
		POINTER_LESS_ONE,
		WORD, LONG,
		/** Text of {@code size} bytes. */
		TEXT,
		/** Text after a length byte; {@code size} counts both. */
		PASCAL_TEXT,
		/** A device information block. */
		DIB
	}

	/** A field at {@code offset} of the segment, with a comment or null. */
	record Field(int offset, int size, Kind kind, String comment) {
	}

	/** A routine at a 24-bit address. */
	record Entry(long address, String name) {
	}

	/** What the start of a file holds; both lists are empty when it is not a known table. */
	record Table(String what, List<Field> fields, List<Entry> entries) {
	}

	private final OmfPlacement.Placed segment;
	private final OmfPlacement.Result result;
	private final Map<Integer, OmfPlacement.Fixup> fixups = new HashMap<>();
	private final List<Field> fields = new ArrayList<>();
	private final List<Entry> entries = new ArrayList<>();
	private String what = "";
	private IntFunction<String> functionName = n -> null;

	private OmfTables(OmfPlacement.Placed segment, OmfPlacement.Result result) {
		this.segment = segment;
		this.result = result;
		for (OmfPlacement.Fixup f : result.fixups()) {
			if (f.source().segment().number() == segment.segment().number() &&
				f.shift() == 0) {
				fixups.put(f.offset(), f);
			}
		}
	}

	/**
	 * Reads the table at the start of {@code segment}, for a file of ProDOS type {@code type}.
	 * {@code functionName} names a tool set's function by number, or gives null.
	 */
	static Table read(int type, OmfPlacement.Placed segment, OmfPlacement.Result result,
			IntFunction<String> functionName) {
		OmfTables t = new OmfTables(segment, result);
		t.functionName = functionName;
		boolean known = switch (type) {
			case TYPE_LIBRARY -> t.controlPanel();
			case TYPE_NEW_DESK_ACCESSORY -> t.newDeskAccessory();
			case TYPE_CLASSIC_DESK_ACCESSORY -> t.classicDeskAccessory();
			case TYPE_TOOL_SET -> t.toolSet();
			case TYPE_DRIVER -> t.deviceDriver() || t.clear() || t.jumpTableDriver() || t.clear() ||
				t.pointerDriver() || t.clear() || t.mediaDriver();
			case TYPE_FILE_SYSTEM -> t.fileSystem();
			default -> false;
		};
		return known ? new Table(t.what, List.copyOf(t.fields), List.copyOf(t.entries))
				: new Table("", List.of(), List.of());
	}

	/** Forgets what a failed guess found; false, so that the next guess is tried. */
	private boolean clear() {
		fields.clear();
		entries.clear();
		return false;
	}

	/**
	 * A count that includes itself, then a pointer to each function, less one. A function that is
	 * not there is 0, -1 or the end of the segment. The spare functions 7 and 8 are typed but not
	 * marked: in some tool sets they lead into the middle of another routine.
	 */
	private boolean toolSet() {
		long count = value(0, 4);
		if (count < 2 || count > 0x100 || count * 4 > segment.image().length) {
			return false;
		}
		for (int n = 1; n <= STANDARD_CALLS.length && n < count; n++) {
			if (target(n * 4, 1) < 0) {
				return false;
			}
		}
		what = "tool set function table";
		fields.add(new Field(0, 4, Kind.LONG, "number of functions plus one"));
		Set<Long> named = new HashSet<>();
		for (int n = 1; n < count; n++) {
			boolean standard = n <= STANDARD_CALLS.length;
			String known = functionName.apply(n);
			String name = known != null ? known : standard ? STANDARD_CALLS[n - 1]
					: String.format("func_%02X", n);
			boolean spare = n == 7 || n == 8;
			long address = target(n * 4, 1);
			String note = standard || known != null ? " " + name
					: spare ? " (spare)" : address < 0 ? " (none)" : "";
			fields.add(new Field(n * 4, 4, address < 0 ? Kind.LONG : Kind.POINTER_LESS_ONE,
				String.format("function $%02X%s", n, note)));
			if (address < 0 || spare) {
				continue;
			}
			// Unused functions share one stub: one name for it is enough.
			if (named.add(address) || standard) {
				entries.add(new Entry(address, name));
			}
		}
		return true;
	}

	/** Open, close, action and init pointers, period, event mask, menu line. */
	private boolean newDeskAccessory() {
		String[] names = { "open", "close", "action", "init" };
		int text = 0x14;
		int end = text;
		while (end < segment.image().length && segment.image()[end] != 0 &&
			segment.image()[end] != '\r') {
			end++;
		}
		if (end >= segment.image().length || !pointers(0, names)) {
			return false;
		}
		what = "new desk accessory header";
		fields.add(new Field(0x10, 2, Kind.WORD, "period, in 60ths of a second"));
		fields.add(new Field(0x12, 2, Kind.WORD, "event mask"));
		fields.add(new Field(text, end + 1 - text, Kind.TEXT, "menu line"));
		return true;
	}

	/** Name after a length byte, startup and shutdown pointers. */
	private boolean classicDeskAccessory() {
		int size = (int) value(0, 1) + 1;
		if (!pointers(size, "startup", "shutdown")) {
			return false;
		}
		what = "classic desk accessory header";
		fields.add(0, new Field(0, size, Kind.PASCAL_TEXT, "menu name"));
		return true;
	}

	/** "FST ", then the application and system call entries. */
	private boolean fileSystem() {
		if (value(0, 4) != 0x20545346 || !pointers(4, "app_entry", "sys_entry")) {
			return false;
		}
		what = "file system translator header";
		fields.add(0, new Field(0, 4, Kind.TEXT, "signature"));
		return true;
	}

	/** The offset of the first of a chain of device information blocks. */
	private boolean deviceDriver() {
		int at = (int) value(0, 2);
		Set<Integer> seen = new HashSet<>();
		Set<Long> named = new HashSet<>();
		while (at >= 0 && seen.add(at)) {
			String name = dibName(at);
			long entry = target(at + 4, 0);
			if (name == null || entry < 0) {
				return false;
			}
			fields.add(new Field(at, DIB_SIZE, Kind.DIB, "device " + name));
			if (named.add(entry)) {
				entries.add(new Entry(entry, named.size() == 1 ? "driver_entry"
						: "driver_entry_" + named.size()));
			}
			long next = fixups.containsKey(at) ? target(at, 0) : 0;
			if (next < 0 || (next != 0 && next < segment.address())) {
				return false;
			}
			at = next == 0 ? -1 : (int) (next - segment.address());
		}
		if (value(0, 2) >= 2 && fields.stream().noneMatch(f -> f.offset() < 2)) {
			fields.add(new Field(0, 2, Kind.WORD, "offset of the first device block"));
		}
		what = "device driver header";
		return !entries.isEmpty();
	}

	private String dibName(int at) {
		if (at + DIB_SIZE > segment.image().length) {
			return null;
		}
		int length = (int) value(at + DIB_NAME, 1);
		if (length < 1 || length > DIB_NAME_MAX) {
			return null;
		}
		StringBuilder name = new StringBuilder();
		for (int i = 1; i <= length; i++) {
			char c = (char) (value(at + DIB_NAME + i, 1) & 0x7F);
			if (c < 0x20 || c == 0x7F) {
				return null;
			}
			name.append(c);
		}
		return name.toString();
	}

	/** Printer and network drivers: a JMP (table,X) and its table of pointers. */
	private boolean jumpTableDriver() {
		if (value(0, 1) != JMP_INDEXED || !fixups.containsKey(1)) {
			return false;
		}
		int at = (int) (fixups.get(1).target() - segment.address());
		int count = 0;
		while (at >= 3 && target(at, 0) >= 0) {
			fields.add(new Field(at, 4, Kind.POINTER, String.format("call $%02X", count)));
			entries.add(new Entry(target(at, 0), String.format("call_%02X", count++)));
			at += 4;
		}
		entries.add(0, new Entry(segment.address(), "driver_entry"));
		what = "driver call table";
		return count > 0;
	}

	/**
	 * MIDI drivers and the SCSI manager: pointers from the first byte on, up to the lowest address
	 * they name. When that is the table's own last byte, they are all less one.
	 */
	private boolean pointerDriver() {
		int count = 0;
		long lowest = Long.MAX_VALUE;
		while (target(count * 4, 0) >= 0 && segment.address() + count * 4L < lowest) {
			long address = target(count * 4, 0);
			if (address >= segment.address()) {
				lowest = Math.min(lowest, address);
			}
			count++;
		}
		boolean lessOne = lowest == segment.address() + count * 4L - 1;
		Set<Long> named = new HashSet<>();
		for (int n = 0; n < count; n++) {
			fields.add(new Field(n * 4, 4, lessOne ? Kind.POINTER_LESS_ONE : Kind.POINTER,
				String.format("call $%02X", n)));
			long address = target(n * 4, lessOne ? 1 : 0);
			if (address >= 0 && named.add(address)) {
				entries.add(new Entry(address, String.format("call_%02X", n)));
			}
		}
		what = "driver call table";
		return !entries.isEmpty();
	}

	/** Media Control drivers: two words, then a JMP. */
	private boolean mediaDriver() {
		if (value(4, 1) != JMP || !fixups.containsKey(5)) {
			return false;
		}
		fields.add(new Field(0, 2, Kind.WORD, null));
		fields.add(new Field(2, 2, Kind.WORD, null));
		entries.add(new Entry(segment.address() + 4, "driver_entry"));
		what = "media driver header";
		return true;
	}

	/** Control panels of System 3: "C2", then a run of JMPs. */
	private boolean controlPanel() {
		if (value(0, 2) != 0x3243) {
			return false;
		}
		for (int at = 2; value(at, 1) == JMP && fixups.containsKey(at + 1); at += 3) {
			entries.add(new Entry(segment.address() + at, "call_" + entries.size()));
		}
		fields.add(new Field(0, 2, Kind.TEXT, "signature"));
		what = "control panel jump table";
		return !entries.isEmpty();
	}

	/** Pointer fields from {@code at} on, one per name; false, adding none, if any is not one. */
	private boolean pointers(int at, String... names) {
		for (int i = 0; i < names.length; i++) {
			if (target(at + i * 4, 0) < 0) {
				return false;
			}
		}
		for (int i = 0; i < names.length; i++) {
			fields.add(new Field(at + i * 4, 4, Kind.POINTER, names[i]));
			entries.add(new Entry(target(at + i * 4, 0), names[i]));
		}
		return true;
	}

	/**
	 * Where the relocated 3- or 4-byte pointer at {@code at} leads, plus {@code add} and through
	 * the jump table to a dynamic segment, or -1.
	 */
	private long target(int at, int add) {
		OmfPlacement.Fixup f = fixups.get(at);
		if (f == null || f.size() < 3 || at + 4 > segment.image().length) {
			return -1;
		}
		long address = (f.target() + add) & 0xFFFFFF;
		long real = OmfPlacement.throughJumpTable(result, address);
		if (real >= 0) {
			return real;
		}
		for (OmfPlacement.Placed p : result.segments()) {
			if (address >= p.address() && address < p.address() + p.image().length) {
				return address;
			}
		}
		return -1;
	}

	/** A little-endian number, or -1 past the end. */
	private long value(int at, int size) {
		return at + size > segment.image().length ? -1 : OmfFile.le(segment.image(), at, size);
	}
}
