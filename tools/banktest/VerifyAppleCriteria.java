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
// Criteria for the Apple DOS 3.3 file system fixtures (bead grm-1.10.5), a sibling family of
// VerifyCbmCriteria; see VerifyBase for the arrangement. Fixture contract from mkdos33test.py:
// one B member loaded from a .dsk or .po by Dos33FileSystem and imported with the stock
// BinaryLoader, so the program is the member's bytes (header stripped) at address 0.

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Symbol;

public class VerifyAppleCriteria extends VerifyBase {

	VerifyAppleCriteria(GhidraScript script, Verdict verdict) {
		super(script, verdict);
	}

	/** The member is NAME#062000 (B, load address $2000) and holds the 300 payload bytes. */
	protected void checkDos33Member(String expectedName) {
		MemoryBlock b = currentProgram.getMemory().getBlock(addr(0));
		String head = bytesAt(null, 0, 8);
		String tail = bytesAt(null, 299, 1);
		long size = b == null ? -1 : b.getSize();

		println("=== BANKDUMP BEGIN ===");
		println("BLOCK " + describeBlock(b) + " BYTES " + head);
		println("TAIL " + tail);
		println("=== BANKDUMP END ===");

		criterion("dos33-member-name", expectedName.equals(currentProgram.getName()),
			currentProgram.getName());
		criterion("dos33-head-bytes", "44 33 33 46 00 01 02 03".equals(head), head);
		criterion("dos33-payload-length", b != null && b.isInitialized() && size == 300,
			describeBlock(b));
		criterion("dos33-last-byte", "00".equals(tail), tail);
	}

	// ------------------------------------------------------------------
	// Apple program loader (bead grm-1.10.4); fixtures from mkappletest.py.
	// ------------------------------------------------------------------

	/** The 16-byte program every mkappletest.py fixture carries. */
	private static final String PROGRAM_HEAD = "a9 00 60 01 02 03 04 05";

	/**
	 * One program placed by AppleProgramLoader: the block at its load address, the first bytes,
	 * the ProDOS type recorded in Program Info, and the entry label ({@code entry} with an
	 * external entry point and a function for BIN/SYS, {@code load_start} only for BAS and raw).
	 *
	 * @param name the program name the loader must have imported under
	 * @param load the address the program must land at
	 * @param length the program's byte count
	 * @param head the expected first eight bytes
	 * @param type the expected recorded ProDOS type text, or null for a raw image
	 * @param runs whether the load address is an entry point
	 * @param languageId the processor language the import must have selected
	 * @param fullMap whether to dump every block and the {@code $C0xx} labels (the empty-ROM-slot
	 *            acceptance of grm-1.10.3)
	 */
	protected void checkAppleProgram(String name, long load, long length, String head, String type,
			boolean runs, String languageId, boolean fullMap) {
		MemoryBlock b = currentProgram.getMemory().getBlock(addr(load));
		boolean placed = b != null && b.isInitialized() && !b.isOverlay();
		String bytes = bytesAt(null, load, 8);
		String tail = bytesAt(null, load + length - 1, 1);
		String labelName = runs ? "entry" : "load_start";
		boolean label = hasSymbol(load, labelName);
		boolean function = hasFunctionAt(load);
		boolean external = currentProgram.getSymbolTable().isExternalEntryPoint(addr(load));
		var info = currentProgram.getOptions(ghidra.program.model.listing.Program.PROGRAM_INFO);
		String recorded = info.getString("Retro Machines.Apple File Type", "<none>");
		String aux = info.getString("Retro Machines.Apple Aux Type", "<none>");

		println("=== BANKDUMP BEGIN ===");
		println("FORMAT " + currentProgram.getExecutableFormat() + " language=" +
			currentProgram.getLanguageID() + " map=" + info.getString("Retro Machine Map", "<none>"));
		println("FILE type=" + recorded + " aux=" + aux);
		println("BLOCK " + describeBlock(b) + " init=" + (b != null && b.isInitialized()) +
			" BYTES " + bytes);
		println("TAIL " + tail);
		println("ENTRY label=" + labelName + ":" + label + " function=" + function +
			" externalEntry=" + external);
		if (fullMap) {
			for (MemoryBlock m : currentProgram.getMemory().getBlocks()) {
				println("MAP " + describeBlock(m) + " init=" + m.isInitialized());
			}
			for (long a : new long[] { 0xC000, 0xC010, 0xC030, 0xC050, 0xC054, 0xC080 }) {
				println("LABEL " + String.format("%04X", a) + " " + primaryName(a));
			}
		}
		println("=== BANKDUMP END ===");

		criterion("apple-program-name", name.equals(currentProgram.getName()),
			currentProgram.getName());
		criterion("apple-loader-format",
			"Apple II Program".equals(currentProgram.getExecutableFormat()),
			currentProgram.getExecutableFormat());
		criterion("apple-language", languageId.equals(currentProgram.getLanguageID().toString()),
			currentProgram.getLanguageID().toString());
		criterion("apple-placed", placed && b.getStart().getOffset() <= load, describeBlock(b));
		criterion("apple-head-bytes", head.equals(bytes), bytes);
		criterion("apple-last-byte", tail.equals(bytesAt(null, load + length - 1, 1)) &&
			(length != 16 || "0d".equals(tail)), tail);
		criterion("apple-file-type", type == null ? "<none>".equals(recorded) : recorded.startsWith(type),
			recorded + " " + aux);
		criterion("apple-entry-label", label, labelName);
		criterion("apple-entry-point", external == runs, "externalEntry=" + external);
		criterion("apple-entry-function", function == runs, "function=" + function);
		if (fullMap) {
			criterion("apple-c0xx-labels", "KBD".equals(primaryName(0xC000)) &&
				"SPKR".equals(primaryName(0xC030)) && "TXTCLR".equals(primaryName(0xC050)),
				primaryName(0xC000) + "/" + primaryName(0xC030) + "/" + primaryName(0xC050));
			boolean slotsEmpty = true;
			StringBuilder detail = new StringBuilder();
			for (String rom : new String[] { "INT_CX_LO", "INT_C3", "INT_CX_HI", "INT_C8",
				"ROM_D000", "ROM_E000" }) {
				MemoryBlock r = currentProgram.getMemory().getBlock(rom);
				boolean empty = r != null && !r.isInitialized();
				slotsEmpty &= empty;
				detail.append(rom).append('=').append(empty ? "empty" : "FILLED").append(' ');
			}
			criterion("apple-rom-slots-empty", slotsEmpty, detail.toString().trim());
		}
	}

	private String primaryName(long offset) {
		Symbol sym = currentProgram.getSymbolTable().getPrimarySymbol(addr(offset));
		return sym == null ? "<none>" : sym.getName();
	}

	/** The pattern applerom.bin holds: byte[i] = (i ^ (i >> 8)) & 0xFF. */
	private static int romByte(int i) {
		return (i ^ (i >> 8)) & 0xFF;
	}

	/**
	 * The synthetic 16 KiB IIe ROM fills all six target blocks, each from its own slice of the
	 * file (grm-1.10.25's {@code targets:}; the grm-1.10.4 headless acceptance for it).
	 */
	protected void checkAppleRom() {
		// occupant, file offset of its slice, length
		Object[][] targets = { { "INT_CX_LO", 0x0100, 0x200 }, { "INT_C3", 0x0300, 0x100 },
			{ "INT_CX_HI", 0x0400, 0x400 }, { "INT_C8", 0x0800, 0x800 },
			{ "ROM_D000", 0x1000, 0x1000 }, { "ROM_E000", 0x2000, 0x2000 } };
		println("=== BANKDUMP BEGIN ===");
		boolean all = true;
		StringBuilder detail = new StringBuilder();
		for (Object[] t : targets) {
			String name = (String) t[0];
			int off = (Integer) t[1];
			int len = (Integer) t[2];
			MemoryBlock b = currentProgram.getMemory().getBlock(name);
			boolean init = b != null && b.isInitialized();
			boolean first = init && readByte(b, 0) == romByte(off) && readByte(b, 1) == romByte(off + 1);
			boolean last = init && b.getSize() == len && readByte(b, len - 1) == romByte(off + len - 1);
			println(name + " " + describeBlock(b) + " init=" + init + " first=" +
				(init ? hx(readByte(b, 0)) + " " + hx(readByte(b, 1)) : "-") + " last=" +
				(init ? hx(readByte(b, len - 1)) : "-"));
			all &= first && last;
			detail.append(name).append(first && last ? "=ok " : "=BAD ");
		}
		println("=== BANKDUMP END ===");
		criterion("apple-rom-six-targets", all, detail.toString().trim());
		criterion("apple-rom-program-placed",
			bytesAt(null, 0x0900, 8).equals(PROGRAM_HEAD), bytesAt(null, 0x0900, 8));
	}
}
