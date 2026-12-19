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

package verify;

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
	 * grm-1.10.11: the Applesoft BAS fixture is detokenized by MsBasicAnalyzer (mkappletest.py
	 * basic_program): each line's PRE comment, a function at the in-image CALL target, the ROM
	 * CALL -936 noted and not marked, the BRUN bookmark, and every byte of the program typed.
	 */
	protected void checkAppleBasic() {
		criterion("AB1:0801", "10 HOME:CALL-936".equals(preComment(0x0801)),
			"line 10: \"" + preComment(0x0801) + "\"");
		criterion("AB1:080d", "20 CALL2103".equals(preComment(0x080D)),
			"line 20: \"" + preComment(0x080D) + "\"");
		criterion("AB1:0817", "30 PRINTCHR$(4)\"BRUN GAME\"".equals(preComment(0x0817)),
			"line 30: \"" + preComment(0x0817) + "\"");
		criterion("AB1:082c", "40 REM HI".equals(preComment(0x082C)),
			"line 40: \"" + preComment(0x082C) + "\"");
		criterion("AB2:funcAtCall", hasFunctionAt(0x0837), "function at CALL 2103 = $0837");
		criterion("AB2:noFuncAtLoad", !hasFunctionAt(0x0801), "no function at the load address");
		String romPlate = currentProgram.getListing().getComment(
			ghidra.program.model.listing.CommentType.PLATE, addr(0xFC58));
		criterion("AB2:noMarkAtRom", romPlate == null || !romPlate.contains("CALL target"),
			"CALL -936 ($FC58) is not marked as a CALL target: " + romPlate);
		criterion("AB3:romCallNote", hasBookmarkContaining(0x0801, "outside the program image"),
			"Note on line 10 for the ROM call");
		criterion("AB3:brunNote", hasBookmarkContaining(0x0817, "BRUN GAME"),
			"Note on line 30 naming the BRUN target");
		boolean typed = true;
		for (long a = 0x0801; a < 0x0837 && typed; ) {
			var d = currentProgram.getListing().getDefinedDataContaining(addr(a));
			typed = d != null;
			a = typed ? d.getMaxAddress().getOffset() + 1 : a;
		}
		criterion("AB4:regionDefined", typed, "every byte of $0801-$0836 carries defined data");
	}

	private boolean hasBookmarkContaining(long offset, String text) {
		for (var bm : currentProgram.getBookmarkManager().getBookmarks(addr(offset))) {
			if (bm.getComment().contains(text)) {
				return true;
			}
		}
		return false;
	}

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

	/**
	 * The IIgs map (bead grm-1.10.13): fixture applegstest, a BIN whose entry is CLC; XCE; REP #$30,
	 * imported with no language chosen, so the 65816 evidence picks the IIgs and its descriptor.
	 * Dumps every block (bank $00 windows plus the flat banks above) and the IIgs register labels.
	 */
	protected void checkAppleGs() {
		var info = currentProgram.getOptions(ghidra.program.model.listing.Program.PROGRAM_INFO);
		String evidence = info.getString("Retro Machines.Apple Machine Evidence", "<none>");
		println("=== BANKDUMP BEGIN ===");
		println("FORMAT " + currentProgram.getExecutableFormat() + " language=" +
			currentProgram.getLanguageID() + " map=" + info.getString("Retro Machine Map", "<none>"));
		println("EVIDENCE " + evidence);
		println("BLOCK " + describeBlock(currentProgram.getMemory().getBlock(addr(0x0900))) +
			" BYTES " + bytesAt(null, 0x0900, 8));
		for (MemoryBlock m : currentProgram.getMemory().getBlocks()) {
			println("MAP " + describeBlock(m) + " init=" + m.isInitialized());
		}
		for (long a : new long[] { 0xC030, 0xC035, 0xC02D, 0xC068, 0xC080, 0xFFEA, 0xFFFC }) {
			println("LABEL " + String.format("%04X", a) + " " + primaryName(a));
		}
		println("=== BANKDUMP END ===");

		criterion("apple-gs-language", "65816:LE:24:retro".equals(currentProgram.getLanguageID().toString()),
			currentProgram.getLanguageID().toString());
		criterion("apple-gs-evidence", evidence.startsWith("Apple IIgs: 65816 opcode"), evidence);
		criterion("apple-gs-registers", "SHADOW".equals(primaryName(0xC035)) &&
			"SLTROMSEL".equals(primaryName(0xC02D)) && "SPKR".equals(primaryName(0xC030)),
			primaryName(0xC035) + "/" + primaryName(0xC02D) + "/" + primaryName(0xC030));
		StringBuilder detail = new StringBuilder();
		boolean flat = true;
		for (String name : new String[] { "RAM_01_LOW", "RAM_FAST_02_0F", "RAM_E0_LOW", "RAM_E1_LOW",
			"ROM_FC_FD", "ROM_FE_FF" }) {
			MemoryBlock r = currentProgram.getMemory().getBlock(name);
			boolean present = r != null && !r.isOverlay();
			flat &= present;
			detail.append(name).append('=').append(present ? "ok" : "MISSING").append(' ');
		}
		criterion("apple-gs-flat-banks", flat, detail.toString().trim());
		boolean slotsEmpty = true;
		detail.setLength(0);
		for (String rom : new String[] { "ROM_D000", "ROM_E000", "CX_ROM_00", "ROM_FC_FD",
			"ROM_FE_FF" }) {
			MemoryBlock r = currentProgram.getMemory().getBlock(rom);
			boolean empty = r != null && !r.isInitialized();
			slotsEmpty &= empty;
			detail.append(rom).append('=').append(empty ? "empty" : "FILLED").append(' ');
		}
		criterion("apple-gs-rom-slots-empty", slotsEmpty, detail.toString().trim());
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

	// ------------------------------------------------------------------
	// Inline-argument calls: ProDOS MLI (bead grm-1.10.9); fixture applemlitest from mkappletest.py.
	// ------------------------------------------------------------------

	/**
	 * Three {@code JSR $BF00 / command / params} calls at $2000, $2008 and $200E, then three SmartPort
	 * calls ({@code JSR $Cn0D}, grm-1.10.39) at $2060, $2066 and $206C (STATUS, CONTROL, READ_BLOCK): OPEN ($C8), READ
	 * ($CA) and an unknown command ($E7), their parameter lists at $2020, $2028 and $2038.
	 */
	protected void checkAppleMli() {
		var listing = currentProgram.getListing();
		long[] jsr = { 0x2000, 0x2008, 0x200E, 0x2060, 0x2066, 0x206C };
		String[] comment = { "MLI OPEN", "MLI READ", "MLI $E7", "SmartPort STATUS",
			"SmartPort CONTROL", "SmartPort READ_BLOCK" };
		long[] block = { 0x2020, 0x2028, 0x2038, 0x2080, 0x2090, 0x20A0 };
		// grm-1.10.31: a known command's block gets its struct; the unknown one keeps the first byte
		String[] blockType = { "ProdosOpenParams", "ProdosReadParams", "byte",
			"SmartportStatusParams", "SmartportControlParams", "SmartportBlockParams" };
		int[] blockLen = { 6, 8, 1, 5, 5, 7 };

		println("=== BANKDUMP BEGIN ===");
		boolean flow = true;
		boolean inlineData = true;
		boolean noDecode = true;
		boolean comments = true;
		boolean refs = true;
		boolean blocks = true;
		boolean structs = true;
		boolean smartport = true;
		for (int i = 0; i < jsr.length; i++) {
			var call = listing.getInstructionAt(addr(jsr[i]));
			var fall = call == null ? null : call.getFallThrough();
			var cmd = listing.getDefinedDataAt(addr(jsr[i] + 3));
			var ptr = listing.getDefinedDataAt(addr(jsr[i] + 4));
			boolean decoded = listing.getInstructionContaining(addr(jsr[i] + 3)) != null ||
				listing.getInstructionContaining(addr(jsr[i] + 4)) != null ||
				listing.getInstructionContaining(addr(jsr[i] + 5)) != null;
			String eol = listing.getComment(ghidra.program.model.listing.CommentType.EOL,
				addr(jsr[i]));
			boolean ref = false;
			for (var r : currentProgram.getReferenceManager().getReferencesFrom(addr(jsr[i] + 4))) {
				ref |= r.getToAddress().equals(addr(block[i])) && r.getReferenceType().isData();
			}
			var first = listing.getDefinedDataAt(addr(block[i]));
			String blockComment = listing.getComment(ghidra.program.model.listing.CommentType.EOL,
				addr(block[i]));
			println(String.format("CALL %04X fall=%s command=%s/%s pointer=%s/%s decodedOver=%s " +
				"comment=%s ref=%s block=%s/len%s/%s", jsr[i], fall, cmd == null ? "-" : cmd.getDataType().getName(),
				cmd == null ? "-" : cmd.getLength(), ptr == null ? "-" : ptr.getDataType().getName(),
				ptr == null ? "-" : ptr.getLength(), decoded, eol, ref,
				first == null ? "-" : first.getDataType().getName(),
				first == null ? "-" : first.getLength(), blockComment));
			flow &= fall != null && fall.equals(addr(jsr[i] + 6));
			inlineData &= cmd != null && cmd.getLength() == 1 && ptr != null && ptr.getLength() == 2 &&
				ptr.getDataType() instanceof ghidra.program.model.data.Pointer;
			noDecode &= !decoded;
			comments &= comment[i].equals(eol);
			refs &= ref;
			structs &= first != null && blockType[i].equals(first.getDataType().getName()) &&
				first.getLength() == blockLen[i];
			blocks &= first != null && (comment[i] + " parameter block").equals(blockComment);
			if (i >= 3) {
				smartport &= flow && refs && first != null &&
					blockType[i].equals(first.getDataType().getName()) &&
					first.getLength() == blockLen[i] && comment[i].equals(eol);
			}
		}
		boolean resume = true;
		StringBuilder resumeDetail = new StringBuilder();
		for (long a : new long[] { 0x2006, 0x2008, 0x200E, 0x2014, 0x2018, 0x2060, 0x2072 }) {
			boolean ok = listing.getInstructionAt(addr(a)) != null;
			resume &= ok;
			resumeDetail.append(String.format("%04X=%s ", a, ok ? "code" : "MISSING"));
		}
		println("RESUME " + resumeDetail.toString().trim());
		println("=== BANKDUMP END ===");

		criterion("mli-flow-resumes-past-inline", flow, "fall-through is JSR+6 at all six calls");
		criterion("mli-inline-bytes-are-data", inlineData, "command byte and pointer word typed");
		criterion("mli-nothing-decoded-over-inline", noDecode, "no instruction covers a call's 3 bytes");
		criterion("mli-resume-is-code", resume, resumeDetail.toString().trim());
		criterion("mli-call-comment-names-command", comments, String.join(" / ", comment));
		criterion("mli-pointer-references-param-block", refs, "data reference to each list");
		criterion("mli-param-block-marked", blocks, "block typed and commented");
		criterion("mli-param-block-struct", structs,
			"OPEN ProdosOpenParams/6, READ ProdosReadParams/8, unknown $E7 byte/1");
		criterion("smartport-call-struct", smartport,
			"IIc JSR $C50D: STATUS 5, CONTROL 5, READ_BLOCK 7 bytes, command named, pointer referenced");
	}

	// ------------------------------------------------------------------
	// Soft-switch bank state (bead grm-1.10.8); fixture applebanktest from mkappletest.py.
	// ------------------------------------------------------------------

	/** The occupant space names of {@code instr}'s references that land in an overlay, with their types. */
	private String refsOf(long at) {
		var instr = currentProgram.getListing().getInstructionAt(addr(at));
		if (instr == null) {
			return "<no instruction>";
		}
		StringBuilder sb = new StringBuilder();
		for (var r : instr.getReferencesFrom()) {
			if (r.getReferenceType().isFlow()) {
				continue;
			}
			sb.append(describe(r)).append(r.isPrimary() ? "" : "").append("; ");
		}
		return sb.toString().trim();
	}

	/** Whether the data reference of the instruction at {@code from} lands at {@code space::offset}. */
	private boolean refTo(long from, String space, long offset, boolean write) {
		var instr = currentProgram.getListing().getInstructionAt(addr(from));
		if (instr == null) {
			return false;
		}
		for (var r : instr.getReferencesFrom()) {
			if (r.getReferenceType().isFlow()) {
				continue;
			}
			if (r.getToAddress().getAddressSpace().getName().equals(space) &&
				r.getToAddress().getOffset() == offset && r.getReferenceType().isWrite() == write) {
				return true;
			}
		}
		return false;
	}

	/**
	 * The soft-switch fixture: LDA $C083 twice (language card bank 2 RAM, readable and writable),
	 * references into $D000 resolve to LC2_MAIN; LDA $C082 puts ROM back ($E000 stays at its home
	 * block); STA $C005 (RAMWRT) sends STA $0300 to RAM_0200_AUX while the read of $0300 stays in
	 * main; LDA $C08B selects bank 1, so $D123 resolves to LC1_MAIN.
	 */
	protected void checkAppleBanking() {
		long[] sites = { 0x2000, 0x2003, 0x2006, 0x2009, 0x200C, 0x200F, 0x2012, 0x2015, 0x2018,
			0x201B, 0x201E, 0x2021, 0x2024, 0x2027, 0x202A, 0x202D, 0x2030, 0x2033, 0x2036,
			0x2040, 0x2043, 0x2050, 0x2053, 0x2060, 0x2070, 0x2073, 0x2076, 0x2079, 0x207C,
			0x207F, 0x2082, 0x2085, 0x2088 };
		println("=== BANKDUMP BEGIN ===");
		for (long a : sites) {
			var instr = currentProgram.getListing().getInstructionAt(addr(a));
			println(String.format("SITE %04X %s refs=%s eol=%s", a, instr, refsOf(a), eol(a)));
		}
		println("=== BANKDUMP END ===");

		criterion("apple-lc-bank2-read-resolves", refTo(0x2006, "LC2_MAIN", 0xD123, false),
			refsOf(0x2006));
		criterion("apple-lc-bank2-write-resolves", refTo(0x2009, "LC2_MAIN", 0xD124, true),
			refsOf(0x2009));
		criterion("apple-lc-rom-read-after-C082", refTo(0x200F, "RAM", 0xE000, false) &&
			eol(0x200C).contains("LCRAM=0,LCWRITE=0"), refsOf(0x200F) + " / " + eol(0x200C));
		criterion("apple-ramwrt-write-goes-aux", refTo(0x2015, "RAM_0200_AUX", 0x0300, true),
			refsOf(0x2015));
		criterion("apple-ramwrt-read-stays-main", refTo(0x2018, "RAM", 0x0300, false),
			refsOf(0x2018));
		criterion("apple-lc-bank1-read-resolves", refTo(0x201E, "LC1_MAIN", 0xD123, false) &&
			eol(0x201B).contains("LCBANK1=1"), refsOf(0x201E));
		criterion("apple-double-read-switch-state", eol(0x2003).contains("LCRAM=1,LCWRITE=1,LCBANK1=0"),
			eol(0x2003));
		// helpers (grm-1.10.32): the switch accesses live in a JSR'd routine; the state it leaves
		// must reach the caller, per call site
		criterion("apple-helper-lc2-reaches-caller", refTo(0x2024, "LC2_MAIN", 0xD130, false),
			refsOf(0x2024));
		criterion("apple-helper-other-state-per-site", refTo(0x202A, "LC1_MAIN", 0xD130, false),
			refsOf(0x202A));
		criterion("apple-helper-reused-from-second-site", refTo(0x2030, "LC2_MAIN", 0xD130, false),
			refsOf(0x2030));
		criterion("apple-helper-rom-reaches-caller", refTo(0x2036, "RAM", 0xD130, false),
			refsOf(0x2036));
		criterion("apple-store-switch-state", eol(0x2012).contains("RAMWRT=1"), eol(0x2012));
		// display switches (grm-1.10.32 item 4): under 80STORE, PAGE2 (and HIRES for $2000-$3FFF)
		// pick main or aux ahead of RAMWRT, which is still on here
		criterion("apple-page2-text1-aux", refTo(0x2076, "TEXT1_AUX", 0x0400, true),
			refsOf(0x2076));
		criterion("apple-hires-hires1-aux", refTo(0x207C, "HIRES1_AUX", 0x2000, true),
			refsOf(0x207C));
		criterion("apple-page1-beats-ramwrt", refTo(0x2082, "RAM", 0x0400, true),
			refsOf(0x2082));
		criterion("apple-page2-hires-state", eol(0x2079).contains("HIRES=1") && !eol(0x2079).contains("TEXT1") &&
			eol(0x2079).contains("HIRES1: AUX") && eol(0x2085).contains("HIRES=0"), eol(0x2079) + " / " + eol(0x2085));
	}

	// ------------------------------------------------------------------
	// Apple II text (bead grm-1.10.12); fixture applestrtest from mkappletest.py.
	// ------------------------------------------------------------------

	private String dataAt(long offset) {
		var d = currentProgram.getListing().getDefinedDataAt(addr(offset));
		return d == null ? "-" : d.getDataType().getName() + "/" + d.getLength() + " " +
			d.getDefaultValueRepresentation();
	}

	/**
	 * Four string forms in the data region after the code at $2000 (a terminated high-bit string at
	 * $2010, a DCI one at $2018, a bare run at $2020, a ProDOS pathname at $2040), and a routine at
	 * $2030 whose bytes are all >= $A0 that must stay code.
	 */
	protected void checkAppleStrings() {
		var listing = currentProgram.getListing();
		println("=== BANKDUMP BEGIN ===");
		for (long a : new long[] { 0x2010, 0x2018, 0x2020, 0x2040 }) {
			println(String.format("DATA %04X %s", a, dataAt(a)));
		}
		boolean codeIntact = true;
		for (long a : new long[] { 0x2030, 0x2032, 0x2034, 0x2036, 0x2038 }) {
			var ins = listing.getInstructionAt(addr(a));
			codeIntact &= ins != null;
			println(String.format("CODE %04X %s", a, ins));
		}
		println("=== BANKDUMP END ===");

		criterion("apple-string-terminated", dataAt(0x2010).equals(
			"TerminatedAppleString/6 \"HELLO\""), dataAt(0x2010));
		criterion("apple-string-dci", dataAt(0x2018).equals("AppleString/5 \"CATCH\""),
			dataAt(0x2018));
		criterion("apple-string-bare-run", dataAt(0x2020).equals("AppleString/5 \"APPLE\""),
			dataAt(0x2020));
		criterion("apple-string-prodos-pathname", dataAt(0x2040).startsWith("PascalString255/11 ") &&
			dataAt(0x2040).contains("/TEST/DATA"), dataAt(0x2040));
		criterion("apple-string-code-stays-code", codeIntact &&
			listing.getDefinedDataAt(addr(0x2030)) == null, "all five instructions decoded");
	}
}
