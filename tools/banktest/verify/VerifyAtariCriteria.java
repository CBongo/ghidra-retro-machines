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
// Criteria for the Atari binary load file fixtures (bead grm-1.11.3), a sibling family of
// VerifyAppleCriteria; see VerifyBase for the arrangement. Fixture contract from mkataritest.py.

package verify;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Bookmark;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.scalar.Scalar;

public class VerifyAtariCriteria extends VerifyBase {

	VerifyAtariCriteria(GhidraScript script, Verdict verdict) {
		super(script, verdict);
	}

	private String info(String key) {
		return currentProgram.getOptions(Program.PROGRAM_INFO).getString(key, "<none>");
	}

	private void dumpProgram() {
		println("FORMAT " + currentProgram.getExecutableFormat() + " language=" +
			currentProgram.getLanguageID() + " map=" + info("Retro Machine Map"));
		println("MACHINE " + info("Retro Machines.Atari Machine Evidence"));
		println("SEGMENTS " + info("Retro Machines.Atari Segments"));
		for (MemoryBlock m : currentProgram.getMemory().getBlocks()) {
			println("MAP " + describeBlock(m) + " init=" + m.isInitialized());
		}
		var marks = currentProgram.getBookmarkManager().getBookmarksIterator();
		while (marks.hasNext()) {
			Bookmark b = marks.next();
			if (b.getCategory().equals("Atari load")) {
				println("MARK " + b.getAddress() + " " + b.getTypeString() + " " + b.getComment());
			}
		}
		for (var f : currentProgram.getFunctionManager().getFunctions(true)) {
			println("FUNC " + f.getEntryPoint() + " " + f.getName());
		}
	}

	/** atarixextest: an overwritten INIT, RAM under the OS, a register write, a RUN address. */
	protected void checkXex() {
		println("=== BANKDUMP BEGIN ===");
		dumpProgram();
		for (long a : new long[] { 0x0200, 0x0222, 0x02E0, 0x02E2, 0xD301, 0xFFFC }) {
			println("LABEL " + String.format("%04X", a) + " " + primaryName(a));
		}
		println("=== BANKDUMP END ===");

		criterion("ATX1:format",
			"Atari 8-bit Program".equals(currentProgram.getExecutableFormat()),
			currentProgram.getExecutableFormat());
		criterion("ATX1:machine", "machines/atarixl.map".equals(info("Retro Machine Map")),
			info("Retro Machine Map"));
		// The final bytes are in the base space, with the first segment's last byte still there.
		String resident = bytesAt(null, 0x3000, 12);
		criterion("ATX2:resident", "a9 22 85 80 4c 00 30 00 00 ea 60 60".equals(resident), resident);
		String kept = bytesAt("SEG1", 0x3000, 12);
		criterion("ATX2:superseded", "a9 fe 8d 01 d3 20 09 30 60 a2 11 60".equals(kept), kept);
		String underOs = bytesAt("RAM_C000", 0xC100, 3);
		criterion("ATX2:underOs", "a9 33 60".equals(underOs), underOs);
		criterion("ATX3:run", hasFunctionAt(0x3000) && hasSymbol(0x3000, "entry"),
			"function and label entry at $3000");
		var init = currentProgram.getFunctionManager().getFunctionAt(overlayAddr("SEG1", 0x3000));
		criterion("ATX3:init", init != null && "init_1".equals(init.getName()),
			"init_1 in SEG1: " + init);
		// The INIT routine calls its own helper in the overlay, not the bytes that replaced it.
		var ref = findOverlayRefFrom(overlayAddr("SEG1", 0x3005), "SEG1", 0x3009);
		criterion("ATX4:initCallsOwnBytes",
			ref != null && hasInstructionAt("SEG1", 0x3009), "JSR $3009 -> " + ref);
		MemoryBlock gtia = currentProgram.getMemory().getBlock(addr(0xD01A));
		criterion("ATX5:registersNotLoaded", gtia != null && !gtia.isInitialized(),
			describeBlock(gtia));
	}

	/** atarixetest: PORTB = $E3 in an INIT picks the 130XE and flags the $4000 segment. */
	protected void checkXe() {
		println("=== BANKDUMP BEGIN ===");
		dumpProgram();
		println("=== BANKDUMP END ===");
		criterion("ATE1:machine", "machines/atari130xe.map".equals(info("Retro Machine Map")),
			info("Retro Machine Map"));
		criterion("ATE1:evidence",
			info("Retro Machines.Atari Machine Evidence").contains("$0602 stores $E3"),
			info("Retro Machines.Atari Machine Evidence"));
		Bookmark warning = currentProgram.getBookmarkManager()
				.getBookmark(addr(0x4000), "Warning", "Atari load");
		criterion("ATE2:warning",
			warning != null && warning.getComment().contains("may belong in a 130XE extended bank"),
			warning == null ? "<none>" : warning.getComment());
		criterion("ATE3:entries", hasFunctionAt(0x0600) && hasFunctionAt(0x2000),
			"init_1 at $0600, entry at $2000");
	}

	/** BOOTSECTORS (grm-1.11.5): the member of a boot disk, placed and entered by its own header. */
	protected void checkBoot() {
		println("=== BANKDUMP BEGIN ===");
		dumpProgram();
		println("=== BANKDUMP END ===");
		String first = bytesAt(null, 0x0700, 9);
		criterion("ATD1:placed", "00 04 00 07 18 07 20 80 08".equals(first), first);
		criterion("ATD2:continue", hasFunctionAt(0x0706) && hasSymbol(0x0706, "entry"),
			"function and label entry at $0706");
		criterion("ATD2:init", hasFunctionAt(0x0718) && hasSymbol(0x0718, "boot_init"),
			"function and label boot_init at $0718");
		criterion("ATD4:dosvec", hasFunctionAt(0x0720) && hasSymbol(0x0720, "start"),
			"function and label start at $0720, from DOSVEC");
		criterion("ATD3:lastSector", hasFunctionAt(0x0880), "function at $0880, in sector 4");
	}

	/** BOOTSTAGE (grm-1.11.21): what the same disk's boot loader reads, found by running it. */
	protected void checkBootStage() {
		println("=== BANKDUMP BEGIN ===");
		dumpProgram();
		println("=== BANKDUMP END ===");
		criterion("ATH1:entry", hasFunctionAt(0x3000) && hasSymbol(0x3000, "entry"),
			"function and label entry at $3000, the last program started");
		criterion("ATH1:code", hasFunctionAt(0x3006), "function at $3006");
		String middle = bytesAt(null, 0x2000, 5);
		criterion("ATH2:middleStage", "a9 06 8d 0a 03".equalsIgnoreCase(middle), middle);
	}

	/** atariboot1 and atariboot2 (grm-1.11.15): the boot disk run to the stage asked for. */
	protected void checkBootTo(int stage) {
		int[] starts = { 0x2000, 0x3000 };
		println("=== BANKDUMP BEGIN ===");
		dumpProgram();
		for (String key : new String[] { "Source", "Boot.Stages", "Boot.Stage01", "Boot.Stage02", "Boot.Stop" }) {
			println("BOOT " + key + " = " + info("EMUSTATE." + key));
		}
		println("=== BANKDUMP END ===");
		int entry = starts[stage - 1];
		criterion("ATS1:entry", hasFunctionAt(entry) && hasSymbol(entry, "entry"),
			String.format("function and label entry at $%04X", entry));
		criterion("ATS2:stages", Integer.toString(stage).equals(info("EMUSTATE.Boot.Stages")),
			info("EMUSTATE.Boot.Stages"));
		String stop = info("EMUSTATE.Boot.Stop");
		criterion("ATS3:stop", stop.equals("stopped where stage " + stage + " begins, as asked"), stop);
		boolean second = currentProgram.getMemory().getBlock(addr(0x3000)).isInitialized();
		criterion("ATS4:later", second == (stage == 2), "sector 6 at $3000 read: " + second);
	}

	/** ataritape (grm-1.11.16): the boot record of a cassette read the program at $2000. */
	protected void checkTape() {
		println("=== BANKDUMP BEGIN ===");
		dumpProgram();
		for (String key : new String[] { "Source", "Boot.Stages", "Boot.Stage01", "Boot.Stop" }) {
			println("BOOT " + key + " = " + info("EMUSTATE." + key));
		}
		println("=== BANKDUMP END ===");
		criterion("ATT1:entry", hasFunctionAt(0x2000) && hasSymbol(0x2000, "entry"),
			"function and label entry at $2000");
		String stage = info("EMUSTATE.Boot.Stage01");
		criterion("ATT2:records", stage.contains("read from the tape") && stage.contains("(2 records"),
			stage);
		criterion("ATT3:second", currentProgram.getListing().getInstructionAt(addr(0x2080)) != null,
			"code from the second record at $2080");
		criterion("ATT4:handler", hasFunctionAt(0x2040) && hasSymbol(0x2040, "VDSLST_handler"),
			"the Atari analyzers run on what the boot loader imports: VDSLST_handler at $2040");
	}

	/** atariirqtest (grm-1.11.24): the two handlers are functions; the timer count is not code. */
	protected void checkInterrupts() {
		println("=== BANKDUMP BEGIN ===");
		dumpProgram();
		println("=== BANKDUMP END ===");
		criterion("ATI1:setvbv", hasFunctionAt(0x2100) && hasSymbol(0x2100, "VVBLKD_handler"),
			"function and label VVBLKD_handler at $2100");
		criterion("ATI2:stored", hasFunctionAt(0x2120) && hasSymbol(0x2120, "VDSLST_handler"),
			"function and label VDSLST_handler at $2120");
		criterion("ATI3:timer", currentProgram.getListing().getInstructionAt(addr(0x2130)) == null,
			"no code at $2130, which SETVBV only stores as a timer count");
	}

	private boolean isText(long at, String type, String value) {
		var d = currentProgram.getListing().getDefinedDataAt(addr(at));
		return d != null && d.getDataType().getName().equals(type) && value.equals(d.getValue());
	}

	private boolean dataRefTo(long from, long to) {
		return currentProgram.getReferenceManager().getReference(addr(from), addr(to), 0) != null;
	}

	/** ataridltest (grm-1.11.12): the list is typed and commented, and zeros are not a list. */
	protected void checkDisplayList() {
		println("=== BANKDUMP BEGIN ===");
		dumpProgram();
		for (long a : new long[] { 0x23F0, 0x23F3, 0x23F6, 0x23F8, 0x23F9, 0x2420, 0x2423, 0x2426, 0x2429 }) {
			var d = currentProgram.getListing().getDefinedDataAt(addr(a));
			println(String.format("DLIST %04X %s | %s", a, d == null ? "-" : d.getDataType().getName(),
				eol(a)));
		}
		println("=== BANKDUMP END ===");
		criterion("ATK1:label", hasSymbol(0x23F0, "display_list"), "label display_list at $23F0");
		criterion("ATK2:screen", dataRefTo(0x23F4, 0x4000) && dataRefTo(0x2421, 0x5000),
			"$23F4 -> $4000, $2421 -> $5000");
		criterion("ATK3:jump", dataRefTo(0x23FA, 0x2420) &&
			currentProgram.getListing().getDefinedDataAt(addr(0x2429)) != null, "$23FA -> $2420");
		criterion("ATK4:notAList", currentProgram.getListing().getDefinedDataAt(addr(0x2500)) == null,
			"$2500 is all zeros and never ends");
		// $2600: three lines, a table of three words, then graphics that read as letters.
		criterion("ATL1:lines", isText(0x2600, "AtasciiString", "NEXT FILE PLEASE\n") &&
			isText(0x2611, "AtasciiString", "D1:GAME.DAT\n") &&
			isText(0x261D, "AtasciiString", "E:\n"), "$2600, $2611, $261D");
		criterion("ATL2:table", isText(0x2620, "AtasciiString", "LOAD") &&
			isText(0x2624, "AtasciiString", "SAVE") && isText(0x2628, "AtasciiString", "RUN"),
			"$2620, $2624, $2628");
		boolean graphics = true;
		for (long a = 0x262B; a < 0x263D; a++) {
			var d = currentProgram.getListing().getDefinedDataContaining(addr(a));
			graphics &= d == null || !d.getDataType().getName().startsWith("Atascii");
		}
		criterion("ATL3:graphics", graphics, "$262B-$263C is not ATASCII text");
		criterion("ATL4:screen",
			isText(0x4000, "AtariScreenString", "  A LINE OF 40 CHARACTERS".concat(" ".repeat(15))) &&
				currentProgram.getListing().getDefinedDataAt(addr(0x4028)) == null,
			"$4000 is words, $4028 is not");
		criterion("ATL5:color",
			isText(0x6000, "AtariColorScreenString", "TWENTY PER LINE     "), "$6000");
	}

	/** atariciotest (grm-1.11.8): each constant I/O call is commented, and the others are not. */
	protected void checkIoCalls() {
		println("=== BANKDUMP BEGIN ===");
		dumpProgram();
		List<String> calls = new ArrayList<>();
		for (var in : currentProgram.getListing().getInstructions(true)) {
			if (in.getMinAddress().getOffset() >= 0x2000 && in.getFlowType().isCall()) {
				calls.add(eol(in.getMinAddress().getOffset()));
				println("IOCALL " + in.getMinAddress() + " " + eol(in.getMinAddress().getOffset()));
			}
		}
		println("=== BANKDUMP END ===");
		List<String> expected = Arrays.asList("CIO OPEN #1: \"D1:GAME.DAT\", read",
			"CIO GET CHARACTERS #1: buffer $3000, 512 bytes",
			"CIO PUT RECORD #0: buffer $2190, 32 bytes", "", "",
			"Disk D1: read sector 720, buffer $3200", "Disk write, buffer $3300", "",
			"Disk read sectors from 716, buffer from $2E00");
		criterion("ATM1:calls", calls.equals(expected), calls.toString());
		criterion("ATM2:name", isText(0x2180, "AtasciiString", "D1:GAME.DAT\n"), "$2180");
	}

	/** ataribasic (grm-1.11.9): the listing, and the machine code that USR calls. */
	protected void checkBasic() {
		println("=== BANKDUMP BEGIN ===");
		dumpProgram();
		Map<Integer, Long> at = new TreeMap<>();
		for (var d : currentProgram.getListing().getDefinedData(true)) {
			long a = d.getMinAddress().getOffset();
			if ("line number".equals(eol(a))) {
				at.put((int) ((Scalar) d.getValue()).getUnsignedValue(), a);
				println("BASIC " + preComment(a).replaceAll("[^ -~]", "?"));
			}
		}
		println("=== BANKDUMP END ===");
		criterion("ATN1:lines", at.size() == 10, at.toString());
		if (at.size() != 10) {
			return;
		}
		criterion("ATN2:listing",
			preComment(at.get(10)).equals("10 REM MACHINE CODE") &&
				preComment(at.get(20)).equals("20 DIM E$(20)") &&
				preComment(at.get(40)).equals("40 X=USR(1536,A)") &&
				preComment(at.get(70)).equals("70 X=USR(1536+A)") &&
				preComment(at.get(90)).equals("90 IF A=0 THEN PRINT \"OK!\""),
			preComment(at.get(90)));
		// $14: line number 2, length 1, statement length 1, X=USR( 5, ADR( 2, string 2.
		long literal = at.get(50) + 13;
		long variable = at.get(30) + 9;
		criterion("ATN3:literal", hasFunctionAt(literal) && isInstruction(literal + 12),
			Long.toHexString(literal));
		criterion("ATN4:variable", hasFunctionAt(variable) && isInstruction(variable + 6),
			Long.toHexString(variable));
		criterion("ATN5:constant", preComment(at.get(80)).equals("80 X=USR(" + variable + ")"),
			preComment(at.get(80)));
		criterion("ATN6:page6", hasSymbol(0x0600, "usr_0600") && !hasFunctionAt(0x0600), "$0600");
		criterion("ATN7:basicOn", "253".equals(info("Retro Machines.Initial State")),
			info("Retro Machines.Initial State"));
	}

	private boolean isInstruction(long at) {
		return currentProgram.getListing().getInstructionAt(addr(at)) != null;
	}

	/** ataricart8 (grm-1.11.11): the ROM is home at $A000 and RAM below it is still RAM. */
	protected void checkCart8() {
		println("=== BANKDUMP BEGIN ===");
		dumpProgram();
		println("=== BANKDUMP END ===");
		criterion("ATF1:start", hasFunctionAt(0xA000) && hasSymbol(0xA000, "entry"),
			"function and label entry at $A000");
		criterion("ATF1:init", hasFunctionAt(0xA020) && hasSymbol(0xA020, "cart_init"),
			"function and label cart_init at $A020");
		criterion("ATF2:ramBelow", refTo(0xA010, "RAM", 0x8000, false) &&
			!currentProgram.getMemory().getBlock(addr(0x8000)).isInitialized(), refsOf(0xA010));
		criterion("ATF3:notWritable", !currentProgram.getMemory().getBlock(addr(0xA000)).isWrite(),
			"the cartridge block is read-only");
	}

	/** ataricart16 (grm-1.11.11): both halves are home, with an INIT routine in each. */
	protected void checkCart16() {
		println("=== BANKDUMP BEGIN ===");
		dumpProgram();
		println("=== BANKDUMP END ===");
		criterion("ATG1:start", hasFunctionAt(0x8000) && hasSymbol(0x8000, "entry"),
			"function and label entry at $8000");
		criterion("ATG1:inits", hasSymbol(0xA010, "cart_init") &&
			hasSymbol(0x8010, "cart_init_8000"), "cart_init at $A010, cart_init_8000 at $8010");
		criterion("ATG2:across", hasFunctionAt(0xA000) && refTo(0xA000, "RAM", 0x8005, false),
			refsOf(0xA000));
		criterion("ATG3:state", "1023".equals(info("Retro Machines.Initial State")),
			info("Retro Machines.Initial State"));
	}

	/**
	 * ataricart128 (grm-1.11.22): each call and read resolves to the bank $D500-$D5FF selected, and
	 * so do a jump table there and its handlers (grm-1.11.18).
	 */
	protected void checkCart128() {
		println("=== BANKDUMP BEGIN ===");
		dumpProgram();
		println("=== BANKDUMP END ===");
		criterion("ATJ1:machine", "machines/atarixl-cart128.map".equals(info("Retro Machine Map")),
			info("Retro Machine Map"));
		criterion("ATJ1:start", hasFunctionAt(0xA000) && hasSymbol(0xA000, "entry") &&
			hasSymbol(0xA040, "cart_init"), "entry at $A000, cart_init at $A040");
		StringBuilder first = new StringBuilder();
		boolean placed = true;
		for (int n = 0; n < 15; n++) {
			String got = bytesAt(n == 0 ? null : "CART_BANK_" + n, 0x8000, 2);
			placed &= String.format("a9 %02x", n).equals(got);
			first.append(got).append("; ");
		}
		criterion("ATJ2:everyBank", placed, first.toString());
		criterion("ATJ3:call", findOverlayRef(0xA005, "CART_BANK_3", 0x8000) != null &&
			hasInstructionAt("CART_BANK_3", 0x8000), refsOf(0xA005));
		criterion("ATJ3:masked", refTo(0xA00D, "CART_BANK_5", 0x8010, false), refsOf(0xA00D));
		criterion("ATJ3:home", baseRefCount(0xA015, 0x8000) == 1 && overlayRefCount(0xA015) == 0,
			refsOf(0xA015));
		criterion("ATJ5:dispatch", findOverlayRef(0xA063, "CART_BANK_6", 0x8110) != null &&
			findOverlayRef(0xA063, "CART_BANK_6", 0x8130) != null && overlayRefCount(0xA063) == 3 &&
			hasInstructionAt("CART_BANK_6", 0x8130), refsOf(0xA063));
		criterion("ATJ4:nmi", hasFunctionAt(0xA030) && hasSymbol(0xA030, "NMI_handler"),
			"function and label NMI_handler at $A030");
	}

	/** ataricartcopy (grm-1.11.25): the RAM a cartridge fills holds its program. */
	protected void checkCartCopy() {
		println("=== BANKDUMP BEGIN ===");
		dumpProgram();
		println("=== BANKDUMP END ===");
		criterion("ATO1:bytes", "20 00 20".equals(bytesAt(null, 0xE000, 3)) &&
			"a9 42 85".equals(bytesAt(null, 0x2000, 3)), bytesAt(null, 0xE000, 3));
		criterion("ATO2:jump", baseRefCount(0xA02B, 0xE000) == 1 &&
			currentProgram.getListing().getInstructionAt(addr(0xE003)) != null,
			refsOf(0xA02B));
		criterion("ATO5:bank", "20 00 20".equals(bytesAt(null, 0x8000, 3)) &&
			"ff ff".equals(bytesAt("CART_BANK_0", 0x8000, 2)), "bank 3 at $8000, bank 0 in an overlay");
		criterion("ATO3:call", hasFunctionAt(0x2000), "function at $2000");
		criterion("ATO4:cleared",
			!currentProgram.getMemory().getBlock(addr(0x3000)).isInitialized(), "$3000 is only cleared");
	}

	private void dumpSites(long... sites) {
		println("=== BANKDUMP BEGIN ===");
		println("MACHINE " + info("Retro Machines.Atari Machine Evidence"));
		for (long a : sites) {
			println(String.format("SITE %04X %s refs=%s eol=%s", a,
				currentProgram.getListing().getInstructionAt(addr(a)), refsOf(a), eol(a)));
		}
		println("=== BANKDUMP END ===");
	}

	/** ataribanktest (grm-1.11.6): each reference resolves to what $D301 shows at that point. */
	protected void checkBanking() {
		dumpSites(0x2000, 0x2003, 0x2006, 0x2009, 0x200C, 0x200F, 0x2017, 0x201A, 0x2022, 0x2025,
			0x202A, 0x202D, 0x2032);
		criterion("ATB1:osOffRead", refTo(0x2003, "RAM_C000", 0xC000, false), refsOf(0x2003));
		criterion("ATB1:osOffWrite", refTo(0x2006, "RAM_D800", 0xD800, true), refsOf(0x2006));
		criterion("ATB1:codeUnderOs", findOverlayRef(0x2009, "RAM_C000", 0xC100) != null &&
			hasInstructionAt("RAM_C000", 0xC100), refsOf(0x2009));
		criterion("ATB2:osBackOn", refTo(0x200F, "RAM", 0xC000, false), refsOf(0x200F));
		criterion("ATB3:basicOn", refTo(0x201A, "BASIC", 0xA000, false), refsOf(0x201A));
		criterion("ATB3:basicOff", refTo(0x2025, "RAM", 0xA000, false), refsOf(0x2025));
		criterion("ATB4:selfTest", refTo(0x202D, "SELFTEST", 0x5000, false), refsOf(0x202D));
	}

	/** atarixebanktest (grm-1.11.6): extended banks, and a switch inside a called routine. */
	protected void checkXeBanking() {
		dumpSites(0x2002, 0x2005, 0x200A, 0x200D, 0x2012, 0x2015, 0x2018, 0x201B, 0x2020);
		criterion("ATC1:bank0Call", findOverlayRef(0x2005, "XRAM_0", 0x4000) != null,
			refsOf(0x2005));
		criterion("ATC1:bank3Read", refTo(0x200D, "XRAM_3", 0x4000, false), refsOf(0x200D));
		criterion("ATC2:mainCall", baseRefCount(0x2015, 0x4000) == 1 && overlayRefCount(0x2015) == 0,
			refsOf(0x2015));
		criterion("ATC3:decInHelper", refTo(0x201B, "RAM_C000", 0xC000, false), refsOf(0x201B));
	}
}
