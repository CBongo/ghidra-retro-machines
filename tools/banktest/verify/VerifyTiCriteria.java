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
// Criteria for the TI-99/4A cartridge fixtures (bead grm-1.12.5), a sibling family of
// VerifyAtariCriteria; see VerifyBase for the arrangement. Fixture contract from mkticarttest.py.

package verify;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Bookmark;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Reference;

public class VerifyTiCriteria extends VerifyBase {

	VerifyTiCriteria(GhidraScript script, Verdict verdict) {
		super(script, verdict);
	}

	private String info(String key) {
		return currentProgram.getOptions(Program.PROGRAM_INFO).getString(key, "<none>");
	}

	private void dumpProgram() {
		dumpProgram(() -> { /* nothing more */ });
	}

	private void dumpProgram(Runnable more) {
		println("=== BANKDUMP BEGIN ===");
		println("FORMAT " + currentProgram.getExecutableFormat() + " language=" +
			currentProgram.getLanguageID() + " map=" + info("Retro Machine Map"));
		println("CARTRIDGE " + info("Retro Machines.TI Cartridge"));
		println("GROM " + info("Retro Machines.TI Cartridge GROM"));
		for (MemoryBlock m : currentProgram.getMemory().getBlocks()) {
			println("MAP " + describeBlock(m) + " init=" + m.isInitialized());
		}
		var marks = currentProgram.getBookmarkManager().getBookmarksIterator();
		while (marks.hasNext()) {
			Bookmark b = marks.next();
			if (b.getCategory().equals("TI cartridge") || b.getCategory().equals("TI program")) {
				println("MARK " + b.getAddress() + " " + b.getTypeString() + " " + b.getComment());
			}
		}
		for (var f : currentProgram.getFunctionManager().getFunctions(true)) {
			println("FUNC " + f.getEntryPoint() + " " + f.getName() + " " + f.getBody());
		}
		more.run();
		println("=== BANKDUMP END ===");
	}

	/** ticart8: both programs and the interrupt routine; the bad power-up list is ignored. */
	protected void checkHeader() {
		dumpProgram();
		criterion("TIA1:map", "machines/ti994a.map".equals(info("Retro Machine Map")),
			info("Retro Machine Map"));
		criterion("TIA2:first", hasFunctionAt(0x6100) && hasSymbol(0x6100, "FIRST"),
			"function and label FIRST at >6100");
		criterion("TIA2:second", hasFunctionAt(0x6180) && hasSymbol(0x6180, "GAME_TWO"),
			"function and label GAME_TWO at >6180, from the odd address >6181");
		criterion("TIA3:interrupt", hasFunctionAt(0x6200) && hasSymbol(0x6200, "interrupt"),
			"function and label interrupt at >6200");
		criterion("TIA4:called", hasFunctionAt(0x6140), "the routine that FIRST calls");
		MemoryBlock rom = currentProgram.getMemory().getBlock(addr(0x6000));
		criterion("TIA5:block", rom.getName().equals("CART_ROM") && !rom.isWrite() &&
			rom.getSize() == 0x2000, describeBlock(rom));
	}

	/** titable: the entry table of page 0, page 1 found beside it as an overlay, the GROM reported. */
	protected void checkTable() {
		dumpProgram();
		checkPages();
		String from = info("Retro Machines.TI Cartridge");
		criterion("TIB4:secondPage", from.contains("page 1 from titable.d"), from);
	}

	/** tipack: the same cartridge in a package. */
	protected void checkPackage() {
		dumpProgram();
		checkPages();
	}

	/** tiinline (grm-1.12.23): the words after each call are data, and the code goes on after them. */
	protected void checkInline() {
		dumpProgram();
		var listing = currentProgram.getListing();
		for (long[] c : new long[][] { { 0x6104, 0x6108, 3 }, { 0x610E, 0x6112, 1 },
			{ 0x6114, 0x6118, 1 }, { 0x611A, 0x611E, 1 } }) {
			boolean words = true;
			for (int i = 0; i < c[2]; i++) {
				var d = listing.getDefinedDataAt(addr(c[1] + 2 * i));
				words &= d != null && d.getLength() == 2;
			}
			long next = c[1] + 2 * c[2];
			criterion(String.format("TIC1:%04X", c[0]),
				words && listing.getInstructionAt(addr(next)) != null,
				c[2] + String.format(" word(s), then code at >%04X", next));
		}
		criterion("TIC2:none", listing.getInstructionAt(addr(0x6124)) != null,
			"code right after a call without words");
		criterion("TIC4:noErrors", currentProgram.getBookmarkManager().getBookmarkCount("Error") == 0,
			"no error is left on the words");
		var body = currentProgram.getFunctionManager().getFunctionAt(addr(0x6100)).getBody();
		criterion("TIC3:body", body.contains(addr(0x6126)) && !body.contains(addr(0x6108)),
			"the function has the code after the calls and not the words: " + body);
	}

	/** tilinks (grm-1.12.14): what the word after each call picks, and the file control block. */
	protected void checkLinks() {
		dumpProgram(() -> {
			for (var i : currentProgram.getListing().getInstructions(true)) {
				String text = i.getComment(CommentType.EOL);
				if (text != null) {
					println("NOTE " + i.getAddress() + " " + text);
				}
			}
			for (var d : currentProgram.getListing().getDefinedData(addr(0x6300), true)) {
				if (d.getAddress().getOffset() < 0x6400) {
					println("DATA " + d.getAddress() + " " + d.getDataType().getName() + " " + d.getLength() + " " +
						d.getComment(CommentType.EOL));
				}
			}
		});
		checkLink(0x6104, "link: DSRLNK, call the device named in the PAB");
		checkLink(0x610A, "link: GPLLNK >0034: ACCEPT_TONE, sound for a good answer");
		checkLink(0x6110, "link: XMLLNK >0600: FADD, FAC = ARG + FAC");
		checkLink(0x6116, null);
		checkLink(0x611C, "link: DSRLNK, call the device named in the PAB");
		criterion("TIX2:after", currentProgram.getListing().getInstructionAt(addr(0x6128)) != null,
			"the code goes on after the last word");
		var pab = currentProgram.getListing().getDefinedDataAt(addr(0x6300));
		var name = currentProgram.getListing().getDefinedDataAt(addr(0x630A));
		criterion("TIX3:pab", pab != null && pab.getDataType().getName().equals("TI_PAB") &&
			hasSymbol(0x6300, "PAB_DSK1_UTIL1"), "TI_PAB with the label PAB_DSK1_UTIL1");
		criterion("TIX4:name", name != null && "DSK1.UTIL1".equals(name.getValue()), "the name is a string");
	}

	private void checkLink(long at, String wanted) {
		String text = currentProgram.getListing().getInstructionAt(addr(at)).getComment(CommentType.EOL);
		criterion(String.format("TIX1:%04X", at), java.util.Objects.equals(wanted, text), String.valueOf(text));
	}

	private void dumpText() {
		dumpProgram(() -> {
			for (var d : currentProgram.getListing().getDefinedData(true)) {
				if (d.hasStringValue()) {
					println("TEXT " + d.getAddress() + " " + d.getDataType().getName() + " " + d.getLength());
				}
			}
		});
	}

	private void checkTextAt(String id, long at, String type, String text) {
		var d = currentProgram.getListing().getDefinedDataAt(addr(at));
		criterion(String.format("%s:%04X", id, at), text == null ? d == null || !d.hasStringValue()
				: d != null && d.getDataType().getName().equals(type) && text.equals(d.getValue()),
			d == null ? "nothing" : d.getDataType().getName() + " " + d.getValue());
	}

	/** titext (grm-1.12.16): text that a call or a byte gives the length of, and none in graphics. */
	protected void checkText() {
		dumpText();
		checkTextAt("TIY1", 0x6300, "string", "PRESS START");
		checkTextAt("TIY1", 0x6320, "TiScreenString", "GAME OVER");
		checkTextAt("TIY2", 0x6340, null, null);
		checkTextAt("TIY1", 0x6360, "PascalString255", "HIGH SCORE");
		checkTextAt("TIY1", 0x6380, "TiScreenPascalString", "BAD VALUE");
		checkTextAt("TIY2", 0x63A0, null, null);
		checkTextAt("TIY2", 0x63C0, null, null);
	}

	/** tigtext (grm-1.12.16): the texts of FMT and MOVE. */
	protected void checkGromText() {
		dumpText();
		checkTextAt("TIZ1", 0x6034, "string", "/ ");
		checkTextAt("TIZ2", 0x6037, null, null);
		checkTextAt("TIZ1", 0x603B, "TiScreenString", "NEW RECORD!");
		checkTextAt("TIZ1", 0x6100, "string", "PLAY AGAIN?");
		checkTextAt("TIZ2", 0x6120, null, null);
		checkTextAt("TIZ1", 0x6140, "PascalString255", "SCREENS");
	}

	private long context(String register, long at) {
		var v = currentProgram.getProgramContext()
				.getValue(currentProgram.getRegister(register), addr(at), false);
		return v == null ? -1 : v.longValue();
	}

	private void dumpWorkspaces() {
		for (var f : currentProgram.getFunctionManager().getFunctions(true)) {
			println(String.format("WP %s %04X %s", f.getEntryPoint(),
				context("WP", f.getEntryPoint().getOffset()), f.getCallingConventionName()));
		}
		for (var i : currentProgram.getListing().getInstructions(true)) {
			long at = i.getAddress().getOffset();
			if (context("wsAlt", at) > 0 || context("sal", at) > 0 || context("cr0", at) > 0) {
				println("USES " + i.getAddress() + " " + i);
			}
		}
	}

	/** tiwork (grm-1.12.11): vectors, WP at entries, both register files, and a jump table. */
	protected void checkWorkspaces() {
		dumpProgram(this::dumpWorkspaces);
		var callee = currentProgram.getFunctionManager().getFunctionAt(addr(0x6190));
		criterion("TID1:vector", callee != null &&
			callee.getCallingConventionName().equals("__blwp") && context("WP", 0x6190) == 0x8320,
			"the BLWP routine at >6190 has WP >8320");
		criterion("TID2:caller", context("cr0", 0x6108) == 1 && context("cw1", 0x6108) == 1 &&
			context("cr1", 0x6108) != 1, "the BLWP reads R0 and writes R1 of its caller");
		criterion("TID3:second", context("wsAlt", 0x6146) == 1 && context("wsAlt", 0x614E) != 1,
			"the code between the two LWPIs has its own registers");
		criterion("TID4:alias", context("sal", 0x6110) == 1, "MOV @>8302,R3 reads R1");
		boolean all = true;
		for (long at : new long[] { 0x6230, 0x6234, 0x6238, 0x623C }) {
			all &= currentProgram.getListing().getInstructionAt(addr(at)) != null;
		}
		criterion("TID5:table", all, "the four targets of the jump table are code");
		criterion("TID6:noErrors",
			currentProgram.getBookmarkManager().getBookmarkCount("Error") == 0, "no error bookmarks");
	}

	/** tiports (grm-1.12.13): a comment on each constant port access, and none on the others. */
	protected void checkPorts() {
		int[] count = new int[2];
		StringBuilder all = new StringBuilder();
		dumpProgram(() -> {
			for (var i : currentProgram.getListing().getInstructions(true)) {
				String text = i.getComment(CommentType.EOL);
				if (text != null && text.startsWith("port: ")) {
					println("PORT " + i.getAddress() + " " + text);
					all.append(text).append('\n');
					count[i.getAddress().getOffset() < 0x6200 ? 0 : 1]++;
				}
			}
		});
		for (String wanted : new String[] { "video RAM address >0300, write", "video register 7 = >17",
			"GROM address >6012", "tone 1 period 254, 440 Hz", "speak external",
			"CRU bits 18 to 20, KEY_COLUMN_0 to KEY_COLUMN_2", "bit 0 of card >1100, DISK_CARD_ROM" }) {
			criterion("TIE1:" + wanted.replace(' ', '_'), all.indexOf(wanted) >= 0, wanted);
		}
		criterion("TIE2:constant", count[0] == 9, count[0] + " comments on constant accesses");
		criterion("TIE3:notConstant", count[1] == 0, count[1] + " comments on the others");
	}

	/** tihelper (grm-1.12.24): the comment is on the call when the caller gives the address. */
	protected void checkHelpers() {
		dumpProgram(() -> {
			for (var i : currentProgram.getListing().getInstructions(true)) {
				String text = i.getComment(CommentType.EOL);
				if (text != null && text.startsWith("port: ")) {
					println("PORT " + i.getAddress() + " " + text);
				}
			}
		});
		checkPort(0x6108, "video RAM address >0300, write"); // BL, R0
		checkPort(0x610C, "video RAM address >0345, read"); // BL, a word after the call
		checkPort(0x6116, "video RAM address >0360, write"); // BLWP
		checkPort(0x611A, "video RAM address >0360, write"); // R0 is still known
		checkPort(0x6122, null); // not constant
		checkPort(0x6126, null); // the same for every caller, so it is at >6286
		checkPort(0x6286, "video RAM address >0380, write");
		checkPort(0x612A, null); // it is not certain that the routine returns
	}

	/** tihook (grm-1.12.15): the constant routine is a named function, the computed one is not. */
	protected void checkHook() {
		dumpProgram();
		criterion("TIG1:constant", hasFunctionAt(0x6200) && hasSymbol(0x6200, "interrupt_hook") &&
			context("WP", 0x6200) == 0x83E0, "function interrupt_hook at >6200 with WP >83E0");
		checkPort(0x6108, "interrupt hook, routine at >6200");
		checkPort(0x6114, null);
		checkPort(0x6118, "interrupt hook off");
		criterion("TIG2:computed", !hasFunctionAt(0x6220), "no function at >6220");
		criterion("TIG3:zero", !hasFunctionAt(0), "no function at 0");
	}

	private void checkPort(long at, String wanted) {
		var ins = currentProgram.getListing().getInstructionAt(addr(at));
		String text = ins == null ? "no code" : ins.getComment(CommentType.EOL);
		criterion(String.format("TIF1:%04X", at),
			wanted == null ? text == null : ("port: " + wanted).equals(text), String.valueOf(text));
	}

	private void dumpGrom() {
		dumpProgram(() -> {
			println("ENTRIES " + info("Retro Machines.TI GROM"));
			for (var i : currentProgram.getListing().getInstructions(true)) {
				if (!eol(i.getMinAddress().getOffset()).isEmpty()) {
					println("NOTE " + i.getMinAddress() + " " + eol(i.getMinAddress().getOffset()));
				}
			}
		});
		criterion("TIJ1:map", "machines/ti994a-grom.map".equals(info("Retro Machine Map")),
			info("Retro Machine Map"));
	}

	/** tigrom (grm-1.12.7): both chips, the three address spaces, CASE, FMT and XML. */
	protected void checkGrom() {
		dumpGrom();
		criterion("TIJ2:chips", hasSymbol(0x6100, "GROM_GAME") && hasFunctionAt(0x6100) &&
			hasSymbol(0x6150, "SUB") && hasSymbol(0x8030, "SECOND"), "GROM_GAME, SUB and SECOND");
		var factory = currentProgram.getAddressFactory();
		var pad = currentProgram.getMemory().getBlock(factory.getAddressSpace("cpu").getAddress(0x8300));
		var video = currentProgram.getMemory().getBlock(factory.getAddressSpace("vram").getAddress(0));
		criterion("TIJ3:spaces", pad != null && pad.getName().equals("SCRATCHPAD") && video != null &&
			video.getName().equals("VIDEO_RAM"), "scratchpad in cpu and video RAM in vram");
		var body = currentProgram.getFunctionManager().getFunctionAt(addr(0x6100)).getBody();
		criterion("TIJ4:case", body.contains(addr(0x6118)) && body.contains(addr(0x611c)) &&
			body.contains(addr(0x6120)), "all three targets of CASE: " + body);
		criterion("TIJ5:rom", eol(0x610e).equals("xml: machine code at >6100, from >6010"), eol(0x610e));
		criterion("TIJ6:ram", eol(0x610c).equals("xml: machine code at the address in >8300"), eol(0x610c));
		criterion("TIJ7:text", currentProgram.getListing().getInstructionAt(addr(0x6156)) != null &&
			currentProgram.getListing().getInstructionAt(addr(0x6154)) == null,
			"FMT goes on after its text, which is not code");
	}

	private void dumpFlow() {
		dumpFlow(() -> { /* nothing more */ });
	}

	private void dumpFlow(Runnable more) {
		dumpProgram(() -> {
			more.run();
			for (var i : currentProgram.getListing().getInstructions(true)) {
				StringBuilder to = new StringBuilder();
				for (var r : i.getReferencesFrom()) {
					if (r.getReferenceType().isFlow()) {
						to.append(' ').append(r.getReferenceType()).append(' ').append(r.getToAddress())
								.append(r.isPrimary() ? "*" : "");
					}
				}
				String note = i.getComment(CommentType.EOL);
				if (to.length() > 0 || note != null) {
					println("FLOW " + i.getMinAddress() + to + (note == null ? "" : " ; " + note));
				}
			}
		});
	}

	private boolean calls(ghidra.program.model.address.Address from, ghidra.program.model.address.Address to) {
		for (var r : currentProgram.getReferenceManager().getReferencesFrom(from)) {
			if (r.getReferenceType().isCall() && r.isPrimary() && r.getToAddress().equals(to)) {
				return true;
			}
		}
		return false;
	}

	/** tipage16 (grm-1.12.10): the code goes on in the other page, and comes back. */
	protected void checkPaged16() {
		dumpFlow();
		String one = "CART_PAGE_B1";
		criterion("TIK1:map", "machines/ti994a-paged16k.map".equals(info("Retro Machine Map")),
			info("Retro Machine Map"));
		criterion("TIK2:over", calls(addr(0x6104), overlayAddr(one, 0x6108)) &&
			hasInstructionAt(one, 0x6108), ">6104 of page 0 goes on at >6108 of page 1");
		criterion("TIK3:notHere", currentProgram.getListing().getInstructionAt(addr(0x6108)) == null &&
			!hasFunctionAt(0x7000) && !hasInstructionAt(one, 0x6110), "nothing at >6108 of page 0, nor what it would call");
		criterion("TIK4:back", calls(overlayAddr(one, 0x610C), addr(0x6110)) && hasFunctionAt(0x6110),
			">610C of page 1 goes on at >6110 of page 0");
		criterion("TIK5:ownPage", calls(overlayAddr(one, 0x6108), overlayAddr(one, 0x7100)) &&
			!hasFunctionAt(0x7100), "the call in page 1 is to page 1");
		criterion("TIK6:kept", currentProgram.getListing().getInstructionAt(addr(0x6206)) != null,
			"the routine that both pages have stays in one piece");
	}

	/** tipage12 (grm-1.12.10): calls from the fixed 4K to the page that was selected last. */
	protected void checkPaged12() {
		dumpFlow();
		String one = "CART_PAGE_B1";
		criterion("TIL1:map", "machines/ti994a-paged12k.map".equals(info("Retro Machine Map")),
			info("Retro Machine Map"));
		criterion("TIL2:start", calls(addr(0x6104), addr(0x7100)), "page 0 at the start");
		criterion("TIL3:store", calls(addr(0x6110), overlayAddr(one, 0x7100)), "page 1 after CLR @>6002");
		criterion("TIL4:helper0", calls(addr(0x611C), addr(0x7120)), "page 0 after a routine selects it");
		criterion("TIL5:helper1", calls(addr(0x6124), overlayAddr(one, 0x7120)), "page 1 after a routine selects it");
		criterion("TIL6:unknown", calls(addr(0x61C2), addr(0x7140)) &&
			!calls(addr(0x61C2), overlayAddr(one, 0x7140)), "left alone where both pages are possible");
	}

	private int wordAt(long at) {
		try {
			return currentProgram.getMemory().getShort(addr(at)) & 0xFFFF;
		}
		catch (ghidra.program.model.mem.MemoryAccessException e) {
			return -1;
		}
	}

	private void dumpFile() {
		dumpFlow(() -> {
			println("FILE " + info("Retro Machines.TI Program"));
			for (var it = currentProgram.getRelocationTable().getRelocations(); it.hasNext();) {
				var r = it.next();
				println("RELOC " + r.getAddress() + " " + r.getSymbolName() + " " + r.getStatus());
			}
		});
	}

	/** tijump (grm-1.12.37): a jump through a table of three addresses, whose length no code tells. */
	protected void checkJumpTable() {
		dumpFlow();
		int computed = 0;
		for (Reference r : currentProgram.getReferenceManager().getReferencesFrom(addr(0x6206))) {
			computed += r.getReferenceType().isComputed() ? 1 : 0;
		}
		criterion("TJT1:targets", computed == 3 && currentProgram.getListing().getInstructionAt(addr(0x6330)) != null,
			computed + " targets");
		Function f = currentProgram.getFunctionManager().getFunctionAt(addr(0x6200));
		criterion("TJT2:body", f != null && f.getBody().contains(addr(0x6330)), "the cases are in the function");
		criterion("TJT3:table", wordAt(0x6304) == 0x6330 &&
			currentProgram.getListing().getDefinedDataAt(addr(0x6304)) != null &&
			currentProgram.getListing().getDefinedDataAt(addr(0x6306)) == null, "three words of data");
	}

	/** tifar (grm-1.12.33): calls into the other page through routines that take a word. */
	protected void checkFarCalls() {
		dumpFlow();
		String one = "CART_PAGE_B1";
		criterion("TFC1:address", calls(addr(0x6104), overlayAddr(one, 0x7000)) && wordAt(0x6108) == 0x7000 &&
			currentProgram.getListing().getInstructionAt(addr(0x610A)) != null,
			">6104 calls >7000 of page 1, and goes on after the word");
		criterion("TFC2:table", calls(overlayAddr(one, 0x7002), addr(0x7180)) && hasFunctionAt(0x7180) &&
			hasInstructionAt(one, 0x7008), ">7002 of page 1 calls number 1 of page 0's table");
	}

	/** ticode (grm-1.12.29): machine code that the cartridge's GROM copies to the scratchpad and to >A000. */
	protected void checkGromCode() {
		dumpFlow(() -> {
			// The blocks and functions say it all.
		});
		criterion("TGC1:ram", hasFunctionAt(0xA000) &&
			hasInstructionAt(currentProgram.getAddressFactory().getDefaultAddressSpace().getName(), 0xA006),
			"function at >A000, decoded past its call");
		criterion("TGC2:scratchpad", hasInstructionAt("GROM_CODE_6080", 0x8304), "code in overlay GROM_CODE_6080");
	}

	/** tiimage1 (grm-1.12.8): both files of a split program, and a call to an Editor/Assembler routine. */
	protected void checkImage() {
		dumpFile();
		criterion("TIM1:start", hasFunctionAt(0xA000) && hasSymbol(0xA000, "start"), "function start at >A000");
		criterion("TIM2:second", hasFunctionAt(0xA110) && wordAt(0xA110) == 0x04C1,
			"the routine in the second file, called from the first");
		criterion("TIM3:vsbw", hasSymbol(0x210C, "VSBW"), "VSBW at >210C");
	}

	/** tibasic (grm-1.12.17): the lines of a TI BASIC program, moved to end at >FFE7. */
	protected void checkBasic() {
		dumpFile();
		int first = 0xFFE8 - (10 + 14 + 8 + 3);
		criterion("TBA1:line10", "10 CALL CLEAR".equals(preComment(first)), preComment(first));
		criterion("TBA2:line20", "20 IF A$=\"HI\" THEN 40".equals(preComment(first + 10)), preComment(first + 10));
		criterion("TBA3:end", "40 END".equals(preComment(0xFFE5)), preComment(0xFFE5));
	}

	/** tixbasic (grm-1.12.17): CALL LINK to code in the file, to code that CALL LOAD writes, and elsewhere. */
	protected void checkBasicLink() {
		dumpFile();
		criterion("TBL1:inFile", hasFunctionAt(0xFF80) && hasSymbol(0xFF80, "link_GO"), "link_GO at >FF80");
		criterion("TBL2:poked", hasFunctionAt(0x2500) && hasSymbol(0x2500, "link_LOW"), "link_LOW at >2500");
		criterion("TBL3:noVsbw", !hasSymbol(0x210C, "VSBW"), "no Editor/Assembler routines");
	}

	/** tixhidden (grm-1.12.39): code that the program's first routine copies to low RAM. */
	protected void checkBasicHidden() {
		dumpFile();
		criterion("TBH1:mover", hasFunctionAt(0xFF30) && hasSymbol(0xFF30, "link_A"), "link_A at >FF30");
		criterion("TBH2:copied", hasFunctionAt(0x24F4) && hasSymbol(0x24F4, "link_TON"), "link_TON at >24F4");
		criterion("TBH3:unused", hasFunctionAt(0x2502) && hasSymbol(0x2502, "link_TOFF"),
			"link_TOFF at >2502, which no line starts");
		criterion("TBH4:names", hasSymbol(0x2020, "VSBW") && !hasSymbol(0x210C, "VSBW"), "VSBW at >2020");
		criterion("TBH5:word", currentProgram.getListing().getInstructionAt(addr(0x24FE)) == null &&
			currentProgram.getListing().getInstructionAt(addr(0x2500)) != null, "the word after XMLLNK is data");
	}

	/** tixload (grm-1.12.41): object code in the file XOBJ, which the program loads. */
	protected void checkBasicLoad() {
		dumpFile();
		criterion("TBO1:name", hasFunctionAt(0x24F6) && hasSymbol(0x24F6, "link_MYSUB"), "link_MYSUB at >24F6");
		criterion("TBO2:relocated", wordAt(0x24F8) == 0x24FC, "B @>0008 is B @>24FC");
		criterion("TBO3:pointers", wordAt(0x2002) == 0x2500 && wordAt(0x2004) == 0x3FF8, "free from >2500, names from >3FF8");
	}

	private String preComment(int at) {
		return currentProgram.getListing().getComment(CommentType.PRE, addr(at));
	}

	/** TIDISK2 (grm-1.12.9): the second file of a program, on its own. It has no start address. */
	protected void checkLaterFile() {
		dumpFile();
		criterion("TIM4:later", wordAt(0xA110) == 0x04C1 && !hasSymbol(0xA100, "start"),
			"the second file's bytes, and no start");
	}

	/** tiobject (grm-1.12.8): relocation, names from the Editor/Assembler and from elsewhere, a definition. */
	protected void checkObject() {
		dumpFile();
		criterion("TIO1:def", hasFunctionAt(0xA000) && hasSymbol(0xA000, "START"), "function START at >A000");
		criterion("TIO2:ref", wordAt(0xA002) == 0x2110 && wordAt(0xA006) == 0x2110, "both uses of VMBW are >2110");
		criterion("TIO3:relocated", wordAt(0xA00E) == 0xA012 && hasFunctionAt(0xA012), "BL @>0012 is BL @>A012");
		criterion("TIO4:missing", wordAt(0xA00A) == 0 &&
			currentProgram.getRelocationTable().hasRelocation(addr(0xA00A)), "OTHER stays 0 and is on record");
	}

	private void checkPages() {
		criterion("TIB1:table", hasFunctionAt(0x6100) && hasSymbol(0x6100, "XML_70") &&
			hasFunctionAt(0x6120) && hasSymbol(0x6120, "XML_71"), "XML_70 at >6100, XML_71 at >6120");
		criterion("TIB2:tableEnds", !hasFunctionAt(0x6130), "no function after the end of the table");
		var one = currentProgram.getFunctionManager().getFunctionAt(overlayAddr("CART_PAGE_B1", 0x6100));
		criterion("TIB3:page1", one != null && one.getName().equals("PAGE_ONE") &&
			hasInstructionAt("CART_PAGE_B1", 0x6104), "PAGE_ONE in CART_PAGE_B1: " + one);
		String grom = info("Retro Machines.TI Cartridge GROM");
		criterion("TIB5:grom", grom.contains("6144 bytes, programs \"TABLE GAME\""), grom);
	}
}
