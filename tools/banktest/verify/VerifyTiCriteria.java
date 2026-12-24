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
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;

public class VerifyTiCriteria extends VerifyBase {

	VerifyTiCriteria(GhidraScript script, Verdict verdict) {
		super(script, verdict);
	}

	private String info(String key) {
		return currentProgram.getOptions(Program.PROGRAM_INFO).getString(key, "<none>");
	}

	private void dumpProgram() {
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
			if (b.getCategory().equals("TI cartridge")) {
				println("MARK " + b.getAddress() + " " + b.getTypeString() + " " + b.getComment());
			}
		}
		for (var f : currentProgram.getFunctionManager().getFunctions(true)) {
			println("FUNC " + f.getEntryPoint() + " " + f.getName() + " " + f.getBody());
		}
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

	private void checkPages() {
		criterion("TIB1:table", hasFunctionAt(0x6100) && hasSymbol(0x6100, "XML_70") &&
			hasFunctionAt(0x6120) && hasSymbol(0x6120, "XML_71"), "XML_70 at >6100, XML_71 at >6120");
		criterion("TIB2:tableEnds", !hasFunctionAt(0x6130), "no function after the end of the table");
		var one = currentProgram.getFunctionManager().getFunctionAt(overlayAddr("CART_PAGE_1", 0x6100));
		criterion("TIB3:page1", one != null && one.getName().equals("PAGE_ONE") &&
			hasInstructionAt("CART_PAGE_1", 0x6104), "PAGE_ONE in CART_PAGE_1: " + one);
		String grom = info("Retro Machines.TI Cartridge GROM");
		criterion("TIB5:grom", grom.contains("6144 bytes, programs \"TABLE GAME\""), grom);
	}
}
