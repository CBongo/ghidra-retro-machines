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
// Read-only golden dump for the OPT-IN `c64-vsf` rows of the real-ROM tier
// (tools/banktest/realrom-test.sh check c64-vsf; also used by `c64-boot`), bead grm-hqa: VICE 3.x C64 snapshots (.vsf)
// imported by C64VsfSnapshotLoader with auto-analysis ON. One import yields TWO Programs when the
// snapshot has a drive module (the C64 and "<file> (1541 drive 8)"); the headless runner runs
// this postScript once per Program, so the dump holds one fenced block per Program.
//
// Emits only our own derived metadata -- block inventory, the EMUSTATE.* Program Info the loader
// recorded, the entry symbol with the mnemonic (not operands, not bytes) at it, the plate comment
// the loader wrote there, and instruction/function/symbol/Error counts. No RAM bytes.
//@category RetroMachines.Test

package dump;

import support.RealRomDumpSupport;

import ghidra.app.script.GhidraScript;
import ghidra.framework.options.Options;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Symbol;

public class C64VsfRealRomDump extends GhidraScript {

	private static final String P = "EMUSTATE.";

	@Override
	protected void run() throws Exception {
		RealRomDumpSupport out = new RealRomDumpSupport(this, currentProgram);
		Options info = currentProgram.getOptions(Program.PROGRAM_INFO);
		out.begin();
		println("REALROM language " + currentProgram.getLanguageID().getIdAsString());
		println("REALROM format " + currentProgram.getExecutableFormat());
		for (MemoryBlock b : currentProgram.getMemory().getBlocks()) {
			println("REALROM block " + b.getName() + " " + RealRomDumpSupport.fmt(b.getStart(), 4) +
				"-" + RealRomDumpSupport.fmt(b.getEnd(), 4) + " overlay=" + b.isOverlay() +
				" init=" + b.isInitialized() + " x=" + b.isExecute());
		}
		// Every EMUSTATE.* key, sorted: the capture state is machine-readable (grm-pecl) and the
		// drive Programs are visible here only through the EMUSTATE.Drive<unit>.* keys.
		for (String k : new java.util.TreeSet<>(info.getOptionNames())) {
			if (k.startsWith(P)) {
				println("REALROM info " + k.substring(P.length()) + " = " + info.getString(k, "NONE"));
			}
		}
		Address entry = null;
		for (Symbol s : currentProgram.getSymbolTable().getSymbols("entry")) {
			entry = s.getAddress();
		}
		if (entry == null) {
			println("REALROM entry NONE");
		}
		else {
			Instruction in = currentProgram.getListing().getInstructionAt(entry);
			println("REALROM entry " + RealRomDumpSupport.fmt(entry, 4) + " fn=" +
				(currentProgram.getFunctionManager().getFunctionAt(entry) != null) + " op=" +
				(in == null ? "-" : in.getMnemonicString()));
			String plate = currentProgram.getListing().getComment(CommentType.PLATE, entry);
			if (plate != null) {
				for (String line : plate.split("\n")) {
					println("REALROM plate " + line);
				}
			}
		}
		// Where a disk boot went on after each stage (C64DiskBootLoader, grm-5c93.5).
		var stages = currentProgram.getBookmarkManager().getBookmarksIterator("Note");
		while (stages.hasNext()) {
			var mark = stages.next();
			if (mark.getCategory().equals("Boot stage")) {
				Symbol s = getSymbolAt(mark.getAddress());
				println("REALROM stage " + mark.getAddress() + " " + (s == null ? "-" : s.getName()) +
					" " + mark.getComment());
			}
		}
		int errors = 0;
		var bi = currentProgram.getBookmarkManager().getBookmarksIterator("Error");
		while (bi.hasNext()) {
			bi.next();
			errors++;
		}
		println("REALROM count instructions " + currentProgram.getListing().getNumInstructions());
		println("REALROM count functions " + currentProgram.getFunctionManager().getFunctionCount());
		println("REALROM count symbols " + currentProgram.getSymbolTable().getNumSymbols());
		println("REALROM count bookmarks.error " + errors);
		out.end();
	}
}
