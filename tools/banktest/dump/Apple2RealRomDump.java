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
// Read-only golden dump for the Apple II rows of the real-ROM tier (bead grm-1.10.18;
// tools/banktest/realrom-test.sh, platform `apple2`). Derived from C64RealRomDump.java, minus
// everything C64-specific (the fixed C64 blocks and KERNAL symbols, BIT-skip and decrypt/copy
// outcome counts, Forth words).
//
// Emits a BOUNDED, NORMALIZED, COPYRIGHT-SAFE block between === REALROM BEGIN === and
// === REALROM END === holding only our own derived analysis metadata (counts, addresses, block
// names, analyzer messages, symbol names) -- never program bytes or instruction text. The
// platform-neutral lines keep RealRomDump's spelling (program/sha256/map/block/count/sample.*).
//
// Apple II specifics: the blocks the program bytes landed in (file-backed blocks, counted for
// undefined bytes), soft-switch (C0xx) reference census, the bank-comment sample from
// AppleBankingAnalyzer, and the count of strings AppleStringAnalyzer typed.
//@category RetroMachines.Test

package dump;

import support.RealRomDumpSupport;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Iterator;
import java.util.List;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Bookmark;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Reference;

public class Apple2RealRomDump extends GhidraScript {

	private static final int SAMPLE_BANKCOMMENTS = 100;
	private static final int SAMPLE_WARNINGS = 100;
	private static final int SAMPLE_NOTES = 100;
	private static final int SAMPLE_SYMBOLS = 40;
	private static final int SAMPLE_SWITCHES = 60;
	private static final int SAMPLE_ENTRIES = 20;

	@Override
	protected void run() throws Exception {
		RealRomDumpSupport out = new RealRomDumpSupport(this, currentProgram);

		List<String> blocks = new ArrayList<>();
		int blocksOverlay = 0;
		long loadedBytes = 0;
		long undefinedBytes = 0;
		for (MemoryBlock block : currentProgram.getMemory().getBlocks()) {
			if (block.isOverlay()) {
				blocksOverlay++;
			}
			boolean fromFile = block.isInitialized() && !block.getSourceInfos().isEmpty() &&
				block.getSourceInfos().get(0).getFileBytes().isPresent();
			blocks.add("block " + block.getName() + " " + fmt(block.getStart()) + "-" +
				fmt(block.getEnd()) + " overlay=" + block.isOverlay() + " file=" + fromFile);
			if (fromFile) {
				loadedBytes += block.getSize();
				for (CodeUnit cu : currentProgram.getListing()
						.getCodeUnits(new AddressSet(block.getStart(), block.getEnd()), true)) {
					if (cu instanceof Data d && !d.isDefined()) {
						undefinedBytes += cu.getLength();
					}
				}
			}
		}

		List<String> bankComments = new ArrayList<>();
		List<String> switchLines = new ArrayList<>();
		long instrCount = 0;
		long switchRefs = 0;
		InstructionIterator instrs = currentProgram.getListing().getInstructions(true);
		while (instrs.hasNext()) {
			Instruction instr = instrs.next();
			Address at = instr.getMinAddress();
			instrCount++;
			String eol = currentProgram.getListing().getComment(CommentType.EOL, at);
			if (eol != null && eol.contains("bank ->")) {
				bankComments.add(fmt(at) + " " + eol);
			}
			for (Reference r : instr.getReferencesFrom()) {
				if (r.isMemoryReference() && !r.getReferenceType().isFlow()) {
					long off = r.getToAddress().getOffset();
					if (off >= 0xC000L && off <= 0xC0FFL) {
						switchRefs++;
						switchLines.add(fmt(at) + " -> " + fmt(r.getToAddress()) + " " +
							r.getReferenceType());
					}
				}
			}
		}
		long stringCount = 0;
		for (Data d : currentProgram.getListing().getDefinedData(true)) {
			if (d.getDataType().getName().toLowerCase().contains("string")) {
				stringCount++;
			}
		}

		List<String> warnings = new ArrayList<>();
		List<String> notes = new ArrayList<>();
		long warningCount = 0;
		long noteCount = 0;
		Iterator<Bookmark> bms = currentProgram.getBookmarkManager().getBookmarksIterator();
		while (bms.hasNext()) {
			Bookmark bm = bms.next();
			String line = fmt(bm.getAddress()) + " [" + bm.getCategory() + "] " + bm.getComment();
			if ("Warning".equals(bm.getTypeString())) {
				warningCount++;
				warnings.add(line);
			}
			else if ("Note".equals(bm.getTypeString())) {
				noteCount++;
				notes.add(line);
			}
		}

		// Entry points inside the loaded program only: the descriptor's ROM monitor adds ~100 of its own.
		List<String> entries = new ArrayList<>();
		for (Address a : currentProgram.getSymbolTable().getExternalEntryPointIterator()) {
			MemoryBlock mb = currentProgram.getMemory().getBlock(a);
			if (mb != null && !mb.getSourceInfos().isEmpty() &&
				mb.getSourceInfos().get(0).getFileBytes().isPresent()) {
				entries.add(fmt(a));
			}
		}
		List<String> symbols = out.deliberateSymbols(4, true);
		long symbolCount = symbols.size();
		long functionCount = currentProgram.getFunctionManager().getFunctionCount();

		Collections.sort(blocks);
		Collections.sort(bankComments);
		Collections.sort(warnings);
		Collections.sort(notes);
		Collections.sort(switchLines);
		Collections.sort(entries);

		out.begin();
		println("REALROM map " + out.mapPath());
		for (String line : blocks) {
			println("REALROM " + line);
		}
		println("REALROM count blocks.total " + blocks.size());
		println("REALROM count blocks.overlay " + blocksOverlay);
		println("REALROM count instructions " + instrCount);
		println("REALROM count functions " + functionCount);
		println("REALROM count loaded.bytes " + loadedBytes);
		println("REALROM count loaded.undefinedBytes " + undefinedBytes);
		println("REALROM count strings " + stringCount);
		println("REALROM count softswitch.refs " + switchRefs);
		println("REALROM count bankComments " + bankComments.size());
		println("REALROM count warnings " + warningCount);
		println("REALROM count notes " + noteCount);
		println("REALROM count symbols " + symbolCount);
		out.emitSample("sample.entry", entries, SAMPLE_ENTRIES);
		out.emitSample("sample.softswitch", switchLines, SAMPLE_SWITCHES);
		out.emitSample("sample.bankcomment", bankComments, SAMPLE_BANKCOMMENTS);
		out.emitSample("sample.warn", warnings, SAMPLE_WARNINGS);
		out.emitSample("sample.note", notes, SAMPLE_NOTES);
		out.emitSample("sample.symbol", symbols, SAMPLE_SYMBOLS);
		out.end();
	}

	private String fmt(Address addr) {
		return RealRomDumpSupport.fmt(addr, 4);
	}
}
