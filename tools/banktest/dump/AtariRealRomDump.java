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
// Read-only golden dump for the Atari 8-bit rows of the real-ROM tier (bead grm-1.11.14;
// tools/banktest/realrom-test.sh, platform `atari8`). Same shape as Apple2RealRomDump.java. It is a
// separate script, not a subclass, because the runner's cache key covers only the script it runs.
//
// Emits a BOUNDED, NORMALIZED, COPYRIGHT-SAFE block between === REALROM BEGIN === and
// === REALROM END === holding only our own derived analysis metadata (counts, addresses, block
// names, analyzer messages, symbol names) -- never program bytes or instruction text.
//
// Atari specifics: what AtariProgramLoader recorded (segments and machine evidence), the interrupt
// handlers AtariInterruptAnalyzer found, the display lists, a census of hardware register references ($D000-$D7FF) by
// page, and the bank comments of AtariBankingAnalyzer.
//@category RetroMachines.Test

package dump;

import support.RealRomDumpSupport;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

import ghidra.app.script.GhidraScript;
import ghidra.framework.options.Options;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Bookmark;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Reference;

public class AtariRealRomDump extends GhidraScript {

	private static final int SAMPLE = 100;
	private static final int SAMPLE_SYMBOLS = 40;

	@Override
	protected void run() throws Exception {
		RealRomDumpSupport out = new RealRomDumpSupport(this, currentProgram);

		List<String> blocks = new ArrayList<>();
		long loadedBytes = 0;
		long undefinedBytes = 0;
		for (MemoryBlock block : currentProgram.getMemory().getBlocks()) {
			boolean fromFile = fromFile(block);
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
		List<String> ioCalls = new ArrayList<>();
		Map<String, Integer> hardware = new TreeMap<>();
		long instructions = 0;
		for (Instruction instr : currentProgram.getListing().getInstructions(true)) {
			Address at = instr.getMinAddress();
			instructions++;
			String eol = currentProgram.getListing().getComment(CommentType.EOL, at);
			if (eol != null && eol.contains("bank ->")) {
				bankComments.add(fmt(at) + " " + eol);
			}
			for (Reference r : instr.getReferencesFrom()) {
				long entry = r.getToAddress().getOffset();
				if (r.getReferenceType().isFlow() && entry >= 0xE453L && entry <= 0xE459L) {
					// DSKINV, CIOV or SIOV. A file name is the program's own text.
					ioCalls.add(fmt(at) + " " +
						(eol == null ? "-" : eol.replaceAll("\"[^\"]*\"", "<name>")));
				}
				long off = r.getToAddress().getOffset();
				if (r.isMemoryReference() && !r.getReferenceType().isFlow() && off >= 0xD000L &&
					off <= 0xD7FFL) {
					hardware.merge(String.format("%02X", off >> 8), 1, Integer::sum);
				}
			}
		}

		List<String> errors = new ArrayList<>();
		List<String> warnings = new ArrayList<>();
		List<String> notes = new ArrayList<>();
		Iterator<Bookmark> bookmarks = currentProgram.getBookmarkManager().getBookmarksIterator();
		while (bookmarks.hasNext()) {
			Bookmark bm = bookmarks.next();
			String line = fmt(bm.getAddress()) + " [" + bm.getCategory() + "] " + bm.getComment();
			switch (bm.getTypeString()) {
				case "Error" -> errors.add(line);
				case "Warning" -> warnings.add(line);
				case "Note" -> notes.add(line);
				default -> {
					// Info and Analysis bookmarks say nothing the other lines do not.
				}
			}
		}

		// Entry points inside the loaded program only: the OS symbols add their own.
		List<String> entries = new ArrayList<>();
		for (Address a : currentProgram.getSymbolTable().getExternalEntryPointIterator()) {
			MemoryBlock mb = currentProgram.getMemory().getBlock(a);
			if (mb != null && fromFile(mb)) {
				entries.add(fmt(a) + " " + currentProgram.getSymbolTable().getPrimarySymbol(a));
			}
		}
		List<String> symbols = out.deliberateSymbols(4, true);

		// The sample shows names on the program's own bytes; the OS's 200 would fill it (grm-1.11.7).
		List<String> ownSymbols = new ArrayList<>();
		for (String line : symbols) {
			Address a = currentProgram.getAddressFactory().getAddress(line.split(" ")[0]);
			MemoryBlock mb = a == null ? null : currentProgram.getMemory().getBlock(a);
			if (mb != null && fromFile(mb)) {
				ownSymbols.add(line);
			}
		}
		List<String> strings = new ArrayList<>();
		List<String> displayLists = new ArrayList<>();
		for (Data d : currentProgram.getListing().getDefinedData(true)) {
			// Where text was found and how long it is, never the text: it belongs to the program.
			String type = d.getDataType().getName();
			if (type.startsWith("Atascii") || type.startsWith("Atari")) {
				strings.add(fmt(d.getMinAddress()) + " " + type + " " + d.getLength());
			}
			String pre = currentProgram.getListing().getComment(CommentType.PRE, d.getMinAddress());
			if (pre != null && pre.contains("ANTIC display list")) {
				displayLists.add(fmt(d.getMinAddress()) + " " + pre);
			}
		}

		for (List<String> l : List.of(blocks, bankComments, errors, warnings, notes, entries,
			displayLists, strings, ioCalls)) {
			Collections.sort(l);
		}
		Options info = currentProgram.getOptions(Program.PROGRAM_INFO);

		out.begin();
		println("REALROM map " + out.mapPath());
		println("REALROM machine " + info.getString("Retro Machines.Atari Machine Evidence", "-"));
		println("REALROM segments " + info.getString("Retro Machines.Atari Segments", "-"));
		println("REALROM handlers " + info.getString("Retro Machines.Async Entry Points", "-"));
		// What AtariDiskBootLoader records (platform atari8-boot, grm-1.11.31).
		for (String key : List.of("Boot.Stages", "Boot.Stop")) {
			String value = info.getString("EMUSTATE." + key, null);
			if (value != null) {
				println("REALROM " + key + " " + value);
			}
		}
		for (String line : blocks) {
			println("REALROM " + line);
		}
		println("REALROM count blocks.total " + blocks.size());
		println("REALROM count instructions " + instructions);
		println("REALROM count functions " + currentProgram.getFunctionManager().getFunctionCount());
		println("REALROM count loaded.bytes " + loadedBytes);
		println("REALROM count loaded.undefinedBytes " + undefinedBytes);
		for (Map.Entry<String, Integer> e : hardware.entrySet()) {
			println("REALROM count hardware.refs." + e.getKey() + "xx " + e.getValue());
		}
		println("REALROM count bankComments " + bankComments.size());
		println("REALROM count errors " + errors.size());
		println("REALROM count warnings " + warnings.size());
		println("REALROM count notes " + notes.size());
		println("REALROM count atariText " + strings.size());
		println("REALROM count symbols " + symbols.size());
		out.emitSample("sample.entry", entries, SAMPLE);
		out.emitSample("sample.bankcomment", bankComments, SAMPLE);
		out.emitSample("sample.error", errors, SAMPLE);
		out.emitSample("sample.warn", warnings, SAMPLE);
		out.emitSample("sample.note", notes, SAMPLE);
		out.emitSample("sample.displaylist", displayLists, SAMPLE);
		out.emitSample("sample.ioCall", ioCalls, SAMPLE);
		out.emitSample("sample.atariText", strings, SAMPLE);
		out.emitSample("sample.symbol", ownSymbols, SAMPLE_SYMBOLS);
		out.end();
	}

	private static boolean fromFile(MemoryBlock block) {
		return block.isInitialized() && !block.getSourceInfos().isEmpty() &&
			block.getSourceInfos().get(0).getFileBytes().isPresent();
	}

	private static String fmt(Address addr) {
		return RealRomDumpSupport.fmt(addr, 4);
	}
}
