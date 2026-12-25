// Read-only golden dump for the TI-99/4A GROM rows of the real-ROM tier (bead grm-1.12.25;
// tools/banktest/realrom-test.sh, platform `ti99-grom`). Same shape as TiRealRomDump.java, which reads
// TMS9900 registers that GPL does not have.
//
// Emits a BOUNDED, NORMALIZED, COPYRIGHT-SAFE block between === REALROM BEGIN === and
// === REALROM END === holding only our own derived analysis metadata (counts, addresses, block
// names, analyzer messages, symbol names) -- never program bytes or instruction text.
//
// GPL specifics: the header entries, each CALL with argument bytes and how many it has, the row of each
// CASE, and the machine code that each XML runs.
//@category RetroMachines.Test

package dump;

import support.RealRomDumpSupport;

import java.util.ArrayList;
import java.util.Collections;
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
import ghidra.program.model.symbol.Symbol;

public class TiGromRealRomDump extends GhidraScript {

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
				fmt(block.getEnd()) + " file=" + fromFile);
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

		long instructions = 0;
		long argumentBytes = 0;
		List<String> calls = new ArrayList<>();
		List<String> cases = new ArrayList<>();
		Map<String, Integer> xml = new TreeMap<>();
		for (Instruction instr : currentProgram.getListing().getInstructions(true)) {
			instructions++;
			if (instr.getFlowType().isCall() && instr.isFallThroughOverridden() &&
				instr.getFallThrough() != null) {
				long n = instr.getFallThrough().subtract(instr.getMaxAddress()) - 1;
				argumentBytes += n;
				calls.add(fmt(instr.getMinAddress()) + " bytes=" + n);
			}
			if (instr.getFlowType().isJump() && instr.getFlowType().isComputed()) {
				cases.add(fmt(instr.getMinAddress()) + " targets=" + instr.getFlows().length);
			}
			String eol = instr.getComment(CommentType.EOL);
			if (eol != null && eol.startsWith("xml: ")) {
				xml.merge(eol, 1, Integer::sum);
			}
		}

		List<String> errors = new ArrayList<>();
		List<String> warnings = new ArrayList<>();
		var bookmarks = currentProgram.getBookmarkManager().getBookmarksIterator();
		while (bookmarks.hasNext()) {
			Bookmark bm = bookmarks.next();
			String line = fmt(bm.getAddress()) + " [" + bm.getCategory() + "] " + bm.getComment();
			switch (bm.getTypeString()) {
				case "Error" -> errors.add(line);
				case "Warning" -> warnings.add(line);
				default -> {
					// Info and Analysis bookmarks say nothing the other lines do not.
				}
			}
		}

		List<String> entries = new ArrayList<>();
		for (Address a : currentProgram.getSymbolTable().getExternalEntryPointIterator()) {
			MemoryBlock mb = currentProgram.getMemory().getBlock(a);
			if (mb != null && fromFile(mb)) {
				entries.add(fmt(a) + " " + currentProgram.getSymbolTable().getPrimarySymbol(a));
			}
		}
		List<String> xmls = new ArrayList<>();
		xml.forEach((k, v) -> xmls.add(v + "x " + k));
		List<String> symbols = out.deliberateSymbols(4, true);
		for (List<String> l : List.of(blocks, calls, cases, errors, warnings, entries, xmls)) {
			Collections.sort(l);
		}
		Options info = currentProgram.getOptions(Program.PROGRAM_INFO);

		out.begin();
		println("REALROM map " + out.mapPath());
		println("REALROM grom " + info.getString("Retro Machines.TI GROM", "-"));
		for (String line : blocks) {
			println("REALROM " + line);
		}
		println("REALROM count blocks.total " + blocks.size());
		println("REALROM count instructions " + instructions);
		println("REALROM count functions " + currentProgram.getFunctionManager().getFunctionCount());
		println("REALROM count loaded.bytes " + loadedBytes);
		println("REALROM count loaded.undefinedBytes " + undefinedBytes);
		println("REALROM count argumentCalls " + calls.size());
		println("REALROM count argumentBytes " + argumentBytes);
		println("REALROM count cases " + cases.size());
		println("REALROM count errors " + errors.size());
		println("REALROM count warnings " + warnings.size());
		println("REALROM count texts " + texts().size());
		println("REALROM count symbols " + symbols.size());
		out.emitSample("sample.entry", entries, SAMPLE);
		out.emitSample("sample.call", calls, SAMPLE);
		out.emitSample("sample.case", cases, SAMPLE);
		out.emitSample("sample.xml", xmls, SAMPLE);
		out.emitSample("sample.text", texts(), SAMPLE);
		out.emitSample("sample.pab", comments("PAB: "), SAMPLE);
		out.emitSample("sample.error", errors, SAMPLE);
		out.emitSample("sample.warn", warnings, SAMPLE);
		out.emitSample("sample.symbol", ownSymbols(symbols), SAMPLE_SYMBOLS);
		out.end();
	}

	/**
	 * The names in memory that comes from the file. The console's names are the same in each Program, and would fill
	 * the sample (bead grm-1.12.12); they are in the count.
	 */
	private List<String> ownSymbols(List<String> all) {
		List<String> own = new ArrayList<>();
		for (Symbol s : currentProgram.getSymbolTable().getAllSymbols(false)) {
			MemoryBlock mb = currentProgram.getMemory().getBlock(s.getAddress());
			if (mb != null && fromFile(mb)) {
				String start = fmt(s.getAddress()) + " " + s.getName() + " " + s.getSource();
				all.stream().filter(line -> line.startsWith(start) && !own.contains(line)).forEach(own::add);
			}
		}
		Collections.sort(own);
		return own;
	}

	/** The comments that start with {@code marker}, on code or data (grm-1.12.14). */
	private List<String> comments(String marker) {
		List<String> found = new ArrayList<>();
		for (CodeUnit cu : currentProgram.getListing().getCodeUnits(true)) {
			String eol = cu.getComment(CommentType.EOL);
			if (eol != null && eol.contains(marker)) {
				found.add(fmt(cu.getMinAddress()) + " " + eol);
			}
		}
		return found;
	}

	/** Where text is typed, as what and how long; never the text (grm-1.12.16). */
	private List<String> texts() {
		List<String> found = new ArrayList<>();
		for (var d : currentProgram.getListing().getDefinedData(true)) {
			if (d.hasStringValue()) {
				found.add(fmt(d.getMinAddress()) + " " + d.getDataType().getName() + " " + d.getLength());
			}
		}
		return found;
	}

	private static boolean fromFile(MemoryBlock block) {
		return block.isInitialized() && !block.getSourceInfos().isEmpty() &&
			block.getSourceInfos().get(0).getFileBytes().isPresent();
	}

	private static String fmt(Address addr) {
		return RealRomDumpSupport.fmt(addr, 4);
	}
}
