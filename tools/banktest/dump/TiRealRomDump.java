// Read-only golden dump for the TI-99/4A rows of the real-ROM tier (bead grm-1.12.19;
// tools/banktest/realrom-test.sh, platform `ti99`). Same shape as AtariRealRomDump.java. It is a
// separate script, not a subclass, because the runner's cache key covers only the script it runs.
//
// Emits a BOUNDED, NORMALIZED, COPYRIGHT-SAFE block between === REALROM BEGIN === and
// === REALROM END === holding only our own derived analysis metadata (counts, addresses, block
// names, analyzer messages, symbol names) -- never program bytes or instruction text.
//
// TI specifics: what TiCartridgeLoader recorded, the workspace of each function and the marks that
// TmsWorkspaceAnalyzer set, the words after calls, the port comments and the interrupt hook.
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
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.Symbol;

public class TiRealRomDump extends GhidraScript {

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

		long instructions = 0;
		long inlineCalls = 0;
		Map<String, Integer> marks = new TreeMap<>();
		Map<String, Integer> portKinds = new TreeMap<>();
		List<String> ports = new ArrayList<>();
		List<String> pageFlows = new ArrayList<>();
		for (Instruction instr : currentProgram.getListing().getInstructions(true)) {
			instructions++;
			if (instr.isFallThroughOverridden() && instr.getFlowType().isCall()) {
				inlineCalls++;
			}
			for (String field : List.of("wsAlt", "sal", "dal")) {
				if (isSet(instr, field)) {
					marks.merge(field, 1, Integer::sum);
				}
			}
			for (int n = 0; n < 16; n++) {
				if (isSet(instr, "cr" + n) || isSet(instr, "cw" + n)) {
					marks.merge("callerRegisters", 1, Integer::sum);
					break;
				}
			}
			for (Reference r : instr.getReferencesFrom()) {
				if (r.getReferenceType().isFlow() && r.isMemoryReference() &&
					!r.getToAddress().getAddressSpace().equals(instr.getMinAddress().getAddressSpace())) {
					pageFlows.add(instr.getMinAddress() + " " + r.getReferenceType() + " " +
						r.getToAddress());
				}
			}
			String eol = instr.getComment(CommentType.EOL);
			if (eol != null && eol.contains("port: ")) {
				ports.add(fmt(instr.getMinAddress()) + " " + eol);
				portKinds.merge(eol.replaceAll("^.*?port: ([A-Za-z]+).*$", "$1"), 1, Integer::sum);
			}
		}

		Map<String, Integer> workspaces = new TreeMap<>();
		Map<String, Integer> conventions = new TreeMap<>();
		for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
			MemoryBlock mb = currentProgram.getMemory().getBlock(f.getEntryPoint());
			if (mb == null || !mb.isInitialized()) {
				continue; // a routine of the console, without its code
			}
			var wp = currentProgram.getProgramContext()
					.getValue(currentProgram.getRegister("WP"), f.getEntryPoint(), false);
			workspaces.merge(wp == null ? "unknown" : String.format("%04X", wp.intValue()), 1,
				Integer::sum);
			conventions.merge(f.getCallingConventionName(), 1, Integer::sum);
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
		List<String> symbols = out.deliberateSymbols(4, true);
		for (List<String> l : List.of(blocks, ports, pageFlows, errors, warnings, entries)) {
			Collections.sort(l);
		}
		Options info = currentProgram.getOptions(Program.PROGRAM_INFO);

		out.begin();
		println("REALROM map " + out.mapPath());
		println("REALROM cartridge " + info.getString("Retro Machines.TI Cartridge", "-"));
		println("REALROM handlers " + info.getString("Retro Machines.Async Entry Points", "-"));
		for (String line : blocks) {
			println("REALROM " + line);
		}
		println("REALROM count blocks.total " + blocks.size());
		println("REALROM count instructions " + instructions);
		println("REALROM count functions " + currentProgram.getFunctionManager().getFunctionCount());
		println("REALROM count loaded.bytes " + loadedBytes);
		println("REALROM count loaded.undefinedBytes " + undefinedBytes);
		println("REALROM count inlineCalls " + inlineCalls);
		counts("workspace", workspaces);
		counts("convention", conventions);
		counts("marks", marks);
		counts("ports", portKinds);
		if (!pageFlows.isEmpty()) {
			println("REALROM count pageFlows " + pageFlows.size());
		}
		println("REALROM count errors " + errors.size());
		println("REALROM count warnings " + warnings.size());
		println("REALROM count texts " + texts().size());
		println("REALROM count symbols " + symbols.size());
		out.emitSample("sample.entry", entries, SAMPLE);
		out.emitSample("sample.port", ports, SAMPLE);
		out.emitSample("sample.pageFlow", pageFlows, SAMPLE);
		out.emitSample("sample.text", texts(), SAMPLE);
		out.emitSample("sample.pab", comments("PAB: "), SAMPLE);
		out.emitSample("sample.link", comments("link: "), SAMPLE);
		out.emitSample("sample.error", errors, SAMPLE);
		out.emitSample("sample.warn", warnings, SAMPLE);
		out.emitSample("sample.symbol", ownSymbols(symbols), SAMPLE_SYMBOLS);
		out.end();
	}

	private void counts(String what, Map<String, Integer> counts) {
		counts.forEach((k, v) -> println("REALROM count " + what + "." + k + " " + v));
	}

	private boolean isSet(Instruction instr, String field) {
		var v = instr.getValue(currentProgram.getRegister(field), false);
		return v != null && v.signum() != 0;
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
