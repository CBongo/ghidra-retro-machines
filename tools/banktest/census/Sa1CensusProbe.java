// Census probe for SA-1 cartridges (bead grm-9nxj.80): what SnesSa1EntryAnalyzer and
// SnesSa1CodeAnalyzer did. Prints SA1 lines: instruction and function totals, how many functions
// carry each SA-1 tag, the data references into I-RAM and into low work RAM by the kind of
// function holding them, and the function at each named SA-1 or S-CPU vector. Read-only.
//   bash tools/banktest/snes-rom-sweep.sh --script Sa1CensusProbe.java --analysis --list <file>
//   grep 'SA1 ' <out>/logs/*.log
//@category RetroMachines.Probe

package census;

import java.util.Map;
import java.util.TreeMap;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionTag;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.symbol.Reference;

public class Sa1CensusProbe extends GhidraScript {

	@Override
	protected void run() throws Exception {
		Map<String, Integer> counts = new TreeMap<>();
		for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
			counts.merge("functions " + kind(f), 1, Integer::sum);
			if (f.getName().startsWith("SA1_") || f.getName().startsWith("SCPU_")) {
				println("SA1 entry " + f.getName() + " " + f.getEntryPoint());
			}
		}
		for (Instruction in : currentProgram.getListing().getInstructions(true)) {
			Function f = getFunctionContaining(in.getMinAddress());
			String kind = f == null ? "no-function" : kind(f);
			counts.merge("instructions " + kind, 1, Integer::sum);
			for (Reference r : in.getReferencesFrom()) {
				if (!r.isMemoryReference() || r.getReferenceType().isFlow()) {
					continue;
				}
				long a = r.getToAddress().getOffset();
				long bank = a >> 16;
				long off = a & 0xffff;
				if (bank != 0 && bank != 0x80) {
					continue;
				}
				if (off < 0x800) {
					counts.merge("refs-to-0000-07ff " + kind, 1, Integer::sum);
				}
				else if (off >= 0x3000 && off < 0x3800) {
					counts.merge("refs-to-3000-37ff " + kind, 1, Integer::sum);
				}
			}
		}
		for (Map.Entry<String, Integer> e : counts.entrySet()) {
			println("SA1 " + e.getKey() + " " + e.getValue());
		}
		println("SA1 total-instructions " + currentProgram.getListing().getNumInstructions());
	}

	private static String kind(Function f) {
		for (FunctionTag t : f.getTags()) {
			if (t.getName().startsWith("SA1_")) {
				return t.getName();
			}
		}
		return "untagged";
	}
}
