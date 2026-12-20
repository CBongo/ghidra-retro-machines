// Prints, for each GRM_SB_CELLS address (comma-separated offsets in the default space, or
// space-qualified), why ShadowBits inference fixes what it does there: eligibility, the census's
// decline counts, each direct store's constant/preserved/unknown bits, the read-modify-writes, and
// every raw store-shaped position still counted against the cell. Written for grm-hb6.33 (cv2's
// $0100 latch). Run as REALROM_EXTRA_POSTSCRIPT. Read-only.
package bankprobe;

import support.ProbeSupport;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import retromachines.dataflow.ShadowBits;

public class ShadowBitsProbe extends GhidraScript {
	@Override
	protected void run() throws Exception {
		String spec = System.getenv("GRM_SB_CELLS");
		if (spec == null) {
			return;
		}
		for (String s : spec.split(",")) {
			Address a = ProbeSupport.parseSiteEval(currentProgram, s);
			if (a == null) {
				println("SBP " + s.trim() + " unresolvable");
				continue;
			}
			println("SBP " + ShadowBits.diagnose(currentProgram, a));
		}
	}
}
