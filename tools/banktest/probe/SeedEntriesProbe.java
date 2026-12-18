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
// Experiment probe (grm-9nxj.73): WHAT WOULD FINDING THESE CODE ENTRIES BUY? Seeds the code
// entries a missing recognizer would find, re-runs auto-analysis on the new code, and prints the
// instruction count before and after -- the upper bound of the recognizer, before it is written.
// Any CPU; the register values apply at every entry. It ends by running FlowEndProbe, to show
// where flow stops next.
//   GRM_SEED_ENTRIES  comma- or space-separated addresses (required): 80925a,818000
//   GRM_SEED_CONTEXT  context register values (optional): ctx_EF=0,ctx_MF=0,ctx_XF=0
// Run through snes-rom-sweep.sh --script SeedEntriesProbe.java --analysis --list <one-rom list>.
// It changes only the throwaway program.
//@category RetroMachines.Probe

package probe;

import java.math.BigInteger;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Register;

public class SeedEntriesProbe extends GhidraScript {

	@Override
	protected void run() throws Exception {
		String entries = System.getenv("GRM_SEED_ENTRIES");
		if (entries == null || entries.isBlank()) {
			println("SEED error: GRM_SEED_ENTRIES is unset");
			return;
		}
		long before = currentProgram.getListing().getNumInstructions();
		for (String e : entries.trim().split("[,\\s]+")) {
			Address at = toAddr(e);
			if (getInstructionAt(at) != null) {
				println("SEED " + at + " already decoded");
				continue;
			}
			setContext(at);
			boolean ok = new DisassembleCommand(at, null, true).applyTo(currentProgram, monitor);
			if (getFunctionAt(at) == null) {
				createFunction(at, null);
			}
			println("SEED " + at + (ok ? " decoded" : " FAILED"));
		}
		analyzeChanges(currentProgram);
		println("SEED total instrs " + before + " -> " +
			currentProgram.getListing().getNumInstructions());
		runScript("FlowEndProbe.java");
	}

	private void setContext(Address at) throws Exception {
		String ctx = System.getenv("GRM_SEED_CONTEXT");
		if (ctx == null || ctx.isBlank()) {
			return;
		}
		for (String kv : ctx.trim().split("[,\\s]+")) {
			String[] p = kv.split("=");
			Register r = currentProgram.getRegister(p[0]);
			if (r == null) {
				println("SEED error: no register " + p[0]);
				continue;
			}
			currentProgram.getProgramContext().setValue(r, at, at, new BigInteger(p[1]));
		}
	}
}
