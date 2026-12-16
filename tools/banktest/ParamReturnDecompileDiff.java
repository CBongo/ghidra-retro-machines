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
// Decompiles functions ParamReturnAnalyzer committed (tag grm_param_return) with the committed
// signature (AFTER), then reverts the signature to DEFAULT inside a transaction that is rolled
// back and decompiles again (BEFORE), printing both C bodies and the counts of in_*/extraout_/
// unaff_ names (bead grm-etbh, E3 decompile check). Prefers functions whose calling convention
// names "dp_preserved" and that have parameters. GRM_PRDD_COUNT (default 2) functions;
// GRM_PRDD_SITE=<hex> picks one function by address. Never saves. Run as REALROM_EXTRA_POSTSCRIPT.
//@category RetroMachines.Test

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.SourceType;

public class ParamReturnDecompileDiff extends GhidraScript {

	private DecompInterface ifc;

	@Override
	protected void run() throws Exception {
		int want = Integer.parseInt(System.getenv().getOrDefault("GRM_PRDD_COUNT", "2"));
		String site = System.getenv("GRM_PRDD_SITE");
		List<Function> picks = new ArrayList<>();
		for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
			if (f.getTags().stream().noneMatch(t -> t.getName().equals("grm_param_return"))) {
				continue;
			}
			if (site != null && !site.isBlank()) {
				if (f.getEntryPoint().getOffset() == Long.parseLong(site, 16)) {
					picks.add(f);
				}
				continue;
			}
			String cc = f.getCallingConventionName();
			if (cc != null && cc.contains("dp_preserved") && f.getParameterCount() > 0 &&
				f.getBody().getNumAddresses() < 120) {
				picks.add(f);
				if (picks.size() >= want) {
					break;
				}
			}
		}
		ifc = new DecompInterface();
		ifc.openProgram(currentProgram);
		try {
			for (Function f : picks) {
				String sig = f.getPrototypeString(true, false);
				String after = decompile(f);
				int tx = currentProgram.startTransaction("revert");
				String before;
				try {
					f.updateFunction(null, null, Collections.emptyList(),
						Function.FunctionUpdateType.DYNAMIC_STORAGE_FORMAL_PARAMS, true,
						SourceType.DEFAULT);
					before = decompile(f);
				}
				finally {
					currentProgram.endTransaction(tx, false);
				}
				println("PRDD fn=" + f.getName() + "@" + f.getEntryPoint() + " cc=" +
					f.getCallingConventionName());
				println("PRDD committed signature: " + sig);
				println("PRDD noise before: " + noise(before) + "  after: " + noise(after));
				println("PRDD ---- BEFORE ----\n" + before);
				println("PRDD ---- AFTER ----\n" + after);
			}
		}
		finally {
			ifc.dispose();
		}
		println("PRDD done picks=" + picks.size());
	}

	private String decompile(Function f) {
		DecompileResults r = ifc.decompileFunction(f, 60, monitor);
		return r.decompileCompleted() ? r.getDecompiledFunction().getC()
				: "FAILED: " + r.getErrorMessage();
	}

	private static String noise(String c) {
		Matcher m = Pattern.compile("\\b(in_\\w+|extraout_\\w+|unaff_\\w+)\\b").matcher(c);
		List<String> names = new ArrayList<>();
		while (m.find()) {
			names.add(m.group(1));
		}
		return names.size() + " " + names;
	}
}
