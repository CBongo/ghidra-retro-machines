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
// GRM_PRDD_SITE=<hex,...> picks functions by address. GRM_PRDD_CALLERS=<n> also prints, per
// function, its listing and the before/after C of its first n callers, with each call site's next
// instructions (grm-etbh.1). GRM_PRDD_ZP=1 asks the other question (grm-etbh.5): BEFORE is the
// program as analyzed, AFTER adds the function's confirmed zero-page inputs as parameters in RAM
// storage (a word where one instruction loads both cells), which the analyzer itself never commits;
// use it with GRM_PRDD_SITE. GRM_PRC_OUT=<dir> also appends
// everything to <dir>/<program>.prdd. Never saves. Run as REALROM_EXTRA_POSTSCRIPT.
//@category RetroMachines.Test

package setup;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.Undefined1DataType;
import ghidra.program.model.data.Undefined2DataType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.ParameterImpl;
import ghidra.program.model.listing.Variable;
import ghidra.program.model.listing.VariableStorage;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.SourceType;
import retromachines.flow.ParamReturnEvidence;

public class ParamReturnDecompileDiff extends GhidraScript {

	private DecompInterface ifc;
	private ParamReturnEvidence.Result evidence;

	@Override
	protected void run() throws Exception {
		int want = Integer.parseInt(System.getenv().getOrDefault("GRM_PRDD_COUNT", "2"));
		String site = System.getenv("GRM_PRDD_SITE");
		int callers = Integer.parseInt(System.getenv().getOrDefault("GRM_PRDD_CALLERS", "0"));
		boolean zpMode = "1".equals(System.getenv("GRM_PRDD_ZP"));
		Set<Long> sites = new HashSet<>();
		if (site != null && !site.isBlank()) {
			for (String h : site.split(",")) {
				sites.add(Long.parseLong(h.trim(), 16));
			}
		}
		List<Function> picks = new ArrayList<>();
		for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
			String tag = zpMode ? "zp_in:" : "grm_param_return";
			if (f.getTags().stream().noneMatch(t -> t.getName().startsWith(tag))) {
				continue;
			}
			if (!sites.isEmpty()) {
				if (sites.contains(f.getEntryPoint().getOffset())) {
					picks.add(f);
				}
				continue;
			}
			String cc = f.getCallingConventionName();
			if (zpMode && picks.size() < want) {
				picks.add(f);
				continue;
			}
			if (!zpMode && cc != null && cc.contains("dp_preserved") && f.getParameterCount() > 0 &&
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
				String asIs = decompile(f);
				Map<Function, Address> from = callersOf(f, callers);
				Map<Function, String> callerAsIs = new LinkedHashMap<>();
				for (Function c : from.keySet()) {
					callerAsIs.put(c, decompile(c));
				}
				Map<Function, String> callerChanged = new LinkedHashMap<>();
				int tx = currentProgram.startTransaction("revert");
				String changed;
				try {
					if (zpMode) {
						addRamParameters(f);
						sig = f.getPrototypeString(true, false);
					}
					else {
						f.updateFunction(null, null, Collections.emptyList(),
							Function.FunctionUpdateType.DYNAMIC_STORAGE_FORMAL_PARAMS, true,
							SourceType.DEFAULT);
					}
					changed = decompile(f);
					for (Function c : from.keySet()) {
						callerChanged.put(c, decompile(c));
					}
				}
				finally {
					currentProgram.endTransaction(tx, false);
					ifc.flushCache(); // else later functions see this callee as reverted (grm-etbh.2)
				}
				String before = zpMode ? asIs : changed;
				String after = zpMode ? changed : asIs;
				Map<Function, String> callersBefore = zpMode ? callerAsIs : callerChanged;
				Map<Function, String> callersAfter = zpMode ? callerChanged : callerAsIs;
				say("PRDD fn=" + f.getName() + "@" + f.getEntryPoint() + " cc=" +
					f.getCallingConventionName());
				say((zpMode ? "PRDD signature with RAM parameters: " : "PRDD committed signature: ") + sig);
				say("PRDD noise before: " + noise(before) + "  after: " + noise(after));
				say("PRDD ---- BEFORE ----\n" + before);
				say("PRDD ---- AFTER ----\n" + after);
				if (callers > 0) {
					say("PRDD ---- LISTING ----\n" + listing(f.getEntryPoint(), 40));
				}
				for (Map.Entry<Function, Address> c : from.entrySet()) {
					say("PRDD ---- CALLER " + c.getKey().getName() + " call at " + c.getValue() +
						" ----\n" + listing(c.getValue(), 10));
					say("PRDD ---- CALLER BEFORE ----\n" + callersBefore.get(c.getKey()));
					say("PRDD ---- CALLER AFTER ----\n" + callersAfter.get(c.getKey()));
				}
			}
		}
		finally {
			ifc.dispose();
		}
		say("PRDD done picks=" + picks.size());
	}

	/** Appends the confirmed zero-page inputs of {@code f} to its parameters, stored in RAM. */
	private void addRamParameters(Function f) throws Exception {
		ParamReturnEvidence.FnEvidence e = evidence().get(f.getEntryPoint());
		List<Variable> params = new ArrayList<>(List.of(f.getParameters()));
		List<Integer> cells = e.zpConfirmed();
		Set<Integer> done = new HashSet<>();
		for (int c : cells) {
			if (!done.add(c)) {
				continue;
			}
			boolean word = e.zpWord.contains(c) && cells.contains(c + 1) && done.add(c + 1);
			DataType dt = word ? Undefined2DataType.dataType : Undefined1DataType.dataType;
			Address at = f.getEntryPoint().getAddressSpace().getAddress(c);
			params.add(new ParameterImpl(String.format("zp%02X", c), dt,
				new VariableStorage(currentProgram, at, dt.getLength()), currentProgram,
				SourceType.ANALYSIS));
		}
		String cc = f.getCallingConventionName(); // as the analyzer commits: never "unknown"
		if (Function.UNKNOWN_CALLING_CONVENTION_STRING.equals(cc)) {
			cc = currentProgram.getCompilerSpec().getDefaultCallingConvention().getName();
		}
		f.updateFunction(cc, f.getReturn(), params,
			Function.FunctionUpdateType.CUSTOM_STORAGE, true, SourceType.ANALYSIS);
	}

	private ParamReturnEvidence.Result evidence() {
		if (evidence == null) {
			evidence = ParamReturnEvidence.analyze(currentProgram);
		}
		return evidence;
	}

	/** The first {@code max} distinct functions that call {@code f}, with one call site each. */
	private Map<Function, Address> callersOf(Function f, int max) {
		Map<Function, Address> out = new LinkedHashMap<>();
		for (Reference r : currentProgram.getReferenceManager().getReferencesTo(f.getEntryPoint())) {
			Function c = getFunctionContaining(r.getFromAddress());
			if (out.size() < max && r.getReferenceType().isCall() && c != null && !c.equals(f)) {
				out.putIfAbsent(c, r.getFromAddress());
			}
		}
		return out;
	}

	/** Prints, and appends to {@code <GRM_PRC_OUT>/<program>.prdd}: a passing row deletes its log. */
	private void say(String text) throws IOException {
		println(text);
		String dir = System.getenv("GRM_PRC_OUT");
		if (dir != null && !dir.isBlank()) {
			Path p = Files.createDirectories(Path.of(dir)).resolve(currentProgram.getName() + ".prdd");
			Files.writeString(p, text + "\n", StandardOpenOption.CREATE, StandardOpenOption.APPEND);
		}
	}

	private String listing(Address at, int max) {
		StringBuilder sb = new StringBuilder();
		Instruction i = getInstructionAt(at);
		for (int n = 0; i != null && n < max; n++) {
			sb.append(i.getAddress()).append("  ").append(i).append('\n');
			if (i.getFallThrough() == null) {
				break;
			}
			i = getInstructionAt(i.getFallThrough());
		}
		return sb.toString();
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
