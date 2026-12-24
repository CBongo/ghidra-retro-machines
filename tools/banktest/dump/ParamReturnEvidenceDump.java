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
// Evidence-engine dump (bead grm-etbh, stage E1). Runs the PRODUCTION engine
// retromachines.flow.ParamReturnEvidence over every function and prints per-row case counts in the SAME
// vocabulary as ParamReturnCensusProbe (so tools/recon/param_return_census.py compares engine to
// probe), plus proposal counts (what signature the combination rules would give each function).
//
//   PRC <row> SUMMARY ...        as the probe
//   PRC <row> CASE case=.. callee=.. caller=.. both=..
//   PRC <row> SAMPLE case=.. kind=.. fn=<addr> callers=<k>
//   PRC <row> PROP key=<sig> count=<n>          sig = <params>-><ret>[/incomplete]; #keys are totals
//   PRC <row> WIDTH key=<ret>/<mode>/<use>/<high> count=<n> fns=<addr>(<callers>),...
//       65816 register returns: M/X mode at the callee's returns, how callers first read the
//       high byte (high, masked by AND #$00FF, swap = XBA, low = not read) and whether the callee
//       writes it (grm-etbh.1)
//   PRC <row> RET key=<ret>/<full|partial> count=<n> fns=<addr>(<callers>),...
//       partial = the register may still hold its entry value at a return (grm-etbh.3)
//   PRC <row> STALE fn=<addr> have=<signature> want=<sig>
//       a signature ParamReturnAnalyzer committed that today's evidence no longer supports
//   PRC <row> ZP fn=<addr> sites=<n> in=<cells> set=<cell>:<sites>,.. confirmed=<cells> ...
//       functions with a zero-page input every way in stores just before entry (grm-etbh.5)
//   PRC <row> PSAMPLE sig=<sig> fn=<addr> callers=<k> comments=<..>
// Appended to <GRM_PRC_OUT>/<program>.prc when that env var names a directory. Read-only. Run as
// REALROM_EXTRA_POSTSCRIPT.
//@category RetroMachines.Test

package dump;

import java.io.FileWriter;
import java.io.IOException;
import java.io.PrintWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import retromachines.flow.ParamReturnEvidence;
import retromachines.flow.ParamReturnEvidence.FnEvidence;
import retromachines.flow.ParamReturnEvidence.Proposal;
import retromachines.flow.ParamReturnEvidence.Result;

public class ParamReturnEvidenceDump extends GhidraScript {

	private static final int RA = ParamReturnEvidence.RA, RX = ParamReturnEvidence.RX,
			RY = ParamReturnEvidence.RY, RC = ParamReturnEvidence.RC, RZ = ParamReturnEvidence.RZ,
			RN = ParamReturnEvidence.RN;
	private static final String[] RNAME = { "a", "x", "y" };

	private static final class Counter {
		int callee;
		int caller;
		int both;
		final Map<String, List<String>> samples = new TreeMap<>();
	}

	private final Map<String, Counter> cases = new TreeMap<>();
	private final Map<String, Integer> props = new TreeMap<>();
	private final Map<String, List<String>> psamples = new TreeMap<>();
	private final Map<String, List<String>> widths = new TreeMap<>();
	private final Map<String, List<String>> rets = new TreeMap<>();
	private final List<String> zps = new ArrayList<>();
	private final List<String> stale = new ArrayList<>();
	private int samples = 3;

	@Override
	protected void run() throws Exception {
		String lang = currentProgram.getLanguageID().getIdAsString();
		String row = currentProgram.getName();
		String sEnv = System.getenv("GRM_PRC_SAMPLES");
		if (sEnv != null) {
			samples = Integer.parseInt(sEnv.trim());
		}
		Result res = ParamReturnEvidence.analyze(currentProgram);
		List<String> out = new ArrayList<>();
		if (!res.supported()) {
			out.add("PRC " + row + " SUMMARY lang=" + lang + " fns=0 analyzed=0 skippedCap=0 " +
				"noCallers=0 callSites=0 indirectJumps=0 tailExit=0 noReturnPath=0 jumpRefsIn=0 " +
				"carryConstModel=false zpModel=false");
			emit(out, row);
			return;
		}
		int fns = 0, analyzed = 0, noCallers = 0, callSites = 0, indirect = 0, tails = 0,
				noReturns = 0, jumpRefs = 0;
		for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
			fns++;
			FnEvidence e = res.get(f.getEntryPoint());
			if (e == null || !e.analyzed) {
				continue;
			}
			analyzed++;
			indirect += e.indirect;
			tails += e.tail ? 1 : 0;
			noReturns += e.returns == 0 ? 1 : 0;
			callSites += e.sites;
			jumpRefs += e.jumpRefs;
			noCallers += e.sites == 0 ? 1 : 0;
			record(e, res.zpModel());
			propose(e, res.is65816());
		}
		out.add("PRC " + row + " SUMMARY lang=" + lang + " fns=" + fns + " analyzed=" + analyzed +
			" skippedCap=" + res.skippedCap() + " noCallers=" + noCallers + " callSites=" +
			callSites + " indirectJumps=" + indirect + " tailExit=" + tails + " noReturnPath=" +
			noReturns + " jumpRefsIn=" + jumpRefs + " carryConstModel=true zpModel=" +
			res.zpModel());
		for (Map.Entry<String, Counter> en : cases.entrySet()) {
			Counter c = en.getValue();
			out.add("PRC " + row + " CASE case=" + en.getKey() + " callee=" + c.callee +
				" caller=" + c.caller + " both=" + c.both);
			for (Map.Entry<String, List<String>> s : c.samples.entrySet()) {
				for (String line : s.getValue()) {
					out.add("PRC " + row + " SAMPLE case=" + en.getKey() + " kind=" + s.getKey() +
						" " + line);
				}
			}
		}
		for (Map.Entry<String, Integer> p : props.entrySet()) {
			out.add("PRC " + row + " PROP key=" + p.getKey() + " count=" + p.getValue());
		}
		for (Map.Entry<String, List<String>> r : rets.entrySet()) {
			out.add("PRC " + row + " RET key=" + r.getKey() + " count=" + r.getValue().size() +
				" fns=" + String.join(",", r.getValue()));
		}
		for (String z : stale) {
			out.add("PRC " + row + " STALE " + z);
		}
		for (String z : zps) {
			out.add("PRC " + row + " ZP " + z);
		}
		for (Map.Entry<String, List<String>> w : widths.entrySet()) {
			out.add("PRC " + row + " WIDTH key=" + w.getKey() + " count=" + w.getValue().size() +
				" fns=" + String.join(",", w.getValue()));
		}
		for (Map.Entry<String, List<String>> p : psamples.entrySet()) {
			for (String line : p.getValue()) {
				out.add("PRC " + row + " PSAMPLE sig=" + p.getKey() + " " + line);
			}
		}
		emit(out, row);
	}

	private static String hex(Map<Integer, Integer> cells) {
		List<String> l = new ArrayList<>();
		for (Map.Entry<Integer, Integer> c : cells.entrySet()) {
			l.add(String.format("%02x:%d", c.getKey(), c.getValue()));
		}
		return String.join(",", l);
	}

	private void emit(List<String> out, String row) {
		for (String l : out) {
			println(l);
		}
		String dir = System.getenv("GRM_PRC_OUT");
		if (dir != null && !dir.isBlank()) {
			try {
				Path p = Paths.get(dir);
				Files.createDirectories(p);
				try (PrintWriter w =
					new PrintWriter(new FileWriter(p.resolve(row + ".prc").toFile()))) {
					for (String l : out) {
						w.println(l);
					}
				}
			}
			catch (IOException ex) {
				println("PRC " + row + " WARN cannot write GRM_PRC_OUT: " + ex);
			}
		}
	}

	/** Zero-page parameters depend on the analyzer's options, so they are not compared. */
	private static long registerParameters(Function f) {
		return java.util.Arrays.stream(f.getParameters()).filter(p -> !p.isMemoryVariable()).count();
	}

	private void propose(FnEvidence e, boolean is816) {
		Proposal p = ParamReturnEvidence.propose(e, is816);
		String sig = String.join(",", p.params()) + "->" + (p.ret() == null ? "-" : p.ret()) +
			(p.complete() ? "" : "/incomplete");
		props.merge(sig, 1, Integer::sum);
		if (p.complete() && p.ret() != null) {
			int bit = p.ret().equals("carry") ? 0 : 1 << "AXY".indexOf(p.ret().charAt(0));
			String key = p.ret() + "/" + ((e.outPartial & bit) != 0 ? "partial" : "full");
			rets.computeIfAbsent(key, k -> new ArrayList<>()).add(e.entry + "(" + e.sites + ")");
		}
		if (is816 && p.complete() && p.ret() != null && p.ret().indexOf(':') > 0) {
			width(e, p.ret());
		}
		props.merge("#fns", 1, Integer::sum);
		Function f = currentProgram.getFunctionManager().getFunctionAt(e.entry);
		if (f != null && f.getTags().stream().anyMatch(t -> t.getName().equals("grm_param_return")) &&
			(!p.complete() || p.params().size() != registerParameters(f) ||
				(p.ret() == null) != (f.getReturn().getRegister() == null))) {
			props.merge("#staleCommit", 1, Integer::sum);
			stale.add("fn=" + e.entry + " have=" + f.getPrototypeString(true, false).replace(' ', '_') +
				"/" + f.getReturn().getVariableStorage() + " want=" + sig);
		}
		if (p.complete()) {
			props.merge("#complete", 1, Integer::sum);
			if (p.ret() != null || !p.params().isEmpty()) {
				props.merge("#commitable", 1, Integer::sum);
			}
			if (p.ret() != null) {
				props.merge("#withReturn", 1, Integer::sum);
			}
			if (!p.params().isEmpty()) {
				props.merge("#withParams", 1, Integer::sum);
			}
			if (!p.comments().isEmpty()) {
				props.merge("#withComment", 1, Integer::sum);
			}
		}
		else {
			props.merge("#incomplete", 1, Integer::sum);
		}
		if (p.complete() && e.sites > 0 && (p.ret() != null || !p.params().isEmpty())) {
			List<String> l = psamples.computeIfAbsent(sig, k -> new ArrayList<>());
			if (l.size() < 2) {
				l.add("fn=" + e.entry + " callers=" + e.sites + " comments=" + p.comments());
			}
		}
	}

	/** Return width at the callee's returns against how callers first read it (grm-etbh.1). */
	private void width(FnEvidence e, String ret) {
		int bit = 1 << "AXY".indexOf(ret.charAt(0));
		String use = (e.afterHigh & bit) != 0 ? "high"
				: (e.afterMasked & bit) != 0 ? "masked" : (e.afterSwap & bit) != 0 ? "swap" : "low";
		int m = ret.charAt(0) == 'A' ? e.retM : e.retX;
		String mode = m == ParamReturnEvidence.W_8 ? "mode8"
				: m == ParamReturnEvidence.W_16 ? "mode16" : "mixed";
		String key = ret + "/" + mode + "/" + use + "/" + ((e.highWrite & bit) != 0 ? "writesHigh" : "keepsHigh");
		widths.computeIfAbsent(key, k -> new ArrayList<>()).add(e.entry + "(" + e.sites + ")");
	}

	private void record(FnEvidence e, boolean zpModel) {
		for (int r : new int[] { RA, RX, RY }) {
			String n = RNAME[r];
			int bit = 1 << r;
			boolean calleeOut = (e.outMask & bit) != 0;
			boolean callerRead = (e.afterRead & bit) != 0;
			add(n + "_ret", calleeOut, callerRead, e);
			boolean in = (e.inMask & bit) != 0;
			boolean wr = (e.beforeWrite & bit) != 0;
			add(n + "_in", in, wr, e);
			if (in && (e.inWide & bit) != 0) {
				add(n + "_in_wide", true, wr, e);
			}
			add(n + "_inout", in && calleeOut, callerRead && wr, e);
		}
		boolean cBranch = (e.afterBranch & (1 << RC)) != 0;
		int c = e.carry;
		boolean some = (c & (ParamReturnEvidence.C_ZERO | ParamReturnEvidence.C_ONE)) != 0;
		boolean strict = e.returns > 0 &&
			(c & (ParamReturnEvidence.C_ENTRY | ParamReturnEvidence.C_UNK)) == 0;
		boolean both = (c & ParamReturnEvidence.C_ZERO) != 0 &&
			(c & ParamReturnEvidence.C_ONE) != 0;
		add("carry_ret_some_const", some, cBranch, e);
		add("carry_ret_all_const", strict, cBranch, e);
		add("carry_ret_both_values", both, cBranch, e);
		add("carry_ret_any_written", e.carryWritten(), cBranch, e);
		add("carry_in", e.carryIn, (e.beforeWrite & (1 << RC)) != 0, e);
		add("z_ret_callerOnly", false, (e.afterBranch & (1 << RZ)) != 0, e);
		add("n_ret_callerOnly", false, (e.afterBranch & (1 << RN)) != 0, e);
		if (zpModel) {
			add("zp_in", !e.zpIn.isEmpty(), !e.zpSet.isEmpty(), e);
			add("zp_in_all_callers", !e.zpIn.isEmpty(), !e.zpConfirmed().isEmpty(), e);
			add("zp_in_all_2plus", !e.zpIn.isEmpty() && e.zpSites > 1,
				e.zpSites > 1 && !e.zpConfirmed().isEmpty(), e);
			if (!e.zpConfirmed().isEmpty()) {
				zps.add("fn=" + e.entry + " sites=" + e.zpSites + " in=" + e.zpIn.size() +
					" set=" + hex(e.zpSet) + " confirmed=" + e.zpConfirmed().size() + " words=" +
					e.zpWord.stream().filter(w -> e.zpSet.containsKey(w)).count() + " complete=" +
					e.complete + " regs=" + e.inMask);
			}
		}
	}

	private void add(String name, boolean callee, boolean caller, FnEvidence e) {
		Counter c = cases.computeIfAbsent(name, k -> new Counter());
		String kind = null;
		if (callee) {
			c.callee++;
		}
		if (caller) {
			c.caller++;
		}
		if (callee && caller) {
			c.both++;
			kind = "both";
		}
		else if (callee) {
			kind = "callee";
		}
		else if (caller) {
			kind = "caller";
		}
		if (kind != null) {
			List<String> l = c.samples.computeIfAbsent(kind, k -> new ArrayList<>());
			if (l.size() < ("both".equals(kind) ? samples : 1)) {
				l.add("fn=" + e.entry + " callers=" + e.sites);
			}
		}
	}
}
