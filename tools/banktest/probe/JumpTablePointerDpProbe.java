// Narrow probe (grm-9nxj.34): does the 65816 jump-table analyzer's LOW-BYTE fallback for
// direct-page pointer stores ever pick a different store than an EXACT DP match would?
// For every `JMP (ptr)` / `JML [ptr]` (and every direct call whose single flow target is such a
// jump with nothing falling into it) it re-derives W65816JumpTableAnalyzer.pointerDispatch's
// backward walk (12 fall-through instructions, stopping at a break or at another flow into an
// instruction that is not the start), and for each dp-operand store in it computes
//   lowK   = (v & 0xff) - (ptr & 0xff)                 (the fallback, DP unknown)
//   exactK = ((DP + (v & 0xff)) & 0xffff) - ptr        (DP stamped)
// each valid only in 0..bytes-1. One `JTPD` line per store with lowK>=0 or exactK>=0, verdict
// agree / LOW_ONLY / EXACT_ONLY / DP_UNKNOWN; then a `JTPD summary` line. Every mnemonic is
// reported (the analyzer accepts A stores only). Read-only; no ROM bytes. Run on snes-analysis:
//   REALROM_EXTRA_POSTSCRIPT=JumpTablePointerDpProbe.java REALROM_WORK_DIR=<dir> ...
//@category RetroMachines.Test
package probe;

import java.math.BigInteger;
import java.util.*;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.*;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.*;

public class JumpTablePointerDpProbe extends GhidraScript {
	private static final int LOOKBACK = 12;
	private static final Set<String> STORES = Set.of("STA", "STX", "STY", "STZ");

	@Override
	protected void run() throws Exception {
		Listing l = currentProgram.getListing();
		Register dpReg = currentProgram.getRegister("DP");
		int sites = 0, resolvedSites = 0;
		Map<String, Integer> verdicts = new TreeMap<>();
		for (Instruction in : l.getInstructions(true)) {
			FlowType ft = in.getFlowType();
			Instruction jump = in;
			String kind;
			if (ft.isCall() && !ft.isComputed()) {
				Address[] flows = in.getFlows();
				if (flows.length != 1) continue;
				Instruction j = l.getInstructionAt(flows[0]);
				if (j == null || bytes(j) == 0 || fallsFrom(l, j) != null) continue;
				jump = j;
				kind = "thunk";
			} else {
				kind = "direct";
			}
			int n = bytes(jump);
			if (n == 0) continue;
			long ptr = opValue(jump);
			if (ptr < 0) continue;
			ptr &= 0xffff;
			sites++;
			boolean resolved = false;
			for (Reference r : jump.getReferencesFrom())
				if (r.getReferenceType().isComputed() || r.getReferenceType().isJump()) resolved = true;
			if (kind.equals("thunk"))
				for (Reference r : in.getReferencesFrom())
					if (r.getReferenceType().isCall() && !r.getToAddress().equals(jump.getMinAddress()))
						resolved = true;
			if (resolved) resolvedSites++;
			String head = "JTPD site=" + in.getAddress() + " kind=" + kind + (n == 2 ? "/JMP()" : "/JML[]") +
				" jump=" + jump.getAddress() + " ptr=" + String.format("%04x", ptr) + " resolved=" + resolved;
			Instruction cur = in;
			for (int i = 0; i < LOOKBACK; i++) {
				Instruction prev = l.getInstructionBefore(cur.getMinAddress());
				if (prev == null || !cur.getMinAddress().equals(prev.getFallThrough()) ||
					(cur != in && hasFlowInto(cur))) break;
				cur = prev;
				String mn = cur.getMnemonicString().toUpperCase();
				if (!STORES.contains(mn) || cur.getNumOperands() != 1) continue;
				String op = cur.getDefaultOperandRepresentation(0);
				if (!op.startsWith("<") || op.contains(",") || op.contains("(") || op.contains("[")) continue;
				long v = opValue(cur);
				if (v < 0) continue;
				BigInteger dp = dpReg == null ? null : cur.getValue(dpReg, false);
				long lowK = (v & 0xff) - (ptr & 0xff);
				if (lowK < 0 || lowK >= n) lowK = -1;
				long exactK = -1;
				if (dp != null) {
					exactK = ((dp.longValue() + (v & 0xff)) & 0xffff) - ptr;
					if (exactK < 0 || exactK >= n) exactK = -1;
				}
				if (lowK < 0 && exactK < 0) continue;
				String verdict;
				if (dp == null) verdict = "DP_UNKNOWN";
				else if (lowK == exactK) verdict = "agree";
				else if (lowK >= 0 && exactK < 0) verdict = "LOW_ONLY";
				else if (exactK >= 0 && lowK < 0) verdict = "EXACT_ONLY";
				else verdict = "DIFFERENT_BYTE";
				verdicts.merge(verdict, 1, Integer::sum);
				println(head + " store=" + cur.getAddress() + " " + mn + " op=" + op + " dp=" +
					(dp == null ? "?" : String.format("%04x", dp.longValue())) + " lowK=" + lowK +
					" exactK=" + exactK + " verdict=" + verdict);
			}
		}
		println("JTPD summary sites=" + sites + " resolvedSites=" + resolvedSites + " stores=" + verdicts);
	}

	private static int bytes(Instruction j) {
		FlowType ft = j.getFlowType();
		if (!ft.isComputed() || ft.isCall() || j.getNumOperands() != 1) return 0;
		String op = j.getDefaultOperandRepresentation(0);
		if (op.startsWith("(") && !op.contains(",")) return 2;
		return op.startsWith("[") ? 3 : 0;
	}

	private static Instruction fallsFrom(Listing l, Instruction in) {
		Instruction p = l.getInstructionBefore(in.getMinAddress());
		return p != null && in.getMinAddress().equals(p.getFallThrough()) ? p : null;
	}

	private static boolean hasFlowInto(Instruction in) {
		for (Reference r : in.getProgram().getReferenceManager().getReferencesTo(in.getMinAddress()))
			if (r.getReferenceType().isFlow()) return true;
		return false;
	}

	private static long opValue(Instruction in) {
		for (Object o : in.getOpObjects(0)) {
			if (o instanceof Scalar s) return s.getUnsignedValue();
			if (o instanceof Address a) return a.getOffset();
		}
		return -1;
	}
}
