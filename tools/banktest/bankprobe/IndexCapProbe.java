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
// Which index-cap extensions would matter on real SNES code? (follow-up to grm-a3l7 item 12C)
//
// MEASUREMENT ONLY: changes nothing. For every 65816 dispatch site the jump-table analyzer runs
// W65816JumpTableAnalyzer.indexCap on (every instruction for which dispatchOf(..) is non-null,
// at the dispatch's index instruction), this probe re-runs the same backward walk -- a port of
// indexCap kept in step by a self-check against the real indexCap -- and logs one ICP line:
//   the current derived cap and final cap; the instruction that ENDED the walk and on which side
//   of TAX it sat (A = in the accumulator's derivation, X = between TAX and the dispatch); a
//   classification of the stop into five candidate extensions or "other:<why>":
//     1 CPX/CPY #k + BCS/BCC guard between TAX and the dispatch
//     2 offset in the A derivation: DEC A / INC A / SBC #k / ADC #k (carry from a CLC/SEC)
//     3 sign guard BPL/BMI on N produced by A (or by TAX)
//     4 LSR A in the derivation
//     5 ORA #k / EOR #k in the derivation
//   and, for the matching category AND for all five together, the HYPOTHETICAL cap the walk would
//   give if the extension existed (own value-set evaluator, a copy of W65816JumpTables.derivedCap
//   plus ADD/LSR/ORA/EOR; an ADD wraps mod 2^16 honestly: DEC A of 0 gives $FFFF, which defeats a
//   shifted cap; "NW" variants drop the wrapped value, i.e. assume a separate A != 0 fact).
// The table-scan cap is not reachable from here; `resolved=` is the number of distinct flow
// targets the real analysis resolved from the site, to judge whether a tighter cap would have cut
// anything (tighten AND resolved > hypothetical = `matters=Y`).
//
// Only dispatch sites found by the analyzer's own loop (dispatchOf) are probed; the RTS-trick
// caller of indexCap (W65816RtsTrick) is not.
// NOT PORTED (grm-9nxj.69): the real indexCap's tripled index (LDA m / ASL A / [CLC] / ADC m) and
// guards met by their TAKEN branch or testing N (CMP #k / BMI). The port stops at those, so a site
// using them shows up as a selfCheckMismatch -- expected, not a drift; port them if it matters.
//
// Run on analysed SNES rows (the extension jar must be staged; build/ghidra-home):
//   REALROM_EXTRA_POSTSCRIPT=IndexCapProbe.java REALROM_WORK_DIR=<dir> \
//       bash tools/banktest/realrom-test.sh check snes-analysis
//   bash tools/banktest/snes-rom-sweep.sh --script IndexCapProbe.java --analysis --list FILE
// Aggregate the ICP lines of a log directory with
//   python -I tools/recon/snes/indexcap_probe_summary.py <dir of logs>
// Output lines: ICP site=.. (one per site), ICPSEQ (the straight-line instructions before it),
// ICP summary (per program).
package bankprobe;

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.BitSet;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.Reference;

public class IndexCapProbe extends GhidraScript {

	private static final int SHIFT = 0, MASK = 1, BELOW = 2, AT_LEAST = 3, ADD = 4, LSR = 5,
			ORA = 6, EOR = 7;
	private static final int DOMAIN = 0x10000;

	private record Op(int kind, long v) {}

	private static final class Ext {
		boolean cpx, off, sign, lsr, orx;

		static Ext of(int cat) {
			Ext e = new Ext();
			e.cpx = cat == 1;
			e.off = cat == 2;
			e.sign = cat == 3;
			e.lsr = cat == 4;
			e.orx = cat == 5;
			return e;
		}

		static Ext all() {
			Ext e = new Ext();
			e.cpx = e.off = e.sign = e.lsr = e.orx = true;
			return e;
		}
	}

	private static final class Walk {
		List<Op> chain = new ArrayList<>();   // forward (program) order
		Instruction stop;
		String stopKind = "none";
		boolean aSide;
		boolean carryUnknown;
		int bounding;   // MASK/BELOW/AT_LEAST ops in the chain
	}

	private Class<?> analyzer, shapes, pcode, cpuRegs, jumpTables, flagKind;
	private int maxEntries;
	private Object regs;

	@Override
	protected void run() throws Exception {
		if (!currentProgram.getLanguageID().getIdAsString().startsWith("65816")) {
			println("ICP skip language " + currentProgram.getLanguageID());
			return;
		}
		analyzer = Class.forName("retromachines.w65816.dispatch.W65816JumpTableAnalyzer");
		shapes = Class.forName("retromachines.w65816.W65816Shapes");
		pcode = Class.forName("retromachines.dataflow.PcodeShapes");
		cpuRegs = Class.forName("retromachines.dataflow.CpuRegs");
		jumpTables = Class.forName("retromachines.w65816.dispatch.W65816JumpTables");
		flagKind = Class.forName("retromachines.dataflow.CpuRegs$FlagKind");
		Field me = jumpTables.getDeclaredField("MAX_ENTRIES");
		me.setAccessible(true);
		maxEntries = me.getInt(null);
		regs = call(cpuRegs, "of", null, currentProgram.getLanguage());

		Listing listing = currentProgram.getListing();
		int sites = 0, finite = 0, mismatch = 0, tighten = 0;
		for (Instruction in : listing.getInstructions(true)) {
			Object d = call(analyzer, "dispatchOf", null, listing, in);
			if (d == null) {
				continue;
			}
			Instruction idx = (Instruction) call(d.getClass(), "index", d);
			if (idx == null) {
				continue;
			}
			sites++;
			int[] r = probeSite(listing, in, idx);
			finite += r[0];
			mismatch += r[1];
			tighten += r[2];
		}
		println("ICP summary program=" + currentProgram.getName() + " sites=" + sites +
			" finiteDerived=" + finite + " selfCheckMismatch=" + mismatch +
			" tightenAny=" + tighten);
	}

	/** Returns {finite derived cap?1:0, self-check mismatch?1:0, any extension tightens?1:0}. */
	private int[] probeSite(Listing listing, Instruction site, Instruction idx) throws Exception {
		Register xfReg = currentProgram.getRegister("ctx_XF");
		BigInteger xf = idx.getValue(xfReg, false);
		int cap0 = xf != null && xf.intValue() == 1 ? 128 : maxEntries;
		BigInteger mf = idx.getValue(currentProgram.getRegister("ctx_MF"), false);
		String m = mf == null ? "?" : mf.intValue() == 1 ? "8" : "16";
		boolean idxY = idx.toString().toUpperCase().contains(",Y");
		int current = (Integer) call(analyzer, "indexCap", null, listing, idx);

		Walk base = walk(listing, idx, new Ext(), idxY);
		int derived = derive(base.chain, true);
		int finalCap = Math.min(cap0, derived);
		int mismatch = finalCap == current ? 0 : 1;

		String cat = classify(listing, base, idxY);
		int catNo = cat.length() > 0 && Character.isDigit(cat.charAt(0)) ? cat.charAt(0) - '0' : 0;

		Set<Address> targets = new LinkedHashSet<>();
		for (Reference r : site.getReferencesFrom()) {
			if (r.getReferenceType().isFlow()) {
				targets.add(r.getToAddress());
			}
		}
		int resolved = targets.size();

		StringBuilder sb = new StringBuilder();
		sb.append("ICP site=").append(site.getMinAddress());
		if (!site.equals(idx)) {
			sb.append(" index=").append(idx.getMinAddress());
		}
		sb.append(" mn=").append(site.getMnemonicString()).append(" m=").append(m);
		sb.append(" cap0=").append(cap0).append(" derived=").append(derived);
		sb.append(" final=").append(finalCap).append(" real=").append(current);
		sb.append(" resolved=").append(resolved);
		sb.append(" side=").append(base.aSide ? "A" : "X");
		sb.append(" stop=").append(base.stopKind);
		sb.append(" stopAt=").append(base.stop == null ? "-" : base.stop.getMinAddress());
		sb.append(" cat=").append(cat.replace(' ', '_'));
		int[] tightenAny = { 0 };
		if (catNo > 0) {
			Walk w = walk(listing, idx, Ext.of(catNo), idxY);
			append(sb, "", w, cap0, finalCap, resolved, base, tightenAny);
		}
		Walk wa = walk(listing, idx, Ext.all(), idxY);
		append(sb, "All", wa, cap0, finalCap, resolved, base, new int[1]);
		println(sb.toString());
		println("ICPSEQ site=" + site.getMinAddress() + " " + sequence(listing, idx, 9));
		return new int[] { derived < maxEntries ? 1 : 0, mismatch, tightenAny[0] };
	}

	private void append(StringBuilder sb, String tag, Walk w, int cap0, int finalCap, int resolved,
			Walk base, int[] tightenAny) {
		int h = Math.min(cap0, derive(w.chain, true));
		int hnw = Math.min(cap0, derive(w.chain, false));
		boolean guard = w.bounding > base.bounding;
		sb.append(' ').append(tag.isEmpty() ? "hyp" : "hyp" + tag).append('=').append(h);
		sb.append(' ').append("hypNW").append(tag).append('=').append(hnw);
		sb.append(' ').append("guard").append(tag).append('=').append(guard ? "Y" : "N");
		sb.append(' ').append("tighten").append(tag).append('=').append(h < finalCap ? "Y" : "N");
		sb.append(' ').append("tightenNW").append(tag).append('=').append(hnw < finalCap ? "Y" : "N");
		sb.append(' ').append("matters").append(tag).append('=')
				.append(h < finalCap && resolved > h ? "Y" : "N");
		sb.append(' ').append("mattersNW").append(tag).append('=')
				.append(hnw < finalCap && resolved > hnw ? "Y" : "N");
		sb.append(' ').append("stop2").append(tag).append('=').append(w.stopKind);
		if (w.carryUnknown) {
			sb.append(" carryUnknown").append(tag).append("=Y");
		}
		if (h < finalCap) {
			tightenAny[0] = 1;
		}
	}

	// ---- classification -------------------------------------------------------------------

	/** "1".."5" plus a label, or "other:<why>". */
	private String classify(Listing listing, Walk w, boolean idxY) throws Exception {
		Instruction s = w.stop;
		String kind = w.stopKind;
		if (s == null) {
			return "other:" + kind;
		}
		String mn = s.getMnemonicString().toUpperCase();
		if (kind.startsWith("branch:")) {
			Instruction p2 = fallsFrom(listing, s);
			boolean carry = (Boolean) call(shapes, "branchesOn", null, s, flag("CARRY"), true) ||
				(Boolean) call(shapes, "branchesOn", null, s, flag("CARRY"), false);
			boolean neg = (Boolean) call(shapes, "branchesOn", null, s, flag("NEGATIVE"), true) ||
				(Boolean) call(shapes, "branchesOn", null, s, flag("NEGATIVE"), false);
			if (carry && !w.aSide && p2 != null && isCompareXY(p2, idxY)) {
				return "1:cpx-guard";
			}
			if (neg && p2 != null) {
				if (!w.aSide && (Boolean) call(shapes, "copiesAccumulatorToX", null, p2)) {
					return "3:sign-after-tax";
				}
				if (w.aSide && writesA(p2)) {
					return "3:sign-on-A";
				}
			}
			return "other:" + mn + (w.aSide ? "(A-side)" : "(X-side)");
		}
		if (w.aSide) {
			String t = s.toString().trim().toUpperCase();
			if (t.matches("(DEC|INC)( A)?")) {
				return "2:dec/inc";
			}
			if ((mn.equals("SBC") || mn.equals("ADC")) && immediate(s) != null) {
				return "2:" + mn.toLowerCase() + "#";
			}
			if (t.matches("LSR( A)?")) {
				return "4:lsr";
			}
			if ((mn.equals("ORA") || mn.equals("EOR")) && immediate(s) != null) {
				return "5:" + mn.toLowerCase() + "#";
			}
		}
		return "other:" + mn + (w.aSide ? "(A-side)" : "(X-side)") +
			(kind.startsWith("flow-in") || kind.startsWith("no-pred") || kind.equals("depth")
					? "[" + kind + "]" : "");
	}

	private boolean isCompareXY(Instruction in, boolean idxY) {
		String mn = in.getMnemonicString().toUpperCase();
		return (mn.equals(idxY ? "CPY" : "CPX")) && immediate(in) != null;
	}

	private boolean writesA(Instruction in) throws Exception {
		Register acc = (Register) call(cpuRegs, "acc", regs);
		Register wide = (Register) call(cpuRegs, "accWide", regs);
		return (Boolean) call(pcode, "writesRegister", null, in, acc) ||
			(wide != null && (Boolean) call(pcode, "writesRegister", null, in, wide));
	}

	// ---- the walk (a port of W65816JumpTableAnalyzer.indexCap) ----------------------------

	private Walk walk(Listing listing, Instruction site, Ext ext, boolean idxY) throws Exception {
		Walk w = new Walk();
		Instruction cur = site;
		boolean sawTax = false;
		List<Op> chain = new ArrayList<>();   // latest first
		Register acc = (Register) call(cpuRegs, "acc", regs);
		Register wide = (Register) call(cpuRegs, "accWide", regs);
		Register x = (Register) call(cpuRegs, "x", regs);
		boolean exhausted = true;
		for (int i = 0; i < 12; i++) {
			Instruction prev = listing.getInstructionBefore(cur.getMinAddress());
			if (prev == null || !cur.getMinAddress().equals(prev.getFallThrough())) {
				stop(w, cur, "no-pred", sawTax);
				exhausted = false;
				break;
			}
			if (hasFlowInto(cur)) {
				stop(w, cur, "flow-in:" + cur.getMnemonicString(), sawTax);
				exhausted = false;
				break;
			}
			if (prev.getFlowType().isJump()) {
				boolean bcs = (Boolean) call(shapes, "branchesOn", null, prev, flag("CARRY"), true);
				boolean bcc = (Boolean) call(shapes, "branchesOn", null, prev, flag("CARRY"), false);
				Instruction cmp = sawTax && (bcc || bcs) && !hasFlowInto(prev)
						? fallsFrom(listing, prev) : null;
				Long k = cmp != null
						? (Long) call(pcode, "compareAccumulatorWithConstant", null, cmp) : null;
				if (k != null) {
					chain.add(new Op(bcs ? BELOW : AT_LEAST, k));
					cur = cmp;
					continue;
				}
				Instruction p2 = fallsFrom(listing, prev);
				// Extension 1: CPX/CPY #k plus BCS/BCC on the X side.
				if (ext.cpx && !sawTax && (bcc || bcs) && !hasFlowInto(prev) && p2 != null &&
					isCompareXY(p2, idxY)) {
					chain.add(new Op(bcs ? BELOW : AT_LEAST, immediate(p2)));
					cur = p2;
					continue;
				}
				// Extension 3: BMI/BPL on N produced by A (or TAX).
				if (ext.sign && !hasFlowInto(prev) && p2 != null) {
					boolean bmi = (Boolean) call(shapes, "branchesOn", null, prev, flag("NEGATIVE"),
						true);
					boolean bpl = (Boolean) call(shapes, "branchesOn", null, prev, flag("NEGATIVE"),
						false);
					boolean ok = bmi || bpl;
					ok = ok && (sawTax ? writesA(p2)
							: (Boolean) call(shapes, "copiesAccumulatorToX", null, p2));
					if (ok) {
						BigInteger mf = prev.getValue(currentProgram.getRegister("ctx_MF"), false);
						long lim = mf != null && mf.intValue() == 1 ? 0x80 : 0x8000;
						// BMI skips when negative, so falling through means A < lim.
						chain.add(new Op(bmi ? BELOW : AT_LEAST, lim));
						cur = prev;
						continue;
					}
				}
				stop(w, prev, "branch:" + prev.getMnemonicString(), sawTax);
				exhausted = false;
				break;
			}
			cur = prev;
			if (!sawTax) {
				if ((Boolean) call(shapes, "copiesAccumulatorToX", null, cur)) {
					sawTax = true;
					continue;
				}
				Object pulled = call(shapes, "pull", null, cur);
				if (pulled != null && String.valueOf(call(pulled.getClass(), "role", pulled))
						.equals("X")) {
					Instruction first = (Instruction) call(analyzer, "zeroExtendingTransfer", null,
						listing, cur);
					if (first == null) {
						stop(w, cur, "X:" + cur.getMnemonicString(), false);
						exhausted = false;
						break;
					}
					cur = first;
					sawTax = true;
					continue;
				}
				if (plain(cur) && !(Boolean) call(pcode, "writesRegisterBeyondHighZero", null, cur,
					x)) {
					continue;
				}
				stop(w, cur, "X:" + cur.getMnemonicString(), false);
				exhausted = false;
				break;
			}
			if ((Boolean) call(shapes, "shiftsAccumulatorLeft", null, cur)) {
				chain.add(new Op(SHIFT, 1));
				continue;
			}
			String t = cur.toString().trim().toUpperCase();
			String mn = cur.getMnemonicString().toUpperCase();
			if (ext.lsr && t.matches("LSR( A)?")) {
				chain.add(new Op(LSR, 1));
				continue;
			}
			if (ext.off && t.matches("(DEC|INC)( A)?")) {
				chain.add(new Op(ADD, t.startsWith("DEC") ? -1 : 1));
				continue;
			}
			if (ext.off && (mn.equals("ADC") || mn.equals("SBC")) && immediate(cur) != null) {
				Boolean carry = knownCarry(listing, cur);
				if (carry == null) {
					w.carryUnknown = true;
				}
				else {
					long k = immediate(cur);
					long delta = mn.equals("ADC") ? k + (carry ? 1 : 0) : -(k + (carry ? 0 : 1));
					chain.add(new Op(ADD, delta));
					continue;
				}
			}
			if (ext.orx && (mn.equals("ORA") || mn.equals("EOR")) && immediate(cur) != null) {
				chain.add(new Op(mn.equals("ORA") ? ORA : EOR, immediate(cur)));
				continue;
			}
			if (plain(cur) && !(Boolean) call(pcode, "writesRegister", null, cur, acc) &&
				!(wide != null && (Boolean) call(pcode, "writesRegister", null, cur, wide))) {
				continue;
			}
			Long mask = (Long) call(pcode, "andAccumulatorConstant", null, cur);
			if (mask != null) {
				chain.add(new Op(MASK, mask));
				continue;
			}
			stop(w, cur, "A:" + cur.getMnemonicString(), true);
			exhausted = false;
			break;
		}
		if (exhausted) {
			stop(w, cur, "depth", sawTax);
		}
		Collections.reverse(chain);
		w.chain = chain;
		for (Op o : chain) {
			if (o.kind() == MASK || o.kind() == BELOW || o.kind() == AT_LEAST) {
				w.bounding++;
			}
		}
		return w;
	}

	private static void stop(Walk w, Instruction at, String kind, boolean aSide) {
		w.stop = at;
		w.stopKind = kind;
		w.aSide = aSide;
	}

	/** Carry known from a CLC/SEC within 4 straight-line instructions before {@code in}. */
	private Boolean knownCarry(Listing listing, Instruction in) {
		Instruction c = in;
		for (int i = 0; i < 4; i++) {
			c = fallsFrom(listing, c);
			if (c == null) {
				return null;
			}
			String mn = c.getMnemonicString().toUpperCase();
			if (mn.equals("CLC")) {
				return Boolean.FALSE;
			}
			if (mn.equals("SEC")) {
				return Boolean.TRUE;
			}
			String t = mn;
			if (t.equals("ADC") || t.equals("SBC") || t.equals("CMP") || t.equals("CPX") ||
				t.equals("CPY") || t.startsWith("ASL") || t.equals("LSR") || t.equals("ROL") ||
				t.equals("ROR") || t.equals("XCE") || t.equals("PLP") || t.equals("SEP") ||
				t.equals("REP")) {
				return null;
			}
		}
		return null;
	}

	// ---- value-set evaluator (W65816JumpTables.derivedCap + ADD/LSR/ORA/EOR) ---------------

	private int derive(List<Op> ops, boolean wrap) {
		BitSet values = new BitSet();
		values.set(0, DOMAIN);
		int shifts = 0;
		for (Op op : ops) {
			BitSet next = new BitSet();
			switch (op.kind()) {
				case SHIFT -> {
					shifts++;
					continue;
				}
				case MASK -> {
					long m = op.v() >>> shifts;
					for (int v = values.nextSetBit(0); v >= 0; v = values.nextSetBit(v + 1)) {
						next.set((int) (v & m & (DOMAIN - 1)));
					}
				}
				case BELOW, AT_LEAST -> {
					long k = op.v() >>> shifts;
					boolean below = op.kind() == BELOW;
					if (shifts != 0 && (op.v() & ((1L << shifts) - 1)) != 0) {
						return maxEntries;
					}
					next.or(values);
					if (below) {
						next.clear((int) Math.min(k, DOMAIN), DOMAIN);
					}
					else {
						next.clear(0, (int) Math.min(k, DOMAIN));
					}
				}
				default -> {
					if (shifts != 0) {
						return maxEntries;   // an op on the shifted value: not modelled
					}
					for (int v = values.nextSetBit(0); v >= 0; v = values.nextSetBit(v + 1)) {
						long r;
						switch (op.kind()) {
							case ADD -> r = v + op.v();
							case LSR -> r = v >>> 1;
							case ORA -> r = v | op.v();
							default -> r = v ^ op.v();
						}
						if (op.kind() == ADD && !wrap && (r < 0 || r >= DOMAIN)) {
							continue;
						}
						next.set((int) (r & (DOMAIN - 1)));
					}
				}
			}
			if (next.isEmpty()) {
				return maxEntries;
			}
			values = next;
		}
		if (values.cardinality() == DOMAIN && shifts == 0) {
			return maxEntries;
		}
		long maxIndex = ((long) values.length() - 1) << shifts;
		return (int) Math.min(maxEntries, maxIndex / 2 + 1);
	}

	// ---- helpers ----------------------------------------------------------------------------

	private boolean plain(Instruction in) throws Exception {
		return in.getFlowType().isFallthrough() && !(Boolean) call(pcode, "hasFlowOp", null, in);
	}

	private static Instruction fallsFrom(Listing listing, Instruction in) {
		Instruction p = listing.getInstructionBefore(in.getMinAddress());
		return p != null && in.getMinAddress().equals(p.getFallThrough()) ? p : null;
	}

	private static boolean hasFlowInto(Instruction in) {
		for (Reference r : in.getProgram().getReferenceManager()
				.getReferencesTo(in.getMinAddress())) {
			if (r.getReferenceType().isFlow()) {
				return true;
			}
		}
		return false;
	}

	/** The immediate operand {@code #k} of a one-operand instruction, or null. */
	private static Long immediate(Instruction in) {
		if (in.getNumOperands() != 1 || !in.toString().contains("#")) {
			return null;
		}
		for (Object o : in.getOpObjects(0)) {
			if (o instanceof Scalar s) {
				return s.getUnsignedValue();
			}
		}
		return null;
	}

	private String sequence(Listing listing, Instruction last, int n) {
		List<String> parts = new ArrayList<>();
		Instruction c = last;
		for (int i = 0; i < n && c != null; i++) {
			parts.add(c.getMinAddress() + " " + c.toString());
			c = fallsFrom(listing, c);
		}
		Collections.reverse(parts);
		return String.join(" ; ", parts);
	}

	@SuppressWarnings({ "unchecked", "rawtypes" })
	private Object flag(String name) {
		return Enum.valueOf((Class<Enum>) flagKind, name);
	}

	private static final Map<Class<?>, Class<?>> BOX = Map.of(boolean.class, Boolean.class,
		int.class, Integer.class, long.class, Long.class);

	private static boolean accepts(Class<?> p, Object a) {
		if (a == null) {
			return !p.isPrimitive();
		}
		return p.isInstance(a) || BOX.getOrDefault(p, p).isInstance(a);
	}

	/** Reflective call of a (possibly package-private) method found by name and argument types. */
	private static Object call(Class<?> c, String name, Object recv, Object... args)
			throws Exception {
		for (Method m : c.getDeclaredMethods()) {
			if (!m.getName().equals(name) || m.getParameterCount() != args.length) {
				continue;
			}
			boolean ok = true;
			Class<?>[] pt = m.getParameterTypes();
			for (int i = 0; i < pt.length; i++) {
				ok &= accepts(pt[i], args[i]);
			}
			if (ok) {
				m.setAccessible(true);
				return m.invoke(recv, args);
			}
		}
		throw new NoSuchMethodException(c.getName() + "." + name);
	}

}
