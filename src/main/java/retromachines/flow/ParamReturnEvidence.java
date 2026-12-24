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
package retromachines.flow;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.BitSet;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.OptionalInt;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.symbol.FlowType;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceManager;

import retromachines.dataflow.CpuRegs;
import retromachines.dataflow.IndexWidth;
import retromachines.dataflow.PcodeShapes;
import retromachines.w65816.W65816DirectPageAnalyzer;
/**
 * Per-function PARAMETER / RETURN-VALUE evidence for the 6502-family CPUs (6502, 6510, 65816,
 * SPC700; bead grm-etbh, stages E1 and E4). The engine only OBSERVES: it commits nothing to the program. A later
 * stage turns a {@link Proposal} into a function signature.
 * <p>
 * Everything is derived from instruction p-code through {@link PcodeShapes} and {@link CpuRegs}
 * (no mnemonic strings): which of A/X/Y a function reads before writing (inputs), which it leaves
 * different from entry at a return (outputs), the carry flag's value at the returns (constant or
 * computed), the zero-page cells it loads before storing, and whether the analysis was COMPLETE
 * (no computed jump or call, no unknown callee, no odd stack discipline, every path returns).
 * <p>
 * <b>Register model.</b> Each of A/X/Y holds, per instruction entry, a SET of symbolic values:
 * {@code ENTRY(A)}, {@code ENTRY(X)}, {@code ENTRY(Y)} or {@code CHANGED}. A plain register copy
 * ({@code TAX}) moves the symbol without counting as a use; a push stores the symbol on a modelled
 * stack and the matching pull restores it, so a saved-and-restored register is neither an input
 * nor an output (a push alone is not a use of the register). A non-copy read of a register that may
 * still hold {@code ENTRY(S)} makes {@code S} an input. A register is an OUTPUT iff its value set at
 * some return is anything other than exactly {@code {ENTRY(R)}} (liveness-correct, not "written on
 * some path"). A register that leaves holding another register's entry value is an output AND makes
 * that other register an input (the value flows through).
 * <p>
 * <b>Interprocedural.</b> Summaries are computed callee-first with a bounded worklist fixpoint
 * (monotone from a bottom summary, so recursion and cycles settle). A direct call applies the
 * callee's summary: its inputs are reads at the call site, its outputs are writes, registers it
 * preserves pass through, its carry result composes with the current carry. A jump (or branch) out
 * of the body into another function's entry inherits that function's summary as this function's
 * return. A call to an unknown target clobbers everything and makes the caller incomplete; an
 * incomplete callee makes its callers incomplete.
 * <p>
 * <b>Caller side.</b> For every direct call site the engine records, over a bounded path search
 * from the call's return point, whether any path reads A/X/Y or branches on C/Z/N before the
 * resource is written, and (linear look-back of eight instructions) which resources and
 * zero-page cells are written just before the call.
 * <p>
 * <b>65816 width.</b> An input's width comes from the size of the register varnode the reading
 * instruction's decoded p-code touches (which already reflects the M/X context the disassembler
 * used, the same facts {@code W65816WidthEffects} reads); a register read both wide and narrow, or
 * only through a pass-through, has unknown width and the {@link Proposal} is marked incomplete.
 * <p>
 * <b>Zero-page inputs (grm-etbh.5).</b> A cell is an input when it is loaded before it is stored, and
 * CONFIRMED when every call site (and every jump in from another function) stores it in the
 * straight-line code just before; a cell only some callers set is ordinary shared state. Cells are
 * addresses, so on the 65816 only an instruction whose DP is stamped takes part, and on the SPC700 a
 * body that sets P is left out.
 * <p>
 * <b>SPC700 (grm-etbh.4).</b> The flags are separate registers here too, so nothing is special
 * except {@code YA}: a word operation ({@code MOVW}, {@code ADDW}, {@code MUL}, {@code DIV}) reads
 * and writes A and Y, and the two are tracked as separate 8-bit registers. When callers read both
 * and either side handles them as one word, the return is the 16-bit {@code YA}; returning A alone
 * would drop the high byte of a pointer or product. Parameters stay separate A and Y, which loses
 * nothing: {@code MOVW $F2,YA} is a DSP register number and its data, not a word.
 * <p>
 * <b>65816 index narrowing (grm-etbh.2).</b> Going from X=0 to X=1 zeroes XHigh and YHigh, and the
 * p-code of {@code SEP}, {@code PLP} and {@code XCE} spells that out. It changes an entry value only
 * when that value could have a high half: a {@code PLP} of a status byte this function pushed goes
 * back to a width the value already had, and a function entered with X=1 was given a zero high
 * half. Otherwise it is a real truncation, and an output. The low half always survives, so in a
 * caller a narrowing does not end the search for a read.
 */
public final class ParamReturnEvidence {

	/** Resource indexes: A, X, Y, carry, zero, negative. */
	public static final int RA = 0, RX = 1, RY = 2, RC = 3, RZ = 4, RN = 5;
	/** Carry value lattice bits at a return. */
	public static final int C_ENTRY = 1, C_ZERO = 2, C_ONE = 4, C_UNK = 8;

	private static final int CHG = 8;
	/** Stack-only value: the status byte a {@code PHP} pushed. */
	private static final int STATUS = 16;
	/**
	 * Beside {@link #CHG}: the register may still hold its own entry value, or its low half, because a
	 * callee changes it on some paths only or the 65816 truncated it.
	 */
	private static final int KEPT = 32;
	/** A modelled stack entry is {@code (bytes << STACK_SHIFT) | valueSet}. */
	private static final int STACK_SHIFT = 6;
	private static final int MAX_INSNS = 3000;
	private static final int MAX_PASSES = 12;
	private static final int LOOK = 8;
	private static final int PATH_STEPS = 400;
	/** Straight-line instructions searched before a call for stores to the callee's input cells. */
	private static final int ZP_LOOK = 16;
	/** Look-ahead path bit: an XBA moved the returned B into A, and A is unwritten since. */
	private static final int SWAPPED = 64;

	/** Bits of {@link FnEvidence#retM}/{@link FnEvidence#retX}. */
	public static final int W_8 = 1;
	public static final int W_16 = 2;
	public static final int W_UNK = 4;

	private ParamReturnEvidence() {
	}

	// ------------------------------------------------------------------
	// Public data
	// ------------------------------------------------------------------

	/** Everything the engine knows about one function. Fields are read-only to consumers. */
	public static final class FnEvidence {
		public final Address entry;
		/** False for a function that was skipped (no body, over the size cap, thunk). */
		public boolean analyzed;
		public boolean complete = true;
		/** Masks over A=1, X=2, Y=4. */
		public int inMask;
		public int inWide;
		public int inNarrow;
		public int outMask;
		/** Subset of {@link #outMask}: a return may still leave its entry value, or its low half. */
		public int outPartial;
		/** A return leaves these at exactly their entry value; another one may not. */
		private int untouched;
		public boolean carryIn;
		/** Union of {@code C_*} bits over the returns. */
		public int carry = C_ENTRY;
		public int returns;
		/**
		 * 65816 only: widths the M flag (A) and X flag (X/Y) had at this function's return
		 * instructions, a union of {@link #W_8}, {@link #W_16}, {@link #W_UNK}.
		 */
		public int retM;
		public int retX;
		/** SPC700 only: some return leaves A and Y as one word operation wrote them (YA). */
		public boolean retPair;
		/**
		 * 65816 only, A/X/Y bits: this function or a callee writes the register's HIGH byte (B, XHigh,
		 * YHigh) somewhere. A restore is not recognised, so this over-claims.
		 */
		public int highWrite;
		public int indirect;
		public boolean tail;
		/**
		 * Zero-page / direct-page cells, as addresses in the default space's bank 0, loaded before
		 * stored on some path.
		 */
		public final Set<Integer> zpIn = new TreeSet<>();
		/** Cells of {@link #zpIn} one instruction loads together with the next cell (a word or pointer). */
		public final Set<Integer> zpWord = new TreeSet<>();
		/** Candidate cells stored on EVERY path to a return. */
		public final Set<Integer> zpWritten = new TreeSet<>();
		// caller side
		public int sites;
		public int jumpRefs;
		/** A/X/Y bits: some caller reads it after the call before writing it. */
		public int afterRead;
		/**
		 * 65816 only, A/X/Y bits: some caller's first read after the call uses the register's high byte
		 * ({@code afterHigh}), reads it only to mask it off as {@code AND #$00FF} does
		 * ({@code afterMasked}), or swaps it with the low byte, {@code XBA} ({@code afterSwap}). A
		 * swap whose new low byte is then read counts as {@code afterHigh} too; the
		 * {@code XBA / LDA #0 / XBA} that clears B does not.
		 */
		public int afterHigh;
		public int afterMasked;
		public int afterSwap;
		/** SPC700 only: some caller's first read of A and Y after the call takes them as one word (YA). */
		public boolean afterPair;
		/**
		 * A/X/Y bits: it reaches a caller's own return unwritten (value passed up). Not evidence of a
		 * result, even when that caller's callers read it: in a sample of 28 such functions about
		 * four results were real, and scratch registers displaced true carry returns (grm-etbh.3).
		 */
		public int afterPass;
		/** Bits over RC/RZ/RN: some caller branches on the flag before writing it. */
		public int afterBranch;
		/** Bits over all six resources: some caller writes it within {@value #LOOK} instructions before. */
		public int beforeWrite;
		/** Call sites, and jumps in from other functions, searched for {@link #zpSet}. */
		public int zpSites;
		/** For a cell of {@link #zpIn}: how many of {@link #zpSites} store it just before. */
		public final Map<Integer, Integer> zpSet = new TreeMap<>();
		/** SPC700 only: the body sets the P flag, so its direct page is not known ({@code SETP}). */
		boolean movesPage;

		FnEvidence(Address entry) {
			this.entry = entry;
		}

		boolean sameSummary(FnEvidence o) {
			return inMask == o.inMask && inWide == o.inWide && inNarrow == o.inNarrow &&
				outMask == o.outMask && outPartial == o.outPartial &&
				carryIn == o.carryIn && carry == o.carry &&
				returns == o.returns && retM == o.retM && retX == o.retX &&
				highWrite == o.highWrite && retPair == o.retPair &&
				complete == o.complete && zpIn.equals(o.zpIn) && zpWord.equals(o.zpWord) &&
				zpWritten.equals(o.zpWritten);
		}

		void copySummaryFrom(FnEvidence o) {
			analyzed = o.analyzed;
			complete = o.complete;
			inMask = o.inMask;
			inWide = o.inWide;
			inNarrow = o.inNarrow;
			outMask = o.outMask;
			outPartial = o.outPartial;
			carryIn = o.carryIn;
			carry = o.carry;
			returns = o.returns;
			retM = o.retM;
			retX = o.retX;
			highWrite = o.highWrite;
			retPair = o.retPair;
			indirect = o.indirect;
			tail = o.tail;
			zpIn.clear();
			zpIn.addAll(o.zpIn);
			zpWord.clear();
			zpWord.addAll(o.zpWord);
			movesPage = o.movesPage;
			zpWritten.clear();
			zpWritten.addAll(o.zpWritten);
		}

		/** Whether the carry is written on every path to a return (never the entry value). */
		public boolean carryWritten() {
			return returns > 0 && (carry & C_ENTRY) == 0;
		}

		/** The cells of {@link #zpIn} that EVERY way in stores just before entering. */
		public List<Integer> zpConfirmed() {
			List<Integer> out = new ArrayList<>();
			for (Map.Entry<Integer, Integer> c : zpSet.entrySet()) {
				if (c.getValue() == zpSites) {
					out.add(c.getKey());
				}
			}
			return out;
		}

		@Override
		public String toString() {
			return "Fn@" + entry + " in=" + inMask + " out=" + outMask + " carry=" + carry +
				" ret=" + returns + " complete=" + complete + " zp=" + zpIn;
		}
	}

	/** The result of {@link #analyze}. */
	public static final class Result {
		private final Map<Address, FnEvidence> byEntry = new HashMap<>();
		private boolean supported;
		private boolean is65816;
		private boolean zpModel;
		private int skippedCap;

		public boolean supported() {
			return supported;
		}

		public boolean is65816() {
			return is65816;
		}

		public boolean zpModel() {
			return zpModel;
		}

		public int skippedCap() {
			return skippedCap;
		}

		public FnEvidence get(Address entry) {
			return byEntry.get(entry);
		}

		public Map<Address, FnEvidence> all() {
			return Collections.unmodifiableMap(byEntry);
		}
	}

	/**
	 * The signature the evidence supports. {@code params} are register names ({@code "A"}, with a
	 * {@code ":16"}/{@code ":8"} suffix on the 65816); {@code ret} is {@code "A"}, {@code "X"},
	 * {@code "Y"}, {@code "YA"} (the SPC700 word), {@code "carry"} or null (no confirmed result); {@code comments} are plate
	 * comment lines naming everything not committed as a parameter or return.
	 */
	public record Proposal(List<String> params, String ret, List<String> comments,
			boolean complete) {}

	// ------------------------------------------------------------------
	// Pure combination rules
	// ------------------------------------------------------------------

	/**
	 * Combines the evidence of one function into a proposal. INPUTS: callee evidence suffices.
	 * RETURN: only caller-confirmed results count (a register that is an output AND read by some
	 * caller; the carry when it is written on every path AND some caller branches on it). With
	 * several confirmed results the value register wins (A, then X, then Y) and the others, carry
	 * included, are named in comments; carry is the return only when it is the sole confirmed
	 * result (owner ruling, grm-etbh). A register that some path leaves alone is no return unless it
	 * is also a parameter: the signature would have nothing to say where that path's value comes
	 * from ({@code return in_Y}), and it is nearly always scratch (grm-etbh.3). On the SPC700, confirmed
	 * A and Y are one {@code YA} result when the function last wrote them, or a caller reads them, as
	 * a word (grm-etbh.4). Zero-page inputs are named in a comment here;
	 * {@link #zpParameters} says which of them can be parameters.
	 */
	public static Proposal propose(FnEvidence e, boolean is65816) {
		boolean complete = e.complete && e.analyzed;
		List<String> params = new ArrayList<>();
		String[] names = { "A", "X", "Y" };
		for (int r = 0; r < 3; r++) {
			if ((e.inMask & (1 << r)) == 0) {
				continue;
			}
			String n = names[r];
			if (is65816) {
				boolean wide = (e.inWide & (1 << r)) != 0;
				boolean narrow = (e.inNarrow & (1 << r)) != 0;
				if (wide == narrow) {
					complete = false;
					n += ":?";
				}
				else {
					n += wide ? ":16" : ":8";
				}
			}
			params.add(n);
		}
		List<String> confirmed = new ArrayList<>();
		List<String> comments = new ArrayList<>();
		for (int r = 0; r < 3; r++) {
			if ((e.outMask & (1 << r)) == 0 || (e.afterRead & (1 << r)) == 0) {
				continue;
			}
			if ((e.outPartial & ~e.inMask & (1 << r)) != 0) {
				comments.add("May change " + names[r] + " (read by callers)");
			}
			else {
				confirmed.add(names[r]);
			}
		}
		boolean carryConfirmed = e.carryWritten() && (e.afterBranch & (1 << RC)) != 0;
		String ret = null;
		if (!confirmed.isEmpty()) {
			if ((e.retPair || e.afterPair) && confirmed.contains("A") &&
				confirmed.contains("Y")) {
				confirmed.remove("A");
				confirmed.remove("Y");
				confirmed.add(0, "YA");
			}
			ret = confirmed.get(0);
			if (is65816) {
				int bits = returnBits(e, "AXY".indexOf(ret));
				if (bits != 0) {
					ret += ":" + bits;
				}
				else {
					comments.add("Returns " + ret + " (width unknown at a return)");
					ret = null;
				}
			}
			for (int i = 1; i < confirmed.size(); i++) {
				comments.add("Also returns " + confirmed.get(i) + " (read by callers)");
			}
			if (carryConfirmed) {
				comments.add("Carry status on return: " + describeCarry(e.carry));
			}
		}
		else if (carryConfirmed) {
			ret = "carry";
		}
		if ((e.afterBranch & (1 << RZ)) != 0) {
			comments.add("Callers branch on Z after the call");
		}
		if ((e.afterBranch & (1 << RN)) != 0) {
			comments.add("Callers branch on N after the call");
		}
		String cells = zpComment(e);
		if (cells != null) {
			comments.add(cells);
		}
		return new Proposal(params, ret, comments, complete);
	}

	/** A zero-page input that can be a parameter: one cell, or a word of two ({@code bytes} = 2). */
	record ZpParameter(int cell, int bytes) {}

	/**
	 * The confirmed zero-page inputs of a complete function, as parameters (owner ruling,
	 * grm-etbh.7). At least {@code minCallers} places must call it: "every caller stores the cell"
	 * proves little with one. Two cells are one word where an instruction loads both.
	 */
	static List<ZpParameter> zpParameters(FnEvidence e, int minCallers) {
		List<ZpParameter> out = new ArrayList<>();
		if (!e.complete || !e.analyzed || e.zpSites < minCallers) {
			return out;
		}
		List<Integer> cells = e.zpConfirmed(); // ascending
		for (int i = 0; i < cells.size(); i++) {
			int cell = cells.get(i);
			boolean word = e.zpWord.contains(cell) && i + 1 < cells.size() &&
				cells.get(i + 1) == cell + 1;
			out.add(new ZpParameter(cell, word ? 2 : 1));
			if (word) {
				i++;
			}
		}
		return out;
	}

	/** The comment naming the confirmed zero-page inputs, or null when there are none. */
	static String zpComment(FnEvidence e) {
		List<Integer> cells = e.zpConfirmed();
		if (cells.isEmpty()) {
			return null;
		}
		StringBuilder sb = new StringBuilder("Zero-page inputs:");
		for (int c : cells) {
			sb.append(' ').append(cellName(c));
		}
		return sb.toString();
	}

	/** {@code $10}, or {@code $0610} for a direct page other than page 0. */
	static String cellName(int cell) {
		return String.format(cell < 0x100 ? "$%02X" : "$%04X", cell);
	}

	/**
	 * 65816 width of a confirmed return in A/X/Y ({@code r} = 0/1/2); 0 = unknown, commit none. The
	 * width in force at the returns decides, except where the callers show it is not the whole
	 * story (grm-etbh.1): an 8-bit return is 16 bits wide when a caller uses the high byte AND the
	 * function writes it (a high byte it never writes only passes through, and is not a result),
	 * and returns that disagree take the width the callers use.
	 */
	private static int returnBits(FnEvidence e, int r) {
		int w = r == RA ? e.retM : e.retX;
		if (w == 0 || (w & W_UNK) != 0) {
			return 0;
		}
		if (w == W_16) {
			return 16;
		}
		boolean high = (e.afterHigh & (1 << r)) != 0 && (e.highWrite & (1 << r)) != 0;
		return high ? 16 : 8;
	}

	private static String describeCarry(int c) {
		int v = c & (C_ZERO | C_ONE | C_UNK | C_ENTRY);
		if (v == C_ZERO) {
			return "always clear";
		}
		if (v == C_ONE) {
			return "always set";
		}
		if (v == (C_ZERO | C_ONE)) {
			return "set or clear (constants)";
		}
		return "computed";
	}

	// ------------------------------------------------------------------
	// Engine
	// ------------------------------------------------------------------

	/** Analyses every function of {@code program}. Never throws on odd input. */
	public static Result analyze(Program program) {
		return new Engine(program).run();
	}

	/** Per-instruction p-code facts. */
	private static final class Ia {
		FlowType ft;
		boolean bad;
		boolean ret;
		boolean terminal;
		boolean call;
		int readMask;
		/** Excludes {@link #narrowMask}. */
		int writeMask;
		/** 65816: X/Y bits this instruction only narrows (zeroes the high half and nothing else). */
		int narrowMask;
		boolean pushesStatus;
		int wide;
		/** 65816: high-byte use of A/X/Y before this instruction writes it, by kind; and writes. */
		int highRead;
		int highMasked;
		int highSwap;
		int highWrite;
		/** SPC700: reads the caller-visible YA as one word; writes YA as one word. */
		boolean pairRead;
		boolean pairWrite;
		final int[] copy = { -1, -1, -1 };
		int pushSym = -1;
		int pulledSym = -1;
		OptionalInt delta = OptionalInt.of(0);
		int carryWrite = -1;
		int branchBit = -1;
		/** SPC700: {@code SETP}. */
		boolean setsPage;
		int[] zpLoads = new int[0];
		int[] zpStores = new int[0];
	}

	/** Dataflow state at an instruction entry. */
	private static final class St {
		final int[] r = new int[3];
		int c;
		/** SPC700: A and Y may still be as one word write left them. */
		boolean pair;
		BitSet unw = new BitSet();
		/** Modelled stack, entries are (bytes << STACK_SHIFT) | valueSet; null = unknown. */
		int[] stack = new int[0];

		St copy() {
			St o = new St();
			System.arraycopy(r, 0, o.r, 0, 3);
			o.c = c;
			o.pair = pair;
			o.unw = (BitSet) unw.clone();
			o.stack = stack;
			return o;
		}
	}

	private static final class Engine {
		private final Program program;
		private final Listing listing;
		private final FunctionManager fm;
		private final CpuRegs regs;
		private final Register[] rr = new Register[3];
		private final Register carryReg;
		private final Register zeroReg;
		private final Register negReg;
		private final boolean is65816;
		/** The register a direct-page address is formed from: 65816 DP, SPC700 PF; null on the 6502. */
		private final Register pageReg;
		private final AddressSpace defaultSpace;
		private final Map<Address, Ia> iaCache = new HashMap<>();
		private final Result result = new Result();
		private boolean stackConflict;
		/** 65816: the function being analysed may be entered with 16-bit index registers. */
		private boolean wideIndexEntry;

		Engine(Program p) {
			program = p;
			listing = p.getListing();
			fm = p.getFunctionManager();
			regs = CpuRegs.of(p.getLanguage());
			rr[RA] = regs.acc();
			rr[RX] = regs.x();
			rr[RY] = regs.y();
			carryReg = regs.carry() == null ? null : regs.carry().reg();
			zeroReg = regs.zero() == null ? null : regs.zero().reg();
			negReg = regs.negative() == null ? null : regs.negative().reg();
			is65816 = regs.accWide() != null;
			pageReg = is65816 ? p.getLanguage().getRegister("DP")
					: regs.psw() != null ? p.getLanguage().getRegister("PF") : null;
			defaultSpace = p.getLanguage().getDefaultSpace();
		}

		Result run() {
			result.is65816 = is65816;
			result.zpModel = true;
			if (rr[RA] == null || rr[RX] == null || rr[RY] == null || carryReg == null) {
				return result;
			}
			result.supported = true;
			List<Function> fns = new ArrayList<>();
			for (Function f : fm.getFunctions(true)) {
				if (!f.isThunk() && !f.isExternal()) {
					fns.add(f);
				}
			}
			Map<Address, List<Instruction>> bodies = new HashMap<>();
			Map<Address, Set<Address>> callees = new HashMap<>();
			for (Function f : fns) {
				FnEvidence e = new FnEvidence(f.getEntryPoint());
				result.byEntry.put(f.getEntryPoint(), e);
				List<Instruction> body = new ArrayList<>();
				for (Instruction i : listing.getInstructions(f.getBody(), true)) {
					body.add(i);
					if (body.size() > MAX_INSNS) {
						break;
					}
				}
				if (body.isEmpty() || body.size() > MAX_INSNS) {
					if (body.size() > MAX_INSNS) {
						result.skippedCap++;
					}
					// unknown function: clobbers everything, never trusted
					e.complete = false;
					e.outMask = 7;
					e.carry = C_UNK;
					e.returns = 1;
					continue;
				}
				e.analyzed = true;
				bodies.put(f.getEntryPoint(), body);
			}
			// call graph (direct calls and out-of-body jumps)
			Map<Address, Set<Address>> callers = new HashMap<>();
			for (Map.Entry<Address, List<Instruction>> en : bodies.entrySet()) {
				Set<Address> cs = new LinkedHashSet<>();
				for (Instruction i : en.getValue()) {
					Ia a = ia(i);
					if (a.call && !a.ft.isComputed()) {
						Address t = singleFlow(i);
						if (t != null && bodies.containsKey(t)) {
							cs.add(t);
						}
					}
					else if (a.ft.isJump()) {
						for (Address t : i.getFlows()) {
							if (bodies.containsKey(t) && !t.equals(en.getKey())) {
								cs.add(t);
							}
						}
					}
				}
				callees.put(en.getKey(), cs);
				for (Address t : cs) {
					callers.computeIfAbsent(t, k -> new HashSet<>()).add(en.getKey());
				}
			}
			ArrayDeque<Address> work = new ArrayDeque<>(postOrder(bodies.keySet(), callees));
			Set<Address> queued = new HashSet<>(work);
			Map<Address, Integer> passes = new HashMap<>();
			while (!work.isEmpty()) {
				Address f = work.poll();
				queued.remove(f);
				int n = passes.merge(f, 1, Integer::sum);
				FnEvidence old = result.byEntry.get(f);
				FnEvidence fresh = analyzeFunction(f, bodies.get(f));
				if (n >= MAX_PASSES && !fresh.sameSummary(old)) {
					fresh.complete = false;
				}
				if (!fresh.sameSummary(old)) {
					old.copySummaryFrom(fresh);
					if (n < MAX_PASSES) {
						for (Address c : callers.getOrDefault(f, Set.of())) {
							if (queued.add(c)) {
								work.add(c);
							}
						}
					}
				}
			}
			callerSide(bodies);
			return result;
		}

		private List<Address> postOrder(Set<Address> nodes, Map<Address, Set<Address>> callees) {
			List<Address> order = new ArrayList<>();
			Set<Address> seen = new HashSet<>();
			List<Address> sorted = new ArrayList<>(nodes);
			Collections.sort(sorted);
			for (Address root : sorted) {
				if (!seen.add(root)) {
					continue;
				}
				ArrayDeque<Object[]> st = new ArrayDeque<>();
				st.push(new Object[] { root,
					callees.getOrDefault(root, Set.of()).iterator() });
				while (!st.isEmpty()) {
					Object[] top = st.peek();
					@SuppressWarnings("unchecked")
					java.util.Iterator<Address> it = (java.util.Iterator<Address>) top[1];
					if (it.hasNext()) {
						Address c = it.next();
						if (seen.add(c)) {
							st.push(new Object[] { c,
								callees.getOrDefault(c, Set.of()).iterator() });
						}
					}
					else {
						order.add((Address) top[0]);
						st.pop();
					}
				}
			}
			return order;
		}

		private Address singleFlow(Instruction i) {
			Address[] fl = i.getFlows();
			return fl != null && fl.length == 1 ? fl[0] : null;
		}

		// -------------------------------------------------------------- instruction facts

		private int symOf(Register r) {
			if (r == null) {
				return -1;
			}
			for (int s = 0; s < 3; s++) {
				if (overlapsReg(r, rr[s])) {
					return s;
				}
			}
			return -1;
		}

		private static boolean overlapsReg(Register a, Register b) {
			return a.getOffset() < b.getOffset() + b.getMinimumByteSize() &&
				b.getOffset() < a.getOffset() + a.getMinimumByteSize();
		}

		private Ia ia(Instruction ins) {
			Ia r = iaCache.get(ins.getAddress());
			if (r == null) {
				r = buildIa(ins);
				iaCache.put(ins.getAddress(), r);
			}
			return r;
		}

		private Ia buildIa(Instruction ins) {
			Ia a = new Ia();
			a.ft = ins.getFlowType();
			a.call = a.ft.isCall();
			PcodeOp[] ops;
			try {
				ops = ins.getPcode();
			}
			catch (RuntimeException e) {
				a.bad = true;
				return a;
			}
			try {
				a.ret = PcodeShapes.isReturnOp(ins);
				a.terminal = a.ft.isTerminal() && !a.ft.isJump() && !a.call && !a.ret;
				for (int s = 0; s < 3; s++) {
					if (PcodeShapes.readsRegister(ins, rr[s])) {
						a.readMask |= 1 << s;
					}
					if (PcodeShapes.writesRegister(ins, rr[s])) {
						a.writeMask |= 1 << s;
					}
					Register src = PcodeShapes.copySource(ins, rr[s]);
					a.copy[s] = symOf(src);
					if (a.copy[s] == s) {
						a.copy[s] = -1;
					}
				}
				if (PcodeShapes.readsRegister(ins, carryReg)) {
					a.readMask |= 1 << RC;
				}
				if (PcodeShapes.writesRegister(ins, carryReg)) {
					a.writeMask |= 1 << RC;
					Long k = PcodeShapes.constantInto(ins, carryReg);
					a.carryWrite = (k != null && (k == 0 || k == 1)) ? (int) (long) k : 2;
				}
				if (PcodeShapes.writesRegister(ins, zeroReg)) {
					a.writeMask |= 1 << RZ;
				}
				if (PcodeShapes.writesRegister(ins, negReg)) {
					a.writeMask |= 1 << RN;
				}
				PcodeShapes.FlagBranch fb = PcodeShapes.branchOnFlag(ins);
				if (fb != null) {
					switch (fb.kind()) {
						case CARRY:
							a.branchBit = RC;
							break;
						case ZERO:
							a.branchBit = RZ;
							break;
						case NEGATIVE:
							a.branchBit = RN;
							break;
						default:
							break;
					}
				}
				if (!a.call && !a.ret) {
					a.delta = PcodeShapes.netStackDelta(ins, regs);
					a.pushSym = symOf(PcodeShapes.pushedRegister(ins));
					a.pulledSym = symOf(PcodeShapes.pulledRegister(ins));
				}
			}
			catch (RuntimeException e) {
				a.bad = true;
				return a;
			}
			scanOps(ops, a, pageValue(ins.getAddress()));
			if (regs.psw() != null) {
				scanPair(ops, a);
				Long p = PcodeShapes.constantInto(ins, pageReg);
				a.setsPage = p != null && p != 0;
			}
			if (is65816) {
				a.pushesStatus = "PHP".equals(ins.getMnemonicString());
				for (int s = RX; s <= RY; s++) {
					if ((a.writeMask & (1 << s)) != 0 && onlyZeroesHigh(ops, s)) {
						a.narrowMask |= 1 << s;
						a.writeMask &= ~(1 << s);
					}
				}
				scanHigh(ops, a);
			}
			return a;
		}

		/** Whether {@code v} is the SPC700's YA: both registers in one varnode. */
		private boolean isPair(Varnode v) {
			return v != null && v.isRegister() && v.getSize() == 2 &&
				v.getOffset() == Math.min(rr[RA].getOffset(), rr[RY].getOffset());
		}

		private void scanPair(PcodeOp[] ops, Ia a) {
			for (PcodeOp op : ops) {
				for (Varnode v : op.getInputs()) {
					a.pairRead |= !a.pairWrite && isPair(v);
				}
				a.pairWrite |= isPair(op.getOutput());
			}
		}

		/** The whole 16-bit register for A/X/Y. */
		private Register wideReg(int s) {
			return s == RA ? regs.accWide() : rr[s];
		}

		/** Whether {@code v} covers a byte of register {@code s} outside its low half. */
		private boolean touchesHigh(Varnode v, int s) {
			if (v == null || !v.isRegister()) {
				return false;
			}
			Register w = wideReg(s);
			Register low = s == RA ? regs.acc() : s == RX ? regs.xLow() : regs.yLow();
			long from = Math.max(v.getOffset(), w.getOffset());
			long to = Math.min(v.getOffset() + v.getSize(),
				w.getOffset() + w.getMinimumByteSize());
			return from < to && !(from >= low.getOffset() &&
				to <= low.getOffset() + low.getMinimumByteSize());
		}

		/** Whether every write to index register {@code s} in {@code ops} is {@code high half = 0}. */
		private boolean onlyZeroesHigh(PcodeOp[] ops, int s) {
			for (PcodeOp op : ops) {
				Varnode out = op.getOutput();
				if (out == null || !out.isRegister() ||
					out.getOffset() >= rr[s].getOffset() + rr[s].getMinimumByteSize() ||
					rr[s].getOffset() >= out.getOffset() + out.getSize()) {
					continue;
				}
				if (out.getSize() != 1 || !touchesHigh(out, s) ||
					op.getOpcode() != PcodeOp.COPY || !op.getInput(0).isConstant() ||
					op.getInput(0).getOffset() != 0) {
					return false;
				}
			}
			return true;
		}

		/**
		 * Whether the function at {@code entry} may start with X=0. The stored context answers, except
		 * at a {@code SEP}/{@code REP}, whose constructor overwrites the X flag at its own address:
		 * there the ways in do. No evidence counts as wide.
		 */
		private boolean mayEnterWide(Address entry, Instruction first) {
			if (!is65816 || first == null) {
				return false;
			}
			String m = first.getMnemonicString();
			if (!"SEP".equals(m) && !"REP".equals(m)) {
				return IndexWidth.flag(first, "ctx_XF") != 1;
			}
			boolean any = false;
			for (Reference ref : program.getReferenceManager().getReferencesTo(entry)) {
				if (!ref.getReferenceType().isFlow()) {
					continue;
				}
				Instruction from = listing.getInstructionAt(ref.getFromAddress());
				if (from == null || IndexWidth.flag(from, "ctx_XF") != 1) {
					return true;
				}
				any = true;
			}
			return !any;
		}

		/** How this instruction uses the high bytes of A/X/Y (65816). */
		private void scanHigh(PcodeOp[] ops, Ia a) {
			Map<Long, Long> uniq = new HashMap<>();
			for (PcodeOp op : ops) {
				for (int s = 0; s < 3; s++) {
					if ((a.highWrite & (1 << s)) != 0) {
						continue; // reads the value this instruction just wrote
					}
					for (int k = 0; k < op.getNumInputs(); k++) {
						Varnode v = op.getInput(k);
						if (!touchesHigh(v, s)) {
							continue;
						}
						Long other = op.getOpcode() == PcodeOp.INT_AND
								? value(op.getInput(1 - k), uniq) : null;
						long highMask = v.getSize() == 1 ? 0xff : 0xff00; // a byte-wise or word AND
						if (other != null && (other & highMask) == 0) {
							a.highMasked |= 1 << s;
						}
						else if (v.getSize() == 1 && op.getOpcode() == PcodeOp.COPY) {
							a.highSwap |= 1 << s; // confirmed below
						}
						else {
							a.highRead |= 1 << s;
						}
					}
				}
				Varnode out = op.getOutput();
				for (int s = 0; s < 3; s++) {
					if (touchesHigh(out, s)) {
						a.highWrite |= 1 << s;
					}
				}
				if (out != null && out.isUnique()) {
					Long cv = evalConst(op, uniq);
					if (cv != null) {
						uniq.put(out.getOffset(), cv);
					}
					else {
						uniq.remove(out.getOffset());
					}
				}
			}
			// Only XBA copies B out AND rewrites both halves of C; a byte-wise 16-bit store or a
			// transfer to X/Y copies B out too, and that is a plain read.
			int swap = (a.highWrite & a.writeMask & 1) != 0 && (a.highRead & 1) == 0 ? 1 : 0;
			a.highRead |= a.highSwap & ~swap;
			a.highSwap &= swap;
		}

		/** Wide register reads and constant zero-page loads/stores. */
		private void scanOps(PcodeOp[] ops, Ia a, Long page) {
			Map<Long, Long> uniq = new HashMap<>();
			Set<Integer> loads = new TreeSet<>();
			Set<Integer> stores = new TreeSet<>();
			for (PcodeOp op : ops) {
				int oc = op.getOpcode();
				int first = (oc == PcodeOp.LOAD || oc == PcodeOp.STORE) ? 1 : 0;
				for (int k = first; k < op.getNumInputs(); k++) {
					if (oc == PcodeOp.BRANCH || oc == PcodeOp.CALL ||
						(oc == PcodeOp.CBRANCH && k == 0)) {
						continue;
					}
					Varnode v = op.getInput(k);
					if (v == null) {
						continue;
					}
					if (isDirectMem(v)) {
						addCells(loads, v.getOffset(), v.getSize());
					}
					else if (v.isRegister() && v.getSize() > 1) {
						for (int s = 0; s < 3; s++) {
							Register rg = s == RA && regs.accWide() != null ? regs.accWide() : rr[s];
							if (v.getOffset() < rg.getOffset() + rg.getMinimumByteSize() &&
								rg.getOffset() < v.getOffset() + v.getSize() &&
								v.getSize() >= 2 && is65816) {
								a.wide |= 1 << s;
							}
						}
					}
				}
				if (oc == PcodeOp.LOAD || oc == PcodeOp.STORE) {
					Long addr = value(op.getInput(1), uniq);
					Varnode sp = op.getInput(0);
					if (addr != null && sp != null && spaceIsDefault(sp)) {
						if (oc == PcodeOp.LOAD) {
							addCells(loads, addr, op.getOutput().getSize());
						}
						else {
							addCells(stores, addr, op.getInput(2).getSize());
						}
					}
				}
				Varnode out = op.getOutput();
				if (out != null && isDirectMem(out)) {
					addCells(stores, out.getOffset(), out.getSize());
				}
				else if (out != null && out.isUnique()) {
					Long cv = page != null && op.getOpcode() == PcodeOp.COPY && isPage(op.getInput(0))
							? page : page != null && op.getOpcode() == PcodeOp.INT_ZEXT &&
								isPage(op.getInput(0)) ? page : evalConst(op, uniq);
					if (cv != null) {
						uniq.put(out.getOffset(), cv);
					}
					else {
						uniq.remove(out.getOffset());
					}
				}
			}
			a.zpLoads = loads.stream().mapToInt(Integer::intValue).toArray();
			a.zpStores = stores.stream().mapToInt(Integer::intValue).toArray();
		}

		private boolean isDirectMem(Varnode v) {
			return v.isAddress() && v.getAddress().getAddressSpace().equals(defaultSpace);
		}

		private boolean isPage(Varnode v) {
			return pageReg != null && v.isRegister() && v.getOffset() == pageReg.getOffset() &&
				v.getSize() == pageReg.getMinimumByteSize();
		}

		/**
		 * What {@link #pageReg} holds at {@code at}: the 65816's DP where
		 * {@link W65816DirectPageAnalyzer} proved it, the SPC700's P as the processor spec assumes it
		 * (0; a body that sets it is left out as a whole). Null when unknown.
		 */
		private Long pageValue(Address at) {
			if (pageReg == null) {
				return null;
			}
			java.math.BigInteger v = program.getProgramContext().getValue(pageReg, at, false);
			return v == null ? null : v.longValue();
		}

		private void addCells(Set<Integer> to, long addr, int size) {
			for (int k = 0; k < size; k++) {
				int cell = zpCell(addr + k);
				if (cell >= 0) {
					to.add(cell);
				}
			}
		}

		/**
		 * The cell at address {@code a}, or -1. 6502: page 0. SPC700: page 0 without its I/O registers
		 * ($F8/$F9 are RAM). 65816: the 8 KB of low RAM bank 0 mirrors from $7E, the only place a
		 * direct page holds variables.
		 */
		private int zpCell(long a) {
			if (is65816) {
				long low = (a >> 16) == 0x7e ? a & 0xffff : a;
				return low >= 0 && low < 0x2000 ? (int) low : -1;
			}
			boolean spcIo = regs.psw() != null && a >= 0xf0 && a != 0xf8 && a != 0xf9;
			return a >= 0 && a < 0x100 && !spcIo ? (int) a : -1;
		}

		private boolean spaceIsDefault(Varnode spaceId) {
			try {
				AddressSpace s =
					program.getAddressFactory().getAddressSpace((int) spaceId.getOffset());
				return s != null && s.equals(defaultSpace);
			}
			catch (RuntimeException e) {
				return false;
			}
		}

		private static Long value(Varnode v, Map<Long, Long> uniq) {
			if (v == null) {
				return null;
			}
			if (v.isConstant()) {
				return v.getOffset();
			}
			Long known = v.isUnique() ? uniq.get(v.getOffset()) : null;
			// a read may take only the low part of a wider temporary
			return known == null || v.getSize() >= 8 ? known
					: Long.valueOf(known & ((1L << (8 * v.getSize())) - 1));
		}

		private static Long evalConst(PcodeOp op, Map<Long, Long> uniq) {
			Long a = op.getNumInputs() > 0 ? value(op.getInput(0), uniq) : null;
			Long b = op.getNumInputs() > 1 ? value(op.getInput(1), uniq) : null;
			int sz = op.getOutput().getSize();
			long mask = sz >= 8 ? -1L : (1L << (8 * sz)) - 1;
			switch (op.getOpcode()) {
				case PcodeOp.COPY:
				case PcodeOp.INT_ZEXT:
				case PcodeOp.INT_SEXT:
					return a == null ? null : (a & mask);
				case PcodeOp.INT_ADD:
					return (a == null || b == null) ? null : ((a + b) & mask);
				case PcodeOp.INT_SUB:
					return (a == null || b == null) ? null : ((a - b) & mask);
				case PcodeOp.INT_AND:
					return (a == null || b == null) ? null : ((a & b) & mask);
				case PcodeOp.INT_OR:
					return (a == null || b == null) ? null : ((a | b) & mask);
				case PcodeOp.INT_LEFT:
					return (a == null || b == null || b > 63) ? null : ((a << b) & mask);
				case PcodeOp.INT_RIGHT:
					return (a == null || b == null || b > 63) ? null : ((a >>> b) & mask);
				case PcodeOp.INT_MULT:
					return (a == null || b == null) ? null : ((a * b) & mask);
				case PcodeOp.SUBPIECE:
					return (a == null || b == null || b > 7) ? null : ((a >>> (8 * b)) & mask);
				default:
					return null;
			}
		}

		// -------------------------------------------------------------- callee side

		private FnEvidence analyzeFunction(Address entry, List<Instruction> body) {
			FnEvidence ce = new FnEvidence(entry);
			ce.analyzed = true;
			ce.carry = 0;
			Map<Address, Integer> idx = new HashMap<>();
			for (int i = 0; i < body.size(); i++) {
				idx.put(body.get(i).getAddress(), i);
			}
			Map<Integer, Integer> cellBit = new HashMap<>();
			for (Instruction ins : body) {
				Ia a = ia(ins);
				ce.movesPage |= a.setsPage;
				for (int cell : a.zpLoads) {
					cellBit.computeIfAbsent(cell, k -> cellBit.size());
				}
				if (a.call && !a.ft.isComputed()) {
					FnEvidence s = result.byEntry.get(singleFlow(ins));
					if (s != null) {
						for (int cell : s.zpIn) {
							cellBit.computeIfAbsent(cell, k -> cellBit.size());
						}
					}
				}
			}
			int n = body.size();
			St[] in = new St[n];
			Integer entryIdx = idx.get(entry);
			if (entryIdx == null) {
				entryIdx = 0;
			}
			St s0 = new St();
			for (int i = 0; i < 3; i++) {
				s0.r[i] = 1 << i;
			}
			s0.c = C_ENTRY;
			s0.unw.set(0, cellBit.size());
			in[entryIdx] = s0;
			BitSet unwUnion = new BitSet();
			stackConflict = false;
			wideIndexEntry = mayEnterWide(entry, body.get(entryIdx));
			ArrayDeque<Integer> work = new ArrayDeque<>();
			work.add(entryIdx);
			boolean[] queued = new boolean[n];
			queued[entryIdx] = true;
			while (!work.isEmpty()) {
				int i = work.poll();
				queued[i] = false;
				Instruction ins = body.get(i);
				Ia a = ia(ins);
				St t = in[i].copy();
				List<Address> succ = new ArrayList<>();
				if (a.bad) {
					ce.complete = false;
					continue;
				}
				if (a.call) {
					if (a.ft.isComputed()) {
						ce.complete = false;
						clobberAll(t);
					}
					else {
						FnEvidence s = result.byEntry.get(singleFlow(ins));
						if (s == null) {
							ce.complete = false;
							clobberAll(t);
						}
						else {
							applyCall(t, s, ce, cellBit);
						}
					}
					Address ft2 = ins.getFallThrough();
					if (ft2 != null) {
						succ.add(ft2);
					}
					else {
						ce.tail = true;
					}
				}
				else {
					semantics(t, a, ce, cellBit);
					if (a.ret) {
						recordReturn(t, ce, unwUnion);
						recordWidths(ce, ins, null);
					}
					else if (a.terminal) {
						ce.complete = false;
					}
					else {
						Address ft2 = ins.getFallThrough();
						if (ft2 != null) {
							succ.add(ft2);
						}
						if (a.ft.isComputed()) {
							ce.indirect++;
							ce.complete = false;
						}
						for (Address tg : ins.getFlows()) {
							if (idx.containsKey(tg)) {
								succ.add(tg);
							}
							else {
								ce.tail = true;
								FnEvidence s = result.byEntry.get(tg);
								if (s == null) {
									ce.complete = false;
								}
								else {
									St u = t.copy();
									applyCall(u, s, ce, cellBit);
									recordReturn(u, ce, unwUnion);
									recordWidths(ce, null, s);
								}
							}
						}
					}
				}
				for (Address sa : succ) {
					Integer j = idx.get(sa);
					if (j == null) {
						continue;
					}
					if (join(in, j, t) && !queued[j]) {
						queued[j] = true;
						work.add(j);
					}
				}
			}
			if (stackConflict) {
				ce.complete = false;
			}
			if (ce.movesPage) {
				ce.zpIn.clear();
				ce.zpWord.clear();
			}
			else if (ce.returns > 0) {
				for (Map.Entry<Integer, Integer> cb : cellBit.entrySet()) {
					if (!unwUnion.get(cb.getValue())) {
						ce.zpWritten.add(cb.getKey());
					}
				}
			}
			if (ce.returns == 0) {
				ce.carry = C_ENTRY;
			}
			return ce;
		}

		private boolean join(St[] in, int j, St t) {
			if (in[j] == null) {
				in[j] = t.copy();
				return true;
			}
			St o = in[j];
			boolean changed = false;
			for (int i = 0; i < 3; i++) {
				int m = o.r[i] | t.r[i];
				changed |= m != o.r[i];
				o.r[i] = m;
			}
			int c = o.c | t.c;
			changed |= c != o.c;
			o.c = c;
			changed |= t.pair && !o.pair;
			o.pair |= t.pair;
			BitSet u = (BitSet) o.unw.clone();
			u.or(t.unw);
			if (!u.equals(o.unw)) {
				o.unw = u;
				changed = true;
			}
			if (o.stack != null) {
				if (t.stack == null || o.stack.length != t.stack.length) {
					o.stack = null;
					stackConflict = true;
					changed = true;
				}
				else {
					int[] ns = o.stack.clone();
					boolean ok = true;
					for (int k = 0; k < ns.length && ok; k++) {
						if ((ns[k] >> STACK_SHIFT) != (t.stack[k] >> STACK_SHIFT)) {
							ok = false;
						}
						ns[k] |= t.stack[k];
					}
					if (!ok) {
						o.stack = null;
						stackConflict = true;
						changed = true;
					}
					else if (!java.util.Arrays.equals(ns, o.stack)) {
						o.stack = ns;
						changed = true;
					}
				}
			}
			return changed;
		}

		private void clobberAll(St t) {
			for (int i = 0; i < 3; i++) {
				t.r[i] = CHG;
			}
			t.c = C_UNK;
			t.pair = false;
			t.unw.clear();
		}

		private void use(St t, int reg, boolean wide, boolean narrow, FnEvidence ce) {
			int m = t.r[reg];
			for (int s = 0; s < 3; s++) {
				if ((m & (1 << s)) != 0) {
					ce.inMask |= 1 << s;
					if (wide) {
						ce.inWide |= 1 << s;
					}
					if (narrow) {
						ce.inNarrow |= 1 << s;
					}
				}
			}
		}

		private void semantics(St t, Ia a, FnEvidence ce, Map<Integer, Integer> cellBit) {
			ce.highWrite |= a.highWrite;
			int copySrc = 0;
			for (int d = 0; d < 3; d++) {
				if (a.copy[d] >= 0) {
					copySrc |= 1 << a.copy[d];
				}
			}
			for (int r = 0; r < 3; r++) {
				if ((a.readMask & (1 << r)) != 0 && (copySrc & (1 << r)) == 0 && a.pushSym != r) {
					boolean wide = (a.wide & (1 << r)) != 0;
					use(t, r, wide, !wide, ce);
				}
			}
			if ((a.readMask & (1 << RC)) != 0 && (t.c & C_ENTRY) != 0) {
				ce.carryIn = true;
			}
			for (int cell : a.zpLoads) {
				Integer b = cellBit.get(cell);
				if (b != null && t.unw.get(b)) {
					ce.zpIn.add(cell);
					if (java.util.Arrays.binarySearch(a.zpLoads, cell + 1) >= 0) {
						ce.zpWord.add(cell);
					}
				}
			}
			int[] nr = t.r.clone();
			for (int d = 0; d < 3; d++) {
				if (a.copy[d] >= 0) {
					nr[d] = t.r[a.copy[d]] & ~KEPT; // KEPT is about the register itself
				}
				else if ((a.writeMask & (1 << d)) != 0) {
					nr[d] = CHG;
				}
			}
			if ((a.writeMask & (1 << RA | 1 << RY)) != 0) {
				t.pair = a.pairWrite;
			}
			boolean restoresStatus = false;
			if ((a.writeMask & (1 << RC)) != 0) {
				t.c = a.carryWrite == 0 ? C_ZERO : a.carryWrite == 1 ? C_ONE : C_UNK;
			}
			if (!a.delta.isPresent()) {
				t.stack = null;
				ce.complete = false;
			}
			else if (t.stack != null && a.delta.getAsInt() < 0) {
				int size = -a.delta.getAsInt();
				int mask = a.pushSym >= 0 ? t.r[a.pushSym] : a.pushesStatus ? STATUS : CHG;
				int[] ns = java.util.Arrays.copyOf(t.stack, t.stack.length + 1);
				ns[t.stack.length] = (size << STACK_SHIFT) | mask;
				t.stack = ns;
			}
			else if (t.stack != null && a.delta.getAsInt() > 0) {
				int need = a.delta.getAsInt();
				int popMask = CHG;
				int popped = 0;
				int len = t.stack.length;
				while (need > 0 && len > 0) {
					int e = t.stack[--len];
					int sz = e >> STACK_SHIFT;
					if (sz > need) {
						t.stack = null;
						ce.complete = false;
						break;
					}
					need -= sz;
					popped++;
					popMask = e & ((1 << STACK_SHIFT) - 1);
				}
				if (t.stack != null) {
					if (need > 0) {
						ce.complete = false; // pulls the caller's data: not a plain frame
					}
					t.stack = java.util.Arrays.copyOf(t.stack, len);
					if (popped != 1 || need > 0) {
						popMask = CHG;
					}
					restoresStatus = popMask == STATUS;
					if (a.pulledSym >= 0) {
						nr[a.pulledSym] = (popMask & STATUS) != 0 ? (popMask & ~STATUS) | CHG : popMask;
					}
				}
			}
			for (int d = RX; d <= RY; d++) {
				if ((a.narrowMask & (1 << d)) != 0 && wideIndexEntry && !restoresStatus) {
					nr[d] = (nr[d] & ((1 << d) | KEPT)) != 0 ? CHG | KEPT : CHG;
				}
			}
			System.arraycopy(nr, 0, t.r, 0, 3);
			for (int cell : a.zpStores) {
				Integer b = cellBit.get(cell);
				if (b != null) {
					t.unw.clear(b);
				}
			}
		}

		private void applyCall(St t, FnEvidence s, FnEvidence ce, Map<Integer, Integer> cellBit) {
			ce.highWrite |= s.highWrite;
			for (int r = 0; r < 3; r++) {
				if ((s.inMask & (1 << r)) != 0) {
					use(t, r, (s.inWide & (1 << r)) != 0, (s.inNarrow & (1 << r)) != 0, ce);
				}
			}
			if (s.carryIn && (t.c & C_ENTRY) != 0) {
				ce.carryIn = true;
			}
			for (int cell : s.zpIn) {
				Integer b = cellBit.get(cell);
				if (b != null && t.unw.get(b)) {
					ce.zpIn.add(cell);
					if (s.zpWord.contains(cell)) {
						ce.zpWord.add(cell);
					}
				}
			}
			for (int cell : s.zpWritten) {
				Integer b = cellBit.get(cell);
				if (b != null) {
					t.unw.clear(b);
				}
			}
			for (int r = 0; r < 3; r++) {
				if ((s.outMask & (1 << r)) != 0) {
					boolean kept =
						(s.outPartial & (1 << r)) != 0 && (t.r[r] & ((1 << r) | KEPT)) != 0;
					t.r[r] = kept ? CHG | KEPT : CHG;
				}
			}
			if ((s.outMask & (1 << RA | 1 << RY)) != 0) {
				t.pair = s.retPair;
			}
			if (s.returns > 0) {
				t.c = ((s.carry & C_ENTRY) != 0 ? t.c : 0) | (s.carry & ~C_ENTRY);
			}
			if (!s.complete) {
				ce.complete = false;
			}
		}

		private static int widthBit(int flag) {
			return flag == 1 ? W_8 : flag == 0 ? W_16 : W_UNK;
		}

		/**
		 * 65816: the M and X flags in force at a return instruction ({@code ins}), or the callee's
		 * masks when this exit is a tail jump into {@code callee}.
		 */
		private void recordWidths(FnEvidence ce, Instruction ins, FnEvidence callee) {
			if (!is65816) {
				return;
			}
			if (ins != null) {
				ce.retM |= widthBit(IndexWidth.flag(ins, "ctx_MF"));
				ce.retX |= widthBit(IndexWidth.flag(ins, "ctx_XF"));
			}
			else {
				ce.retM |= callee.retM;
				ce.retX |= callee.retX;
			}
		}

		private void recordReturn(St t, FnEvidence ce, BitSet unwUnion) {
			if (t.stack == null || t.stack.length != 0) {
				ce.complete = false;
			}
			ce.returns++;
			for (int r = 0; r < 3; r++) {
				int m = t.r[r];
				if (m != (1 << r)) {
					ce.outMask |= 1 << r;
					if ((m & ((1 << r) | KEPT)) != 0) {
						ce.outPartial |= 1 << r;
					}
					for (int s = 0; s < 3; s++) {
						if (s != r && (m & (1 << s)) != 0) {
							ce.inMask |= 1 << s;
						}
					}
				}
				else {
					ce.untouched |= 1 << r;
				}
			}
			ce.outPartial |= ce.outMask & ce.untouched; // separate returns, one leaving it alone
			ce.carry |= t.c;
			ce.retPair |= t.pair;
			unwUnion.or(t.unw);
		}

		// -------------------------------------------------------------- caller side

		/**
		 * Callers come from the ReferenceManager, not from scanning call instructions: every
		 * reference TO the entry whose type is a call (computed-call and far-call references our
		 * analyzers add included), plus the callers of any thunk of the function.
		 */
		private void callerSide(Map<Address, List<Instruction>> bodies) {
			ReferenceManager rm = program.getReferenceManager();
			for (Address entry : bodies.keySet()) {
				FnEvidence g = result.byEntry.get(entry);
				Function f = fm.getFunctionAt(entry);
				if (g == null || f == null) {
					continue;
				}
				List<Address> targets = new ArrayList<>();
				targets.add(entry);
				for (Address t : f.getFunctionThunkAddresses(true) == null ? new Address[0]
						: f.getFunctionThunkAddresses(true)) {
					targets.add(t);
				}
				Set<Address> seen = new HashSet<>();
				for (Address target : targets) {
					for (Reference ref : rm.getReferencesTo(target)) {
						if (ref.getReferenceType().isCall()) {
							Instruction ci = listing.getInstructionAt(ref.getFromAddress());
							if (ci == null || ia(ci).bad || !seen.add(ci.getAddress())) {
								continue;
							}
							g.sites++;
							lookAhead(ci, g);
							lookBack(ci, g);
							zpBefore(ci, g);
						}
						else if (ref.getReferenceType().isJump()) {
							Function from = listing.getFunctionContaining(ref.getFromAddress());
							if (from == null || !from.equals(f)) {
								g.jumpRefs++;
								Instruction ji = listing.getInstructionAt(ref.getFromAddress());
								if (ji != null && seen.add(ji.getAddress())) {
									zpBefore(ji, g);
								}
							}
						}
					}
				}
			}
		}

		private void lookAhead(Instruction ci, FnEvidence g) {
			Address ft = ci.getFallThrough();
			if (ft == null) {
				return;
			}
			ArrayDeque<Object[]> st = new ArrayDeque<>();
			st.push(new Object[] { ft, 0 });
			// by swap state: a path with B in A is not a subset of one without
			List<Map<Address, Integer>> seenBy = List.of(new HashMap<>(), new HashMap<>());
			int steps = 0;
			while (!st.isEmpty() && steps < PATH_STEPS) {
				Object[] top = st.pop();
				Address ad = (Address) top[0];
				int w = (Integer) top[1];
				Instruction cur = listing.getInstructionAt(ad);
				if (cur == null) {
					continue;
				}
				Map<Address, Integer> seen = seenBy.get((w & SWAPPED) != 0 ? 1 : 0);
				Integer prev = seen.get(ad);
				if (prev != null && (w & prev) == prev) {
					continue;
				}
				seen.put(ad, prev == null ? w : (prev & w));
				steps++;
				Ia a = ia(cur);
				if (a.bad) {
					continue;
				}
				int reads;
				int writes;
				int high = a.highRead;
				if (a.call) {
					FnEvidence s = a.ft.isComputed() ? null : result.byEntry.get(singleFlow(cur));
					if (s == null) {
						reads = 0;
						writes = 63;
						high = 0;
					}
					else {
						reads = s.inMask | (s.carryIn ? 1 << RC : 0);
						high = s.inWide;
						writes = s.outMask | (1 << RZ) | (1 << RN) |
							(s.carryWritten() ? 1 << RC : 0);
					}
				}
				else {
					reads = a.readMask;
					writes = a.writeMask;
					if (a.branchBit >= 0 && (w & (1 << a.branchBit)) == 0) {
						g.afterBranch |= 1 << a.branchBit;
					}
				}
				g.afterRead |= reads & ~w & 7;
				g.afterPair |= a.pairRead && (w & (1 << RA | 1 << RY)) == 0;
				g.afterHigh |= high & ~w & 7;
				g.afterMasked |= a.highMasked & ~w & 7;
				g.afterSwap |= a.highSwap & ~w & 7;
				if ((a.highSwap & 1) != 0 && !a.call && (w & 1) == 0) {
					w = (w ^ SWAPPED) | (writes & ~1); // XBA moves the result, it does not end it
				}
				else {
					if ((w & SWAPPED) != 0 && (w & 1) == 0 && (reads & 1) != 0) {
						g.afterHigh |= 1;
					}
					w |= writes;
					if ((w & 1) != 0) {
						w &= ~SWAPPED;
					}
				}
				if ((w & 63) == 63) {
					continue;
				}
				if (a.ret) {
					g.afterPass |= ~w & 7;
					continue;
				}
				if (a.terminal || (!a.call && a.ft.isComputed())) {
					continue;
				}
				Address nx = cur.getFallThrough();
				if (nx != null) {
					st.push(new Object[] { nx, w });
				}
				if (!a.call) {
					for (Address tg : cur.getFlows()) {
						st.push(new Object[] { tg, w });
					}
				}
			}
		}

		private void lookBack(Instruction ci, FnEvidence g) {
			Instruction cur = ci;
			for (int i = 0; i < LOOK; i++) {
				Instruction prev = cur.getPrevious();
				if (prev == null || prev.getFallThrough() == null ||
					!prev.getFallThrough().equals(cur.getAddress()) ||
					!prev.getFlowType().equals(RefType.FALL_THROUGH)) {
					break;
				}
				Ia a = ia(prev);
				g.beforeWrite |= a.writeMask;
				cur = prev;
			}
		}

		/** Counts the input cells of {@code g} stored in the straight line before {@code ci}. */
		private void zpBefore(Instruction ci, FnEvidence g) {
			g.zpSites++;
			Function from = fm.getFunctionContaining(ci.getAddress());
			FnEvidence fe = from == null ? null : result.byEntry.get(from.getEntryPoint());
			if (g.zpIn.isEmpty() || (fe != null && fe.movesPage)) {
				return;
			}
			Set<Integer> set = new HashSet<>();
			Instruction cur = ci;
			for (int i = 0; i < ZP_LOOK; i++) {
				Instruction prev = cur.getPrevious();
				if (prev == null || !cur.getAddress().equals(prev.getFallThrough()) ||
					!prev.getFlowType().equals(RefType.FALL_THROUGH)) {
					break;
				}
				for (int cell : ia(prev).zpStores) {
					if (g.zpIn.contains(cell)) {
						set.add(cell);
					}
				}
				cur = prev;
			}
			for (int cell : set) {
				g.zpSet.merge(cell, 1, Integer::sum);
			}
		}
	}
}
