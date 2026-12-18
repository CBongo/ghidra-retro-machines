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
package retromachines.w65816.dispatch;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.WeakHashMap;

import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

import retromachines.support.AnalyzerCommentRecord;
import retromachines.support.AnalyzerLog;
import retromachines.dataflow.CpuRegs;
import retromachines.dataflow.PcodeShapes;
import retromachines.w65816.W65816Shapes;
import retromachines.w65816.W65816WidthEffects;
/**
 * Recognizes a cooperative task scheduler entered by an RTL trick (grm-9nxj.73), the sibling of
 * {@link W65816CallbackTableAnalyzer}: a spawn routine files a 24-bit code entry into a RAM slot
 * record, and a dispatcher later pushes it and {@code RTL}s into it. Nothing in the ROM points at
 * the entries, so without this they are not even disassembled. Knights of the Round (USA) is the
 * worked example:
 * <pre>
 * spawn:      8091AB: LDA $00 / DEC A / STA $0283,X ; LDA $02 / STA $0285,X ; RTL
 * call site:  LDA #$925A / STA $00 / TAY / JSL $8091AB        ; DP $00-$02 = bank:entry
 * dispatcher: 80911B: LDA #$027F / STA $00 / TAY ... ; LDA $0006,Y / PHA ; LDA $0004,Y / PHA / RTL
 * </pre>
 * Recognition is all structural, and it needs all three of:
 * <ol>
 * <li>a <b>dispatcher</b>: an {@code RTL} preceded in straight line by an 8-bit
 * {@code LDA f+2,R / PHA} then a 16-bit {@code LDA f,R / PHA} (REP/SEP between);</li>
 * <li>a <b>registrar</b>: a function storing {@code A-1} ({@code DEC A}, 16-bit) of a direct-page
 * cell {@code p} to {@code T,R'} and the cell {@code p+2} to {@code T+2,R'}; the {@code DEC}
 * matches the {@code RTL}'s +1;</li>
 * <li>the <b>link</b>: {@code T - f} is the slot base, shown by {@code T == f} or by a 16-bit
 * immediate {@code T - f} loaded in the dispatcher's function. Without a link nothing is done.</li>
 * </ol>
 * Each direct call of the registrar is then walked back in straight line to the immediates stored
 * to {@code p..p+2}, byte-precise and respecting the store width (a 16-bit store at {@code p+1}
 * covers {@code p+1} and {@code p+2}; the latest store wins). A join, an intervening call or an
 * unknown store to those bytes skips the site, and the skip is logged. Every plausible
 * {@code bank:word} gets a {@link RefType#COMPUTED_JUMP} reference from the dispatcher's
 * {@code RTL}, the RTL's E/M/X/DF context, a disassembly and a function. The one registration
 * decoded at first is enough, because the three-way structure is the evidence; decoding the
 * entries exposes more calls and Ghidra re-runs this analyzer, so it runs to a fixpoint. DP is
 * assumed to be the same at a call site as inside the registrar (not checked).
 */
public class W65816TaskSpawnAnalyzer extends AbstractAnalyzer {

	private static final String NAME = "65816 Task Spawn (RTL)";
	private static final String DESCRIPTION =
		"Finds RTL-trick task schedulers (a spawn routine files a DEC'd 24-bit entry into RAM " +
			"slot records, a dispatcher pushes it and RTLs), references and decodes the " +
			"spawned entries (grm-9nxj.73).";
	private static final String COMMENT_PREFIX = "65816 task spawn ";

	private static final int OP_RTL = 0x6b;
	private static final int OP_PHA = 0x48;
	private static final int OP_LDA_ABS_Y = 0xb9;
	private static final int OP_LDA_ABS_X = 0xbd;
	private static final int OP_STA_ABS_Y = 0x99;
	private static final int OP_STA_ABS_X = 0x9d;
	private static final int OP_LDA_DP = 0xa5;
	private static final int OP_STA_DP = 0x85;
	private static final int OP_STZ_DP = 0x64;
	private static final int OP_LDA_IMM = 0xa9;
	private static final int OP_LDX_IMM = 0xa2;
	private static final int OP_LDY_IMM = 0xa0;

	/** Instructions searched back from a store for its loaded value. */
	private static final int LOOKBACK = 8;
	/** Instructions walked back from a registrar call for the pointer bytes. */
	private static final int CALL_WALK = 80;
	/** Bytes scanned before an RTL outside any function. */
	private static final long ORPHAN_SCAN = 0x100;

	private static final class State {
		final Set<Address> rtls = new LinkedHashSet<>();
		/** Every {@code STA abs,X|Y}, by its 16-bit operand. */
		final Map<Integer, Set<Address>> stores = new LinkedHashMap<>();
		/** The unreadable calls already logged: the analyzer re-runs as code is added. */
		final Set<String> logged = new LinkedHashSet<>();
	}

	private static final Map<Program, State> STATES =
		Collections.synchronizedMap(new WeakHashMap<>());

	/** A dispatcher: its RTL, the field offset of the entry's word, the index register opcode. */
	private record Dispatcher(Instruction rtl, int field, int loadOpcode) {}

	/** A registrar: its function, the DP cell of the entry's low byte and the table base. */
	private record Registrar(Function function, int cell, int table) {}

	public W65816TaskSpawnAnalyzer() {
		super(NAME, DESCRIPTION, AnalyzerType.INSTRUCTION_ANALYZER);
		setPriority(AnalysisPriority.BLOCK_ANALYSIS.after());
		setDefaultEnablement(true);
		setSupportsOneTimeAnalysis();
	}

	@Override
	public boolean canAnalyze(Program program) {
		return W65816WidthEffects.applies(program);
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
			throws CancelledException {
		State state = STATES.computeIfAbsent(program, p -> new State());
		Listing listing = program.getListing();
		for (Instruction in : listing.getInstructions(set, true)) {
			int op = opcode(in);
			if (op == OP_RTL) {
				state.rtls.add(in.getMinAddress());
			}
			else if (op == OP_STA_ABS_X || op == OP_STA_ABS_Y) {
				state.stores.computeIfAbsent(operand16(in), k -> new LinkedHashSet<>())
						.add(in.getMinAddress());
			}
		}
		if (state.stores.isEmpty()) {
			return true;
		}
		int added = 0;
		for (Address at : new ArrayList<>(state.rtls)) {
			monitor.checkCancelled();
			Instruction rtl = listing.getInstructionAt(at);
			Dispatcher d = rtl == null ? null : dispatcherAt(program, rtl);
			if (d == null) {
				continue;
			}
			Registrar r = registrarFor(program, d, state);
			if (r != null) {
				added += apply(program, d, r, state, monitor);
			}
		}
		if (added > 0) {
			AnalyzerLog.info(this, "added " + added + " task entry reference(s)");
		}
		return true;
	}

	// ------------------------------------------------------------------
	// 1: dispatcher
	// ------------------------------------------------------------------

	/**
	 * The dispatcher {@code rtl} ends, or null: straight-line 8-bit {@code LDA f+2,R / PHA}, then
	 * 16-bit {@code LDA f,R / PHA}, then the RTL, only REP/SEP between the two pairs.
	 */
	private static Dispatcher dispatcherAt(Program program, Instruction rtl) {
		Instruction pushWord = fallsFrom(program, rtl, true);
		if (pushWord == null || opcode(pushWord) != OP_PHA || flag(pushWord, "ctx_MF") != 0 ||
			flag(pushWord, "ctx_EF") != 0) {
			return null;
		}
		Instruction loadWord = fallsFrom(program, pushWord, false);
		if (loadWord == null || !isIndexedLoad(loadWord) || flag(loadWord, "ctx_MF") != 0) {
			return null;
		}
		Instruction cur = fallsFrom(program, loadWord, false);
		for (int i = 0; i < 3 && cur != null && isRepSep(cur); i++) {
			cur = fallsFrom(program, cur, false);
		}
		if (cur == null || opcode(cur) != OP_PHA || flag(cur, "ctx_MF") != 1) {
			return null;
		}
		Instruction loadBank = fallsFrom(program, cur, false);
		if (loadBank == null || opcode(loadBank) != opcode(loadWord) ||
			flag(loadBank, "ctx_MF") != 1 ||
			operand16(loadBank) != operand16(loadWord) + 2) {
			return null;
		}
		return new Dispatcher(rtl, operand16(loadWord), opcode(loadWord));
	}

	private static boolean isIndexedLoad(Instruction in) {
		int op = opcode(in);
		return op == OP_LDA_ABS_X || op == OP_LDA_ABS_Y;
	}

	private static boolean isRepSep(Instruction in) {
		String m = in.getMnemonicString();
		return m.equalsIgnoreCase("REP") || m.equalsIgnoreCase("SEP");
	}

	// ------------------------------------------------------------------
	// 2 and 3: registrar, linked to the dispatcher
	// ------------------------------------------------------------------

	/** The linked registrar for {@code d}, or null. */
	private Registrar registrarFor(Program program, Dispatcher d, State state) {
		Set<Integer> bases = new LinkedHashSet<>();
		bases.add(d.field());
		Function f = program.getFunctionManager().getFunctionContaining(d.rtl().getMinAddress());
		Listing listing = program.getListing();
		Iterable<Instruction> scan = f != null ? listing.getInstructions(f.getBody(), true)
				: listing.getInstructions(
					backBy(d.rtl().getMinAddress(), ORPHAN_SCAN), true);
		for (Instruction in : scan) {
			if (in.getMinAddress().compareTo(d.rtl().getMinAddress()) > 0) {
				break;
			}
			int op = opcode(in);
			if ((op == OP_LDA_IMM || op == OP_LDX_IMM || op == OP_LDY_IMM) &&
				in.getLength() == 3) {
				bases.add((operand16(in) + d.field()) & 0xffff);
			}
		}
		for (int table : bases) {
			Set<Address> stores = state.stores.get(table);
			if (stores == null) {
				continue;
			}
			for (Address at : stores) {
				Instruction sta = listing.getInstructionAt(at);
				Registrar r = sta == null ? null : registrarAt(program, sta, state, table);
				if (r != null) {
					return r;
				}
			}
		}
		return null;
	}

	/** {@code a} moved back {@code n} bytes, stopping at the start of its bank. */
	private static Address backBy(Address a, long n) {
		return a.subtract(Math.min(n, a.getOffset() & 0xffff));
	}

	/**
	 * The registrar {@code sta} (a {@code STA table,R'}) belongs to, or null: {@code LDA dp /
	 * DEC A} just before it, and a {@code STA table+2,R'} in the same function stored from
	 * {@code LDA dp+2}.
	 */
	private Registrar registrarAt(Program program, Instruction sta, State state, int table) {
		Function f = program.getFunctionManager().getFunctionContaining(sta.getMinAddress());
		if (f == null || flag(sta, "ctx_MF") != 0) {
			return null;
		}
		Integer p = cellOfDecrementedLoad(program, sta);
		if (p == null) {
			return null;
		}
		Set<Address> highs = state.stores.get((table + 2) & 0xffff);
		if (highs == null) {
			return null;
		}
		for (Address h : highs) {
			Instruction hi = program.getListing().getInstructionAt(h);
			if (hi == null || opcode(hi) != opcode(sta) || !f.getBody().contains(h)) {
				continue;
			}
			Integer q = cellOfLoad(program, hi);
			if (q != null && q == p + 2) {
				return new Registrar(f, p, table);
			}
		}
		return null;
	}

	/** The DP cell of the 16-bit {@code LDA dp / DEC A} feeding {@code sta}, or null. */
	private static Integer cellOfDecrementedLoad(Program program, Instruction sta) {
		CpuRegs regs = CpuRegs.of(program.getLanguage());
		Instruction cur = sta;
		boolean dec = false;
		for (int i = 0; i < LOOKBACK; i++) {
			cur = fallsFrom(program, cur, cur.equals(sta));
			if (cur == null) {
				return null;
			}
			if (!PcodeShapes.writesRegister(cur, regs.accWide())) {
				continue;
			}
			if (!dec) {
				if (!W65816Shapes.decrementsAccumulator(cur) || flag(cur, "ctx_MF") != 0) {
					return null;
				}
				dec = true;
				continue;
			}
			return opcode(cur) == OP_LDA_DP && flag(cur, "ctx_MF") == 0 ? operand8(cur) : null;
		}
		return null;
	}

	/** The DP cell of the {@code LDA dp} whose value {@code sta} stores, or null. */
	private static Integer cellOfLoad(Program program, Instruction sta) {
		CpuRegs regs = CpuRegs.of(program.getLanguage());
		Instruction cur = sta;
		for (int i = 0; i < LOOKBACK; i++) {
			cur = fallsFrom(program, cur, cur.equals(sta));
			if (cur == null) {
				return null;
			}
			if (PcodeShapes.writesRegister(cur, regs.accWide())) {
				return opcode(cur) == OP_LDA_DP ? operand8(cur) : null;
			}
		}
		return null;
	}

	// ------------------------------------------------------------------
	// 4 and 5: registrations and seeding
	// ------------------------------------------------------------------

	private int apply(Program program, Dispatcher d, Registrar r, State state,
			TaskMonitor monitor) throws CancelledException {
		Listing listing = program.getListing();
		Address rtlAt = d.rtl().getMinAddress();
		Map<Register, Integer> ctx = W65816JumpTableAnalyzer.context(program, d.rtl());
		if (flag(d.rtl(), "ctx_EF") != 0) {
			return 0;
		}
		Set<Address> targets = new LinkedHashSet<>();
		int skipped = 0;
		Address entry = r.function().getEntryPoint();
		for (Reference ref : program.getReferenceManager().getReferencesTo(entry)) {
			monitor.checkCancelled();
			if (!ref.getReferenceType().isCall()) {
				continue;
			}
			Instruction call = listing.getInstructionAt(ref.getFromAddress());
			if (call == null) {
				continue;
			}
			String why = null;
			long target = -1;
			try {
				target = registeredEntry(program, call, r.cell());
			}
			catch (Unresolved e) {
				why = e.getMessage();
			}
			if (target < 0) {
				skipped++;
				logOnce(state, "call " + call.getMinAddress() + ": skipped, " + why);
				continue;
			}
			Address t = rtlAt.getNewAddress(target);
			if (W65816JumpTableAnalyzer.plausibleTarget(program, t, ctx)) {
				targets.add(t);
			}
			else {
				logOnce(state, "call " + call.getMinAddress() + ": entry " + t +
					" is not plausible code");
			}
		}
		int added = 0;
		List<Address> fresh = new ArrayList<>();
		for (Address t : targets) {
			if (hasJumpRef(program, rtlAt, t)) {
				continue;
			}
			program.getReferenceManager().addMemoryReference(rtlAt, t, RefType.COMPUTED_JUMP,
				SourceType.ANALYSIS, CodeUnit.MNEMONIC);
			if (listing.getInstructionAt(t) == null) {
				W65816JumpTableAnalyzer.stampAndDisassemble(this, program, t, ctx, monitor);
			}
			if (listing.getInstructionAt(t) != null &&
				program.getFunctionManager().getFunctionAt(t) == null) {
				new CreateFunctionCmd(t).applyTo(program, monitor);
			}
			fresh.add(t);
			added++;
		}
		if (added > 0) {
			AnalyzerLog.info(this, "dispatcher " + rtlAt + " (slot field $" +
				Integer.toHexString(d.field()) + ", spawn " + entry + " table $" +
				Integer.toHexString(r.table()) + "): " + fresh.size() + " new entr" +
				(fresh.size() == 1 ? "y " : "ies ") + fresh + ", " + skipped + " call(s) skipped");
		}
		if (added > 0) {
			AnalyzerCommentRecord.replaceOwn(program, rtlAt, CommentType.EOL,
				COMMENT_PREFIX + "via " + entry + ": " + targets.size() + " entr" +
					(targets.size() == 1 ? "y" : "ies") + " at " +
					W65816JumpTableAnalyzer.describe(ctx),
				COMMENT_PREFIX);
		}
		return added;
	}

	private void logOnce(State state, String message) {
		if (state.logged.add(message)) {
			AnalyzerLog.info(this, message);
		}
	}

	/** Why one registration could not be read. */
	private static final class Unresolved extends Exception {
		private static final long serialVersionUID = 1L;

		Unresolved(String why) {
			super(why);
		}
	}

	/**
	 * The bank:word the straight line before {@code call} stored into DP {@code p..p+2}, as a
	 * 24-bit number.
	 */
	private static long registeredEntry(Program program, Instruction call, int p)
			throws Unresolved {
		int[] val = { -1, -1, -1 };
		Instruction cur = call;
		for (int i = 0; i < CALL_WALK; i++) {
			cur = fallsFrom(program, cur, cur.equals(call));
			if (cur == null) {
				throw new Unresolved("a join or the function start before the pointer was stored");
			}
			if (cur.getFlowType().isCall()) {
				throw new Unresolved("a call at " + cur.getMinAddress() + " intervenes");
			}
			int op = opcode(cur);
			if (op == OP_STA_DP || op == OP_STZ_DP) {
				int width = flag(cur, "ctx_MF") == 0 ? 2 : flag(cur, "ctx_MF") == 1 ? 1 : 0;
				int q = operand8(cur);
				for (int k = 0; k < 3; k++) {
					int b = p + k;
					if (val[k] >= 0 || width == 0 || b < q || b >= q + width) {
						continue;
					}
					val[k] = op == OP_STZ_DP ? 0 : constantByte(program, cur, b - q);
					if (val[k] < 0) {
						throw new Unresolved("the value stored at " + cur.getMinAddress() +
							" is not an immediate");
					}
				}
			}
			else if (PcodeShapes.hasComputedStore(cur) || touches(cur, p)) {
				throw new Unresolved("an unknown store at " + cur.getMinAddress());
			}
			if (val[0] >= 0 && val[1] >= 0 && val[2] >= 0) {
				return ((long) val[2] << 16) | (val[1] << 8) | val[0];
			}
		}
		throw new Unresolved("the pointer was not stored within " + CALL_WALK + " instructions");
	}

	private static boolean touches(Instruction in, int p) {
		if (!PcodeShapes.writesMemory(in)) {
			return false;
		}
		for (Address a : PcodeShapes.memoryWrites(in)) {
			long o = a.getOffset() & 0xffff;
			if (o >= p && o <= p + 2) {
				return true;
			}
		}
		return false;
	}

	/** Byte {@code idx} of the constant the accumulator holds at the store {@code st}, or -1. */
	private static int constantByte(Program program, Instruction st, int idx) {
		CpuRegs regs = CpuRegs.of(program.getLanguage());
		Instruction cur = st;
		for (int i = 0; i < LOOKBACK * 2; i++) {
			cur = fallsFrom(program, cur, cur.equals(st));
			if (cur == null) {
				return -1;
			}
			if (PcodeShapes.writesRegister(cur, regs.accWide())) {
				int m = flag(cur, "ctx_MF");
				Long k = PcodeShapes.constantInto(cur, m == 0 ? regs.accWide() : regs.acc());
				if (k == null || (m == 1 && idx > 0)) {
					return -1;
				}
				return (int) ((k >> (8 * idx)) & 0xff);
			}
		}
		return -1;
	}

	// ------------------------------------------------------------------
	// helpers
	// ------------------------------------------------------------------

	/**
	 * The instruction falling straight into {@code in}, or null. Unless {@code start}, an
	 * instruction other code also branches to ends the straight line.
	 */
	private static Instruction fallsFrom(Program program, Instruction in, boolean start) {
		if (!start) {
			for (Reference r : program.getReferenceManager()
					.getReferencesTo(in.getMinAddress())) {
				if (r.getReferenceType().isFlow() && !r.getReferenceType().isCall()) {
					return null;
				}
			}
		}
		Instruction p = program.getListing().getInstructionBefore(in.getMinAddress());
		return p != null && in.getMinAddress().equals(p.getFallThrough()) ? p : null;
	}

	private static boolean hasJumpRef(Program program, Address from, Address to) {
		for (Reference r : program.getReferenceManager().getReferencesFrom(from)) {
			if (r.getToAddress().equals(to) && r.getReferenceType().isFlow()) {
				return true;
			}
		}
		return false;
	}

	/** The flag's value at {@code in}, or -1 when unknown. */
	private static int flag(Instruction in, String reg) {
		Register r = in.getProgram().getRegister(reg);
		BigInteger v = r == null ? null : in.getValue(r, false);
		return v == null ? -1 : v.intValue();
	}

	private static int opcode(Instruction in) {
		try {
			return in.getByte(0) & 0xff;
		}
		catch (MemoryAccessException e) {
			return -1;
		}
	}

	private static int operand8(Instruction in) {
		try {
			return in.getByte(1) & 0xff;
		}
		catch (MemoryAccessException e) {
			return -1;
		}
	}

	private static int operand16(Instruction in) {
		try {
			return (in.getByte(1) & 0xff) | (in.getByte(2) & 0xff) << 8;
		}
		catch (MemoryAccessException e) {
			return -1;
		}
	}
}
