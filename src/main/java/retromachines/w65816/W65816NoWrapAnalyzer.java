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
package retromachines.w65816;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.TreeMap;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.lang.Register;
import ghidra.program.model.data.ByteDataType;
import ghidra.program.model.data.Union;
import ghidra.program.model.data.Undefined1DataType;
import ghidra.program.model.data.WordDataType;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.util.CodeUnitInsertionException;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.ContextChangeException;
import ghidra.program.model.listing.Data;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceManager;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

import retromachines.descriptor.IoMap;
import retromachines.support.AnalyzerLog;
import retromachines.w65816.W65816OperandReferenceAnalyzer.Mode;

/**
 * Presents a 16-bit 65816 memory access (M or X = 0) as ONE word access where the access is PROVED
 * not to straddle a wrap edge or touch an I/O register (bead grm-9nxj.61, owner's option B). It
 * sets the {@code ctx_NW} context bit on the instruction and decodes it again; the sleigh
 * constructors then emit a single {@code *:2} at the low byte's address instead of two byte
 * accesses joined by pack_lo_hi. {@code ctx_NW=0} (the default, and everywhere not proved) is the
 * wrap-aware split of 658xx_memaccess.sinc, unchanged. Enable/disable it as an analyzer in the
 * Analysis Options dialog (default on).
 *
 * <p><b>What it proves</b> (the predicates are {@link W65816NoWrapProof}'s; {@code ref_lo} is the
 * low byte's address as the spec computes it, and the word access is exactly the split pair iff
 * the high byte is at {@code ref_lo + 1}):
 * <ul>
 * <li>{@code abs}, {@code long}, plain or indexed by X/Y: the spec's high address is literally
 * {@code lo + 1} in a linear 24-bit space, so there is no wrap edge to prove.</li>
 * <li>{@code d,S}: linear by the spec ({@code ref_stack}, grm-9nxj.44).</li>
 * <li>{@code dp}, plain, native mode (a 16-bit access cannot occur at E=1), DP known from the
 * stamped context: {@code lo = (DP + nn) & $FFFF}; exact iff {@code lo != $FFFF}.</li>
 * <li>Left split, never proved: {@code dp,X}/{@code dp,Y} (the index is unknown); {@code (dp)},
 * {@code (dp),Y}, {@code [dp]}, {@code [dp],Y}, {@code (dp,X)} and {@code (d,S),Y} (the final
 * access is {@code lo + 1} but its target is a runtime pointer, so the I/O exclusion cannot be
 * proved); DP unknown.</li>
 * </ul>
 * <b>I/O exclusion</b> (a register read must stay two reads unless the machine says it is one
 * 16-bit register): every I/O test goes through the descriptor's {@link IoMap}, with no machine
 * constant here. The access, widened by the largest index the index register can hold (a 16-bit
 * index carries into the next bank), must not {@code mayTouchIo}; an unknown data bank uses
 * {@code mayTouchIoAnyBank}. The one exception (grm-9nxj.88): a plain, unindexed access in a
 * known bank whose two bytes are exactly one 2-byte field the descriptor types at the register's
 * {@code IoMap.home} address (a typed Data, or a 2-byte component of a typed struct such as the
 * SNES DMA channel's A1T, or the word member of a word/byte-pair union) takes the word form.
 * Lone bytes, untyped I/O, a word straddling two byte registers, and any I/O in an unknown bank
 * stay split. The typed word gets one reference, at its
 * low address.
 *
 * <p><b>Cost.</b> The re-decode runs with auto-analysis change events ignored
 * ({@code AutoAnalysisManager.setIgnoreChanges}): a re-decoded instruction would otherwise re-queue
 * the whole-program DP and DBR solvers and constant propagation, measured +29s on w_ff3 (62s ->
 * 91s). Propagation therefore never sees the word access, so the references it made from the old
 * split form stay (the operand-reference cleanup has already reduced them to the base), and the
 * data it typed there is two bytes; {@code widen} retypes such a pair as one word. The analyzer
 * runs after the DP and DBR analyzers and stock propagation but before the operand-reference
 * cleanup, and a later width repair that clears flow also clears the bit, which only restores the
 * split.
 *
 * <p><b>Diagnostics (environment variables, not options).</b> {@code GRM_NOWRAP=off} disables the
 * analyzer; {@code GRM_NOWRAP=a} marks every abs/long/stack mode with no I/O test and leaves dp
 * split (the option-A comparison of grm-9nxj.61, NOT sound); {@code GRM_NOWRAP_ASSUME_INDEX=1}
 * leaves the index out of the I/O test (NOT a proof); {@code GRM_NOWRAP_REANALYZE=1} lets the
 * re-decode re-queue analysis (slower, and constant propagation then types the word itself);
 * {@code GRM_NOWRAP_TRACE=1} prints each re-decode that had to be reverted. The pass prints one
 * {@code NOWRAP {...}} stdout line per run with how many accesses were marked and why the rest
 * stayed split.
 */
public class W65816NoWrapAnalyzer extends AbstractAnalyzer {

	private static final String NAME = "65816 No-Wrap Word Access";
	private static final String DESCRIPTION =
		"Sets ctx_NW on 16-bit memory accesses proven not to straddle a wrap edge, so they " +
			"decode as one word access (grm-9nxj.61).";

	private static final Set<String> M_OPS = Set.of("ADC", "AND", "BIT", "CMP", "EOR", "LDA",
		"ORA", "SBC", "STA", "ASL", "DEC", "INC", "LSR", "ROL", "ROR", "TRB", "TSB", "STZ");
	private static final Set<String> X_OPS = Set.of("CPX", "CPY", "LDX", "LDY", "STX", "STY");

	private static final String MODE = System.getenv("GRM_NOWRAP") == null ? "b" :
		System.getenv("GRM_NOWRAP").toLowerCase(java.util.Locale.ROOT);
	private static final boolean REANALYZE = "1".equals(System.getenv("GRM_NOWRAP_REANALYZE"));
	private static final boolean ASSUME_INDEX = "1".equals(System.getenv("GRM_NOWRAP_ASSUME_INDEX"));

	public W65816NoWrapAnalyzer() {
		super(NAME, DESCRIPTION, AnalyzerType.INSTRUCTION_ANALYZER);
		setPriority(AnalysisPriority.REFERENCE_ANALYSIS.before().before().before());
		setDefaultEnablement(true);
		setSupportsOneTimeAnalysis();
	}

	@Override
	public boolean canAnalyze(Program program) {
		return !MODE.equals("off") && W65816WidthEffects.applies(program) &&
			program.getRegister("ctx_NW") != null;
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
			throws CancelledException {
		Register nw = program.getRegister("ctx_NW");
		List<Instruction> todo = new ArrayList<>();
		TreeMap<String, Integer> why = new TreeMap<>();
		for (Instruction ins : program.getListing().getInstructions(set, true)) {
			monitor.checkCancelled();
			String verdict = judge(program, ins, nw);
			if (verdict == null) {
				continue;
			}
			if (verdict.equals("MARK")) {
				todo.add(ins);
				why.merge("marked", 1, Integer::sum);
			}
			else {
				why.merge("split:" + verdict, 1, Integer::sum);
			}
		}
		int ok = 0;
		int failed = 0;
		AutoAnalysisManager mgr = REANALYZE ? null : AutoAnalysisManager.getAnalysisManager(program);
		boolean was = mgr != null && mgr.setIgnoreChanges(true);
		try {
			for (Instruction ins : todo) {
				monitor.checkCancelled();
				if (redecode(program, ins.getMinAddress(), ins.getMaxAddress(), nw, monitor)) {
					ok++;
				}
				else {
					failed++;
				}
			}
		}
		finally {
			if (mgr != null) {
				mgr.setIgnoreChanges(was);
			}
		}
		if (!why.isEmpty()) {
			System.out.println("NOWRAP " + why + " redecoded=" + ok + " failed=" + failed);
		}
		return ok > 0;
	}

	private static boolean wide(Program program, Instruction ins) {
		String m = ins.getMnemonicString();
		Register r = program.getRegister(M_OPS.contains(m) ? "ctx_MF" : "ctx_XF");
		if (!M_OPS.contains(m) && !X_OPS.contains(m)) {
			return false;
		}
		BigInteger v = ins.getValue(r, false);
		return v != null && v.signum() == 0;
	}

	private static long off16(Instruction ins) throws Exception {
		return (ins.getByte(1) & 0xffL) | (ins.getByte(2) & 0xffL) << 8;
	}

	/**
	 * null: not a 16-bit data access (not counted); "MARK"; else the reason it stays split.
	 */
	private String judge(Program program, Instruction ins, Register nw) {
		Mode mode = W65816OperandReferenceAnalyzer.mode(ins);
		if (mode == null || !wide(program, ins)) {
			return null;
		}
		BigInteger cur = ins.getValue(nw, false);
		if (cur != null && cur.signum() != 0) {
			return null;
		}
		String repr = ins.getDefaultOperandRepresentation(0);
		boolean indexed = repr.contains(",X") || repr.contains(",Y");
		BigInteger ef = ins.getValue(program.getRegister("ctx_EF"), false);
		if (ef != null && ef.signum() != 0) {
			return "emulation";
		}
		boolean x16 = true;
		BigInteger xf = ins.getValue(program.getRegister("ctx_XF"), false);
		if (xf != null && xf.signum() != 0) {
			x16 = false;
		}
		boolean optionA = MODE.equals("a");
		try {
			switch (mode) {
				case STACK -> {
					return repr.startsWith("(") ? "indirect-unknown-target" : "MARK";
				}
				case DP_POINTER -> {
					return "indirect-unknown-target";
				}
				case DP -> {
					if (optionA) {
						return "dp(option A keeps split)";
					}
					if (indexed) {
						return "dp-indexed";
					}
					BigInteger dp = ins.getValue(program.getRegister("DP"), false);
					if (dp == null) {
						return "dp-unknown";
					}
					String why = W65816NoWrapProof.directPage(dp.longValue(), ins.getByte(1),
							IoMap.of(program), typing(program));
					return why != null ? why : "MARK";
				}
				case ABS, LONG -> {
					if (optionA) {
						return "MARK";
					}
					long bank;
					long off;
					if (mode == Mode.LONG) {
						off = off16(ins);
						bank = ins.getByte(3) & 0xffL;
					}
					else {
						off = off16(ins);
						BigInteger dbr = ins.getValue(program.getRegister("DBR"), false);
						if (dbr == null) {
							return abs(off, indexed, x16, -1, program);
						}
						bank = dbr.longValue() & 0xff;
					}
					return abs(off, indexed, x16, bank, program);
				}
				default -> {
					return "other";
				}
			}
		}
		catch (Exception e) {
			return "error";
		}
	}

	/** The I/O tests for a data-bank or long access at bank:off (+index); bank -1 is unknown. */
	private static String abs(long off, boolean indexed, boolean x16, long bank, Program program) {
		String why = W65816NoWrapProof.linear(off, indexed, x16, bank, ASSUME_INDEX,
			IoMap.of(program), typing(program));
		return why != null ? why : "MARK";
	}

	/** Whether the data at an address is one 2-byte field (Data or struct component) starting there. */
	private static W65816NoWrapProof.WordTyping typing(Program program) {
		return home24 -> {
			Address a = program.getAddressFactory().getDefaultAddressSpace().getAddress(home24);
			Data d = a == null ? null : program.getListing().getDataContaining(a);
			if (d == null || !d.isDefined()) {
				return false;
			}
			return isWordField(d, a);
		};
	}

	/**
	 * Whether {@code d} (or a component below it) is a defined 2-byte field starting exactly at
	 * {@code a}. A struct is entered through the component containing {@code a}; a union through
	 * any member, since each overlays the same bytes (a word/byte-pair union counts as a word
	 * because its word member starts at {@code a}).
	 */
	private static boolean isWordField(Data d, Address a) {
		if (d == null || !d.isDefined()) {
			return false;
		}
		if (d.getNumComponents() <= 0) {
			return d.getAddress().equals(a) && d.getLength() == 2;
		}
		if (d.getDataType() instanceof Union) {
			for (int i = 0; i < d.getNumComponents(); i++) {
				Data c = d.getComponent(i);
				if (c != null && c.getMinAddress().compareTo(a) <= 0 &&
					c.getMaxAddress().compareTo(a) >= 0 && isWordField(c, a)) {
					return true;
				}
			}
			return false;
		}
		return isWordField(d.getComponentContaining((int) a.subtract(d.getAddress())), a);
	}

	/**
	 * Stamps ctx_NW=1 over the instruction, decodes it again in place, and checks the result:
	 * same length, same other context, the references kept. Reverts on any difference.
	 */
	private boolean redecode(Program program, Address min, Address max, Register nw,
			TaskMonitor monitor) {
		var listing = program.getListing();
		Instruction before = listing.getInstructionAt(min);
		int len = before.getLength();
		String ctxBefore = ctxKey(program, before);
		List<Reference> refs = new ArrayList<>(List.of(before.getReferencesFrom()));
		AddressSet one = new AddressSet(min, max);
		try {
			listing.clearCodeUnits(min, max, false);
			program.getProgramContext().setValue(nw, min, max, BigInteger.ONE);
			new DisassembleCommand(min, one, false).applyTo(program, monitor);
		}
		catch (ContextChangeException e) {
			AnalyzerLog.info(this, "could not stamp ctx_NW at " + min + ": " + e.getMessage());
			return false;
		}
		Instruction after = listing.getInstructionAt(min);
		boolean good = after != null && after.getLength() == len &&
			ctxKey(program, after).equals(ctxBefore);
		if (!good) {
			if (System.getenv("GRM_NOWRAP_TRACE") != null) {
				System.out.println("NOWRAP-FAIL " + min + " after=" + after + " len=" + len +
					" ctx " + ctxBefore + " -> " + (after == null ? "-" : ctxKey(program, after)));
			}
			try {
				listing.clearCodeUnits(min, max, false);
				program.getProgramContext().setValue(nw, min, max, BigInteger.ZERO);
				new DisassembleCommand(min, one, false).applyTo(program, monitor);
			}
			catch (ContextChangeException e) {
				// nothing more to do
			}
			return false;
		}
		ReferenceManager rm = program.getReferenceManager();
		for (Reference r : refs) {
			if (rm.getReference(r.getFromAddress(), r.getToAddress(),
				r.getOperandIndex()) == null) {
				rm.addReference(r);
			}
		}
		widen(program, after);
		return true;
	}

	/**
	 * With the re-decode's re-analysis suppressed (the default: it re-runs the whole-program DP
	 * and DBR solvers, +29s on w_ff3), constant propagation never sees the new word access, so the
	 * data it typed at the operand's target is still the two bytes of the old split form. For a
	 * plain (non-indexed) operand whose single memory reference lands on an analysis-typed byte
	 * and whose next byte is likewise an analysis-typed byte or undefined, retype the pair as one
	 * word -- what propagation does on its own when it sees a {@code LOAD:2}. Anything else (a
	 * user's data, a symbol, an existing code unit at +1, a non-byte type) is left alone.
	 */
	private static void widen(Program program, Instruction ins) {
		String repr = ins.getDefaultOperandRepresentation(0);
		if (repr.contains(",") && !repr.contains(",S")) {
			return;
		}
		Reference only = null;
		for (Reference r : ins.getReferencesFrom()) {
			if (r.isMemoryReference() && !r.getReferenceType().isFlow() && r.getOperandIndex() == 0) {
				if (only != null) {
					return;
				}
				only = r;
			}
		}
		if (only == null || only.getSource() != SourceType.ANALYSIS) {
			return;
		}
		Address t = only.getToAddress();
		var listing = program.getListing();
		Data d = listing.getDataAt(t);
		if (d == null || !isPlainByte(d) ||
			IoMap.of(program).mayTouchIo(t.getOffset(), t.getOffset() + 1)) {
			return;
		}
		Address t1 = t.next();
		if (t1 == null || !program.getMemory().contains(t1)) {
			return;
		}
		CodeUnit cu = listing.getCodeUnitAt(t1);
		if (cu instanceof Instruction || (cu instanceof Data d1 && d1.isDefined() &&
			!isPlainByte(d1)) || !cu.equals(listing.getCodeUnitContaining(t1))) {
			return;
		}
		try {
			listing.clearCodeUnits(t, t1, false);
			listing.createData(t, WordDataType.dataType);
		}
		catch (CodeUnitInsertionException | RuntimeException e) {
			// leave the two bytes as they were
		}
	}

	private static boolean noUserSymbol(Data d) {
		var sym = d.getProgram().getSymbolTable().getPrimarySymbol(d.getAddress());
		return sym == null || sym.getSource() == SourceType.DEFAULT;
	}

	private static boolean isPlainByte(Data d) {
		return d.isDefined() && d.getLength() == 1 && noUserSymbol(d) &&
			d.getComment(CommentType.EOL) == null &&
			(d.getDataType() instanceof ByteDataType || d.getDataType() instanceof Undefined1DataType);
	}

	private static String ctxKey(Program program, Instruction ins) {
		StringBuilder sb = new StringBuilder();
		for (String n : new String[] { "ctx_MF", "ctx_XF", "ctx_EF", "ctx_DF" }) {
			BigInteger v = ins.getValue(program.getRegister(n), false);
			sb.append(v == null ? "?" : v.toString());
		}
		return sb.toString();
	}
}
