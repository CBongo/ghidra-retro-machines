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

import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.symbol.OffsetReference;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceManager;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

import retromachines.flow.MosConstantReferenceAnalyzer;
import retromachines.snes.SnesCanonical;
import retromachines.w65816.dispatch.W65816FarCall;
/**
 * One memory reference per 65816 data operand, at the operand's own base (grm-9nxj.41.9.1; the
 * 65816 counterpart of {@link MosConstantReferenceAnalyzer}, grm-bqs).
 *
 * <p>Stock constant propagation turns every known-index access into computed references
 * ({@code LDA $c03cc6,X} with X = $10 gets {@code c03cd6} primary, {@code c03cd5}, and the base
 * {@code c03cc6} not primary), and a 16-bit access ({@code M} or {@code X} = 0) is two byte
 * loads in the p-code, so it gets a second reference for the high byte. Both bury the table's
 * identity, and in the UI an operand with several references opens a chooser instead of
 * navigating (owner, 2026-11-29). So this analyzer leaves every operand with exactly one: the
 * base. The dedicated reference analyzers (DBR for abs, DP for dp, long) already add that base
 * reference themselves, but they never remove what propagation added next to it.
 *
 * <p><b>Why a cleanup analyzer, not a {@code ConstantPropagationAnalyzer} subclass.</b> The
 * 6502 analyzers suppress the computed reference at {@code evaluateReference} because nothing
 * else places the base there. Here three analyzers already place it, at the same priority as
 * stock propagation (the DBR analyzer, {@code REFERENCE_ANALYSIS} minus four) or just before
 * it (DP), and Ghidra orders equal-priority analyzers unspecified. A subclass would have to also
 * reproduce their bank/DP knowledge or race them. This one runs strictly after all of them and
 * computes the same base itself, so the end state is the same whichever of them ran first; when
 * the DBR analyzer learns a bank later it replaces our base the way it replaces any other
 * same-offset reference in another bank.
 *
 * <p><b>The base, per addressing mode</b> (read from operand 0's printed form, as the DBR and DP
 * analyzers do, so it follows the M/X/E-aware decode):
 * <ul>
 * <li>{@code abs}, {@code abs,X}, {@code abs,Y}: {@code DBR:operand} from the stamped context.
 * With DBR unknown, the reference propagation placed in a bank decides it ({@code bank:operand}
 * if all agree and it is mapped) rather than inventing one.
 * <li>{@code long}, {@code long,X}: the 24-bit operand.
 * <li>{@code dp}, {@code dp,X}, {@code dp,Y}: bank 0 at {@code DP + operand} (16-bit wrap), DP
 * from the stamped context; unknown DP leaves what is there, collapsed.
 * <li>{@code (dp)}, {@code (dp,X)}, {@code (dp),Y}, {@code [dp]}, {@code [dp],Y}: pointer
 * modes, not tables. The one reference is the direct-page cell, as the DP analyzer places it
 * (READ). The pointer's target and its +1 byte are dropped.
 * <li>stack-relative modes: no base exists; duplicates collapse to one.
 * </ul>
 * When the base cannot be computed (or is unmapped) the surviving reference is the one at the
 * operand's offset, else the primary one, else the lowest address; nothing is invented.
 *
 * <p>An operand with a reference not from analysis (user-defined or imported) is left alone, as
 * is one carrying an {@link OffsetReference} (the indexed-range analyzer's output). Flow
 * references are never touched.
 */
public class W65816OperandReferenceAnalyzer extends AbstractAnalyzer {

	private static final String NAME = "65816 Operand Reference Cleanup";
	private static final String DESCRIPTION =
		"Leaves each 65816 data operand with exactly one memory reference, at its base: drops the " +
			"computed base+index and high-byte references constant propagation adds (grm-9nxj.41.9.1).";

	/** How the operand names its memory. */
	public enum Mode {
		/** abs / abs,X / abs,Y: base DBR:operand. */
		ABS,
		/** long / long,X: base is the 24-bit operand. */
		LONG,
		/** dp / dp,X / dp,Y: base bank 0 at DP+operand. */
		DP,
		/** (dp) (dp,X) (dp),Y [dp] [dp],Y: the one reference is the direct-page cell. */
		DP_POINTER,
		/** stack-relative: no static base. */
		STACK
	}

	public W65816OperandReferenceAnalyzer() {
		super(NAME, DESCRIPTION, AnalyzerType.INSTRUCTION_ANALYZER);
		// After stock constant propagation, the DBR analyzer and the DP analyzer (all at or
		// before REFERENCE_ANALYSIS.before()), before the LOW_PRIORITY indexed-range analyzer.
		setPriority(AnalysisPriority.REFERENCE_ANALYSIS.after());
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
		for (Instruction ins : program.getListing().getInstructions(set, true)) {
			monitor.checkCancelled();
			normalize(ins);
		}
		return true;
	}

	/** The addressing mode of a data operand, or null if {@code ins} has none this handles. */
	public static Mode mode(Instruction ins) {
		if (ins.getNumOperands() < 1) {
			return null;
		}
		var flow = W65816FarCall.flow(ins);
		if (flow.isJump() || flow.isCall() || flow.isTerminal()) {
			return null;
		}
		if (W65816Shapes.push(ins) != null || W65816Shapes.constIntoDbr(ins) != null) {
			return null;   // PEA/PER and MVN/MVP are not data references
		}
		String r = ins.getDefaultOperandRepresentation(0);
		if (r.startsWith("!>")) {
			return Mode.LONG;
		}
		if (r.startsWith("(<") || r.startsWith("[<")) {
			return Mode.DP_POINTER;
		}
		if (r.contains(",S")) {
			return Mode.STACK;
		}
		if (r.startsWith("!") && !r.contains("(") && !r.contains("[")) {
			return Mode.ABS;
		}
		if (r.startsWith("<")) {
			return Mode.DP;
		}
		return null;
	}

	/**
	 * Leaves {@code ins} with one memory reference on operand 0.
	 *
	 * @return true if any reference was added, removed or changed
	 */
	public static boolean normalize(Instruction ins) {
		Mode mode = mode(ins);
		if (mode == null) {
			return false;
		}
		List<Reference> found = new ArrayList<>();
		for (Reference r : ins.getReferencesFrom()) {
			if (!r.isMemoryReference() || r.getReferenceType().isFlow()) {
				continue;
			}
			if (r.getSource() != SourceType.ANALYSIS || r instanceof OffsetReference ||
				(r.getOperandIndex() != 0 && r.getOperandIndex() != Reference.MNEMONIC)) {
				if (r.getOperandIndex() == 0) {
					return false;   // the user's, imported or the range analyzer's: hands off
				}
				continue;
			}
			found.add(r);
		}
		Program program = ins.getProgram();
		Address base = base(ins, mode, found);
		Address keep = base;
		if (keep == null) {
			if (found.isEmpty()) {
				return false;
			}
			keep = bestOf(found, offsetOperand(ins, mode));
			if (SnesCanonical.enabled(program)) {
				// A reference stock propagation placed (unknown DBR/DP): same canonical rules.
				keep = SnesCanonical.resolve(program, ins.getMinAddress(), keep);
			}
		}
		RefType type = mode == Mode.DP_POINTER ? RefType.READ : W65816Shapes.memAccessKind(ins);
		ReferenceManager rm = program.getReferenceManager();
		Reference kept = null;
		boolean changed = false;
		for (Reference r : found) {
			if (kept == null && r.getToAddress().equals(keep) && r.getOperandIndex() == 0) {
				kept = r;
			}
			else {
				rm.delete(r);
				changed = true;
			}
		}
		if (kept == null) {
			kept = rm.addMemoryReference(ins.getMinAddress(), keep, type, SourceType.ANALYSIS, 0);
			changed = true;
		}
		else if (!kept.getReferenceType().equals(type) && base != null &&
			!kept.getReferenceType().isFlow()) {
			rm.updateRefType(kept, type);
			changed = true;
		}
		if (!kept.isPrimary()) {
			rm.setPrimary(kept, true);
			changed = true;
		}
		return changed;
	}

	/** The mode's static base, or null if it cannot be computed or is not mapped. */
	private static Address base(Instruction ins, Mode mode, List<Reference> found) {
		Program program = ins.getProgram();
		var space = program.getAddressFactory().getDefaultAddressSpace();
		long to;
		try {
			switch (mode) {
				case LONG -> to = (ins.getByte(1) & 0xffL) | (ins.getByte(2) & 0xffL) << 8 |
					(ins.getByte(3) & 0xffL) << 16;
				case ABS -> {
					long off = (ins.getByte(1) & 0xffL) | (ins.getByte(2) & 0xffL) << 8;
					Long bank = dataBank(ins);
					if (bank == null) {
						bank = commonBank(found);
					}
					if (bank == null) {
						return null;
					}
					to = bank << 16 | off;
				}
				case DP, DP_POINTER -> {
					Register dpReg = program.getRegister("DP");
					BigInteger dp = dpReg == null ? null : ins.getValue(dpReg, false);
					if (dp == null) {
						return null;
					}
					to = (dp.longValue() + (ins.getByte(1) & 0xff)) & 0xffff;
				}
				default -> {
					return null;
				}
			}
		}
		catch (MemoryAccessException e) {
			return null;
		}
		Address a = SnesCanonical.resolve(program, ins.getMinAddress(), space.getAddress(to));
		return program.getMemory().contains(a) ? a : null;
	}

	private static Long dataBank(Instruction ins) {
		Register dbrReg = ins.getProgram().getRegister("DBR");
		BigInteger dbr = dbrReg == null ? null : ins.getValue(dbrReg, false);
		return dbr == null ? null : dbr.longValue() & 0xff;
	}

	/** The bank every reference propagation placed shares, or null. */
	private static Long commonBank(List<Reference> found) {
		Long bank = null;
		for (Reference r : found) {
			long b = r.getToAddress().getOffset() >> 16;
			if (bank != null && bank != b) {
				return null;
			}
			bank = b;
		}
		return bank;
	}

	/** The operand's own 16-bit offset for ABS/DP modes (to match a reference's low bits), or -1. */
	private static long offsetOperand(Instruction ins, Mode mode) {
		try {
			return switch (mode) {
				case ABS -> (ins.getByte(1) & 0xffL) | (ins.getByte(2) & 0xffL) << 8;
				case LONG -> -1;
				default -> -1;
			};
		}
		catch (MemoryAccessException e) {
			return -1;
		}
	}

	/** Without a computable base: the reference at the operand's offset, else primary, else lowest. */
	private static Address bestOf(List<Reference> found, long offset) {
		Reference best = null;
		for (Reference r : found) {
			if (offset >= 0 && (r.getToAddress().getOffset() & 0xffff) == offset) {
				return r.getToAddress();
			}
			if (best == null || (r.isPrimary() && !best.isPrimary()) ||
				(r.isPrimary() == best.isPrimary() &&
					r.getToAddress().compareTo(best.getToAddress()) < 0)) {
				best = r;
			}
		}
		return best.getToAddress();
	}
}
