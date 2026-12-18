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
package retromachines.dispatch;

import java.io.ByteArrayInputStream;
import java.util.HashMap;
import java.util.Map;
import java.util.function.Consumer;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.decompiler.DecompiledFunction;
import ghidra.app.plugin.core.analysis.SwitchAnalysisDecompileConfigurer;
import ghidra.app.util.PseudoDisassembler;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.lang.CompilerSpec;
import ghidra.program.model.lang.Language;
import ghidra.program.model.lang.LanguageCompilerSpecPair;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.FlowType;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.Msg;
import ghidra.util.task.TaskMonitor;

/**
 * Asks the installed decompiler, once per language and JVM, whether it enforces Ghidra 12.2's
 * GP-6945 bad-data cap under stock switch-analysis settings (grm-949h.9).
 *
 * <p>{@link BadDataCapSwitchRecoveryAnalyzer} re-decompiles every function stock switch analysis
 * left unresolved, with the stock configuration, only to learn whether the decompile failed at
 * the cap. On a decompiler built without the cap (the reference machine's, grm-6m24) the answer is
 * always no, and on deadly_towers those probe decompiles cost ~37s for nothing. This class answers
 * the same question once, on a tiny CANARY function instead: a chain of conditional branches, each
 * falling through into one undecodable byte, so a decompile meets {@link #UNITS} bad-data sites --
 * more than the stock cap of 4.
 *
 * <p>The canary is built in a scratch program of the program's own language and checks its own
 * construction: each unit must disassemble as a conditional jump to the next unit whose
 * fall-through byte does not decode. Where it cannot be built (no undecodable byte value, a branch
 * encoding other than the 6502 family's {@code F0 01}), or the decompile ends any other way than
 * the two expected outcomes, the answer is {@link Cap#UNKNOWN}, which callers treat as "may hit
 * the cap": they keep probing every function exactly as before. So a wrong canary can cost time,
 * never results.
 */
final class BadDataCapProbe {

	/** What the canary decompile says about the cap. */
	enum Cap {
		/** The decompile failed at the cap: stock switch analysis can abandon functions. */
		ENFORCED,
		/** The decompile completed through every bad-data site: no function can hit the cap. */
		LIFTED,
		/** The canary could not be built, or its decompile ended some other way. */
		UNKNOWN
	}

	/** Bad-data sites in the canary; any count above the stock cap of 4 would do. */
	static final int UNITS = 6;

	/** The 6502-family {@code BEQ +1}: skips the undecodable byte to reach the next unit. */
	private static final byte[] BRANCH_OVER_ONE = { (byte) 0xf0, 0x01 };

	/** The 6502-family {@code RTS}, ending the branch path after the last unit. */
	private static final byte RETURN = 0x60;

	/** Where the canary is placed; inside any 16-bit space. */
	private static final long BASE = 0x1000;

	private static final int DECOMPILE_TIMEOUT_SECS = 30;

	/** Per language and compiler spec, the stock-configured answer. */
	private static final Map<LanguageCompilerSpecPair, Cap> STOCK = new HashMap<>();

	private BadDataCapProbe() {
	}

	/**
	 * Whether a stock-configured decompile of a function in {@code program} may fail at the
	 * bad-data cap: false only when the canary proved the cap is lifted. Cached per language and
	 * compiler spec for the life of the JVM, since the decompiler binary cannot change under it.
	 */
	static boolean mayHitCap(Program program, TaskMonitor monitor) {
		return stockCap(program, monitor) != Cap.LIFTED;
	}

	/** The cached canary answer for {@code program}'s language under stock switch settings. */
	static synchronized Cap stockCap(Program program, TaskMonitor monitor) {
		LanguageCompilerSpecPair key = new LanguageCompilerSpecPair(
			program.getLanguageID(), program.getCompilerSpec().getCompilerSpecID());
		Cap cap = STOCK.get(key);
		if (cap == null) {
			Language language = program.getLanguage();
			CompilerSpec cspec;
			try {
				// The language's own spec: a program's ProgramCompilerSpec cannot seed another.
				cspec = language.getCompilerSpecByID(key.getCompilerSpecID());
			}
			catch (Exception e) {
				cspec = language.getDefaultCompilerSpec();
			}
			cap = probe(language, cspec,
				ifc -> new SwitchAnalysisDecompileConfigurer(program).configure(ifc), monitor);
			STOCK.put(key, cap);
			Msg.info(BadDataCapProbe.class, "Retro Bad-Data Cap Switch Recovery: decompiler bad-" +
				"data cap for " + key + " is " + cap + " (grm-949h.9 canary)");
		}
		return cap;
	}

	/**
	 * Builds the canary in a scratch program of {@code language} and decompiles it with an
	 * interface set up by {@code configure}. Not cached; {@link #mayHitCap} is the cached entry.
	 */
	static Cap probe(Language language, CompilerSpec cspec, Consumer<DecompInterface> configure,
			TaskMonitor monitor) {
		Object consumer = new Object();
		ProgramDB scratch = null;
		try {
			scratch = new ProgramDB("bad-data cap canary", language, cspec, consumer);
			Function canary = buildCanary(scratch, monitor);
			if (canary == null) {
				return unknown("no canary can be built in " + language.getLanguageID());
			}
			DecompInterface ifc = new DecompInterface();
			try {
				configure.accept(ifc);
				// Stock switch analysis turns C output off; classify reads the C for the bad-data
				// warning. Printing runs after flow, where the cap is applied, so it cannot change
				// whether the cap is hit.
				ifc.toggleCCode(true);
				if (!ifc.openProgram(scratch)) {
					return unknown("decompiler failed to open the canary: " + ifc.getLastMessage());
				}
				return classify(ifc.decompileFunction(canary, DECOMPILE_TIMEOUT_SECS, monitor));
			}
			finally {
				ifc.dispose();
			}
		}
		catch (Exception e) {
			return unknown("canary failed: " + e);
		}
		finally {
			if (scratch != null) {
				scratch.release(consumer);
			}
		}
	}

	private static Cap classify(DecompileResults results) {
		if (BadDataCapSwitchRecoveryAnalyzer.hitBadDataCap(results)) {
			return Cap.ENFORCED;
		}
		if (!results.decompileCompleted()) {
			return unknown("canary decompile failed: " + results.getErrorMessage());
		}
		// Completed: only a proof of a lifted cap if the decompiler really met the bad data.
		DecompiledFunction df = results.getDecompiledFunction();
		String c = df == null ? null : df.getC();
		return c != null && c.contains("bad instruction") ? Cap.LIFTED
				: unknown("canary decompile completed without a bad-data warning");
	}

	/** {@link Cap#UNKNOWN}, logged with why (once per language per JVM via {@link #mayHitCap}). */
	private static Cap unknown(String why) {
		Msg.info(BadDataCapProbe.class, "bad-data cap canary inconclusive: " + why.strip());
		return Cap.UNKNOWN;
	}

	/**
	 * Lays {@link #UNITS} units of {@code BRANCH_OVER_ONE, bad} then {@code RETURN}, trying each
	 * byte value for {@code bad} until one passes {@link #verify}, and creates the function.
	 * Returns null if no byte value does.
	 */
	private static Function buildCanary(ProgramDB scratch, TaskMonitor monitor) throws Exception {
		int unit = BRANCH_OVER_ONE.length + 1;
		byte[] bytes = new byte[UNITS * unit + 1];
		AddressSpace space = scratch.getAddressFactory().getDefaultAddressSpace();
		Address base = space.getAddress(BASE);
		int tx = scratch.startTransaction("bad-data cap canary");
		try {
			MemoryBlock block = scratch.getMemory().createInitializedBlock("CANARY", base,
				new ByteArrayInputStream(bytes), bytes.length, monitor, false);
			block.setExecute(true);
			for (int bad = 0; bad < 0x100; bad++) {
				for (int u = 0; u < UNITS; u++) {
					System.arraycopy(BRANCH_OVER_ONE, 0, bytes, u * unit, BRANCH_OVER_ONE.length);
					bytes[u * unit + BRANCH_OVER_ONE.length] = (byte) bad;
				}
				bytes[UNITS * unit] = RETURN;
				scratch.getMemory().setBytes(base, bytes);
				if (verify(scratch, base, unit)) {
					break;
				}
				if (bad == 0xff) {
					return null;
				}
			}
			Listing listing = scratch.getListing();
			new DisassembleCommand(base, null, true).applyTo(scratch, monitor);
			AddressSet body = new AddressSet();
			for (int u = 0; u < UNITS; u++) {
				Instruction instr = listing.getInstructionAt(base.add((long) u * unit));
				if (instr == null) {
					return null;
				}
				body.add(instr.getMinAddress(), instr.getMaxAddress());
			}
			Instruction ret = listing.getInstructionAt(base.add((long) UNITS * unit));
			if (ret == null || !ret.getFlowType().isTerminal()) {
				return null;
			}
			body.add(ret.getMinAddress(), ret.getMaxAddress());
			return scratch.getFunctionManager().createFunction("canary", base, body,
				SourceType.DEFAULT);
		}
		finally {
			scratch.endTransaction(tx, true);
		}
	}

	/** Whether the bytes now at {@code base} form the canary in this language (see class doc). */
	private static boolean verify(Program scratch, Address base, int unit) {
		PseudoDisassembler pd = new PseudoDisassembler(scratch);
		for (int u = 0; u < UNITS; u++) {
			Address at = base.add((long) u * unit);
			Instruction branch = decode(pd, at);
			if (branch == null) {
				return false;
			}
			FlowType flow = branch.getFlowType();
			Address[] targets = branch.getFlows();
			if (branch.getLength() != BRANCH_OVER_ONE.length || !flow.isJump() ||
				!flow.isConditional() || targets.length != 1 || !targets[0].equals(at.add(unit))) {
				return false;
			}
			if (decode(pd, at.add(BRANCH_OVER_ONE.length)) != null) {
				return false; // the fall-through byte decodes: not bad data
			}
		}
		Instruction ret = decode(pd, base.add((long) UNITS * unit));
		return ret != null && ret.getFlowType().isTerminal();
	}

	/** The instruction at {@code at}, or null if it does not decode (any decode failure). */
	private static Instruction decode(PseudoDisassembler pd, Address at) {
		try {
			return pd.disassemble(at); // null for an unknown instruction
		}
		catch (Exception e) {
			return null;
		}
	}
}
