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

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.HashSet;
import java.util.Set;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.decompiler.parallel.DecompilerCallback;
import ghidra.app.decompiler.parallel.ParallelDecompiler;
import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.app.plugin.core.analysis.SwitchAnalysisDecompileConfigurer;
import ghidra.app.plugin.core.clear.ClearFlowAndRepairCmd;
import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.Analyzer;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.PseudoDisassembler;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressOutOfBoundsException;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.block.CodeBlock;
import ghidra.program.model.block.CodeBlockReference;
import ghidra.program.model.block.CodeBlockReferenceIterator;
import ghidra.program.model.block.SimpleBlockModel;
import ghidra.program.model.lang.Register;
import ghidra.program.model.lang.RegisterValue;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.ContextChangeException;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.ProgramContext;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.pcode.EquateSymbol;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.JumpTable;
import ghidra.program.model.symbol.FlowType;
import ghidra.program.model.symbol.Namespace;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolTable;
import ghidra.util.Msg;
import ghidra.util.UndefinedFunction;
import ghidra.util.exception.CancelledException;
import ghidra.util.exception.InvalidInputException;
import ghidra.util.task.TaskMonitor;

import retromachines.support.AnalyzerCommentRecord;
import retromachines.support.AnalyzerGates;
import retromachines.support.AnalyzerLog;
import retromachines.flow.BadFlowDiagnostic;
import retromachines.banking.BankContext;
import retromachines.flow.BranchAlwaysPairAnalyzer;
import retromachines.banking.CrossBankTable;
import retromachines.flow.DecidedBranchAnalyzer;
import retromachines.dataflow.IndexGuardRecovery;
import retromachines.dataflow.LeadingShadow;
import retromachines.descriptor.PointerTableAnalyzer;
import retromachines.support.FunctionCreator;
import retromachines.w65816.W65816WidthEffects;
/**
 * Bounds decompiler-recovered jump tables by their own lowest target (grm-eyn), running BEFORE
 * Ghidra's stock {@code DecompilerSwitchAnalyzer} so the stock analyzer lays down references,
 * labels and disassembly for the corrected case count instead of the over-read one.
 *
 * <p>The 8-bit 6502 idiom this exists for has no bound on its table index anywhere in the code
 * (a doubled 1-byte index: {@code ASL A / TAY / LDA tbl,Y / STA $04 / LDA tbl+1,Y / STA $05 /
 * JMP ($0004)}), so the decompiler's own {@code sanityCheck} recovers every raw index value the
 * scaled byte can hold -- 128 or 256 entries -- reading straight through the real table into
 * whatever bytes happen to follow it and inventing jump targets from them. See
 * {@link JumpTableBound} for the rule ("a table cannot extend past its own lowest target") and
 * why it is sound. Where the table sits AFTER the code it dispatches to, that rule declines and
 * {@link JumpTableBound#boundBySwitchWindow} is tried instead (grm-akiv): the real entries point
 * between the switch and the table, and the first entry that does not ends it. When both decline
 * on an un-doubled index over 2-byte entries (grm-yjiq, rcproam 9ad4: handlers on both sides of
 * the table), {@link JumpTableBound#boundByValidTargets} cuts at the first even entry whose target
 * is not in initialized, non-volatile memory. Last, when every rule above declines,
 * {@link JumpTableBound#boundByNeighbourTable} cuts where ANOTHER switch's load table begins
 * (grm-2m07, dbz2 cb97 running into cbfd's table) -- which is why {@link #added} decompiles every
 * function first and bounds second: the neighbour is often in a different function.
 *
 * <p><b>Mechanism.</b> This analyzer resolves each computed-jump location to a function EXACTLY
 * as stock {@code DecompilerSwitchAnalyzer.findFunctions}/{@code FindFunctionCallback} do --
 * the real containing {@link Function} if one already exists at {@link
 * AnalysisPriority#CODE_ANALYSIS}{@code .before()} (most don't yet; functions are laid down
 * later, at {@code FUNCTION_ANALYSIS}), else an {@link UndefinedFunction} synthesized with
 * {@link UndefinedFunction#findFunctionUsingSimpleBlockModel} -- then decompiles it (with
 * {@link SwitchAnalysisDecompileConfigurer}'s exact configuration; {@code toggleJumpLoads(true)}
 * is what populates {@link JumpTable#getLoadTables()} at all) and inspects every {@link
 * HighFunction#getJumpTables()} table found. Where {@link JumpTableBound} proves a strictly
 * smaller entry count, it applies the bound one of two ways depending on what actually contains
 * the switch (grm-eyn increment 2, driven by real-ROM measurement -- see design decisions below):
 * <ul>
 * <li>a real, non-thunk {@link Function}: writes a {@link JumpTable} <em>override</em> (the
 * same mechanism a human uses from the GUI's "Override Jump Table" action), naming only the
 * surviving targets. {@code DecompilerSwitchAnalyzer}, running one priority step later, decompiles
 * again, the decompiler honours the override verbatim ({@code JumpBasicOverride} in the C++
 * core), and the stock command lays down the targets, labels and disassembly itself.</li>
 * <li>an {@link UndefinedFunction} (no real function exists yet, so there is no stable namespace
 * an override could be anchored to): pins the table directly by adding {@code COMPUTED_JUMP}
 * mnemonic references from the switch instruction to exactly the kept targets (mirroring {@code
 * DecompilerSwitchAnalysisCmd.disassembleTable}'s own reference/context/disassembly steps), so
 * the switch instruction now carries a computed reference. Stock's own {@code findLocations}/
 * {@code FindFunctionCallback} bail out of any location that already has one, so it never
 * revisits this site and never lays down the over-read -- at the cost of the
 * {@code switchD_}/{@code caseD_} namespace labels the override path gets from letting the stock
 * command do the labelling itself.</li>
 * </ul>
 * In both cases this analyzer creates no function itself. It is a no-op -- nothing written, no
 * comment left -- whenever the bound doesn't apply or doesn't shrink the table, with one
 * exception (grm-k50b): a bound that keeps every case confirms the decompiler's count, and a
 * word table of exactly those cases is laid as {@code word[n]} with its references, uncommented.
 *
 * <p><b>Design decisions (grm-eyn):</b>
 * <ul>
 * <li><b>Default case.</b> A trailing case with no {@code getLabelValues()} entry, or whose
 * label value is {@code DecompilerSwitchAnalysisCmd.DEFAULT_CASE_VALUE} ({@code 0xBAD1ABE1}), is
 * the DEFAULT case, not a table entry: excluded from the walk, from the case count handed to
 * {@link JumpTableBound}, and from the override/references this class writes. That constant is
 * duplicated here (the owning class is not public) rather than reflectively poking at it.</li>
 * <li><b>Undefined functions.</b> Increment 1 skipped any location with no already-DEFINED
 * containing function, on the theory that synthesizing one was the stock analyzer's job. Real-ROM
 * measurement (46-corpus run, grm-eyn follow-up) showed most switches are NOT yet inside a
 * defined function at this priority -- functions are created later, at {@code
 * FUNCTION_ANALYSIS} -- so that skip left the majority of real over-reads untouched (227 locations
 * corpus-wide; megaman a734 still 93 targets). This increment resolves an {@link UndefinedFunction}
 * the same way stock does and decompiles it, but still creates no function and still skips thunks
 * (a thunk's own body is a proxy for its target's, not a real switch site of its own).</li>
 * <li><b>Reference-pinning is NOT used for defined functions too.</b> It was considered and
 * rejected: writing refs directly on a defined function's switch would satisfy stock's own {@code
 * hasAllReferences} check and make it skip the site entirely -- silently forfeiting the
 * {@code switchD_}/{@code caseD_} namespace labels and disassembly-fixup that only the override
 * path gets from letting the stock command run its normal labelling machinery afterward.
 * Reference-pinning is reserved for the one case where the override mechanism is structurally
 * unavailable -- no real {@link Function} to anchor a namespace to.</li>
 * <li><b>Logging.</b> Analyzer {@link MessageLog} output is invisible in a headless run (see
 * {@link AnalyzerLog}), so every applied bound also leaves a durable EOL comment at the switch
 * instruction -- the artifact tests and dumps can actually see -- regardless of which of the two
 * mechanisms above applied.</li>
 * </ul>
 *
 * @see <a href="urn:bead:grm-eyn">grm-eyn</a>
 * @see JumpTableBound
 */
public class JumpTableBoundAnalyzer extends AbstractAnalyzer {

	private static final String NAME = "Retro Jump Table Bound";
	private static final String DESCRIPTION =
		"Bounds decompiler-recovered 6502-family jump tables by their own lowest target, before " +
			"stock switch analysis disassembles the over-read tail as phantom code (grm-eyn).";

	/** Mirrors {@code DecompilerSwitchAnalysisCmd.DEFAULT_CASE_VALUE}; that class isn't public. */
	private static final int DEFAULT_CASE_VALUE = 0xbad1abe1;

	/** Matches {@code DecompilerSwitchAnalyzer.OPTION_DEFAULT_DECOMPILER_TIMEOUT_SECS}. */
	private static final int DECOMPILE_TIMEOUT_SECS = 60;

	/** grm-k50b: a doubled 8-bit index reaches 128 words; a count that large proves no guard. */
	private static final int CONFIRMED_ARRAY_MAX = 128;

	/**
	 * grm-vzp2: every word array this analyzer has laid, start to targets, so {@link #relayCleared}
	 * can restore one stock switch analysis wiped. Stock labels each half of an interleaved table
	 * as its own byte load table; the one at {@code tbl+1} starts inside our array, where its
	 * defined-data check sees nothing, and its forced {@code CreateDataCmd} clears the whole array.
	 * That happens whenever stock (re)processes the switch after we laid it.
	 */
	private final Map<Address, LaidArray> laidArrays = new LinkedHashMap<>();

	/**
	 * grm-c9d.8.3 (check mode): the tables seen so far, for the leading-rule dry run in
	 * {@link LeadingShadow}, one per program: a later round (possibly another analyzer instance,
	 * the relocator's) that sees a table the decompiler re-read whole after our pin must not
	 * replace the bounded view an earlier round had.
	 */
	private static final Map<Program, LeadingShadow> SHADOWS =
		java.util.Collections.synchronizedMap(new java.util.WeakHashMap<>());

	/**
	 * grm-949h.2: entry points this analyzer (any instance, the relocator's included) has
	 * decompiled in each program, so each pass's summary line can say how many of its
	 * decompiles were repeats. Log only; never read by analysis.
	 */
	private static final Map<Program, Set<Address>> DECOMPILED =
		java.util.Collections.synchronizedMap(new java.util.WeakHashMap<>());

	/** grm-949h.11: switch addresses any of our decompiles has returned a table for, per program;
	 *  {@link StockResolvedPass} skips these. */
	private static final Map<Program, Set<Address>> SWITCHES_SEEN =
		java.util.Collections.synchronizedMap(new java.util.WeakHashMap<>());

	/** The program's {@link LeadingShadow} while {@link #boundFunctions} runs, else null. */
	private LeadingShadow shadow;

	/** One recorded array: {@code gap} 0 for a {@code word[n]}, else the grm-d3tu lo/hi pair. */
	private record LaidArray(int gap, List<Address> targets) {}

	/** Whether a {@link StockClobberRelay} is already queued. */
	private boolean relayPending;

	/**
	 * Configures {@code ifc} exactly as {@link SwitchAnalysisDecompileConfigurer} does, with one
	 * deliberate exception: no cap on bad-data sites. Ghidra 12.2 (GP-6945) aborts a whole
	 * decompile after 4 flows into undecodable or unmapped bytes, and an over-read table -- the
	 * thing this analyzer exists to bound -- produces exactly those flows (a 3-byte-stride search
	 * table read as 2-byte entries lands on $0282, $1002, $2003, ...). Under the cap the decompile
	 * fails and the table is never seen. Set here rather than relying on the reference machine's
	 * locally patched decompile.exe (which also lifts the cap, grm-6m24) so this analyzer behaves
	 * the same on a stock 12.2 install (grm-75ey).
	 */
	public static void configureDecompiler(Program program, DecompInterface ifc) {
		new SwitchAnalysisDecompileConfigurer(program).configure(ifc);
		DecompileOptions opts = ifc.getOptions();
		opts.setMaxBadData(MAX_BAD_DATA);
		ifc.setOptions(opts);
		BadFlowDiagnostic.configure(ifc);
	}

	/**
	 * DIAGNOSTIC ONLY (grm-949h.10): {@code GRM_JT_MAX_BADDATA=N} caps our decompiles at N
	 * bad-data sites instead of none, to measure what a finite cap would lose and save. Unset
	 * (every normal run) means unlimited. realrom-test.sh keys its candidate cache on the variable
	 * so a capped run's dump can never be served to a bless.
	 */
	private static final String MAX_BAD_DATA_ENV = "GRM_JT_MAX_BADDATA";
	static final int MAX_BAD_DATA = readMaxBadData();

	private static int readMaxBadData() {
		String v = System.getenv(MAX_BAD_DATA_ENV);
		if (v == null || v.isBlank()) {
			return Integer.MAX_VALUE;
		}
		try {
			int n = Integer.parseInt(v.strip());
			Msg.info(JumpTableBoundAnalyzer.class,
				MAX_BAD_DATA_ENV + "=" + n + ": DIAGNOSTIC bad-data cap on our decompiles");
			return n;
		}
		catch (NumberFormatException e) {
			Msg.warn(JumpTableBoundAnalyzer.class, "ignoring unparsable " + MAX_BAD_DATA_ENV +
				"=" + v);
			return Integer.MAX_VALUE;
		}
	}

	/** Under the diagnostic cap, logs a decompile that the cap abandoned (grm-949h.10). */
	static void noteCapped(DecompileResults results, Function function) {
		if (MAX_BAD_DATA != Integer.MAX_VALUE &&
			BadDataCapSwitchRecoveryAnalyzer.hitBadDataCap(results)) {
			Msg.info(JumpTableBoundAnalyzer.class, "GRM_JT_MAX_BADDATA " + MAX_BAD_DATA +
				" abandoned " + function.getProgram().getName() + " " + function.getEntryPoint());
		}
	}

	public JumpTableBoundAnalyzer() {
		super(NAME, DESCRIPTION, AnalyzerType.INSTRUCTION_ANALYZER);
		// Must run BEFORE the stock DecompilerSwitchAnalyzer (also CODE_ANALYSIS) so our override
		// is in place when it decompiles and disassembles the switch's targets.
		setPriority(AnalysisPriority.CODE_ANALYSIS.before());
		setDefaultEnablement(true);
		setSupportsOneTimeAnalysis();
	}

	@Override
	public boolean canAnalyze(Program program) {
		// The idiom, and the decompiler gap it exploits, is an 8-bit-address-space thing: on a
		// >=32-bit target the decompiler's own sanityCheck bound (a fraction of the address
		// space) is never dead code the way it is here. The bounds are read from 6502-family and
		// SPC700 compare idioms, and table words low byte first, so the gate names those.
		return AnalyzerGates.is6502OrSpc700(program);
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
			throws CancelledException {
		Listing listing = program.getListing();
		List<Address> locations = findComputedJumpLocations(listing, set, monitor);
		if (STOCK_RESOLVED && !locations.isEmpty()) {
			// Stock resolves these in this same round, after us; look again once it has.
			AutoAnalysisManager.getAnalysisManager(program)
					.scheduleOneTimeAnalysis(new StockResolvedPass(this), set);
		}
		boundLocations(program, set, locations, Long.MAX_VALUE, monitor, log);
		return true;
	}

	/**
	 * The body of {@link #added}, shared with {@link UnseenSwitchPass}. Another such pass follows
	 * only while fewer than {@code unseenBefore} switches are left unseen.
	 */
	private void boundLocations(Program program, AddressSetView set, List<Address> locations,
			long unseenBefore, TaskMonitor monitor, MessageLog log) throws CancelledException {
		if (locations.isEmpty()) {
			return;
		}

		Set<Function> functions = new LinkedHashSet<>();
		int skippedUnresolved = 0;
		int skippedThunk = 0;
		for (Address location : locations) {
			monitor.checkCancelled();
			Function function = program.getFunctionManager().getFunctionContaining(location);
			if (function == null) {
				// No defined function contains it yet (the common case at this priority --
				// functions are laid down later, at FUNCTION_ANALYSIS). Resolve exactly as
				// stock DecompilerSwitchAnalyzer's FindFunctionCallback does: a lightweight,
				// non-persisted stand-in built from the simple block model, decompilable without
				// creating a real function ourselves.
				function = UndefinedFunction.findFunctionUsingSimpleBlockModel(program, location,
					monitor);
			}
			if (function == null) {
				skippedUnresolved++;
				continue;
			}
			if (function.isThunk()) {
				skippedThunk++;
				continue;
			}
			functions.add(function);
		}
		if (skippedUnresolved > 0 || skippedThunk > 0) {
			AnalyzerLog.info(this, "skipped " + skippedUnresolved +
				" location(s) no function (real or synthesized) could be resolved for, and " +
				skippedThunk + " thunk location(s) (not attempted; see class javadoc)");
		}
		int bounded = boundFunctions(program, functions, monitor, log);
		if (bounded > 0) {
			AnalyzerLog.info(this, "bounded " + bounded + " jump table(s)");
			scheduleUnseen(program, locations, unseenBefore);
		}
		// grm-vzp2: stock switch analysis runs on this same set next, and may clear our arrays.
		if (!laidArrays.isEmpty() && !relayPending) {
			relayPending = true;
			AutoAnalysisManager.getAnalysisManager(program)
					.scheduleOneTimeAnalysis(new StockClobberRelay(this), set);
		}
	}

	/**
	 * grm-i5c7: queues an {@link UnseenSwitchPass} for those of {@code locations} that no decompile
	 * of ours has returned a table for. Called only after a pass that bounded something: that is
	 * what puts new code, and so new functions, between this pass and stock's. A switch pinned by
	 * references is bounded again on every decompile, so "bounded something" alone would never
	 * end: the number of unseen switches has to fall below {@code unseenBefore} each time.
	 */
	private void scheduleUnseen(Program program, List<Address> locations, long unseenBefore) {
		Set<Address> seen = SWITCHES_SEEN.computeIfAbsent(program, p -> new HashSet<>());
		AddressSet unseen = unseen(seen, locations, unseenBefore);
		if (!unseen.isEmpty()) {
			AutoAnalysisManager.getAnalysisManager(program)
					.scheduleOneTimeAnalysis(new UnseenSwitchPass(this), unseen);
		}
	}

	/** Those of {@code locations} not in {@code seen}, or none unless they are fewer than {@code before}. */
	static AddressSet unseen(Set<Address> seen, List<Address> locations, long before) {
		AddressSet unseen = new AddressSet();
		for (Address location : locations) {
			if (!seen.contains(location)) {
				unseen.add(location);
			}
		}
		return unseen.getNumAddresses() < before ? unseen : new AddressSet();
	}

	/**
	 * grm-i5c7: a second look, right before stock switch analysis, at the switches our first
	 * decompile returned no table for. Stock works through the same set after us, but the code our
	 * bounds uncovered is analyzed in between, and a function made there can show stock a switch we
	 * could not see. Archon's $4C34 decompiled to a stub for us; by stock's turn it was two
	 * functions with an unbounded switch each, and stock takes functions in the order of an
	 * identity-hashed set, so which over-read landed first differed from run to run. This runs at
	 * {@link JumpTableBoundAnalyzer}'s own priority, so after everything that was queued ahead of
	 * stock. Like {@link StockClobberRelay}, never discovered as an analyzer of its own.
	 */
	private static final class UnseenSwitchPass extends AbstractAnalyzer {
		private final JumpTableBoundAnalyzer owner;

		UnseenSwitchPass(JumpTableBoundAnalyzer owner) {
			super(NAME + " (unseen)", "Bounds switches that only decompile once the code around " +
				"them is analyzed (grm-i5c7).", AnalyzerType.INSTRUCTION_ANALYZER);
			this.owner = owner;
			setPriority(AnalysisPriority.CODE_ANALYSIS.before());
		}

		@Override
		public boolean added(Program program, AddressSetView set, TaskMonitor monitor,
				MessageLog log) throws CancelledException {
			owner.boundLocations(program, set,
				owner.findComputedJumpLocations(program.getListing(), set, monitor),
				set.getNumAddresses(), monitor, log);
			return true;
		}
	}

	/**
	 * grm-vzp2: re-lays every recorded array that is no longer laid, where nothing but stock's
	 * byte data or undefined bytes now covers it ({@link JumpTableArrays#layWords} declines
	 * otherwise, and the record is dropped). Returns how many it restored.
	 */
	int relayCleared(Program program) {
		relayPending = false;
		int restored = 0;
		for (var it = laidArrays.entrySet().iterator(); it.hasNext();) {
			Map.Entry<Address, LaidArray> e = it.next();
			LaidArray rec = e.getValue();
			boolean planar = rec.gap() > 0;
			if (planar ? JumpTableArrays.isLaidPlanar(program, e.getKey(), rec.gap(), rec.targets())
					: JumpTableArrays.isLaid(program, e.getKey(), rec.targets())) {
				continue;
			}
			if (planar ? JumpTableArrays.layPlanar(program, e.getKey(), rec.gap(), rec.targets())
					: JumpTableArrays.layWords(program, e.getKey(), rec.targets(), true)) {
				restored++;
				AnalyzerLog.info(this, "re-laid " + (planar ? "byte" : "word") + "[" +
					rec.targets().size() + "] at " + e.getKey() +
					" after stock switch analysis cleared it");
			}
			else {
				it.remove();
			}
		}
		return restored;
	}

	/** {@link JumpTableArrays#layWords}, recording the array for {@link #relayCleared}. */
	private boolean layArray(Program program, Address at, List<Address> targets) {
		boolean laid = JumpTableArrays.layWords(program, at, targets, true);
		if (laid) {
			laidArrays.put(at, new LaidArray(0, List.copyOf(targets)));
		}
		else {
			laidArrays.remove(at);
		}
		return laid;
	}

	/** grm-d3tu: {@link JumpTableArrays#layPlanar}, recording the pair for {@link #relayCleared}. */
	private boolean layPlanarArrays(Program program, Address lo, int gap, List<Address> targets) {
		boolean laid = JumpTableArrays.layPlanar(program, lo, gap, targets);
		if (laid) {
			laidArrays.put(lo, new LaidArray(gap, List.copyOf(targets)));
		}
		else {
			laidArrays.remove(lo);
		}
		return laid;
	}

	/** grm-d3tu: {@link JumpTableArrays#unlayPlanar}, forgetting the pair. */
	private void unlayPlanarArrays(Program program, Address lo, int gap) {
		JumpTableArrays.unlayPlanar(program, lo, gap);
		laidArrays.remove(lo);
	}

	/** {@link JumpTableArrays#unlay}, forgetting the array. */
	private void unlayArray(Program program, Address at) {
		JumpTableArrays.unlay(program, at);
		laidArrays.remove(at);
	}

	/**
	 * grm-vzp2: the one-shot pass that runs {@link #relayCleared} once stock switch analysis
	 * ({@code CODE_ANALYSIS}) has had its turn. Scheduled through
	 * {@code AutoAnalysisManager.scheduleOneTimeAnalysis}, which queues it at this priority. Not
	 * named {@code *Analyzer} and not no-arg constructible, so Ghidra never discovers it as an
	 * analyzer of its own.
	 */
	private static final class StockClobberRelay extends AbstractAnalyzer {
		private final JumpTableBoundAnalyzer owner;

		StockClobberRelay(JumpTableBoundAnalyzer owner) {
			super(NAME + " (re-lay)", "Re-lays jump-table word arrays stock switch analysis " +
				"cleared (grm-vzp2).", AnalyzerType.INSTRUCTION_ANALYZER);
			this.owner = owner;
			setPriority(AnalysisPriority.CODE_ANALYSIS.after());
		}

		@Override
		public boolean added(Program program, AddressSetView set, TaskMonitor monitor,
				MessageLog log) {
			owner.relayCleared(program);
			return true;
		}
	}

	/**
	 * grm-949h.11 ({@link #STOCK_RESOLVED}): after stock switch analysis, decompiles the owners of
	 * the switches it resolved that none of our decompiles has seen, and bounds them. Scheduled
	 * from {@link #added} because stock resolves a switch in the same round, after this analyzer,
	 * so the jump is never in a later round's set. Like {@link StockClobberRelay}, never
	 * discovered as an analyzer of its own.
	 */
	private static final class StockResolvedPass extends AbstractAnalyzer {
		private final JumpTableBoundAnalyzer owner;

		StockResolvedPass(JumpTableBoundAnalyzer owner) {
			super(NAME + " (stock-resolved)", "Bounds switches stock switch analysis resolved " +
				"first (grm-949h.11).", AnalyzerType.INSTRUCTION_ANALYZER);
			this.owner = owner;
			setPriority(AnalysisPriority.CODE_ANALYSIS.after());
		}

		@Override
		public boolean added(Program program, AddressSetView set, TaskMonitor monitor,
				MessageLog log) throws CancelledException {
			List<Address> found = owner.findStockResolvedLocations(program, set, monitor);
			if (found.isEmpty()) {
				return true;
			}
			Set<Function> functions = new LinkedHashSet<>();
			for (Address location : found) {
				Function f = program.getFunctionManager().getFunctionContaining(location);
				if (f == null) {
					f = UndefinedFunction.findFunctionUsingSimpleBlockModel(program, location,
						monitor);
				}
				if (f != null) {
					functions.add(f);
				}
			}
			long t0 = System.nanoTime();
			int bounded = owner.boundFunctions(program, functions, monitor, log);
			// grm-q5dw: a switch whose owner's decompile returned no table for it. With no function
			// yet, stock's stand-in climbs back through computed-jump edges into the dispatcher that
			// reaches this code: deadly_towers' e738/e973 sit in bank-1 routines e72a/e965 reached
			// only through the fc15 bank-switch stub, whose decompile reads the table from the
			// wrong bank (bank 0's bytes at 8037), so never follows them. Retry from the case
			// routine itself: a stand-in whose walk stops at computed-jump edges.
			Set<Address> seen = SWITCHES_SEEN.computeIfAbsent(program, p -> new HashSet<>());
			Set<Address> tried = new HashSet<>();
			for (Function f : functions) {
				tried.add(f.getEntryPoint());
			}
			Set<Function> caseEntries = new LinkedHashSet<>();
			for (Address location : found) {
				if (seen.contains(location)) {
					continue;
				}
				Function f = caseEntryStandIn(program, location, monitor);
				if (f != null && tried.add(f.getEntryPoint())) {
					caseEntries.add(f);
				}
			}
			if (!caseEntries.isEmpty()) {
				bounded += owner.boundFunctions(program, caseEntries, monitor, log);
			}
			AnalyzerLog.info(owner, String.format("stock-resolved pass: %d switch(es) in %d " +
				"function(s) + %d case-entry retr%s, bounded %d, %.1fs %s", found.size(),
				functions.size(), caseEntries.size(), caseEntries.size() == 1 ? "y" : "ies", bounded,
				(System.nanoTime() - t0) / 1e9, found));
			if (!owner.laidArrays.isEmpty() && !owner.relayPending) {
				owner.relayPending = true;
				AutoAnalysisManager.getAnalysisManager(program)
						.scheduleOneTimeAnalysis(new StockClobberRelay(owner), set);
			}
			return true;
		}
	}

	/** Decompiles each of {@code functions} and bounds every jump table found; returns how many it
	 *  bounded. The body of {@link #added}, shared with {@link JumpTableOverrideRelocatorAnalyzer},
	 *  which calls it for a switch this analyzer could only pin by references (grm-kon2). */
	public int boundFunctions(Program program, Set<Function> functions, TaskMonitor monitor,
			MessageLog log) throws CancelledException {
		if (functions.isEmpty()) {
			return 0;
		}
		Listing listing = program.getListing();
		int bounded = 0;
		// Held for the whole pass: BankContext's cache is weak (see BankContext.CACHE), and
		// rebuilding it per switch would be wasteful.
		BankContext keepAlive = BankContext.forProgram(program);
		LeadingShadow outerShadow = shadow;
		shadow = SHADOWS.computeIfAbsent(program, p -> new LeadingShadow());
		try {
			// Two passes (grm-2m07): every table's load-table starts must be known before ANY
			// table is bounded, because boundByNeighbourTable cuts one table where another
			// begins -- and the neighbour is often in a different function (dbz2's cb97 table
			// runs into the one cbfd reads, inside the IRQ handler). A load table's start does
			// not depend on the count the decompiler guessed, so the first pass's answer is final.
			Map<Function, JumpTable[]> decompiled = new LinkedHashMap<>();
			List<Address> loadTableStarts = new ArrayList<>();
			Set<Address> seen = DECOMPILED.computeIfAbsent(program, p -> new HashSet<>());
			int repeats = 0;
			long t0 = System.nanoTime();
			// grm-1kqf: a table whose index only callers check needs no decompile, and must not
			// get one: the routine on its own reads all 128 slots.
			Map<Function, JumpTable[]> stated = new HashMap<>();
			Set<Function> toDecompile = new LinkedHashSet<>();
			for (Function function : functions) {
				JumpTable[] tables = CallerGuardedTable.tablesOf(program, function, monitor);
				if (tables == null) {
					toDecompile.add(function);
				}
				else {
					stated.put(function, tables);
				}
			}
			Map<Function, JumpTable[]> found = toDecompile.isEmpty() ? new HashMap<>()
					: decompileTables(program, toDecompile, monitor, log);
			if (found == null) {
				return 0;
			}
			found.putAll(stated);
			// In `functions` order whatever order the decompiles finished in, so everything
			// below sees exactly the order a serial pass gave it.
			for (Function function : functions) {
				monitor.checkCancelled();
				if (!seen.add(function.getEntryPoint())) {
					repeats++;
				}
				JumpTable[] tables = found.get(function);
				if (tables == null) {
					continue; // did not complete: stock analysis fails on it too; not our concern
				}
				decompiled.put(function, tables);
				Set<Address> switchesSeen =
					SWITCHES_SEEN.computeIfAbsent(program, p -> new HashSet<>());
				for (JumpTable table : tables) {
					switchesSeen.add(table.getSwitchAddress());
					for (JumpTable.LoadTable lt : table.getLoadTables()) {
						if (lt.getNum() > 1) {
							loadTableStarts.add(lt.getAddress());
						}
					}
				}
			}
			AnalyzerLog.info(this, String.format("decompiled %d function(s) in %.1fs (%d already " +
				"decompiled by an earlier pass over this program) (grm-949h.2)%s", toDecompile.size(),
				(System.nanoTime() - t0) / 1e9, repeats, stated.isEmpty() ? ""
						: ", " + stated.size() + " not: their callers' guards state the tables"));
			// grm-rsxe: a second pass offers every table still declined the kept targets of the
			// tables the first pass bounded (boundByKnownCode). Only this pass's own results feed
			// it, so which tables it cuts does not depend on analysis order.
			List<Address> keptTargets = new ArrayList<>();
			Map<JumpTable, Function> declined = new LinkedHashMap<>();
			for (Map.Entry<Function, JumpTable[]> e : decompiled.entrySet()) {
				for (JumpTable table : e.getValue()) {
					monitor.checkCancelled();
					if (processTable(program, listing, e.getKey(), table, loadTableStarts,
						List.of(), keptTargets, monitor, log)) {
						bounded++;
					}
					else {
						declined.put(table, e.getKey());
					}
				}
			}
			if (!keptTargets.isEmpty()) {
				for (Map.Entry<JumpTable, Function> e : declined.entrySet()) {
					monitor.checkCancelled();
					if (processTable(program, listing, e.getValue(), e.getKey(), loadTableStarts,
						keptTargets, new ArrayList<>(), monitor, log)) {
						bounded++;
					}
				}
			}
			// grm-c9d.8.3: dry-run the leading trim rules over what this pass bounded (log only).
			shadow.run(program, this, getName());
		}
		finally {
			shadow = outerShadow;
			java.lang.ref.Reference.reachabilityFence(keepAlive);
		}
		return bounded;
	}

	/**
	 * Decompiles {@code functions} and returns each completed one's jump tables (a function whose
	 * decompile did not complete is absent), or null if the decompiler could not open the
	 * program. Several functions decompile in parallel, one decompiler process per worker, as
	 * stock DecompilerSwitchAnalyzer does (grm-949h.2). The time here is the native decompiler's,
	 * not Java's. On deadly_towers, 59 serial decompiles took 135s, with single functions up to
	 * ~14s. Each worker is configured by {@link #configureDecompiler}, the same as the serial
	 * path, and the program is only read here. So the tables cannot depend on which worker ran
	 * a function or when it finished, and the caller restores {@code functions} order. A single
	 * function, or a parallel failure, takes the serial path.
	 */
	private Map<Function, JumpTable[]> decompileTables(Program program, Set<Function> functions,
			TaskMonitor monitor, MessageLog log) throws CancelledException {
		if (functions.size() > 1) {
			DecompilerCallback<Map.Entry<Function, JumpTable[]>> callback =
				new DecompilerCallback<>(program, ifc -> configureDecompiler(program, ifc)) {
					@Override
					public Map.Entry<Function, JumpTable[]> process(DecompileResults results,
							TaskMonitor m) {
						noteCapped(results, results.getFunction());
						BadFlowDiagnostic.note(results);
						HighFunction hf = results.decompileCompleted()
								? results.getHighFunction()
								: null;
						return hf == null ? null : Map.entry(results.getFunction(), hf.getJumpTables());
					}
				};
			callback.setTimeout(DECOMPILE_TIMEOUT_SECS);
			try {
				Map<Function, JumpTable[]> out = new HashMap<>();
				for (Map.Entry<Function, JumpTable[]> e : ParallelDecompiler
						.decompileFunctions(callback, functions, monitor)) {
					if (e != null) {
						out.put(e.getKey(), e.getValue());
					}
				}
				return out;
			}
			catch (CancelledException e) {
				throw e;
			}
			catch (InterruptedException e) {
				Thread.currentThread().interrupt();
				throw new CancelledException();
			}
			catch (Exception e) {
				monitor.checkCancelled();
				AnalyzerLog.warn(this, log, "parallel decompile failed (" + e +
					"); decompiling serially");
			}
			finally {
				callback.dispose();
			}
		}
		DecompInterface ifc = new DecompInterface();
		try {
			configureDecompiler(program, ifc);
			if (!ifc.openProgram(program)) {
				AnalyzerLog.warn(this, log, "decompiler failed to open program: " +
					ifc.getLastMessage());
				return null;
			}
			Map<Function, JumpTable[]> out = new HashMap<>();
			for (Function function : functions) {
				monitor.checkCancelled();
				DecompileResults results =
					ifc.decompileFunction(function, DECOMPILE_TIMEOUT_SECS, monitor);
				noteCapped(results, function);
				BadFlowDiagnostic.note(results);
				HighFunction hf = results.decompileCompleted() ? results.getHighFunction() : null;
				if (hf != null) {
					out.put(function, hf.getJumpTables());
				}
			}
			return out;
		}
		finally {
			ifc.dispose();
		}
	}

	/** Finds computed-jump instructions in {@code set}, the same predicate stock
	 *  {@code DecompilerSwitchAnalyzer.findLocations} uses (a jump whose flow is computed),
	 *  skipping any that already carry a computed reference -- either the stock analyzer or an
	 *  earlier round already resolved them, so there is nothing left to over-read. */
	private List<Address> findComputedJumpLocations(Listing listing, AddressSetView set,
			TaskMonitor monitor) throws CancelledException {
		List<Address> locations = new ArrayList<>();
		InstructionIterator it = listing.getInstructions(set, true);
		while (it.hasNext()) {
			monitor.checkCancelled();
			Instruction instr = it.next();
			FlowType flowType = instr.getFlowType();
			if (!flowType.isJump() || !flowType.isComputed()) {
				continue;
			}
			if (hasComputedReference(instr)) {
				continue;
			}
			locations.add(instr.getMinAddress());
		}
		return locations;
	}

	/**
	 * grm-949h.11: whether {@link StockResolvedPass} runs. It decompiles the owner of each computed
	 * jump stock already resolved, when none of our decompiles has returned a table for that
	 * switch, so a count-confirmed array (grm-k50b) is laid for it deterministically rather than
	 * only when another function's over-read decompile happens to reach the switch. On by
	 * default; {@code GRM_JT_STOCKRESOLVED=0} turns it off for an A/B (realrom-test.sh keys its
	 * candidate cache on the variable).
	 */
	private static final String STOCK_RESOLVED_ENV = "GRM_JT_STOCKRESOLVED";
	private static final boolean STOCK_RESOLVED = !"0".equals(
		java.util.Objects.requireNonNullElse(System.getenv(STOCK_RESOLVED_ENV), "").strip());

	/** Computed jumps in {@code set} that already carry a computed reference and lie in a
	 *  non-thunk function (real or synthesized) this analyzer has not decompiled yet (see
	 *  {@link #STOCK_RESOLVED}). */
	private List<Address> findStockResolvedLocations(Program program, AddressSetView set,
			TaskMonitor monitor) throws CancelledException {
		Set<Address> seen = SWITCHES_SEEN.computeIfAbsent(program, p -> new HashSet<>());
		List<Address> out = new ArrayList<>();
		InstructionIterator it = program.getListing().getInstructions(set, true);
		while (it.hasNext()) {
			monitor.checkCancelled();
			Instruction instr = it.next();
			FlowType flowType = instr.getFlowType();
			if (!flowType.isJump() || !flowType.isComputed() || !hasComputedReference(instr)) {
				continue;
			}
			Function f = program.getFunctionManager().getFunctionContaining(instr.getMinAddress());
			if (f == null) {
				f = UndefinedFunction.findFunctionUsingSimpleBlockModel(program,
					instr.getMinAddress(), monitor);
			}
			if (f != null && !f.isThunk() && !seen.contains(instr.getMinAddress())) {
				out.add(instr.getMinAddress());
			}
		}
		return out;
	}

	/**
	 * grm-q5dw: a stand-in for the routine holding {@code location}, built like stock's
	 * {@link UndefinedFunction#findFunctionUsingSimpleBlockModel} (back through non-call flow to a
	 * block nothing else flows into) except that a computed-jump edge also stops the walk: a
	 * dispatch case is its own routine's entry. Null when no instruction is at {@code location}.
	 */
	private static Function caseEntryStandIn(Program program, Address location,
			TaskMonitor monitor) throws CancelledException {
		if (program.getListing().getInstructionContaining(location) == null) {
			return null;
		}
		SimpleBlockModel model = new SimpleBlockModel(program);
		CodeBlock block = model.getFirstCodeBlockContaining(location, monitor);
		if (block == null || block.isEmpty()) {
			return null;
		}
		AddressSet visited = new AddressSet(block.getFirstStartAddress());
		Deque<CodeBlock> worklist = new ArrayDeque<>();
		worklist.add(block);
		while (!worklist.isEmpty()) {
			CodeBlock current = worklist.poll();
			int sources = 0;
			CodeBlockReferenceIterator it = current.getSources(monitor);
			while (it.hasNext()) {
				monitor.checkCancelled();
				CodeBlockReference ref = it.next();
				FlowType flow = ref.getFlowType();
				if (flow.isCall() || flow.isIndirect() || (flow.isJump() && flow.isComputed())) {
					continue;
				}
				sources++;
				Address source = ref.getSourceAddress();
				if (!visited.contains(source)) {
					visited.add(source);
					worklist.add(ref.getSourceBlock());
				}
			}
			if (sources == 0) {
				return new UndefinedFunction(program, current.getFirstStartAddress());
			}
		}
		return null;
	}

	private boolean hasComputedReference(Instruction instr) {
		for (Reference ref : instr.getReferencesFrom()) {
			if (ref.getReferenceType().isComputed()) {
				return true;
			}
		}
		return false;
	}

	/**
	 * The grm-fxtp {@link JumpTableBound.Block} for the table at {@code tableAddr}, or {@code null}
	 * when no block contains it. When that block is a bank overlay (a switchable window), the
	 * block also names every non-overlay initialized, non-volatile block as always mapped -- the
	 * fixed bank(s) -- so the same-block guard accepts a kept handler there (grm-c9d.8.7, tmnt B5
	 * 823b). A table in a non-overlay block gets none: no layout fact says which other blocks are
	 * mapped alongside it.
	 */
	private static JumpTableBound.Block tableBlock(Program program, Address tableAddr) {
		MemoryBlock block = program.getMemory().getBlock(tableAddr);
		if (block == null) {
			return null;
		}
		List<long[]> fixed = new ArrayList<>();
		if (block.isOverlay()) {
			for (MemoryBlock b : program.getMemory().getBlocks()) {
				if (!b.isOverlay() && b.isInitialized() && !b.isVolatile()) {
					fixed.add(new long[] { b.getStart().getOffset(), b.getEnd().getOffset() });
				}
			}
		}
		return new JumpTableBound.Block(block.getStart().getOffset(), block.getEnd().getOffset(),
			fixed);
	}

	/** Whether {@code a} and {@code b} describe the same underlying memory: either they are the
	 *  same space, or one is directly an overlay of the other ({@link AddressSpace#getPhysicalSpace()}
	 *  returns the space itself for a non-overlay space, and the underlying physical space for an
	 *  overlay). Deliberately NOT transitive through a shared physical ancestor -- two sibling
	 *  overlay spaces (different banks of the same window) both report the same physical space
	 *  but are not each other's physical space, so they compare unequal here, exactly as they
	 *  should: they are genuinely different memory. */
	private static boolean sameMemory(AddressSpace a, AddressSpace b) {
		if (a.equals(b)) {
			return true;
		}
		if (a.getPhysicalSpace().equals(b)) {
			return true;
		}
		if (b.getPhysicalSpace().equals(a)) {
			return true;
		}
		return false;
	}

	/** Examines one jump table; if {@link JumpTableBound} proves a strict shrink, applies it --
	 *  by override for a real function, by reference-pinning for an {@link UndefinedFunction}
	 *  (see the class javadoc) -- and leaves the EOL comment. Returns true iff it did so. Left
	 *  untouched (false) when: the table already carries an override (ours from an earlier
	 *  round, or a human's); the shape isn't understood; the table doesn't sit below its
	 *  targets; or the bound doesn't actually shrink the entry count. */
	private boolean processTable(Program program, Listing listing, Function function,
			JumpTable table, List<Address> loadTableStarts, List<Address> knownCode,
			List<Address> keptOut, TaskMonitor monitor, MessageLog log)
			throws CancelledException {
		Address switchAddr = table.getSwitchAddress();
		if (switchAddr == null) {
			return false;
		}
		boolean isUndefined = function instanceof UndefinedFunction;
		if (!isUndefined) {
			Function owner = program.getFunctionManager().getFunctionContaining(switchAddr);
			if (owner != null && !owner.equals(function)) {
				return false; // switch belongs to a different (already-processed-elsewhere) function
			}
			if (owner == null) {
				// grm-aemp: the decompiler follows flow past the listing body, so a real function
				// can yield a table for a switch no function contains -- often one the listing
				// has not even disassembled yet (dragonpower NMI reaching a546). An override
				// there always throws "Switch is not in function body", and stock switch analysis
				// then over-read the table to 91 cases. No function to anchor an override to is
				// exactly the undefined case, so pin by references instead (pinByReferences
				// disassembles the switch first when it has to).
				isUndefined = true;
			}
		}
		if (!isUndefined) {
			if (relocateStaleOverride(this, program, function, switchAddr, monitor, log)) {
				return false;
			}
			if (alreadyOverridden(program, function, switchAddr)) {
				return false;
			}
		}

		Address[] cases = table.getCases();
		Integer[] labelValues = table.getLabelValues();
		List<Address> realCases = new ArrayList<>();
		for (int i = 0; i < cases.length; i++) {
			boolean isDefault = (i >= labelValues.length) ||
				(labelValues[i] != null && labelValues[i] == DEFAULT_CASE_VALUE);
			if (!isDefault) {
				realCases.add(cases[i]);
			}
		}
		if (realCases.size() < 2) {
			return false;
		}
		// Compare by underlying MEMORY, not exact space identity: a switch inside a banked
		// overlay (e.g. PRG_LO_B5::) can have its load table's bytes attributed to a DIFFERENT
		// space representation than its case targets even when both ultimately describe the same
		// physical bytes -- e.g. a table's real entries sitting in a small base-space block with
		// the "over-read" tail and the real targets themselves inside the adjacent overlay. An
		// overlay and its own underlying physical space share the same offset numbering (that is
		// what "overlay" means in Ghidra), so getOffset() values are safe to compare/combine
		// across the two once recognized as the same memory. This does NOT mean any two spaces
		// that happen to share a common physical ancestor are interchangeable: two SIBLING
		// overlays (e.g. a different bank's PRG_LO_B2) both report physical space "ram" too, but
		// neither IS the other's physical space, so #sameMemory correctly keeps them apart --
		// only a direct overlay-of/physical-of relationship counts. Measured on the real-ROM
		// corpus (grm-eyn follow-up): declining every overlay-space switch on exact-space
		// equality alone left 32 tables unbounded corpus-wide (megaman, ff1, etc.) despite the
		// mechanism otherwise working -- this is the fix for that gap, not a loosening of intent.
		AddressSpace targetSpace = realCases.get(0).getAddressSpace();
		// grm-uzep: a case list deduplicated by target (and over-read into other spaces) is bounded
		// from the table's own words: instead of the shape checks when the case list mixes spaces
		// (they decline it outright), else only once every other rule has declined.
		// grm-wek2: a biased table's leading entries are the code tail before it; replace the case
		// list with the slots from the first non-code entry on (null when the table is not that).
		// The decompiler's own case count, before any leading trim: the log line reports both.
		int decompilerCases = realCases.size();
		// grm-c9d.8.2: a recovered index guard is exact, so it goes first and the listing-based trim
		// (and every tail rule below) is skipped when it applies.
		LeadingTrim trim = trimByIndexGuard(program, listing, switchAddr, table, realCases);
		boolean guarded = trim != null;
		if (trim == null) {
			trim = trimLeadingCodeEntries(program, listing, table, realCases);
		}
		if (trim != null) {
			realCases = trim.cases();
			targetSpace = realCases.get(0).getAddressSpace();
		}
		JumpTableBound.Result deduped =
			trim != null ? null : boundDistinctWords(program, table, switchAddr, realCases);
		boolean mixed = false;
		List<Long> targets = new ArrayList<>(realCases.size());
		for (Address a : realCases) {
			if (!sameMemory(a.getAddressSpace(), targetSpace)) {
				if (deduped == null) {
					return false; // mixed-space case list; shape not understood, decline
				}
				mixed = true;
			}
			targets.add(a.getOffset());
		}

		List<JumpTableBound.LoadTableEntry> loadTables = new ArrayList<>();
		Address lowestMovingTableAddr = null;
		for (JumpTable.LoadTable lt : table.getLoadTables()) {
			if (!sameMemory(lt.getAddress().getAddressSpace(), targetSpace)) {
				continue; // only consider load tables describing the same memory as the targets
			}
			Address ltAddr = lt.getAddress();
			if (trim != null && lt.equals(trim.table())) {
				// grm-wek2: the table as it reads from its first non-code entry, in word entries
				loadTables.add(new JumpTableBound.LoadTableEntry(trim.start().getOffset(), 2,
					trim.slots()));
				ltAddr = trim.start();
			}
			else {
				loadTables.add(
					new JumpTableBound.LoadTableEntry(ltAddr.getOffset(), lt.getSize(),
						lt.getNum()));
			}
			if (lt.getNum() > 1 && (lowestMovingTableAddr == null ||
				ltAddr.getOffset() < lowestMovingTableAddr.getOffset())) {
				lowestMovingTableAddr = ltAddr;
			}
		}

		// grm-fxtp: the table's own memory block, for the below-table-cut refinement's same-block
		// guard (JumpTableBound is pure logic over flat offsets and can't look this up itself).
		// Unresolvable (no moving table, or no block containing it) -- pass none, which disables
		// that refinement and falls back to the plain lowest-target walk.
		JumpTableBound.Block tableBlock =
			lowestMovingTableAddr == null ? null : tableBlock(program, lowestMovingTableAddr);

		// grm-pwuh: the dispatch may read its table from a DIFFERENT bank than the decompiler did
		// (the code switches banks first, then reads). Re-read it from the switched-in bank.
		CrossBank crossBank = null;
		if (lowestMovingTableAddr != null && !mixed && !guarded) {
			crossBank = crossBankTable(program, listing, switchAddr, table, lowestMovingTableAddr,
				targets);
		}
		if (crossBank != null) {
			realCases = crossBank.cases();
			targets = new ArrayList<>(realCases.size());
			for (Address a : realCases) {
				targets.add(a.getOffset());
			}
			targetSpace = crossBank.table().getAddressSpace();
			// grm-q4ga / grm-phnx: describe the table by the layout it was re-read with, starting at
			// its first kept slot and holding exactly the kept cases. The decompiler's own load
			// tables describe ITS case count (cv3 e137: 128 for 47 kept), which no extent rule can
			// shape, so every one of them used to decline and the over-read tail was kept.
			loadTables.clear();
			loadTables.addAll(crossBank.loadTables());
			lowestMovingTableAddr = crossBank.table();
			tableBlock = tableBlock(program, lowestMovingTableAddr);
		}
		boolean isCrossBank = crossBank != null;

		// Other switches' load-table starts, for grm-t223 and grm-2m07 below. Only starts in this
		// table's own memory count (same rule as the load tables above); the rules themselves
		// ignore this table's own starts.
		List<Long> others = new ArrayList<>();
		for (Address a : loadTableStarts) {
			if (sameMemory(a.getAddressSpace(), targetSpace)) {
				others.add(a.getOffset());
			}
		}

		// grm-jt7s: a keyed linear search leaves the index in a value set the code itself states;
		// read the cases from it exactly, ahead of every extent rule (none can cut every third case).
		List<Address> searched = null;
		if (!isCrossBank && !mixed && !guarded) {
			Instruction switchInstr = listing.getInstructionAt(switchAddr);
			searched = switchInstr == null ? null
					: SearchLoopDispatch.cases(program, switchInstr, realCases);
		}
		// grm-oua7: a person counted the table. Only for a case list that has one case per word.
		int stated = lowestMovingTableAddr == null || isCrossBank || trim != null ||
			deduped != null ? 0
					: PointerTableAnalyzer.statedCodeWords(program, lowestMovingTableAddr);
		JumpTableBound.Result result;
		if (guarded) {
			long lowest = Long.MAX_VALUE;
			for (Address a : realCases) {
				lowest = Math.min(lowest, a.getOffset());
			}
			result = JumpTableBound.boundByIndexGuard(realCases.size(), lowest);
		}
		else if (searched != null) {
			long lowest = Long.MAX_VALUE;
			for (Address a : searched) {
				lowest = Math.min(lowest, a.getOffset());
			}
			result = JumpTableBound.boundBySearchLoop(searched.size(), lowest);
		}
		else if (mixed) {
			result = deduped;
		}
		else if (stated >= 2 && stated <= realCases.size()) {
			long lowest = Long.MAX_VALUE;
			for (Address a : realCases.subList(0, stated)) {
				lowest = Math.min(lowest, a.getOffset());
			}
			result = JumpTableBound.boundByStatedTable(stated, lowest);
		}
		else {
			result = JumpTableBound.bound(targets, loadTables, tableBlock);
		}
		if (!result.isBounded() && sameMemory(switchAddr.getAddressSpace(), targetSpace)) {
			// Table after its code (grm-akiv): the lowest-target rule declines by design. The walk
			// also stops at the next table (grm-t223: contra 849f runs into 8285's table at 86cd).
			result = JumpTableBound.boundBySwitchWindow(switchAddr.getOffset(), targets,
				loadTables, others);
		}
		// Per case, whether its target lies in memory that can hold code: the grm-yjiq and
		// grm-2m07 fallbacks below both consult it.
		List<Boolean> inCode = new ArrayList<>(realCases.size());
		for (Address a : realCases) {
			MemoryBlock block = program.getMemory().getBlock(a);
			inCode.add(block != null && block.isInitialized() && !block.isVolatile());
		}
		if (!result.isBounded()) {
			// grm-yjiq: an overlapping byte table whose handlers straddle it; see the javadoc.
			result = JumpTableBound.boundByValidTargets(targets, loadTables, inCode);
		}
		if (!result.isBounded()) {
			// grm-2m07: the table runs into another switch's table; see the javadoc.
			result = JumpTableBound.boundByNeighbourTable(targets, loadTables, others, inCode);
		}
		if (!result.isBounded() && !knownCode.isEmpty()) {
			// grm-rsxe: the table runs into a handler another table in this pass was bounded to.
			List<Long> codeStarts = new ArrayList<>();
			for (Address a : knownCode) {
				if (sameMemory(a.getAddressSpace(), targetSpace)) {
					codeStarts.add(a.getOffset());
				}
			}
			result = JumpTableBound.boundByKnownCode(targets, loadTables, codeStarts, inCode);
		}
		if (!result.isBounded() && !mixed) {
			// grm-c9d.8.6: the table runs into its own handler, with handlers on both sides of it
			// (so the lowest-target rule declined). Bytes only, via the pseudo disassembler.
			PseudoDisassembler dis = new PseudoDisassembler(program);
			AddressSpace space = targetSpace;
			Map<Long, Long> extents = new HashMap<>();
			result = JumpTableBound.boundByExtentOverlap(targets, loadTables,
				o -> extents.computeIfAbsent(o, x -> LeadingShadow.decodedExtentEnd(dis, space, x)),
				inCode);
		}
		if (!result.isBounded() && !mixed && !isCrossBank) {
			// grm-c9d.8.8: the table's own slot bytes are the code that follows it. Bytes only.
			// Not for a cross-bank table: its bytes live in another bank's space than the one the
			// probe reads (cv3 e137 cut a bank-24 table on bank-4 code). The probe decodes in the
			// space the table's own bytes live in, for the same reason.
			result = JumpTableBound.boundBySlotCode(targets, loadTables,
				SlotCodeProbes.of(program, lowestMovingTableAddr != null
						? lowestMovingTableAddr.getAddressSpace() : targetSpace));
		}
		if (!result.isBounded() && deduped != null) {
			result = deduped; // grm-uzep: nothing else could read this case list
		}
		if (!isCrossBank && !mixed && !guarded && searched == null && trim == null &&
			lowestMovingTableAddr != null && result.stride() == 1 && result.planarGap() == 0) {
			// grm-7ow3: a table never covers the target of a call; see JumpTableBound.calledEntryCut.
			int have = result.isBounded() ? result.count() : realCases.size();
			int cut = calledEntryCut(program, lowestMovingTableAddr, loadTables, realCases, have);
			// An unbounded table is cut only where the first dropped entry is itself implausible
			// (its target lies below the table, as smb3 a2cd's 45ad does): the called entry is an
			// UPPER bound, not the table's end, and tmnt B5 9474 (23 real entries, a call 80
			// entries in) was worse off with the loose cut than with the decline.
			boolean tight = cut >= 2 && (result.isBounded() ||
				(cut < realCases.size() &&
					realCases.get(cut).getOffset() < lowestMovingTableAddr.getOffset()));
			if (tight && cut >= 2 && cut < have) {
				long lowest = Long.MAX_VALUE;
				for (Address a : realCases.subList(0, cut)) {
					lowest = Math.min(lowest, a.getOffset());
				}
				result = JumpTableBound.boundByCalledEntry(cut, lowest);
				AnalyzerLog.info(this, "called-entry cut at " + switchAddr + ": " + have + " -> " + cut);
			}
		}
		boolean shrinks = result.isBounded() && result.count() < realCases.size();
		// A leading trim is itself a result (grm-c9d.8.1): when it applied and no tail rule shortens
		// the trimmed table further, the trimmed table is still applied below. Before, this
		// returned false and dropped the trim; wek2 only ever landed together with a tail rule.
		if (!shrinks && !isCrossBank && trim == null) {
			if (shadow != null && !guarded && searched == null && !mixed) {
				// grm-c9d.8.3: a table every tail rule left whole still gets the leading dry run.
				recordShadow(program, switchAddr, realCases, 1, inCode, realCases.size(), loadTables,
					result, false, tableBlock, lowestMovingTableAddr, null);
			}
			// grm-k50b: a bound that keeps every case confirms the decompiler's own count, so the
			// table is laid as an array with nothing else written; any other decline stays a no-op.
			if (result.isBounded() && result.count() == realCases.size() && searched == null &&
				!mixed && result.stride() == 1 && result.planarGap() == 0) {
				layConfirmedArray(program, switchAddr, lowestMovingTableAddr, realCases);
			}
			return false;
		}
		// A cross-bank table is pinned whether or not it could be bounded (grm-pwuh): the
		// decompiler's own reading is the wrong bank's, so declining would leave its garbage.
		if (shrinks && result.planarGap() > 0 &&
			!planarBytesMatch(program, lowestMovingTableAddr, result.planarGap(),
				targets.subList(0, result.count()))) {
			return false; // grm-d59c: the merged extent only LOOKED planar; leave it alone
		}

		// Normally the first count() cases; every other one for a grm-yjiq overlapping byte table.
		ArrayList<Address> firstN = !shrinks ? new ArrayList<>(realCases)
				: searched != null ? new ArrayList<>(searched)
				: new ArrayList<>(result.keep(realCases));
		// grm-0pen: the rule above capped the extent; now cut the kept cases at the first target
		// whose bytes do not decode as code (see JumpTableBound.codePrefix for why this is only
		// ever a refinement). Bytes only, never the listing, so analysis order cannot move it.
		List<Boolean> decodes = new ArrayList<>(firstN.size());
		for (Address a : firstN) {
			// grm-6j5q: a target into a word table can pseudo-decode; it is not code either.
			decodes.add(InlineJumpTableDispatch.decodesAsCode(program, a, true) &&
				!looksLikeWordTable(program, a));
		}
		// An exact search-loop set is not an extent to refine.
		int codePrefix =
			searched != null || guarded ? firstN.size() : JumpTableBound.codePrefix(decodes);
		boolean cutAtData = codePrefix < firstN.size();
		// grm-8x6f: a kept case that still fails to decode means only the trailing run was cut.
		boolean trailingCut = cutAtData && decodes.subList(0, codePrefix).contains(false);
		if (cutAtData) {
			firstN = new ArrayList<>(firstN.subList(0, codePrefix));
		}
		if (shadow != null && !guarded && !isCrossBank && searched == null) {
			// grm-c9d.8.3: the post-tail view, for the leading-rule dry run (log only).
			if (shrinks && result.rule() == JumpTableBound.Rule.DISTINCT_WORDS) {
				recordShadowWords(program, table, result);
			}
			else if (!mixed) {
				recordShadow(program, switchAddr, firstN, result.stride(), inCode, realCases.size(),
					loadTables, result, shrinks, tableBlock, lowestMovingTableAddr, decodes);
			}
		}
		String dataCut = trailingCut ? "trailing targets that do not decode as code"
				: "first target that does not decode as code";
		// The targets the switch really reaches: an unused (placeholder) slot of a guarded table is
		// represented in the positional case list by an alias of a neighbour (see LeadingTrim), and
		// is no target of its own.
		List<Address> reached = guarded ? trim.reachedTargets(firstN) : firstN;
		if (shrinks || cutAtData || trim != null) {
			keptOut.addAll(reached);
		}
		// grm-deve: decide now (bytes do not change when the bound lands) whether this table reads as
		// a word array of exactly the kept targets; a previous array of ours goes BEFORE the pin or
		// override so its references cannot shield stale targets from the retraction.
		JumpTableArray.Layout arrayLayout = null;
		Address arrayAt = null;
		List<Address> arrayTargets = null;
		boolean arrayLaid = false;
		if (shrinks && !isCrossBank && searched == null && result.stride() == 1 &&
			result.planarGap() == 0 && !firstN.isEmpty()) {
			boolean distinct = result.rule() == JumpTableBound.Rule.DISTINCT_WORDS;
			JumpTable.LoadTable only = distinct ? singleMovingByteTable(table) : null;
			arrayAt = distinct ? (only == null ? null : only.getAddress()) : lowestMovingTableAddr;
			if (arrayAt != null) {
				int wordCount = distinct ? only.getNum() / 2 : firstN.size();
				List<Long> words = wordsAt(program, arrayAt, wordCount);
				List<Long> keptOffsets = new ArrayList<>(firstN.size());
				for (Address a : firstN) {
					keptOffsets.add(a.getOffset());
				}
				if (words != null) {
					arrayLayout = distinct
							? JumpTableArray.matchDistinct(words, arrayAt.getOffset(), keptOffsets,
								tableBlock(program, arrayAt))
							: JumpTableArray.matchOrdered(words, keptOffsets);
				}
				if (arrayLayout != null) {
					arrayTargets = new ArrayList<>(arrayLayout.count());
					for (int idx : arrayLayout.caseIndex()) {
						arrayTargets.add(firstN.get(idx));
					}
					if (targetInsideArray(arrayAt, arrayLayout.count(), arrayTargets)) {
						arrayLayout = null;
						arrayTargets = null;
					}
				}
				if (arrayLayout != null) {
					arrayLaid = JumpTableArrays.isLaid(program, arrayAt, arrayTargets);
				}
				if (!arrayLaid) {
					unlayArray(program, arrayAt);
				}
			}
		}
		// grm-d3tu: the same for a planar lo/hi table (planarBytesMatch already proved the halves
		// against the targets): two byte arrays, a reference from each low entry.
		JumpTableArray.Layout planarLayout = null;
		Address planarAt = null;
		List<Address> planarTargets = null;
		boolean planarLaid = false;
		int planarGap = result.planarGap();
		if (shrinks && !isCrossBank && searched == null && planarGap > 0 && !firstN.isEmpty() &&
			lowestMovingTableAddr != null) {
			planarAt = lowestMovingTableAddr;
			int n = firstN.size();
			List<Long> keptOffsets = new ArrayList<>(n);
			for (Address a : firstN) {
				keptOffsets.add(a.getOffset());
			}
			if (n <= planarGap) {
				planarLayout = JumpTableArray.matchPlanar(bytesAt(program, planarAt, n),
					bytesAt(program, planarAt.add(planarGap), n), keptOffsets);
			}
			if (planarLayout != null) {
				planarTargets = new ArrayList<>(firstN);
				if (targetInsideBytes(planarAt, n, planarTargets) ||
					targetInsideBytes(planarAt.add(planarGap), n, planarTargets)) {
					planarLayout = null;
					planarTargets = null;
				}
			}
			if (planarLayout != null) {
				planarLaid = JumpTableArrays.isLaidPlanar(program, planarAt, planarGap, planarTargets);
			}
			if (!planarLaid) {
				unlayPlanarArrays(program, planarAt, planarGap);
			}
		}
		// grm-rsxe: a KNOWN_CODE cut is pinned by references even in a real function. The one
		// table it exists for (tmnt B5 9474) makes the decompiler reject the override outright
		// ("Overlapping input varnodes" with 23 cases, clean with its own 128), and a rejected
		// override is never applied -- the switch got NO targets at all, worse than the over-read.
		// Checking each override by re-decompiling was tried and dropped: on megaman's FUN_dc21
		// the check itself killed the decompiler process, so a failure there proves nothing, and
		// undoing the override took its switch/case labels with it.
		// A jump-table override cannot carry cross-space targets (the decompiler cannot follow a
		// branch into another address space), so a cross-bank table is always pinned by references.
		if (isUndefined || isCrossBank ||
			(shrinks && result.rule() == JumpTableBound.Rule.KNOWN_CODE)) {
			if (!pinByReferences(program, listing, switchAddr, reached, monitor)) {
				AnalyzerLog.warn(this, log,
					"could not pin jump table by references at " + switchAddr +
						": no instruction there");
				return false;
			}
		}
		else {
			JumpTable override =
				new JumpTable(switchAddr, firstN, true, EquateSymbol.FORMAT_DEFAULT);
			try {
				override.writeOverride(function);
			}
			catch (InvalidInputException e) {
				AnalyzerLog.warn(this, log,
					"could not write jump table override at " + switchAddr + ": " +
						e.getMessage());
				return false;
			}
			retractStaleCases(this, program, function, switchAddr, reached, override, monitor);
			if (guarded && !pinByReferences(program, listing, switchAddr, reached, monitor)) {
				// grm-c9d.8.2: a guard may EXTEND the table past what stock switch analysis read,
				// and the targets it adds have no reference or disassembly from stock. The override
				// is what the decompiler honours; the references are what the listing shows.
				AnalyzerLog.warn(this, log,
					"could not add references for the guarded jump table at " + switchAddr);
			}
		}

		// grm-deve: the bound has landed and its retraction is done; lay over the kept entries only.
		boolean arrayNow = arrayLayout != null &&
			(arrayLaid || layArray(program, arrayAt, arrayTargets));
		AnalyzerLog.info(this, "jump table array at " + switchAddr + ": " +
			(arrayLayout == null ? "no word layout"
					: arrayNow ? "laid word[" + arrayLayout.count() + "] at " + arrayAt
							: "declined at " + arrayAt));
		boolean planarNow = planarLayout != null &&
			(planarLaid || layPlanarArrays(program, planarAt, planarGap, planarTargets));
		if (planarAt != null) {
			AnalyzerLog.info(this, "jump table array at " + switchAddr + ": " +
				(planarLayout == null ? "no planar layout"
						: planarNow ? "laid byte[" + planarLayout.count() + "] at " + planarAt + " and " +
							planarAt.add(planarGap)
								: "declined at " + planarAt));
		}
		clearStaleLoadTablesAndRelay(program, function, table, targetSpace, reached, monitor);
		long tableStart = 0;
		boolean haveStart = false;
		for (JumpTableBound.LoadTableEntry lt : loadTables) {
			if (lt.num() > 1 && (!haveStart || lt.start() < tableStart)) {
				tableStart = lt.start();
				haveStart = true;
			}
		}
		String why;
		if (!shrinks) {
			// A cross-bank table no extent rule could cut (grm-pwuh), possibly cut by grm-0pen.
			why = cutAtData ? dataCut : guarded ? "index guard" : trim != null ? "no tail rule bounded"
					: "kept all";
		}
		else if (result.rule() == JumpTableBound.Rule.SWITCH_WINDOW) {
			why = "targets between switch and table";
		}
		else if (result.rule() == JumpTableBound.Rule.WINDOW_AT_NEIGHBOUR) {
			why = "targets between switch and table, stopped at next table"; // grm-t223
		}
		else if (result.rule() == JumpTableBound.Rule.BELOW_TABLE_CUT) {
			why = "first target below table"; // grm-fxtp
		}
		else if (result.rule() == JumpTableBound.Rule.VALID_TARGET_CUT) {
			why = "first target outside code memory"; // grm-yjiq
		}
		else if (result.rule() == JumpTableBound.Rule.KNOWN_CODE) {
			why = "ran into another table's target"; // grm-rsxe
		}
		else if (result.rule() == JumpTableBound.Rule.EXTENT_OVERLAP) {
			why = "ran into its own handler's code"; // grm-c9d.8.6
		}
		else if (result.rule() == JumpTableBound.Rule.SLOT_CODE) {
			why = "table bytes decode as code"; // grm-c9d.8.8
		}
		else if (result.rule() == JumpTableBound.Rule.CALLED_ENTRY) {
			why = "table ran into a called entry"; // grm-7ow3
		}
		else if (result.rule() == JumpTableBound.Rule.SEARCH_LOOP) {
			why = "index from a keyed search loop"; // grm-jt7s
		}
		else if (result.rule() == JumpTableBound.Rule.DISTINCT_WORDS) {
			why = "lowest target " + Long.toHexString(result.lowestTarget()) +
				", cases deduplicated by target"; // grm-uzep
		}
		else if (result.rule() == JumpTableBound.Rule.DISTINCT_WORDS_WINDOW) {
			why = "targets between switch and table, cases deduplicated by target"; // grm-50l5
		}
		else {
			why = "lowest target " + Long.toHexString(result.lowestTarget());
		}
		if (shrinks && result.stride() > 1) {
			why += ", even cases only"; // grm-yjiq: odd cases straddle two entries
		}
		if (shrinks && result.planarGap() > 0) {
			// grm-d59c: two byte tables, low then high, merged by the decompiler into one extent
			why += ", planar lo/hi tables " + Integer.toHexString(result.planarGap()) + " apart";
		}
		if (guarded) {
			why += ": " + trim.note() + (trim.unusedCount() > 0 ? "; " + trim.unusedCount() +
				" unused ($0000) slot(s) not case targets" : ""); // grm-c9d.8.2 (INDEX_GUARD)
		}
		else if (trim != null) {
			why += ", " + trim.dropped() + " leading entries in code dropped"; // grm-wek2 (LISTING_CODE)
		}
		if (shrinks && cutAtData) {
			why += ", then " + dataCut; // grm-0pen
		}
		if (arrayNow) {
			why += ", laid word[" + arrayLayout.count() + "]" +
				(arrayLayout.bias() == 1 ? " (RTS-trick: entry = target - 1)" : "");
		}
		if (planarNow) {
			why += ", laid byte[" + planarLayout.count() + "] lo/hi" +
				(planarLayout.bias() == 1 ? " (RTS-trick: entry = target - 1)" : "");
		}
		if (isCrossBank) {
			why += ", table read from switched-in bank " + targetSpace.getName() + " as " +
				crossBank.model();
		}
		String text = "[JumpTableBound] table at " + Long.toHexString(tableStart) + " bounded " +
			(trim != null ? decompilerCases + " (" + realCases.size() + " after " + trim.source() +
				" leading trim)" : String.valueOf(realCases.size())) +
			" -> " + firstN.size() + " entries (" + why + ")";
		// A switch is bounded once per pass that reaches it, and how many passes do depends on
		// analysis order (grm-kon2: dragonpower a546 carried this text 3 or 4 times), hence the
		// text itself as the idempotence marker. Recorded for the exporter (grm-hb6.18).
		AnalyzerCommentRecord.append(program, switchAddr, CommentType.EOL, text, text);
		if (BadFlowDiagnostic.ENABLED) {
			Msg.info(BadFlowDiagnostic.class, "JTBOUND " + program.getName() + " " + switchAddr +
				" " + text);
		}
		return true;
	}

	/**
	 * grm-c9d.8.3: records one table's post-tail view for the {@link LeadingShadow} dry run. Pure
	 * observation: reads the listing and memory, writes nothing. {@code kept} are the kept cases
	 * (every {@code stride}-th of the decompiler's, so {@code inCode} is sampled at that stride);
	 * {@code decodes} is aligned with {@code kept} or null (computed here then).
	 */
	private void recordShadow(Program program, Address switchAddr, List<Address> kept, int stride,
			List<Boolean> inCode, int originalCases, List<JumpTableBound.LoadTableEntry> loadTables,
			JumpTableBound.Result result, boolean shrinks, JumpTableBound.Block block,
			Address tableAddr, List<Boolean> decodes) {
		if (tableAddr == null || kept.size() < 2) {
			return;
		}
		int step = shrinks ? stride : 1;
		List<JumpTableBound.LoadTableEntry> view = JumpTableBound.leadingView(originalCases,
			loadTables, kept.size(), step, shrinks ? result.planarGap() : 0);
		if (view == null) {
			return;
		}
		List<Long> offsets = new ArrayList<>(kept.size());
		List<Boolean> keptInCode = new ArrayList<>(kept.size());
		List<Boolean> keptDecodes = new ArrayList<>(kept.size());
		for (int i = 0; i < kept.size(); i++) {
			Address a = kept.get(i);
			offsets.add(a.getOffset());
			keptInCode.add(inCode.get(i * step));
			keptDecodes.add(decodes != null ? decodes.get(i)
					: InlineJumpTableDispatch.decodesAsCode(program, a, true) &&
						!looksLikeWordTable(program, a));
		}
		shadow.add(new LeadingShadow.Table(switchAddr, kept.get(0).getAddressSpace(), offsets, view,
			block, keptInCode, keptDecodes, step == 2, result.isBounded(),
			result.isBounded() ? result.rule() : null, null));
	}

	/**
	 * grm-c9d.8.3: the {@link LeadingShadow} record for a grm-uzep table, whose slots are the
	 * table's own words (the decompiler's case list is deduplicated by target).
	 */
	private void recordShadowWords(Program program, JumpTable table, JumpTableBound.Result result) {
		JumpTable.LoadTable only = singleMovingByteTable(table);
		if (only == null || only.getNum() % 2 != 0) {
			return;
		}
		List<Long> words = wordsAt(program, only.getAddress(), only.getNum() / 2);
		if (words == null) {
			return;
		}
		long start = only.getAddress().getOffset();
		int slots = JumpTableBound.distinctWordSlots(words, start,
			tableBlock(program, only.getAddress()));
		if (slots < 2) {
			return;
		}
		shadow.add(new LeadingShadow.Table(table.getSwitchAddress(),
			only.getAddress().getAddressSpace(), List.of(),
			List.of(new JumpTableBound.LoadTableEntry(start, 2, slots)), null, List.of(), List.of(),
			false, result.isBounded(), result.rule(), words));
	}

	/** Where a {@link LeadingTrim} came from. Later sources (a recovered index guard, two-ended forms
	 *  of the tail rules) add a constant here and a producer returning a {@link LeadingTrim}; the
	 *  application in {@link #processTable} does not change. */
	private enum TrimSource {
		/** grm-wek2: the leading entries' bytes lie in listing instructions. */
		LISTING_CODE,
		/** grm-c9d.8.2: a {@code CMP #imm} guard in front of the dispatch states the slots it
		 *  reaches ({@link IndexGuardRecovery}); sets the start AND the count, and may extend the
		 *  table past the decompiler's end. */
		INDEX_GUARD
	}

	/** A table with its leading slots trimmed off, whatever decided so (grm-c9d.8.1). {@code start}
	 *  is the new first slot's address, {@code slots} the slot count from it and {@code cases} the
	 *  trimmed case list, one per slot; {@code table} is the decompiler load table this replaces,
	 *  {@code dropped} how many leading slots went. {@code unused} (null when none) marks the slots
	 *  that hold a {@code $0000} placeholder (grm-c9d.8.2): a jump-table override is POSITIONAL (case
	 *  {@code i} is the {@code i}-th destination, whatever its address), so such a slot cannot be
	 *  left out without shifting every later index. It stays in {@code cases} as an alias of the
	 *  nearest real target -- an address already reached, so the override adds no flow, no label
	 *  location and no reference at {@code $0000} -- and {@link #reachedTargets} drops it for the
	 *  reference-based paths (the pin, the stale-case retraction, the known-code list). {@code note}
	 *  is the evidence text for the log (null for the listing trim). */
	private record LeadingTrim(JumpTable.LoadTable table, Address start, int slots,
			List<Address> cases, int dropped, TrimSource source, List<Boolean> unused,
			String note) {

		LeadingTrim(JumpTable.LoadTable table, Address start, int slots, List<Address> cases,
				int dropped, TrimSource source) {
			this(table, start, slots, cases, dropped, source, null, null);
		}

		/** {@code kept} without the aliases standing in for unused slots (position-aligned). */
		List<Address> reachedTargets(List<Address> kept) {
			if (unused == null) {
				return kept;
			}
			List<Address> out = new ArrayList<>();
			for (int i = 0; i < kept.size(); i++) {
				if (i >= unused.size() || !unused.get(i)) {
					out.add(kept.get(i));
				}
			}
			return out;
		}

		int unusedCount() {
			return unused == null ? 0 : (int) unused.stream().filter(b -> b).count();
		}
	}

	/**
	 * grm-c9d.8.2: the table a recovered index guard states ({@link IndexGuardRecovery}), as a
	 * {@link LeadingTrim} that also fixes the count. Declines (null) unless the switch is a single
	 * word or byte-interleaved table indexed through its own register, a guard covers every caller,
	 * and at least two slots pass the hard checks. The guard may start the table later AND end it
	 * later than the decompiler did (owner ruling, grm-c9d.8.2): slots past the decompiler's end
	 * count only while they pass the per-entry checks, and the span is clipped at the first that
	 * does not (logged). A guard that merely confirms the decompiler's table changes nothing.
	 */
	private static LeadingTrim trimByIndexGuard(Program program, Listing listing, Address switchAddr,
			JumpTable table, List<Address> cases) {
		JumpTable.LoadTable found = null;
		for (JumpTable.LoadTable lt : table.getLoadTables()) {
			if (lt.getNum() <= 1) {
				continue;
			}
			if (found != null) {
				return null;
			}
			found = lt;
		}
		if (found == null || (found.getSize() != 2 && found.getSize() != 1) ||
			(found.getSize() == 1 && found.getNum() % 2 != 0) ||
			!sameMemory(found.getAddress().getAddressSpace(), cases.get(0).getAddressSpace())) {
			return null;
		}
		int slots = found.getSize() == 1 ? found.getNum() / 2 : found.getNum();
		Instruction sw = listing.getInstructionAt(switchAddr);
		if (sw == null) {
			return null;
		}
		Address base = found.getAddress();
		IndexGuardRecovery.Span span = IndexGuardRecovery.recover(program, sw, base, 2);
		if (span == null) {
			return null;
		}
		IndexGuardRecovery.GuardTable gt =
			IndexGuardRecovery.readSlots(program, base, span, cases.get(0), switchAddr);
		if (gt == null || gt.targets().size() < 2) {
			return null;
		}
		int n = gt.targets().size();
		if (gt.first() == 0 && n == slots && !span.viaCaller()) {
			return null; // the guard agrees with the decompiler: nothing to change
		}
		// grm-c9d.10: a guard found through a CALLER is applied even when it agrees. The decompile
		// here may span the caller (a synthesized stand-in function), but once the routine is a
		// function of its own, stock switch analysis decompiles it alone, loses the guard and
		// over-reads (Lufia SPC700 21ab: 16 slots here, 128 later). Writing the bound makes it stick.
		// One case per slot. An unused slot aliases the previous real target (the next one when it
		// leads), see LeadingTrim.
		List<Address> aliased = new ArrayList<>(gt.targets());
		List<Boolean> unused = new ArrayList<>(n);
		Address previous = null;
		for (int i = 0; i < n; i++) {
			unused.add(aliased.get(i) == null);
			if (aliased.get(i) == null) {
				aliased.set(i, previous);
			}
			previous = aliased.get(i);
		}
		for (int i = n - 1; i >= 0; i--) {
			if (aliased.get(i) == null) {
				aliased.set(i, aliased.get(i + 1)); // trailing placeholders were dropped, so i+1 exists
			}
		}
		StringBuilder note = new StringBuilder(span.evidence());
		note.append(" (decompiler table: slots 0..").append(slots - 1).append(")");
		if (gt.clippedAt() >= 0) {
			note.append("; guard disagrees: span clipped at slot ").append(gt.clippedAt())
					.append(", ").append(gt.why());
		}
		if (gt.first() + n > slots) {
			note.append("; ").append(gt.first() + n - slots)
					.append(" slot(s) past the decompiler's end");
		}
		return new LeadingTrim(found, base.add(2L * gt.first()), n, aliased, gt.first(),
				TrimSource.INDEX_GUARD, unused, note.toString());
	}

	/**
	 * grm-wek2: the biased (1-based) table. Code indexes it from {@code tbl - k*2} because its index
	 * is never below k, so the decompiler's load table starts k entries early, inside the code
	 * before the real table, and those phantom entries are code bytes read as words. The structural
	 * fact: leading entries whose bytes lie in instructions are not entries. Returns the case list
	 * re-read from the first entry that is not in code, one case per SLOT (the decompiler's list is
	 * deduplicated by target, which the extent rules cannot walk), or null when the table is not a
	 * single interleaved word table, has no leading entry in code, or the decompiler's cases are not
	 * exactly its words (so the reading is not the one this relies on). Declines too when a phantom
	 * target also occurs among the real entries (it would be a real case).
	 */
	private static LeadingTrim trimLeadingCodeEntries(Program program, Listing listing,
			JumpTable table, List<Address> cases) {
		JumpTable.LoadTable found = null;
		for (JumpTable.LoadTable lt : table.getLoadTables()) {
			if (lt.getNum() <= 1) {
				continue;
			}
			if (found != null) {
				return null;
			}
			found = lt;
		}
		if (found == null || found.getSize() != 1 || found.getNum() % 2 != 0 ||
			found.getNum() < 2 * cases.size()) {
			return null;
		}
		Address start = found.getAddress();
		if (!sameMemory(start.getAddressSpace(), cases.get(0).getAddressSpace())) {
			return null;
		}
		int slots = found.getNum() / 2;
		int lead = 0;
		try {
			while (lead < slots && (listing.getInstructionContaining(start.add(2L * lead)) != null ||
				listing.getInstructionContaining(start.add(2L * lead + 1)) != null)) {
				lead++;
			}
		}
		catch (ghidra.program.model.address.AddressOutOfBoundsException e) {
			return null;
		}
		if (lead == 0 || lead > slots - 2) {
			return null;
		}
		List<Long> words = wordsAt(program, start, slots);
		if (words == null) {
			return null;
		}
		for (int bias = 0; bias <= 1; bias++) {
			List<Long> all = new ArrayList<>();
			for (long w : words) {
				all.add((w + bias) & 0xffff);
			}
			List<Long> distinct = new ArrayList<>(new LinkedHashSet<>(all));
			if (!prefixOf(cases, all) && !prefixOf(cases, distinct)) {
				continue; // neither one case per slot nor deduplicated by target
			}
			Set<Long> phantom = new LinkedHashSet<>(all.subList(0, lead));
			List<Long> rest = all.subList(lead, slots);
			for (long t : rest) {
				if (phantom.contains(t)) {
					return null;
				}
			}
			List<Address> slotCases = new ArrayList<>(rest.size());
			for (long t : rest) {
				slotCases.add(cases.get(0).getNewAddress(t));
			}
			return new LeadingTrim(found, start.add(2L * lead), slots - lead, slotCases, lead,
					TrimSource.LISTING_CODE);
		}
		return null;
	}

	/** Whether {@code cases} are the first {@code cases.size()} of {@code offsets}. */
	private static boolean prefixOf(List<Address> cases, List<Long> offsets) {
		if (offsets.size() < cases.size()) {
			return false;
		}
		for (int i = 0; i < cases.size(); i++) {
			if (offsets.get(i).longValue() != cases.get(i).getOffset()) {
				return false;
			}
		}
		return true;
	}

	/**
	 * grm-uzep: bounds a table whose decompiler case list is deduplicated by target (see
	 * {@link JumpTableBound#boundByDistinctWords}). The shape: exactly one moving load table, one
	 * byte wide, of an even length that holds more words than the decompiler has cases. Reads the
	 * table's words from memory. Returns null when it is not that shape.
	 */
	private static JumpTableBound.Result boundDistinctWords(Program program, JumpTable table,
			Address switchAddr, List<Address> realCases) {
		JumpTable.LoadTable found = null;
		for (JumpTable.LoadTable lt : table.getLoadTables()) {
			if (lt.getNum() <= 1) {
				continue;
			}
			if (found != null) {
				return null;
			}
			found = lt;
		}
		if (found == null || found.getSize() != 1 || found.getNum() % 2 != 0 ||
			found.getNum() / 2 <= realCases.size()) {
			return null;
		}
		byte[] bytes = bytesAt(program, found.getAddress(), found.getNum());
		if (bytes.length != found.getNum()) {
			return null;
		}
		List<Long> words = new ArrayList<>(bytes.length / 2);
		for (int i = 0; i < bytes.length; i += 2) {
			words.add((long) ((bytes[i] & 0xff) | (bytes[i + 1] & 0xff) << 8));
		}
		List<Long> caseTargets = new ArrayList<>(realCases.size());
		for (Address a : realCases) {
			caseTargets.add(a.getOffset());
		}
		JumpTableBound.Result r = JumpTableBound.boundByDistinctWords(words,
			found.getAddress().getOffset(), caseTargets, tableBlock(program, found.getAddress()));
		if (!r.isBounded() &&
			sameMemory(switchAddr.getAddressSpace(), found.getAddress().getAddressSpace())) {
			// grm-50l5: the table after its code (megaman e34e / e41c).
			r = JumpTableBound.boundByDistinctWordsInWindow(words, switchAddr.getOffset(),
				found.getAddress().getOffset(), caseTargets);
		}
		return r.isBounded() ? r : null;
	}

	/**
	 * grm-k50b: lays {@code word[n]} over a table whose bound confirmed the decompiler's own case
	 * count, when its words are exactly those cases in order (+0 or RTS-trick +1) and every case
	 * decodes as code. Writes no comment: nothing was bounded, and the array is its own record.
	 */
	private void layConfirmedArray(Program program, Address switchAddr, Address arrayAt,
			List<Address> cases) {
		if (arrayAt == null) {
			return;
		}
		int n = cases.size();
		if (n >= CONFIRMED_ARRAY_MAX) {
			return; // the whole doubled-byte index: the decompiler had no reason to stop sooner
		}
		// The entry after the last case. A bound that keeps every case only says no rule found an
		// end (a table above its targets "keeps" all 128 over-read entries), so the decompiler's
		// own stop must be a guard. Unguarded, its 16-bit recovery stops only at a zero word or
		// unreadable table bytes (JumpBasic::sanityCheck); stopping before a readable, nonzero word
		// is the guard. A word equal to a case may be a case list deduplicated by target (grm-uzep).
		List<Long> words = wordsAt(program, arrayAt, n + 1);
		if (words == null || words.get(n) == 0) {
			return;
		}
		List<Long> offsets = new ArrayList<>(cases.size());
		List<Boolean> decodes = new ArrayList<>(cases.size());
		for (Address a : cases) {
			offsets.add(a.getOffset());
			decodes.add(InlineJumpTableDispatch.decodesAsCode(program, a, true) &&
				!looksLikeWordTable(program, a));
		}
		// grm-0pen's cut, as the shrinking path applies it: one it would make leaves the count in doubt.
		if (JumpTableBound.codePrefix(decodes) < cases.size()) {
			return;
		}
		JumpTableArray.Layout layout = JumpTableArray.matchOrdered(words, offsets);
		if (layout == null || targetInsideArray(arrayAt, layout.count(), cases) ||
			offsets.contains((words.get(n) + layout.bias()) & 0xffff)) {
			return;
		}
		if (JumpTableArrays.isLaid(program, arrayAt, cases)) {
			return;
		}
		unlayArray(program, arrayAt);
		boolean laid = layArray(program, arrayAt, cases);
		AnalyzerLog.info(this, "jump table array at " + switchAddr + ": " +
			(laid ? "laid word[" + layout.count() + "] at " + arrayAt + " (count confirmed)"
					: "declined at " + arrayAt));
	}

	/**
	 * grm-gipk.21: once the bound has landed, clears stock's leftover over-read load-table data past
	 * the kept entries ({@link JumpTableArrays#clearStaleLoadTableData}), then disassembles every
	 * kept target that is still undefined. ff1 B14 {@code a354}: stock's single-byte load units
	 * over {@code a35c..a41f} sat on the kept shop entries {@code a360}/{@code a3b4}, and the pin
	 * skips a target that is not undefined, so the shop code (and its callees {@code a61d},
	 * {@code a8d3}) was never disassembled. The relay also covers a kept target cleared by the
	 * stale-case retraction's forward clear. Kept targets are the bound's real entries, so this
	 * restores real code only.
	 *
	 * <p>What counts as kept table bytes is generous on purpose (over-protecting only leaves data
	 * in place): each load table's first {@code size * kept} bytes, plus {@code kept} entries of
	 * the summed load size from the lowest table (two interleaved byte loads at {@code t}/{@code t+1}
	 * are one word table).
	 */
	private void clearStaleLoadTablesAndRelay(Program program, Function function, JumpTable table,
			AddressSpace targetSpace, List<Address> kept, TaskMonitor monitor) {
		int keptCount = kept.size();
		List<long[]> extents = new ArrayList<>();
		AddressSet keep = new AddressSet();
		AddressSpace space = null;
		long base = Long.MAX_VALUE;
		int entryBytes = 0;
		for (JumpTable.LoadTable lt : table.getLoadTables()) {
			if (!sameMemory(lt.getAddress().getAddressSpace(), targetSpace) || lt.getNum() < 2 ||
				lt.getNum() <= keptCount) {
				continue;
			}
			Address a = lt.getAddress();
			if (space == null) {
				space = a.getAddressSpace();
			}
			else if (!space.equals(a.getAddressSpace())) {
				continue;
			}
			extents.add(new long[] { a.getOffset(), lt.getSize(), lt.getNum() });
			try {
				keep.add(a, a.add((long) lt.getSize() * Math.max(keptCount, 1) - 1));
			}
			catch (AddressOutOfBoundsException e) {
				// keep nothing extra for this table
			}
			base = Math.min(base, a.getOffset());
			entryBytes += lt.getSize();
		}
		if (extents.isEmpty()) {
			return;
		}
		try {
			Address b = space.getAddress(base);
			keep.add(b, b.add((long) entryBytes * Math.max(keptCount, 1) - 1));
		}
		catch (AddressOutOfBoundsException e) {
			// the per-table keeps stand
		}
		clearExtentsAndRelay(this, program, function, space, extents, keep, kept, monitor);
	}

	/**
	 * Clears stock's load units in {@code extents} outside {@code keep}
	 * ({@link JumpTableArrays#clearStaleLoadTableData}), then re-disassembles each kept target left
	 * undefined and each fall-through the units had blocked. Shared by the bound path and the
	 * override-relocation path ({@link #clearOverReadAfterRelocation}).
	 */
	private static void clearExtentsAndRelay(Analyzer analyzer, Program program,
			Function function, AddressSpace space, List<long[]> extents, AddressSet keep,
			List<Address> kept, TaskMonitor monitor) {
		List<Address> seeds = new ArrayList<>();
		int cleared = JumpTableArrays.clearStaleLoadTableData(program, space, extents, keep, seeds);
		if (cleared == 0) {
			return;
		}
		int dead = SeededCodeRetraction.apply(program, seeds, kept, monitor);
		if (dead > 0) {
			AnalyzerLog.info(analyzer, "cleared " + dead + " instruction(s) that only over-read " +
				"pointers at " + space.getAddress(extents.get(0)[0]) + " led to");
		}
		Listing listing = program.getListing();
		AddressSet relay = new AddressSet();
		for (Address k : kept) {
			if (listing.getUndefinedDataAt(k) != null) {
				relay.add(k);
			}
		}
		// A unit can sit mid-case, after the case's entry was already decoded: the code before it
		// lost its fall-through when stock laid the unit (metroid_u c538 JSR -> c53b), and a kept
		// entry that is still code never re-runs disassembly. Resume each such fall-through.
		for (long[] e : extents) {
			Address lo;
			Address hi;
			try {
				lo = space.getAddress(Math.max(0, e[0] - 3));
				hi = space.getAddress(e[0]).add(e[1] * e[2] - 1);
			}
			catch (AddressOutOfBoundsException ex) {
				continue;
			}
			for (Instruction instr : listing.getInstructions(new AddressSet(lo, hi), true)) {
				Address ft = instr.getFallThrough();
				if (ft != null && listing.getUndefinedDataAt(ft) != null) {
					relay.add(ft);
				}
			}
		}
		if (!relay.isEmpty()) {
			new DisassembleCommand(relay, null, true).applyTo(program, monitor);
			// The switch's cases belong to its function, as after the stale-case retraction.
			if (function != null && !function.isDeleted() &&
				!(function instanceof UndefinedFunction)) {
				try {
					CreateFunctionCmd.fixupFunctionBody(program, function, monitor);
				}
				catch (CancelledException e) {
					// leave the body as it is
				}
			}
		}
		AnalyzerLog.info(analyzer, "cleared " + cleared + " byte(s) of stock's over-read " +
			"load-table data; re-disassembled " + relay.getNumAddresses() + " kept target(s)");
	}

	/** grm-deve: whether a target lies inside the array's own bytes -- code over the table (tables
	 *  that overlap their handlers, deadly_towers ddd0), which laying data there would unmake. */
	private static boolean targetInsideArray(Address arrayAt, int count, List<Address> targets) {
		long first = arrayAt.getOffset();
		long last = first + 2L * count - 1;
		for (Address t : targets) {
			if (sameMemory(t.getAddressSpace(), arrayAt.getAddressSpace()) &&
				t.getOffset() >= first && t.getOffset() <= last) {
				return true;
			}
		}
		return false;
	}

	/** grm-d3tu: {@link #targetInsideArray} for a byte array of {@code count} entries. */
	private static boolean targetInsideBytes(Address start, int count, List<Address> targets) {
		long first = start.getOffset();
		long last = first + count - 1;
		for (Address t : targets) {
			if (sameMemory(t.getAddressSpace(), start.getAddressSpace()) &&
				t.getOffset() >= first && t.getOffset() <= last) {
				return true;
			}
		}
		return false;
	}

	/** grm-deve: the one moving load table of a deduplicated-case-list switch, when it is a byte
	 *  table of an even length (the shape {@link #boundDistinctWords} reads); else null. */
	private static JumpTable.LoadTable singleMovingByteTable(JumpTable table) {
		JumpTable.LoadTable found = null;
		for (JumpTable.LoadTable lt : table.getLoadTables()) {
			if (lt.getNum() <= 1) {
				continue;
			}
			if (found != null) {
				return null;
			}
			found = lt;
		}
		return found == null || found.getSize() != 1 || found.getNum() % 2 != 0 ? null : found;
	}

	/** {@code count} little-endian words at {@code a}, or null when memory does not hold them all. */
	private static List<Long> wordsAt(Program program, Address a, int count) {
		byte[] bytes = bytesAt(program, a, 2 * count);
		if (bytes.length != 2 * count) {
			return null;
		}
		List<Long> words = new ArrayList<>(count);
		for (int i = 0; i < bytes.length; i += 2) {
			words.add((long) ((bytes[i] & 0xff) | (bytes[i + 1] & 0xff) << 8));
		}
		return words;
	}

	/**
	 * The jump table as read from the switched-in bank: the address of its first kept slot, the
	 * case targets, and the layout it was read with.
	 */
	private record CrossBank(Address table, List<Address> cases, CrossBankTable.Model model) {

		/** The table's load tables in that layout: one word table, or planar lo and hi bytes. */
		List<JumpTableBound.LoadTableEntry> loadTables() {
			long base = table.getOffset();
			int n = cases.size();
			if (model.stride() == 2 && model.hiOffset() == 1) {
				return List.of(new JumpTableBound.LoadTableEntry(base, 2, n));
			}
			return List.of(new JumpTableBound.LoadTableEntry(base, 1, n),
				new JumpTableBound.LoadTableEntry(base + model.hiOffset(), 1, n));
		}
	}

	/**
	 * grm-pwuh: when the bank state in force at the switch makes the table's load address reach a
	 * DIFFERENT bank than the one the decompiler read it from, re-reads the table from that bank.
	 * {@link BankContext} says which bank; {@link CrossBankTable#fit} recovers the layout the
	 * decompiler used from its own (wrong-bank) bytes; the same layout then decodes the right
	 * bank's. Returns null (leave the decompiler's reading alone) when there is no banked
	 * context, the table resolves to the same memory, or no layout reproduces every decompiler
	 * case.
	 */
	private CrossBank crossBankTable(Program program, Listing listing, Address switchAddr,
			JumpTable table, Address tableAddr, List<Long> targets) {
		Instruction switchInstr = listing.getInstructionAt(switchAddr);
		BankContext ctx = BankContext.forProgram(program);
		if (switchInstr == null || ctx == null) {
			return null;
		}
		Address resolved = ctx.resolve(switchInstr, tableAddr);
		AnalyzerLog.debug(this, "cross-bank probe at " + switchAddr + ": table " + tableAddr +
			" -> " + resolved + ", state " + ctx.stateBefore(switchInstr));
		if (resolved == null) {
			return null;
		}
		long gap = 0;
		List<Long> starts = new ArrayList<>();
		for (JumpTable.LoadTable lt : table.getLoadTables()) {
			if (lt.getNum() > 1 &&
				sameMemory(lt.getAddress().getAddressSpace(), tableAddr.getAddressSpace())) {
				starts.add(lt.getAddress().getOffset());
			}
		}
		java.util.Collections.sort(starts);
		if (starts.size() >= 2) {
			gap = starts.get(1) - starts.get(0);
		}
		var memory = program.getMemory();
		AddressSpace readSpace = tableAddr.getAddressSpace();
		AddressSpace newSpace = resolved.getAddressSpace();
		CrossBankTable.Model model = CrossBankTable.fit(tableAddr.getOffset(),
			(int) Math.min(gap, 0xffff), targets, bytesIn(memory, readSpace));
		if (model == null) {
			AnalyzerLog.info(this, "cross-bank jump table at " + switchAddr + " (reads " +
				newSpace.getName() + ", decompiler read " + readSpace.getName() +
				") fits no known layout; left as the decompiler read it");
			return null;
		}
		// grm-q4ga: the switched-in bank's copy of the routine may read its own table at another
		// address (deadly_towers' per-bank trampolines). Its bytes are what run after the switch,
		// so read the table where the copy points.
		long readBase = tableAddr.getOffset();
		Long shift = ctx.switchedInCopyTableShift(switchInstr, newSpace, readBase,
			readBase + (long) model.stride() * targets.size());
		if (shift != null && shift != 0) {
			readBase += shift;
			resolved = newSpace.getAddress(readBase);
		}
		List<Long> entries = model.read(readBase, targets.size(), bytesIn(memory, newSpace));
		if (entries.size() < 2) {
			return null;
		}
		// Valid prefix (see CrossBankTable.validPrefix): inside the switched window and in
		// initialized, non-volatile memory of the resolved space.
		MemoryBlock window = memory.getBlock(resolved);
		java.util.function.LongPredicate inWindow = off -> window != null &&
			off >= window.getStart().getOffset() && off <= window.getEnd().getOffset();
		// grm-phnx: slot 0 may be a real target OUTSIDE the switched window (cv3 e137's $E13A, the
		// dispatcher's own fixed-bank exit). It is admitted only where the bank state at the switch
		// reaches an instruction already in the listing, which a junk word essentially never hits.
		Address head = outsideWindowInstruction(program, ctx, switchInstr,
			entries.isEmpty() ? -1 : entries.get(0), inWindow);
		CrossBankTable.Prefix prefix = CrossBankTable.validPrefix(entries, off -> {
			if (!inWindow.test(off)) {
				return false;
			}
			MemoryBlock b = memory.getBlock(newSpace.getAddress(off));
			return b != null && b.isInitialized() && !b.isVolatile();
		}, off -> head != null);
		if (prefix.count() == 0) {
			AnalyzerLog.info(this, "cross-bank jump table at " + switchAddr + ": " + newSpace.getName() +
				" holds no valid entries at " + resolved + "; left as the decompiler read it");
			return null;
		}
		// Corroboration: the switched-in bank's own copy of the routine must read an
		// overlapping table, or this is not a table in that bank at all.
		long stride = model.stride();
		long lo = readBase;
		long hi = lo + stride * (prefix.skip() + prefix.count());
		// Counterpart of the one-leading-junk-slot allowance above: the switched-in bank's copy
		// may sit exactly ONE stride below our base (its table starts a slot earlier, with the
		// junk slot first), so the corroboration window starts one stride below it.
		if (!ctx.switchedInCopyReadsTableIn(switchInstr, newSpace, lo - stride, hi)) {
			AnalyzerLog.info(this, "cross-bank jump table at " + switchAddr + ": " +
				newSpace.getName() + "'s copy of the routine does not read a table overlapping " +
				Long.toHexString(lo) + ".." + Long.toHexString(hi) + "; left as the decompiler read it");
			return null;
		}
		AnalyzerLog.info(this, "cross-bank jump table at " + switchAddr + ": " + tableAddr + " (" +
			targets.size() + " cases) refit as " + model + " from " + resolved + ", corroborated, kept " +
			prefix.count() + (prefix.skip() > 0 ? " (after 1 junk slot)" : ""));
		List<Address> cases = new ArrayList<>(prefix.count());
		for (long e : entries.subList(prefix.skip(), prefix.skip() + prefix.count())) {
			cases.add(inWindow.test(e) || head == null ? newSpace.getAddress(e) : head);
		}
		// The table starts at its first KEPT slot: a skipped junk slot is not part of it.
		return new CrossBank(resolved.add(stride * prefix.skip()), cases, model);
	}

	/**
	 * grm-phnx: where table entry {@code off} lands when it lies outside the switched window: the
	 * address the bank state before {@code switchInstr} resolves it to, if an instruction already
	 * starts there; otherwise null. A negative {@code off} means "no entry".
	 */
	private static Address outsideWindowInstruction(Program program, BankContext ctx,
			Instruction switchInstr, long off, java.util.function.LongPredicate inWindow) {
		if (off < 0 || inWindow.test(off)) {
			return null;
		}
		Address base;
		try {
			base = program.getAddressFactory().getDefaultAddressSpace().getAddress(off);
		}
		catch (ghidra.program.model.address.AddressOutOfBoundsException e) {
			return null;
		}
		// The window the dispatch itself runs from holds the dispatch's own bank, whatever the
		// tracked state says (cv3 e137 runs from WE000 and $E13A is in that window).
		MemoryBlock own = program.getMemory().getBlock(switchInstr.getAddress());
		Address at = own != null && off >= own.getStart().getOffset() &&
			off <= own.getEnd().getOffset() ? own.getStart().getAddressSpace().getAddress(off)
					: ctx.resolveUnder(ctx.stateBefore(switchInstr), base);
		if (at == null) {
			// Null is either "no tracked window" or "occupant undetermined". Only the first makes
			// the base address the answer: take it only where no bank overlay covers the offset.
			for (MemoryBlock ob : program.getMemory().getBlocks()) {
				if (ob.isOverlay() && off >= ob.getStart().getOffset() &&
					off <= ob.getEnd().getOffset()) {
					return null;
				}
			}
			at = base;
		}
		MemoryBlock b = program.getMemory().getBlock(at);
		if (b == null || !b.isInitialized() || b.isVolatile()) {
			return null;
		}
		return program.getListing().getInstructionAt(at) != null ? at : null;
	}

	private static CrossBankTable.Bytes bytesIn(ghidra.program.model.mem.Memory memory,
			AddressSpace space) {
		return offset -> {
			try {
				return memory.getByte(space.getAddress(offset)) & 0xff;
			}
			catch (ghidra.program.model.mem.MemoryAccessException |
					ghidra.program.model.address.AddressOutOfBoundsException e) {
				return -1;
			}
		};
	}

	/**
	 * Proves a grm-d59c planar split reading against the table's own bytes: every kept target
	 * {@code i} must be {@code byte(lo+i) | byte(lo+gap+i) << 8}. {@link JumpTableBound} infers the
	 * gap from the merged load-table extent alone, and other non-dividing single-byte extents
	 * could land in the same band; the decompiler built each target from exactly these two bytes
	 * when the layout really is planar, so agreement on every kept entry is what licenses the cut.
	 */
	private static boolean planarBytesMatch(Program program, Address lo, int gap,
			List<Long> keptTargets) {
		if (lo == null) {
			return false;
		}
		try {
			for (int i = 0; i < keptTargets.size(); i++) {
				int low = program.getMemory().getByte(lo.add(i)) & 0xff;
				int high = program.getMemory().getByte(lo.add(gap + i)) & 0xff;
				if ((low | high << 8) != (keptTargets.get(i) & 0xffff)) {
					return false;
				}
			}
			return true;
		}
		catch (ghidra.program.model.mem.MemoryAccessException |
				ghidra.program.model.address.AddressOutOfBoundsException e) {
			return false;
		}
	}

	/**
	 * grm-tyi3: {@link JumpTableBound#looksLikeWordTable} for the bytes at {@code a}. A word counts
	 * as a pointer when it lands in an initialized, non-volatile block of {@code a}'s own space (its
	 * overlay bank window) or of the default space (the fixed bank), the two places a banked
	 * target can run from.
	 */
	private static boolean looksLikeWordTable(Program program, Address a) {
		byte[] bytes = bytesAt(program, a, 2 * JumpTableBound.WORD_TABLE_RUN + 1);
		var memory = program.getMemory();
		AddressSpace own = a.getAddressSpace();
		AddressSpace fixed = program.getAddressFactory().getDefaultAddressSpace();
		return JumpTableBound.looksLikeWordTable(bytes, w -> mappedIn(memory, own, w) ||
			(!own.equals(fixed) && mappedIn(memory, fixed, w)));
	}

	private static boolean mappedIn(ghidra.program.model.mem.Memory memory, AddressSpace space,
			int offset) {
		try {
			MemoryBlock b = memory.getBlock(space.getAddress(offset));
			return b != null && b.isInitialized() && !b.isVolatile();
		}
		catch (ghidra.program.model.address.AddressOutOfBoundsException e) {
			return false;
		}
	}

	/** Up to {@code n} bytes at {@code a}: fewer where memory ends or is not initialized. */
	private static byte[] bytesAt(Program program, Address a, int n) {
		byte[] buf = new byte[n];
		try {
			int got = program.getMemory().getBytes(a, buf);
			return got == n ? buf : java.util.Arrays.copyOf(buf, Math.max(got, 0));
		}
		catch (ghidra.program.model.mem.MemoryAccessException e) {
			return new byte[0];
		}
	}

	/** Pins {@code switchAddr}'s table to exactly {@code keptTargets} by writing computed
	 *  references directly on the switch instruction, mirroring {@code
	 *  DecompilerSwitchAnalysisCmd.disassembleTable} step for step: clears any stale references
	 *  first (unless the flow is a call), adds one {@code SourceType.ANALYSIS} mnemonic
	 *  reference per kept target, flows the switch site's context register (if any) onto each
	 *  target the way the stock command's {@code setSwitchTargetContext} does, and disassembles
	 *  whichever kept targets are still undefined in one batch. This is the fallback for when
	 *  there is no real {@link Function} to anchor a {@link JumpTable} override's namespace to
	 *  (see the class javadoc); stock's own {@code FindFunctionCallback} bails out of any
	 *  location that already carries a computed reference, so adding these here is what stops it
	 *  from ever revisiting the site and over-reading it. If the switch instruction is not in
	 *  the listing yet (the decompiler followed flow there first, grm-aemp), disassembles it;
	 *  returns false only if that still leaves no instruction. */
	private boolean pinByReferences(Program program, Listing listing, Address switchAddr,
			List<Address> keptTargets, TaskMonitor monitor) throws CancelledException {
		Instruction instr = listing.getInstructionAt(switchAddr);
		if (instr == null) {
			// grm-aemp: the decompiler reached the switch by following flow the listing has not
			// disassembled yet. Lay the switch down now -- it is real flow from a real function --
			// so the pin lands before stock switch analysis can over-read the table.
			new DisassembleCommand(switchAddr, null, true).applyTo(program);
			instr = listing.getInstructionAt(switchAddr);
			if (instr == null) {
				return false;
			}
		}
		FlowType flowType = instr.getFlowType();
		List<Address> stale = List.of();
		if (flowType.isCall()) {
			flowType = RefType.COMPUTED_JUMP; // matches DecompilerSwitchAnalysisCmd verbatim
		}
		else {
			// grm-vrkk.11: a pin can land after stock switch analysis over-read the switch; the
			// references it drops here are that over-read, retracted below once the pin is in.
			stale = staleCaseTargets(program, switchAddr, keptTargets, false);
			program.getReferenceManager().removeAllReferencesFrom(instr.getMinAddress());
		}

		ProgramContext programContext = program.getProgramContext();
		Register baseContextRegister = programContext.getBaseContextRegister();
		RegisterValue switchContext = null;
		if (baseContextRegister != null) {
			switchContext = programContext.getRegisterValue(baseContextRegister, switchAddr);
			switchContext = programContext.getFlowValue(switchContext);
		}

		AddressSet disSetList = new AddressSet();
		for (Address caseStart : keptTargets) {
			monitor.checkCancelled();
			instr.addMnemonicReference(caseStart, flowType, SourceType.ANALYSIS);
			if (listing.getUndefinedDataAt(caseStart) == null) {
				continue; // already code or defined data there -- nothing to disassemble
			}
			if (disSetList.contains(caseStart)) {
				continue;
			}
			try {
				setSwitchTargetContext(program, programContext, caseStart, switchContext);
			}
			catch (ContextChangeException e) {
				continue; // two threads racing the same function; skip, matches stock
			}
			disSetList.add(caseStart);
		}
		if (!disSetList.isEmpty()) {
			DisassembleCommand cmd = new DisassembleCommand(disSetList, null, true);
			cmd.applyTo(program);
		}
		if (!stale.isEmpty()) {
			int cleared = retractCaseTargets(program, switchAddr, stale, keptTargets, monitor);
			Function owner = program.getFunctionManager().getFunctionContaining(switchAddr);
			if (owner != null) {
				CreateFunctionCmd.fixupFunctionBody(program, owner, monitor);
			}
			AnalyzerLog.info(this, "pin retracted " + stale.size() + " over-read case(s) at " +
				switchAddr + "; cleared flow from " + cleared + " of them");
		}
		adoptCases(program, switchAddr, keptTargets, monitor);
		return true;
	}

	/**
	 * Recomputes the body of the function that holds a pinned switch when a case is in no function
	 * (grm-jq6i). Stock switch analysis does this after it adds the references, but it skips a
	 * switch that has them already. Lufia's sound driver had a second switch in such a case, 1ba8,
	 * which then belonged to no function and got no override.
	 */
	private static void adoptCases(Program program, Address switchAddr, List<Address> cases,
			TaskMonitor monitor) throws CancelledException {
		Function owner = program.getFunctionManager().getFunctionContaining(switchAddr);
		if (owner == null || owner.isThunk()) {
			return;
		}
		for (Address c : cases) {
			if (c.getAddressSpace().equals(switchAddr.getAddressSpace()) &&
				program.getListing().getInstructionAt(c) != null &&
				program.getFunctionManager().getFunctionContaining(c) == null) {
				CreateFunctionCmd.fixupFunctionBody(program, owner, monitor);
				return;
			}
		}
	}

	/**
	 * Undoes stock switch analysis's over-read at a switch this analyzer just bounded by override
	 * (grm-jt7s). Most overrides land late, after stock {@code DecompilerSwitchAnalyzer} already laid
	 * one reference and one {@code switchD_<addr>::caseD_<n>} label per case it read, and
	 * disassembled every target (see the {@code jumptablebound-late-override-load-bearing} memory).
	 * The decompiler then honours the override, but the listing keeps the over-read: megaman2's
	 * {@code 92e4} was bounded 255 -> 15 and still carried 224 targets, one of them {@code da2b},
	 * an {@code ORA ($00,X)} decoded over data that falls into a {@code BRK}, all inside
	 * {@code FUN_925b}'s body.
	 *
	 * <p>For each {@code ANALYSIS} computed-jump reference whose target is not a kept case, this
	 * removes the reference and stock's {@code ANALYSIS} case label there, and then clears the code
	 * from that target when nothing else reaches it -- the guard and the command
	 * {@link DecidedBranchAnalyzer} uses for a dead fall-through. A kept case is matched by offset
	 * alone, so a reference that was retargeted into an overlay copy of a kept target stays. Only
	 * ever called after {@link JumpTable#writeOverride} succeeded -- including when
	 * {@link #relocateStaleOverride} rewrites a stranded override onto the function that now owns
	 * the switch (grm-91jc: stock had over-read dragonpower 87d0 to 112 targets while its 54-entry
	 * override sat under FUN_82ac, the function that lost the switch to FUN_87a7); the pin path
	 * retracts the references it replaces the same way ({@link #pinByReferences}, grm-vrkk.11).
	 */
	private static int retractStaleCases(Analyzer analyzer, Program program, Function function,
			Address switchAddr, List<Address> keptTargets, JumpTable override, TaskMonitor monitor)
			throws CancelledException {
		List<Address> stale = staleCaseTargets(program, switchAddr, keptTargets, true);
		if (stale.isEmpty()) {
			return 0;
		}
		Address entry = function.getEntryPoint();
		int cleared = retractCaseTargets(program, switchAddr, stale, keptTargets, monitor);
		if (function.isDeleted()) {
			function = restoreOwner(analyzer, program, entry, switchAddr, override, monitor);
		}
		if (function != null && !function.isDeleted()) {
			CreateFunctionCmd.fixupFunctionBody(program, function, monitor);
		}
		AnalyzerLog.info(analyzer, "retracted " + stale.size() + " over-read case(s) at " + switchAddr +
			"; cleared flow from " + cleared + " of them");
		return stale.size();
	}

	/**
	 * Re-creates the function owning a switch when the retraction's own flow clear deleted it, and
	 * re-writes the override that went with its namespace; returns the new function, or null.
	 * {@link ClearFlowAndRepairCmd}'s function repair removes any function overlapping a
	 * subroutine block that does not start at the function's entry, which a clear splitting the
	 * owner's over-read body can cause, and then never re-creates it (grm-949h.11, decompiler
	 * candidate 20b: dragonpower {@code FUN_87a7}, called from {@code 85e3}, lost with its
	 * {@code 87d0} override once the bad-data walk no longer happened to reach two of the stale
	 * targets). Only when the entry instruction survives and no other function took it.
	 */
	private static Function restoreOwner(Analyzer analyzer, Program program, Address entry,
			Address switchAddr, JumpTable override, TaskMonitor monitor) {
		if (program.getListing().getInstructionAt(entry) == null ||
			program.getFunctionManager().getFunctionAt(entry) != null) {
			return null;
		}
		FunctionCreator.create(program, entry, monitor);
		Function restored = program.getFunctionManager().getFunctionAt(entry);
		if (restored == null) {
			return null;
		}
		String note = "";
		if (override != null) {
			try {
				override.writeOverride(restored);
			}
			catch (InvalidInputException e) {
				note = "; could not re-write its override: " + e.getMessage();
			}
		}
		AnalyzerLog.info(analyzer, "restored function " + entry + " (owner of " + switchAddr +
			") after the over-read retraction's flow clear removed it" + note);
		return restored;
	}

	/** The targets of {@code switchAddr}'s {@code ANALYSIS} computed-jump references that are not
	 *  kept cases (matched by offset alone, see {@link #retractStaleCases}); deletes those
	 *  references when {@code delete} is set. */
	private static List<Address> staleCaseTargets(Program program, Address switchAddr,
			List<Address> keptTargets, boolean delete) {
		Set<Long> keptOffsets = new LinkedHashSet<>();
		for (Address a : keptTargets) {
			keptOffsets.add(a.getOffset());
		}
		List<Address> stale = new ArrayList<>();
		for (Reference ref : program.getReferenceManager().getReferencesFrom(switchAddr)) {
			if (RefType.COMPUTED_JUMP.equals(ref.getReferenceType()) &&
				ref.getSource() == SourceType.ANALYSIS &&
				!keptOffsets.contains(ref.getToAddress().getOffset())) {
				stale.add(ref.getToAddress());
				if (delete) {
					program.getReferenceManager().delete(ref);
				}
			}
		}
		return stale;
	}

	/**
	 * Removes stock's {@code switchD_<switchAddr>} {@code ANALYSIS} case labels at each of
	 * {@code stale} (targets the switch no longer references) and clears the code from each one
	 * nothing else reaches; returns how many it cleared from. Reached means {@link
	 * DecidedBranchAnalyzer#deadCodeStart}'s rule -- a flow reference, a pointer, an entry point, a
	 * function or a named label -- or an instruction falling through into the target that stays
	 * (grm-vrkk.11: an over-read entry can land mid-run in real code, which no reference marks).
	 * A fall-through from code this same retraction clears does not count: a target whose
	 * fall-from chain leads back to another cleared target is cleared too. Code reached only
	 * through an over-read is accidental reach (owner ruling on grm-vrkk.11).
	 */
	static int retractCaseTargets(Program program, Address switchAddr, List<Address> stale,
			List<Address> keptTargets, TaskMonitor monitor) throws CancelledException {
		SymbolTable symtab = program.getSymbolTable();
		String switchNamespace = "switchD_" + switchAddr;
		Listing listing = program.getListing();
		AddressSet clearStarts = new AddressSet();
		List<Address> fallenInto = new ArrayList<>();
		for (Address target : stale) {
			monitor.checkCancelled();
			for (Symbol symbol : symtab.getSymbols(target)) {
				if (symbol.getSource() == SourceType.ANALYSIS &&
					symbol.getParentNamespace().getName().equals(switchNamespace)) {
					symbol.delete();
				}
			}
			Instruction instr = listing.getInstructionAt(target);
			if (instr == null || !DecidedBranchAnalyzer.deadCodeStart(program, target)) {
				if (BadFlowDiagnostic.ENABLED) {
					Msg.info(BadFlowDiagnostic.class, "RETRACTSKIP " + program.getName() + " " +
						switchAddr + " " + target + " " + (instr == null ? "no-instr" : "reached"));
				}
				continue;
			}
			if (instr.getFallFrom() == null) {
				clearStarts.add(target);
			}
			else {
				fallenInto.add(target);
			}
		}
		for (Address target : fallenInto) {
			if (fallsFromCleared(listing, target, clearStarts)) {
				clearStarts.add(target);
			}
			else if (BadFlowDiagnostic.ENABLED) {
				Msg.info(BadFlowDiagnostic.class, "RETRACTSKIP " + program.getName() + " " +
					switchAddr + " " + target + " fallen-into-kept from " +
					listing.getInstructionAt(target).getFallFrom());
			}
		}
		if (clearStarts.isEmpty()) {
			return 0;
		}
		// Not clearing data: a defined table among the stale targets is someone's claim. The kept
		// cases are protected, and any the clear still took are re-laid below (grm-gipk.26): when
		// stock switch analysis over-reads AND clears the table in one pass, the kept cases have
		// lost their references by the time this runs, so flow from a stale target into them
		// (metroid_u c51c: 11 of 50 stale targets cleared) wiped real case code that nothing then
		// re-disassembled.
		AddressSet kept = new AddressSet();
		for (Address a : keptTargets) {
			kept.add(a);
		}
		if (BadFlowDiagnostic.ENABLED) {
			Msg.info(BadFlowDiagnostic.class, "RETRACTCLEAR " + program.getName() + " " +
				switchAddr + " starts=" + clearStarts);
		}
		Map<Address, Address> orphans = overriddenFallThroughs(program, clearStarts, monitor);
		new ClearFlowAndRepairCmd(clearStarts, kept, false, false, true).applyTo(program, monitor);
		AddressSet orphanStarts = new AddressSet();
		for (Map.Entry<Address, Address> e : orphans.entrySet()) {
			if (listing.getInstructionAt(e.getKey()) == null &&
				listing.getInstructionAt(e.getValue()) != null &&
				!kept.contains(e.getValue()) &&
				DecidedBranchAnalyzer.deadCodeStart(program, e.getValue())) {
				orphanStarts.add(e.getValue());
			}
		}
		if (!orphanStarts.isEmpty()) {
			if (BadFlowDiagnostic.ENABLED) {
				Msg.info(BadFlowDiagnostic.class, "RETRACTORPHAN " + program.getName() + " " +
					switchAddr + " starts=" + orphanStarts);
			}
			new ClearFlowAndRepairCmd(orphanStarts, kept, false, false, true).applyTo(program,
				monitor);
		}
		relayKeptCases(program, switchAddr, keptTargets);
		return (int) clearStarts.getNumAddresses();
	}

	/**
	 * Branch -> dead-successor pairs in the memory blocks of {@code clearStarts}: an instruction
	 * whose fall-through was overridden to none ({@link BranchAlwaysPairAnalyzer}, {@link
	 * DecidedBranchAnalyzer}) and the instruction still sitting at its default fall-through, entered
	 * by no other fall-through. The override hides that edge from {@link ClearFlowAndRepairCmd}, so
	 * when a retraction clears the branch, the successor -- reachable only by falling out of the
	 * branch -- would survive as an orphan (grm-vrkk.12: contra {@code 8e4f BVS / 8e51 BVC / 8e53
	 * RTI}, left behind when the {@code 849f} pin cleared {@code 8e11..8e51}). Collected before the
	 * clear, since the cleared branch can no longer be asked for its length afterwards.
	 */
	private static Map<Address, Address> overriddenFallThroughs(Program program,
			AddressSet clearStarts, TaskMonitor monitor) throws CancelledException {
		Map<Address, Address> pairs = new HashMap<>();
		Listing listing = program.getListing();
		Set<MemoryBlock> blocks = new HashSet<>();
		for (Address a : clearStarts.getAddresses(true)) {
			MemoryBlock block = program.getMemory().getBlock(a);
			if (block == null || !blocks.add(block)) {
				continue;
			}
			for (Instruction instr : listing.getInstructions(
				new AddressSet(block.getStart(), block.getEnd()), true)) {
				monitor.checkCancelled();
				if (!instr.isFallThroughOverridden() || instr.getFallThrough() != null) {
					continue;
				}
				Address dead = instr.getDefaultFallThrough();
				Instruction next = dead == null ? null : listing.getInstructionAt(dead);
				if (next != null && next.getFallFrom() == null) {
					pairs.put(instr.getMinAddress(), dead);
				}
			}
		}
		return pairs;
	}

	/** Disassembles each of {@code keptTargets} left undefined (a retraction's flow clear took it),
	 *  flowing the switch's context onto it the way {@link #pinByReferences} does. */
	private static void relayKeptCases(Program program, Address switchAddr,
			List<Address> keptTargets) {
		Listing listing = program.getListing();
		ProgramContext programContext = program.getProgramContext();
		Register baseContextRegister = programContext.getBaseContextRegister();
		RegisterValue switchContext = null;
		if (baseContextRegister != null) {
			switchContext = programContext.getFlowValue(
				programContext.getRegisterValue(baseContextRegister, switchAddr));
		}
		AddressSet relay = new AddressSet();
		for (Address target : keptTargets) {
			if (listing.getUndefinedDataAt(target) == null) {
				continue;
			}
			try {
				setSwitchTargetContext(program, programContext, target, switchContext);
			}
			catch (ContextChangeException e) {
				continue;
			}
			relay.add(target);
		}
		if (!relay.isEmpty()) {
			new DisassembleCommand(relay, null, true).applyTo(program);
		}
	}

	/** Bound on {@link #fallsFromCleared}'s walk back. */
	private static final int FLOW_WALK_LIMIT = 4096;

	/** Whether {@code target}'s chain of fall-from instructions, walked back, reaches one of
	 *  {@code clearStarts} -- i.e. it is entered only by falling out of code being cleared. */
	private static boolean fallsFromCleared(Listing listing, Address target, AddressSet clearStarts) {
		Instruction instr = listing.getInstructionAt(target);
		for (int i = 0; instr != null && i < FLOW_WALK_LIMIT; i++) {
			Address from = instr.getFallFrom();
			if (from == null) {
				return false;
			}
			if (clearStarts.contains(from)) {
				return true;
			}
			instr = listing.getInstructionAt(from);
		}
		return false;
	}

	/** Verbatim port of {@code DecompilerSwitchAnalysisCmd.setSwitchTargetContext}: flows the
	 *  switch site's context register value onto a kept target, combined with whatever non-default
	 *  context the target already has. */
	private static void setSwitchTargetContext(Program program, ProgramContext programContext,
			Address targetStart, RegisterValue switchContext) throws ContextChangeException {
		if (switchContext == null) {
			return;
		}
		RegisterValue curContext =
			programContext.getNonDefaultValue(switchContext.getRegister(), targetStart);
		if (curContext != null) {
			switchContext = curContext.combineValues(switchContext);
		}
		if (switchContext == null || !switchContext.hasAnyValue()) {
			return;
		}
		program.getProgramContext().setRegisterValue(targetStart, targetStart, switchContext);
	}

	/**
	 * Moves an override for {@code switchAddr} written under a DIFFERENT function onto
	 * {@code function}, and deletes the stale one. Returns true iff it moved one.
	 * <p>
	 * The override lives in {@code override/jmp_<addr>} under whichever function contained the
	 * switch when it was written, and the decompiler only reads it from the function that
	 * contains the switch now. Newly reachable code changes that: a switch written under a
	 * caller's body becomes part of its own function once the {@code JSR} target is made a
	 * function (dragonpower 8655: first under the body reached from 85a7, then FUN_8645). Before
	 * this, {@link #alreadyOverridden} looked only under the current function, so the switch was
	 * bounded a second time and the first label set was left behind as a dead, non-primary copy
	 * -- present or not depending on which ran first, which made the row flip between 207 and
	 * 259 symbols (grm-v60.1). Moving (rather than skipping, or re-deriving) keeps the result
	 * independent of that order, and carries a human's GUI override along instead of dropping it.
	 * Ghidra function bodies cannot overlap, so the stale function no longer contains the switch;
	 * an override under a function that still does is left alone (not ours to move).
	 * <p>
	 * Called from two places. Here, when this analyzer revisits the switch, but a revisit is not
	 * guaranteed. And from {@link JumpTableOverrideRelocatorAnalyzer} whenever a function is created,
	 * which is the event that strands an override, so the result does not depend on order.
	 */
	static boolean relocateStaleOverride(Analyzer analyzer, Program program, Function function,
			Address switchAddr, TaskMonitor monitor, MessageLog log) throws CancelledException {
		// grm-q83o: on 65816 an override under another function whose body lacks the switch is
		// usually not stranded but a deliberate copy (W65816JumpTableAnalyzer#shareOverrides,
		// grm-hf5h.16), for a function whose flow runs into the switch. When this function holds
		// its own, there is nothing to move: "moving" the copy deleted it, analysisEnded wrote it
		// back, and the GUI's re-analysis of the body change never settled (w_ff3 c25ade).
		if (W65816WidthEffects.applies(program) &&
			alreadyOverridden(program, function, switchAddr)) {
			return false;
		}
		SymbolTable symtab = program.getSymbolTable();
		String jmpName = "jmp_" + switchAddr.toString();
		for (Symbol sym : symtab.getSymbols(switchAddr)) {
			if (!"switch".equals(sym.getName())) {
				continue;
			}
			Namespace jmpSpace = sym.getParentNamespace();
			Namespace overrideSpace = jmpSpace == null ? null : jmpSpace.getParentNamespace();
			if (overrideSpace == null || !jmpName.equals(jmpSpace.getName()) ||
				!"override".equals(overrideSpace.getName()) ||
				!(overrideSpace.getParentNamespace() instanceof Function other) ||
				other.equals(function) || other.getBody().contains(switchAddr)) {
				continue;
			}
			// The destinations are the namespace's case* labels. (JumpTable.readOverride keeps
			// them in a private override field -- its getCases() is null for a read-back table.)
			ArrayList<Address> dests = new ArrayList<>();
			for (Symbol s : symtab.getSymbols(jmpSpace)) {
				if (s.getName().startsWith("case")) {
					dests.add(s.getAddress());
				}
			}
			if (dests.isEmpty()) {
				continue;
			}
			JumpTable moved = new JumpTable(switchAddr, dests, true, EquateSymbol.FORMAT_DEFAULT);
			try {
				moved.writeOverride(function);
				HighFunction.clearNamespace(symtab, jmpSpace);
				symtab.getNamespaceSymbol(jmpName, overrideSpace).delete();
			}
			catch (InvalidInputException | RuntimeException e) {
				AnalyzerLog.warn(analyzer, log, "could not move jump table override at " + switchAddr +
					" from " + other.getName() + ": " + e.getMessage());
				return false;
			}
			// grm-91jc: while the override sat under the wrong function, stock switch analysis
			// may already have decompiled the new owner without it and laid its over-read.
			Address entry = function.getEntryPoint();
			int stale =
				retractStaleCases(analyzer, program, function, switchAddr, dests, moved, monitor);
			Function owner = program.getFunctionManager().getFunctionAt(entry);
			if (stale > 0 && owner != null) {
				clearOverReadAfterRelocation(analyzer, program, owner, switchAddr, dests, stale,
					monitor);
			}
			return true;
		}
		return false;
	}

	/**
	 * grm-gipk.26: after {@link #relocateStaleOverride} moved an override and retracted
	 * {@code stale} over-read cases, clears the load-unit data stock laid for that over-read and
	 * re-lays the kept cases ({@link #clearStaleLoadTablesAndRelay}). The relocation exists because
	 * stock decompiled the new owner WITHOUT the override, so it over-read the table AND laid one
	 * unit per entry it read -- across code, when the cases sit after the table. metroid_u c51c:
	 * bounded to 9 under FUN_c4de, then FUN_c510 was created, stock read 59 entries, and the byte
	 * units over c531..c595 left its area-init cases undecodable.
	 *
	 * <p>The table's geometry comes from this analyzer's own EOL comment at the switch ("table at
	 * T bounded N -> K entries (..., laid word[K])"), not from the listing or a decompile: with
	 * the override in place the decompiler recovers no load tables, and stock's pass has usually
	 * just cleared the word array too (it is re-laid later, {@link StockClobberRelay}). The extent
	 * is {@code max(N, K + stale)} word entries from T: N is the decompiler's own read at bound
	 * time, and stale targets are distinct addresses, so K + stale can only fall short. Only
	 * stock-shaped units are cleared ({@link JumpTableArrays#clearStaleLoadTableData}). A table
	 * laid as planar lo/hi arrays, or not laid, is left alone.
	 */
	private static void clearOverReadAfterRelocation(Analyzer analyzer, Program program,
			Function function, Address switchAddr, List<Address> kept, int stale,
			TaskMonitor monitor) {
		long[] geometry =
			wordTableBound(program.getListing().getComment(CommentType.EOL, switchAddr));
		if (geometry == null) {
			AnalyzerLog.info(analyzer, "relocated " + switchAddr +
				": no word-table bound comment; stale load-table data left");
			return;
		}
		long tableStart = geometry[0];
		long readCount = geometry[1];
		long keptCount = geometry[2];
		Address start;
		Address keepEnd;
		try {
			start = switchAddr.getAddressSpace().getAddress(tableStart);
			keepEnd = start.add(2 * keptCount - 1);
		}
		catch (ghidra.program.model.address.AddressOutOfBoundsException e) {
			return;
		}
		long entries = Math.max(readCount, keptCount + stale);
		List<long[]> extents = new ArrayList<>();
		// stock lays units of the LOAD size: a byte per byte load (6502 lo/hi), or a word
		extents.add(new long[] { tableStart, 1, 2 * entries });
		extents.add(new long[] { tableStart, 2, entries });
		clearExtentsAndRelay(analyzer, program, function, start.getAddressSpace(), extents,
			new AddressSet(start, keepEnd), kept, monitor);
	}

	/**
	 * From this analyzer's EOL bound comment, {table start offset, cases read, cases kept} of the
	 * LAST bound recorded (a switch is bounded once per pass), or null when there is none or that
	 * bound did not lay a word array.
	 */
	static long[] wordTableBound(String eol) {
		if (eol == null) {
			return null;
		}
		java.util.regex.Matcher m = BOUND_COMMENT.matcher(eol);
		long[] last = null;
		while (m.find()) {
			last = m.group(4).contains("laid word[")
					? new long[] { Long.parseLong(m.group(1), 16), Long.parseLong(m.group(2)),
						Long.parseLong(m.group(3)) }
					: null;
		}
		return last;
	}

	/** This analyzer's bound comment: table start, cases read, cases kept, the "why" text. */
	private static final java.util.regex.Pattern BOUND_COMMENT = java.util.regex.Pattern.compile(
		"\\[JumpTableBound\\] table at ([0-9a-f]+) bounded (\\d+)(?: \\(\\d+ after [^)]*\\))? -> " +
			"(\\d+) entries \\((.*?)\\)(?=$|\\R|\\[JumpTableBound\\])",
		java.util.regex.Pattern.MULTILINE);

	/** Whether this analyzer bounded {@code switchAddr} (its EOL comment says so) and no override
	 *  for it exists under any function -- i.e. it was pinned by references only, because no real
	 *  function contained the switch on any pass that reached it (grm-kon2). */
	static boolean boundWithoutOverride(Program program, Address switchAddr) {
		String eol = program.getListing().getComment(CommentType.EOL, switchAddr);
		if (eol == null || !eol.contains("[JumpTableBound] table at ") ||
			eol.contains("read from switched-in bank")) {
			return false; // a cross-bank pin can never carry an override (grm-pwuh)
		}
		String jmpName = "jmp_" + switchAddr.toString();
		for (Symbol sym : program.getSymbolTable().getSymbols(switchAddr)) {
			Namespace jmpSpace = sym.getParentNamespace();
			if ("switch".equals(sym.getName()) && jmpSpace != null &&
				jmpName.equals(jmpSpace.getName())) {
				return false;
			}
		}
		return true;
	}

	/** Whether {@code switchAddr}'s jump table already carries an override -- ours from an
	 *  earlier analysis round, or a human's from the GUI. Mirrors the private namespace naming
	 *  {@code JumpTable}'s own {@code writeOverride}/{@code getSwitchNamespace} use
	 *  ({@code "jmp_" + switchAddr}) under the function's {@code "override"} namespace. */
	public static boolean alreadyOverridden(Program program, Function function, Address switchAddr) {
		Namespace overrideSpace = HighFunction.findOverrideSpace(function);
		if (overrideSpace == null) {
			return false;
		}
		SymbolTable symtab = program.getSymbolTable();
		Namespace jmpSpace =
			HighFunction.findNamespace(symtab, overrideSpace, "jmp_" + switchAddr.toString());
		if (jmpSpace == null) {
			return false;
		}
		return JumpTable.readOverride(jmpSpace, symtab) != null;
	}

	/**
	 * grm-7ow3: the entry count {@link JumpTableBound#calledEntryCut} keeps for a plain word table
	 * ({@code table} the lowest moving load table's start, one moving load table, 2-byte entries
	 * covering the cases), or {@code -1} when the shape is not that. An address counts as called
	 * when a primary call reference lands on it, or when a game descriptor's {@code pointer_tables}
	 * states it as an entry point (grm-n646: Romance of the Three Kingdoms II's 5-entry table at
	 * {@code $FAA0} ends at system call 3, {@code $FAAA}, which nothing calls directly).
	 *
	 * <p>A call needs an address which names one bank's bytes: a table in an overlay, or (grm-a8yg)
	 * one in base-space memory that no overlay covers. Calls into a base-space table under a banked
	 * window are not judged; a stated entry is, since the descriptor names its space.
	 * Archon's 7-entry table at 3f5d is the flat case: the routine right after it, 3f6b, is called
	 * from 3e2e, and without this the table was read on through it to 20 entries.
	 */
	private static int calledEntryCut(Program program, Address table,
			List<JumpTableBound.LoadTableEntry> loadTables, List<Address> cases, int have) {
		boolean overlay = table.getAddressSpace().isOverlaySpace();
		Set<Address> stated = PointerTableAnalyzer.statedWords(program);
		boolean flat = true;
		if (!overlay) {
			MemoryBlock block = program.getMemory().getBlock(table);
			flat = block != null && !SplitDispatchTableAnalyzer.isBanked(program, block);
			if (!flat && stated.isEmpty()) {
				return -1;
			}
		}
		boolean callsCount = flat;
		int moving = 0;
		for (JumpTableBound.LoadTableEntry lt : loadTables) {
			if (lt.num() > 1) {
				moving++;
				if (lt.start() != table.getOffset() ||
					(long) lt.entrySize() * lt.num() != 2L * cases.size()) {
					return -1;
				}
			}
		}
		if (moving != 1) {
			return -1;
		}
		AddressSpace space = table.getAddressSpace();
		return JumpTableBound.calledEntryCut(table.getOffset(), 2, have, o -> {
			Address a;
			try {
				a = space.getAddress(o);
			}
			catch (AddressOutOfBoundsException e) {
				return false;
			}
			for (Reference r : program.getReferenceManager().getReferencesTo(a)) {
				// For an overlay table only a call made FROM its own space counts: it lands in the
				// same bank, so the called address is certainly in this table's bytes. A call from
				// elsewhere into a banked window keeps a base-space reference whose bank is
				// unknown (smb3 d51d's base-space table at a048 has calls to a070 that land in
				// other banks), and an orphaned base-space function entry says nothing either
				// (grm-z0d7.1). A base-space table gets here only where no overlay covers it, so a
				// call from anywhere lands in its bytes.
				if (callsCount && r.getReferenceType().isCall() &&
					(!overlay || r.getFromAddress().getAddressSpace().equals(space))) {
					return true;
				}
				if (stated.contains(r.getFromAddress())) {
					return true;
				}
			}
			return false;
		});
	}
}
