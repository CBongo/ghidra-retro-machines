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
package retromachines.banking;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.WeakHashMap;
import java.util.function.Supplier;
import java.util.stream.Collectors;

import com.google.gson.JsonObject;

import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.framework.options.Options;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.Bookmark;
import ghidra.program.model.listing.BookmarkManager;
import ghidra.program.model.listing.BookmarkType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceManager;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

import static retromachines.banking.BankDataflowEngine.runDataflow;
import static retromachines.dataflow.HelperDiscovery.composeTailCalls;
import static retromachines.dataflow.HelperDiscovery.findCallEdgeWrappers;
import static retromachines.dataflow.HelperDiscovery.findChainWrappers;
import static retromachines.dataflow.HelperDiscovery.findConstantEntryStubs;
import static retromachines.dataflow.HelperDiscovery.findHelpers;
import static retromachines.dataflow.HelperDiscovery.findPassThroughWrappers;
import static retromachines.dataflow.HelperDiscovery.findSecondTierHelpers;
import static retromachines.banking.SaveRestoreTrampolines.restoresEntryBank;

import retromachines.dataflow.HelperDiscovery.SecondTierResult;

import retromachines.banking.BankDataflowEngine.ArgumentSought;
import retromachines.banking.BankDataflowEngine.CallSwitch;
import retromachines.banking.BankDataflowEngine.DataflowResult;
import retromachines.banking.BankDataflowEngine.SwitchResult;
import retromachines.banking.strategy.BankStrategyRegistry.ConfiguredMechanism;
import retromachines.banking.BoardDescriptorModel.BoardModel;
import retromachines.dataflow.HelperDiscovery.HelperModel;

import retromachines.support.AnalyzerCommentRecord;
import retromachines.support.AnalyzerLog;
import retromachines.support.TraceSites;
import retromachines.banking.strategy.BankStrategyRegistry;
import retromachines.banking.strategy.BankSwitchStrategy;
import retromachines.cbm.C64BankingAnalyzer;
import retromachines.cbm.C64PrgLoader;
import retromachines.descriptor.DescriptorHints;
import retromachines.descriptor.DescriptorMemory;
import retromachines.descriptor.DescriptorResources;
import retromachines.flow.FlowEdges;
import retromachines.dataflow.HelperArgumentRecovery;
import retromachines.dataflow.HelperDiscovery;
import retromachines.dispatch.InlineJumpTableDispatch;
import retromachines.dispatch.InlineJumpTableDispatchAnalyzer;
import retromachines.flow.InterruptExitDefault;
import retromachines.dataflow.SlotHelpers;
import retromachines.dataflow.StoredValueScanner;
import retromachines.dispatch.SwitchSiteHints;
/**
 * The machine-independent board-level bank analyzer engine (vision doc §6, L2).
 * <p>
 * Everything per-board comes from a compiled schema-v2 descriptor: the bank-state field
 * tuple ({@code banking.state}), the switch mechanisms ({@code banking.mechanisms} --
 * each matched to a {@link BankSwitchStrategy} implementation by name and configured
 * with its params), the window model (enumerated occupant truth table, C64-style, or
 * computed {@code maps:} windows backed by per-bank overlays, NES-mapper-style), and
 * the initial state. The engine owns what is the same on every machine:
 * <ul>
 * <li><b>Forward dataflow to fixpoint</b> over disassembled instructions, seeded with
 * {@code banking.initial_state} at every entry point and function start, with per-bit
 * partial knowledge ({@link BankState}) and agree-bit merges at control-flow joins.
 * Instructions physically located in a bank overlay ({@code WINDOW_B<n>}) have that
 * window's field clamped to {@code n} -- code cannot execute from a bank that is not
 * mapped in.</li>
 * <li><b>Switch recognition and value recovery</b> delegated to the configured
 * strategies (first strategy that recognizes an instruction wins).</li>
 * <li><b>Helper-call propagation</b>: real code often switches banks through a helper
 * ({@code LDA #bank / JSR SelectBank}, where the helper does the store -- possibly via
 * an indexed bus-conflict table the local scan cannot resolve). After a first dataflow
 * pass, every function containing a recognized mechanism write becomes a <em>switch
 * helper</em>; a second pass treats each call to one as a switch site whose value is
 * the helper's own constant result when it has one, else the immediate register
 * argument recovered at the call site (bank-in-A/X/Y convention), else unknown.</li>
 * <li><b>Annotation</b>: EOL comments at resolved switch sites (with per-bit known/
 * assumed provenance when knowledge is partial; call-site switches name the helper),
 * WARNING bookmarks when a switch leaves no tracked bit known.</li>
 * <li><b>Application</b> (interim overlay generation): for references landing in a
 * banked window, an ANALYSIS reference into the effective occupant's overlay space
 * (enumerated windows -- including the {@code on_write} occupant for writes, e.g.
 * write-under-ROM) or the effective bank's overlay block (computed windows; writes are
 * latch pokes when the window declares {@code on_write: mechanism} and are left
 * alone), marked primary. Unknown bits assume their initial-state value.</li>
 * <li><b>Context stamping</b>: when the program's language actually declares the
 * descriptor's {@code banking.context_register}, fully-known states are stamped over
 * instruction ranges via {@code ProgramContext.setValue}. No shipped language declares a
 * bank-state register -- the bundled 6510 (grm-bk6) models the on-die port but stays
 * system-neutral about banking -- so this stays dormant until an application-layer state
 * register exists (a per-system pspec alias or the RFC #9349 resolution hook).</li>
 * </ul>
 * Concrete subclasses (e.g. {@link C64BankingAnalyzer}) supply only the loader gate,
 * the descriptor path, and the analyzer's name -- no analysis logic.
 */
public abstract class BoardBankAnalyzer extends AbstractAnalyzer {

	/**
	 * How many retracted addresses the sweep names in its log line before summarising the rest
	 * (bead grm-3mg0). Enough to identify the movement on any realistic program -- the whole
	 * 33-row real-ROM corpus produced ONE retraction in total -- without risking a wall of text.
	 */
	private static final int RETRACTION_LOG_LIMIT = 10;

	/**
	 * {@code GRM_BANK_STATE_TRACE} (bead grm-2a2a.6): the instructions whose final tracked bank
	 * state is printed, one {@code BST } line each. See {@link #traceStates}.
	 */
	private static final TraceSites STATE_TRACE = TraceSites.fromEnv("GRM_BANK_STATE_TRACE");

	/**
	 * Modification stamp of the last <em>completed</em> {@link #added} run per program
	 * (grm-5tl.13.3, hardened by grm-w3m). Phase 2's overlay retargeting disassembles
	 * cross-bank targets, and the framework answers each batch of new code by
	 * re-invoking {@code added()}, which re-seeds the whole-program fixpoint from
	 * scratch -- deliberately so, because that reseed is how bank state reaches the
	 * newly discovered code (its callers are outside the delta set, so processing only
	 * {@code set} would silently under-annotate). The consequence is up to O(rounds x
	 * whole-program) work; this cache skips a re-run <em>only</em> when it is provably
	 * redundant: nothing about the program has changed since the last run completed.
	 * All-or-nothing -- phase-1 output is never cached or diff-merged across runs
	 * (annotateBankSwitch never overwrites an existing bank comment, so a stale partial
	 * merge would compound).
	 * <p>
	 * The invariant: the stored value is {@link Program#getModificationNumber()} read at
	 * run <em>exit</em>, after this run's own writes (comments, bookmarks, overlay
	 * references, symbols) have already bumped it. A later invocation skips only when
	 * the program's modification number still equals that exit-time value -- i.e.
	 * nothing, including our own prior writes, has touched the program since. Reading
	 * the number at <em>entry</em> instead (as a structural fingerprint legitimately can,
	 * see {@link #reachedFixpoint}) would be wrong here: this analyzer's own writes bump
	 * the modification number during the run, so an entry-captured value would never
	 * match the number observed on the very next invocation and the cache would never
	 * hit. {@code getModificationNumber()} is incremented synchronously by
	 * {@code DomainObjectAdapter.fireEvent} on every change record fired -- including
	 * comment/bookmark/reference/symbol edits made mid-transaction, not only at commit --
	 * so an exit-time read already reflects this run's own mutations.
	 * <ul>
	 * <li>The descriptor is identified by {@code mapPath} (stored alongside the
	 * modification number); a program re-pointed at a different board map re-runs even
	 * with an unchanged modification number. Edits to the map <em>file's content</em>
	 * under an unchanged path are not detected -- acceptable for compiled resources
	 * bundled with the extension. In particular an extension UPGRADE cannot leave a stale
	 * stamp behind (grm-hb6.8): this map is static and in-JVM, and installing a new
	 * extension version requires a Ghidra restart, which empties it.</li>
	 * <li>A run that throws (e.g. {@link CancelledException}) stores nothing and will
	 * re-run in full: the {@code put} below only happens after a structurally stable
	 * completion, and an exception unwinds past it.</li>
	 * </ul>
	 * Keyed weakly by {@link Program} identity so closed programs drop out; synchronized
	 * because distinct programs may be analyzed on distinct threads.
	 */
	private static final Map<Program, RunStamp> LAST_COMPLETED =
		Collections.synchronizedMap(new WeakHashMap<>());

	/**
	 * What {@link #LAST_COMPLETED} remembers: the exit-time
	 * {@link Program#getModificationNumber()} + descriptor path.
	 */
	private record RunStamp(long modificationNumber, String mapPath) {}

	/** Function and instruction counts packed into disjoint bit ranges (not a hash). */
	private static long fingerprint(Program program) {
		return ((long) program.getFunctionManager().getFunctionCount() << 40) ^
			program.getListing().getNumInstructions();
	}

	/**
	 * Structural completion predicate, protected so the banktest lifecycle probe can
	 * verify that changing rounds stay initial while stable rounds complete.
	 *
	 * @param entryFingerprint the program fingerprint before an analysis round
	 * @param exitFingerprint the program fingerprint after that round
	 * @return whether the round left the measured program structure unchanged
	 */
	protected static boolean reachedFixpoint(long entryFingerprint, long exitFingerprint) {
		return entryFingerprint == exitFingerprint;
	}

	/**
	 * Option: drop a live-bank candidate (a {@code banking.live_bank_sets} expansion, bead
	 * grm-5tl.20.5) whose flow target does not decode as plausible code in that bank. Default on;
	 * grm-8v6y's future "tricky" posture is expected to turn it off.
	 */
	static final String PRUNE_LIVE_BANK_OPTION = "Prune implausible live-bank candidates";

	private boolean pruneLiveBankCandidates = true;

	@Override
	public void optionsChanged(Options options, Program program) {
		super.optionsChanged(options, program);
		pruneLiveBankCandidates = options.getBoolean(PRUNE_LIVE_BANK_OPTION, true);
	}

	/** Registers {@link #PRUNE_LIVE_BANK_OPTION}. */
	@Override
	public void registerOptions(Options options, Program program) {
		super.registerOptions(options, program);
		options.registerOption(PRUNE_LIVE_BANK_OPTION, true, null,
			"When a game descriptor's banking.live_bank_sets expands a banked reference over its " +
				"candidate banks, drop a candidate whose flow target is not plausible code in that " +
				"bank (bead grm-5tl.20.5). Data references are never pruned.");
	}

	/**
	 * Creates a board-independent banking analyzer with the supplied Ghidra metadata.
	 *
	 * @param name analyzer name displayed by Ghidra
	 * @param description analyzer description displayed by Ghidra
	 */
	protected BoardBankAnalyzer(String name, String description) {
		super(name, description, AnalyzerType.INSTRUCTION_ANALYZER);
		// Run after Ghidra's own reference analysis has laid down the default (base-space)
		// operand/flow references we need to inspect and, where wrong, supersede.
		setPriority(AnalysisPriority.REFERENCE_ANALYSIS.after());
		setDefaultEnablement(true);
		setSupportsOneTimeAnalysis();
	}

	/**
	 * The executable-format name of the loader whose "home-in-base" per-bank overlay
	 * layout the engine's reference retargeting assumes (e.g. {@link C64PrgLoader#NAME}).
	 * Only programs imported by that loader are analyzed.
	 *
	 * @return the supported loader's executable-format name
	 */
	protected abstract String getLoaderName();

	/** Returns whether the program was imported by this analyzer's loader. */
	@Override
	public boolean canAnalyze(Program program) {
		// Gate on the loader that produced this program: only its imports lay out memory
		// "home-in-base" with per-bank overlays the way the engine's retargeting assumes.
		// AbstractProgramLoader stamps the executable-format property with the Loader's name.
		String format = program.getExecutableFormat();
		return format != null && format.equals(getLoaderName());
	}

	/**
	 * Resource path of this program's compiled descriptor, e.g. {@code machines/c64.map}
	 * (a per-board constant on single-board systems; read from the program on systems
	 * where the loader chose among boards). {@code null} skips analysis.
	 *
	 * @param program the program being considered for analysis
	 * @return its compiled-descriptor resource path, or {@code null} to skip analysis
	 */
	protected abstract String getMapPath(Program program);

	/**
	 * Base-space CALL targets whose stock reference this round retired (grm-z0d7.1), mapped to
	 * the call site: the only candidates {@link WrongBankArtifacts} may remove. Filled by
	 * {@link BankAnnotationAdapter#retargetReferences}, drained once per round.
	 */
	private final Map<Address, Address> retiredCallTargets = new TreeMap<>();

	void noteRetiredCall(Address from, Address target) {
		retiredCallTargets.putIfAbsent(target, from);
	}

	/**
	 * Returns the bookmark category used for diagnostics emitted by this analyzer.
	 *
	 * @return bookmark category, defaulting to the concrete analyzer class name
	 */
	protected String getBookmarkCategory() {
		return getClass().getSimpleName();
	}

	/**
	 * The discovered helpers split by provenance: functions in the imported program, and
	 * functions that live inside a stock system ROM image the user supplied alongside it.
	 * Both lists are sorted by name.
	 */
	record HelperReport(List<String> gameHelpers, List<String> systemRomHelpers) {}

	/**
	 * Splits {@code helpers} on {@link DescriptorMemory#inStockSystemRom}.
	 * <p>
	 * Package-private and static so it can be pinned without an analyzer run; see
	 * {@link #reportHelpers} for why the split exists at all.
	 */
	static HelperReport partitionHelpers(Program program, Collection<Function> helpers) {
		List<String> game = new ArrayList<>();
		List<String> systemRom = new ArrayList<>();
		for (Function f : helpers) {
			(DescriptorMemory.inStockSystemRom(program, f.getEntryPoint()) ? systemRom : game)
					.add(f.getName());
		}
		Collections.sort(game);
		Collections.sort(systemRom);
		return new HelperReport(List.copyOf(game), List.copyOf(systemRom));
	}

	/**
	 * Logs the discovered bank-switch helpers, keeping stock system ROM routines out of the
	 * line the user reads (grm-5tl.19).
	 * <p>
	 * The C64 KERNAL's {@code IOINIT} ({@code $FDA3}) is the case this exists for: it resets
	 * the 6510 port to its power-on state, so it genuinely <em>is</em> a bank-switch helper in
	 * mechanism terms and is correctly recognized as one -- but it is stock housekeeping that
	 * fires on every single program imported with a KERNAL ROM, and reporting it teaches the
	 * user nothing about the program they are looking at.
	 * <p>
	 * <b>This is a reporting filter and nothing more.</b> The suppressed helpers stay in the
	 * {@code helpers} map, keep their models, and keep participating in dataflow and value
	 * recovery exactly as before; only the {@link AnalyzerLog#info} line is trimmed. Anything
	 * that made recognition itself conditional on provenance would change analysis results,
	 * which is not what this is for. The full list is still emitted at
	 * {@link AnalyzerLog#debug}, so nothing becomes unobservable.
	 */
	private void reportHelpers(Program program, Collection<Function> helpers) {
		if (helpers.isEmpty()) {
			return;
		}
		HelperReport report = partitionHelpers(program, helpers);
		if (!report.gameHelpers().isEmpty()) {
			AnalyzerLog.info(this, report.gameHelpers().size() +
				" bank-switch helper function(s): " + report.gameHelpers() +
				(report.systemRomHelpers().isEmpty() ? ""
						: " (plus " + report.systemRomHelpers().size() +
							" in system ROM, not listed)"));
		}
		if (!report.systemRomHelpers().isEmpty()) {
			AnalyzerLog.debug(this, report.systemRomHelpers().size() +
				" bank-switch helper function(s) in system ROM, suppressed from the summary: " +
				report.systemRomHelpers());
		}
	}

	/** Runs descriptor-driven bank-state recovery and overlay reference retargeting. */
	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
			throws CancelledException {

		String tag = getClass().getSimpleName();
		String mapPath = getMapPath(program);
		if (mapPath == null) {
			return false;
		}

		// Redundant-re-run gate (grm-5tl.13.3, grm-w3m): see LAST_COMPLETED for the
		// invariants. fingerprint(program) below is the SEPARATE structural
		// entry/exit fixpoint test (unchanged; see reachedFixpoint) that decides
		// whether THIS round is structurally stable -- not the redundant-rerun gate.
		long entryFingerprint = fingerprint(program);
		RunStamp last = LAST_COMPLETED.get(program);
		if (last != null && last.modificationNumber() == program.getModificationNumber() &&
			last.mapPath().equals(mapPath)) {
			// THIS BRANCH MUST NOT WRITE ANYTHING TO THE PROGRAM (grm-6jfp). The gate above
			// compares the stored exit-time stamp against program.getModificationNumber(),
			// so any mutation on the skip path -- including an Options write, which fires a
			// change event and advances the number even when it sets true -> true -- would
			// make the gate miss on the very next invocation (the stored stamp can never
			// catch up to a number this branch keeps bumping), degrading the cache to
			// "hit, miss, hit, miss, ...". That hazard used to be live: this branch called
			// AnalyzerRunLog.markCompleted() and leaned on the initial-run `verbose` flag to
			// keep the write to its one real transition. Both are gone; logging now goes to
			// Msg, which touches no program state, so the skip path is write-free by
			// construction and needs no guard.
			AnalyzerLog.info(this, tag + ": no program changes since last " +
				"completed run; skipping redundant whole-program re-analysis");
			return true;
		}
		AnalyzerLog.info(this, tag + " running (" + mapPath + ")");

		JsonObject map;
		try {
			map = DescriptorResources.loadMap(mapPath);
		}
		catch (IOException e) {
			AnalyzerLog.warn(this, log, "Failed to load " + mapPath + ": " + e.getMessage());
			return false;
		}

		BoardModel parsedBoard = BoardModel.parse(map, log, getName(), mapPath,
			DescriptorHints.readResolvedInitialState(program), DescriptorHints.readLayoutMode(program));
		if (parsedBoard == null) {
			return true;
		}

		Map<String, Integer> placementOverride =
			BankAnnotationAdapter.readPlacementOverride(this, program, log);

		JsonObject banking = map.getAsJsonObject("banking");
		List<ConfiguredMechanism> mechanisms = BankStrategyRegistry.configureStrategies(this,
			program, banking.getAsJsonArray("mechanisms"), parsedBoard, log);
		if (mechanisms.isEmpty()) {
			AnalyzerLog.warn(this, log, "no usable bank-switch strategy in " + mapPath +
				" banking; skipping bank-state analysis");
			return true;
		}

		AddressSpace baseSpace = program.getAddressFactory().getDefaultAddressSpace();

		// --- Phase 1: forward dataflow to fixpoint; rerun with helper knowledge if any ---
		Listing listing = program.getListing();
		// Which banks each switchable window actually has an image slice for (grm-hum
		// increment 3). Derived once, here, because it is a property of the loaded program and
		// cannot change under the analysis. Hoisted above BOTH dataflow passes: bank-mirror
		// derivation asks the same realized-bank question (grm-mej.2), and pass 1 needs it to
		// keep state out of base-space bytes the flowing bank does not map (grm-dos9.5).
		Map<String, Set<Integer>> bankUniverse = BankAnnotationAdapter.bankUniverse(program, parsedBoard);
		// bead grm-hb6.4: banking.switch_sites -- disassemble (and, for entry: true, create a
		// function at) each hinted address so the engine's worklist can see it; the engine itself
		// seeds them. Idempotent, and read from the program property so a re-analysis picks up a
		// descriptor that arrived after import.
		List<Address> hintedSites = SwitchSiteHints.materialize(program, monitor, log);
		if (!hintedSites.isEmpty()) {
			AnalyzerLog.info(this, "switch_sites hints seeded (descriptor-named, not discovered): " +
				hintedSites);
		}
		DataflowResult flow =
			runDataflow(program, monitor, listing,
				BankDataflowEngine.DataflowInputs.of(mechanisms, parsedBoard)
						.withBankResolution(new HelperDiscovery.BankResolution(parsedBoard,
							bankUniverse, placementOverride)));

		// Order is load-bearing. findCallEdgeWrappers runs LAST so its relay lookups see
		// pass-through wrappers as helpers; it is also why exitEffect never encounters a relay
		// model. See findCallEdgeWrappers' javadoc for the one gap this order leaves open.
		// bead grm-bbe7: constant-entry stubs (LDA #imm / BNE into a helper's shared write) are
		// admitted last of all, once every helper they could land in is final.
		// bead grm-a0nx: chain wrappers (JSR helper A, then fall into helper B's entry) go after
		// the constant-entry stubs, once both parts are final.
		Map<Function, HelperModel> callEdgeHelpers = findChainWrappers(program,
			findConstantEntryStubs(program,
				findCallEdgeWrappers(program,
					findPassThroughWrappers(program,
						composeTailCalls(program, findHelpers(program, flow.switchResults())),
						flow.switchResults()),
					flow.switchResults()),
				flow.switchResults()),
			flow.switchResults());
		// bead grm-ylm6: SECOND-TIER helpers -- a function that writes no mechanism itself and
		// relays a register argument (taken from ITS OWN caller) into a real helper, then makes
		// at least one FURTHER call to that same helper before returning (a restore, typically).
		// That second call is exactly what findCallEdgeWrappers' "exactly one known-helper call"
		// rule rejects, so this runs as a separate, narrower pass afterward rather than relaxing
		// that rule in place -- see findSecondTierHelpers' javadoc for why the two are kept
		// apart. secondTierRelaySites is the set of call addresses whose own argument recovery
		// is expected to fail locally by construction (the register is live at the WRAPPER's
		// entry, not here) -- BoardBankAnalyzer reports those as an honest gap rather than a
		// warning once dataflow (below) confirms they did not resolve some other way.
		SecondTierResult secondTier =
			findSecondTierHelpers(program, callEdgeHelpers, flow.switchResults());
		// bead grm-4u74: helpers whose caller also chooses the bank register. Last, so that no
		// wrapper search above has to understand a model with two arguments.
		Map<Function, HelperModel> helpers = SlotHelpers.withSlotHelpers(program,
			secondTier.helpers(), mechanisms, flow.switchResults().keySet());
		reportHelpers(program, helpers.keySet());

		// --- Bank mirrors (grm-mej.2): the addresses that mirror the LIVE bank, derived from
		// pass 1's recognized switch sites plus the loaded bank images, and handed to every
		// configured strategy BEFORE the second pass so a strategy that consumes them sees them
		// at every site rather than at the ones pass 2 happens to revisit. ---
		BankMirrors mirrors =
			BankAnnotationAdapter.deriveBankMirrors(program, parsedBoard, bankUniverse, flow, helpers,
				placementOverride);
		// bead grm-mej.7: a game descriptor's bank_identifying_offsets hint licenses ONLY the
		// membership premise of a shift-encoded identifying cell, and only once it verifies
		// against what the ROM bytes proved above -- see BankMirrors.withMembershipHints.
		List<String> hintProblems = new ArrayList<>();
		mirrors = mirrors.withMembershipHints(
			DescriptorHints.parseMembershipHints(program, hintProblems), hintProblems);
		for (String problem : hintProblems) {
			AnalyzerLog.info(this, problem);
			log.appendMsg(problem);
		}
		for (ConfiguredMechanism cm : mechanisms) {
			cm.strategy().observeMirrors(mirrors);
		}
		if (!mirrors.isEmpty()) {
			AnalyzerLog.info(this, "bank mirrors: " + mirrors);
		}

		// --- Save/restore trampolines (grm-mej.3): helpers whose NET effect on the tracked field
		// is nothing, because they put the entry bank back before returning. Derived once, here,
		// because it is a property of each helper's body and of the mirror set -- never inside the
		// fixpoint, where it would be a whole-body walk per dequeue per call site. It has to come
		// after deriveBankMirrors: the proof that the saved byte IS the entry bank is that it was
		// loaded from a live-bank mirror. ---
		Map<Function, Integer> restoringTrampolines = new java.util.LinkedHashMap<>();
		Map<Function, BankStackBrackets.Restore> helperRestores = new java.util.LinkedHashMap<>();
		// bead grm-mej.9: banking.save_cells -- RAM cells a game descriptor states survive a
		// helper's inner call. Read here, at analysis time, so a re-analysis picks it up; used
		// only as a premise of the restoring-trampoline walk, never as a source of a bank value.
		List<String> saveCellProblems = new ArrayList<>();
		Set<Long> saveCells = DescriptorHints.parseSaveCells(program, saveCellProblems);
		for (String problem : saveCellProblems) {
			AnalyzerLog.info(this, problem);
			log.appendMsg(problem);
		}
		// bead grm-mej.10: banking.bank_stacks / banking.paired_fields, read once here.
		List<String> stackProblems = new ArrayList<>();
		List<DescriptorHints.BankStack> bankStacks =
			DescriptorHints.parseBankStacks(program, stackProblems);
		List<DescriptorHints.PairedFields> pairedFields =
			DescriptorHints.parsePairedFields(program, stackProblems);
		for (String problem : stackProblems) {
			AnalyzerLog.info(this, problem);
			log.appendMsg(problem);
		}
		List<SaveRestoreTrampolines.FieldPairing> pairings =
			BankStackBrackets.resolvePairings(parsedBoard, pairedFields);
		for (HelperModel h : helpers.values()) {
			SaveRestoreTrampolines.Classification c = SaveRestoreTrampolines.classify(program, h,
				mirrors, flow.switchResults().keySet(), saveCells, pairings);
			if (c.mask() != null) {
				restoringTrampolines.put(h.function(),
					c.mask() == 0 ? SaveRestoreTrampolines.ALL_FIELDS : c.mask());
				if (c.paired() != null) {
					helperRestores.put(h.function(), c.paired());
				}
			}
		}
		if (!restoringTrampolines.isEmpty()) {
			AnalyzerLog.info(this, "save/restore trampolines (calls are verified no-ops): " +
				restoringTrampolines.keySet().stream().map(Function::getName).sorted().toList());
		}

		// The second pass is what lets the analysis see anything pass 1 structurally could not.
		// Helpers were the original reason; mirrors are a second one, and gating on EITHER is
		// what makes a board with mirrors but no helper actually benefit. Passing an EMPTY
		// helper map is deliberately equivalent to pass 1's null (runDataflow's helper branch is
		// a lookup that misses), so a mirrors-only rerun changes nothing on its own.
		// bead grm-mej.10: RAM bank-stack brackets, from the descriptor's bank_stacks /
		// paired_fields hints. Proven once here, never inside the fixpoint.
		BankStackBrackets.Claims bracketClaims = BankStackBrackets.find(program, mirrors,
			mechanisms, flow.switchResults().keySet(), bankStacks, pairings)
			.withHelperRestores(helperRestores);
		if (!bracketClaims.isEmpty()) {
			AnalyzerLog.info(this, "bank-stack brackets (pops restore the pushed bank): " +
				bracketClaims.pops().keySet().stream().sorted().toList());
		}
		// bead grm-hb6.26: banking.shadow_commits -- validated once here against the modelled
		// helpers; a hint that fails is reported (below) and not applied.
		ShadowCommits.Plan shadowCommits =
			ShadowCommits.plan(program, parsedBoard, helpers, flow.switchResults());
		for (String mode : shadowCommits.modeLines()) {
			AnalyzerLog.info(this, mode);
		}
		// bead grm-5tl.20.5: banking.live_bank_sets -- validated once here (the hint WINS: only a
		// shape-level impossibility refuses it; a contradicting writer warns, below). Emission
		// over the set is a consumer of liveBankSets.candidates, not of this validation.
		LiveBankSets.Plan liveBankSets = LiveBankSets.plan(program, parsedBoard, bankUniverse);
		for (String line : liveBankSets.logLines()) {
			AnalyzerLog.info(this, line);
		}
		if (!helpers.isEmpty() || !mirrors.isEmpty()) {
			flow = runDataflow(program, monitor, listing,
				BankDataflowEngine.DataflowInputs.of(mechanisms, parsedBoard)
						.withHelpers(helpers)
						.withRestoringTrampolines(restoringTrampolines)
						.withSecondTierRelaySites(secondTier.relayCallSites())
						.withBracketClaims(bracketClaims)
						.withBankResolution(new HelperDiscovery.BankResolution(parsedBoard,
							bankUniverse, placementOverride))
						.withShadowCommits(shadowCommits));
		}

		// --- Bank mirror naming (grm-mej.4): turn the derived mirror set into symbols and
		// comments, so the documentary payoff of grm-mej.2's derivation is visible in the
		// listing rather than only in the strategies that consume it. After pass 2 (mirrors
		// are already final by then) and before Phase 2, which is unrelated annotation work
		// over the same listing. ---
		// Comment provenance for the exporter (grm-hb6.18): created up front so "no record map"
		// reliably means "analyzed before comment provenance existed", not "wrote no comments".
		AnalyzerCommentRecord.openAll(program);
		BankAnnotationAdapter.nameBankMirrors(program, listing, mirrors, baseSpace);

		// --- Phase 2: annotate bank switches + retarget references ---
		// The provenance record (bead grm-3mg0) spans the whole phase: every bank comment this
		// round writes is recorded in it, and the sweep after the loop retracts the ones an
		// EARLIER round wrote at sites this round no longer annotates. Null when the property
		// map is unavailable, which degrades to the old append-only behaviour -- see
		// BankCommentProvenance.open.
		BankCommentProvenance provenance = BankCommentProvenance.open(program);
		// Its reference twin (bead grm-if81): which overlay references retargeting placed out of
		// each instruction, so a reference an earlier round derived from a state this round no
		// longer holds is retracted rather than left beside the right one. Null degrades to the
		// old additive behaviour, as above.
		OverlayRefProvenance refProvenance = OverlayRefProvenance.open(program);
		retiredCallTargets.clear();
		ReferenceManager refMgr = program.getReferenceManager();
		BankAnnotationAdapter.Retargeted refs = BankAnnotationAdapter.Retargeted.NONE;
		int warnings = 0;
		// Addresses that already carry a WARNING bookmark from this loop -- Phase 3's
		// violation scan below dedupes against this set rather than stacking a second
		// bookmark on a site the existing switch/call-switch warning already covers.
		Set<Address> alreadyWarned = new LinkedHashSet<>();
		// bead grm-5tl.20.5: sites where a live_bank_sets hint overrode dataflow, for report().
		Map<Address, String> liveSiteWarnings = new java.util.LinkedHashMap<>();
		// The loader's interrupt entries (bead grm-913), for the caller-side restore note's
		// "unchanged from handler entry" clause -- the same list the engine seeds unknown.
		Set<Address> asyncEntries = DescriptorHints.parseAsyncEntryPoints(program);
		// `flow` and `mirrors` are reassigned above; the call-site classifier's lazy supplier needs
		// effectively final copies.
		// The game's default for bits nothing pins down, learned from how its interrupt handlers
		// exit (grm-5tl.21). Computed from the CONVERGED states and used only from here on: it is
		// a fallback for annotation, never an input to the fixpoint, so the dataflow above ran
		// against the plain parsed board.
		InterruptExitDefault.Result interruptDefault = InterruptExitDefault.compute(listing,
			asyncEntries, flow.stateIn(), parsedBoard.fieldSpecs());
		if (!interruptDefault.isEmpty()) {
			AnalyzerLog.info(this, "interrupt-exit default (fallback for unknown bank state, " +
				"not a fact): " + interruptDefault.describe(~0));
		}
		recordInterruptDefault(program, interruptDefault, monitor);
		BoardModel board = parsedBoard.withInterruptDefault(interruptDefault);
		if (STATE_TRACE.enabled()) {
			traceStates(program, flow);
		}
		DataflowResult finalFlow = flow;
		BankMirrors finalMirrors = mirrors;
		for (Map.Entry<Address, BankState> entry : flow.stateIn().entrySet()) {
			monitor.checkCancelled();
			Address addr = entry.getKey();
			BankState inState = entry.getValue();
			Instruction instr = listing.getInstructionAt(addr);
			if (instr == null) {
				continue;
			}

			SwitchResult switchResult = flow.switchResults().get(addr);
			if (switchResult != null) {
				// bead grm-rd6h: a DIRECT-site read-back of a live-bank mirror -- megaman's d571,
				// wizwarr's ffa6 -- is now classified RESTORED_BANK by the strategies' own
				// direct-site hooks (grm-yflf's classification, widened past the call-site path
				// it originally shipped on). The per-site detail names the mirror cell and the
				// read address, exactly as callerRestoreDetail already does for the call-site
				// twin of this same shape; honestGapMessage's generic RESTORED_BANK text (written
				// for a call-site restore) would otherwise render here instead.
				String honestDetail = switchResult.readBack() != null
						? directRestoreDetail(program, listing, flow, addr, switchResult.readBack(),
							mirrors, asyncEntries)
						: null;
				// grm-mej.7: restoreDetail answers null when the read-back's cell needs a
				// membership premise nothing established; the site is then NOT a restore.
				BankSwitchStrategy.ValueStop directStop =
					switchResult.readBack() != null && honestDetail == null &&
						switchResult.stop() == BankSwitchStrategy.ValueStop.RESTORED_BANK
								? BankSwitchStrategy.ValueStop.ANALYZER_LIMIT
								: switchResult.stop();
				// grm-wul: a site path forking carried forward as several states is RESOLVED, to
				// several values -- render every arm; its merged effect is unknown and must not
				// be read as a failed recovery. A site whose arms resolved but were DENIED by the
				// fork budget gets the warning that names them, not the generic one.
				BankAnnotationAdapter.Marked marked = switchResult.forked()
						? BankAnnotationAdapter.annotateForked(this, program, listing, addr,
							switchResult.arms().stream()
									.map(arm -> BankAnnotationAdapter.withLayoutMode(arm, inState,
										switchResult.effectMask(), board))
									.toList(),
							board, bankUniverse, null, provenance,
								switchResult.depositMask(), inState)
						: BankAnnotationAdapter.annotateOrWarn(this, program, listing, addr,
							directShownState(switchResult, inState, board),
							board, bankUniverse, new BankAnnotationAdapter.Annotation(null,
								switchResult.stop() == BankSwitchStrategy.ValueStop.MULTI_VALUED_AT_MERGE
										? multiValuedWarning(board, switchResult.arms())
										: "Bank state becomes unknown here: mechanism write with a " +
											"genuinely undeterminable value (value recovery could not " +
											"pin down even one tracked bank bit -- e.g. a load of an " +
											"unrelated address followed directly by the store, with no " +
											"AND/ORA immediate to constrain it)",
								directStop, provenance, false, honestDetail,
								hintSuffix(flow, addr), switchResult.depositMask(), inState));
				warnings += tally(marked, addr, alreadyWarned);
			}

			CallSwitch callSwitch = flow.callSwitches().get(addr);
			if (callSwitch != null) {
				// Warn iff the call's ARGUMENT recovery came up empty; when it resolved, render
				// the comment from the folded post-call state so unowned fields show their real
				// dataflow knowledge -- see CallSwitch's javadoc. Before grm-4bgh.5 the argument
				// question and "is anything known" were the same question; for a multi-deposit
				// helper they are not, and a helper-body constant must not suppress the warning
				// that says the CALLER's argument was never recovered.
				BankState annotState = callSwitch.effect().knownMask() == 0
						? callSwitch.effect() : callSwitch.stateAfter();
				if (callSwitch.forked()) {
					// grm-wul: the argument resolved along every arm of the join above this
					// call, to several values, and the state was carried forward per arm.
					BankAnnotationAdapter.Marked marked = BankAnnotationAdapter.annotateForked(this,
						program, listing, addr, callSwitch.arms(), board, bankUniverse,
						callSwitch.helperName(), provenance,
						callDepositMask(program, instr, helpers, flow, callSwitch), inState);
					warnings += tally(marked, addr, alreadyWarned);
					refs = refs.plus(retargetAll(program, refMgr, baseSpace, instr, board,
						bankUniverse, flow, addr, placementOverride, monitor, log, provenance, refProvenance,
						liveBankSets, liveSiteWarnings));
					continue;
				}
				CallVerdict verdict = classifyCallSite(callSwitch, flow.hintNotes().get(addr),
					() -> multiValuedWarning(board, callSwitch.arms()),
					() -> callerRestoreDetail(program, listing, finalFlow, addr, callSwitch,
						finalMirrors, asyncEntries),
					restoreStubSkippable(program, instr, helpers, callSwitch),
					() -> DispatchBankArgument.detail(program, instr,
						HelperDiscovery.calledHelper(program, instr, helpers)));
				if (verdict.stop() == BankSwitchStrategy.ValueStop.SECOND_TIER_ARGUMENT &&
					verdict.honestDetail() == null && secondTier.forwardedSites().contains(addr)) {
					verdict = new CallVerdict(verdict.stop(), verdict.warningText(),
						FORWARDED_ARGUMENT_DETAIL);
				}
				BankAnnotationAdapter.Marked marked = BankAnnotationAdapter.annotateOrWarn(this,
					program, listing, addr, annotState, board, bankUniverse,
					new BankAnnotationAdapter.Annotation(callSwitch.helperName(),
						verdict.warningText(), verdict.stop(), provenance,
						!callSwitch.argumentResolved(), verdict.honestDetail(),
						hintSuffix(flow, addr),
						callDepositMask(program, instr, helpers, flow, callSwitch), inState));
				warnings += tally(marked, addr, alreadyWarned);
			}

			refs = refs.plus(retargetAll(program, refMgr, baseSpace, instr, board, bankUniverse,
				flow, addr, placementOverride, monitor, log, provenance, refProvenance,
				liveBankSets, liveSiteWarnings));
		}

		// Retract bank comments an EARLIER round wrote at sites this round did not annotate
		// (bead grm-3mg0). Must run AFTER the whole loop: both writers above and
		// retargetReferences' placement-provenance note can establish a site, so retracting
		// mid-loop would cut a comment a later iteration is about to re-record. Write-free on a
		// settled program, which the redundant-re-run gate above depends on.
		if (provenance != null) {
			List<Address> retracted = provenance.sweep(listing);
			if (!retracted.isEmpty()) {
				// Name the ADDRESSES, not just the count. A retraction is invisible in the
				// golden dumps whenever the site sorts past RealRomDump's SAMPLE cap (bead
				// grm-3pnz) -- smb3's single retraction did exactly that on the run this was
				// added for, leaving `count bankComments 181 -> 180` and no way to tell which
				// site moved. Bounded so a pathological program cannot flood the log.
				String where = retracted.stream()
						.limit(RETRACTION_LOG_LIMIT)
						.map(Object::toString)
						.collect(Collectors.joining(", "));
				String more = retracted.size() > RETRACTION_LOG_LIMIT
						? ", ... (" + (retracted.size() - RETRACTION_LOG_LIMIT) + " more)" : "";
				AnalyzerLog.info(this, tag + ": retracted " + retracted.size() +
					" stale bank comment(s) from an earlier analysis round at " + where + more);
			}
		}

		// The reference twin of that sweep (bead grm-if81): every instruction the loop above
		// retargeted has already settled its own record; this retracts the records of
		// instructions that left the tracked flow since an earlier round placed them.
		if (refProvenance != null) {
			List<Address> swept = refProvenance.sweep(refMgr, baseSpace);
			if (!swept.isEmpty()) {
				String where = swept.stream()
						.limit(RETRACTION_LOG_LIMIT)
						.map(Object::toString)
						.collect(Collectors.joining(", "));
				String more = swept.size() > RETRACTION_LOG_LIMIT
						? ", ... (" + (swept.size() - RETRACTION_LOG_LIMIT) + " more)" : "";
				AnalyzerLog.info(this, tag + ": retracted the overlay references of " + swept.size() +
					" instruction(s) no longer tracked, placed by an earlier analysis round, at " +
					where + more);
			}
		}

		// grm-z0d7.1: the base-space functions the retired call references orphaned. After the
		// whole retarget loop, so every retirement of the round is in; write-free when the
		// round retired nothing (a settled program).
		if (!retiredCallTargets.isEmpty()) {
			WrongBankArtifacts.remove(this, program, retiredCallTargets, monitor);
			retiredCallTargets.clear();
		}

		// --- Phase 3: function-level bank-state summaries + call-site requirement
		// violations (bead grm-6a7.2, design D, M3 scope: read-only annotation layer,
		// derived AFTER the Phase-1/2 fixpoint above -- see the method's javadoc for what
		// is and is not fed back into the dataflow) ---
		int violations = BankAnnotationAdapter.annotateBankRequirementViolations(this, program,
			listing, flow, board, alreadyWarned, log);

		// Bead grm-hb6.20: banking.switch_sites bank: value hints -- WARNING bookmarks, from the
		// FINAL dataflow run's per-site notes only, for a hint that was not applied or that
		// overrode a different recovered value. Own category (see SwitchSiteHints).
		for (String hintWarning : SwitchSiteHints.reportValueHints(program, flow.hintNotes())) {
			AnalyzerLog.info(this, tag + ": " + hintWarning);
		}
		// Bead grm-hb6.26: banking.shadow_commits -- failed validation and overridden dataflow.
		for (String hintWarning : ShadowCommits.report(program, shadowCommits, flow.hintNotes(),
			SwitchSiteHints.valueHints(program).keySet())) {
			AnalyzerLog.info(this, tag + ": " + hintWarning);
		}
		// Bead grm-5tl.20.5: banking.live_bank_sets -- contradicting writers and refused hints.
		for (String hintWarning : LiveBankSets.report(program, liveBankSets, liveSiteWarnings)) {
			AnalyzerLog.info(this, tag + ": " + hintWarning);
		}
		// Bead grm-hsv.14: banking.shadow_bits -- applied (with census counts) or refused.
		for (String line : retromachines.dataflow.ShadowBits.report(program)) {
			AnalyzerLog.info(this, tag + ": " + line);
		}

		// Retract bookmarks an EARLIER round placed at sites this round did not bookmark (bead
		// grm-mej.26) -- the bookmark twin of the comment sweep above. alreadyWarned now holds
		// every address Phase 2 or Phase 3 bookmarked, so this must follow Phase 3.
		List<Address> staleMarks = BankAnnotationAdapter.retractStaleBookmarks(this, program,
			alreadyWarned, monitor);
		if (!staleMarks.isEmpty()) {
			String where = staleMarks.stream()
					.limit(RETRACTION_LOG_LIMIT)
					.map(Object::toString)
					.collect(Collectors.joining(", "));
			String more = staleMarks.size() > RETRACTION_LOG_LIMIT
					? ", ... (" + (staleMarks.size() - RETRACTION_LOG_LIMIT) + " more)" : "";
			AnalyzerLog.info(this, tag + ": retracted " + staleMarks.size() +
				" stale bookmark(s) from an earlier analysis round at " + where + more);
		}

		// --- Mode lock (grm-dos9.6): warn where a locked layout mode was contradicted ---
		warnings += BankAnnotationAdapter.annotateModeLock(this, program, board, flow.modeLock(),
			monitor);
		if (flow.modeLock() != null && !flow.modeLock().rejected()) {
			List<Address> outvoted = flow.modeLock().outvoted();
			AnalyzerLog.info(this, tag + ": " + board.modeField().name() + " locked to " +
				board.modeField().valueIn(flow.modeLock().state().bits()) + " from " +
				(flow.modeLock().writes().size() - outvoted.size()) + " agreeing writes (first at " +
				flow.modeLock().source() + ")" + (outvoted.isEmpty() ? ""
						: "; outvoted implicit sets (shifter resets) at " + outvoted));
		}
		else if (flow.noModeLock() != null) {
			// grm-dos9.7: say why the phase-A census formed no lock, so a row that "should" lock
			// can be diagnosed from its log rather than re-derived by hand.
			AnalyzerLog.info(this, tag + ": " + board.modeField().name() + " not locked: " +
				flow.noModeLock());
		}

		// --- Context stamping: only when the language actually declares the register ---
		BankAnnotationAdapter.stampContextRegister(this, program, banking, flow.stateIn(), listing,
			board.mask(), log);

		// A phase-2 retarget may have disassembled code or created functions. Such a
		// round returned successfully, but it is deliberately not the completed initial
		// analysis: the framework must invoke us again so the whole-program fixpoint can
		// reach that newly discovered code. Defer the definitive summary until an
		// invocation leaves the structural fingerprint stable.
		boolean stable = reachedFixpoint(entryFingerprint, fingerprint(program));
		if (stable) {
			AnalyzerLog.info(this, tag + ": " + flow.stateIn().size() + " instructions tracked, " +
				refs.added() + " overlay references added/confirmed, " + refs.retired() +
				" stale base-space references retired, " + refs.retracted() +
				" stale overlay references retracted, " + warnings +
				" unknown-state warnings, " + violations + " bank-state requirement violations");
			// grm-wul: every fork decision (grant, denial, address collapse), then the one-line
			// per-program summary the owner's ruling makes THE measurement -- tabulated across
			// the real-ROM tier to decide whether the caps move.
			for (String line : flow.forkStats().log()) {
				AnalyzerLog.info(this, tag + ": " + line);
			}
			AnalyzerLog.info(this, tag + ": " + flow.forkStats().summary());
		}

		// A structurally changing round is deliberately not complete and must not populate
		// the completed-run cache. The framework follow-on therefore runs in full; only a
		// stable round's EXIT-time modification number can become the redundant-rerun
		// baseline (see LAST_COMPLETED's javadoc for why entry-time would never hit).
		// This is also why cancellation can never record a completed stamp: a
		// CancelledException thrown by monitor.checkCancelled() anywhere above (phase 1/2
		// dataflow, phase 3 violation scan, context stamping) propagates straight out of
		// added() and unwinds past this point, so `stable` is never reached and the put()
		// below never executes on a cancelled run.
		if (stable) {
			manageNoMechanismWriteDiagnostic(program, mechanisms, flow);
			// The snapshot below has to be the LAST of this run's own writes: anything
			// written after it leaves the stored stamp instantly stale, so the skip gate at
			// the top of added() misses on the very next invocation. That used to be a live
			// hazard here -- this block also called AnalyzerRunLog.markCompleted(), an
			// Options write that advances program.getModificationNumber() even when it sets
			// true -> true, so it had to be both ordered before this put() AND gated (on the
			// initial-run `verbose` flag) to stop it bumping the number on every later
			// completed run. grm-6jfp deleted the initial-run policy and that write with it,
			// so the only writes a run performs now are its actual analysis edits and the
			// ordering requirement is trivially met.
			LAST_COMPLETED.put(program, new RunStamp(program.getModificationNumber(), mapPath));
		}
		return true;
	}

	/**
	 * The EOL-comment suffix for a switch site whose bank came from a game descriptor's
	 * {@code bank:} hint (bead grm-hb6.20); empty for every site dataflow resolved itself.
	 */
	private static String hintSuffix(DataflowResult flow, Address addr) {
		SwitchSiteHints.HintNote note = flow.hintNotes().get(addr);
		return note != null && note.applied() ? SwitchSiteHints.HINT_COMMENT_SUFFIX : "";
	}

	/**
	 * The honest-NOTE text for a CALLER-SIDE restore (bead grm-yflf): the call's argument scan
	 * ended on a plain read-back of a live-bank mirror, so the helper commits the bank that was
	 * live at that read. Every clause beyond the read itself is conditional on a check made
	 * here, on the listing and the dataflow result -- never on the shape alone:
	 * <ul>
	 * <li>{@code carriedAcross}: the pairing walk stepped over a call between the read and the
	 * switch, so this is the save/restore idiom around that call;</li>
	 * <li>the read is the ENTRY bank of its function -- straight-line from the function's entry
	 * with no recognized switch site, helper call, or other call on the way ({@link
	 * #readsEntryBank}) -- so each call site of that function already tracks the value (a call to
	 * a non-helper passes the state through unchanged), which is where the number lives;</li>
	 * <li>that function is an INTERRUPT entry, so its entry bank is the interrupted code's
	 * (arbitrary mainline context, bead grm-913) and no number exists on any path.</li>
	 * </ul>
	 * The cell's mirror kind is named from {@code mirrors} so the reader can see WHY the read is
	 * a bank: a write-through shadow the switch helper itself maintains, or a bank-identifying
	 * ROM byte.
	 */
	private static String callerRestoreDetail(Program program, Listing listing,
			DataflowResult flow, Address callAddr, CallSwitch callSwitch, BankMirrors mirrors,
			Set<Address> asyncEntries) {
		// encodingApplied: HelperArgumentRecovery keeps a call-site read-back of a NON-identity
		// encoded cell only when the helper's own transform of the byte was proved to BE that
		// encoding (readBackMatchesReload), and drops it on every other call path (grm-mej.7).
		return restoreDetail(program, listing, flow, callAddr, callSwitch.readBack(), mirrors,
			asyncEntries, "call", true);
	}

	/**
	 * The honest-NOTE text for a DIRECT-SITE restore (bead grm-rd6h): a mechanism write whose own
	 * argument scan ended on a plain read-back of a live-bank mirror -- megaman's {@code d571 LDA
	 * $42 / TAX / STA $C000,X} and wizwarr's {@code ffa6 LDA $00 / STA $8000}, the byte-identical
	 * shape {@link #callerRestoreDetail} already renders at a helper CALL site (grm-yflf), now
	 * reaching the mechanism write itself because the strategies' own direct-site hooks answer
	 * {@code StoredValueScanner.Hooks#isLiveBankMirror} too (see
	 * {@code MemoryLatchBankSwitchStrategy.hooks}). Delegates to the same {@link #restoreDetail}
	 * core with {@code "write"} in place of {@code "call"} -- the wording {@link #callerRestoreDetail}
	 * already uses, reused rather than reinvented, per bead grm-rd6h's instruction.
	 */
	private static String directRestoreDetail(Program program, Listing listing,
			DataflowResult flow, Address siteAddr, StoredValueScanner.ReadBack readBack,
			BankMirrors mirrors, Set<Address> asyncEntries) {
		// A direct write commits the byte it read; nothing proves it applied a non-identity
		// encoding on the way, so such a read-back is never called a restore here (grm-mej.7).
		return restoreDetail(program, listing, flow, siteAddr, readBack, mirrors, asyncEntries,
			"write", false);
	}

	/**
	 * The shared core of {@link #callerRestoreDetail} and {@link #directRestoreDetail} (bead
	 * grm-rd6h): the wording is identical whether the site that re-commits the read-back bank is a
	 * helper CALL or a DIRECT mechanism write -- only the noun naming the site itself differs
	 * ({@code committerNoun}, {@code "call"} or {@code "write"}), so the two callers share every
	 * other clause rather than risking the vocabulary drifting apart. See
	 * {@link #callerRestoreDetail}'s original javadoc (now here) for the per-clause reasoning:
	 * <ul>
	 * <li>{@code carriedAcross}: the pairing walk stepped over a call between the read and the
	 * site, so this is the save/restore idiom around that call;</li>
	 * <li>the read is the ENTRY bank of its function -- straight-line from the function's entry
	 * with no recognized switch site, helper call, or other call on the way ({@link
	 * #readsEntryBank}) -- so each call site of that function already tracks the value (a call to
	 * a non-helper passes the state through unchanged), which is where the number lives;</li>
	 * <li>that function is an INTERRUPT entry, so its entry bank is the interrupted code's
	 * (arbitrary mainline context, bead grm-913) and no number exists on any path.</li>
	 * </ul>
	 * The cell's mirror kind is named from {@code mirrors} so the reader can see WHY the read is
	 * a bank: a write-through shadow the switch helper itself maintains, or a bank-identifying
	 * ROM byte.
	 */
	private static String restoreDetail(Program program, Listing listing, DataflowResult flow,
			Address siteAddr, StoredValueScanner.ReadBack readBack, BankMirrors mirrors,
			Set<Address> asyncEntries, String committerNoun, boolean encodingApplied) {
		Address cell = readBack.cell();
		// What the read-back byte IS depends on the mirror's kind, and the wording must not
		// promote a shadow to the live bank: a write-through shadow holds the last bank
		// committed THROUGH the code that maintains it, which is the live bank only while no
		// switch has bypassed it since (grm-p9y's NMI-tail restores are exactly the case where
		// one has -- and the restore is correct BECAUSE the shadow is stale). A bank-identifying
		// ROM byte cannot go stale: its value is the bank it is read from.
		boolean shadow = mirrors.is(cell, BankMirrors.Kind.WRITE_THROUGH);
		// bead grm-zsxz (design section 5 point 3): the else-branch below words a non-shadow
		// cell as a bank-identifying ROM byte, so a cell that is NEITHER -- a SAVE_SLOT or INPUT
		// cell, which holds a bank by intent rather than mirroring the live one -- must not reach
		// it. A save slot reaches this note only as a CARRIER (readBack.slot()), never as the
		// read-back cell itself; if one ever arrives here as the cell, no restore claim is made.
		if (!shadow && !mirrors.is(cell, BankMirrors.Kind.ROM_IDENTIFYING)) {
			return null;
		}
		// grm-mej.7 (owner ruling 2026-10-03): a NON-identity encoding identifies a bank only on
		// the banks it was verified on, so the claim needs the live bank's membership PROVEN by
		// the tracked state at the read, or stated by a verified game-descriptor hint -- and the
		// wording must say which. Unestablished: no RESTORED claim at all (null).
		BankMirrors.Membership membership =
			mirrors.restoreMembership(cell, readBack.statesAtEveryRead(flow::statesAt));
		if (membership == BankMirrors.Membership.UNPROVEN) {
			// grm-mej.32: a read in its function's entry run holds the bank of whichever call
			// entered it. The joined entry state can lose bits two fully known callers disagree
			// on (cv3 FUN_e935, entered from banks 4 and 26), so judge each caller's state.
			membership = mirrors.restoreMembership(cell, readBack.statesAtEveryRead(
				at -> statesThroughEntryCallers(program, listing, flow, at)));
		}
		if (membership == BankMirrors.Membership.UNPROVEN) {
			return null;
		}
		BankMirrors.IdentifyingEncoding encoding = mirrors.identifyingEncoding(cell);
		boolean encoded = !shadow && encoding != null && !encoding.isIdentity();
		// grm-mej.18: an ALIAS byte needs no re-encoding -- committed as read, the register keeps
		// only the field's bits, and those re-select the image the byte was read from.
		boolean alias = encoded && encoding.isAlias();
		if (encoded && !alias && !encodingApplied) {
			return null;
		}
		// bead grm-mej.21: a joined read-back's claims hold at EACH of its reads.
		boolean joined = readBack.reads().size() > 1;
		String atRead = joined ? "each read" : "the read";
		String thatRead = joined ? "the read on the path taken" : "that read";
		String source;
		if (alias) {
			source = "bank-identifying ROM byte " + cell + " -- a byte that, committed back to " +
				"the bank register as read, re-selects a bank whose window image is identical to " +
				"the one it is read from (" + encoding.describe() + "), so the bank committed is " +
				"the bank live at the read -- " + (membership == BankMirrors.Membership.PROVEN
						? "that the live bank is one this was verified on is PROVEN by the " +
							"tracked state at " + atRead
						: "that the live bank is one this was verified on is HINTED, not " +
							"derived: stated by the game descriptor " +
							mirrors.membershipHint(cell) + " (bank_identifying_offsets)");
		}
		else if (encoded) {
			int step = 1 << encoding.shift();
			source = "bank-identifying ROM byte " + cell + " -- a byte that ENCODES the bank it " +
				"is read from as an index in units of " + step + " banks (" +
				encoding.describe() + ", i.e. bank = " + step + "*byte" +
				(encoding.low() == 0 ? "" : "+" + encoding.low()) + "), which this call's " +
				"helper re-commits through that same encoding, so the bank committed is the " +
				"bank live at the read -- " + (membership == BankMirrors.Membership.PROVEN
						? "that the live bank is one this encoding was verified on is PROVEN by " +
							"the tracked state at " + atRead
						: "that the live bank is one this encoding was verified on is HINTED, " +
							"not derived: stated by the game descriptor " +
							mirrors.membershipHint(cell) + " (bank_identifying_offsets)");
		}
		else {
			source = shadow
					? "write-through bank shadow " + cell + " -- a RAM cell the switch code keeps " +
						"in step with every bank it commits, so the byte read is the last bank " +
						"committed through it"
					: "bank-identifying ROM byte " + cell + " -- a byte whose value is the bank " +
						"it is read from, so the byte read is the bank live at the read";
		}
		StringBuilder text = new StringBuilder();
		text.append("Bank value is RESTORED here, not resolved: this ").append(committerNoun);
		if (joined) {
			// bead grm-mej.21: the pop sits at a join whose every arm pushed its own read of the
			// same cell -- name each read with the span that carried it.
			text.append(" re-commits the bank READ BACK on whichever of ")
					.append(readBack.reads().size()).append(" joining paths ran -- ");
			List<String> arms = new ArrayList<>();
			for (StoredValueScanner.ReadBack arm : readBack.reads()) {
				// bead grm-mej.23: a save-helper arm is one CALL to the helper, whose read is
				// resolved under that call's own state; name the call.
				arms.add(arm.slot() != null && arm.slot().storedVia() != null
						? "at " + arm.readAt() + " (in the save helper called at " +
							arm.slot().storedVia() + ")"
						: "at " + arm.readAt() + " (carried on the stack across control flow " +
							arm.crossBlockPush() + ".." + arm.crossBlockPull() + ")");
			}
			text.append(String.join(" or ", arms)).append(" -- from ").append(source);
		}
		else {
			text.append(" re-commits the bank READ BACK at ").append(readBack.readAt())
					.append(" from ").append(source);
			if (readBack.crossBlockPush() != null) {
				// bead grm-mej.3 increment X1: the pairing crossed a control-flow join (a loop, a
				// diamond), not only -- or not agreeably enough among its paths -- a call, so the
				// wording names the SPAN the byte was carried across rather than a single call.
				text.append(", carried on the stack across control flow ")
						.append(readBack.crossBlockPush()).append("..")
						.append(readBack.crossBlockPull());
			}
			else if (readBack.carriedAcross() != null) {
				text.append(", carried on the stack across the call at ")
						.append(readBack.carriedAcross());
			}
		}
		if (readBack.slot() != null) {
			// bead grm-zsxz increment Z2: the byte travelled through a RAM save slot. Name the
			// slot, both ends, and the named assumption the all-paths writer proof rests on.
			StoredValueScanner.SlotCarrier slot = readBack.slot();
			text.append(", saved into RAM save slot ").append(slot.cell()).append(" at ")
					.append(slot.store());
			if (slot.storedVia() != null) {
				// bead grm-mej.23: the save ran inside a helper the paths call.
				text.append(joined
						? " inside the save helper each path calls"
						: " inside the save helper called at " + slot.storedVia());
			}
			text.append(" and reloaded at ").append(slot.load())
					.append(" (every path between them, and every call crossed, proved free of " +
						"other writers of the slot -- ")
					.append(StoredValueScanner.SlotAssumption.NOTE_WORDING)
					.append(slot.indirectStoresAssumed()
							? "; at least one such store was stepped over)"
							: ")");
		}
		text.append(" -- the save/restore idiom. The bank after this ").append(committerNoun)
				.append(encoded
						? " is the bank " + cell + " identified at " + thatRead
						: " is whatever " + cell + " held at " + thatRead)
				.append(", not a fresh value this analyzer failed to pin down.");
		Function function = program.getFunctionManager().getFunctionContaining(siteAddr);
		// A joined read-back's arms sit in different routines (cv3's shared epilogue), so the
		// entry-of-THIS-function claim below is made only for a single read.
		// A read inside a called save helper (grm-mej.23) is not in this function at all.
		boolean readInHelper = readBack.slot() != null && readBack.slot().storedVia() != null;
		if (!joined && !readInHelper && function != null &&
			readsEntryBank(program, listing, flow, function, readBack.readAt())) {
			text.append(" That read sits at the ENTRY of ").append(function.getName())
					.append(" (nothing switches between its entry and the read), so it is the ")
					.append(shadow ? "shadow as the caller left it" : "bank live on entry");
			if (asyncEntries.contains(function.getEntryPoint())) {
				text.append(" -- and that entry is an INTERRUPT entry, whose bank is the " +
					"interrupted code's: arbitrary mainline context, no number on any path. " +
					"The bank is unchanged from handler entry.");
			}
			else {
				text.append(": each of its call sites' own bank, which those sites already " +
					"track -- the call passes it through unchanged.");
			}
		}
		text.append(" A property of the game, not a gap in analysis.");
		return text.toString();
	}

	/**
	 * Whether {@code readAt} reads the bank live on ENTRY to {@code function}: it is reached from
	 * the function's entry by a straight fall-through line with no recognized switch site, no
	 * helper call, and no other call on the way. Any branch, join, jump or call on the line
	 * declines -- the claim points the unsafe way if some path could switch before the read --
	 * so this is the same discipline {@code SaveRestoreTrampolines.restoresEntryBank} walks
	 * under, forward from the entry instead of backward from the switch.
	 */
	private static boolean readsEntryBank(Program program, Listing listing, DataflowResult flow,
			Function function, Address readAt) {
		Address cursor = function.getEntryPoint();
		for (int i = 0; i < ENTRY_BANK_READ_SCAN; i++) {
			if (cursor.equals(readAt)) {
				return true;
			}
			Instruction instr = listing.getInstructionAt(cursor);
			if (instr == null || instr.getFlowType().isCall() || instr.getFlows().length > 0 ||
				flow.switchResults().containsKey(cursor) || flow.callSwitches().containsKey(cursor)) {
				return false;
			}
			Address next = instr.getFallThrough();
			Instruction nextInstr = next == null ? null : listing.getInstructionAt(next);
			if (nextInstr == null || FlowEdges.isControlFlowJoin(program, nextInstr, instr)) {
				return false;
			}
			cursor = next;
		}
		return false;
	}

	/**
	 * The states at {@code readAt}, split by way in when the read is in its function's entry run
	 * ({@link #readsEntryBank}): the state at every flow source into the entry, each of which
	 * enters with its own bank (bead grm-mej.32). Their join is {@code flow.statesAt(readAt)}, so
	 * this is never less precise. Falls back to {@code flow.statesAt(readAt)} whenever a way in is
	 * not a seen flow edge: an external entry point (vector), a non-flow reference to the entry (a
	 * pointer table), a fall-through into it, or a source with no tracked state.
	 */
	private static List<BankState> statesThroughEntryCallers(Program program, Listing listing,
			DataflowResult flow, Address readAt) {
		List<BankState> plain = flow.statesAt(readAt);
		Function function = program.getFunctionManager().getFunctionContaining(readAt);
		if (function == null || !readsEntryBank(program, listing, flow, function, readAt)) {
			return plain;
		}
		Address entry = function.getEntryPoint();
		if (program.getSymbolTable().isExternalEntryPoint(entry)) {
			return plain;
		}
		Instruction before = listing.getInstructionBefore(entry);
		if (before != null && entry.equals(before.getFallThrough())) {
			return plain;
		}
		List<BankState> split = new ArrayList<>();
		for (Reference ref : program.getReferenceManager().getReferencesTo(entry)) {
			if (!ref.getReferenceType().isFlow()) {
				return plain;
			}
			List<BankState> states = flow.statesAt(ref.getFromAddress());
			if (states.isEmpty()) {
				return plain;
			}
			split.addAll(states);
		}
		return split.isEmpty() ? plain : split;
	}

	/** How far {@link #readsEntryBank} walks from a function's entry before declining. */
	private static final int ENTRY_BANK_READ_SCAN = 16;

	/**
	 * The state a non-forked DIRECT site's annotation is judged and rendered on. A site whose
	 * stop says its own deposit recovered nothing renders as the gap it is: any known bits in
	 * its effect are an in-state ECHO of fields it does not write (grm-dos9.10 -- an MMC1
	 * write-5 commit passes {@code prg_mode} through), and {@code annotateOrWarn} keys its
	 * note/warning choice on "is anything known". {@code NO_DEPOSIT} keeps its echo:
	 * {@code annotateOrWarn} skips it before looking at the state at all.
	 */
	private static BankState directShownState(BankDataflowEngine.SwitchResult switchResult,
			BankState inState, BoardModel board) {
		BankSwitchStrategy.ValueStop stop = switchResult.stop();
		if (stop != BankSwitchStrategy.ValueStop.RESOLVED &&
			stop != BankSwitchStrategy.ValueStop.NO_DEPOSIT) {
			return BankState.unknown();
		}
		return BankAnnotationAdapter.withLayoutMode(switchResult.effect(), inState,
			switchResult.effectMask(), board);
	}

	/** The NOTE at a {@link SecondTierResult#forwardedSites} call (bead grm-ntid). */
	private static final String FORWARDED_ARGUMENT_DETAIL =
		"Bank value is an argument of this function's CALLER: the register this call passes on is " +
			"unchanged since the function's entry, so each caller supplies its own bank and no " +
			"single bank holds here. It is live only inside this function, which switches the bank " +
			"again before it returns; that later switch is judged at its own address.";

	/**
	 * What {@link #classifyCallSite} decided for one non-forked call site: the stop reason the
	 * annotation is classified under, the WARNING text used when that stop warns, and the honest
	 * NOTE detail (null unless the stop is an honest one that carries its own text).
	 */
	record CallVerdict(BankSwitchStrategy.ValueStop stop, String warningText,
			String honestDetail) {
	}

	/**
	 * The board-state bits a helper CALL deposits, for the bank comment to name (grm-1.10.38): the
	 * union of what the helper body's own switch sites deposit. The call's own tally cannot say --
	 * a helper whose effect is a constant state owns its whole mechanism and knows every bit the
	 * state flowing in knew -- so this reads the body sites' final results instead. Falls back to
	 * the tally's mask when the helper or its sites are not known here.
	 */
	private static int callDepositMask(Program program, Instruction instr,
			Map<Function, HelperModel> helpers, DataflowResult flow, CallSwitch callSwitch) {
		HelperModel helper = HelperDiscovery.calledHelper(program, instr, helpers);
		if (helper == null || helper.sites() == null) {
			return callSwitch.depositMask();
		}
		int mask = 0;
		for (Address site : helper.sites()) {
			BankDataflowEngine.SwitchResult sr = flow.switchResults().get(site);
			if (sr != null) {
				mask |= sr.depositMask();
			}
		}
		return mask != 0 ? mask : callSwitch.depositMask();
	}

	/**
	 * Whether the helper this call reaches is a restore stub (grm-bcxx), and if so whether it is
	 * skippable; null when the call has no restore cell or its helper is not a stub.
	 */
	private static Boolean restoreStubSkippable(Program program, Instruction instr,
			Map<Function, HelperModel> helpers, CallSwitch callSwitch) {
		if (callSwitch.restoreCell() == null) {
			return null;
		}
		HelperModel helper = HelperDiscovery.calledHelper(program, instr, helpers);
		return (helper == null || helper.restoreCell() == null) ? null : helper.restoreSkippable();
	}

	/**
	 * Classifies one non-forked call-switch site (the stop reason, WARNING text and honest detail
	 * Phase 2 hands {@link BankAnnotationAdapter#annotateOrWarn}). Pure: everything it needs from
	 * the program arrives as arguments. {@code hintNote} is the site's
	 * {@code flow.hintNotes()} entry (or null); the two suppliers are lazy because
	 * {@code multiValuedText} is only wanted when the fork budget denied the arms and
	 * {@code callerRestoreDetail} only when every earlier test fell through (it may answer null,
	 * meaning the membership premise is unestablished and the site is NOT a restore).
	 */
	static CallVerdict classifyCallSite(CallSwitch callSwitch, SwitchSiteHints.HintNote hintNote,
			Supplier<String> multiValuedText, Supplier<String> callerRestoreDetail) {
		return classifyCallSite(callSwitch, hintNote, multiValuedText, callerRestoreDetail, null);
	}

	/** As above for a call that is not a restore stub, with no dispatch bank table to consult. */
	static CallVerdict classifyCallSite(CallSwitch callSwitch, SwitchSiteHints.HintNote hintNote,
			Supplier<String> multiValuedText, Supplier<String> callerRestoreDetail,
			Boolean restoreStubSkippable) {
		return classifyCallSite(callSwitch, hintNote, multiValuedText, callerRestoreDetail,
			restoreStubSkippable, null);
	}

	/**
	 * As above, for a call whose helper may be a RESTORE STUB (bead grm-bcxx,
	 * {@link HelperModel#restoreStub}): {@code restoreStubSkippable} is null for any other helper
	 * (the generic RESTORED_BANK text, unchanged, since other rows' goldens carry it), else whether
	 * the stub reaches the switch by a conditional branch. A stub's honest detail differs from the
	 * generic one because it does not reload-and-commit unconditionally. Carrying this as a
	 * parameter, resolved by the caller from the helpers map, keeps {@link CallSwitch} and the
	 * engine's call tally untouched.
	 */
	static CallVerdict classifyCallSite(CallSwitch callSwitch, SwitchSiteHints.HintNote hintNote,
			Supplier<String> multiValuedText, Supplier<String> callerRestoreDetail,
			Boolean restoreStubSkippable, Supplier<String> dispatchBankDetail) {
		// ANALYZER_LIMIT, unconditionally, still (bead grm-jqt0's final ruling --
		// superseding this method's own first cut at the bead, which is why this
		// paragraph is worth reading rather than skimming past). This IS the call site
		// where the bank remains genuinely unknown after the call returns, and that
		// unknown-ness is a real, plausibly-fixable gap -- so it STAYS a WARNING. What
		// changes is only the WORDING for one sub-case, because the stock wording is
		// FALSE for it.
		//
		// The sub-case: {@code callSwitch.noInboundArgument()},
		// {@link HelperArgumentRecovery#argumentDefinitelyClobbered}'s syntactic proof
		// that the callee's own prologue redefines the mechanism's register from
		// something other than whatever the caller left there, on every path. zelda2's
		// four {@code FUN_ffc9} call sites are the motivating case: "whose bank argument
		// could not be recovered at this call site" is a lie there, because there IS no
		// argument in play, provably -- A is dead on every path. But that does NOT make
		// the site's outcome any less unknown. After the call, the bank is whatever
		// {@code $0769} (zelda2) or the analogous shadow cell holds, and this analyzer
		// has no idea what that is. That is exactly the class of gap grm-mej's shadow
		// read-back epic exists to close, so it stays counted as one.
		//
		// zelda2's FUN_ffc9 and Bionic Commando's FUN_dca8 (LDA $65, the M13/M14
		// fixture's real-world twin) are the SAME CASE, and this bead deliberately does
		// NOT distinguish them, despite zelda2's $0769 having an external citation
		// (Data Crystal) that $65 lacks. That citation answers "is this a real,
		// understood hardware idiom" -- interesting, and grm-yflf's business -- but it
		// answers nothing about whether THIS analyzer can resolve the byte, which is the
		// only question this ValueStop machinery is allowed to ask. grm-mu7's and
		// M13/M14's framing of bionic's shadow read as "our limitation, not the
		// analyzer's" is UPHELD, not superseded, by this change: the fix here is a
		// wording correction, not a reclassification, so the warning both cases already
		// carried is unchanged.
		//
		// Consequence, load-bearing: the WARNING CENSUS grm-hum and grm-8iy depend on is
		// unchanged by construction. No site's warning/note status moves; rcransom's 15
		// argument-recovery sites naming one helper are exactly as warned as before.
		// zelda2's four sites are expected to stop warning LATER, under fix (B)/grm-yflf,
		// when the relational restore annotation (e.g. "restores the bank from $0769")
		// gives them a real, resolved answer -- not here, and not by softening the stop
		// reason.
		String warningText = callSwitch.noInboundArgument()
				? "Bank state becomes unknown here: call to bank-switch helper " +
					callSwitch.helperName() + ", which takes NO INBOUND ARGUMENT -- its " +
					"own prologue redefines the register its mechanism reads, so there " +
					"is no caller value to recover. The bank is supplied inside the " +
					"helper (typically from a RAM shadow) and is not resolved here."
				// grm-9z9t: "could not be recovered" claims a recovery attempt; these two
				// never made one -- see BankDataflowEngine.ArgumentSought.
				: callSwitch.argumentSought() == ArgumentSought.NO_ARGUMENT_REGISTER
				? "Bank state becomes unknown here: call to bank-switch helper " +
					callSwitch.helperName() + ", which this analyzer models with no " +
					"argument register, so no caller argument was sought at this call " +
					"site; its effect is not resolved here"
				: callSwitch.argumentSought() == ArgumentSought.RE_DERIVED_IN_HELPER
				? "Bank state becomes unknown here: call to bank-switch helper " +
					callSwitch.helperName() + ", whose latched value is re-derived " +
					"inside the helper under this call site's registers (no caller " +
					"argument is consulted), and that derivation did not resolve here"
				: "Bank state becomes unknown here: call to bank-switch helper " +
					callSwitch.helperName() + " whose bank argument could not be " +
					"recovered at this call site";
		// bead grm-ylm6: a call site that IS a second-tier helper's own relay -- the
		// register it reads is a live argument, but one this call's own function never
		// defines; it is supplied by THAT function's caller, one frame further out. Not
		// our limitation, so it is classified SECOND_TIER_ARGUMENT (an honest NOTE, via
		// annotateOrWarn's honestGapMessage) rather than ANALYZER_LIMIT (a WARNING) --
		// see ValueStop#SECOND_TIER_ARGUMENT and CallSwitch#secondTierRelay. warningText
		// above is unused on this path (honestGapMessage answers before it would be
		// read), computed unconditionally only because the noInboundArgument case needs
		// it and the two conditions are independent.
		//
		// bead grm-yflf (the classification half of grm-jqt0's fix (B)): a call site
		// whose helper is a PROVEN no-argument RESTORE entry -- CallSwitch#restoreCell
		// non-null -- names a real, honest fact this analyzer CAN state: the bank after
		// this call is unchanged from whatever the game itself saved at that cell.
		// zelda2's four FUN_ffc9 sites are the motivating case (restores from $0769).
		// Checked after the second-tier test, and the two are not expected to coincide in
		// practice (a relay call forwards a LIVE caller register; a restore call reads a
		// helper-owned save cell) but second tier wins on the off chance they do, since it
		// is the more specific, whole-program-derived fact.
		BankSwitchStrategy.ValueStop callStop;
		String honestDetail = null;
		if (callSwitch.secondTierRelay() && !callSwitch.argumentResolved()) {
			callStop = BankSwitchStrategy.ValueStop.SECOND_TIER_ARGUMENT;
			// grm-wayn: a shadow_commits call that stores its function's inbound
			// register carries its own, accurate text
			if (hintNote != null) {
				honestDetail = hintNote.honestDetail();
			}
		}
		else if (callSwitch.armsDenied() && !callSwitch.argumentResolved()) {
			// grm-wul: the arms resolved but the fork budget refused them -- ours, and
			// named as such rather than folded into the generic argument warning.
			callStop = BankSwitchStrategy.ValueStop.MULTI_VALUED_AT_MERGE;
			warningText = multiValuedText.get();
		}
		else if (callSwitch.restoreCell() != null && !callSwitch.argumentResolved() &&
			hintNote != null &&
			hintNote.honestDetail() != null) {
			// a shadow_commits hint in RESTORE mode names its own cells and reason
			callStop = BankSwitchStrategy.ValueStop.RESTORED_BANK;
			honestDetail = hintNote.honestDetail();
		}
		else if (callSwitch.restoreCell() != null && !callSwitch.argumentResolved() &&
			restoreStubSkippable != null) {
			callStop = BankSwitchStrategy.ValueStop.RESTORED_BANK;
			honestDetail = "Bank value is RESTORED here, not resolved: this call's helper " +
				callSwitch.helperName() + " is a restore stub -- it loads the bank from " +
				callSwitch.restoreCell() + ", a writable RAM cell, and " +
				(restoreStubSkippable
						? "branches to the helper's switch when it is nonzero (when it is zero the " +
							"switch is skipped and the bank is left as it was)"
						: "jumps to the helper's switch") +
				". The bank after this call is therefore whatever was last saved at " +
				callSwitch.restoreCell() + (restoreStubSkippable ? ", or unchanged" : "") +
				" -- a property of the game, not a gap in analysis.";
		}
		else if (callSwitch.restoreCell() != null && !callSwitch.argumentResolved()) {
			callStop = BankSwitchStrategy.ValueStop.RESTORED_BANK;
			honestDetail = "Bank value is RESTORED here, not resolved: this call's helper " +
				callSwitch.helperName() + " is a proven no-argument restore entry -- its " +
				"own prologue reloads the bank directly from " + callSwitch.restoreCell() +
				", a writable RAM cell nothing between that load and the switch touches, " +
				"and commits it unchanged. The bank after this call is therefore whatever " +
				"was last saved at " + callSwitch.restoreCell() + ", not a fresh value this " +
				"analyzer failed to pin down -- a property of the game, not a gap in " +
				"analysis.";
		}
		else if (callSwitch.readBack() != null && !callSwitch.argumentResolved() &&
			(honestDetail = callerRestoreDetail.get()) != null) {
			// bead grm-yflf, the caller-side half: the CALLER read the bank back from a
			// live-bank mirror and handed it, unmodified, to the switch helper --
			// megaman2's `LDA $29 / PHA / JSR c96b / PLA / JSR c000` and the bare
			// `LDA $29 / JSR c000` in its NMI tail. What is committed is the bank live AT
			// THAT READ, a relational fact the annotation states; the two clauses below
			// say what more the listing proves about it (an entry-bank read, an interrupt
			// entry), and nothing is claimed beyond what those checks establish.
			// grm-mej.7: honestDetail was assigned in the condition above -- null there
			// means the membership premise is unestablished, and this branch is skipped.
			callStop = BankSwitchStrategy.ValueStop.RESTORED_BANK;
		}
		else if (!callSwitch.argumentResolved() && dispatchBankDetail != null &&
			callSwitch.argumentSought() == ArgumentSought.RE_DERIVED_IN_HELPER &&
			(honestDetail = dispatchBankDetail.get()) != null) {
			// grm-x2mu: the helper's argument is table[index] and the table is the bank table of
			// a resolved dispatch read with its own index: the bank is one of its live entries.
			// A NOTE saying so; the state is untouched (it stays unknown).
			callStop = BankSwitchStrategy.ValueStop.DISPATCH_BANK_TABLE;
		}
		else {
			callStop = BankSwitchStrategy.ValueStop.ANALYZER_LIMIT;
		}
		return new CallVerdict(callStop, warningText, honestDetail);
	}

	/**
	 * Books one annotation's {@link BankAnnotationAdapter.Marked} outcome: returns 1 when it was a
	 * WARNING (the caller adds that to its count) and records the site in {@code alreadyWarned}
	 * when it carries ANY bookmark. Dedupe on any bookmark, not only a warning: a site whose gap is
	 * honest is still diagnosed, and Phase 3 stacking a second bookmark on it would undo exactly
	 * the reclassification this is for.
	 */
	private static int tally(BankAnnotationAdapter.Marked marked, Address addr,
			Set<Address> alreadyWarned) {
		if (marked.bookmarked()) {
			alreadyWarned.add(addr);
		}
		return marked == BankAnnotationAdapter.Marked.WARNED ? 1 : 0;
	}

	/**
	 * Prints the final state of each traced instruction: the bank BEFORE it runs (one
	 * {@code known/bits} pair per forked state, in hex), and what the engine made of it when it is
	 * a switch or a call that switches. A listed offset that the engine reached nowhere is named
	 * too, since "not reached" and "reached with nothing known" have different causes.
	 */
	private static void traceStates(Program program, DataflowResult flow) {
		Set<Long> missing = new java.util.TreeSet<>(STATE_TRACE.offsets());
		for (Address addr : new java.util.TreeSet<>(flow.stateIn().keySet())) {
			if (!STATE_TRACE.contains(addr)) {
				continue;
			}
			missing.remove(addr.getOffset());
			missing.remove(addr.getOffset() & 0xffff);
			StringBuilder line = new StringBuilder("BST " + addr + " in=");
			for (BankState s : flow.statesAt(addr)) {
				line.append(stateText(s)).append(' ');
			}
			SwitchResult sw = flow.switchResults().get(addr);
			if (sw != null) {
				line.append("switch=").append(stateText(sw.effect())).append(" stop=")
						.append(sw.stop()).append(' ');
			}
			CallSwitch call = flow.callSwitches().get(addr);
			if (call != null) {
				line.append("call=").append(call.helperName()).append(" effect=")
						.append(stateText(call.effect())).append(" after=")
						.append(stateText(call.stateAfter())).append(" argResolved=")
						.append(call.argumentResolved()).append(' ');
			}
			System.out.println(line.append(program.getListing().getInstructionAt(addr)));
		}
		for (long offset : missing) {
			System.out.println("BST " + Long.toHexString(offset) + " not reached");
		}
	}

	private static String stateText(BankState s) {
		return s == null ? "none"
				: Integer.toHexString(s.knownMask()) + "/" + Integer.toHexString(s.bits());
	}

	/**
	 * The WARNING text for a {@link BankSwitchStrategy.ValueStop#MULTI_VALUED_AT_MERGE} site
	 * (bead grm-wul): the value here really is one of several constants selected by a branch
	 * above, every arm resolved, and it is reported unknown only because the path-fork budget
	 * refused to carry the arms forward. Names the count, the values and both caps, so the
	 * population is countable in a dump and an analyst knows exactly what was declined.
	 */
	private static String multiValuedWarning(BoardModel board, List<BankState> arms) {
		List<Integer> effective = new ArrayList<>();
		for (BankState arm : arms) {
			effective.add(board.effective(arm, board.mask()));
		}
		Collections.sort(effective); // the arms come in edge order; the reader wants numeric
		List<String> values = new ArrayList<>();
		for (Integer v : effective) {
			values.add(Integer.toString(v));
		}
		return "Bank state becomes unknown here: the value is one of " + arms.size() +
			" constants selected by a branch above {" + String.join(", ", values) + "} -- " +
			"every arm of the merge resolved, but the path-fork budget (" +
			BankDataflowEngine.MAX_LIVE_FORKS_PER_BLOCK + " live forks per block, " +
			BankDataflowEngine.MAX_FORKS_PER_FUNCTION + " per function) is exhausted, so the " +
			"arms were not carried forward separately and the merge is reported unknown " +
			"(grm-wul MULTI_VALUED_AT_MERGE)";
	}

	/**
	 * Retargets {@code instr}'s references against every whole state live at {@code addr} (bead
	 * grm-wul): a single state everywhere path forking did not reach, or one per arm downstream
	 * of a fork -- and retires the base-space references the overlay ones replaced (bead
	 * grm-bfb). The arm ordering, primacy and retirement rules are
	 * {@link BankAnnotationAdapter#retargetReferences}'s.
	 */
	private BankAnnotationAdapter.Retargeted retargetAll(Program program, ReferenceManager refMgr,
			AddressSpace baseSpace, Instruction instr, BoardModel board,
			Map<String, Set<Integer>> bankUniverse, DataflowResult flow, Address addr,
			Map<String, Integer> placementOverride, TaskMonitor monitor, MessageLog log,
			BankCommentProvenance provenance, OverlayRefProvenance refProvenance,
			LiveBankSets.Plan liveBankSets, Map<Address, String> liveSiteWarnings) {
		List<BankState> states = flow.statesAt(addr);
		if (!liveBankSets.isEmpty()) {
			// bead grm-5tl.20.5: under a live_bank_sets hint, place references for every candidate
			// bank. A local substitute for reference placement only -- never fed back into dataflow.
			LiveBankExpansion.Result expansion = LiveBankExpansion.expand(program, board,
				bankUniverse, placementOverride, liveBankSets, instr, baseSpace, states,
				pruneLiveBankCandidates);
			if (expansion.comment() != null) {
				BankAnnotationAdapter.writeLiveBankSetComment(program.getListing(), addr,
					expansion.comment(), provenance);
			}
			if (expansion.warning() != null) {
				liveSiteWarnings.put(addr, expansion.warning());
			}
			states = expansion.states();
		}
		BankAnnotationAdapter.Retargeted refs = BankAnnotationAdapter.retargetReferences(this, program,
			refMgr, baseSpace, instr, board, bankUniverse, states, placementOverride,
			monitor, log, provenance, refProvenance);
		return refs.plus(
			retargetInlineJumpTableTable(program, refMgr, baseSpace, instr, board, bankUniverse, states,
				addr, placementOverride, monitor, log));
	}

	/**
	 * Bead grm-rnf0: when {@code instr} is a {@code JSR} to a recognized inline-jump-table
	 * dispatcher ({@link InlineJumpTableDispatch#recognizeDispatcher}), resolves that call site's
	 * table's CROSS-WINDOW pointer entries -- those {@link InlineJumpTableDispatchAnalyzer} laid
	 * as pointer data but deliberately left undisassembled, because their base-space reference
	 * names only the HOME occupant of a window the live bank state may not actually have mapped
	 * in -- against the bank state(s) live at this very {@code JSR}
	 * ({@link BankAnnotationAdapter#retargetInlineJumpTablePointers}). Not every instruction
	 * reaches this: a plain {@code JSR} to an ordinary callee, or one whose target is not (yet, or
	 * ever) a recognized dispatcher, costs one cheap shape check and returns immediately.
	 */
	private BankAnnotationAdapter.Retargeted retargetInlineJumpTableTable(Program program,
			ReferenceManager refMgr, AddressSpace baseSpace, Instruction instr, BoardModel board,
			Map<String, Set<Integer>> bankUniverse, List<BankState> states, Address addr,
			Map<String, Integer> placementOverride, TaskMonitor monitor, MessageLog log) {
		if (!"JSR".equals(instr.getMnemonicString())) {
			return BankAnnotationAdapter.Retargeted.NONE;
		}
		Address[] flows = instr.getFlows();
		if (flows.length != 1) {
			return BankAnnotationAdapter.Retargeted.NONE;
		}
		Boolean isDispatcher = InlineJumpTableDispatch.recognizeDispatcher(program, flows[0]);
		if (!Boolean.TRUE.equals(isDispatcher)) {
			return BankAnnotationAdapter.Retargeted.NONE;
		}
		Address tableStart = addr.add(instr.getLength());
		return BankAnnotationAdapter.retargetInlineJumpTablePointers(this, program, refMgr, baseSpace,
			tableStart, board, bankUniverse, states, placementOverride, monitor, log);
	}

	/**
	 * Records the interrupt-exit default (grm-5tl.23) where people and scripts can see it: the
	 * {@link DescriptorHints#INTERRUPT_EXIT_DEFAULT_PROPERTY} program-info property, and an INFO
	 * bookmark on each providing handler's entry. Before this it was only logged, and it reached the
	 * listing only inside a bank comment whose state had unknown bits, so a fully-known program
	 * like Rygar showed no trace of it. Both are cleared first on every round, so a default an
	 * earlier round derived cannot outlive the round that stopped deriving it. The bookmarks use
	 * their own category, which keeps them out of the switch-site bookmarks (one bookmark per
	 * address, type and category) and out of the synthetic dump, which lists only the analyzer's
	 * own category.
	 */
	private void recordInterruptDefault(Program program, InterruptExitDefault.Result def,
			TaskMonitor monitor) throws CancelledException {
		String category = getBookmarkCategory() + " interrupt default";
		BookmarkManager bm = program.getBookmarkManager();
		bm.removeBookmarks(BookmarkType.INFO, category, monitor);
		Options info = program.getOptions(Program.PROGRAM_INFO);
		if (def.isEmpty()) {
			info.removeOption(DescriptorHints.INTERRUPT_EXIT_DEFAULT_PROPERTY);
			return;
		}
		info.setString(DescriptorHints.INTERRUPT_EXIT_DEFAULT_PROPERTY, def.describe(~0));
		Map<Address, List<String>> byEntry = new TreeMap<>();
		for (InterruptExitDefault.FieldDefault f : def.fields()) {
			byEntry.computeIfAbsent(f.entry(), k -> new ArrayList<>())
					.add(f.name() + "=" + f.value());
		}
		for (Map.Entry<Address, List<String>> e : byEntry.entrySet()) {
			bm.setBookmark(e.getKey(), BookmarkType.INFO, category, "Interrupt-exit default " +
				String.join(", ", e.getValue()) + ": every exit of every interrupt handler leaves " +
				"this value, so it is assumed wherever the bank state is otherwise unknown. A " +
				"fallback, not a fact.");
		}
	}

	/**
	 * Category for the "declared a mechanism but observed no write" diagnostic bookmark.
	 * Deliberately distinct from {@link #getBookmarkCategory()} so the single
	 * program-level diagnostic can be set/retracted unambiguously; it is still a
	 * {@link BookmarkType#WARNING} so tooling that counts warnings by type sees it.
	 */
	private static final String NO_WRITE_CATEGORY = "no bank-switch write observed";

	/**
	 * On a settled (fixpoint-stable) run, reconcile the "board declares a bank-switch
	 * mechanism but no mechanism write was observed anywhere" diagnostic. The concern
	 * (grm-9oz) is silence: some real ROMs (Contra/UxROM, Dragon Ball 3/Bandai FCG) load
	 * with the correct overlay layout yet the forward dataflow never classifies any store
	 * as a mechanism write -- so no bank comments, no cross-bank refs, and, before this,
	 * no warning either.
	 *
	 * <p>The zero can be transient: the analyzer re-runs to a whole-program fixpoint and is
	 * re-triggered whenever another analyzer later disassembles the switch routine. So this
	 * only fires on the settled run, and it <em>retracts</em> itself if a later settled run
	 * does observe a write -- i.e. the diagnostic reflects the settled state, not any
	 * intermediate round. The bookmark is anchored at the image base (a stable,
	 * non-switch-site address) so set and retract target the same one.
	 */
	private void manageNoMechanismWriteDiagnostic(Program program,
			List<ConfiguredMechanism> mechanisms, DataflowResult flow) {
		BookmarkManager bm = program.getBookmarkManager();
		Address at = program.getImageBase();
		boolean observedWrite =
			!flow.switchResults().isEmpty() || !flow.callSwitches().isEmpty();
		if (observedWrite) {
			Bookmark stale = bm.getBookmark(at, BookmarkType.WARNING, NO_WRITE_CATEGORY);
			if (stale != null) {
				bm.removeBookmark(stale);
			}
			return;
		}
		String strategies = mechanisms.stream()
				.map(m -> m.strategy().strategyName())
				.distinct()
				.collect(Collectors.joining(", "));
		String msg = "Board declares " + mechanisms.size() + " bank-switch mechanism(s) [" +
			strategies + "] but no mechanism write was observed in analyzed code; no bank " +
			"annotations were produced. The switch routine may be unreached (e.g. entered " +
			"only via an indirect/table jump auto-analysis did not disassemble).";
		bm.setBookmark(at, BookmarkType.WARNING, NO_WRITE_CATEGORY, msg);
		// info, NOT warn, even though this is a real finding -- the WARNING BOOKMARK set
		// immediately above is the durable record, and it carries this same text. Routing the
		// echo through the MessageLog too would pop the analysis dialog on every settled run
		// of any program that trips this, which is exactly the annoyance grm-olp was filed
		// about; grm-olp gated this line for that reason and grm-6jfp keeps the decision.
		// Not hypothetical: db3 trips it (tools/banktest/realrom/expected/db3.dump:27).
		// THE RULE: when a site already sets a WARNING bookmark carrying the same message,
		// the log echo is info. Reserve warn for findings with no other durable record.
		AnalyzerLog.info(this, getClass().getSimpleName() + ": " + msg);
	}

}
