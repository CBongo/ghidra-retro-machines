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

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

import com.google.gson.JsonObject;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.util.importer.MessageLog;
import ghidra.framework.options.Options;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.data.Pointer;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Bookmark;
import ghidra.program.model.listing.BookmarkManager;
import ghidra.program.model.listing.BookmarkType;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceManager;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.CancelledException;
import ghidra.util.exception.InvalidInputException;
import ghidra.util.task.TaskMonitor;

import static retromachines.dataflow.HelperDiscovery.calledHelper;
import static retromachines.dataflow.HelperDiscovery.reachableEntries;

import retromachines.banking.BankDataflowEngine.DataflowResult;
import retromachines.banking.BankDataflowEngine.SwitchResult;
import retromachines.banking.BoardDescriptorModel.BankWrap;
import retromachines.banking.BoardDescriptorModel.BoardModel;
import retromachines.banking.BoardDescriptorModel.BoardModel.BankedWindow;
import retromachines.banking.BoardDescriptorModel.Bounded;
import retromachines.banking.BoardDescriptorModel.ComputedWindowModel;
import retromachines.banking.BoardDescriptorModel.FieldSpec;
import retromachines.banking.BoardDescriptorModel.ModeWindowModel;
import retromachines.banking.BoardDescriptorModel.OccupantModel;
import retromachines.banking.BoardDescriptorModel.WindowModel;
import retromachines.dataflow.HelperDiscovery.HelperModel;

import retromachines.support.AnalyzerCommentRecord;
import retromachines.support.AnalyzerLog;
import retromachines.support.AnnotationGuard;
import retromachines.banking.strategy.BankStrategyRegistry;
import retromachines.banking.strategy.BankSwitchStrategy;
import retromachines.descriptor.DescriptorExpressions;
import retromachines.descriptor.DescriptorHints;
import retromachines.dataflow.HelperDiscovery;
import retromachines.dispatch.InlineJumpTableDispatch;
import retromachines.dispatch.InlineJumpTableDispatchAnalyzer;
import retromachines.nes.NesRomLoader;
import retromachines.descriptor.OverlayNaming;
import retromachines.recovery.RecoveredBlockNames;
import retromachines.dispatch.SelectRows;
import retromachines.dispatch.SplitDispatchTableAnalyzer;
import retromachines.dispatch.SwitchSiteHints;
/**
 * The Ghidra mutation/annotation adapter for {@code BoardBankAnalyzer}'s completed dataflow:
 * EOL comment annotation of resolved bank-switch sites, function-level bank-state summaries
 * and call-site requirement violation warnings, cross-bank reference retargeting into overlay
 * spaces, and {@code banking.context_register} stamping.
 *
 * <p>Extracted verbatim from {@code BoardBankAnalyzer}'s "Annotation", "Function-level
 * bank-state summaries", "Reference retargeting" and "Context stamping" sections without
 * behavior change (bead grm-ft8 increment 4, from QR-12), taken before increment 3 ("dataflow
 * engine returning facts") because the dependency runs one way: this code reads the dataflow
 * engine's output ({@link DataflowResult}, {@link SwitchResult}, {@link HelperModel}), and the
 * dataflow engine never calls back into this one. One holder, not four files, following
 * {@link BoardDescriptorModel} and {@link BankStrategyRegistry}'s precedent in this package.
 *
 * <p>The one non-mechanical change every method here shares with {@link BankStrategyRegistry}:
 * several log through {@link AnalyzerLog#warn}/{@code info}/{@code debug}, whose first
 * parameter is the {@link ghidra.app.services.Analyzer} doing the logging -- that used to be
 * {@code this}, and is now threaded in as a leading {@code analyzer} parameter. Two methods
 * ({@code annotateOrWarn}, {@code annotateBankRequirementViolations}) also call
 * {@code BoardBankAnalyzer.getBookmarkCategory()}, a protected, overridable instance method not
 * expressible through the generic {@code Analyzer} interface, so {@code analyzer} is typed
 * {@link BoardBankAnalyzer} here rather than {@code Analyzer} at those two call sites.
 * {@code helperArgumentCallSites} no longer needs a threaded receiver for this reason:
 * {@code calledHelper} became {@code static} as of grm-shnf step 2 and is referenced here via
 * {@code import static} instead. {@code reachableEntries} is a static
 * helper, referenced here via {@code import static} so the call sites themselves are
 * byte-identical to their originals; it moved to
 * {@link HelperDiscovery} with the rest of the Helper-call-propagation section's discovery half
 * (bead grm-shnf step 3). {@code findModeWindowInstance}
 * moved here with "Reference retargeting" but is also called from
 * {@code BankDataflowEngine.clampToResidence} -- the one place this increment's own code is
 * called back INTO from the dataflow side; that call site was qualified
 * {@code BankAnnotationAdapter.findModeWindowInstance(...)} and {@code findModeWindowInstance}
 * widened from {@code private} to package-private to allow it.
 */
public final class BankAnnotationAdapter {

	private BankAnnotationAdapter() {
	}

	// ------------------------------------------------------------------
	// Annotation
	// ------------------------------------------------------------------

	/** What {@link #annotateOrWarn} did at one site, for the caller's tallies. */
	enum Marked {
		/** An EOL bank annotation was written; no bookmark. */
		ANNOTATED,
		/**
		 * A WARNING bookmark: a gap that is OUR limitation, and worth fixing. Also carries an
		 * EOL gap comment ({@link #GAP_MARKER}) unless the state knew something and a bank
		 * comment was written instead ({@code warnDespiteKnowledge}).
		 */
		WARNED,
		/** A NOTE bookmark plus an EOL gap comment: a gap that is HONEST, and not a defect. */
		NOTED,
		/**
		 * Nothing was written: the site deposits nothing by design
		 * ({@link BankSwitchStrategy.ValueStop#NO_DEPOSIT}), so there is neither a bank to
		 * comment nor a gap to bookmark (bead grm-pdd6).
		 */
		SKIPPED;

		/** Whether a bookmark was placed, i.e. this site is already diagnosed. */
		boolean bookmarked() {
			return this == WARNED || this == NOTED;
		}
	}

	/**
	 * What a caller says about one switch site to {@link #annotateOrWarn}; each component is
	 * documented there. {@code viaHelper} null for a direct switch, {@code honestDetail} null to
	 * keep the generic honest-gap text, {@code commentSuffix} empty for none.
	 */
	public record Annotation(String viaHelper, String warning, BankSwitchStrategy.ValueStop stop,
			BankCommentProvenance provenance, boolean warnDespiteKnowledge, String honestDetail,
			String commentSuffix, int depositMask, BankState inState) {

		/**
		 * Without a deposit mask (0) or in-state (null): the comment then lists known bits, as
		 * before grm-1.10.38.
		 */
		public Annotation(String viaHelper, String warning, BankSwitchStrategy.ValueStop stop,
				BankCommentProvenance provenance, boolean warnDespiteKnowledge, String honestDetail,
				String commentSuffix) {
			this(viaHelper, warning, stop, provenance, warnDespiteKnowledge, honestDetail,
				commentSuffix, 0, null);
		}
	}

	/**
	 * Records one recovered switch site: an EOL annotation when at least one tracked bank
	 * bit is known, or a bookmark otherwise -- the impossible-bank diagnostic when recovery
	 * pinned down a bank the image has no slice for ({@link #impossibleBank}), else the
	 * caller's {@code warning}.
	 * <p>
	 * <b>An unrecovered value is not automatically a warning</b> (bead {@code grm-3ou} part 1).
	 * {@code stop} says WHY nothing resolved, and two of its answers are HONEST: the value is
	 * genuinely produced at runtime, or it is the argument of the helper this site sits inside.
	 * Neither is a defect and neither is actionable, so they are recorded as
	 * {@link BookmarkType#NOTE} -- the same WARNING/NOTE split
	 * {@code C64DecryptLoopAnalyzer} already makes. What is left under WARNING is the population
	 * that IS our limitation, which is what makes the warning count usable as a progress metric
	 * for the first time.
	 * <p>
	 * <b>A fourth answer is not a gap at all</b> (bead grm-pdd6):
	 * {@link BankSwitchStrategy.ValueStop#NO_DEPOSIT} says the site deposits nothing by design and
	 * echoes the in-state, so no recovery was attempted here and neither a comment nor a bookmark
	 * belongs on it. It is tested FIRST, ahead of the knownMask questions, because the state at
	 * such a site describes the previous site rather than this one -- see the comment at the top
	 * of the body.
	 * <p>
	 * The impossible-bank case stays a WARNING regardless of {@code stop}: a bank number the
	 * image cannot satisfy was RECOVERED, so it is a value-recovery defect no matter what the
	 * scan would have said had it failed instead.
	 * <p>
	 * <b>{@code warnDespiteKnowledge}</b> (bead grm-4bgh.5): bookmark the WARNING even when
	 * {@code state} does know something, and still write the comment.
	 * <p>
	 * The default rule -- warn iff NOTHING is known -- reads "is there anything to
	 * say here", which was the same question as "did recovery succeed" while a call site
	 * produced one undifferentiated deposit. A multi-deposit helper separates them: it can
	 * establish a select register from its own constant, so something IS known, while the
	 * caller's argument -- the thing the warning is about, and the thing the grm-nqxt census
	 * counts -- was not recovered at all. The two facts are not alternatives, so this path
	 * emits both: the WARNING says the argument was not recovered, and the comment says what
	 * the helper's body established regardless.
	 * <p>
	 * {@code Marked.WARNED} is returned in that case even though a comment was also written,
	 * because both of that value's consumers want exactly that: the warning COUNT should
	 * include this site, and {@code alreadyWarned} should dedupe it. The impossible-bank check
	 * still runs first and still wins -- an impossible recovered bank is a different and
	 * stronger diagnosis than an unrecovered argument.
	 * <p>
	 * <b>{@code honestDetail}</b> (bead grm-yflf): the text an honest NOTE gets when {@code stop}
	 * classifies to one, IN PLACE OF {@link #honestGapMessage}'s generic, stop-keyed text.
	 * {@code null} keeps the generic text.
	 * <p>
	 * This exists because {@link BankSwitchStrategy.ValueStop#RESTORED_BANK}'s honest claim is
	 * inherently PER-SITE -- it names the specific memory cell the helper restores the bank
	 * from, which {@link #honestGapMessage} cannot know (it is keyed on the enum constant alone,
	 * the same shape every other {@code ValueStop} case already uses and correctly needs no
	 * per-site data for). The caller ({@code BoardBankAnalyzer}) already has the cell address in
	 * hand -- it is what proved {@code RESTORED_BANK} in the first place -- so it builds the full
	 * message and passes it straight through, the same way it already builds {@code warning} for
	 * the WARNING path.
	 * <p>
	 * <b>{@code commentSuffix}</b> (bead grm-hb6.20) is appended to a {@code bank ->} comment
	 * it writes: {@link SwitchSiteHints#HINT_COMMENT_SUFFIX} where the bank came
	 * from a game descriptor's {@code bank:} hint rather than from dataflow, so a reader can tell
	 * a stated value from a derived one. Empty writes nothing extra.
	 */
	public static Marked annotateOrWarn(BoardBankAnalyzer analyzer, Program program, Listing listing,
			Address addr, BankState state, BoardModel board,
			Map<String, Set<Integer>> bankUniverse, Annotation annotation) {
		String viaHelper = annotation.viaHelper();
		String warning = annotation.warning();
		BankSwitchStrategy.ValueStop stop = annotation.stop();
		BankCommentProvenance provenance = annotation.provenance();
		boolean warnDespiteKnowledge = annotation.warnDespiteKnowledge();
		String honestDetail = annotation.honestDetail();
		String commentSuffix = annotation.commentSuffix();
		int depositMask = annotation.depositMask();
		BankState inState = annotation.inState();
		// Before every other test, including the knownMask ones: a site that deposits nothing
		// by design is not describable by this method's vocabulary at all. Its state is the
		// state that flowed IN, so "is anything known" answers a question about the PREVIOUS
		// site, and both answers are wrong here -- known bits would render a bank comment
		// crediting this write with them, and no known bits raises the "genuinely
		// undeterminable value" warning about a recovery that never ran (bead grm-pdd6).
		if (stop == BankSwitchStrategy.ValueStop.NO_DEPOSIT) {
			return Marked.SKIPPED;
		}
		if (state.knownMask() != 0 && warnDespiteKnowledge) {
			Impossible impossible = impossibleBank(board, state, bankUniverse);
			if (impossible != null) {
				setBookmarkClearingOther(analyzer, program, addr, BookmarkType.WARNING,
					impossible.message());
				annotateGap(listing, addr, IMPOSSIBLE_GAP, viaHelper, provenance);
				return Marked.WARNED;
			}
			if (honestDetail != null) {
				// grm-mej.7: the unrecovered argument is an HONEST restore (the caller read the
				// bank back and the helper re-commits it -- rcransom's FUN_fed1 sites), so the
				// bookmark is the NOTE the same site gets on a single-deposit helper, not the
				// WARNING. The comment still renders what the helper's own body established
				// (fed1's select constant), exactly as on the warning path below. Only the
				// call-site restore branches pass honestDetail with warnDespiteKnowledge, so no
				// other classification moves.
				setBookmarkClearingOther(analyzer, program, addr, BookmarkType.NOTE, honestDetail);
				annotateBankSwitch(listing, addr, state, board, bankUniverse, viaHelper, provenance,
					commentSuffix, depositMask, inState);
				return Marked.NOTED;
			}
			setBookmarkClearingOther(analyzer, program, addr, BookmarkType.WARNING, warning);
			// The one bookmarked exit that writes a bank comment, not a gap comment: the state
			// DOES know something, and that comment is where the reader learns it. The WARNING
			// carries the unrecovered-argument half on its own (see the javadoc).
			annotateBankSwitch(listing, addr, state, board, bankUniverse, viaHelper, provenance,
					commentSuffix, depositMask, inState);
			return Marked.WARNED;
		}
		if (state.knownMask() == 0) {
			String honest = honestDetail != null ? honestDetail : honestGapMessage(stop);
			if (honest != null) {
				setBookmarkClearingOther(analyzer, program, addr, BookmarkType.NOTE, honest);
				annotateGap(listing, addr, "NOTE: " + gapKind(stop), viaHelper, provenance);
				return Marked.NOTED;
			}
			setBookmarkClearingOther(analyzer, program, addr, BookmarkType.WARNING, warning);
			annotateGap(listing, addr, "WARNING: " + gapKind(stop), viaHelper, provenance);
			return Marked.WARNED;
		}
		Impossible impossible = impossibleBank(board, state, bankUniverse);
		if (impossible != null) {
			setBookmarkClearingOther(analyzer, program, addr, BookmarkType.WARNING,
				impossible.message());
			annotateGap(listing, addr, IMPOSSIBLE_GAP, viaHelper, provenance);
			return Marked.WARNED;
		}
		annotateBankSwitch(listing, addr, state, board, bankUniverse, viaHelper, provenance,
					commentSuffix, depositMask, inState);
		return Marked.ANNOTATED;
	}

	/**
	 * The state a DIRECT switch's comment renders (bead grm-dos9.3): the site's own deposit, plus
	 * the board's layout-mode field as the in-state knows it, where this mechanism does not own
	 * the mode. On a mode-varying board the mode decides which window the bank field feeds, so it
	 * is part of the meaning of the write -- cv3's {@code e2dc} ({@code STA $5116}) rendered
	 * {@code prg_mode} as "assumed from initial" although the dataflow knew it was 2.
	 * <p>
	 * Only alongside knowledge the site itself has: a deposit that resolved nothing is returned
	 * unchanged, so the in-state's mode can never turn a genuinely undeterminable write's WARNING
	 * into a comment ({@link #annotateOrWarn} keys that choice on "is anything known").
	 */
	static BankState withLayoutMode(BankState deposit, BankState inState, int effectMask,
			BoardModel board) {
		if (board.modeField() == null || deposit.knownMask() == 0 || inState == null) {
			return deposit;
		}
		int mode = board.modeField().positionedMask() & ~effectMask & inState.knownMask();
		if (mode == 0) {
			return deposit;
		}
		return new BankState(deposit.knownMask() | mode,
			(deposit.bits() & ~mode) | (inState.bits() & mode));
	}

	/**
	 * Reports the layout-mode lock (bead grm-dos9.6) in the listing and the program properties.
	 * <ul>
	 * <li><b>Rejected</b> (owner ruling 2026-10-11: a wrong lock is significant enough to tell the
	 * user): one WARNING per write whose KNOWN mode bits contradict the lock, plus a NOTE at the
	 * write it was formed from. The engine has already discarded the lock and rerun without it;
	 * this reports that the "mode never changes after reset" premise failed -- either the game
	 * really switches modes or a write was resolved wrongly, both worth a human look.</li>
	 * <li><b>Held</b>: a NOTE at each write whose mode bits the analyzer could not resolve, where
	 * the engine ASSUMED the locked value (owner ruling 2026-10-11), so the assumption is visible
	 * at the site it was made.</li>
	 * <li><b>Layout-mode mismatch</b> (bead grm-ic5): when the loader published a layout mode
	 * ({@link DescriptorHints#LAYOUT_MODE_PROPERTY}) and so created only that mode's overlay
	 * blocks, a WARNING at the lock's source if a held lock names a DIFFERENT mode, or if the lock
	 * was rejected (the game may switch modes). It names the fixes. This is what makes MMC1's
	 * assumed power-on mode self-correcting: an unlisted title that runs another mode is told,
	 * instead of quietly losing the blocks its references need.</li>
	 * </ul>
	 * {@link DescriptorHints#DETECTED_PRG_MODE_PROPERTY} carries the locked value while the lock
	 * holds and is removed otherwise. The bookmarks live in their own category, cleared on every
	 * round, so a stale one cannot outlive the round that raised it, and one can never replace (or
	 * be replaced by) an ordinary switch-site bookmark at the same address -- Ghidra keeps a single
	 * bookmark per (address, type, category). Returns the number of WARNINGs raised.
	 */
	static int annotateModeLock(BoardBankAnalyzer analyzer, Program program, BoardModel board,
			BankDataflowEngine.ModeLock lock, TaskMonitor monitor) throws CancelledException {
		String category = analyzer.getBookmarkCategory() + " mode lock";
		BookmarkManager bm = program.getBookmarkManager();
		bm.removeBookmarks(BookmarkType.WARNING, category, monitor);
		bm.removeBookmarks(BookmarkType.NOTE, category, monitor);
		Options info = program.getOptions(Program.PROGRAM_INFO);
		FieldSpec field = board.modeField();
		if (lock == null || field == null) {
			info.removeOption(DescriptorHints.DETECTED_PRG_MODE_PROPERTY);
			return 0;
		}
		int locked = field.valueIn(lock.state().bits());
		String origin = "code reached from reset only ever sets " + field.name() + "=" + locked +
			" (first at " + lock.source() + ")";
		// grm-ic5: the loader may have dropped every other layout's overlay blocks on the strength
		// of a known -- or, on MMC1, ASSUMED -- layout mode. This lock is the analysis's own
		// verdict on the same question, arriving too late to stop the load but in time to say so.
		Integer loadedMode = DescriptorHints.readLayoutMode(program);
		String reimport = " Re-import with a per-game descriptor (machines/games/<title>.yaml) " +
			"stating the right mode, or with the NES loader option '" +
			NesRomLoader.ASSUME_LAYOUT_MODE_OPTION_NAME + "' unchecked.";
		if (!lock.rejected()) {
			info.setString(DescriptorHints.DETECTED_PRG_MODE_PROPERTY, Integer.toString(locked));
			for (Address site : lock.assumed()) {
				bm.setBookmark(site, BookmarkType.NOTE, category, field.name() + " assumed to stay " +
					locked + " here: this write's " + field.name() + " bits could not be resolved, and " +
					origin + ". Not verified at this site.");
			}
			if (loadedMode != null && loadedMode != locked) {
				bm.setBookmark(lock.source(), BookmarkType.WARNING, category, "Layout mode " +
					"mismatch: this program was loaded with " + field.name() + "=" + loadedMode +
					" and the other modes' overlay blocks were not created, but " + origin +
					". References into the blocks that mode needs cannot resolve." + reimport);
				return 1;
			}
			return 0;
		}
		if (loadedMode != null) {
			bm.setBookmark(lock.source(), BookmarkType.WARNING, category, "Layout mode " +
				"mismatch: this program was loaded with " + field.name() + "=" + loadedMode +
				" and the other modes' overlay blocks were not created, but its " + field.name() +
				" writes disagree (" + lock.contradictions() + "), so it may switch modes at " +
				"runtime. If it does, give it a per-game descriptor with " +
				"'banking: layout_mode_varies: true', or re-import with the NES loader option '" +
				NesRomLoader.ASSUME_LAYOUT_MODE_OPTION_NAME + "' unchecked.");
		}
		info.removeOption(DescriptorHints.DETECTED_PRG_MODE_PROPERTY);
		for (Address site : lock.contradictions()) {
			BankDataflowEngine.ModeWrite w = lock.writes().get(site);
			String what = w.resolved()
					? "writes " + field.name() + "=" + field.valueIn(w.effect().bits())
					: "writes " + field.name() + " bits that differ from it";
			bm.setBookmark(site, BookmarkType.WARNING, category, field.name() + " lock rejected: " +
				origin + ", but this site " + what + ". Analysis was rerun without the lock. Either " +
				"the game switches " + field.name() + " after reset, or this write was resolved " +
				"wrongly.");
		}
		bm.setBookmark(lock.source(), BookmarkType.NOTE, category, field.name() + "=" + locked +
			" was locked from the writes reached from reset and then contradicted at " +
			lock.contradictions() + "; the lock was discarded and analysis rerun without it.");
		return lock.contradictions().size() + (loadedMode != null ? 1 : 0);
	}

	/**
	 * Sets this analyzer's bookmark at {@code addr}, first removing a bookmark of the OTHER type
	 * (WARNING vs. NOTE) this method's own category may have left there on an EARLIER, less
	 * informed round (bead grm-rd6h).
	 * <p>
	 * <b>Why this is needed now, though {@code setBookmark} has always been called this way.</b>
	 * A site's classification can flip between two settled rounds of the SAME headless run: bank
	 * mirrors (grm-mej.2) are derived from pass 1's switch sites and only handed to strategies
	 * before pass 2, so a round that reaches a mirror-dependent site (a call-site restore,
	 * grm-yflf; or, as of grm-rd6h, a DIRECT-site one) before the mirror it depends on is itself
	 * disassembled and recognized answers ANALYZER_LIMIT and bookmarks a WARNING; a LATER round,
	 * once the mirror is known, answers RESTORED_BANK and bookmarks a NOTE. {@code setBookmark}
	 * only ever replaces a bookmark of the SAME type at the SAME address+category -- Ghidra keeps
	 * both when the type differs -- so without this, the stale WARNING survives forever alongside
	 * the new NOTE: {@code tools/banktest/dump/RealRomDump.java} counts live bookmarks by type, so this
	 * showed up as a warnings count that would not go down and a notes count inflated by exactly
	 * the sites that flipped (measured on megaman's {@code d571} and ironsword's {@code 040a}
	 * real-ROM rows). {@link BankCommentProvenance}'s sweep already retracts a stale EOL COMMENT
	 * the same way across rounds; this is the bookmark-side counterpart, scoped to this one
	 * analyzer's own category so it cannot touch another analyzer's (or
	 * {@code manageNoMechanismWriteDiagnostic}'s differently-categorized) bookmarks.
	 */
	private static void setBookmarkClearingOther(BoardBankAnalyzer analyzer, Program program,
			Address addr, String type, String message) {
		BookmarkManager bm = program.getBookmarkManager();
		String other = type.equals(BookmarkType.WARNING) ? BookmarkType.NOTE : BookmarkType.WARNING;
		Bookmark stale = bm.getBookmark(addr, other, analyzer.getBookmarkCategory());
		if (stale != null) {
			bm.removeBookmark(stale);
		}
		bm.setBookmark(addr, type, analyzer.getBookmarkCategory(), message);
	}

	/**
	 * Removes every WARNING and NOTE bookmark in this analyzer's own category at an address NOT
	 * in {@code bookmarkedThisRound}, returning the addresses retracted (bead grm-mej.26).
	 * <p>
	 * The bookmark-side counterpart of {@link BankCommentProvenance#sweep}. A site's outcome can
	 * improve between two rounds of the same run: synthetic {@code nesmmc3mirrortest}'s
	 * {@code e2dc} WARNs in round 1, while {@code JSR $A000} is still a base-space flow, and
	 * resolves cleanly in round 2 once the call is retargeted into its overlay (grm-mej.24). The
	 * clean exit writes a comment and no bookmark, and {@link #setBookmarkClearingOther} only
	 * swaps one bookmark type for the other, so the round-1 WARNING outlived the round that
	 * raised it and inflated every bookmark count read from the program. A site that stops being
	 * a switch site at all, or a requirement violation a later round no longer finds, went stale
	 * the same way.
	 * <p>
	 * Must run after Phase 3, the last writer of this category in a round, with every address
	 * either phase bookmarked. The mode-lock bookmarks live in their own category and clear
	 * themselves ({@link #annotateModeLock}). Write-free on a settled program.
	 */
	static List<Address> retractStaleBookmarks(BoardBankAnalyzer analyzer, Program program,
			Set<Address> bookmarkedThisRound, TaskMonitor monitor) throws CancelledException {
		BookmarkManager bm = program.getBookmarkManager();
		String category = analyzer.getBookmarkCategory();
		List<Bookmark> stale = new ArrayList<>();
		for (String type : List.of(BookmarkType.WARNING, BookmarkType.NOTE)) {
			Iterator<Bookmark> it = bm.getBookmarksIterator(type);
			while (it.hasNext()) {
				monitor.checkCancelled();
				Bookmark b = it.next();
				if (b.getCategory().equals(category) && !bookmarkedThisRound.contains(b.getAddress())) {
					stale.add(b);
				}
			}
		}
		// Removed after the walk, not during it: the iterator reads the live table.
		Set<Address> retracted = new TreeSet<>();
		for (Bookmark b : stale) {
			retracted.add(b.getAddress());
			bm.removeBookmark(b);
		}
		return new ArrayList<>(retracted);
	}

	/**
	 * Records one switch site that PATH FORKING carried forward as several states (bead grm-wul):
	 * one EOL comment naming every arm's state, in arm order, joined by {@code " | "} --
	 * {@code bank -> 1 (bank=1) | 2 (bank=2) [path fork: 2 arms]}. Each arm is rendered exactly as
	 * {@link #annotateBankSwitch} would render it alone, so a single-arm comment and a forked one
	 * read the same vocabulary. The impossible-bank check runs per arm and wins, as it does for a
	 * single value: a fork that recovered a bank the image has no slice for is a value-recovery
	 * defect on that arm, not a fact about the merge.
	 */
	static Marked annotateForked(BoardBankAnalyzer analyzer, Program program, Listing listing,
			Address addr, List<BankState> arms, BoardModel board,
			Map<String, Set<Integer>> bankUniverse, String viaHelper,
			BankCommentProvenance provenance, int depositMask, BankState inState) {
		List<String> heads = new ArrayList<>();
		for (BankState arm : arms) {
			Impossible impossible = impossibleBank(board, arm, bankUniverse);
			if (impossible != null) {
				program.getBookmarkManager().setBookmark(addr, BookmarkType.WARNING,
					analyzer.getBookmarkCategory(), impossible.message());
				annotateGap(listing, addr, IMPOSSIBLE_GAP, viaHelper, provenance);
				return Marked.WARNED;
			}
			heads.add(bankCommentBody(arm, board, bankUniverse, "", depositMask, inState));
		}
		String via = viaHelper == null ? "" : " via " + viaHelper;
		String comment = "bank -> " + String.join(" | ", heads) + via + " [path fork: " +
			arms.size() + " arms]";
		if (board.modeField() != null) {
			comment += " [switch-value flow]";
		}
		writeBankComment(listing, addr, comment, provenance);
		return Marked.ANNOTATED;
	}

	/**
	 * The idempotence key of a GAP comment -- the EOL annotation every bookmarked switch site
	 * carries alongside its bookmark (bead grm-3ou part 2), so an unresolved site is visible in
	 * the listing itself rather than only in the bookmark table. Reads as the unresolved
	 * counterpart of {@link #BANK_MARKER}'s vocabulary: {@code bank ? via FUN_c000 [WARNING:
	 * analyzer limit]} beside {@code bank -> 5 (bank=5) via FUN_c000}.
	 * <p>
	 * <b>Deliberately NOT a {@code bank ->} comment, and must never contain that substring.</b>
	 * Every dump, probe and fixture criterion in this repo reads a {@code bank ->} EOL comment as
	 * "a switch was RESOLVED here" -- {@code RealRomDump}'s {@code count bankComments},
	 * {@code VerifyBankTest}'s many {@code !eol(x).contains("bank ->")} criteria at warned sites,
	 * {@code BankConsumerProbe}, {@code AssertBankOrderIndependence}. A gap comment sharing that
	 * marker would inflate the resolved-site metric by exactly the population it is supposed to
	 * be distinct from. The two markers are a FAMILY for the purpose of stacking, though: see
	 * {@link BankCommentProvenance#plan} and {@link #writeBankComment}.
	 */
	static final String GAP_MARKER = "bank ?";

	/** The gap kind for a RECOVERED bank the image has no slice for ({@link #impossibleBank}). */
	private static final String IMPOSSIBLE_GAP = "WARNING: impossible bank";

	/**
	 * The short kind label a gap comment carries for {@code stop}: the bookmark's classification
	 * in two or three words, so the listing says WHICH KIND of gap this is (the sequencing
	 * argument in grm-3ou part 2) without repeating the bookmark's full sentence. The
	 * {@code WARNING:}/{@code NOTE:} prefix is added by the caller from the bookmark type it
	 * actually placed, so comment and bookmark cannot disagree about ours-vs-honest.
	 */
	private static String gapKind(BankSwitchStrategy.ValueStop stop) {
		return switch (stop) {
			case RUNTIME_SOURCE -> "runtime source";
			case HELPER_ARGUMENT -> "helper argument";
			case HELPER_CELL_ARGUMENT -> "helper cell argument";
			case DISPATCH_BANK_TABLE -> "dispatch bank table";
			case ENTRY_SUPPLIED -> "entry-supplied";
			case SECOND_TIER_ARGUMENT -> "second-tier argument";
			case RESTORED_BANK -> "restored bank";
			case MULTI_VALUED_AT_MERGE -> "fork budget";
			// RESOLVED with nothing known cannot name a better reason than the scan's own
			// limit; NO_DEPOSIT never reaches here (annotateOrWarn returns first).
			case ANALYZER_LIMIT, RESOLVED, NO_DEPOSIT -> "analyzer limit";
		};
	}

	/**
	 * Writes the gap comment for a site that got a bookmark and no bank comment:
	 * {@code bank ? [kind]}, with {@code via FUN_x} in the same place {@link #annotateBankSwitch}
	 * puts it. Routed through the same provenance record as a bank comment, so a site that later
	 * RESOLVES (more code disassembled, a descriptor hint) has its gap comment refreshed into the
	 * {@code bank ->} it earned rather than left standing beside it, and a site that stops being a
	 * switch site at all has it retracted by the sweep (bead grm-3mg0).
	 */
	private static void annotateGap(Listing listing, Address addr, String kind, String viaHelper,
			BankCommentProvenance provenance) {
		String via = viaHelper == null ? "" : " via " + viaHelper;
		writeBankComment(listing, addr, GAP_MARKER + via + " [" + kind + "]", provenance);
	}

	/**
	 * The NOTE text for a gap that is honest, or {@code null} when the gap is ours and belongs
	 * under a WARNING. Deliberately says what was established rather than what failed: an
	 * analyst reading it should learn that there is nothing here to fix.
	 */
	private static String honestGapMessage(BankSwitchStrategy.ValueStop stop) {
		return switch (stop) {
			case RUNTIME_SOURCE -> "Bank value is determined at RUNTIME here: value recovery " +
				"terminated on a read of writable memory or on a register-clobbering call, so " +
				"no static analysis can pin this bank down. This is a property of the game, " +
				"not a gap in analysis -- nothing to fix.";
			case HELPER_ARGUMENT -> "Bank value is this helper's ARGUMENT: the backward scan " +
				"reached the helper's entry, where the register holds whatever the caller " +
				"supplied, so the bank cannot be known from inside the helper body. Each CALL " +
				"SITE is resolved separately; see the call sites' own annotations.";
			case HELPER_CELL_ARGUMENT -> "Bank value is this helper's ARGUMENT, passed in a RAM " +
				"cell: the backward scan reached a load of a cell that nothing between the " +
				"helper's entry and that load writes, so the cell holds whatever the caller " +
				"left there and the bank cannot be known from inside the helper body. Each " +
				"CALL SITE is resolved separately; see the call sites' own annotations.";
			// Generic fallback only: the call site supplies the detail (table, index, dispatch
			// and the banks), see DispatchBankArgument.
			case DISPATCH_BANK_TABLE -> "Bank value is one of the live entries of a dispatch's " +
				"bank table: the helper's argument is read from that table with the dispatch's " +
				"own index, so which bank depends on the slot at run time. Not a gap in analysis.";
			case ENTRY_SUPPLIED -> "Bank value is supplied at each ENTRY: this code is reached " +
				"from several entries into the helper, and on every path the value is fixed at " +
				"the entry -- either the caller's argument, or a bank the entry's own prologue " +
				"restores from RAM -- so the bank cannot be known from inside the helper body. " +
				"Each entry's CALL SITES are judged separately; see their own annotations.";
			case SECOND_TIER_ARGUMENT -> "Bank value is a SECOND-TIER HELPER's inbound " +
				"argument: this call forwards a register value that this wrapper function never " +
				"defines itself -- it is supplied by the wrapper's OWN caller, one frame further " +
				"out than this call site, and is live only transiently, inside the wrapper. " +
				"That is not this analyzer's limitation, but it is also not resolved anywhere: " +
				"no call site ever observes this exact relayed value. What IS resolved is the " +
				"wrapper's own NET EFFECT -- the bank its own further call restores before " +
				"returning, which is what is actually live once the wrapper's caller resumes; " +
				"see the wrapper's own call sites for that.";
			// Generic fallback only -- every real call site of this stop is expected to supply
			// annotateOrWarn's honestDetail parameter naming the specific save cell (see that
			// parameter's javadoc); seeing this exact sentence in a real dump means that detail
			// was dropped somewhere upstream.
			case RESTORED_BANK -> "Bank value is RESTORED here, not resolved: this call's helper " +
				"is a proven no-argument restore entry -- its own prologue reloads the mechanism's " +
				"register from a writable RAM cell the game itself populated earlier, with nothing " +
				"between that load and the switch, so the bank after this call is unchanged from " +
				"whatever was last saved there. That is a property of the game, not a gap in " +
				"analysis -- nothing to fix.";
			// NO_DEPOSIT never reaches here -- annotateOrWarn returns before the gap
			// classification, because it is not a gap. Listed so the switch stays exhaustive.
			// MULTI_VALUED_AT_MERGE (grm-wul) is OURS -- the shape is honest, exhausting our own
			// fork budget is not -- so it stays a WARNING, with the caller supplying the text that
			// names the arms (BoardBankAnalyzer.multiValuedWarning).
			case RESOLVED, ANALYZER_LIMIT, NO_DEPOSIT, MULTI_VALUED_AT_MERGE -> null;
		};
	}

	/**
	 * A recovered bank index the loaded image cannot satisfy, in either of the two strengths
	 * {@link #impossibleBank} can establish. Both render a WARNING bookmark and both suppress the
	 * annotation, but they are NOT the same claim and must not read as if they were -- see
	 * {@link ImpossibleInAllLayouts} for why the weaker one exists (bead grm-fick).
	 */
	interface Impossible {
		String message();
	}

	/**
	 * A recovered bank index for which the loaded image holds no slice (bead grm-hum
	 * increment 3): {@code window} is the switchable window whose field named it,
	 * {@code bank} the recovered value, {@code realized} how many banks that window actually
	 * has.
	 * <p>
	 * This is the CONFIDENT form: the window named here is known to be the live one at this site,
	 * either because it is mode-invariant or because the mode field was fully recovered.
	 */
	record ImpossibleBank(String window, int bank, int realized) implements Impossible {
		@Override
		public String message() {
			return "Bank state becomes unknown here: recovered bank " + bank + " for window " +
				window + ", but this image provides only " + realized + " bank(s) for it. " +
				"A bank index with no corresponding image slice is a value-RECOVERY bug, not a " +
				"game behavior, so this site is left unannotated and nothing is retargeted from " +
				"it. Hardware aliasing (a board that decodes fewer latch bits than the field is " +
				"wide selects some in-range bank instead of faulting) is deliberately NOT " +
				"modeled: that is per-board wiring, and folding it on speculation would turn a " +
				"loud wrong answer into a quiet plausible one -- see docs/vision-board-banking.md " +
				"section 10 item 10, bead grm-hum.";
		}
	}

	/**
	 * A recovered bank index that no layout REACHABLE at this site can satisfy, established
	 * without knowing which layout is live (bead grm-fick): {@code field} is the bank field that
	 * named it, {@code bank} the recovered value, {@code layouts} how many mode-varying window
	 * instances that field could feed given what is known about the mode.
	 * <p>
	 * <b>Why this is a separate claim from {@link ImpossibleBank}, and worded as one.</b> The
	 * confident form names the window the bank was wrong FOR. Here the live layout is unknown, so
	 * there is no such window to name -- the conclusion is universally quantified over every
	 * layout still possible, and it is exactly as strong as that quantification and no stronger.
	 * A reader who is told "window PRG_C000 has only 8 banks" and then discovers PRG_C000 is not
	 * even mapped under the live mode has been misled; a reader told "no reachable layout provides
	 * a slice" has not. See {@link #impossibleInEveryReachableLayout} for the derivation.
	 */
	record ImpossibleInAllLayouts(String field, int bank, int layouts) implements Impossible {
		@Override
		public String message() {
			return "Bank state becomes unknown here: recovered bank " + bank + " for bank field " +
				field + ", and NO layout reachable at this site provides a slice for it. This " +
				"board's PRG mode is not fully recovered here, so the bank was checked against " +
				"all " + layouts + " window instance(s) the field could still feed, and it is out " +
				"of range in every one of them -- which makes the conclusion sound without " +
				"knowing the mode, but does NOT identify which window was intended. As with the " +
				"mode-known form this is a value-RECOVERY bug rather than a game behavior, so the " +
				"site is left unannotated and nothing is retargeted from it. Hardware aliasing is " +
				"deliberately not modeled -- see bead grm-hum. This weaker diagnostic exists " +
				"because on a board with no mode-invariant PRG window (MMC5 is the worked case) " +
				"the mode-known form can never fire at all, and the gap vanished silently instead " +
				"of being reported: bead grm-fick.";
		}
	}

	/**
	 * The first switchable window whose FULLY RECOVERED bank field names a bank this image does
	 * not have, or null when every such window resolves to a real occupant.
	 * <p>
	 * Only fields whose bits are entirely known in {@code state} are checked. A partially known
	 * field renders from {@code banking.initial_state} in the annotation
	 * ({@link BankState#effective}), and the initial state is a descriptor-declared, in-range
	 * value -- flagging it would be flagging the fallback, not a recovered value.
	 * <p>
	 * "Does not have" is read off the program itself rather than recomputed from the container
	 * header: the loader creates one block per bank value whose slice fits inside the image and
	 * skips the rest ("bank values beyond the image simply don't exist",
	 * {@code NesRomLoader.realizeComputedWindow}), so the realized set IS the image's statement
	 * of how many banks the board is fitted with, and it is by construction the same set
	 * {@link #retargetReferences} can find an overlay space for.
	 * <p>
	 * <b>When the mode is NOT fully recovered</b> the confident check above cannot run -- with the
	 * mode unknown you genuinely do not know which window's realized set to measure the bank
	 * against -- and until bead grm-fick that was the end of it, silently. It now falls through to
	 * {@link #impossibleInEveryReachableLayout}, which asks the weaker question that needs no
	 * known mode: is the bank out of range in EVERY layout still reachable here? That matters
	 * because a board with no mode-invariant computed window at all -- MMC5, whose four PRG modes
	 * share no register-less window, the same structural fact behind grm-y0ml's image-relative
	 * seed -- has an EMPTY confident family, so before this the diagnostic could not fire on such
	 * a board under any circumstances.
	 */
	static Impossible impossibleBank(BoardModel board, BankState state,
			Map<String, Set<Integer>> bankUniverse) {
		if (bankUniverse.isEmpty()) {
			return null;
		}
		int effective = board.effective(state, board.mask());
		for (ComputedWindowModel w : board.computedWindows().values()) {
			ImpossibleBank bad =
				checkBank(board, bankUniverse, w.name(), w.name(), w.field(), state, effective);
			if (bad != null) {
				return bad;
			}
		}
		FieldSpec modeField = board.modeField();
		if (modeField == null) {
			return null;
		}
		if (modeField.fullyKnownIn(state)) {
			int mode = modeField.valueIn(effective);
			for (ModeWindowModel w : board.modeWindows()) {
				if (w.modeValue() != mode || w.bankField() == null) {
					continue;
				}
				ImpossibleBank bad = checkBank(board, bankUniverse, modeBankKey(w.name(), mode),
					w.name(), w.bankField(), state, effective);
				if (bad != null) {
					return bad;
				}
			}
			return null;
		}
		return impossibleInEveryReachableLayout(board, state, bankUniverse, effective, modeField);
	}

	/**
	 * The weaker, universally-quantified impossible-bank claim (bead grm-fick): a fully recovered
	 * bank field whose value has no slice in ANY mode-varying window instance it could still feed,
	 * or null when some reachable layout could accommodate it -- or when we cannot show that it
	 * could not.
	 * <p>
	 * <b>Which layouts count as reachable.</b> Not all of them: the mode field is merely not
	 * FULLY known, and a partially recovered mode still excludes modes that disagree with the bits
	 * dataflow did pin. Restricting to the consistent ones is both sound and strictly sharper --
	 * a smaller candidate set can only make the "impossible in all of them" conclusion easier to
	 * reach, never wrongly so. With no mode bits known at all the mask is zero and every mode
	 * qualifies, which is the conservative case.
	 * <p>
	 * <b>Three ways this abstains, all of them deliberate.</b>
	 * <ul>
	 * <li>A field with NO candidate instances contributes nothing. If the field feeds no window in
	 * any still-possible mode, an out-of-range write to it is dead configuration under every
	 * reachable layout, not a recovery failure worth a bookmark.</li>
	 * <li>A candidate instance with no realized banks at all abstains for the whole field, exactly
	 * as {@link #checkBank} does per window: "the loader placed nothing here" is not evidence the
	 * bank is wrong, and a universal claim cannot be built on a branch we know nothing about.</li>
	 * <li>A field that some mode-INVARIANT computed window CAN satisfy abstains. The caller's
	 * first loop already ran and did not object, which for such a field means it resolves to a
	 * real occupant in a window that is live regardless of mode -- so "no reachable layout
	 * provides a slice" would be false. MMC5 has no such window, so this guard is inert on the
	 * board that motivated the method; it is here so the method stays true on boards that do.</li>
	 * </ul>
	 * The value tested is the CANONICALIZED one, for the same reason {@link #checkBank} tests it:
	 * a board declaring {@code banking.bank_wrap} must not be warned about a bank its hardware
	 * would have truncated into range. The message reports the RAW value, because that is the
	 * number the code actually wrote.
	 */
	private static ImpossibleInAllLayouts impossibleInEveryReachableLayout(BoardModel board,
			BankState state, Map<String, Set<Integer>> bankUniverse, int effective,
			FieldSpec modeField) {
		int knownModeBits = modeField.pos().extract(state.knownMask());
		int knownMode = modeField.valueIn(effective) & knownModeBits;

		for (FieldSpec bankField : distinctBankFields(board)) {
			if (!bankField.fullyKnownIn(state)) {
				continue;
			}
			int raw = bankField.valueIn(effective);
			if (satisfiedByModeInvariantWindow(board, bankUniverse, bankField, raw)) {
				continue;
			}
			int candidates = 0;
			boolean impossibleEverywhere = true;
			for (BankedWindow w : board.bankedWindows()) {
				if (w.mode() == null || !w.field().name().equals(bankField.name()) ||
					(w.mode().modeValue() & knownModeBits) != knownMode) {
					continue;
				}
				candidates++;
				Set<Integer> realized = bankUniverse.get(w.universeKey());
				if (realized == null || realized.isEmpty() ||
					realized.contains(canonicalBank(board.bankWrap(), realized, raw))) {
					impossibleEverywhere = false;
					break;
				}
			}
			if (candidates > 0 && impossibleEverywhere) {
				return new ImpossibleInAllLayouts(bankField.name(), raw, candidates);
			}
		}
		return null;
	}

	/**
	 * True when some mode-INVARIANT computed window driven by {@code field} has a slice for
	 * {@code raw} -- the third abstention on {@link #impossibleInEveryReachableLayout}. A window
	 * with no realized set counts as not satisfying it, matching {@link #checkBank}'s reading of
	 * an empty universe as "nothing to say" rather than "yes".
	 */
	private static boolean satisfiedByModeInvariantWindow(BoardModel board,
			Map<String, Set<Integer>> bankUniverse, FieldSpec field, int raw) {
		for (BankedWindow w : board.bankedWindows()) {
			if (w.mode() != null || !w.field().name().equals(field.name())) {
				continue;
			}
			Set<Integer> realized = bankUniverse.get(w.universeKey());
			if (realized != null && !realized.isEmpty() &&
				realized.contains(canonicalBank(board.bankWrap(), realized, raw))) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Every distinct bank field named by a mode-varying window instance, in descriptor order and
	 * deduplicated by NAME -- the same identity {@link #wrappedValue} uses, since one field can be
	 * reached through several {@link ModeWindowModel}s carrying equal-but-not-identical
	 * {@link FieldSpec}s. A {@link LinkedHashMap} so the iteration order is the descriptor's,
	 * which keeps the chosen diagnostic stable across runs.
	 */
	private static Iterable<FieldSpec> distinctBankFields(BoardModel board) {
		Map<String, FieldSpec> fields = new LinkedHashMap<>();
		for (BankedWindow w : board.bankedWindows()) {
			if (w.mode() != null) {
				fields.putIfAbsent(w.field().name(), w.field());
			}
		}
		return fields.values();
	}

	/**
	 * One window's bank field against its realized bank set; see {@link #impossibleBank}.
	 * <p>
	 * The test is applied to the CANONICALIZED value (bead grm-p25h), so a board that declares
	 * {@code banking.bank_wrap} does not get warned about a bank its hardware would have
	 * truncated into range -- but a value that is still not realized after canonicalization,
	 * which includes every value on a board whose realized set makes {@link #canonicalBank}
	 * decline, is still impossible and still warns. The message reports the RAW recovered value,
	 * because that is the number the code actually wrote and the one worth going to look at.
	 */
	private static ImpossibleBank checkBank(BoardModel board,
			Map<String, Set<Integer>> bankUniverse, String key, String windowName, FieldSpec field,
			BankState state, int effective) {
		if (!field.fullyKnownIn(state)) {
			return null;
		}
		Set<Integer> realized = bankUniverse.get(key);
		if (realized == null || realized.isEmpty()) {
			return null; // nothing realized for this window at all -- not our diagnostic to make
		}
		int raw = field.valueIn(effective);
		int bank = canonicalBank(board.bankWrap(), realized, raw);
		return realized.contains(bank) ? null
				: new ImpossibleBank(windowName, raw, realized.size());
	}

	/**
	 * Every address on this program that mirrors the live bank (bead grm-mej.2) -- see
	 * {@link BankMirrors} for what each kind means and {@link BankSwitchStrategy#observeMirrors}
	 * for how it reaches the strategies.
	 * <p>
	 * Runs between the two dataflow passes because both halves need pass 1: the code half scans
	 * back from {@code flow.switchResults()}' recognized mechanism writes, and the argument-cell
	 * half needs the helper models built from them. It is the same slot, and the same reason,
	 * that puts {@link HelperDiscovery#findHelpers} here.
	 * <p>
	 * <b>Only mode-INVARIANT switchable windows are content-scanned.</b> A mode-varying window's
	 * bank images live under {@code <name>_M<mode>_B<bank>} and its realized-bank set is per
	 * mode instance, so "the byte at K identifies the bank" would have to be qualified by mode
	 * to mean anything. No board that has one also has the ROM-identifying convention (it is a
	 * cartridge idiom, and mode windows are the home-computer shape), so it is left out rather
	 * than guessed at.
	 */
	static BankMirrors deriveBankMirrors(Program program,
			BoardModel board, Map<String, Set<Integer>> bankUniverse, DataflowResult flow,
			Map<Function, HelperModel> helpers, Map<String, Integer> placementOverride) {
		BankMirrors.Discovery discovery =
			new BankMirrors.Discovery(program.getAddressFactory().getDefaultAddressSpace());
		for (ComputedWindowModel w : board.computedWindows().values()) {
			Set<Integer> banks = bankUniverse.get(w.name());
			if (banks != null) {
				// The window's own bank field travels with the offsets (bead grm-sen5): on a
				// board with several switchable windows behind separate registers (MMC3's
				// R6/R7) it is what tells a consumer WHICH tracked field the byte reads back.
				// Computed windows are mode-invariant by construction, which is what makes
				// recording the field without a mode qualifier sound -- see
				// BankMirrors.identifyingField before scanning a mode-varying window here.
				discovery.addRomIdentifying(BankMirrors.romIdentifyingOffsets(program, w.name(),
					w.start(), w.end(), banks, w.field().widthMask(), w.decodedMask(),
						descriptorFixedBanks(board, w.name(), w.start(), w.end(), null, banks,
							w.field(), w.decodedMask(), flow)),
						w.field());
			}
		}
		// bead grm-mej.18: a mode-varying window is scanned too, but ONLY under a layout-mode
		// LOCK (grm-dos9.6) that pass 1 formed and verified -- the mode is then one value at
		// every instruction after init, so the window's field selects its bank under the only
		// mode the game runs, which is the mode-invariance BankMirrors.identifyingField needs.
		// The pre-lock init code is the residual: it runs before any game code reads a bank.
		Integer lockedMode = lockedModeValue(board, flow);
		if (lockedMode != null) {
			for (ModeWindowModel w : board.modeWindows()) {
				if (w.bankField() == null || w.modeValue() != lockedMode) {
					continue;
				}
				String key = modeBankKey(w.name(), w.modeValue());
				Set<Integer> banks = bankUniverse.get(key);
				if (banks != null) {
					discovery.addRomIdentifying(BankMirrors.romIdentifyingOffsets(program, key,
						w.start(), w.end(), banks, w.bankField().widthMask(), w.decodedMask(),
						descriptorFixedBanks(board, w.name(), w.start(), w.end(), w.modeValue(),
							banks, w.bankField(), w.decodedMask(), flow)),
						w.bankField());
				}
			}
		}
		// Hand over WHICH bit-field each site commits, not just the addresses: build()'s third
		// corroboration route (grm-3n4f) asks whether a cell is stored by every switch to a field.
		Map<Address, MechanismPlacement> switchFields = new LinkedHashMap<>();
		flow.switchResults().forEach((site, result) -> switchFields.put(site, result.placement()));
		discovery.scanWriteThroughShadows(program, switchFields);
		// Route (b) also gets each call's helper BODY (bead grm-yflf), so a load feeding a helper
		// that stores its argument through into the same cell corroborates that store.
		Map<Address, HelperModel> argumentCalls = helperArgumentCallSites(program, flow, helpers,
			new HelperDiscovery.BankResolution(board, bankUniverse, placementOverride));
		Map<Address, Character> argumentRegs = new LinkedHashMap<>();
		Map<Address, AddressSetView> helperBodies = new LinkedHashMap<>();
		argumentCalls.forEach((site, helper) -> {
			argumentRegs.put(site, helper.argReg());
			helperBodies.put(site, helper.function().getBody());
		});
		discovery.scanArgumentCells(program, argumentRegs, helperBodies);
		// Route (c) LAST and deliberately so: "a copy of something that already mirrors the live
		// bank" can only be judged once (a) and (b) have established what does.
		discovery.scanSaveSlotCopies(program);
		return discovery.build();
	}

	/**
	 * The banks the board descriptor pins into OTHER, fixed windows, in the numbering of the
	 * scanned window, minus any bank a resolved switch commits into it (bead grm-hsv.8) -- the
	 * set {@link BankMirrors#romIdentifyingOffsets} may exempt from identity.
	 * <p>
	 * Each constant {@code maps:} window ({@code last}, {@code second_last}, a literal) that is
	 * mode-invariant, or belongs to {@code modeValue} (null for a computed window, whose
	 * governing mode is not known here: then only invariant fixed windows count), and has the
	 * scanned window's length, yields bank {@code offset / length}. Sound only when the scanned
	 * window's realized banks are exactly {@code 0..n-1} and its field is injective, because
	 * the image size ({@code n * length}) is derived from them; otherwise the set is empty,
	 * i.e. identity stays fully strict. A board with no fixed window in the mode likewise gets
	 * nothing. MMC2 DOES get an exemption (its WA000/WC000/WE000 pin the top banks), even though
	 * its 4-bit field can select those banks into W8000: owner ruling on grm-hsv.8, 2026-11-07,
	 * bounded by the resolved-switch guard below.
	 * <p>
	 * The guard: a fixed bank that any RESOLVED pass-1 switch (direct, or a helper call) commits
	 * into this window's field is removed -- the game demonstrably maps it here, so it must agree
	 * as before. Unresolved switches say nothing and are not counted.
	 */
	static Set<Integer> descriptorFixedBanks(BoardModel board, String windowName, long start,
			long end, Integer modeValue, Set<Integer> banks, FieldSpec field, long decodedMask,
			DataflowResult flow) {
		if (board.fixedWindows().isEmpty() || decodedMask != BoardDescriptorModel.fullMask(field)) {
			return Set.of();
		}
		long length = end - start + 1;
		int n = banks.size();
		if (length <= 0 || n == 0) {
			return Set.of();
		}
		for (int b = 0; b < n; b++) {
			if (!banks.contains(b)) {
				return Set.of(); // not a dense 0..n-1 image: the image size cannot be derived
			}
		}
		long imageSize = n * length;
		Set<Integer> fixed = new LinkedHashSet<>();
		for (BoardDescriptorModel.FixedWindowModel fw : board.fixedWindows()) {
			if (fw.name().equals(windowName) || fw.end() - fw.start() + 1 != length ||
				(fw.modeValue() != null && !fw.modeValue().equals(modeValue))) {
				continue;
			}
			long offset;
			try {
				offset = DescriptorExpressions.evalConstantExpr(fw.expr(), imageSize, length);
			}
			catch (IllegalArgumentException e) {
				continue;
			}
			if (offset >= 0 && offset % length == 0 && offset / length < n) {
				fixed.add((int) (offset / length));
			}
		}
		if (fixed.isEmpty()) {
			return Set.of();
		}
		List<BankState> committed = new ArrayList<>();
		for (SwitchResult sr : flow.switchResults().values()) {
			committed.add(sr.effect());
			committed.addAll(sr.arms());
		}
		for (BankDataflowEngine.CallSwitch cs : flow.callSwitches().values()) {
			committed.add(cs.effect());
			committed.addAll(cs.arms());
		}
		for (BankState st : committed) {
			if (st != null && field.fullyKnownIn(st)) {
				fixed.remove(field.valueIn(st.bits()));
			}
		}
		return fixed;
	}

	/** The layout-mode value pass 1's verified mode lock pins, or null when there is none. */
	private static Integer lockedModeValue(BoardModel board, DataflowResult flow) {
		FieldSpec modeField = board.modeField();
		BankDataflowEngine.ModeLock lock = flow.modeLock();
		if (modeField == null || lock == null || lock.rejected() ||
			!modeField.fullyKnownIn(lock.state())) {
			return null;
		}
		return modeField.valueIn(lock.state().bits());
	}

	/**
	 * The symbol-name prefix for each {@link BankMirrors.Kind}, iterated in NAME precedence
	 * order (highest first) by {@link #nameBankMirrors} -- a {@link LinkedHashMap} so insertion
	 * order doubles as the precedence order rather than needing a second table.
	 * <p>
	 * {@code SAVE_SLOT} and {@code INPUT} precede {@code WRITE_THROUGH} and
	 * {@code ROM_IDENTIFYING} deliberately: they are the two kinds that hold a bank which is
	 * NOT the live one (see {@link BankMirrors.Kind}'s javadoc), and a cell that reads like a
	 * live shadow but is actually one of those is exactly the trap this labelling exists to
	 * flag -- so when a cell carries both, the name should say the dangerous thing, not the
	 * safe one. The full kind set still goes in the comment ({@link #nameBankMirrors}), so
	 * nothing is lost to the one-name-per-address limit; this ordering only decides what wins
	 * the symbol table's single primary label.
	 */
	private static final Map<BankMirrors.Kind, String> MIRROR_NAME_PREFIX = new LinkedHashMap<>();
	static {
		MIRROR_NAME_PREFIX.put(BankMirrors.Kind.SAVE_SLOT, "bank_saved_");
		MIRROR_NAME_PREFIX.put(BankMirrors.Kind.INPUT, "bank_request_");
		MIRROR_NAME_PREFIX.put(BankMirrors.Kind.WRITE_THROUGH, "bank_shadow_");
		MIRROR_NAME_PREFIX.put(BankMirrors.Kind.ROM_IDENTIFYING, "bank_id_");
	}

	/**
	 * How many evidence addresses {@link #nameBankMirrors} lists in one cell's comment before
	 * truncating. Blaster Master's {@code $D3} -- the one multi-role cell traced by hand for
	 * grm-mej.2 -- has five write sites across five functions, so a cap has to clear that
	 * without the comment running unbounded on some future board with a more diffuse idiom; 6
	 * clears the measured case with one slot to spare and stays a one-line comment.
	 */
	private static final int MIRROR_COMMENT_EVIDENCE_CAP = 6;

	/**
	 * Turns the mirror set {@link #deriveBankMirrors} derived into symbols and comments (bead
	 * grm-mej.4) -- the documentary payoff of grm-mej.2's derivation, otherwise invisible in the
	 * listing. Runs once, after pass 2 (mirror classification does not change after that) and
	 * before Phase 2's unrelated annotation work over the same listing.
	 * <p>
	 * <b>The offset suffix is unconditional</b>, appended to every name regardless of whether it
	 * would collide without it. A board legitimately has more than one mirror of the same kind --
	 * Blaster Master has two write-through shadows, {@code $DB} and {@code $D3} -- and a
	 * "bare name unless it collides" rule would make the bare-vs-suffixed choice depend on
	 * discovery order, which is not a property a symbol name should expose. Matches this
	 * codebase's other derived-name convention ({@link RecoveredBlockNames}, which names a
	 * recovered block {@code COPY_6c90} / {@code DECRYPTED_%04x} and qualifies the offset with
	 * the address space when that space is not the default one): the offset is always in the
	 * name.
	 * <p>
	 * <b>One name per address</b>, chosen by {@link #MIRROR_NAME_PREFIX}'s precedence, because
	 * Ghidra gives one primary label per address and a cell can carry several kinds at once
	 * (Blaster Master's {@code $D3} is {@code INPUT|SAVE_SLOT}). The comment carries the full
	 * kind set regardless of which one won the name.
	 * <p>
	 * Routed entirely through {@link AnnotationGuard}, so a {@code USER_DEFINED} label or a
	 * comment a human already wrote here is never displaced, and re-running the analyzer (the
	 * framework does, per {@code added()}'s own re-run gate) neither churns the symbol table nor
	 * stacks a second copy of the comment -- {@link AnnotationGuard#applyLabel} is a no-op once
	 * the name exists, and {@link AnnotationGuard#addComment}'s {@code "bank mirror:"} marker
	 * stops the comment from growing on a second pass.
	 * <p>
	 * <b>The comment must never contain the literal {@code "bank ->"}.</b> Both golden dumps
	 * (headless {@code VerifyBankTest}, real-ROM {@code RealRomDump}) count EOL comments
	 * containing exactly that substring as {@code bankComments}, and it is the vocabulary
	 * {@link #annotateBankSwitch} and {@link #annotatePlacementProvenance} use for switch-value
	 * provenance -- a mirror comment using it too would inflate a metric other beads reason
	 * against. Hence {@code "bank mirror:"} rather than anything starting with {@code "bank"}
	 * that could textually collide.
	 */
	// Package-private and static (rather than private) so BankMirrorNamingProgramTest can drive
	// it directly against a hand-built BankMirrors set, without needing a full board descriptor
	// and added() run -- the same reasoning that keeps BankMirrors.Discovery's derivation and
	// MemoryLatchBankSwitchStrategy's consumption separately testable (see
	// BankMirrorConsumptionProgramTest's class javadoc).
	static void nameBankMirrors(Program program, Listing listing, BankMirrors mirrors,
			AddressSpace baseSpace) {
		for (Map.Entry<Long, Set<BankMirrors.Kind>> entry : mirrors.byOffset().entrySet()) {
			long offset = entry.getKey();
			Set<BankMirrors.Kind> kinds = entry.getValue();
			Address addr = baseSpace.getAddress(offset);

			BankMirrors.Kind primary = null;
			for (BankMirrors.Kind candidate : MIRROR_NAME_PREFIX.keySet()) {
				if (kinds.contains(candidate)) {
					primary = candidate;
					break;
				}
			}
			if (primary == null) {
				continue; // defensive: every kind in the enum has a prefix above
			}
			String name = MIRROR_NAME_PREFIX.get(primary) + String.format("%04x", offset);
			try {
				AnnotationGuard.applyLabel(program, addr, name, SourceType.ANALYSIS);
			}
			catch (InvalidInputException e) {
				// Generated names are letters/digits/underscore only, so this is unreachable in
				// practice -- surface it loudly rather than silently dropping the label.
				throw new RuntimeException(
					"bank mirror label '" + name + "' at " + addr + " rejected: " +
						e.getMessage(), e);
			}

			List<String> kindNames = kinds.stream().map(Enum::name).sorted().toList();
			List<Address> evidence = new ArrayList<>(mirrors.evidenceSites(addr));
			Collections.sort(evidence);
			List<String> evidenceHex = new ArrayList<>();
			for (int i = 0; i < evidence.size() && i < MIRROR_COMMENT_EVIDENCE_CAP; i++) {
				evidenceHex.add(String.format("%04x", evidence.get(i).getOffset()));
			}
			String more = evidence.size() > MIRROR_COMMENT_EVIDENCE_CAP
					? " (+" + (evidence.size() - MIRROR_COMMENT_EVIDENCE_CAP) + " more)" : "";
			String comment = evidenceHex.isEmpty()
					? "bank mirror: " + kindNames
					: "bank mirror: " + kindNames + " established at " +
						String.join(", ", evidenceHex) + more;
			// A non-identity ROM_IDENTIFYING encoding (bead grm-km4f, e.g. River City Ransom's
			// "byte = (bank-1)/2 on odd banks") gets its formula spelled out; the ordinary
			// byte == bank case leaves the comment exactly as it read before grm-km4f, so no
			// golden with only identity-form boards churns. Never "bank ->": both golden dumps
			// count that literal substring as bankComments, and this is not switch-value
			// provenance.
			if (kinds.contains(BankMirrors.Kind.ROM_IDENTIFYING)) {
				BankMirrors.IdentifyingEncoding encoding = mirrors.identifyingEncoding(addr);
				if (encoding != null && !encoding.isIdentity()) {
					comment += " encoding " + encoding.describe();
				}
			}
			AnalyzerCommentRecord.append(program, addr, CommentType.EOL, comment, "bank mirror:");
		}
	}

	/**
	 * Every call site that reaches a bank-switch helper taking its bank in a known register,
	 * paired with that register -- the starting points for {@link BankMirrors}' argument-cell
	 * route (b).
	 * <p>
	 * Resolution goes through {@link HelperDiscovery#calledHelper} rather than through the reference manager so
	 * that pass-through wrappers, mid-body entries and relays are followed exactly as the
	 * dataflow follows them; a discovery pass that resolved calls its own way would nominate
	 * cells for call sites the engine does not agree are helper calls.
	 */
	private static Map<Address, HelperModel> helperArgumentCallSites(Program program,
			DataflowResult flow, Map<Function, HelperModel> helpers,
			HelperDiscovery.BankResolution ctx) {
		Map<Address, HelperModel> sites = new LinkedHashMap<>();
		if (helpers.isEmpty()) {
			return sites;
		}
		Listing listing = program.getListing();
		for (Map.Entry<Address, BankState> in : flow.stateIn().entrySet()) {
			Address addr = in.getKey();
			Instruction instr = listing.getInstructionAt(addr);
			if (instr == null || !instr.getFlowType().isCall()) {
				continue;
			}
			// grm-fj4m: resolved against the in-state at the call, the same as the engine's own
			// helper branch, so the cells nominated are the ones the dataflow agrees are helper calls.
			HelperModel helper = calledHelper(program, instr, helpers, in.getValue(), ctx);
			if (helper != null && helper.argReg() != null) {
				sites.put(addr, helper);
			}
		}
		return sites;
	}

	/** Key under which {@link #bankUniverse} files a mode-varying window instance's banks. */
	static String modeBankKey(String windowName, int modeValue) {
		return windowName + "_M" + modeValue;
	}

	// ------------------------------------------------------------------
	// Bank-number canonicalization (bead grm-p25h)
	// ------------------------------------------------------------------

	/**
	 * The bank a board's hardware would actually select for the recovered value {@code bank},
	 * given the banks {@code realized} for that window -- {@code bank} itself unless this board
	 * declares {@code banking.bank_wrap: image} AND the realized set licenses a mask.
	 * <p>
	 * <b>Why this exists.</b> A bank register is as wide as the widest cartridge the board can
	 * address, not as wide as the cartridge in hand: MMC5's are 7 bits (4 MiB) on every cart,
	 * and a smaller cart simply lacks the top PRG address lines, so the ASIC truncates. Games
	 * rely on that -- rtk2's init writes 96/97/126 to a 32-bank cartridge, meaning 0/1/30 -- and
	 * without canonicalization every such write names a bank the image has no slice for, no
	 * reference retargets, and the title resolves nothing at all (bead grm-p25h).
	 * <p>
	 * <b>Which form gets the guard, and why only one of them does.</b> {@link BankWrap} has two
	 * forms and they are treated differently on purpose:
	 * <ul>
	 * <li>{@code bank_wrap: image} DERIVES the mask from {@code realized}, and derivation is
	 * inference, so it is guarded: the mask is applied only when {@code realized} is exactly the
	 * contiguous range {@code {0 .. n-1}} with {@code n} a power of two -- only, that is, when
	 * the realized set is itself provably the image of a {@code & (n-1)} truncation. A
	 * non-power-of-two PRG size is legal under NES 2.0 and what real hardware does with the
	 * undecoded lines there is board-specific (mirroring, open bus, a partial decode); a set
	 * with holes is not a truncation image at all. In both cases the raw value is returned
	 * unchanged, so it stays visible to {@link #impossibleBank} as the impossible bank it is
	 * instead of being folded into a plausible neighbour.</li>
	 * <li>An explicit mask ({@code bank_wrap: 0x1F}) is a STATED HARDWARE FACT about how many
	 * PRG address lines the cartridge wires, not an inference, so it is applied
	 * UNCONDITIONALLY -- including on exactly the realized sets the derived form declines. A
	 * guard there would defeat the only reason the explicit form exists.</li>
	 * </ul>
	 * <b>Why the derived form reads the realized set and not the image size.</b> The analyzer
	 * has no image size; that is a load-time fact, and reaching for it would need a second
	 * PROGRAM_INFO hop of the kind {@code grm-y0ml} already had to build once. It does not need
	 * one: {@link #bankUniverse} already reads, off the program's own address spaces, exactly
	 * which bank values this window HAS a slice for -- which is the same question, answered per
	 * WINDOW rather than per board. That matters on MMC5, where one register feeds windows of
	 * three different granularities and therefore three different bank counts.
	 */
	static int canonicalBank(BankWrap bankWrap, Set<Integer> realized, int bank) {
		if (bankWrap == null) {
			return bank;
		}
		if (!bankWrap.fromImage()) {
			return bank & bankWrap.mask(); // stated fact: no guard, see the javadoc
		}
		if (realized == null) {
			return bank;
		}
		int n = realized.size();
		if (n == 0 || (n & (n - 1)) != 0) {
			return bank; // not a power of two -- decline rather than guess
		}
		for (int i = 0; i < n; i++) {
			if (!realized.contains(i)) {
				return bank; // a hole, or a set that does not start at 0 -- not a truncation image
			}
		}
		return bank & (n - 1);
	}

	/**
	 * The canonical value {@code field}'s recovered value wraps to, or null when it does not
	 * wrap -- what {@link #describeState} appends as {@code "(wraps to 30)"} so the annotation
	 * shows the raw recovered value AND the bank it actually selects, never the wrapped value
	 * alone (bead grm-p25h: silently printing 30 for a written 126 would destroy the evidence a
	 * misread is a misread).
	 * <p>
	 * A field can drive several windows -- MMC5's {@code bank_5117} feeds four, at three
	 * granularities -- so the answer is only rendered when every window this field drives that
	 * wraps at all agrees on the same canonical value. Windows that decline (see
	 * {@link #canonicalBank}) contribute nothing; a genuine disagreement renders nothing rather
	 * than picking a winner, since there is no single number to name in that case.
	 */
	private static Integer wrappedValue(BoardModel board, Map<String, Set<Integer>> bankUniverse,
			FieldSpec field, int effective) {
		int raw = field.valueIn(effective);
		Integer wrapped = null;
		for (BankedWindow w : board.bankedWindows()) {
			if (!w.field().name().equals(field.name())) {
				continue;
			}
			int c = canonicalBank(board.bankWrap(), bankUniverse.get(w.universeKey()), raw);
			if (c != raw) {
				if (wrapped != null && wrapped != c) {
					return null;
				}
				wrapped = c;
			}
		}
		return wrapped;
	}

	/**
	 * Which bank values each switchable window actually has an image slice for, keyed by window
	 * name (mode-invariant computed windows) or by {@link #modeBankKey} (one mode-varying
	 * window instance). Derived once per run from the program's own address spaces plus the
	 * one home bank the loader realizes in BASE space rather than as an overlay -- see
	 * {@link OverlayNaming} for the naming contract this parses back, and
	 * {@link #impossibleBank} for why the program rather than the container header is the
	 * authority.
	 */
	static Map<String, Set<Integer>> bankUniverse(Program program, BoardModel board) {
		Map<String, Set<Integer>> universe = new LinkedHashMap<>();
		for (ComputedWindowModel w : board.computedWindows().values()) {
			universe.put(w.name(), expandAliases(realizedBanks(program, w.name(),
				w.canonical(w.field().valueIn(board.initialState()))), w.field(), w.decodedMask()));
		}
		FieldSpec modeField = board.modeField();
		for (ModeWindowModel w : board.modeWindows()) {
			if (w.bankField() == null) {
				continue;
			}
			boolean homeMode = modeField != null && w.modeValue() == board.homeModeValue();
			universe.put(modeBankKey(w.name(), w.modeValue()), expandAliases(
				realizedModeBanks(program, w.name(), w.modeValue(),
					homeMode ? w.canonical(w.bankField().valueIn(board.initialState())) : null),
				w.bankField(), w.decodedMask()));
		}
		return universe;
	}

	/**
	 * Expands the canonical bank values the loader realizes (grm-5dgx) to every FIELD value that
	 * aliases one of them -- {@code u} with {@code (u & decodedMask)} in {@code canonical} --
	 * so the universe keeps meaning "valid field values" and everything that reads it
	 * ({@link #impossibleBank}, {@link #canonicalBank}'s power-of-two guard, the bank-number
	 * logic in {@link BankMirrors}) sees exactly the set it saw when twins were realized.
	 * The identity for an injective window (full mask).
	 */
	static Set<Integer> expandAliases(Set<Integer> canonical, FieldSpec field, long decodedMask) {
		if (decodedMask == BoardDescriptorModel.fullMask(field)) {
			return canonical;
		}
		Set<Integer> banks = new LinkedHashSet<>(canonical);
		for (int u = 0; u <= field.widthMask(); u++) {
			if (canonical.contains((int) (u & decodedMask))) {
				banks.add(u);
			}
		}
		return banks;
	}

	/**
	 * The bank values realized for a mode-invariant computed window: {@code homeBank}, which
	 * the loader places in base space, plus every {@code <window>_B<n>} overlay space it
	 * created. Package-private for the Tier-2 test that pins the derivation.
	 */
	public static Set<Integer> realizedBanks(Program program, String windowName, int homeBank) {
		Set<Integer> banks = new LinkedHashSet<>();
		banks.add(homeBank);
		for (AddressSpace space : program.getAddressFactory().getAddressSpaces()) {
			if (!space.isOverlaySpace()) {
				continue;
			}
			Integer v =
				OverlayNaming.parseBankValue(windowName, space.getName());
			if (v != null) {
				banks.add(v);
			}
		}
		return banks;
	}

	/**
	 * The bank values realized for one mode-varying window instance: every
	 * {@code <window>_M<mode>_B<n>} overlay space, plus {@code homeBank} when this instance is
	 * the home layout (exactly one (mode, bank) pair across the whole window lives in base
	 * space; {@code homeBank} is null for every other mode).
	 */
	static Set<Integer> realizedModeBanks(Program program, String windowName, int modeValue,
			Integer homeBank) {
		Set<Integer> banks = new LinkedHashSet<>();
		if (homeBank != null) {
			banks.add(homeBank);
		}
		for (AddressSpace space : program.getAddressFactory().getAddressSpaces()) {
			if (!space.isOverlaySpace()) {
				continue;
			}
			OverlayNaming.ModeBank mb =
				OverlayNaming.parseModeBankValue(windowName, space.getName());
			if (mb != null && mb.mode() == modeValue) {
				banks.add(mb.bank());
			}
		}
		return banks;
	}

	/**
	 * Annotates a resolved bank-switch site with an EOL comment. When {@code newState}
	 * is fully known, the comment is {@code bank -> 5 (RAM_A000/IO/RAM_E000)} on
	 * enumerated boards (occupant row) and {@code bank -> 5 (bank=5)} on single-field
	 * computed boards (the {@code effective} value IS the bank there). On a multi-field
	 * computed board (MMC1/MMC3/Bandai FCG) the {@code effective} value is a packed state
	 * tuple, not a bank index, so instead of a cryptic decimal the comment leads with the
	 * field breakdown itself: {@code bank -> select=0,prg_mode=1,r6=0,r7=1} (grm-y20).
	 * When only some bits are known, the comment marks the state with a trailing
	 * {@code ?} and spells out, by {@code banking.state} field name, which bits are
	 * actually known versus merely assumed from {@code banking.initial_state} -- e.g.
	 * {@code bank -> 7? (BASIC/IO/KERNAL) [known: LORAM=1; assumed from initial:
	 * HIRAM,CHAREN]} (enumerated) or {@code bank -> select=7,...,r7=26? [known: ...;
	 * assumed from initial: ...]} (packed tuple). Call-site switches carry the helper's
	 * name.
	 */
	private static void annotateBankSwitch(Listing listing, Address addr, BankState newState,
			BoardModel board, Map<String, Set<Integer>> bankUniverse, String viaHelper,
			BankCommentProvenance provenance, String commentSuffix, int depositMask,
			BankState inState) {
		String via = viaHelper == null ? "" : " via " + viaHelper;
		String bankComment =
			"bank -> " + bankCommentBody(newState, board, bankUniverse, via, depositMask, inState);

		// Placement-provenance vocabulary (grm-hsv.3): tag dataflow-recovered switch values so
		// they read distinctly from override placements ("[user override]", see
		// annotatePlacementProvenance) and future self-ref inference. Gated to mode-varying
		// boards -- the only ones where placement can be ambiguous -- so other boards' goldens
		// stay byte-identical.
		if (board.modeField() != null) {
			bankComment += " [switch-value flow]";
		}

		writeBankComment(listing, addr, bankComment + commentSuffix, provenance);
	}

	/**
	 * The body of a {@code bank ->} comment for one state -- everything after the arrow and
	 * before the provenance suffix, with {@code via} (empty, or {@code " via FUN_x"}) placed
	 * where it always sat: after the state head, before any known/assumed breakdown. Split out
	 * of {@link #annotateBankSwitch} by grm-wul so a forked site ({@link #annotateForked})
	 * renders each arm with the same words (and puts its one {@code via} after all the arms).
	 */
	static String bankCommentBody(BankState newState, BoardModel board,
			Map<String, Set<Integer>> bankUniverse, String via, int depositMask,
			BankState inState) {
		int mask = board.mask();
		int effective = board.effective(newState, mask);
		if (depositMask != 0 && board.hasSelectWindows() && board.occupantRow(effective) != null) {
			return selectRowBody(newState, board, via, depositMask, effective, inState);
		}
		String desc = describeState(board, bankUniverse, effective);

		// Whether describeState resolved this state to an occupant ROW (enumerated board,
		// e.g. C64 BASIC/IO/KERNAL) rather than a field tuple. Mirrors describeState's
		// first branch.
		boolean enumerated = !board.windows().isEmpty()
				&& board.occupantRow(effective) != null;
		// On a multi-field computed board (MMC1/MMC3/Bandai FCG) the "effective" value is a
		// PACKED state tuple, not a PRG bank index -- rendering it as a bare decimal
		// ("bank -> 26639") is cryptic and fully redundant with the field breakdown that
		// follows. Lead with the field tuple itself instead (grm-y20). Single-field boards
		// keep the plain "bank -> 5 (bank=5)" form (there the number IS the bank), and
		// enumerated boards keep "bank -> 5 (occupants)".
		boolean packedTuple = !enumerated && board.fieldSpecs().size() > 1;
		// Fully-known head, and the partial head with the "?" uncertainty marker in its
		// conventional spot: right after the state value for enumerated/single-field
		// boards ("7? (BASIC/IO/KERNAL)"), right after the field tuple for packed boards
		// ("select=7,...,r7=26?").
		String head = packedTuple ? desc : effective + " (" + desc + ")";
		String headQ = packedTuple ? desc + "?" : effective + "? (" + desc + ")";

		if (newState.knownMask() == mask) {
			return head + via;
		}
		else {
			List<String> known = new ArrayList<>();
			List<String> assumed = new ArrayList<>();
			// Unknown bits an interrupt handler's constant exit defaults (grm-5tl.21): named
			// apart from "assumed from initial" -- a default, not a fact, with its own source.
			int defaulted = board.interruptDefault().knownMask();
			int defaultedUnknown = 0;
			// Walk every tracked state bit, not just the low 8: boards can carry >8
			// (nes-serialtest = 9). mask is a contiguous low mask ((1<<N)-1), so its
			// width is N; the mask guard below still skips any bit outside it.
			int width = 32 - Integer.numberOfLeadingZeros(mask);
			for (int bit = 0; bit < width; bit++) {
				int bitMask = 1 << bit;
				if ((mask & bitMask) == 0) {
					continue;
				}
				String name = bit < board.stateBitNames().size() ? board.stateBitNames().get(bit)
						: ("bit" + bit);
				if ((newState.knownMask() & bitMask) != 0) {
					known.add(name + "=" + ((newState.bits() & bitMask) != 0 ? 1 : 0));
				}
				else if ((defaulted & bitMask) != 0) {
					defaultedUnknown |= bitMask;
				}
				else {
					assumed.add(name);
				}
			}
			String defaultText = board.interruptDefault().describe(defaultedUnknown);
			if (defaultText != null) {
				// `via` sits between the head and the known/assumed breakdown, as it always has.
				return headQ + via + " [known: " + String.join(",", known) +
					(assumed.isEmpty() ? "" : "; assumed from initial: " + String.join(",", assumed)) +
					"; " + defaultText + "]";
			}
			// `via` sits between the head and the known/assumed breakdown, as it always has.
			return headQ + via + " [known: " + String.join(",", known) +
				"; assumed from initial: " + String.join(",", assumed) + "]";
		}
	}

	/**
	 * The body of a {@code bank ->} comment on a select-row board (Apple II, grm-1.10.38): the raw
	 * packed number as always (with {@code ?} while any bit is only assumed), then the fields THIS
	 * switch deposited by name, then only the windows whose occupant differs from the reset state
	 * (read and write split where they differ), then {@code via} and the uncertainty tail.
	 */
	private static String selectRowBody(BankState newState, BoardModel board, String via,
			int depositMask, int effective, BankState inState) {
		int mask = board.mask();
		boolean fullyKnown = newState.knownMask() == mask;
		StringBuilder sb = new StringBuilder();
		sb.append(effective).append(fullyKnown ? "" : "?");
		List<String> deposited = new ArrayList<>();
		for (FieldSpec f : board.fieldSpecs()) {
			if ((f.positionedMask() & depositMask) != 0) {
				deposited.add(f.name() + "=" +
					(f.fullyKnownIn(newState) ? String.valueOf(f.valueIn(effective)) : "?"));
			}
		}
		if (!deposited.isEmpty()) {
			sb.append(' ').append(String.join(",", deposited));
		}
		String moved = movedWindows(board, effective, inState);
		if (!moved.isEmpty()) {
			sb.append(" (").append(moved).append(')');
		}
		sb.append(via);
		if (!fullyKnown) {
			List<String> assumed = new ArrayList<>();
			int defaulted = board.interruptDefault().knownMask();
			int defaultedUnknown = 0;
			int width = 32 - Integer.numberOfLeadingZeros(mask);
			for (int bit = 0; bit < width; bit++) {
				int bitMask = 1 << bit;
				if ((mask & bitMask) == 0 || (newState.knownMask() & bitMask) != 0) {
					continue;
				}
				if ((defaulted & bitMask) != 0) {
					defaultedUnknown |= bitMask;
				}
				else {
					assumed.add(bit < board.stateBitNames().size() ? board.stateBitNames().get(bit)
							: ("bit" + bit));
				}
			}
			List<String> tail = new ArrayList<>();
			if (!assumed.isEmpty()) {
				tail.add("assumed from initial: " + String.join(",", assumed));
			}
			String defaultText = board.interruptDefault().describe(defaultedUnknown);
			if (defaultText != null) {
				tail.add(defaultText);
			}
			if (!tail.isEmpty()) {
				sb.append(" [").append(String.join("; ", tail)).append(']');
			}
		}
		return sb.toString();
	}

	/**
	 * The windows THIS switch changed: those whose occupant under {@code effective} differs from
	 * the one under {@code inState}, the state the site was entered with (bead grm-1.10.38,
	 * owner ruling). Declaration order, READ and WRITE compared separately. A window whose
	 * deciding bits {@code inState} does not fully know has an unknown before-occupant and counts
	 * as changed. A null {@code inState} compares against the reset state instead.
	 * Adjacent moved windows with the same split are grouped as {@code A..B}; an occupant named
	 * {@code <window>_X} shows as {@code X} so grouped windows can agree ({@code RAM_0200..RAM_4000:
	 * read MAIN, write AUX}). A window with no matching row in either state is skipped.
	 */
	private static String movedWindows(BoardModel board, int effective, BankState inState) {
		Map<String, String> now = board.occupantRow(effective);
		int beforeState =
			inState == null ? board.initialState() : board.effective(inState, board.mask());
		Map<String, String> reset = board.occupantRow(beforeState);
		record Moved(String name, String split) {}
		List<Moved> moved = new ArrayList<>();
		for (WindowModel w : board.windows().values()) {
			String read = now == null ? null : now.get(w.name());
			if (read == null) {
				continue;
			}
			String resetRead = reset == null ? null : reset.get(w.name());
			if (inState != null) {
				int deciding = board.decidingMask(w);
				if ((inState.knownMask() & deciding) != deciding) {
					resetRead = null; // unknown before: counts as changed
				}
			}
			String write = board.writeOccupant(w, read, effective);
			String resetWrite =
				resetRead == null ? null : board.writeOccupant(w, resetRead, beforeState);
			if (read.equals(resetRead) && write.equals(resetWrite)) {
				continue;
			}
			String r = shortOccupant(w.name(), read);
			String x = shortOccupant(w.name(), write);
			boolean sameSide = read.equals(write);
			// A window's own name is not part of the split when read and write agree and the
			// occupant keeps its full name, so only windows that really match are grouped.
			moved.add(new Moved(w.name(), sameSide ? r : "read " + r + ", write " + x));
		}
		List<String> groups = new ArrayList<>();
		for (int i = 0; i < moved.size();) {
			int j = i;
			while (j + 1 < moved.size() && moved.get(j + 1).split().equals(moved.get(i).split())) {
				j++;
			}
			String who = j == i ? moved.get(i).name()
					: moved.get(i).name() + ".." + moved.get(j).name();
			groups.add(who + ": " + moved.get(i).split());
			i = j + 1;
		}
		return String.join("; ", groups);
	}

	/** {@code occupant} without its window's {@code <window>_} prefix, when it has one. */
	private static String shortOccupant(String window, String occupant) {
		return occupant.startsWith(window + "_") ? occupant.substring(window.length() + 1)
				: occupant;
	}

	/**
	 * Routes a {@code bank ->} EOL comment through {@link BankCommentProvenance} when this
	 * program has one, so a later round can retract or refresh it (bead grm-3mg0), and falls
	 * back to the append-only {@link AnnotationGuard#addComment} when it does not.
	 * <p>
	 * The fallback is not dead code: {@link BankCommentProvenance#open} returns null if the
	 * property-map name is already taken by a map of another type. Losing retraction is a much
	 * smaller harm than refusing to annotate, so that degrades to the pre-grm-3mg0 behaviour
	 * rather than throwing.
	 */
	private static void writeBankComment(Listing listing, Address addr, String comment,
			BankCommentProvenance provenance) {
		// Both markers, whichever kind this comment is: a bank comment and a gap comment are two
		// renderings of ONE annotation slot per address (a site is resolved or it is not), and
		// the provenance record holds one segment per address, so they must defer to each other
		// exactly as each defers to itself. See BankCommentProvenance.plan.
		if (provenance == null) {
			AnnotationGuard.addComment(listing, addr, CommentType.EOL, comment, BANK_MARKER,
				GAP_MARKER);
			return;
		}
		provenance.apply(listing, addr, comment, BANK_MARKER, GAP_MARKER);
	}

	/**
	 * The idempotence key shared by {@link #annotateBankSwitch} and
	 * {@link #annotatePlacementProvenance}. Shared deliberately: a placement-provenance note
	 * DEFERS to an existing bank-switch annotation rather than stacking beside it, and that
	 * deferral is expressed by both writers using one marker.
	 */
	private static final String BANK_MARKER = "bank ->";

	/**
	 * Records that the reference at {@code addr} was placed into bank {@code bank} because the
	 * user pinned it via the {@link DescriptorHints#PLACEMENT_OVERRIDE_PROPERTY} override --
	 * dataflow did not recover the switchable bank here (grm-hsv.3). Uses the {@code bank ->}
	 * vocabulary so the provenance shows in the listing and the banktest dump, and defers to an
	 * existing bank-switch annotation rather than clobbering it.
	 */
	private static void annotatePlacementProvenance(Listing listing, Address addr, int bank,
			BankCommentProvenance provenance) {
		String comment = "bank -> " + bank + " [user override]";
		writeBankComment(listing, addr, comment, provenance);
	}

	/**
	 * Reads and parses the user bank-placement override
	 * ({@link DescriptorHints#PLACEMENT_OVERRIDE_PROPERTY}) a loader may have persisted:
	 * a window-name -> bank map applied in {@link #retargetReferences} where dataflow left a
	 * switchable bank unknown. Absent -> empty; a malformed value (should not happen -- the
	 * loader validated it) is logged and ignored, matching the loader-degradation convention.
	 */
	static Map<String, Integer> readPlacementOverride(BoardBankAnalyzer analyzer, Program program,
			MessageLog log) {
		String spec = program.getOptions(Program.PROGRAM_INFO)
				.getString(DescriptorHints.PLACEMENT_OVERRIDE_PROPERTY, null);
		if (spec == null || spec.isBlank()) {
			return Map.of();
		}
		try {
			Map<String, Integer> override = DescriptorHints.parsePlacementOverride(spec);
			if (!override.isEmpty()) {
				AnalyzerLog.info(analyzer, "placement override active: " + override);
			}
			return override;
		}
		catch (IllegalArgumentException e) {
			AnalyzerLog.warn(analyzer, log,
				"ignoring malformed placement override '" + spec + "': " + e.getMessage());
			return Map.of();
		}
	}

	/**
	 * Human description of an effective state: the occupant row on enumerated boards
	 * ({@code BASIC/IO/KERNAL}), field values on computed boards ({@code bank=3}).
	 * <p>
	 * A field whose recovered value the board's hardware would truncate renders BOTH numbers --
	 * {@code bank_5116=126 (wraps to 30)} -- never the wrapped one alone (bead grm-p25h, see
	 * {@link #wrappedValue}). Boards that do not declare {@code banking.bank_wrap} never take
	 * that branch, so their annotations are byte-identical to what they were.
	 */
	private static String describeState(BoardModel board,
			Map<String, Set<Integer>> bankUniverse, int effective) {
		Map<String, String> stateRow = board.occupantRow(effective);
		if (stateRow != null && !board.windows().isEmpty()) {
			List<String> parts = new ArrayList<>();
			for (String windowName : board.windows().keySet()) {
				parts.add(stateRow.getOrDefault(windowName, "?"));
			}
			return String.join("/", parts);
		}
		if (!board.fieldSpecs().isEmpty()) {
			List<String> parts = new ArrayList<>();
			for (FieldSpec f : board.fieldSpecs()) {
				Integer wrapped = wrappedValue(board, bankUniverse, f, effective);
				parts.add(f.name() + "=" + f.valueIn(effective) +
					(wrapped == null ? "" : " (wraps to " + wrapped + ")"));
			}
			return String.join(",", parts);
		}
		return "?";
	}

	// ------------------------------------------------------------------
	// Function-level bank-state summaries (grm-6a7.2, M3 scope)
	// ------------------------------------------------------------------

	/**
	 * Derives a {@link FunctionBankSummary} for every {@link Function} from the completed
	 * Phase-1/2 dataflow ({@code flow}), then flags direct call sites that violate a
	 * callee's {@code requiresOnEntry}: a WARNING bookmark, never a change to the tracked
	 * state. This is a read-only annotation layer -- nothing computed here is fed back
	 * into {@code flow} or re-influences {@link BankDataflowEngine#runDataflow}; M3 deliberately excludes
	 * any back-propagation/narrowing of Phase-1 state from these summaries (a mutual-
	 * fixpoint/termination-risk problem left to M4+, see the module doc / vision doc §9).
	 * <p>
	 * <b>exitState</b>: {@code flow.stateIn()} only retains each instruction's IN-state,
	 * not a separate OUT-state map. RTS/RTI never match a mechanism write (no shipped
	 * strategy recognizes a return instruction as a switch site), so an RTS/RTI's retained
	 * IN-state already equals its OUT-state -- the state control returns to the caller
	 * with. Merging (agree-bit join, same as {@link BankState#merge}) over every such exit
	 * instruction in a function's body is therefore a free, sound read-off; no separate
	 * OUT-state tracking needed.
	 * <p>
	 * <b>modifiedMask</b>: the union of every switch site's {@code effectMask} inside the
	 * function's own body, plus (bottom-up over the direct call graph) every directly
	 * called function's own {@code modifiedMask}. Indirect calls (the call instruction's
	 * flow does not resolve to a {@link Function} entry) are not found by the body walk
	 * below at all, so they never propagate -- a deliberate M3 conservatism (an indirect
	 * call's real target modifications are simply not counted; documented, not silently
	 * unsound, since {@code modifiedMask} is only ever used to log summaries in M3, never
	 * to gate anything).
	 * <p>
	 * <b>requiresOnEntry</b> (M3 scope: known-ness only -- value-level requirements, e.g.
	 * "select must equal exactly 6", are NOT modeled, only "select must be KNOWN"):
	 * for each switch site in a function's own body whose matched strategy answers
	 * {@link BankSwitchStrategy#effectDependsOnPriorState(Program, Instruction, MechanismState)}
	 * {@code true} <em>at that site</em> (i.e. an unknown
	 * outcome at the site is evidence the dispatch NEEDED a state bit it did not have on
	 * entry, not merely that {@code computeSwitch} happened to consult {@code inState}),
	 * the bits the switch's OWN effect ends up NOT knowing that the flowed-in
	 * {@code inState} ALSO did not know -- {@code effectMask & ~inState.knownMask &
	 * ~effect.knownMask()}. That intersection is exactly "the dispatch needed this bit
	 * and didn't have it": a strategy that does not depend on prior state (every cacheable
	 * strategy qualifies automatically, since {@code effectDependsOnPriorState()} defaults
	 * to {@code !cacheable()}) never contributes, and one that does but whose effect came
	 * out fully known anyway (e.g. a plain {@code LDA #imm/STA} sequence, or a masked-RMW
	 * read-back that resolved cleanly from known in-state) also contributes nothing, since
	 * {@code ~effect.knownMask()} is empty there. The predicate is deliberately not
	 * {@link BankSwitchStrategy#cacheable()} itself: a write-only mechanism such as
	 * serial-shift (MMC1) is non-cacheable purely because it ECHOES {@code inState}
	 * unchanged on its no-op branches, and inferring a requirement from its unknown
	 * outcome would produce false violations whose unknown-ness actually came from an
	 * unresolved DATA value, never from missing bank state. The question is asked per SITE
	 * for the same reason it is not asked as {@code cacheable()}, one level finer: memory-latch
	 * became non-cacheable in grm-mej.2 because it reads the bank back at the few sites that
	 * load a bank MIRROR, and answering per strategy there would have declared a requirement at
	 * every latch site that came out unknown for any reason at all. Bits the function itself
	 * establishes BEFORE a later consuming site are automatically excluded -- not by explicit
	 * program-order subtraction, but because {@code flow.stateIn()} at that later site
	 * already reflects every predecessor on the real CFG, including earlier code in the same
	 * function; no separate bookkeeping is needed or attempted. This own-body requirement
	 * is then unioned (again bottom-up over the direct call graph) with each directly
	 * called function's own {@code requiresOnEntry}, narrowed at the call site by
	 * {@code ~callSiteInState.knownMask()} -- exactly the same rule the violation check
	 * below applies at every caller, so a function that reliably establishes a callee's
	 * requirement before calling it does not itself inherit that requirement. Recursion
	 * and mutual recursion are handled by plain chaotic iteration to a fixpoint (masks
	 * only ever grow, so this always terminates) rather than an explicit SCC computation --
	 * equivalent result, simpler code. Indirect calls: not propagated, same as
	 * {@code modifiedMask} above.
	 *
	 * @return the number of new violation WARNING bookmarks placed
	 */
	static int annotateBankRequirementViolations(BoardBankAnalyzer analyzer, Program program,
			Listing listing, DataflowResult flow, BoardModel board, Set<Address> alreadyWarned,
			MessageLog log) {

		FunctionManager fm = program.getFunctionManager();

		// --- own (intra-function) contribution from this function's own switch sites ---
		Map<Function, Integer> ownModified = new LinkedHashMap<>();
		Map<Function, Integer> ownRequires = new LinkedHashMap<>();
		for (Map.Entry<Address, SwitchResult> e : flow.switchResults().entrySet()) {
			Address addr = e.getKey();
			Function f = fm.getFunctionContaining(addr);
			if (f == null) {
				continue; // switch site outside any known function -- not summarized
			}
			SwitchResult sr = e.getValue();
			ownModified.merge(f, sr.effectMask(), (a, b) -> a | b);
			BankState siteIn = flow.stateIn().get(addr);
			// Per SITE, not per strategy (grm-mej.2 §2d): a mechanism that reads the bank back
			// only at the handful of sites that actually do so must not blame every OTHER site's
			// unknown outcome on missing bank state. The strategy-wide predicate is the default
			// this resolves to for every strategy that does not override the overload. The real
			// site in-state is passed, narrowed to the mechanism's field-local coordinates as
			// everywhere else -- BankState.unknown() would over-report, since a mirror read
			// resolves (to unknown) whether or not the bank was known here.
			if (sr.strategy() != null && siteIn != null &&
				sr.strategy().effectDependsOnPriorState(program, listing.getInstructionAt(addr),
					sr.placement().toLocal(siteIn))) {
				int required = sr.effectMask() & ~(siteIn.knownMask() & sr.effectMask()) &
					~sr.effect().knownMask();
				if (required != 0) {
					ownRequires.merge(f, required, (a, b) -> a | b);
				}
			}
		}

		// --- direct call graph + exit points, one walk per function body (Ghidra's own
		// FunctionManager/references -- an unresolved indirect call flow target is simply
		// not a Function, so calledFunctions() below never includes it) ---
		List<Function> functions = new ArrayList<>();
		Map<Function, List<DirectCallSite>> callSites = new LinkedHashMap<>();
		Map<Function, List<Address>> exitAddrs = new LinkedHashMap<>();
		FunctionIterator allFuncs = fm.getFunctions(true);
		for (Function f : allFuncs) {
			functions.add(f);
			List<DirectCallSite> calls = new ArrayList<>();
			List<Address> exits = new ArrayList<>();
			for (Instruction instr : listing.getInstructions(f.getBody(), true)) {
				Address addr = instr.getMinAddress();
				if (flow.stateIn().get(addr) == null) {
					continue; // dataflow never reached this instruction (dead code)
				}
				if (instr.getFlowType().isCall()) {
					// reachableEntries, not getFlows(), so a call through a thunk or a relay
					// trampoline contributes the real callee to this graph rather than a
					// 3-byte stub that modifies nothing. Only getFunctionAt hits are taken:
					// this graph's nodes are Functions, and a mid-body entry has no Function
					// to be a node -- attributing it to its container would claim the caller
					// runs a body it entered partway into.
					for (Address flowAddr : reachableEntries(program, instr)) {
						Function callee = fm.getFunctionAt(flowAddr);
						if (callee == null || callee.isThunk()) {
							continue; // keep hopping: a thunk modifies nothing itself
						}
						calls.add(new DirectCallSite(addr, callee));
						break; // a direct call resolves to exactly one target
					}
				}
				else if (instr.getFlowType().isTerminal()) {
					exits.add(addr);
				}
			}
			callSites.put(f, calls);
			exitAddrs.put(f, exits);
		}

		// --- bottom-up propagation by chaotic iteration: modifiedMask/requiresOnEntry are
		// monotone non-decreasing set unions over a finite universe (the board's state
		// bits), so repeatedly relaxing every function against its direct callees
		// converges regardless of call-graph shape -- recursive/mutually-recursive SCCs
		// included, without singling them out for special handling ---
		Map<Function, Integer> modifiedMask = new LinkedHashMap<>();
		Map<Function, Integer> requiresOnEntry = new LinkedHashMap<>();
		for (Function f : functions) {
			modifiedMask.put(f, ownModified.getOrDefault(f, 0));
			requiresOnEntry.put(f, ownRequires.getOrDefault(f, 0));
		}
		boolean changed = true;
		while (changed) {
			changed = false;
			for (Function f : functions) {
				int mMask = modifiedMask.get(f);
				int rMask = requiresOnEntry.get(f);
				for (DirectCallSite cs : callSites.get(f)) {
					mMask |= modifiedMask.getOrDefault(cs.callee(), 0);
					BankState callerIn = flow.stateIn().get(cs.addr());
					if (callerIn != null) {
						rMask |= requiresOnEntry.getOrDefault(cs.callee(), 0) & ~callerIn.knownMask();
					}
				}
				if (mMask != modifiedMask.get(f) || rMask != requiresOnEntry.get(f)) {
					modifiedMask.put(f, mMask);
					requiresOnEntry.put(f, rMask);
					changed = true;
				}
			}
		}

		// --- exitState + one DEBUG-ish log line per function with a non-trivial summary
		// (M3 scope: log only, no persistence/UI) ---
		for (Function f : functions) {
			int mMask = modifiedMask.get(f);
			int rMask = requiresOnEntry.get(f);
			if (mMask == 0 && rMask == 0) {
				continue;
			}
			BankState exitState = null;
			for (Address addr : exitAddrs.get(f)) {
				BankState s = flow.stateIn().get(addr);
				if (s == null) {
					continue;
				}
				exitState = exitState == null ? s : BankState.merge(exitState, s);
			}
			if (exitState == null) {
				exitState = BankState.unknown();
			}
			AnalyzerLog.debug(analyzer, "[bank-summary] " + f.getName() + ": modifies " +
				describeBits(board, mMask) + "; requires on entry " + describeBits(board, rMask) +
				"; exit " + exitState);
		}

		// --- violation scan: a direct call site whose caller in-state is missing bits the
		// callee's requiresOnEntry needs. Dedupe policy: skip a site this run's own
		// switch/call-switch warning loop already bookmarked (alreadyWarned) -- that
		// existing WARNING already flags the site as bank-state-unsound; stacking a second
		// bookmark there would be redundant, not additional signal. A callee recognized as
		// a helper (findHelpers) is NOT unconditionally skipped: the existing helper-call
		// annotation only warns when the call's OWN argument recovery came up empty, which
		// is silent exactly in the case this feature targets (a data-only helper whose
		// caller never established the dispatch field the helper's mechanism consumes) --
		// see the module's bead report for the concrete MMC3 select+data investigation. ---
		int violations = 0;
		for (Function f : functions) {
			for (DirectCallSite cs : callSites.get(f)) {
				int required = requiresOnEntry.getOrDefault(cs.callee(), 0);
				if (required == 0 || alreadyWarned.contains(cs.addr())) {
					continue;
				}
				BankState callerIn = flow.stateIn().get(cs.addr());
				if (callerIn == null) {
					continue;
				}
				int missing = required & ~callerIn.knownMask();
				if (missing == 0) {
					continue;
				}
				program.getBookmarkManager().setBookmark(cs.addr(), BookmarkType.WARNING,
					analyzer.getBookmarkCategory(), "Bank state requirement violated: call to " +
						cs.callee().getName() + " requires " + describeBits(board, missing) +
						" known on entry, but it is unknown here");
				// The set doubles as this round's bookmarked-site record for
				// retractStaleBookmarks (grm-mej.26), so a violation site must join it too.
				alreadyWarned.add(cs.addr());
				violations++;
			}
		}
		return violations;
	}

	/** One direct call site inside a function's body: {@code addr} is the call
	 *  instruction, {@code callee} the {@link Function} its flow resolves to. */
	private record DirectCallSite(Address addr, Function callee) {}

	/**
	 * A function's Phase-3 bank-state transfer summary (grm-6a7.2). {@code exitState} is
	 * the agree-bit merge of the tracked IN-state at every RTS/RTI in the function's body
	 * (its OUT-state too -- see {@link #annotateBankRequirementViolations}'s javadoc), or
	 * {@link BankState#unknown()} when the function has no tracked exit instruction at all
	 * (e.g. an infinite-loop routine). {@code modifiedMask} is which board state bits any
	 * execution of this function (or anything it directly calls, transitively) may change.
	 * {@code requiresOnEntry} is which board state bits must be KNOWN on entry for this
	 * function's own switch dispatch and its (transitive, direct-call-only) callees' to be
	 * sound -- known-ness only, not a required value (M3 scope). Currently computed
	 * in-line by {@link #annotateBankRequirementViolations} rather than materialized as a
	 * standalone map; this record documents the exact data model that computation
	 * populates per function, for anything that wants to consume it wholesale later
	 * (e.g. M4's UI/persistence).
	 */
	@SuppressWarnings("UnusedNestedClass") // documentation-only data model, linked from javadoc
	private record FunctionBankSummary(BankState exitState, int modifiedMask, int requiresOnEntry) {}

	/** Human-readable rendering of a board state bitmask, by {@code banking.state} field
	 *  name (deduplicated -- a multi-bit field's several tracked bits collapse to its one
	 *  name), matching the field-name vocabulary {@link #annotateBankSwitch} already uses.
	 *  {@code "(none)"} for an empty mask; a raw hex fallback for bits outside every known
	 *  field (should not occur for a mask derived from {@code board.mask()}). */
	private static String describeBits(BoardModel board, int bitMask) {
		if (bitMask == 0) {
			return "(none)";
		}
		List<String> names = new ArrayList<>();
		for (FieldSpec f : board.fieldSpecs()) {
			if ((f.positionedMask() & bitMask) != 0 && !names.contains(f.name())) {
				names.add(f.name());
			}
		}
		if (names.isEmpty()) {
			return "0x" + Integer.toHexString(bitMask);
		}
		return String.join(",", names);
	}

	// ------------------------------------------------------------------
	// Reference retargeting
	// ------------------------------------------------------------------

	/**
	 * What {@link #retargetReferences} did at one instruction: {@code added} overlay references
	 * placed or confirmed, {@code retired} stale base-space references deleted because an
	 * overlay reference replaced them (bead grm-bfb), and {@code retracted} overlay references an
	 * earlier analysis round placed that this one no longer derives (bead grm-if81).
	 */
	record Retargeted(int added, int retired, int retracted) {
		static final Retargeted NONE = new Retargeted(0, 0, 0);

		Retargeted(int added, int retired) {
			this(added, retired, 0);
		}

		Retargeted plus(Retargeted o) {
			return new Retargeted(added + o.added, retired + o.retired, retracted + o.retracted);
		}
	}

	/**
	 * Identity of one base-space reference out of an instruction -- operand index and target
	 * offset -- for the per-arm bookkeeping below. {@code Reference.equals} also compares the
	 * reference type, which the read-modify-write split re-types, so it is not the key.
	 */
	private record BaseRefKey(int opIndex, long offset) {
		static BaseRefKey of(Reference ref) {
			return new BaseRefKey(ref.getOperandIndex(), ref.getToAddress().getOffset());
		}
	}

	/**
	 * One access to resolve: an operand's target OFFSET in the banked address range plus the
	 * reference type it was made with. Seeds are what {@link #retargetForState} iterates rather
	 * than the instruction's base-space references directly, because once a base-space reference
	 * has been retired (bead grm-bfb) the overlay reference that replaced it is the only record
	 * left that this operand reaches the banked range at all -- and the analyzer re-runs to a
	 * whole-program fixpoint, so a LATER round can arrive at the same site with a different
	 * state (nesskiptest: a post-script recovers a hidden entry, and the JSR after it moves
	 * from bank 2 to bank 1 between rounds). Seeding only from base-space references would
	 * make the first round's retirement erase the second round's work.
	 */
	record Seed(int opIndex, long offset, RefType refType) {
		private BaseRefKey key() {
			return new BaseRefKey(opIndex, offset);
		}
	}

	/**
	 * The accesses out of {@code instr} to resolve: every base-space reference, then every
	 * reference into an overlay of {@code baseSpace} folded back to its physical offset, without
	 * duplicates. Overlay-derived seeds come after base-space ones and WRITE-typed before the
	 * rest, so a re-run over an already-split read-modify-write (grm-5tl.9) meets the write
	 * side first and leaves its reference primary, as the first placement did.
	 * <p>
	 * A reference from an overlay-resident instruction into ITS OWN overlay is not a seed. Those
	 * are Ghidra's, not this pass's -- the switch-table analysis writes a {@code COMPUTED_JUMP}
	 * per case into the space the table lives in (rcproam {@code W8000_M0_B0::8068}) -- and
	 * re-placing them here only churned which case was primary, which the A/B for grm-bfb
	 * caught as the one consistent movement on that row.
	 * <p>
	 * Nor is a reference from an overlay-resident instruction into a SIBLING overlay at an offset
	 * inside the instruction's own block (grm-m52v). The residence clamp pins that block's window
	 * to the instruction's own bank in every state, so re-resolving such a seed can only ever name
	 * the instruction's own overlay: this pass never places one. It comes from an analysis that
	 * knew better than residence -- a cross-bank jump-table pin read from the bank an in-run
	 * switch selects (grm-pwuh: deadly_towers {@code PRG_ALL_B2::fc51 -> PRG_ALL_B3::*}). Seeding
	 * it here added an own-bank twin of every pinned target (18 at {@code fc51}, 6 at
	 * {@code PRG_ALL_B3::fc3c}, one of them a PPU mirror) and disassembled at them.
	 */
	static List<Seed> seeds(Instruction instr, AddressSpace baseSpace) {
		return seeds(instr, baseSpace, null);
	}

	/**
	 * {@link #seeds(Instruction, AddressSpace)} for the retargeting pass, which knows which
	 * overlay references are its own ({@code owned}, from {@link OverlayRefProvenance}; null
	 * keeps every overlay reference a candidate, for a caller with no record).
	 * <p>
	 * A COMPUTED overlay reference this pass does not own is not a seed (grm-88re). Another
	 * analyzer placed it, and it placed it knowing which bank each entry belongs to -- rygar's
	 * {@code c190 JMP ($0000)} carries eleven {@code SplitDispatchTableAnalyzer} references,
	 * one per slot, into banks 3, 5 and 6 read from the slot's own bank table. Folding those back
	 * to physical offsets and re-resolving them under the state at the jump (unknown there, so
	 * {@code board.effective} filled it with the interrupt-exit fallback, bank 3)
	 * added a bank-3 twin of every pointer that was right in another bank (ten of 21), and
	 * disassembled bank-3 bytes as code. The same argument as grm-m52v, for a reference whose
	 * author is not the instruction's own residence. The pass's own placements stay seeds: that
	 * is what lets a later round re-resolve a site whose base reference was retired
	 * (nesskiptest, see {@link Seed}). Ownership is the provenance record, so it survives a
	 * re-run; a USER_DEFINED computed reference is nobody's placement and is likewise left
	 * alone, and a non-computed overlay reference (data, a read, a call) is unchanged.
	 */
	static List<Seed> seeds(Instruction instr, AddressSpace baseSpace,
			Set<OverlayRefProvenance.Placed> owned) {
		Set<Seed> out = new LinkedHashSet<>();
		List<Seed> fromOverlays = new ArrayList<>();
		AddressSpace own = instr.getMinAddress().getAddressSpace();
		MemoryBlock ownBlock = own.isOverlaySpace()
				? instr.getProgram().getMemory().getBlock(instr.getMinAddress()) : null;
		for (Reference ref : instr.getReferencesFrom()) {
			if (RefType.CALL_OVERRIDE_UNCONDITIONAL.equals(ref.getReferenceType())) {
				continue; // states where the flow goes, in which page too (grm-1.12.10)
			}
			Address to = ref.getToAddress();
			AddressSpace space = to.getAddressSpace();
			Seed seed = new Seed(ref.getOperandIndex(), to.getOffset(), ref.getReferenceType());
			if (space.equals(baseSpace)) {
				out.add(seed);
			}
			else if (space.isOverlaySpace() && baseSpace.equals(space.getPhysicalSpace()) &&
				!space.equals(own) && !insideOwnBlock(ownBlock, to.getOffset()) &&
				!(owned != null && ref.getReferenceType().isComputed() && !owned.contains(
					new OverlayRefProvenance.Placed(ref.getOperandIndex(), space.getName(),
						to.getOffset())))) {
				fromOverlays.add(seed);
			}
		}
		fromOverlays.sort((a, b) -> Boolean.compare(!a.refType().isWrite(), !b.refType().isWrite()));
		out.addAll(fromOverlays);
		return new ArrayList<>(out);
	}

	/** Whether {@code offset} lies in {@code block}'s range ({@code false} for no block). */
	private static boolean insideOwnBlock(MemoryBlock block, long offset) {
		return block != null && offset >= block.getStart().getOffset() &&
			offset <= block.getEnd().getOffset();
	}

	/**
	 * {@link #addOverlayRef} with primacy tracked per operand target across the seeds of ONE
	 * state: the first placement at a key that was allowed to be primary takes it, and every
	 * later placement at the same key (the read side of a split read-modify-write, or an
	 * overlay-derived seed re-covering a base-space one) is a secondary.
	 */
	private static int placeOverlayRef(BoardBankAnalyzer analyzer, Program program,
			ReferenceManager refMgr, Instruction instr, BaseRefKey key, String targetSpaceName,
			RefType refType, boolean makePrimary, Set<BaseRefKey> primaryGiven,
			OverlayRefProvenance.Placements placed, TaskMonitor monitor, MessageLog log) {
		if (targetSpaceName.equals("none") || targetSpaceName.equals("mechanism")) {
			// Not occupants: the write vanishes, or is a bank switch. It reaches no memory, so
			// there is nothing to refer to and nothing wrong with the map (grm-11h7).
			return 0;
		}
		boolean primary = makePrimary && !primaryGiven.contains(key);
		int n = addOverlayRef(analyzer, program, refMgr, instr, key.offset(), key.opIndex(),
			targetSpaceName, refType, primary, placed, monitor, log);
		if (n > 0 && primary) {
			primaryGiven.add(key);
		}
		return n;
	}

	/**
	 * Resolves every base-space reference out of {@code instr} against each whole bank state
	 * live there, attaching an overlay reference to the occupant the access actually reaches,
	 * and then RETIRES the base-space reference an overlay reference replaced (bead grm-bfb).
	 * <p>
	 * One state everywhere path forking did not reach; one per arm downstream of a fork (bead
	 * grm-wul), each retargeted in turn -- one overlay reference per distinct bank -- with only
	 * the FIRST arm allowed to make its reference primary. Every later arm's reference is added
	 * as a secondary, so the listing shows all arms' targets and the primary is the first arm's,
	 * deterministically. A state that resolves to the home bank places nothing.
	 * <p>
	 * <b>Why the base reference is deleted rather than left as a secondary</b> (owner's ruling
	 * on grm-bfb, 2026-09-20): the base-space block at a resolved target is only the HOME
	 * occupant of the containing window, so once the live state says the access reaches a
	 * different occupant, the stock reference is a known-wrong answer at that site -- and on a
	 * real ROM it need not even be a plausible one. Two smb3 witnesses (base:94cd, base:cb61)
	 * land in an instruction interior, and the second disassembles into a phantom mapper-register
	 * write that fed false bank-switch evidence back into this very analysis. Demoting to
	 * non-primary leaves all of that in the call graph and the references-to view; deleting
	 * removes it. The decompiler was never the problem: it follows the primary CALL reference
	 * ({@code InstructionPcodeOverride.getPrimaryCallReference}, verified at 12.1.3).
	 * <p>
	 * <b>When the base reference survives.</b> It is retired only if EVERY live state resolved
	 * that reference away from the home occupant with the selecting field FULLY known, and an
	 * overlay reference was actually placed for each of them. Any arm that resolves to home,
	 * or either side of a read-modify-write that resolves to home ({@code INC $A000} in C64
	 * state 7 reads BASIC and writes {@code RAM_A000}), means the base reference is genuinely
	 * right for that path and it stays -- as a secondary, since the first arm's overlay
	 * reference took primacy. A partially known state keeps it too: the overlay reference
	 * placed under partial knowledge is the initial-state fallback filling the unknown bits,
	 * a guess this pass has always made, and a guess may add a reference but must not delete
	 * the stock one (a user placement override counts as known -- it is the user's assertion).
	 * A reference {@link #addOverlayRef} could not place (no overlay space of that name)
	 * leaves the base reference alone: nothing better exists. A {@code USER_DEFINED} base
	 * reference is never deleted ({@link AnnotationGuard#mayDisplace}).
	 * <p>
	 * <b>And it always survives an INTRA-WINDOW access from base space</b> -- base-space code
	 * calling, branching to, or reading its own window (nesmmc1test's {@code JSR $C200} from
	 * {@code $C06C}, both in {@code WC000}). Such a reference is the physical block's own
	 * control-flow and data graph, and this project's passes read that graph through
	 * references: {@code HelperDiscovery.calledHelper} resolves a callee over
	 * {@code getFlows()}, {@code FlowEdges.isControlFlowJoin} and the fork engine's
	 * predecessor walk over {@code getReferencesTo}. Retiring it silently unrecognizes the
	 * helper (the call folds to "no bank effect") and cuts joins out of base-space functions --
	 * and on a real cartridge it would hit every routine duplicated into every bank, whose
	 * base copy legitimately runs under a non-home bank state. Both smb3 witnesses are
	 * CROSS-window ({@code $8000}-window caller into the {@code $C000} window and the
	 * reverse), which is the case the ruling was made on; the overlay reference is still added
	 * for the intra-window case exactly as before, only the deletion is withheld.
	 */
	static Retargeted retargetReferences(BoardBankAnalyzer analyzer, Program program,
			ReferenceManager refMgr, AddressSpace baseSpace, Instruction instr, BoardModel board,
			Map<String, Set<Integer>> bankUniverse, List<BankState> states,
			Map<String, Integer> placementOverride, TaskMonitor monitor, MessageLog log,
			BankCommentProvenance provenance, OverlayRefProvenance refProvenance) {
		Set<BaseRefKey> replaced = new HashSet<>();
		Set<BaseRefKey> keepBase = new HashSet<>();
		OverlayRefProvenance.Placements placed = new OverlayRefProvenance.Placements();
		Set<OverlayRefProvenance.Placed> owned =
			refProvenance == null ? null : refProvenance.recorded(instr);
		int added = 0;
		boolean makePrimary = true;
		for (BankState state : states) {
			added += retargetForState(analyzer, program, refMgr, baseSpace, instr, board,
				bankUniverse, state, placementOverride, monitor, log, provenance, makePrimary,
				replaced, keepBase, placed, owned);
			makePrimary = false;
		}
		int retired = 0;
		for (Reference ref : instr.getReferencesFrom()) {
			if (!ref.getToAddress().getAddressSpace().equals(baseSpace)) {
				continue;
			}
			BaseRefKey key = BaseRefKey.of(ref);
			if (replaced.contains(key) && !keepBase.contains(key) &&
				AnnotationGuard.mayDisplace(ref)) {
				if (ref.getReferenceType().isCall() && analyzer != null) {
					analyzer.noteRetiredCall(ref.getFromAddress(), ref.getToAddress());
				}
				refMgr.delete(ref);
				retired++;
			}
		}
		// grm-if81: retract the overlay references an EARLIER round placed here and this one did
		// not -- after retirement, so a base reference this round retired is never "restored".
		int retracted = refProvenance == null ? 0
				: refProvenance.settle(refMgr, instr, baseSpace, placed);
		return new Retargeted(added, retired, retracted);
	}

	/** Single-state {@link #retargetReferences(BoardBankAnalyzer, Program, ReferenceManager,
	 *  AddressSpace, Instruction, BoardModel, Map, List, Map, TaskMonitor, MessageLog,
	 *  BankCommentProvenance, OverlayRefProvenance)}. */
	static Retargeted retargetReferences(BoardBankAnalyzer analyzer, Program program,
			ReferenceManager refMgr, AddressSpace baseSpace, Instruction instr, BoardModel board,
			Map<String, Set<Integer>> bankUniverse, BankState inState,
			Map<String, Integer> placementOverride, TaskMonitor monitor, MessageLog log,
			BankCommentProvenance provenance, OverlayRefProvenance refProvenance) {
		return retargetReferences(analyzer, program, refMgr, baseSpace, instr, board, bankUniverse,
			List.of(inState), placementOverride, monitor, log, provenance, refProvenance);
	}

	/*
	 * One arm of {@link #retargetReferences}: places overlay references for {@code inState} and
	 * records, per base-space reference, whether a fully-known state {@code replaced} it with an
	 * overlay reference and whether this state says to {@code keepBase} (it resolves to home, or
	 * was not fully known) -- the two facts the caller's retirement rule needs across all arms.
	 * Returns the number of overlay references placed or confirmed.
	 */
	// ------------------------------------------------------------------
	// Shared offset/state resolution (bead grm-rnf0): the pure "what occupant does this
	// base-space offset resolve to under this bank state" computation, factored out of
	// {@link #retargetForState} so {@link #retargetInlineJumpTablePointers} (an inline jump
	// table's cross-window pointer entries, resolved against the state live at the dispatching
	// JSR rather than at an instruction's own operand) uses the SAME resolution rather than a
	// copy that could drift. Each method below is a pure readout with no side effects --
	// {@code retargetForState} still owns every placement, bookkeeping and provenance decision,
	// exactly as before this refactor.
	// ------------------------------------------------------------------

	/**
	 * One enumerated WINDOW's occupant under an already-looked-up state row: the overlay target
	 * name for a read and for a write (the same unless the occupant declares {@code on_write}),
	 * and the window's home occupant name (so the caller can tell whether either target is
	 * already what base space holds). Null ({@link #resolveWindowOccupant}) when the row names
	 * no occupant, or an unknown one, for this window.
	 */
	private record WindowResolution(String readTarget, String writeTarget, String homeOccupant) {}

	private static WindowResolution resolveWindowOccupant(BoardModel board,
			Map<String, String> stateRow, WindowModel window, int effective) {
		String occupantName = stateRow.get(window.name());
		OccupantModel occupant = occupantName == null ? null : window.occupants().get(occupantName);
		if (occupant == null) {
			return null;
		}
		String homeOccupant = board.homeOccupantByWindow().get(window.name());
		// grm-1.10.23: a select window's matching row may name the write target itself ("none" =
		// writes vanish, the same string on_write: none yields); BoardModel.writeOccupant has the rule.
		String writeTarget = board.writeOccupant(window, occupantName, effective);
		return new WindowResolution(occupantName, writeTarget, homeOccupant);
	}

	/**
	 * One banked window's bank under one state (a COMPUTED window or a mode-varying INSTANCE):
	 * the bank the hardware would actually select (canonicalized per {@code banking.bank_wrap},
	 * with a placement override applied when dataflow left the field unknown), whether that is the field's HOME value (base space is
	 * already correct), whether the selecting field was fully known, and whether an override was
	 * applied (the caller needs this last one only to decide placement-override provenance).
	 */
	private record WindowBank(int bank, boolean home, boolean fullyKnown, boolean overridden) {}

	private static WindowBank resolveComputedBank(BoardModel board,
			Map<String, Set<Integer>> bankUniverse, BankState state, int effective,
			Map<String, Integer> placementOverride, ComputedWindowModel computed) {
		FieldSpec field = computed.field();
		// Names an overlay, so every path canonicalizes (grm-5dgx): a window that ignores low
		// field bits realizes only the lowest value per image. "Known" means the DECODED bits
		// are pinned -- the residence clamp pins no more than those.
		int bankValue = computed.canonical(canonicalBank(board.bankWrap(),
			bankUniverse.get(computed.name()), field.valueIn(effective)));
		boolean bankKnown = computed.decodedKnownIn(state);
		Integer overrideBank = placementOverride.get(computed.name());
		boolean overridden = !bankKnown && overrideBank != null;
		if (overridden) {
			bankValue = computed.canonical(overrideBank);
		}
		boolean home = bankValue == computed.canonical(field.valueIn(board.initialState()));
		return new WindowBank(bankValue, home, bankKnown, overridden);
	}

	/**
	 * {@link #resolveComputedBank} for one memory.layouts[] mode-varying window INSTANCE, for an
	 * instance that itself declares a {@code bankField} (a fixed instance has nothing to resolve here --
	 * its only question, home mode or not, is answered by the caller directly). {@code home} is
	 * true only when the instance's MODE is also the board's home mode: a non-home mode's "same
	 * bank number as home" is not actually home, since a different mode is live.
	 */
	private static WindowBank resolveModeBank(BoardModel board,
			Map<String, Set<Integer>> bankUniverse, BankState state, int effective, int modeValue,
			Map<String, Integer> placementOverride, ModeWindowModel instance) {
		int bank = instance.canonical(canonicalBank(board.bankWrap(),
			bankUniverse.get(modeBankKey(instance.name(), modeValue)),
			instance.bankField().valueIn(effective)));
		boolean bankKnown = instance.decodedKnownIn(state);
		Integer overrideBank = placementOverride.get(instance.name());
		boolean overridden = !bankKnown && overrideBank != null;
		if (overridden) {
			bank = instance.canonical(overrideBank);
		}
		boolean home = modeValue == board.homeModeValue() &&
			bank == instance.canonical(instance.bankField().valueIn(board.initialState()));
		return new WindowBank(bank, home, bankKnown, overridden);
	}

	private static int retargetForState(BoardBankAnalyzer analyzer, Program program,
			ReferenceManager refMgr, AddressSpace baseSpace, Instruction instr, BoardModel board,
			Map<String, Set<Integer>> bankUniverse, BankState inState,
			Map<String, Integer> placementOverride, TaskMonitor monitor, MessageLog log,
			BankCommentProvenance provenance, boolean makePrimary, Set<BaseRefKey> replaced,
			Set<BaseRefKey> keepBase, OverlayRefProvenance.Placements placed,
			Set<OverlayRefProvenance.Placed> owned) {

		int effective = board.effective(inState, board.mask());
		Map<String, String> stateRow = board.occupantRow(effective);
		// An enumerated table window's occupant row is keyed by the WHOLE effective state, so the
		// resolution is only as certain as every bit of it (a select window: the bits its rows
		// mention; see BoardModel.decidingMask).
		// Where the instruction itself sits, for the intra-window rule (see the javadoc): a
		// base-space instruction's reference into its OWN window is never retired.
		boolean fromBase = instr.getMinAddress().getAddressSpace().equals(baseSpace);
		long fromOffset = instr.getMinAddress().getOffset();

		int added = 0;
		Set<BaseRefKey> primaryGiven = new HashSet<>();
		for (Seed seed : seeds(instr, baseSpace, owned)) {
			long offset = seed.offset();
			RefType refType = seed.refType();
			BaseRefKey key = seed.key();

			WindowModel window = findWindow(board.windows(), offset);
			if (window != null && stateRow != null) {
				WindowResolution wr = resolveWindowOccupant(board, stateRow, window, effective);
				if (wr == null) {
					continue;
				}
				// A select window depends only on the bits its rows mention (grm-1.10.23).
				int decidingMask = board.decidingMask(window);
				boolean windowKnown = (inState.knownMask() & decidingMask) == decidingMask;
				// The home occupant already lives in base space at this offset, so any target
				// that resolves to it needs no overlay reference.
				String homeOccupant = wr.homeOccupant();
				@SuppressWarnings("ReferenceEquality") // the board map hands out one instance per window
				boolean selfWindow = fromBase && findWindow(board.windows(), fromOffset) == window;
				String readTarget = wr.readTarget();
				String writeTarget = wr.writeTarget();

				if (refType.isRead() && refType.isWrite() && !readTarget.equals(writeTarget)) {
					// A read-modify-write (e.g. INC $D000) across a write-under-ROM boundary
					// reads one occupant and writes another; emit both sides rather than
					// dropping the read. Keep the write primary (the pre-fix behavior) and add
					// the read as a secondary reference.
					boolean writeHome = writeTarget.equals(homeOccupant);
					boolean readHome = readTarget.equals(homeOccupant);
					int placedWrite = 0;
					int placedRead = 0;
					if (!writeHome) {
						placedWrite = placeOverlayRef(analyzer, program, refMgr, instr, key,
							writeTarget, RefType.WRITE, makePrimary, primaryGiven, placed, monitor, log);
						added += placedWrite;
					}
					if (!readHome) {
						placedRead = placeOverlayRef(analyzer, program, refMgr, instr, key,
							readTarget, RefType.READ, makePrimary, primaryGiven, placed, monitor, log);
						added += placedRead;
					}
					if (writeHome || readHome || !windowKnown || selfWindow) {
						keepBase.add(key);
					}
					else if (placedWrite > 0 && placedRead > 0) {
						replaced.add(key);
					}
				}
				else {
					String target = refType.isWrite() ? writeTarget : readTarget;
					if (target.equals(homeOccupant)) {
						keepBase.add(key);
					}
					else if (placeOverlayRef(analyzer, program, refMgr, instr, key, target, refType,
						makePrimary, primaryGiven, placed, monitor, log) > 0) {
						added++;
						(windowKnown && !selfWindow ? replaced : keepBase).add(key);
					}
				}
			}
			else {
				ComputedWindowModel computed = findWindow(board.computedWindows(), offset);
				if (computed != null) {
					if (refType.isWrite() && "mechanism".equals(computed.onWrite())) {
						// a store here is a mapper-latch poke, not a memory write; the
						// strategy already models it -- nothing to retarget.
						continue;
					}
					// Same override rule as the mode-varying branch below (grm-hsv.3 / grm-v6o):
					// when dataflow did not FULLY pin this window's bank, a user placement
					// override for it takes over; flow always wins when it knows. Until grm-iqq
					// this branch never consulted the override at all, so `-loader-placement
					// WA000:5` on MMC3 -- whose r7 window is mode-invariant and therefore
					// hoisted here rather than into memory.layouts[] -- was accepted by the
					// loader, logged as active by the analyzer, and silently did nothing.
					WindowBank cr = resolveComputedBank(board, bankUniverse, inState,
						effective, placementOverride, computed);
					if (cr.home()) {
						// the home bank lives in base space at this offset -- default is right.
						keepBase.add(key);
						continue;
					}
					@SuppressWarnings("ReferenceEquality") // the board map hands out one instance per window
					boolean selfWindow =
						fromBase && findWindow(board.computedWindows(), fromOffset) == computed;
					if (placeOverlayRef(analyzer, program, refMgr, instr, key,
						OverlayNaming.bankBlockName(computed.name(), cr.bank()),
						refType, makePrimary, primaryGiven, placed, monitor, log) > 0) {
						added++;
						((cr.fullyKnown() || cr.overridden()) && !selfWindow ? replaced : keepBase)
								.add(key);
					}
					if (cr.overridden()) {
						annotatePlacementProvenance(program.getListing(), instr.getMinAddress(),
							cr.bank(), provenance);
					}
				}
				else if (board.modeField() != null) {
					// memory.layouts[] mode-varying window: two-level lookup -- which layout
					// (mode) is active, then which instance of this window that layout defines
					// covers the offset.
					int modeValue = board.modeField().valueIn(effective);
					boolean modeKnown = board.modeField().fullyKnownIn(inState);
					ModeWindowModel instance = findModeWindowAt(board.modeWindows(), modeValue, offset);
					if (instance == null) {
						// offset not covered by any instance of this window under the active mode
						continue;
					}
					if (refType.isWrite() && "mechanism".equals(instance.onWrite())) {
						continue;
					}
					ModeWindowModel own = fromBase
							? findModeWindowAt(board.modeWindows(), modeValue, fromOffset) : null;
					boolean selfWindow = own != null && own.name().equals(instance.name());
					if (instance.bankField() == null) {
						// fixed instance for this mode
						if (modeValue == board.homeModeValue()) {
							// home mode's fixed instance lives in base space -- default is right.
							keepBase.add(key);
							continue;
						}
						if (placeOverlayRef(analyzer, program, refMgr, instr, key,
							OverlayNaming.modeBlockName(instance.name(), modeValue),
							refType, makePrimary, primaryGiven, placed, monitor, log) > 0) {
							added++;
							(modeKnown && !selfWindow ? replaced : keepBase).add(key);
						}
					}
					else {
						// Canonicalized first, for the same reason as the computed-window branch
						// above (bead grm-p25h): a board that truncates bank numbers writes a
						// value the image has no slice for, and the overlay to find is the one
						// the hardware would really have selected. When dataflow did not pin the
						// switchable bank at this site, a user placement override for this window
						// instance takes over (flow always wins when it knows) -- see grm-hsv.3,
						// and grm-v6o for why knowledge is all-or-nothing per field.
						WindowBank mr = resolveModeBank(board, bankUniverse, inState,
							effective, modeValue, placementOverride, instance);
						if (mr.home()) {
							// home mode's home bank lives in base space -- default is right.
							keepBase.add(key);
							continue;
						}
						if (placeOverlayRef(analyzer, program, refMgr, instr, key,
							OverlayNaming.modeBankBlockName(instance.name(), modeValue,
								mr.bank()), refType, makePrimary, primaryGiven, placed, monitor, log) > 0) {
							added++;
							(modeKnown && (mr.fullyKnown() || mr.overridden()) && !selfWindow
									? replaced : keepBase).add(key);
						}
						if (mr.overridden()) {
							annotatePlacementProvenance(program.getListing(), instr.getMinAddress(),
								mr.bank(), provenance);
						}
					}
				}
			}
		}
		return added;
	}

	/**
	 * Where a base-space OFFSET lands under one bank state, as {@link #resolveOffsetOccupant}
	 * answers it: the overlay address-space name of the occupant/bank the state selects for the
	 * window the offset falls in, whether the selecting state was fully known (a guess must
	 * not displace a correct default), and whether that occupant is the window's HOME one (base
	 * space is then already right and no overlay copy need be consulted).
	 */
	public record OffsetResolution(String space, boolean fullyKnown, boolean home) {}

	/**
	 * The shared "which overlay does this base-space offset reach under this state" resolution
	 * (bead grm-fj4m, extracted from {@link #retargetInlineJumpTablePointers}'s inline copy so
	 * {@code HelperDiscovery.calledHelper}'s bank-aware overload uses the SAME answer rather
	 * than one that could drift). Tries, in order: an enumerated window's occupant, a computed
	 * window's bank, then a {@code memory.layouts[]} mode window's instance (with the
	 * {@code modeKnown && bank known} rule). Returns null when the offset is in no tracked
	 * window or the state names no occupant for it. A pure readout: no placement, no logging.
	 */
	public static OffsetResolution resolveOffsetOccupant(BoardModel board,
			Map<String, Set<Integer>> bankUniverse, BankState state, long offset,
			Map<String, Integer> placementOverride) {
		int effective = board.effective(state, board.mask());
		WindowModel window = findWindow(board.windows(), offset);
		if (window != null) {
			Map<String, String> stateRow = board.occupantRow(effective);
			WindowResolution wr =
				stateRow == null ? null : resolveWindowOccupant(board, stateRow, window, effective);
			if (wr == null) {
				return null;
			}
			int decidingMask = board.decidingMask(window);
			return new OffsetResolution(wr.readTarget(),
				(state.knownMask() & decidingMask) == decidingMask,
				wr.readTarget().equals(wr.homeOccupant()));
		}
		ComputedWindowModel computed = findWindow(board.computedWindows(), offset);
		if (computed != null) {
			WindowBank cr = resolveComputedBank(board, bankUniverse, state, effective,
				placementOverride, computed);
			return new OffsetResolution(
				OverlayNaming.bankBlockName(computed.name(), cr.bank()),
				cr.fullyKnown() || cr.overridden(), cr.home());
		}
		if (board.modeField() != null) {
			int modeValue = board.modeField().valueIn(effective);
			boolean modeKnown = board.modeField().fullyKnownIn(state);
			ModeWindowModel instance = findModeWindowAt(board.modeWindows(), modeValue, offset);
			if (instance == null) {
				return null;
			}
			if (instance.bankField() == null) {
				return new OffsetResolution(
					OverlayNaming.modeBlockName(instance.name(), modeValue),
					modeKnown, modeValue == board.homeModeValue());
			}
			WindowBank mr = resolveModeBank(board, bankUniverse, state, effective,
				modeValue, placementOverride, instance);
			return new OffsetResolution(OverlayNaming.modeBankBlockName(
				instance.name(), modeValue, mr.bank()),
				modeKnown && (mr.fullyKnown() || mr.overridden()), mr.home());
		}
		return null;
	}

	/**
	 * The bank-selecting field of the banked window {@code offset} falls in under {@code state} --
	 * a computed window's field, or the active mode's instance's bank field (the mode read the
	 * way {@link #retargetForState} reads it) -- or null for an offset in no banked window, a
	 * fixed instance or an enumerated window. A pure readout (bead grm-5tl.20.5: it answers both
	 * "does this reference reach a window the field selects" and "does this instruction itself
	 * reside in one").
	 */
	static FieldSpec bankFieldAt(BoardModel board, BankState state, long offset) {
		return bankFieldAt(board, state, offset, null);
	}

	/**
	 * {@link #bankFieldAt(BoardModel, BankState, long)} for an ACCESS of type {@code refType}: a
	 * write into a window whose {@code on_write} is {@code mechanism} is a mapper-latch poke, not a
	 * memory access ({@link #retargetForState} skips it too), so it reaches no bank and answers
	 * null. A null {@code refType} asks the plain residence question.
	 */
	static FieldSpec bankFieldAt(BoardModel board, BankState state, long offset, RefType refType) {
		boolean write = refType != null && refType.isWrite();
		ComputedWindowModel computed = findWindow(board.computedWindows(), offset);
		if (computed != null) {
			return write && "mechanism".equals(computed.onWrite()) ? null : computed.field();
		}
		if (board.modeField() == null) {
			return null;
		}
		int modeValue = board.modeField().valueIn(board.effective(state, board.mask()));
		ModeWindowModel instance = findModeWindowAt(board.modeWindows(), modeValue, offset);
		if (instance == null || (write && "mechanism".equals(instance.onWrite()))) {
			return null;
		}
		return instance.bankField();
	}

	/** The idempotence key of a live-bank-set site comment (bead grm-5tl.20.5). */
	static final String LIVE_SET_MARKER = "live bank set (";

	/**
	 * Writes the one-line site comment of an expanded live-bank-set reference through the same
	 * provenance record bank comments use, so a later round that stops expanding the site retracts
	 * it ({@link BankCommentProvenance#sweep}). Deliberately NOT a {@code bank ->} comment: every
	 * dump and probe reads that vocabulary as "a switch was RESOLVED here".
	 */
	static void writeLiveBankSetComment(Listing listing, Address addr, String comment,
			BankCommentProvenance provenance) {
		// The provenance record holds ONE segment per address, so writing here would evict a bank
		// or gap comment this round already recorded at the site: defer to it instead.
		String existing = listing.getComment(CommentType.EOL, addr);
		if (existing != null && BankCommentProvenance.containsAny(existing, BANK_MARKER, GAP_MARKER)) {
			return;
		}
		if (provenance == null) {
			AnnotationGuard.addComment(listing, addr, CommentType.EOL, comment, LIVE_SET_MARKER);
			return;
		}
		provenance.apply(listing, addr, comment, LIVE_SET_MARKER);
	}

	/**
	 * Whether two base-space offsets fall in the SAME banked window under {@code state} -- the
	 * {@code selfWindow} test {@link #retargetForState} applies to an instruction's reference
	 * into its own window (enumerated, computed, then the active mode's instance by name).
	 * False when either offset is in no tracked window.
	 */
	@SuppressWarnings("ReferenceEquality") // the board map hands out one instance per window
	static boolean sameWindow(BoardModel board, BankState state, long a, long b) {
		WindowModel wa = findWindow(board.windows(), a);
		if (wa != null) {
			return wa == findWindow(board.windows(), b);
		}
		ComputedWindowModel ca = findWindow(board.computedWindows(), a);
		if (ca != null) {
			return ca == findWindow(board.computedWindows(), b);
		}
		if (board.modeField() != null) {
			int modeValue =
				board.modeField().valueIn(board.effective(state, board.mask()));
			ModeWindowModel ma = findModeWindowAt(board.modeWindows(), modeValue, a);
			ModeWindowModel mb = findModeWindowAt(board.modeWindows(), modeValue, b);
			return ma != null && mb != null && ma.name().equals(mb.name());
		}
		return false;
	}

	/**
	 * Resolves the CROSS-WINDOW pointer entries of one inline-jump-table (bead grm-rnf0;
	 * {@link InlineJumpTableDispatch}/{@link InlineJumpTableDispatchAnalyzer}, grm-j2kl) against
	 * the bank state(s) live at the dispatching {@code JSR} -- the same window/occupant/
	 * computed-window/mode-layout resolution {@link #retargetForState} uses for an instruction's
	 * own operand references, via {@link #resolveWindowOccupant}, {@link #resolveComputedBank}
	 * and {@link #resolveModeBank}.
	 * <p>
	 * {@link InlineJumpTableDispatchAnalyzer} lays every table entry as pointer data with a
	 * DATA reference to the target it read through the table's OWN (base/physical) space; for a
	 * CROSS-WINDOW entry (a target in a different banked window than the table's own block) that
	 * base-space address is only the HOME occupant's address, not necessarily the bank actually
	 * live when the dispatcher runs -- exactly the gap this method closes, walking entries this
	 * analyzer itself never disassembles or creates a function at.
	 * <p>
	 * Per pointer, per live state: a resolution to the HOME occupant needs no overlay reference
	 * (base space is already correct); a resolution whose selecting field was not fully known is
	 * left exactly as {@link InlineJumpTableDispatchAnalyzer} planted it -- a guess must not
	 * plant code or retire the base reference; a fully-known non-home resolution is checked with
	 * {@link InlineJumpTableDispatch#plausibleTarget} IN THE OVERLAY before anything is planted,
	 * since the table's own (wrong-bank) bytes already judged it meaningless -- only the right
	 * bank's bytes can. A plausible, fully-known resolution gets an overlay DATA reference (first
	 * state primary, later arms secondary, as {@link #retargetForState}'s grm-wul arms are),
	 * disassembly and a function. The base-space reference is retired only when EVERY live state
	 * resolved the pointer this way (grm-bfb's rule, applied per pointer).
	 * <p>
	 * <b>Idempotency across re-runs</b> (the engine re-seeds the whole-program fixpoint from
	 * scratch every round, so this method runs again from zero every time): once a pointer's
	 * base-space reference is retired, re-discovering which base-space offset it named is done by
	 * folding the overlay reference(s) already placed back to their physical offset -- the same
	 * move {@link #seeds} makes for instruction operands, and for the same reason: the overlay
	 * reference is the only record left that this pointer ever reached the banked range at all.
	 */
	static Retargeted retargetInlineJumpTablePointers(BoardBankAnalyzer analyzer, Program program,
			ReferenceManager refMgr, AddressSpace baseSpace, Address tableStart, BoardModel board,
			Map<String, Set<Integer>> bankUniverse, List<BankState> states,
			Map<String, Integer> placementOverride, TaskMonitor monitor, MessageLog log) {
		Listing listing = program.getListing();
		Memory memory = program.getMemory();
		int added = 0;
		int retired = 0;
		AddressSpace tableSpace = tableStart.getAddressSpace();
		// Per-table outcome tally for the summary line below: pointers placed in an overlay,
		// resolved to the HOME occupant (base space disassembled), left alone because some live
		// state did not fully know the bank, or declined as implausible in the resolved bank.
		int nPlaced = 0;
		int nHome = 0;
		int nUnknown = 0;
		int nImplausible = 0;

		for (int i = 0; i < InlineJumpTableDispatch.MAX_TABLE_ENTRIES; i++) {
			Address entryAddr;
			try {
				entryAddr = tableStart.add(2L * i);
			}
			catch (RuntimeException e) {
				break;
			}
			Data data = listing.getDefinedDataAt(entryAddr);
			if (data == null || !(data.getDataType() instanceof Pointer)) {
				break; // the table ends where the pointer data InlineJumpTableDispatchAnalyzer
						// laid down ends
			}

			// The offset this pointer names in the banked range: from its surviving base-space
			// reference, or -- once a prior round retired that reference -- folded back from an
			// overlay reference already placed for it (see the javadoc's Idempotency section).
			Reference baseRef = null;
			Long offsetBox = null;
			for (Reference ref : refMgr.getReferencesFrom(entryAddr, 0)) {
				AddressSpace refSpace = ref.getToAddress().getAddressSpace();
				if (refSpace.equals(baseSpace)) {
					baseRef = ref;
					offsetBox = ref.getToAddress().getOffset();
				}
				else if (offsetBox == null && refSpace.isOverlaySpace() &&
					baseSpace.equals(refSpace.getPhysicalSpace()) && !refSpace.equals(tableSpace)) {
					// An overlay reference into the TABLE'S OWN overlay is an in-bank target
					// the table analyzer resolved itself, not one this pass placed -- the same
					// exclusion seeds() makes for an instruction's own-overlay references.
					offsetBox = ref.getToAddress().getOffset();
				}
			}
			if (offsetBox == null) {
				continue; // not a cross-window entry this method has ever touched
			}
			long offset = offsetBox;
			Address target = baseSpace.getAddress(offset);
			MemoryBlock targetBlock = memory.getBlock(target);
			if (targetBlock == null || !SplitDispatchTableAnalyzer.isBanked(program, targetBlock)) {
				continue; // fixed-bank target -- base space is already correct, nothing to do
			}

			boolean everyStateResolved = true;
			boolean anyPlaced = false;
			boolean homeKnown = false;
			boolean anyUnknown = false;
			boolean anyImplausible = false;
			// Primacy is per pointer: the first arm to place THIS pointer's overlay reference
			// takes it, later arms are secondary (grm-wul), and the next pointer starts afresh.
			boolean makePrimary = true;
			for (BankState state : states) {
				OffsetResolution resolved =
					resolveOffsetOccupant(board, bankUniverse, state, offset, placementOverride);
				if (resolved == null) {
					everyStateResolved = false; // no tracked window / no occupant under this state
					continue;
				}
				String targetSpace = resolved.space();
				boolean fullyKnown = resolved.fullyKnown();
				boolean home = resolved.home();

				if (!fullyKnown) {
					everyStateResolved = false; // a guess must not plant code or retire the base ref
					anyUnknown = true;
					continue;
				}
				if (home) {
					// Base space is genuinely right for this state. InlineJumpTableDispatchAnalyzer
					// deliberately did not disassemble there (it could not know the bank), so
					// this pass must, or a home-bank handler would never be reached at all.
					everyStateResolved = false;
					homeKnown = true;
					continue;
				}
				AddressSpace overlaySpace = program.getAddressFactory().getAddressSpace(targetSpace);
				if (overlaySpace == null) {
					AnalyzerLog.warn(analyzer, log, "No overlay address space named '" + targetSpace +
						"'; cannot retarget inline-jump-table pointer at " + entryAddr);
					everyStateResolved = false;
					continue;
				}
				Address overlayTarget = overlaySpace.getAddress(offset);
				if (!InlineJumpTableDispatch.plausibleTarget(program, overlayTarget)) {
					// The table's own (wrong-bank) bytes already couldn't judge this entry; now
					// that the right bank is known, its bytes say this isn't a real handler either
					// -- leave the base reference alone rather than plant garbage.
					everyStateResolved = false;
					anyImplausible = true;
					continue;
				}

				Reference existing = null;
				for (Reference ref : refMgr.getReferencesFrom(entryAddr, 0)) {
					if (ref.getToAddress().equals(overlayTarget)) {
						existing = ref;
						break;
					}
				}
				Reference overlayRef = existing != null ? existing
						: refMgr.addMemoryReference(entryAddr, overlayTarget, RefType.DATA,
							SourceType.ANALYSIS, 0);
				if (makePrimary && AnnotationGuard.mayDisplace(refMgr.getPrimaryReferenceFrom(entryAddr, 0))) {
					refMgr.setPrimary(overlayRef, true);
				}
				added++;
				anyPlaced = true;
				makePrimary = false;

				if (listing.getInstructionAt(overlayTarget) == null &&
					listing.getInstructionContaining(overlayTarget) == null) {
					new DisassembleCommand(new AddressSet(overlayTarget), null, true).applyTo(program,
						monitor);
				}
				if (listing.getInstructionAt(overlayTarget) != null &&
					program.getFunctionManager().getFunctionAt(overlayTarget) == null) {
					new CreateFunctionCmd(overlayTarget).applyTo(program, monitor);
				}
			}

			if (homeKnown) {
				if (InlineJumpTableDispatch.plausibleTarget(program, target)) {
					if (listing.getInstructionAt(target) == null &&
						listing.getInstructionContaining(target) == null) {
						new DisassembleCommand(new AddressSet(target), null, true).applyTo(program,
							monitor);
					}
					if (listing.getInstructionAt(target) != null &&
						program.getFunctionManager().getFunctionAt(target) == null) {
						new CreateFunctionCmd(target).applyTo(program, monitor);
					}
				}
				else {
					anyImplausible = true;
				}
			}

			if (anyPlaced) {
				nPlaced++;
			}
			if (homeKnown) {
				nHome++;
			}
			if (anyUnknown) {
				nUnknown++;
			}
			if (anyImplausible) {
				nImplausible++;
			}

			if (everyStateResolved && anyPlaced && baseRef != null && AnnotationGuard.mayDisplace(baseRef)) {
				refMgr.delete(baseRef);
				retired++;
			}
		}
		if (nPlaced + nHome + nUnknown + nImplausible > 0) {
			AnalyzerLog.info(analyzer, "inline jump table " + tableStart + ": cross-window pointers " +
				nPlaced + " placed in an overlay, " + nHome + " resolved to the home bank, " + nUnknown +
				" left unresolved (bank not fully known), " + nImplausible + " implausible in the " +
				"resolved bank (grm-rnf0)");
		}
		return new Retargeted(added, retired);
	}

	/**
	 * Adds (or reuses) one analysis reference from {@code instr}'s operand {@code opIndex} to
	 * {@code offset} within the overlay space named {@code targetSpaceName}, typed
	 * {@code refType} and optionally marked primary. Flow references also kick disassembly
	 * (and function creation for calls) at the overlay target so a cross-bank branch resolves.
	 * Returns 1 if a reference was placed, 0 if no overlay space of that name exists.
	 */
	private static int addOverlayRef(BoardBankAnalyzer analyzer, Program program,
			ReferenceManager refMgr, Instruction instr, long offset, int opIndex,
			String targetSpaceName, RefType refType, boolean makePrimary,
			OverlayRefProvenance.Placements placed, TaskMonitor monitor, MessageLog log) {
		AddressSpace overlaySpace = program.getAddressFactory().getAddressSpace(targetSpaceName);
		if (overlaySpace == null) {
			// Reaching here with a bank suffix means the state named a bank the image has no
			// slice for. That is not silent any more: the site that RECOVERED the impossible
			// value carries the WARNING bookmark (annotateOrWarn -> impossibleBank, grm-hum
			// increment 3), which is both a better place to look and a user-visible finding
			// rather than a log line. This branch stays as the belt-and-braces "retarget
			// nothing" half of that ruling, and still covers a descriptor/loader mismatch that
			// no recovered value is to blame for.
			AnalyzerLog.warn(analyzer, log, "No overlay address space named '" + targetSpaceName +
				"'; cannot retarget reference from " + instr.getMinAddress());
			return 0;
		}
		Address overlayAddr = overlaySpace.getAddress(offset);

		Reference existingAnalysisRef = null;
		for (Reference r : refMgr.getReferencesFrom(instr.getMinAddress(), opIndex)) {
			if (r.getToAddress().equals(overlayAddr)) {
				existingAnalysisRef = r;
				break;
			}
		}
		Reference newRef = existingAnalysisRef != null ? existingAnalysisRef
				: refMgr.addMemoryReference(instr.getMinAddress(), overlayAddr, refType,
					SourceType.ANALYSIS, opIndex);
		// grm-if81: only a reference this call CREATED establishes ownership; finding one already
		// there (an earlier round's, or another pass's) only confirms it.
		OverlayRefProvenance.Placed p =
			new OverlayRefProvenance.Placed(opIndex, targetSpaceName, offset);
		if (existingAnalysisRef != null) {
			placed.confirm(p);
		}
		else {
			placed.create(p);
		}
		// grm-mej.4: setPrimary would bump whatever reference currently holds primacy on this
		// operand. If that is a USER_DEFINED reference -- the user pinned a different target by
		// hand -- an analysis-derived overlay ref must not displace it.
		if (makePrimary &&
			AnnotationGuard.mayDisplace(refMgr.getPrimaryReferenceFrom(instr.getMinAddress(), opIndex))) {
			refMgr.setPrimary(newRef, true);
		}

		// Adding a reference does not by itself pull the target into analysis: a cross-bank
		// JSR/JMP target in an overlay would stay undisassembled bytes. Kick disassembly (and
		// function creation for calls) there; the framework then re-runs this analyzer over the
		// new instructions until convergence (their in-overlay bank state comes from the
		// residence clamp).
		if (refType.isFlow() &&
			program.getListing().getInstructionAt(overlayAddr) == null) {
			// getInstructionAt matches only instruction START addresses, so it is null at an
			// address INTERIOR to an existing instruction as well as at undisassembled bytes.
			// Those two cases need different handling: CodeManager.checkInstructionSet
			// truncates a block before the conflicting unit and throws nothing, so a
			// DisassembleCommand aimed at an offcut address FAILS SILENTLY -- it returns fewer
			// addresses and leaves only an ERROR bookmark behind. Say so instead (grm-pfp);
			// ghidra_scripts/FixSkipInstructions.java is what repairs the 6502 skip idiom that
			// produces this, and it must be a deliberate act, not a side effect of retargeting.
			Instruction occupant = program.getListing().getInstructionContaining(overlayAddr);
			if (occupant != null) {
				AnalyzerLog.warn(analyzer, log, "Reference from " + instr.getMinAddress() + " targets " +
					overlayAddr + ", which is interior to the instruction at " +
					occupant.getMinAddress() + "; not disassembling (run FixSkipInstructions.java " +
					"if this is a skip-idiom entry point)");
				return 1;
			}
			new DisassembleCommand(overlayAddr, null, true).applyTo(program, monitor);
			if (refType.isCall() &&
				program.getListing().getInstructionAt(overlayAddr) != null &&
				program.getFunctionManager().getFunctionAt(overlayAddr) == null) {
				new CreateFunctionCmd(overlayAddr).applyTo(program, monitor);
			}
		}
		return 1;
	}

	/** The window (enumerated or computed) whose {@code [start, end]} contains {@code offset}, or null. */
	private static <T extends Bounded> T findWindow(Map<String, T> windowsByName, long offset) {
		for (T w : windowsByName.values()) {
			if (offset >= w.start() && offset <= w.end()) {
				return w;
			}
		}
		return null;
	}

	/** The mode-varying window instance active under {@code modeValue} whose {@code [start,
	 *  end]} contains {@code offset}, or null (offset not covered by this window under this
	 *  mode -- e.g. a mode that doesn't define a window at all at this location). */
	private static ModeWindowModel findModeWindowAt(List<ModeWindowModel> modeWindows,
			int modeValue, long offset) {
		for (ModeWindowModel w : modeWindows) {
			if (w.modeValue() == modeValue && offset >= w.start() && offset <= w.end()) {
				return w;
			}
		}
		return null;
	}

	/** The mode-varying window instance named {@code name} under {@code modeValue}, or null. */
	static ModeWindowModel findModeWindowInstance(List<ModeWindowModel> modeWindows,
			String name, int modeValue) {
		for (ModeWindowModel w : modeWindows) {
			if (w.name().equals(name) && w.modeValue() == modeValue) {
				return w;
			}
		}
		return null;
	}

	// ------------------------------------------------------------------
	// Context stamping (dormant until a language declares the register)
	// ------------------------------------------------------------------

	/**
	 * Stamps fully-known bank states into the descriptor's
	 * {@code banking.context_register} over instruction ranges -- the L4 state channel
	 * the RFC's resolution hook consumes. Programs whose language does not declare the
	 * register (today: everything -- the bundled 6510 stays system-neutral and declares no
	 * bank-state register, only the on-die port) skip this silently; the value+mask model
	 * of {@link BankState} maps 1:1 onto {@code RegisterValue} when partial stamping
	 * becomes worthwhile.
	 */
	static void stampContextRegister(BoardBankAnalyzer analyzer, Program program,
			JsonObject banking, Map<Address, BankState> stateIn, Listing listing, int mask,
			MessageLog log) {
		if (!banking.has("context_register")) {
			return;
		}
		Register register = program.getRegister(banking.get("context_register").getAsString());
		if (register == null) {
			AnalyzerLog.warn(analyzer, log, "context_register '" +
				banking.get("context_register").getAsString() +
				"' is not a register declared by this language; context stamping skipped");
			return;
		}
		int stamped = 0;
		for (Map.Entry<Address, BankState> entry : stateIn.entrySet()) {
			BankState state = entry.getValue();
			if (state.knownMask() != mask) {
				continue;
			}
			Instruction instr = listing.getInstructionAt(entry.getKey());
			if (instr == null) {
				continue;
			}
			try {
				program.getProgramContext().setValue(register, instr.getMinAddress(),
					instr.getMaxAddress(), BigInteger.valueOf(state.bits()));
				stamped++;
			}
			catch (Exception e) {
				AnalyzerLog.warn(analyzer, log,
					"context stamp failed at " + entry.getKey() + ": " + e.getMessage());
				return;
			}
		}
		if (stamped > 0) {
			AnalyzerLog.info(analyzer,
				"stamped " + register.getName() + " over " + stamped + " instructions");
		}
	}
}
