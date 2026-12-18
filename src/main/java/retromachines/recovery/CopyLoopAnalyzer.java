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
package retromachines.recovery;

import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.lang.Processor;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Bookmark;
import ghidra.program.model.listing.BookmarkManager;
import ghidra.program.model.listing.BookmarkType;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.RefType;
import ghidra.util.task.TaskMonitor;

import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;
import java.util.Set;

import retromachines.cbm.C64DecryptLoopAnalyzer;
import retromachines.descriptor.DescriptorCopyHintAnalyzer;
import retromachines.descriptor.DescriptorHints;
import retromachines.dataflow.LoopIdioms;
import retromachines.flow.MosOperands;
/**
 * Recovers run-from-elsewhere self-modifying code: 6502 loops that copy a range of bytes
 * <em>verbatim</em> from one region into another and execute (or read) it there (grm-1.7.1).
 * Statically the destination is uninitialized, so the copied code/data is invisible; this
 * analyzer recognizes the copy loop and hands a neutral {@link TransferSpec} to
 * {@link TransferMaterializer}, which puts the bytes at the destination.
 *
 * <p>The recognized shape is the canonical down-counting indexed copy -- structurally
 * {@link C64DecryptLoopAnalyzer}'s loop minus the transform, and with the load and store to
 * <em>different</em> bases (relocation, not in-place):
 * <pre>
 *       LDX #len-1
 *  loop: LDA src,X    ; indexed load  (loop top)
 *       STA dst,X     ; indexed store to a DIFFERENT base -> a copy, not a decrypt
 *       DEX
 *       BPL loop
 *       JMP dst       ; optional: a jump INTO the copy proves it runs as code -> AUTO
 * </pre>
 *
 * <p><b>The evidence gate: no jump into the range, no materialization.</b> A recognized loop is
 * materialized only when a {@code JMP}/{@code JSR} into the destination proves the payload is
 * code. Otherwise the loop gets a NOTE bookmark saying what was seen and nothing is placed. The
 * jump need not sit next to the loop: any call or jump into the destination from anywhere in
 * the program counts (grm-k5m), and a loop declined in one analysis round is re-examined in every
 * later one, so evidence that only appears once more code is disassembled -- a call from a bank
 * overlay the banking analyzer opens up later -- still materializes the copy. Failing any jump,
 * a payload whose bytes decode as a self-contained subroutine is admitted too
 * ({@link PayloadDecodeEvidence}), the one form of evidence that needs no caller; the EOL
 * comment says which kind of evidence carried the decision.
 *
 * <p>This is deliberately stricter than the first increment, which placed every recognized copy's
 * bytes and merely withheld <em>disassembly</em> without such proof. Real ROMs settled it: this
 * idiom is how 6502 code moves <em>data</em>, not just code, so on real NES cartridges the
 * permissive rule snapshotted ordinary runtime buffers -- Ironsword materialized a block over the
 * <em>stack page</em>, Mega Man three short blocks in work RAM -- each one fragmenting the RAM
 * block and marking a buffer whose contents change every frame as "initialized" from a single
 * meaningless sample. A data copy's destination genuinely holds nothing fixed, so there is nothing
 * honest to place there.
 *
 * <p>The permissive rule existed for one case: CHRGET, copied at boot and called from arbitrarily
 * far away, so no jump sits near the loop. That case now has its own front-end -- a descriptor
 * {@link DescriptorCopyHintAnalyzer} directive, where the board's author states outright that the
 * payload is code -- which is what makes the strict rule affordable here. A human who spots a
 * missed copy has the manual script for the same reason. See
 * {@code docs/smc-runfromelsewhere-design.md} section 6, whose "apply when ... the destination is
 * later executed; else candidate/WARN" this restores.
 *
 * <p>Where the bytes land -- carved into the destination's own block, a fresh block where nothing
 * is mapped, or a byte-mapped overlay when neither is possible -- is
 * {@link TransferMaterializer}'s decision, not this recognizer's; it emits
 * {@link TransferTarget#SAME_SPACE} and lets the materializer choose. Keeping the recovery core
 * front-end-agnostic is what lets the manual command (grm-1.7.1.1), the descriptor
 * {@code copied_from} hint (grm-1.7.1.2), or the SPC700 separate-Program target (grm-1.7.3) reuse
 * it through {@link RunFromElsewhere}. Shared 6502 loop-idiom recognition lives in
 * {@link LoopIdioms}.
 *
 * <p><b>Not C64-specific</b>, despite where it started (grm-1.7.6). The idiom is plain 6502 and
 * the materializer is machine-neutral, so the gate is the language, not the loader: any program
 * carrying one of our descriptors and running a 6502/6510 qualifies, which brings the NES boards
 * in. Note that widening the gate only widens what the <em>recognizer</em> can see -- a copy
 * written as an indirect-indexed pointer walk rather than this indexed idiom still needs the
 * manual front-end, which is what that front-end is for.
 */
public class CopyLoopAnalyzer extends AbstractAnalyzer {

	private static final String NAME = "Retro Copy Loop";
	private static final String DESCRIPTION =
		"Recovers run-from-elsewhere SMC: recognizes verbatim ROM/image->RAM copy loops and " +
			"materializes the copied bytes at the destination -- carved into its own memory " +
			"block where possible, otherwise a dual-home byte-mapped COPY_xxxx overlay -- " +
			"disassembling them only when a jump into the range, or the payload's own decode, " +
			"proves they are code.";
	private static final String CATEGORY = "CopyLoopAnalyzer";

	/** How every declined-loop NOTE begins; {@link #retryDeclined} keys on it. */
	private static final String DECLINED_PREFIX = "copy-shaped loop ";

	/**
	 * A zero-page copy shorter than this is never admitted on decode evidence alone (grm-1od4):
	 * at that size a stray RTS/RTI data byte passes the test by chance.
	 */
	private static final int MIN_ZERO_PAGE_DECODE_LEN = 8;

	/** The processors whose mnemonics {@link LoopIdioms} knows. */
	private static final Set<String> SUPPORTED_PROCESSORS = Set.of("6502", "6510");

	/** Creates the processor-neutral 6502-family copy-loop analyzer. */
	public CopyLoopAnalyzer() {
		super(NAME, DESCRIPTION, AnalyzerType.INSTRUCTION_ANALYZER);
		// After reference analysis so branch flows exist (back-edge + jump-into-range), and one
		// step later again so it also lands after BoardBankAnalyzer, which sits at
		// REFERENCE_ANALYSIS.after() itself. That ordering is a real dependency, not tidiness:
		// tryRecognize reads the banking analyzer's re-homed references to learn where a store
		// into a banked window actually lands (grm-bqs) and which occupant a load out of one
		// actually reads (grm-9a0). Equal priority would leave the order undefined. Degradation
		// is safe -- with no such reference we keep the base-space address, which is the
		// pre-grm-bqs behavior.
		setPriority(AnalysisPriority.REFERENCE_ANALYSIS.after().after());
		setDefaultEnablement(true);
		setSupportsOneTimeAnalysis();
	}

	/** Returns whether the descriptor and processor support this analyzer. */
	@Override
	public boolean canAnalyze(Program program) {
		// Gate on the descriptor plus the ISA rather than on a specific loader: LoopIdioms is
		// 6502 mnemonics and nothing else, and every machine we load is one of ours.
		String mapPath = program.getOptions(Program.PROGRAM_INFO)
				.getString(DescriptorHints.MAP_PATH_PROPERTY, "");
		if (mapPath.isEmpty()) {
			return false;
		}
		Processor processor = program.getLanguage().getProcessor();
		return processor != null && SUPPORTED_PROCESSORS.contains(processor.toString());
	}

	/** Scans changed instructions for recognized copy loops, then gives every loop declined
	 *  earlier another look in case the new instructions flow into its destination. */
	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log) {
		Listing listing = program.getListing();
		for (Instruction sta : listing.getInstructions(set, true)) {
			if (monitor.isCancelled()) {
				break;
			}
			if (!MosOperands.storesRegister(sta, 'A')) {
				continue;
			}
			RunFromElsewhere.Request request = tryRecognize(program, listing, sta);
			if (request != null) {
				RunFromElsewhere.apply(program, request, CATEGORY, monitor, log);
			}
		}
		retryDeclined(program, listing, monitor, log);
		return true;
	}

	/**
	 * Re-examine every loop this analyzer declined for want of a jump into its destination
	 * (grm-k5m). The evidence can arrive AFTER the loop was judged: the copied routines are
	 * called from code that is itself only disassembled later -- another materialized copy, or a
	 * bank overlay that BoardBankAnalyzer opens up once a bank value is recovered (the copychain
	 * fixture pins the first shape). Each new batch of instructions is a new chance, and each
	 * declined loop is one bookmark, so the sweep is a handful of reference lookups per round. The declined NOTE bookmark is the record: it sits on the loop's counter init, whose
	 * {@code LDA/STA} pair follows within the counter lookback, so the loop is re-recognized from
	 * the listing rather than from any state kept here -- which also makes the retry survive a
	 * program being closed and re-analyzed. A loop that succeeds has its NOTE replaced by the
	 * materializer's own provenance; one that fails again rewrites the same NOTE in place.
	 */
	private void retryDeclined(Program program, Listing listing, TaskMonitor monitor,
			MessageLog log) {
		BookmarkManager bm = program.getBookmarkManager();
		List<Bookmark> declined = new ArrayList<>();
		Iterator<Bookmark> it = bm.getBookmarksIterator(BookmarkType.NOTE);
		while (it.hasNext()) {
			Bookmark mark = it.next();
			if (CATEGORY.equals(mark.getCategory()) &&
				mark.getComment().startsWith(DECLINED_PREFIX)) {
				declined.add(mark);
			}
		}
		for (Bookmark mark : declined) {
			if (monitor.isCancelled()) {
				return;
			}
			Instruction sta = storeAfterInit(listing, mark.getAddress());
			if (sta == null) {
				continue;
			}
			RunFromElsewhere.Request request = tryRecognize(program, listing, sta);
			if (request != null) {
				bm.removeBookmark(mark);
				RunFromElsewhere.apply(program, request, CATEGORY, monitor, log);
			}
		}
	}

	/** The {@code STA} anchoring the copy loop whose counter init sits at {@code init}: the
	 *  first {@code LDA}-then-{@code STA} pair within the counter lookback, or null. */
	private static Instruction storeAfterInit(Listing listing, Address init) {
		Instruction prev = listing.getInstructionAt(init);
		if (prev == null) {
			return null;
		}
		Instruction cur = listing.getInstructionAfter(init);
		for (int i = 0; i < LoopIdioms.COUNTER_LOOKBACK && cur != null; i++) {
			if (MosOperands.storesRegister(cur, 'A') && MosOperands.loadsInto(prev, 'A')) {
				return cur;
			}
			prev = cur;
			cur = listing.getInstructionAfter(cur.getAddress());
		}
		return null;
	}

	/** Recognize a verbatim copy loop whose store step is {@code sta}, or return null. Anchors
	 *  on the STA (a copy has no transform between the load and store, unlike the decrypt
	 *  analyzer which anchors on the EOR). */
	private RunFromElsewhere.Request tryRecognize(Program program, Listing listing,
			Instruction sta) {
		Instruction lda = listing.getInstructionBefore(sta.getAddress());
		if (lda == null || !MosOperands.loadsInto(lda, 'A')) {
			return null;
		}

		// Indexed load and store with the same index register. DIFFERENT bases are a relocation
		// (src != dst), which is what distinguishes a copy from an in-place decrypt. The SAME base
		// is not rejected here any more (grm-cpj): on a banked machine LDA $A000,Y / STA $A000,Y
		// reads the BASIC ROM and writes RAM_A000 underneath it -- a genuine ROM->RAM copy, and one
		// of the most common boot idioms on the C64 -- so a same-base loop is admitted below iff the
		// two sides RESOLVE to different occupants. That test needs the loop's length, so it sits
		// after the bounding step; the shape tests in between exit silently either way.
		Address src = LoopIdioms.indexedBase(lda);
		Register idx = LoopIdioms.indexReg(lda);
		Address dst = LoopIdioms.indexedBase(sta);
		Register staIdx = LoopIdioms.indexReg(sta);
		if (src == null || dst == null || idx == null || staIdx == null) {
			return null;
		}
		if (!idx.equals(staIdx)) {
			return null;
		}
		boolean sameBase = src.equals(dst);

		// Index step + conditional back-branch to the loop head (the LDA).
		Instruction step = listing.getInstructionAfter(sta.getAddress());
		Instruction branch = step == null ? null : listing.getInstructionAfter(step.getAddress());
		boolean downCount = step != null && LoopIdioms.decrements(step, idx);
		boolean bpl = branch != null && MosOperands.isBpl(branch);
		boolean backEdge = branch != null && LoopIdioms.branchTargets(branch, lda.getAddress());

		// Bound the range from the LDX/LDY #imm counter init. Only the clean down-counting form
		// gives a range certain to be [dst, dst+len).
		Instruction init = LoopIdioms.findCounterInit(listing, lda, idx);
		// grm-7pp: an init further back than the linear lookback (a counter loaded once, then
		// several loops after a dispatch) is found by walking the CFG backwards; it must dominate
		// the loop on every path. Such an init is shared between loops, so everything keyed on
		// "the init's address" below (the declined NOTE, the provenance site, the jump-exclusion
		// range) is anchored on the loop's own LDA instead.
		boolean farInit = false;
		if (init == null && downCount && bpl && backEdge) {
			init = LoopIdioms.findDominatingCounterInit(program, lda, idx, branch);
			farInit = init != null;
		}
		Address anchor = farInit ? lda.getAddress() : init == null ? null : init.getAddress();
		Integer n = init == null ? null : MosOperands.immediateOperandValue(init);
		if (!(downCount && bpl && backEdge)) {
			return null; // not a copy loop -- an ordinary adjacent indexed load/store, ignore
		}
		if (n == null) {
			if (sameBase) {
				// Unbounded AND same-base: without a length the occupants cannot be resolved, so
				// this cannot be told from an in-place transform. Stay silent, as before grm-cpj --
				// a "could not be bounded" warning on every in-place loop would be noise.
				return null;
			}
			program.getBookmarkManager().setBookmark(lda.getAddress(), BookmarkType.WARNING,
				CATEGORY, "copy-shaped loop " + TransferMaterializer.fmt(src) + " -> " +
					TransferMaterializer.fmt(dst) + " could not be bounded; not applied");
			return null;
		}
		int len = n + 1;

		// grm-cpj: the same-base case is a copy only when the read and the write reach DIFFERENT
		// occupants of that window -- LDA $A000,Y from the BASIC ROM, STA $A000,Y into RAM_A000
		// (a write cannot land in ROM, so on_write routes it under). BoardBankAnalyzer has already
		// re-homed each side's reference into the occupant it really reaches; a side left in base
		// space is the window's home occupant. Same occupant on both sides (both base, or the same
		// overlay) is an in-place transform, which is C64DecryptLoopAnalyzer's shape, not ours.
		// Resolved on BASE addresses and only for this decision -- the jump-into-range test below
		// still wants dst in base space, exactly as the ordering note further down explains.
		if (sameBase) {
			Address readSide = LoopIdioms.overlayAccessTarget(lda, src, len, RefType::isRead);
			Address writeSide = LoopIdioms.overlayAccessTarget(sta, dst, len, RefType::isWrite);
			AddressSpace readSpace = readSide == null ? src.getAddressSpace() : readSide.getAddressSpace();
			AddressSpace writeSpace = writeSide == null ? dst.getAddressSpace() : writeSide.getAddressSpace();
			if (readSpace.equals(writeSpace)) {
				return null; // in place: the decrypt analyzer's territory
			}
		}

		// A JMP/JSR into the destination is the only evidence this loop moves CODE, and without
		// it we do not materialize at all -- see the "evidence gate" note in the class javadoc.
		// The jump may sit right after the loop (the CHRGET shape) or anywhere else in the
		// program (grm-k5m: a boot routine copies stubs into RAM and RETURNS, and the game calls
		// them at their RAM addresses from other banks entirely). The local lookahead is kept as
		// the first test because it is what the existing fixtures pin, and because it needs no
		// reference to exist yet; the program-wide search is the fallback.
		Address jumpInto = LoopIdioms.findJumpIntoRange(listing, branch, dst, len);
		Address entry = null;
		if (jumpInto == null) {
			LoopIdioms.FlowInto flow = LoopIdioms.findFlowIntoRange(program, dst, len,
				anchor, branch.getAddress());
			if (flow != null) {
				jumpInto = flow.site();
				entry = flow.target();
			}
		}
		// Last resort, and the weakest evidence: no jump anywhere, but the payload's own bytes
		// decode as a self-contained subroutine (PayloadDecodeEvidence, grm-k5m). This is what
		// breaks the wizwarr circle -- the callers of the copied bank-switch stubs sit in banks
		// only those stubs select. The source is resolved to the occupant really read (grm-9a0)
		// because that is where the bytes are; the same resolution is repeated below for the
		// request, after the destination-dependent test that must see the base-space dst.
		//
		// Not for a tiny zero-page copy, though (grm-1od4). A 2-6 byte payload meets the decode
		// test by chance whenever a $40/$60 data byte lands at its end -- smb's pointer
		// initialisers at cf45 (3 bytes -> $0001) and efa4 (6 bytes -> $0002) both did -- and zero
		// page is exactly where such short parameter copies go. Real zero-page code exists (the
		// C64's CHRGET at $0073, 24 bytes, is the textbook case), so the guard is a size floor,
		// not a ban; CHRGET is also CALLED all over BASIC and passes on the jump evidence above
		// without ever reaching this route. Across the whole pinned real-ROM corpus smb's two were
		// the only zero-page copies this route admitted.
		boolean decodes = false;
		boolean zeroPageRefused = false;
		if (jumpInto == null) {
			Address readFrom = LoopIdioms.overlayAccessTarget(lda, src, len, RefType::isRead);
			decodes = PayloadDecodeEvidence.decodesAsSubroutine(program,
				readFrom != null ? readFrom : src, len);
			if (decodes && dst.getOffset() < 0x100 && len < MIN_ZERO_PAGE_DECODE_LEN) {
				decodes = false;
				zeroPageRefused = true;
			}
		}
		if (jumpInto == null && !decodes) {
			program.getBookmarkManager().setBookmark(anchor, BookmarkType.NOTE,
				CATEGORY, DECLINED_PREFIX + TransferMaterializer.fmt(src) + " -> " +
					TransferMaterializer.fmt(dst) + " (" + len + " bytes) recognized but NOT " +
					"materialized: nothing jumps into the destination and " +
					(zeroPageRefused ? "it is a zero-page copy under " + MIN_ZERO_PAGE_DECODE_LEN +
							" bytes, too short for decoding as a subroutine to be evidence" :
							"the payload does not decode as a subroutine") +
					", so there is no evidence it holds code. If it does, " +
					"materialize it with the Run From Elsewhere Transfer script or a descriptor " +
					"copied_from hint.");
			return null;
		}

		// grm-bqs (destination) / grm-9a0 (source): src and dst so far are BASE-space addresses,
		// because an indexed operand's scalar carries no space of its own. On a banked machine that
		// names the window's HOME occupant -- at $E000 with no ROM supplied, the uninitialized
		// KERNAL block, which the materializer would happily carve; at $D000 with CHAREN cleared,
		// the I/O registers rather than the character ROM the loop is really reading.
		// BoardBankAnalyzer has already resolved both of these instructions against the bank state
		// live here and re-homed their references into the occupants actually reached, so take that
		// answer on both sides. Deliberately after the jump-into-range test above, which needs the
		// base-space destination: a base-space JMP would no longer land inside a re-homed range.
		// (The same-base decision above resolves both sides too, but only to compare their spaces;
		// it never replaces src/dst -- see the grm-cpj note there.)
		//
		// Only the DESTINATION drives TransferTarget: RESOLVED_SPACE tells the materializer where
		// to place bytes, and a re-homed source changes only where they are read from.
		Address resolved = LoopIdioms.overlayAccessTarget(sta, dst, len, RefType::isWrite);
		Address resolvedSrc = LoopIdioms.overlayAccessTarget(lda, src, len, RefType::isRead);

		return RunFromElsewhere.request(resolvedSrc != null ? resolvedSrc : src,
			resolved != null ? resolved : dst, len)
				.target(resolved != null ? TransferTarget.RESOLVED_SPACE : TransferTarget.SAME_SPACE)
				.provenanceSite(anchor)
				.disassemble(true)
				.makeFunction(true)
				.entryPoint(entry)
				.jumpSite(jumpInto)
				.originLabel(jumpInto != null ? "copy loop"
						: "copy loop (no jump into the copy; its bytes decode as a subroutine)");
	}
}
