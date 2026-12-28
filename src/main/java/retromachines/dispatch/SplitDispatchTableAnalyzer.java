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

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.PseudoDisassembler;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.lang.Register;
import ghidra.program.model.lang.RegisterValue;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.ContextChangeException;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.ProgramContext;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.FlowType;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

import retromachines.support.AnalyzerCommentRecord;
import retromachines.support.AnalyzerGates;
import retromachines.support.AnalyzerLog;
import retromachines.banking.BankContext;
import retromachines.banking.BankState;
import retromachines.dataflow.CellValueSet;
import retromachines.flow.FlowEdges;
import retromachines.dataflow.IndexGuardRecovery;
import retromachines.dataflow.PartialByte;
import retromachines.support.FunctionCreator;
/**
 * Follows a SPLIT dispatch: a jump table whose load lives in the caller and whose
 * {@code JMP (P)} lives in a shared stub the caller calls (bead grm-3er5).
 *
 * <p><b>The shape</b>, rcproam's {@code FUN_bbb3} (NMI path) decoded from the pinned ROM:
 * <pre>
 *   bbc2: ASL A / TAY
 *   bbc4: LDA $bb89,Y / STA $1e     ; low byte of entry Y/2
 *   bbc9: LDA $bb8a,Y / STA $1f     ; high byte
 *   bbce: JSR $8068                 ; 8068: JMP ($001e) -- shared by every such caller
 * </pre>
 * At runtime this is an ordinary jump table, and each handler's {@code RTS} returns to the caller
 * through the stub. Neither Ghidra's switch recovery nor {@link JumpTableBoundAnalyzer} can see it,
 * because the decompiler recovers a switch only when the table load and the computed jump are in
 * ONE function, and factoring the {@code JMP (P)} into a stub separates them. So nothing reaches
 * the handlers: rcproam's {@code bd15} (entries 13 and 14 of {@code bb89}) and the {@code bd2e}
 * switch behind it went unreached once grm-eyn removed the over-read entry that used to reach
 * them by accident. Surveyed over the pinned NES corpus: 10 sites in 3 titles (rcproam 4, cv3 5,
 * dbz_datach 1).
 *
 * <p><b>The inline form</b> (grm-cqwn): the same four instructions falling straight into the
 * {@code JMP (P)} itself, with no stub. wizwarr's NMI state dispatch is the case:
 * <pre>
 *   b18c: LDX $03
 *   b18e: LDA $b19b,X / STA $66
 *   b193: LDA $b19c,X / STA $67
 *   b198: JMP ($0066)
 * </pre>
 * Here the load and the jump ARE in one function, but the decompiler still declines it ("Could
 * not recover jumptable ... Too many branches", then "Treating indirect jump as call"): the index
 * is a raw RAM byte with no guard in this function (the only one, {@code BMI} at {@code ff89}, is
 * in the NMI entry that reaches {@code b178} by {@code JMP}), and {@code
 * JumpBasic::findSmallestNormal} refuses a 1-byte switch variable's 256-value range unless a
 * {@code LOAD} lies on the path COMMON to every address byte. In a split pointer each byte has its
 * own {@code LOAD}, so neither is common, and no model is recovered at all -- leaving nothing for
 * {@link JumpTableBoundAnalyzer} to bound. The inline form is matched only when the {@code JMP (P)}
 * still carries no computed reference, i.e. when stock switch analysis (which runs before this
 * analyzer) recovered nothing there; the references and functions are the same as for a stub,
 * CALL-typed as the decompiler itself already treats the jump.
 *
 * <p><b>The gap and merged forms</b> (grm-gipk.34.1, grm-gipk.34.3): the inline form is found
 * from the load/store quad, walking FORWARD to the {@code JMP (P)} (see {@link #matchQuad}), so
 * instructions may sit between the second store and the jump, which the decompiler cannot see
 * through because a {@code JSR} there may write the pointer. ultimaav {@code 88f4}:
 * <pre>
 *   88e7: LDA $8903,Y / STA $02 / LDA $8904,Y / STA $03
 *   88f1: JSR $88f7                 ; a store-free helper
 *   88f4: JMP ($0002)
 * </pre>
 * and {@code 8a3f}, whose gap is {@code PLA / TAX / JSR $88f7}. dragonpower {@code f59a}/{@code
 * f5af}/{@code f5c8} are three quads, one per table, whose paths merge ({@code JMP $f5a6}) into
 * one {@code INY / STY $83 / INC $80 / JMP ($0000)}. Each quad is its own site and table; the
 * walk may pass loads, ALU ops, stores that cannot reach the pointer, calls that cannot write it,
 * and {@code JMP abs}. The quad's targets are reachable along its own path, and other paths
 * merging in can only add targets of other quads, so no other-entry check is needed.
 *
 * <p><b>The indirect-base form</b> (grm-gipk.34.5): the quad may read its table through a
 * zero-page pointer, {@code LDA (B),Y / STA P / INY / LDA (B),Y / STA P+1} feeding the inline
 * {@code JMP (P)} (b1 85 c8 b1 85; both loads on the same {@code B}; {@code Y} is the byte
 * offset, so the table is interleaved at the base). The base is not in the quad: {@link
 * CellValueSet} walks back from the first load for the constant values {@code B} and {@code B+1}
 * can hold, and the product of the two sets (at most {@link #MAX_BASES}) are the bases, one site
 * each. The bases are ordinary tables laid end to end (grm-2m07): every base is a boundary for
 * every other site, its siblings included, so each table ends where the next base begins. drmario
 * {@code d42a} has nine bases ({@code $d200 .. $d268}), per-mode subtables of 8, 8, 11, 11, 4, 4,
 * 3, 3 and 3 entries; dragonpower {@code 9d08} has two, {@code $9d0b} with 11 entries and {@code
 * $9d21} with 14, the second's first target being the end of the first. A base whose slice has
 * fewer than 2 entries is declined (and logged). The same-index family does not apply to this form.
 *
 * <p><b>Leading null slots</b> (grm-gipk.34.2): an interleaved table may begin with up to
 * {@link #MAX_LEADING_NULLS} {@code $0000} slots (dragonpower {@code a8a2}, dodge {@code 8571}),
 * an unused index. They are skipped, not stops, count toward the extent and add no target; a
 * {@code $0000} anywhere later still ends the walk.
 *
 * <p><b>An index that starts at 1</b> (grm-n646): slot 0 may be the operand of the dispatching
 * jump, with the words right after it ({@link #slotZeroIsTheJump}). It is skipped.
 *
 * <p><b>The table's extent</b> is not written anywhere in the code: the index is a doubled RAM
 * byte. Entries are therefore walked from the table start, interleaved low/high, and the walk
 * stops at the FIRST entry that:
 * <ul>
 * <li>overlaps an existing instruction -- the table ran into code (rcproam {@code bb89}'s 21
 *     entries end at {@code FUN_bbb3} itself);</li>
 * <li>starts another split-dispatch table found in the same pass -- tables laid end to end, the
 *     grm-2m07 signal (rcproam {@code bb5f} ends exactly where {@code bb89} begins); in family
 *     terms, a pointer member's extent is disjoint from every other site's table base. Since
 *     grm-00ma any {@code LDA tbl,r / STA P / LDA tbl+1,r / STA P+1} quad's base in the block
 *     counts, site or not (tmnt {@code $8fb8} ends at {@code 893d}'s {@code $8fc4});</li>
 * <li>points outside initialized, non-volatile memory (RAM, I/O, unmapped), or into a banked
 *     window other than the caller's own block;</li>
 * <li>points into the middle of an existing instruction;</li>
 * <li>would itself overlap the lowest target above the table seen so far -- a table cannot run
 *     into code it dispatches to, the {@link JumpTableBound#bound} rule (wizwarr {@code b19b}'s
 *     19 entries end at {@code b1c1}, entry 15's own handler, which nothing has disassembled yet
 *     when the walk runs);</li>
 * <li>or is past {@link #MAX_ENTRIES}.</li>
 * </ul>
 * After the walk, one more rule only ever cuts it shorter (grm-gipk.34.6, owner ruling): the flow
 * of every accepted target is followed without committing anything ({@link #cutByFlow}:
 * fall-through, both branch arms, {@code JMP abs}, no calls' targets) and the table is cut before
 * the first entry lying under code those handlers run, repeating until stable. It generalizes the
 * lowest-target rule to code nothing has disassembled yet: rcproam {@code bf99}'s record 13 handler
 * {@code c031} branches to {@code c017}, where the table ends.
 *
 * <p><b>Record tables</b> (grm-gipk.34.6): the index may be multiplied by 6 ({@code ASL A / STA z /
 * ASL A / CLC / ADC z / TAX}, {@link #strideOf}; any other index is the doubled one above), and the
 * quads reading different words of the same record with the same index are columns of one record
 * table ({@link #recordColumns}), walked jointly: a record is taken only if every pointer column's
 * entry passes the stop rules above. rcproam {@code bf19}:
 * <pre>
 *   bef4: LDA $bf99,X / STA $20 / LDA $bf9a,X / STA $21     ; word 0, the handler
 *   befe: LDA $bf9b,X / STA $1e / LDA $bf9c,X / STA $1f     ; word 1, a test routine
 *   bf08: (word 2, parameters: no pointer, not a site)
 *   bf12: LDX $2c / JSR $8068 / BCC / JMP ($0020)
 * </pre>
 * The inner quad is a stub-form site ({@code JSR} to the shared {@code JMP ($1e)} stub, a branch in
 * the gap allowed because only its fall-through reaches the jump). The outer {@code JMP ($20)} may
 * pass that {@code JSR}: the callee set is exactly the stub's column of this record table over
 * its accepted extent (not the union of the stub's callers), and each must be
 * {@link #isPointerSafeCallee}; such a site is followed after the column's own site
 * ({@link Site#deferred}).
 * Fewer than 2 surviving entries declines the site, and so does a table outside the block the
 * caller runs from: only that block's bytes are known to be mapped when the load executes
 * (dbz_datach's far-call reads a per-bank header at {@code $8001} straight after switching), and
 * so does one whose caller switches its own window to another bank before the load, as {@link
 * BankContext} sees it (grm-00ma: deadly_towers' BNROM trampolines run on in the switched-in
 * copy). Every rule only ever STOPS the walk earlier, so
 * a wrong answer is a table cut short, never one read past its end into invented targets -- the
 * failure grm-eyn spent a bead removing.
 *
 * <p><b>What is added</b>: a {@link RefType#COMPUTED_CALL} reference from the stub's
 * {@code JMP (P)} to each distinct target (CALL because the handler returns to the caller, the same
 * choice and placement as {@link IndirectJumpConstantPointerAnalyzer}), disassembly of the target,
 * a scheduled function, and an EOL comment at the call site naming the table. The stub is shared,
 * so its references are the union over its callers, exactly as a hand-written override would be.
 *
 * <p><b>The same-index family</b> (grm-gipk.41): a routine that indexes the pointer table
 * with a value often indexes companion tables with the SAME value, raw or doubled, and an
 * assembler lays such a family back to back. {@link #familyExtent} collects, from the
 * fall-through region before the quad, every {@code abs,X}/{@code abs,Y} read whose index
 * carries the quad's value as a member (stride 2 width 2 for an interleaved pointer table; two
 * stride-1 members, the low-byte and high-byte tables, for a planar one), and accepts a live
 * range {@code [lo, hi]} only when (a) no member's extent overlaps another's or a decoded
 * instruction, all lie in the caller's block, and no pointer member runs over another site's
 * table base, (b) at least two independent tiling equations hold (a member's end is another
 * member's start, or is a decoded instruction's start or one of the family's own targets), (c)
 * the ordinary walk accepts every slot in the range (so slots are never invented), and (d)
 * exactly one {@code (lo, hi)} qualifies. That evidence, and only that, permits skipping a
 * non-null bad head (ultimaav {@code 8a3f}: slot 0 is RAM, slots 1..8 are handlers); anything
 * less keeps the walk above, shorten-only. The older rules are instances of it:
 * <ul>
 * <li><b>Planar</b> (grm-gipk.33; the low and high bytes are two tables whose bases are not
 *     adjacent, megaman2 {@code 82d5}: {@code $84dc} / {@code $84e5}). When the family cannot pin
 *     a range, the member>member tiling equation with {@code lo = 0} is the ESTIMATE: the base
 *     distance ({@link #pairEstimate}, at most {@link #MAX_PLANAR_DISTANCE}) is the entry count.
 *     A recovered {@code CMP}/{@code BCC} index guard ({@link IndexGuardRecovery#guardedIndexedLoad})
 *     states {@code lo} and {@code hi} and wins over both. An estimate is trimmed at BOTH ends
 *     (owner ruling grm-c9d.8): a bad entry before the first good one is skipped (the head), the
 *     usual stop rules end the walk at the first bad one after (the tail), and each target must
 *     decode as code ({@link InlineJumpTableDispatch#decodesAsCode}). The head skip applies to
 *     neither the interleaved form nor a stated (guarded or family) range. One address that fills
 *     the unused slots of an otherwise good range is skipped too ({@link #fillsUnusedSlots}).</li>
 * <li><b>End to end</b> (grm-2m07): another site's table base is a boundary no pointer member
 *     may cover, in the walk and in the family's disjointness alike.</li>
 * <li><b>Bank table</b> (grm-gipk.36): the per-entry bank byte table of a switch helper is a
 *     stride-1 member; a slot's bank is trusted only if the bank table's extent over the
 *     walked slots is in the caller's block, disjoint from the pointer table and holds no
 *     code.</li>
 * </ul>
 *
 * <p><b>Priority</b>: {@code CODE_ANALYSIS.after()}, deliberately after
 * {@link IndirectJumpConstantPointerAnalyzer}, which skips a {@code JMP (P)} that already carries a
 * computed reference; running first would hide that stub from it.
 */
public class SplitDispatchTableAnalyzer extends AbstractAnalyzer {

	private static final String NAME = "Retro Split Dispatch Table";
	private static final String DESCRIPTION =
		"Follows a jump table loaded in the caller (LDA tbl,Y / STA P / LDA tbl+1,Y / STA P+1) " +
			"and dispatched through a shared JMP (P) stub the caller calls (grm-3er5).";

	/** A doubled byte index (ASL A / TAY) addresses at most 128 two-byte entries. */
	static final int MAX_ENTRIES = 128;

	/** The most a planar table's base distance may be to count as its extent (grm-gipk.33): a
	 *  byte index reaches 256 entries, so a wider gap means the two bases are not one table. */
	static final int MAX_PLANAR_DISTANCE = 256;

	public SplitDispatchTableAnalyzer() {
		super(NAME, DESCRIPTION, AnalyzerType.INSTRUCTION_ANALYZER);
		setPriority(AnalysisPriority.CODE_ANALYSIS.after());
		setDefaultEnablement(true);
		setSupportsOneTimeAnalysis();
	}

	@Override
	public boolean canAnalyze(Program program) {
		return AnalyzerGates.is6502OrSpc700(program);
	}

	/** One recognized call site: the call, the stub's {@code JMP (P)}, the table's low byte
	 *  of entry 0 (the high byte follows it, or, for a planar table, sits at {@code hiTable}) and
	 *  the {@code LDA} that loads the low bytes. In the inline form (grm-cqwn) {@code call} and
	 *  {@code stub} are the same {@code JMP (P)}. */
	record Site(Instruction call, Instruction stub, Address table, Address hiTable,
			Instruction loLoad, int gap, boolean viaJump, Address switchEntry,
				Address bankTable, Instruction quadFirst, int stride, Address viaStubTable,
				int orMask, boolean holes) {

		/** A site with neither a high-byte flag mask nor hole entries: every form but grm-gipk.42.1's. */
		Site(Instruction call, Instruction stub, Address table, Address hiTable,
				Instruction loLoad, int gap, boolean viaJump, Address switchEntry,
				Address bankTable, Instruction quadFirst, int stride, Address viaStubTable) {
			this(call, stub, table, hiTable, loLoad, gap, viaJump, switchEntry, bankTable,
				quadFirst, stride, viaStubTable, 0, false);
		}

		/** A stride-2 site with no stub-callee obligation: every form but grm-gipk.34.6's. */
		Site(Instruction call, Instruction stub, Address table, Address hiTable,
				Instruction loLoad, int gap, boolean viaJump, Address switchEntry,
				Address bankTable, Instruction quadFirst) {
			this(call, stub, table, hiTable, loLoad, gap, viaJump, switchEntry, bankTable,
				quadFirst, 2, null);
		}

		/** Whether instructions were walked between the second store and the inline
		 *  {@code JMP (P)} (grm-gipk.34.1); {@code viaJump} says a {@code JMP abs} was followed
		 *  on the way (grm-gipk.34.3). */
		boolean gapped() {
			return gap > 0;
		}

		boolean inline() {
			return Objects.equals(call, stub);
		}

		/** Whether the high bytes are a separate table (grm-gipk.33), not interleaved at
		 *  {@code table + 1}: entry {@code i} is then {@code table[i]} / {@code hiTable[i]}. */
		boolean planar() {
			return hiTable.getOffset() != table.getOffset() + 1;
		}

		/** Whether the pointer cell is read through a dispatch stub the walk passed (grm-gipk.34.6):
		 *  {@code viaStubTable} is the table of the quad that stored the stub's own pointer, and the
		 *  site is followed only once that column's targets are known pointer-safe. */
		boolean deferred() {
			return viaStubTable != null;
		}

		/** The table bases other tables must not start inside. */
		List<Address> bases() {
			return planar() ? List.of(table, hiTable) : List.of(table);
		}
	}

	/**
	 * Whether {@code block} is a banked window: some overlay block (another bank's image) covers
	 * part of the same addresses. An address in such a block names bytes only for whichever bank
	 * is mapped, so a value read from it, or a target placed in it, is a claim about one bank.
	 */
	public static boolean isBanked(Program program, MemoryBlock block) {
		if (block.isOverlay()) {
			return true;
		}
		for (MemoryBlock other : program.getMemory().getBlocks()) {
			if (!Objects.equals(other, block) && other.isOverlay() &&
				other.getStart().getOffset() <= block.getEnd().getOffset() &&
				other.getEnd().getOffset() >= block.getStart().getOffset()) {
				return true;
			}
		}
		return false;
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
			throws CancelledException {
		Listing listing = program.getListing();
		List<Site> sites = new ArrayList<>();
		InstructionIterator it = listing.getInstructions(set, true);
		while (it.hasNext()) {
			monitor.checkCancelled();
			Instruction instr = it.next();
			Site site = match(listing, instr);
			if (site != null) {
				sites.add(site);
			}
			else {
				sites.addAll(matchQuads(listing, instr));
			}
		}
		if (sites.isEmpty()) {
			return true;
		}
		BankContext bankContext = BankContext.forProgram(program);
		if (bankContext != null) {
			sites.replaceAll(s -> inSwitchedBank(program, bankContext, s));
		}
		Set<Address> tableStarts = new LinkedHashSet<>();
		for (Site s : sites) {
			tableStarts.addAll(s.bases());
		}
		addQuadBases(program, sites, tableStarts, monitor);
		// decided up front: the first upgraded pin would otherwise make the rest look resolved
		Set<Address> orphanStubs = new LinkedHashSet<>();
		for (Site s : sites) {
			if (s.inline() && isOrphanPin(s.stub())) {
				orphanStubs.add(s.stub().getMinAddress());
			}
		}
		int resolvedSites = 0;
		int resolvedTargets = 0;
		// a site that dispatches through a stub (grm-gipk.34.6) needs its callee column's targets
		// decoded, which following that column's own site does: so it goes last
		List<Site> ordered = new ArrayList<>();
		for (Site site : sites) {
			if (!site.deferred()) {
				ordered.add(site);
			}
		}
		for (Site site : sites) {
			if (site.deferred()) {
				ordered.add(site);
			}
		}
		for (Site site : ordered) {
			monitor.checkCancelled();
			if (site.deferred() && !stubColumnIsPointerSafe(program, site, sites, tableStarts)) {
				continue;
			}
			Walk walk = walkTable(program, site, tableStarts, sites);
			List<Address> targets = walk.targets();
			if (targets.size() < 2) {
				if (opcode(site.quadFirst()) == 0xb1) {
					AnalyzerLog.info(this, "declined (B),Y table at " + site.table() + " via JMP at " +
						site.stub().getMinAddress() + ": " + targets.size() + " entr" +
						(targets.size() == 1 ? "y" : "ies") + " (grm-gipk.34.5)");
				}
				continue;
			}
			resolvedSites++;
			Set<Address> distinct = new LinkedHashSet<>(targets);
			boolean orphanPin = orphanStubs.contains(site.stub().getMinAddress());
			for (Address target : distinct) {
				if (applyTarget(program, listing, site.stub(), target, orphanPin)) {
					resolvedTargets++;
				}
			}
			int nulls = walk.leadingNulls();
			String comment = "split dispatch: " + (targets.size() + nulls) + "-entry table at " +
				site.table() + (nulls > 0 ? " (" + nulls + " leading null" + (nulls > 1 ? "s" : "") + ")" : "") +
				(walk.family() ? " (slots " + walk.familyLo() + ".." + walk.familyHi() +
					", family extent grm-gipk.41.2)" : "") +
				(site.planar() ? " (high bytes at " + site.hiTable() + ")" : "") +
				(walk.holes() > 0 ? " (" + walk.holes() + " hole" + (walk.holes() > 1 ? "s" : "") + " skipped, grm-gipk.42.1)" : "") +
				(site.orMask() != 0 ? " (high byte | $" + Integer.toHexString(site.orMask()) + ", grm-gipk.42.1)" : "") +
				(site.stride() > 2 ? " (stride " + site.stride() + " record, grm-gipk.34.6)" : "") +
				" via JMP (" + IndirectJumpConstantPointer.pointerCell(site.stub()) +
				") at " + site.stub().getMinAddress() +
				(opcode(site.quadFirst()) == 0xb1 ? " (grm-gipk.34.5)" : site.gapped() ? (site.viaJump() ? " (grm-gipk.34.3)" : " (grm-gipk.34.1)") : site.planar() ? " (grm-gipk.33)" :
					site.inline() ? " (grm-cqwn)" : " (grm-3er5)");
			AnalyzerCommentRecord.append(program, site.call().getMinAddress(), CommentType.EOL,
				comment, "table at " + site.table());
			recordBankTable(program, site, walk);
		}
		if (resolvedSites > 0) {
			AnalyzerLog.info(this, "followed " + resolvedSites + " split dispatch table(s), " +
				resolvedTargets + " new target reference(s)");
		}
		return true;
	}

	/**
	 * {@code site} with its table placed in the bank that is switched in when the load runs, or
	 * {@code site} unchanged (grm-1.11.18). A program in fixed memory that switches a window and
	 * then reads a jump table there (Apple II language card, RAM under the Atari OS, a cartridge
	 * bank) keeps running after the switch, so the bank state at the load names the table's bytes
	 * without any copy of the routine to corroborate it. Only for a caller the switch leaves in
	 * place, both loads under a fully known occupant of one initialized overlay block, and a plain
	 * two-byte entry with no bank table of its own.
	 */
	private static Site inSwitchedBank(Program program, BankContext ctx, Site site) {
		Memory memory = program.getMemory();
		MemoryBlock caller = memory.getBlock(site.call().getMinAddress());
		if (caller == null || caller.isOverlay() || site.loLoad() == null ||
			caller.equals(memory.getBlock(site.table())) ||
			site.stride() != 2 || site.deferred() || site.bankTable() != null) {
			return site;
		}
		BankState state = ctx.stateBefore(site.loLoad());
		if (state.knownMask() == 0) {
			return site; // nothing switched here
		}
		state = ctx.withUnwrittenFields(state);
		Address running = ctx.resolveUnder(state, site.call().getMinAddress());
		if (running != null && running.getAddressSpace().isOverlaySpace()) {
			return site; // the switch replaced the caller too
		}
		Address lo = ctx.resolveUnder(state, site.table());
		Address hi = ctx.resolveUnder(state, site.hiTable());
		MemoryBlock block = lo == null ? null : memory.getBlock(lo);
		if (hi == null || block == null || !block.isOverlay() || !block.isInitialized() ||
			!block.equals(memory.getBlock(hi))) {
			return site;
		}
		return new Site(site.call(), site.stub(), lo, hi, site.loLoad(), site.gap(),
			site.viaJump(), site.switchEntry(), null, site.quadFirst(), site.stride(), null,
			site.orMask(), site.holes());
	}

	/** Whether {@link #inSwitchedBank} placed the table: only then is it in an overlay the caller
	 *  does not run from. */
	private static boolean placedInSwitchedBank(Site site) {
		AddressSpace table = site.table().getAddressSpace();
		return table.isOverlaySpace() &&
			!table.equals(site.call().getMinAddress().getAddressSpace());
	}

	/**
	 * Leaves the bank table of a resolved dispatch where later passes can read it (grm-x2mu): a
	 * site whose quad is preceded by {@code LDX tbl,Y / TYA / ASL A / TAY} and that calls a switch
	 * helper reads slot {@code i}'s bank from {@code tbl[i]}, and the walk has just proved which
	 * slots are live. The record -- the dispatch jump, the {@code LDX}, the table, the cell the
	 * index came from and the banks of the accepted slots -- is {@link DispatchBankTable}'s
	 * property map, keyed by the jump; the extent is the walk's, never re-derived from bytes.
	 */
	private static void recordBankTable(Program program, Site site, Walk walk) {
		if (site.planar() || site.switchEntry() == null || site.bankTable() == null ||
			site.quadFirst() == null || walk.slots().isEmpty()) {
			return;
		}
		Instruction ldx = bankTableLoad(program.getListing(), site.quadFirst());
		if (ldx == null) {
			return;
		}
		java.util.SortedSet<Integer> banks = new java.util.TreeSet<>();
		try {
			for (int slot : walk.slots()) {
				banks.add(program.getMemory().getByte(site.bankTable().addNoWrap(slot)) & 0xff);
			}
		}
		catch (MemoryAccessException | ghidra.program.model.address.AddressOverflowException e) {
			return;
		}
		DispatchBankTable.record(program, new DispatchBankTable.Entry(
			site.call().getMinAddress(), ldx.getMinAddress(), site.bankTable(),
			DispatchBankTable.indexCell(ldx), walk.slots().size(), banks));
	}

	/**
	 * The stub-form site {@code call} completes, or null: {@code call} is a {@code JSR}/{@code JMP}
	 * to a {@code JMP (P)} stub, and the four instructions falling through into it are
	 * {@code LDA L,r / STA P / LDA L+1,r / STA P+1} in either load order, one index register. The
	 * inline form is found from the quad instead, by {@link #matchQuad}.
	 */
	static Site match(Listing listing, Instruction call) {
		int op = opcode(call);
		if (op != 0x20 && op != 0x4c) {
			return null;
		}
		Address[] flows = call.getFlows();
		if (flows.length != 1) {
			return null;
		}
		Instruction stub = listing.getInstructionAt(flows[0]);
		if (stub == null || !IndirectJumpConstantPointer.isIndirectJumpSite(stub)) {
			return null;
		}
		Quad quad = parseQuad(listing, fallingInto(listing, call));
		if (quad == null ||
			quad.cell() != IndirectJumpConstantPointer.pointerCell(stub).getOffset()) {
			return null;
		}
		AddressSpace space = call.getMinAddress().getAddressSpace();
		return new Site(call, stub, space.getAddress(quad.lo()), space.getAddress(quad.hi()),
			quad.loLoad(), 0, false, null, null, quad.first(), strideOf(listing, quad.first()),
			null);
	}

	/**
	 * Adds to {@code tableStarts} the base of every {@code LDA lo,r / STA P / LDA hi,r / STA P+1}
	 * quad in the blocks the sites run from, whether or not it feeds a site (grm-00ma). Any such
	 * quad reads a pointer table there, so its base is a boundary another table cannot run over:
	 * the grm-2m07 end-to-end rule, no longer limited to tables this analyzer follows. tmnt
	 * {@code 8f34}'s six-entry channel table at {@code $8fb8} ends where {@code 893d}'s four-entry
	 * table at {@code $8fc4} begins, and that quad's {@code JMP ($e2)} is not a site. Only stops a
	 * walk earlier, so it keeps the shorten-only contract.
	 */
	private static void addQuadBases(Program program, List<Site> sites, Set<Address> tableStarts,
			TaskMonitor monitor) throws CancelledException {
		Memory memory = program.getMemory();
		Listing listing = program.getListing();
		Set<MemoryBlock> blocks = new LinkedHashSet<>();
		for (Site s : sites) {
			MemoryBlock block = memory.getBlock(s.call().getMinAddress());
			if (block != null) {
				blocks.add(block);
			}
		}
		for (MemoryBlock block : blocks) {
			InstructionIterator it =
				listing.getInstructions(new AddressSet(block.getStart(), block.getEnd()), true);
			while (it.hasNext()) {
				monitor.checkCancelled();
				Instruction instr = it.next();
				Quad quad = parseQuad(listing, instr);
				if (quad == null) {
					continue;
				}
				AddressSpace space = instr.getMinAddress().getAddressSpace();
				tableStarts.add(space.getAddress(quad.lo()));
				if (quad.hi() != quad.lo() + 1) {
					tableStarts.add(space.getAddress(quad.hi())); // planar: the high-byte table too
				}
			}
		}
	}

	/** A recognized {@code LDA lo,r / STA P / LDA hi,r / STA P+1} quad (either load order):
	 *  the pointer cell {@code P}, and the two table bases. */
	private record Quad(long cell, long lo, long hi, Instruction loLoad, Instruction first,
			boolean holes) {
		Quad(long cell, long lo, long hi, Instruction loLoad, Instruction first) {
			this(cell, lo, hi, loLoad, first, false);
		}
	}

	/** The quad whose second store is {@code st2}, or null. */
	private static Quad parseQuad(Listing listing, Instruction st2) {
		if (st2 == null) {
			return null;
		}
		Instruction ld2 = fallingInto(listing, st2);
		Instruction st1 = fallingInto(listing, ld2);
		Instruction ld1 = fallingInto(listing, st1);
		if (ld1 == null) {
			return null;
		}
		int loadOp = opcode(ld1);
		if ((loadOp != 0xb9 && loadOp != 0xbd) || opcode(ld2) != loadOp) {
			return null; // LDA abs,Y or LDA abs,X, the same index register for both bytes
		}
		Long c1 = storeCell(st1);
		Long c2 = storeCell(st2);
		Long t1 = operand16(ld1);
		Long t2 = operand16(ld2);
		if (c1 == null || c2 == null || t1 == null || t2 == null) {
			return null;
		}
		if (c1 + 1 == c2) {
			return t1.equals(t2) ? null : new Quad(c1, t1, t2, ld1, ld1);
		}
		if (c2 + 1 == c1) {
			return t1.equals(t2) ? null : new Quad(c2, t2, t1, ld2, ld1);
		}
		return null;
	}

	/**
	 * The high-byte-first quad with a hole test (grm-gipk.42.1), ending at {@code st2}:
	 * {@code LDA hi,r / BEQ skip / STA P+1 / LDA lo,r / STA P}. A zero high byte takes the
	 * {@code BEQ}, so that entry is never dispatched through this quad: it is a hole in a sparse
	 * table (wizwarr {@code d7b7}), skipped by the walk instead of ending it. Only this shape
	 * licenses that; a table whose code does not test the byte keeps the zero-entry stop.
	 */
	private static Quad parseHoleyQuad(Listing listing, Instruction st2) {
		Instruction ld2 = fallingInto(listing, st2);
		Instruction st1 = fallingInto(listing, ld2);
		Instruction beq = fallingInto(listing, st1);
		Instruction ld1 = fallingInto(listing, beq);
		if (ld1 == null || opcode(beq) != 0xf0) {
			return null;
		}
		int loadOp = opcode(ld1);
		if ((loadOp != 0xb9 && loadOp != 0xbd) || opcode(ld2) != loadOp) {
			return null;
		}
		Long c1 = storeCell(st1);
		Long c2 = storeCell(st2);
		Long t1 = operand16(ld1);
		Long t2 = operand16(ld2);
		if (c1 == null || c2 == null || t1 == null || t2 == null || c2 + 1 != c1 || t1.equals(t2)) {
			return null; // the high byte must be the one loaded, tested and stored first
		}
		return new Quad(c2, t2, t1, ld2, ld1, true);
	}

	/**
	 * The {@code LDA (B),Y / STA P / INY / LDA (B),Y / STA P+1} quads ending at {@code st2}
	 * (grm-gipk.34.5): one per value combination of the base pointer {@code B}/{@code B+1} that
	 * {@link CellValueSet} proves, lowest base first, at most {@link #MAX_BASES}. Empty when the
	 * shape does not match or the base is not a small constant set. {@code Y} is the byte offset,
	 * so each base is the interleaved table {@code base / base+1}.
	 */
	private static List<Quad> parseIndirectQuads(Listing listing, Instruction st2) {
		Instruction ld2 = fallingInto(listing, st2);
		Instruction iny = fallingInto(listing, ld2);
		Instruction st1 = fallingInto(listing, iny);
		Instruction ld1 = fallingInto(listing, st1);
		if (ld1 == null || opcode(ld1) != 0xb1 || opcode(ld2) != 0xb1 || opcode(iny) != 0xc8 ||
			opcode(st1) != 0x85 || opcode(st2) != 0x85) {
			return List.of();
		}
		try {
			long b = ld1.getByte(1) & 0xff;
			long cell = st1.getByte(1) & 0xff;
			if (b != (ld2.getByte(1) & 0xff) || cell + 1 != (st2.getByte(1) & 0xff) || b == 0xff) {
				return List.of();
			}
			Set<Integer> los = CellValueSet.valuesBefore(ld1.getProgram(), ld1, b);
			Set<Integer> his = CellValueSet.valuesBefore(ld1.getProgram(), ld1, b + 1);
			if (los == null || his == null || los.size() * his.size() > MAX_BASES) {
				return List.of();
			}
			java.util.TreeSet<Integer> bases = new java.util.TreeSet<>();
			for (int hi : his) {
				for (int lo : los) {
					bases.add(hi << 8 | lo);
				}
			}
			List<Quad> quads = new ArrayList<>();
			for (int base : bases) {
				quads.add(new Quad(cell, base, base + 1L, ld1, ld1));
			}
			return quads;
		}
		catch (MemoryAccessException e) {
			return List.of();
		}
	}

	/** Most alternative table bases one {@code (B),Y} quad may resolve to (grm-gipk.34.5). */
	static final int MAX_BASES = 16;

	/**
	 * Every inline-form site whose quad ends at {@code st2}: the {@code abs,r} quad's, or one per
	 * base of the {@code (B),Y} quad (grm-gipk.34.5).
	 */
	static List<Site> matchQuads(Listing listing, Instruction st2) {
		List<Site> out = new ArrayList<>();
		Quad quad = parseQuad(listing, st2);
		if (quad == null) {
			quad = parseHoleyQuad(listing, st2);
		}
		if (quad != null) {
			Site site = matchQuad(listing, st2, quad);
			if (site != null) {
				out.add(site);
			}
			return out;
		}
		for (Quad q : parseIndirectQuads(listing, st2)) {
			Site site = matchQuad(listing, st2, q);
			if (site != null) {
				out.add(site);
			}
		}
		return out;
	}

	/**
	 * The inline-form site whose quad ends at {@code st2}, or null (grm-cqwn, grm-gipk.34.1,
	 * grm-gipk.34.3): walk FORWARD from the instruction after the second store, along fall-through
	 * and {@code JMP abs}, at most {@link #FORWARD_LIMIT} instructions, to a {@code JMP (P)} on the
	 * same {@code P}. Each walked instruction must be unable to change {@code P}: it writes no
	 * memory and is not control flow (loads, register/flag/stack ops, ALU, compares), or it stores
	 * or read-modify-writes a cell that provably is neither {@code P} nor {@code P+1}, or it is a
	 * {@code JSR} to a {@link #isPointerSafeCallee} routine, or a {@code JMP abs} (followed). A
	 * conditional branch, {@code RTS}/{@code RTI}/{@code BRK}, a {@code JMP (ind)} on another cell
	 * or an undecoded address ends the walk with no match.
	 *
	 * <p>Soundness: the quad's targets are reachable along its OWN walked path, because nothing on
	 * that path can change {@code P}; other paths merging into the walk (a shared tail, a branch
	 * into the gap) can only ADD targets of other quads, never invalidate these. So no check is
	 * made for other entries, and several quads may reach one {@code JMP (P)}, each contributing
	 * its own table. A {@code JMP (P)} that already carries computed references is left alone
	 * unless this analyzer wrote its comment there (an earlier quad or round).
	 */
	private static Site matchQuad(Listing listing, Instruction st2, Quad quad) {
		long cell = quad.cell();
		int stride = strideOf(listing, quad.first());
		// quads walked on this path, by the cell they fill: a stub's own pointer (grm-gipk.34.6)
		java.util.Map<Long, Quad> filled = new java.util.HashMap<>();
		Address viaStubTable = null;
		Instruction cur = FlowEdges.nextFallThrough(listing, st2);
		boolean viaJump = false;
		Address helper = null; // the FIRST JSR walked, with no X write before it (grm-gipk.36)
		boolean xWritten = false;
		boolean sawJsr = false;
		// grm-gipk.42.1: BMI / ORA #$80 / STA P+1 right after the quad flags every entry's high
		// byte; both arms then carry hi|$80, so the mask is applied to the table's high bytes
		int orMask = 0;
		Address bmiTarget = null;
		int walked0 = 0;
		Instruction[] flagged = flagMaskAfter(listing, st2, cur, cell);
		if (flagged != null) {
			Address[] flows = flagged[0].getFlows();
			if (flows.length == 1) {
				orMask = 0x80;
				bmiTarget = flows[0];
				walked0 = 3;
				cur = FlowEdges.nextFallThrough(listing, flagged[2]);
			}
		}
		// conditional branches are followed on their fall-through arm only (as for record tables),
		// where this evidence stands: a flag mask or a hole test (grm-gipk.42.1)
		boolean branchy = stride > 2 || orMask != 0 || quad.holes();
		Set<Address> seen = new java.util.HashSet<>();
		for (int walked = walked0; cur != null; walked++) {
			seen.add(cur.getMinAddress());
			if (IndirectJumpConstantPointer.isIndirectJumpSite(cur)) {
				if (IndirectJumpConstantPointer.pointerCell(cur).getOffset() != cell ||
					(bmiTarget != null && !seen.contains(bmiTarget))) {
					return null;
				}
				if ((hasComputedReference(cur) && !isOrphanPin(cur) && !hasOwnComment(cur)) ||
					isDeclaredSwitch(cur)) {
					// Switch analysis (or an earlier round) already resolved it, or a jump-table
					// override awaits stock switch analysis there (shenlong 8655, bounded by
					// JumpTableBoundAnalyzer): that switch has an owner.
					return null;
				}
				AddressSpace space = cur.getMinAddress().getAddressSpace();
				return new Site(cur, cur, space.getAddress(quad.lo()), space.getAddress(quad.hi()),
					quad.loLoad(), walked, viaJump, helper,
					helper == null ? null : bankTableOf(listing, quad), quad.first(), stride,
						viaStubTable, orMask, quad.holes());
			}
			if (walked == FORWARD_LIMIT) {
				return null;
			}
			int op = opcode(cur);
			if (op == 0x4c) {
				Address[] flows = cur.getFlows();
				if (flows.length != 1) {
					return null;
				}
				Instruction target = listing.getInstructionAt(flows[0]);
				if (walked == 0 && target != null &&
					IndirectJumpConstantPointer.isIndirectJumpSite(target)) {
					return null; // a call to a stub: that is the stub form
				}
				viaJump = true;
				cur = target;
			}
			else if (op == 0x20) {
				Address[] flows = cur.getFlows();
				if (flows.length != 1) {
					return null;
				}
				Instruction callee = branchy ? listing.getInstructionAt(flows[0]) : null;
				if (callee != null && IndirectJumpConstantPointer.isIndirectJumpSite(callee)) {
					// a call to a dispatch stub (grm-gipk.34.6): on the stub's own pointer this is
					// the stub form; on another cell it is safe iff every target of the column that
					// filled that cell is (decided once the extent is known, see added())
					long stubCell = IndirectJumpConstantPointer.pointerCell(callee).getOffset();
					if (stubCell == cell) {
						if (bmiTarget != null && !seen.contains(bmiTarget)) {
							return null;
						}
						AddressSpace space = cur.getMinAddress().getAddressSpace();
						return new Site(cur, callee, space.getAddress(quad.lo()),
							space.getAddress(quad.hi()), quad.loLoad(), walked, viaJump, null, null,
							quad.first(), stride, null, orMask, quad.holes());
					}
					Quad stubQuad = filled.get(stubCell);
					if (stubQuad == null || viaStubTable != null) {
						return null;
					}
					viaStubTable = cur.getMinAddress().getAddressSpace().getAddress(stubQuad.lo());
					sawJsr = true;
					cur = FlowEdges.nextFallThrough(listing, cur);
					continue;
				}
				if (!isPointerSafeCallee(listing, flows[0], cell)) {
					return null;
				}
				filled.clear(); // the callee may rewrite a cell a stub reads
				if (!sawJsr && !xWritten) {
					helper = flows[0];
				}
				sawJsr = true;
				cur = FlowEdges.nextFallThrough(listing, cur);
			}
			else if (branchy && in(op, BRANCH_OPS)) {
				// only the fall-through reaches the jump; the taken arm leaves (grm-gipk.34.6)
				cur = FlowEdges.nextFallThrough(listing, cur);
			}
			else if (in(op, HARMLESS_OPS) || writeMissesPointer(cur, op, cell)) {
				if (!in(op, HARMLESS_OPS)) {
					final Instruction at = cur;
					final int fop = op;
					filled.values().removeIf(q -> !writeMissesPointer(at, fop, q.cell()));
					if (stride > 2 && op == 0x85) {
						Quad q = parseQuad(listing, cur);
						if (q != null) {
							filled.put(q.cell(), q);
						}
					}
				}
				if (in(op, WRITES_X)) {
					xWritten = true;
				}
				cur = FlowEdges.nextFallThrough(listing, cur);
			}
			else {
				return null;
			}
		}
		return null;
	}

	/**
	 * The {@code BMI / ORA #$80 / STA P+1} that follows a quad whose second store wrote the HIGH
	 * byte {@code P+1} (grm-gipk.42.1), as {@code {BMI, ORA, STA}}, or null. Flags are those of the
	 * {@code LDA} of the high byte (a store changes none), so the taken arm is exactly the entries
	 * whose bit 7 is already set, for which {@code ORA #$80} changes nothing: both arms agree on
	 * {@code hi | $80}. wizwarr {@code 8a11}: the table's words carry a flag in bit 15 and the code
	 * restores it. The walk separately requires the branch to land on its own path.
	 */
	private static Instruction[] flagMaskAfter(Listing listing, Instruction st2, Instruction bmi,
			long cell) {
		Long hiCell = storeCell(st2);
		if (bmi == null || opcode(bmi) != 0x30 || hiCell == null || hiCell != cell + 1) {
			return null;
		}
		Instruction ora = FlowEdges.nextFallThrough(listing, bmi);
		Instruction sta = ora == null ? null : FlowEdges.nextFallThrough(listing, ora);
		try {
			if (opcode(ora) != 0x09 || (ora.getByte(1) & 0xff) != 0x80 || opcode(sta) != 0x85 ||
				(sta.getByte(1) & 0xff) != cell + 1) {
				return null;
			}
		}
		catch (MemoryAccessException e) {
			return null;
		}
		return new Instruction[] { bmi, ora, sta };
	}

	/** Opcodes that change X: LDX (four modes), INX, DEX, TAX, TSX. */
	private static final int[] WRITES_X = { 0xa2, 0xa6, 0xb6, 0xae, 0xbe, 0xe8, 0xca, 0xaa, 0xba };

	/**
	 * The byte table a switch helper's bank argument is read from (grm-gipk.36): the quad is
	 * preceded by {@code LDX tbl,Y / TYA / ASL A / TAY}, so X is {@code tbl[i]} for the entry whose
	 * (pre-doubling) index is Y, and a helper called before the {@code JMP (P)} switches to that
	 * bank. Returns {@code tbl}, or null when the quad does not follow that shape.
	 */
	private static Address bankTableOf(Listing listing, Quad quad) {
		Instruction ldx = bankTableLoad(listing, quad.first());
		Long tbl = ldx == null ? null : operand16(ldx);
		return tbl == null ? null
				: ldx.getMinAddress().getAddressSpace().getAddress(tbl);
	}

	/** The {@code LDX tbl,Y} of {@link #bankTableOf}'s shape in front of the quad starting at
	 *  {@code first}, or null. */
	private static Instruction bankTableLoad(Listing listing, Instruction first) {
		Instruction tay = fallingInto(listing, first);
		Instruction asl = fallingInto(listing, tay);
		Instruction tya = fallingInto(listing, asl);
		Instruction ldx = fallingInto(listing, tya);
		if (opcode(tay) != 0xa8 || opcode(asl) != 0x0a || opcode(tya) != 0x98 ||
			opcode(ldx) != 0xbe || opcode(first) != 0xb9) {
			return null;
		}
		return ldx;
	}

	private static final int[] WRITES_Y = { 0xa0, 0xa4, 0xb4, 0xac, 0xbc, 0xc8, 0x88, 0xa8 };

	/**
	 * The record stride of the index the quad at {@code first} reads with (grm-gipk.34.6): 6 when
	 * the index register was last set by exactly {@code ASL A / STA z / ASL A / CLC / ADC z /
	 * TAX|TAY} (the same zero-page cell), looking back over fall-through instructions that leave
	 * the register alone (earlier quads of the same record); 2 otherwise, which is the doubled
	 * index every interleaved table here already assumes. Deliberately not a multiplier evaluator.
	 */
	static int strideOf(Listing listing, Instruction first) {
		int quadOp = opcode(first);
		if (quadOp != 0xbd && quadOp != 0xb9) {
			return 2;
		}
		int transfer = quadOp == 0xbd ? 0xaa : 0xa8;
		Instruction cur = first;
		for (int n = 0; n < FAMILY_BACK_LIMIT; n++) {
			Instruction p = fallingInto(listing, cur);
			if (p == null) {
				return 2;
			}
			int op = opcode(p);
			if (op == transfer) {
				return isTimesSix(listing, p) ? 6 : 2;
			}
			if (op == 0x20 || in(op, quadOp == 0xbd ? WRITES_X : WRITES_Y)) {
				return 2;
			}
			cur = p;
		}
		return 2;
	}

	/** Whether the register transfer {@code tr} ends {@code ASL A / STA z / ASL A / CLC / ADC z}. */
	private static boolean isTimesSix(Listing listing, Instruction tr) {
		Instruction adc = fallingInto(listing, tr);
		Instruction clc = fallingInto(listing, adc);
		Instruction asl2 = fallingInto(listing, clc);
		Instruction sta = fallingInto(listing, asl2);
		Instruction asl1 = fallingInto(listing, sta);
		if (asl1 == null || opcode(adc) != 0x65 || opcode(clc) != 0x18 || opcode(asl2) != 0x0a ||
			opcode(sta) != 0x85 || opcode(asl1) != 0x0a) {
			return false;
		}
		try {
			return adc.getByte(1) == sta.getByte(1);
		}
		catch (MemoryAccessException e) {
			return false;
		}
	}

	/** Whether the quad at {@code later} is reached from the one at {@code earlier} by fall-through
	 *  alone with the index register (and every register a call could clobber) untouched. */
	private static boolean indexUnchangedBetween(Listing listing, Instruction earlier,
			Instruction later) {
		int op = opcode(later);
		Instruction cur = later;
		for (int n = 0; n < FAMILY_BACK_LIMIT; n++) {
			Instruction p = fallingInto(listing, cur);
			if (p == null) {
				return false;
			}
			if (p.equals(earlier)) {
				return true;
			}
			int pop = opcode(p);
			if (pop == 0x20 || in(pop, op == 0xbd ? WRITES_X : WRITES_Y)) {
				return false;
			}
			cur = p;
		}
		return false;
	}

	/** Whether the two record sites read their columns with the same, unchanged index. */
	private static boolean sharesIndex(Listing listing, Site a, Site b) {
		return opcode(a.quadFirst()) == opcode(b.quadFirst()) &&
			(indexUnchangedBetween(listing, a.quadFirst(), b.quadFirst()) ||
				indexUnchangedBetween(listing, b.quadFirst(), a.quadFirst()));
	}

	/** The pointer columns of {@code site}'s record table (grm-gipk.34.6), by base address: its own
	 *  table and the table of every other site of the same stride whose quad reads a different word
	 *  of the same record with the same index. Just its own table when it is no record site. */
	private static List<Address> recordColumns(Listing listing, Site site, List<Site> all) {
		List<Address> cols = new ArrayList<>();
		cols.add(site.table());
		if (site.stride() <= 2 || site.planar()) {
			return cols;
		}
		for (Site o : all) {
			long d = Math.abs(o.table().getOffset() - site.table().getOffset());
			if (!o.equals(site) && o.stride() == site.stride() && !o.planar() && d >= 2 &&
				d < site.stride() && !cols.contains(o.table()) && sharesIndex(listing, site, o)) {
				cols.add(o.table());
			}
		}
		cols.sort((p, q) -> Long.compare(p.getOffset(), q.getOffset()));
		return cols;
	}

	/**
	 * Whether every target of the column that filled {@code site}'s stub's pointer, over that
	 * column's accepted record extent, is {@link #isPointerSafeCallee} for the site's own pointer
	 * (grm-gipk.34.6). Exactly that column: the stub's other callers' targets do not run on this
	 * path. False when no site is that column.
	 */
	private static boolean stubColumnIsPointerSafe(Program program, Site site, List<Site> sites,
			Set<Address> tableStarts) {
		Listing listing = program.getListing();
		long cell = IndirectJumpConstantPointer.pointerCell(site.stub()).getOffset();
		for (Site b : sites) {
			if (!b.equals(site) && !b.inline() && b.table().equals(site.viaStubTable()) &&
				b.stride() == site.stride() && !b.planar() && sharesIndex(listing, site, b)) {
				List<Address> targets = walkTable(program, b, tableStarts, sites).targets();
				if (targets.isEmpty()) {
					return false;
				}
				for (Address t : targets) {
					if (!isPointerSafeCallee(listing, t, cell)) {
						return false;
					}
				}
				return true;
			}
		}
		return false;
	}

	/** Whether this analyzer already commented {@code instr} (an earlier quad or round). */
	private static boolean hasOwnComment(Instruction instr) {
		String eol = instr.getProgram().getListing().getComment(CommentType.EOL,
			instr.getMinAddress());
		return eol != null && eol.contains("split dispatch:");
	}

	/** Most instructions {@link #matchQuad} walks between the second store and the jump. */
	static final int FORWARD_LIMIT = 16;

	/** Deepest nesting of calls {@link #isPointerSafeCallee} follows. */
	static final int MAX_CALL_DEPTH = 3;

	/** Most instructions {@link #isPointerSafeCallee} visits before giving up. */
	static final int MAX_CALLEE_INSTRUCTIONS = 256;

	/** Longest leading run of {@code $0000} entries an interleaved table may skip (grm-gipk.34.2). */
	static final int MAX_LEADING_NULLS = 4;

	private static boolean in(int op, int[] set) {
		for (int o : set) {
			if (o == op) {
				return true;
			}
		}
		return false;
	}

	private static final int[] STORE_ZP = { 0x85, 0x86, 0x84, 0xe6, 0xc6, 0x06, 0x46, 0x26, 0x66 };
	private static final int[] STORE_ABS = { 0x8d, 0x8e, 0x8c, 0xee, 0xce, 0x0e, 0x4e, 0x2e, 0x6e };
	private static final int[] STORE_ZP_IDX = { 0x95, 0x94, 0x96, 0xf6, 0xd6, 0x16, 0x56, 0x36,
		0x76 };
	private static final int[] STORE_ABS_IDX = { 0x9d, 0x99, 0xfe, 0xde, 0x1e, 0x5e, 0x3e, 0x7e };

	/** Documented opcodes that write no memory and are not a flow break (loads, ALU, compares,
	 *  register/flag/stack ops, accumulator shifts); branches, JSR, JMP abs and RTS are handled
	 *  by the walk itself. */
	private static final int[] HARMLESS_OPS = { 0x69, 0x65, 0x75, 0x6d, 0x7d, 0x79, 0x61, 0x71,
		0x29, 0x25, 0x35, 0x2d, 0x3d, 0x39, 0x21, 0x31, 0xc9, 0xc5, 0xd5, 0xcd, 0xdd, 0xd9, 0xc1,
		0xd1, 0x49, 0x45, 0x55, 0x4d, 0x5d, 0x59, 0x41, 0x51, 0x09, 0x05, 0x15, 0x0d, 0x1d, 0x19,
		0x01, 0x11, 0xe9, 0xe5, 0xf5, 0xed, 0xfd, 0xf9, 0xe1, 0xf1, 0x24, 0x2c, 0xe0, 0xe4, 0xec,
		0xc0, 0xc4, 0xcc, 0x0a, 0x4a, 0x2a, 0x6a, 0xba, 0x9a, 0xe8, 0xc8, 0xca, 0x88, 0xa9, 0xa5,
		0xb5, 0xad, 0xbd, 0xb9, 0xa1, 0xb1, 0xa2, 0xa6, 0xb6, 0xae, 0xbe, 0xa0, 0xa4, 0xb4, 0xac,
		0xbc, 0xaa, 0xa8, 0x8a, 0x98, 0x68, 0x48, 0x08, 0x28, 0x18, 0x38, 0xd8, 0xf8, 0x58, 0x78,
		0xb8, 0xea };

	private static final int[] BRANCH_OPS = { 0x10, 0x30, 0x50, 0x70, 0x90, 0xb0, 0xd0, 0xf0 };

	/**
	 * Whether calling the routine at {@code entry} cannot change the pointer cells
	 * {@code pointer} and {@code pointer + 1} (grm-gipk.34.1). The callee is walked by flow:
	 * fall-through, both arms of a branch, {@code JMP abs}, and nested {@code JSR abs} up to
	 * {@link #MAX_CALL_DEPTH}; an {@code RTS} ends a path. Unsafe: a store or read-modify-write
	 * whose target could be either cell (an indexed zero-page store could be any zero-page cell, an
	 * absolute-indexed one any of 256 from its base, an indirect one anywhere), {@code JMP (ind)},
	 * {@code RTI}, {@code BRK}, any opcode not known to be harmless, bytes that are not decoded
	 * code, or more than {@link #MAX_CALLEE_INSTRUCTIONS} instructions.
	 */
	static boolean isPointerSafeCallee(Listing listing, Address entry, long pointer) {
		return walkCallee(listing, entry, pointer, 1, new java.util.HashSet<>(), new int[1]);
	}

	private static boolean walkCallee(Listing listing, Address entry, long pointer, int depth,
			Set<Address> visited, int[] budget) {
		java.util.ArrayDeque<Address> work = new java.util.ArrayDeque<>();
		work.add(entry);
		while (!work.isEmpty()) {
			Address at = work.poll();
			if (!visited.add(at)) {
				continue;
			}
			Instruction instr = listing.getInstructionAt(at);
			if (instr == null || ++budget[0] > MAX_CALLEE_INSTRUCTIONS) {
				return false;
			}
			int op = opcode(instr);
			if (op == 0x60) {
				continue; // RTS ends the path
			}
			if (op == 0x4c) {
				Address[] flows = instr.getFlows();
				if (flows.length != 1) {
					return false;
				}
				work.add(flows[0]);
				continue;
			}
			if (op == 0x20) {
				Address[] flows = instr.getFlows();
				if (flows.length != 1 || depth >= MAX_CALL_DEPTH ||
					!walkCallee(listing, flows[0], pointer, depth + 1, visited, budget)) {
					return false;
				}
			}
			else if (in(op, BRANCH_OPS)) {
				for (Address f : instr.getFlows()) {
					work.add(f);
				}
			}
			else if (!in(op, HARMLESS_OPS) && !writeMissesPointer(instr, op, pointer)) {
				return false;
			}
			Address ft = instr.getFallThrough();
			if (ft != null) {
				work.add(ft);
			}
		}
		return true;
	}

	/** Whether {@code instr} is a store/RMW opcode whose target cannot be either pointer cell. */
	private static boolean writeMissesPointer(Instruction instr, int op, long pointer) {
		return writeMissesCells(instr, op, pointer, pointer + 1);
	}

	/** Whether {@code instr} can be placed relative to the single cell {@code cell}: it writes no
	 *  memory (a harmless opcode, a branch, {@code JMP abs}) or a store/RMW provably elsewhere
	 *  (grm-gipk.34.5, {@link CellValueSet}). */
	public static boolean cannotWriteCell(Instruction instr, int op, long cell) {
		return in(op, HARMLESS_OPS) || in(op, BRANCH_OPS) || op == 0x4c ||
			writeMissesCells(instr, op, cell, cell);
	}

	/** Whether {@code instr} is a store/RMW opcode whose target is provably outside
	 *  {@code lo .. hi}. */
	private static boolean writeMissesCells(Instruction instr, int op, long lo, long hi) {
		try {
			if (in(op, STORE_ZP)) {
				long t = instr.getByte(1) & 0xff;
				return t < lo || t > hi;
			}
			if (in(op, STORE_ABS)) {
				Long t = operand16(instr);
				return t != null && (t < lo || t > hi);
			}
			if (in(op, STORE_ZP_IDX)) {
				return lo > 0xff; // wraps within page zero: any cell there is possible
			}
			if (in(op, STORE_ABS_IDX)) {
				Long base = operand16(instr);
				return base != null && !(base <= hi && lo <= base + 255);
			}
		}
		catch (MemoryAccessException e) {
			return false;
		}
		return false; // indirect stores, JMP (ind), RTI, BRK, unknown opcodes
	}

	/**
	 * The targets of {@code site}'s table, in order, cut at the first entry any stop rule rejects
	 * (see the class javadoc). Targets are placed in the stub's own space, as a direct
	 * {@code JMP} there would be.
	 */
	static Walk walkTable(Program program, Site site, Set<Address> tableStarts) {
		return walkTable(program, site, tableStarts, List.of(site));
	}

	/** As above; {@code sites} are the other sites of the pass, whose tables may be further
	 *  columns of this site's record (grm-gipk.34.6). */
	static Walk walkTable(Program program, Site site, Set<Address> tableStarts,
			List<Site> sites) {
		int[] nulls = new int[2]; // leading nulls, then holes (grm-gipk.42.1)
		List<Integer> slots = new ArrayList<>(); // the accepted slots, aligned with the targets
		// a recovered index guard states the first and last slot of a planar table (grm-gipk.33)
		int[] stated = null;
		if (site.planar()) {
			IndexGuardRecovery.LoadGuard guard =
				IndexGuardRecovery.guardedIndexedLoad(program, site.loLoad());
			if (guard != null && guard.range().step() == 1) {
				stated = new int[] { guard.range().lo(), guard.range().hi() };
			}
		}
		if (stated != null) {
			return new Walk(
				walkTargets(program, site, tableStarts, sites, nulls, stated[0], stated[1] + 1,
					slots),
				nulls[0], -1, -1, nulls[1], slots);
		}
		int[] family = site.stride() == 2 ? familyExtent(program, site, tableStarts) : null;
		if (family != null) {
			List<Address> targets =
				walkTargets(program, site, tableStarts, sites, nulls, family[0], family[1] + 1, slots);
			return new Walk(targets, nulls[0], family[0], family[1], nulls[1], slots);
		}
		List<Address> targets =
			walkTargets(program, site, tableStarts, sites, nulls, -1, -1, slots);
		return new Walk(targets, nulls[0], -1, -1, nulls[1], slots);
	}

	/** A table walk's result: the targets, and how many leading {@code $0000} slots were skipped
	 *  (grm-gipk.34.2), which belong to the table's extent but contribute no target. */
	record Walk(List<Address> targets, int leadingNulls, int familyLo, int familyHi, int holes,
			List<Integer> slots) {
		Walk(List<Address> targets, int leadingNulls) {
			this(targets, leadingNulls, -1, -1, 0, List.of());
		}
	
		/** Whether the extent is the same-index family's (grm-gipk.41.2), not the stop-rule walk's. */
		boolean family() {
			return familyLo >= 0;
		}
	}
	
	/** {@code forcedFirst}/{@code forcedEnd} (both -1 for none) fix the slot range to one the
	 *  family model or an index guard states; the stop rules still apply inside it. With none, the
	 *  range is an ESTIMATE: planar, the pair equation ({@link #pairEstimate}) trimmed at both ends;
	 *  interleaved, the whole {@link #MAX_ENTRIES} cut by the first stop rule. A record table
	 *  (grm-gipk.34.6) walks its pointer columns jointly: a slot is taken only if every column's
	 *  entry passes the stop rules. Whatever range results is finally cut by
	 *  {@link #cutByFlow}. */
	private static List<Address> walkTargets(Program program, Site site,
			Set<Address> tableStarts, List<Site> sites, int[] leadingNulls, int forcedFirst,
			int forcedEnd) {
		return walkTargets(program, site, tableStarts, sites, leadingNulls, forcedFirst, forcedEnd,
			null);
	}

	/** As above; {@code slotsOut}, when not null, receives the accepted slots (one per target,
	 *  after the flow cut), the extent a bank-table record is read over (grm-x2mu). */
	private static List<Address> walkTargets(Program program, Site site,
			Set<Address> tableStarts, List<Site> sites, int[] leadingNulls, int forcedFirst,
			int forcedEnd, List<Integer> slotsOut) {
		Memory memory = program.getMemory();
		Listing listing = program.getListing();
		AddressSpace targetSpace = site.stub().getMinAddress().getAddressSpace();
		List<Address> targets = new ArrayList<>();
		// The table must sit in the block the CALLER runs from: those bytes are mapped while the
		// caller executes, so the table read is the one the hardware sees. A table in another
		// banked window belongs to whichever bank is live there -- dbz_datach cc16 reads $8001,Y
		// right after its own far-call switch, i.e. a per-bank header -- and is declined.
		// The exception is a table inSwitchedBank placed: the bank state proves that bank is live.
		BankContext bankContext = BankContext.forProgram(program);
		boolean switched = bankContext != null && placedInSwitchedBank(site);
		MemoryBlock home =
			memory.getBlock(switched ? site.table() : site.call().getMinAddress());
		if (home == null || !home.equals(memory.getBlock(site.table()))) {
			return targets;
		}
		boolean planar = site.planar();
		if (planar && !home.equals(memory.getBlock(site.hiTable()))) {
			return targets;
		}
		// The same rule when the caller switches its OWN window before the load (grm-00ma):
		// deadly_towers' BNROM trampoline (fc2a: LDX $fc5d / STX $fc5d / ASL A / TAX / LDA $8035,X
		// ...) runs on in the switched-in bank's copy, which reads its own table, so the home
		// copy's load never executes after a switch to another bank. When the bank state at the
		// load maps other memory there, the site is declined; JumpTableBoundAnalyzer's cross-bank
		// path (grm-pwuh, grm-q4ga) is the one that reads the switched-in copy.
		if (!switched && bankContext != null && site.loLoad() != null &&
			bankContext.resolve(site.loLoad(), site.table()) != null) {
			return targets;
		}
		BankState atCall = switched ? bankContext.withUnwrittenFields(
			bankContext.stateBefore(site.call())) : null;
		int first = 0;
		int end = MAX_ENTRIES;
		boolean stated = forcedFirst >= 0;
		if (stated) {
			first = forcedFirst;
			end = forcedEnd;
		}
		else if (planar) {
			end = pairEstimate(site);
			if (end < 0) {
				return targets; // unrelated bases: no count to derive
			}
		}
		int stride = site.stride();
		if (!stated && !planar && stride == 2 && slotZeroIsTheJump(site)) {
			first = 1;
		}
		List<Address> cols = recordColumns(listing, site, sites);
		boolean record = !planar && stride > 2;
		long recBase = cols.get(0).getOffset();
		List<FamilyMember> ptrs = pointerMembers(site, cols);
		AddressSpace space = site.table().getAddressSpace();
		long tableStart = planar ? Math.min(site.table().getOffset(), site.hiTable().getOffset())
				: recBase;
		// the accepted slots, and every column's target at each (for the flow cut)
		List<Integer> slots = new ArrayList<>();
		List<List<Address>> rows = new ArrayList<>();
		// Lowest target in the table's own block above the table, so far (grm-cqwn).
		long minTarget = Long.MAX_VALUE;
		slotLoop: for (int i = first; i < end; i++) {
			Address lo;
			Address hi;
			long reach;
			try {
				if (planar) {
					lo = site.table().addNoWrap(i);
					hi = site.hiTable().addNoWrap(i);
					reach = Math.max(lo.getOffset(), hi.getOffset());
				}
				else {
					lo = site.table().addNoWrap((long) stride * i);
					hi = lo.addNoWrap(1);
					reach = record
							? cols.get(0).addNoWrap((long) stride * i + stride - 1).getOffset()
							: hi.getOffset();
				}
			}
			catch (Exception e) {
				break;
			}
			// Leading invalid entries of an unguarded planar table are skipped, not fatal: the
			// start end of every stop rule below (table trim rules apply to both ends, owner
			// ruling grm-c9d.8). Once an entry is taken, the first invalid one ends the walk.
			boolean skipLeading = planar && !stated && targets.isEmpty();
			if (i > first && slotHitsBase(ptrs, i, space, tableStarts)) {
				break; // the next table begins here
			}
			if (reach >= minTarget) {
				break; // the table ran into one of its own handlers, disassembled or not
			}
			if (listing.getInstructionContaining(lo) != null ||
				listing.getInstructionContaining(hi) != null ||
				(record && extentHitsCode(listing, space, recBase + (long) stride * i,
					recBase + (long) stride * (i + 1)))) {
				if (skipLeading) {
					continue;
				}
				break; // the table ran into code
			}
			int value;
			boolean rawNull;
			try {
				int hiByte = memory.getByte(hi) & 0xff;
				if (site.holes() && hiByte == 0) {
					leadingNulls[1]++; // a hole the code tests for (grm-gipk.42.1): skipped, not a stop
					continue;
				}
				int loByte = memory.getByte(lo) & 0xff;
				rawNull = (loByte | hiByte) == 0;
				value = loByte | (hiByte | site.orMask()) << 8;
			}
			catch (MemoryAccessException e) {
				break;
			}
			if (site.orMask() != 0 && rawNull) {
				break; // a null word is not a flagged handler: the mask must not turn it into one
			}
			if (value == 0 && !planar && stride == 2 && targets.isEmpty() &&
				leadingNulls[0] < MAX_LEADING_NULLS) {
				leadingNulls[0]++; // a null slot ahead of the first handler (grm-gipk.34.2)
				continue;
			}
			Address target = targetSpace.getAddress(value);
			if (switched) {
				// the state that placed the table places its targets; unknown keeps the base address,
				// which the banked-window rule below declines
				Address there = bankContext.resolveUnder(atCall, target);
				target = there == null ? target : there;
			}
			MemoryBlock block = memory.getBlock(target);
			if (block == null || !block.isInitialized() || block.isVolatile()) {
				if (skipLeading) {
					continue;
				}
				break; // RAM, I/O or unmapped: not a handler
			}
			if (!block.equals(home) && !(switched && block.isOverlay()) && isBanked(program, block)) {
				// Which bank is not established by the walk itself; a switch helper fed a
				// per-entry bank byte can establish it (grm-gipk.36), else the entry is declined.
				Address placed = switched ? bankContext.resolveUnder(atCall, target)
						: resolveSwitchedTarget(program, site, planar, first, i, target);
				MemoryBlock placedBlock = placed == null ? null : memory.getBlock(placed);
				if (placedBlock == null || !placedBlock.isInitialized() ||
					placedBlock.isVolatile()) {
					if (skipLeading) {
						continue;
					}
					break; // a handler in another banked window: which bank is not established
				}
				target = placed;
				block = placedBlock;
			}
			Instruction at = listing.getInstructionContaining(target);
			if (at != null && !at.getMinAddress().equals(target)) {
				if (skipLeading) {
					continue;
				}
				break; // mid-instruction
			}
			if (planar && !InlineJumpTableDispatch.decodesAsCode(program, target, true)) {
				// The extent is only an estimate, so each entry must also read as a handler
				// (megaman2 92d5's 128th slot is $ff filler).
				if (skipLeading || (!stated && fillsUnusedSlots(program, site, i, end, target))) {
					continue;
				}
				break;
			}
			List<Address> row = new ArrayList<>();
			row.add(target);
			for (Address col : cols) {
				if (col.equals(site.table())) {
					continue;
				}
				Address other = columnTarget(program, home, targetSpace, col, (long) stride * i);
				if (other == null) {
					break slotLoop; // another column's entry is bad: the record ends here
				}
				row.add(other);
			}
			for (Address t : row) {
				if (home.contains(t) && t.getOffset() > tableStart) {
					minTarget = Math.min(minTarget, t.getOffset());
				}
			}
			targets.add(target);
			slots.add(i);
			rows.add(row);
		}
		cutByFlow(program, home, site, recBase, targets, slots, rows);
		if (slotsOut != null) {
			slotsOut.addAll(slots);
		}
		return targets;
	}

	/**
	 * Whether the table's slot 0 is the operand of the dispatching jump (bead grm-n646): the index
	 * starts at 1, so the base is two bytes before the first word, which follows the jump. Romance
	 * of the Three Kingdoms II: {@code $EF32 JMP ($0000)} dispatches through {@code LDA $EF33,X}.
	 */
	private static boolean slotZeroIsTheJump(Site site) {
		Address jump = site.stub().getMinAddress();
		return site.table().equals(jump.next()) && site.stub().getLength() == 3;
	}

	/**
	 * Whether {@code trap}, which does not read as a handler, is what a planar table holds in its
	 * unused slots rather than the sign of its end (bead grm-n646): another slot of the estimated
	 * range {@code 0..end-1} holds it too, handlers in the table's own block follow, and nothing
	 * else comes before the last of them. What comes after it is the tail, which the walk trims.
	 * Romance of the Three Kingdoms II's bytecode interpreter ({@code $E52A}) has 256 opcodes:
	 * {@code $EC52}, two {@code BRK}s, is in each unused one, and {@code $EC53} in the last.
	 */
	private static boolean fillsUnusedSlots(Program program, Site site, int slot, int end,
			Address trap) {
		Memory memory = program.getMemory();
		MemoryBlock home = memory.getBlock(site.table());
		int traps = 0;
		boolean handler = false;
		boolean tail = false;
		for (int i = 0; i < end; i++) {
			Address target;
			try {
				int lo = memory.getByte(site.table().addNoWrap(i)) & 0xff;
				int hi = memory.getByte(site.hiTable().addNoWrap(i)) & 0xff;
				target = trap.getAddressSpace().getAddress(lo | (hi | site.orMask()) << 8);
			}
			catch (Exception e) {
				return false;
			}
			if (target.equals(trap)) {
				traps++;
			}
			else if (i > slot) { // the walk has judged the slots before
				if (!home.contains(target) ||
					!InlineJumpTableDispatch.decodesAsCode(program, target, true)) {
					tail = true;
				}
				else if (tail) {
					return false;
				}
				else {
					handler = true;
				}
			}
		}
		return traps > 1 && handler;
	}

	/** Column {@code col}'s target at byte offset {@code delta} from its base, or null when that
	 *  entry could not be a handler: unreadable, not in initialized non-volatile memory, in a
	 *  banked window other than the caller's, or mid-instruction (the same stop rules as the
	 *  primary column's, without a bank table). */
	private static Address columnTarget(Program program, MemoryBlock home,
			AddressSpace targetSpace, Address col, long delta) {
		try {
			Address lo = col.addNoWrap(delta);
			Memory memory = program.getMemory();
			int value = (memory.getByte(lo) & 0xff) | (memory.getByte(lo.addNoWrap(1)) & 0xff) << 8;
			Address target = targetSpace.getAddress(value);
			MemoryBlock block = memory.getBlock(target);
			if (block == null || !block.isInitialized() || block.isVolatile() ||
				(!block.equals(home) && isBanked(program, block))) {
				return null;
			}
			Instruction at = program.getListing().getInstructionContaining(target);
			return at != null && !at.getMinAddress().equals(target) ? null : target;
		}
		catch (Exception e) {
			return null;
		}
	}

	/** Most instructions {@link #flowFootprint} decodes. */
	static final int FOLLOW_BUDGET = 2048;

	/**
	 * Cuts the walked slots at the first one whose bytes lie under code the accepted targets run
	 * (owner ruling grm-gipk.34.6): a table cannot overlap the code its own handlers execute, which
	 * generalizes the rule that it cannot overlap the lowest target above it. rcproam {@code bf99}:
	 * record 13's handler {@code c031} branches to {@code c017}, where the 21-record table ends. The
	 * flow is followed without committing anything ({@link #flowFootprint}); cutting removes
	 * targets, which shrinks the footprint, so it repeats until stable. It only ever SHORTENS:
	 * no slot is added and none before the cut is skipped.
	 */
	private static void cutByFlow(Program program, MemoryBlock home, Site site, long recBase,
			List<Address> targets, List<Integer> slots, List<List<Address>> rows) {
		int keep = targets.size();
		while (keep > 0) {
			List<Address> roots = new ArrayList<>();
			for (List<Address> row : rows.subList(0, keep)) {
				roots.addAll(row);
			}
			Set<Long> footprint = flowFootprint(program, home, roots);
			int cut = -1;
			for (int k = 0; k < keep && cut < 0; k++) {
				int i = slots.get(k);
				if (site.planar()) {
					if (footprint.contains(site.table().getOffset() + i) ||
						footprint.contains(site.hiTable().getOffset() + i)) {
						cut = k;
					}
				}
				else {
					for (int b = 0; b < site.stride(); b++) {
						if (footprint.contains(recBase + (long) site.stride() * i + b)) {
							cut = k;
							break;
						}
					}
				}
			}
			if (cut < 0) {
				break;
			}
			keep = cut;
		}
		targets.subList(keep, targets.size()).clear();
		slots.subList(keep, slots.size()).clear();
		rows.subList(keep, rows.size()).clear();
	}

	/**
	 * The addresses of the instructions control flow reaches from {@code roots} inside
	 * {@code home}, decoded from existing instructions or, where there are none, by a
	 * {@link PseudoDisassembler}: fall-through, both arms of a branch, {@code JMP abs}. A call's
	 * target is not followed (its fall-through is), and {@code RTS}/{@code RTI}/{@code BRK}/{@code
	 * JMP (ind)}, an undecodable opcode or {@link #FOLLOW_BUDGET} instructions end a path. A
	 * shortfall only under-cuts a table, which the shorten-only rules allow.
	 */
	private static Set<Long> flowFootprint(Program program, MemoryBlock home,
			List<Address> roots) {
		Listing listing = program.getListing();
		PseudoDisassembler dis = new PseudoDisassembler(program);
		Set<Long> bytes = new java.util.HashSet<>();
		Set<Address> seen = new java.util.HashSet<>();
		java.util.ArrayDeque<Address> work = new java.util.ArrayDeque<>(roots);
		int budget = FOLLOW_BUDGET;
		while (!work.isEmpty() && budget > 0) {
			Address at = work.poll();
			if (!home.contains(at) || !seen.add(at)) {
				continue;
			}
			Instruction instr = listing.getInstructionAt(at);
			if (instr == null) {
				if (listing.getInstructionContaining(at) != null) {
					continue;
				}
				try {
					instr = dis.disassemble(at);
				}
				catch (Exception e) {
					continue; // undefined opcode, or bytes run out mid-instruction
				}
			}
			if (instr == null) {
				continue;
			}
			budget--;
			for (int b = 0; b < instr.getLength(); b++) {
				bytes.add(at.getOffset() + b);
			}
			FlowType flow = instr.getFlowType();
			if (flow.isTerminal() || flow.isComputed()) {
				continue;
			}
			if (flow.isJump()) {
				for (Address f : instr.getFlows()) {
					work.add(f);
				}
			}
			if (flow.hasFallthrough() && instr.getFallThrough() != null) {
				work.add(instr.getFallThrough());
			}
		}
		return bytes;
	}

	/** Smallest first slot the family search tries (an index base of 0..{@value}). */
	static final int MAX_FAMILY_LO = 6;

	/** Most fall-through predecessors of the quad the family collection scans. */
	static final int FAMILY_BACK_LIMIT = 24;

	/** An index value as tracked backwards from the quad: {@code tok * scale + off}. */
	private record IdxVal(int tok, int scale, int off) {}

	/** One table read with the quad's index: bytes at {@code base + stride * i}, {@code width}
	 *  consecutive bytes per entry. */
	private static final class FamilyMember {
		long base;
		final int stride;
		int width = 1;
		boolean ptr;

		/** The offset of slot {@code k}'s first byte. */
		long start(int k) {
			return base + (long) stride * k;
		}

		FamilyMember(long base, int stride, boolean ptr) {
			this.base = base;
			this.stride = stride;
			this.ptr = ptr;
		}
	}

	private static final int[] FAMILY_X_READS = { 0xbd, 0xbc, 0x7d, 0xfd, 0xdd, 0x3d, 0x1d, 0x5d };
	private static final int[] FAMILY_Y_READS = { 0xb9, 0xbe, 0x79, 0xf9, 0xd9, 0x39, 0x19, 0x59 };
	/** ALU opcodes (other than the handled {@code ADC #}/{@code SBC #}) that replace A. */
	private static final int[] A_ALU = { 0x29, 0x25, 0x35, 0x2d, 0x3d, 0x39, 0x21, 0x31, 0x09, 0x05,
		0x15, 0x0d, 0x1d, 0x19, 0x01, 0x11, 0x49, 0x45, 0x55, 0x4d, 0x5d, 0x59, 0x41, 0x51, 0x65,
		0x75, 0x6d, 0x7d, 0x79, 0x61, 0x71, 0xe5, 0xf5, 0xed, 0xfd, 0xf9, 0xe1, 0xf1 };
	private static final int[] LOADS_A = { 0xa9, 0xb5, 0xbd, 0xb9, 0xa1, 0xb1 };
	private static final int[] LOADS_X = { 0xa2, 0xb6, 0xbe };
	private static final int[] LOADS_Y = { 0xa0, 0xb4, 0xbc };
	/** Stores and read-modify-writes of one fixed cell (zero page / absolute). */
	private static final int[] CELL_WRITES = { 0x85, 0x8d, 0x86, 0x8e, 0x84, 0x8c, 0x06, 0x0e, 0x46,
		0x4e, 0x26, 0x2e, 0x66, 0x6e, 0xe6, 0xee, 0xc6, 0xce };
	/** Stores and read-modify-writes whose cell is indexed or indirect: any cell may change. */
	private static final int[] ANY_WRITES = { 0x95, 0x9d, 0x99, 0x81, 0x91, 0x96, 0x94, 0x16, 0x1e,
		0x56, 0x5e, 0x36, 0x3e, 0x76, 0x7e, 0xf6, 0xfe, 0xd6, 0xde };
	/** Opcodes that change no register (compares, branches, flag ops, NOP, TXS). */
	private static final int[] NO_REG_CHANGE = { 0xc9, 0xc5, 0xd5, 0xcd, 0xdd, 0xd9, 0xc1, 0xd1,
		0xe0, 0xe4, 0xec, 0xc0, 0xc4, 0xcc, 0x24, 0x2c, 0x10, 0x30, 0x50, 0x70, 0x90, 0xb0, 0xd0,
		0xf0, 0xd8, 0xf8, 0x58, 0x78, 0xb8, 0xea, 0x9a };

	/**
	 * The slot range {@code [lo, hi]} the same-index family pins for {@code site}'s interleaved
	 * table, as {@code {lo, hi}}, or null when the evidence does not suffice (see the class
	 * javadoc, "The same-index family"). Never returns a range the ordinary walk would reject a
	 * slot of.
	 */
	static int[] familyExtent(Program program, Site site, Set<Address> tableStarts) {
		boolean planar = site.planar();
		Listing listing = program.getListing();
		Memory memory = program.getMemory();
		MemoryBlock home = memory.getBlock(site.call().getMinAddress());
		if (home == null || site.quadFirst() == null ||
			!home.equals(memory.getBlock(site.table()))) {
			return null;
		}
		List<FamilyMember> members = collectFamily(listing, site, home);
		if (members == null || members.size() < 2) {
			return null;
		}
		AddressSpace space = site.table().getAddressSpace();
		long homeStart = home.getStart().getOffset();
		long homeEnd = home.getEnd().getOffset();
		// the value each pointer slot holds, -1 where unreadable
		int limit = planar ? MAX_PLANAR_DISTANCE : MAX_ENTRIES;
		int[] slotValue = new int[limit];
		for (int k = 0; k < limit; k++) {
			slotValue[k] = -1;
			try {
				Address lo = site.table().addNoWrap(planar ? k : 2L * k);
				Address hi = planar ? site.hiTable().addNoWrap(k) : lo.addNoWrap(1);
				int hiByte = memory.getByte(hi) & 0xff;
				slotValue[k] = site.holes() && hiByte == 0 ? 0
						: (memory.getByte(lo) & 0xff) | (hiByte | site.orMask()) << 8;
			}
			catch (Exception e) {
				break;
			}
		}
		int[] found = null;
		for (int lo = 0; lo <= MAX_FAMILY_LO; lo++) {
			for (int hi = lo + 1; hi < limit; hi++) {
				long h = hi + 1;
				// extents only grow with hi, so the first disjointness failure ends this lo
				if (!familyDisjoint(listing, members, space, tableStarts, homeStart, homeEnd, lo, h)) {
					break;
				}
				if (familyEquations(listing, members, space, slotValue, lo, hi) < 2) {
					continue;
				}
				// the ordinary walk must accept every slot of the range
				int[] nulls = new int[2];
				List<Address> targets =
					walkTargets(program, site, tableStarts, List.of(site), nulls, lo, hi + 1);
				if (targets.size() < 2 || targets.size() + nulls[0] + nulls[1] != hi - lo + 1) {
					continue;
				}
				if (found != null) {
					return null; // ambiguous: more than one range survives
				}
				found = new int[] { lo, hi };
			}
		}
		return found;
	}

	/** Whether no member's extent for slots {@code lo .. h-1} overlaps another's or an instruction,
	 *  all lie inside {@code home}, and no pointer member runs over another site's table base (tables
	 *  laid end to end, grm-2m07: a base is a boundary, and a tiling point). */
	private static boolean familyDisjoint(Listing listing, List<FamilyMember> members,
			AddressSpace space, Set<Address> tableStarts, long homeStart, long homeEnd, int lo,
			long h) {
		for (int i = 0; i < members.size(); i++) {
			FamilyMember a = members.get(i);
			long s = a.start(lo);
			long e = a.start((int) h); // exclusive
			if (s < homeStart || e - 1 > homeEnd || extentHitsCode(listing, space, s, e)) {
				return false;
			}
			for (int j = i + 1; j < members.size(); j++) {
				if (overlaps(a, members.get(j), lo, h)) {
					return false;
				}
			}
			if (a.ptr) {
				for (int k = lo + 1; k < h; k++) {
					if (slotHitsBase(List.of(a), k, space, tableStarts)) {
						return false;
					}
				}
			}
		}
		return true;
	}

	/** Whether members {@code a} and {@code b} overlap over slots {@code lo .. h-1}. */
	private static boolean overlaps(FamilyMember a, FamilyMember b, int lo, long h) {
		return a.start(lo) < b.start((int) h) && b.start(lo) < a.start((int) h);
	}

	/** Whether an instruction lies in {@code [s, e)}. */
	private static boolean extentHitsCode(Listing listing, AddressSpace space, long s, long e) {
		Address sa = space.getAddress(s);
		if (listing.getInstructionContaining(sa) != null) {
			return true;
		}
		Instruction after = listing.getInstructionAfter(sa);
		return after != null && after.getMinAddress().getOffset() < e;
	}

	/** Whether slot {@code k} of any member in {@code ptrs} covers a table base in {@code starts}. */
	private static boolean slotHitsBase(List<FamilyMember> ptrs, int k, AddressSpace space,
			Set<Address> starts) {
		for (FamilyMember m : ptrs) {
			for (int b = 0; b < m.width; b++) {
				long o = m.start(k) + b;
				if (o >= 0 && o <= 0xffff && starts.contains(space.getAddress(o))) {
					return true;
				}
			}
		}
		return false;
	}

	/** The site's pointer table(s) as members: one stride-2 width-2 table, or, for a planar site,
	 *  its low-byte and high-byte tables (two stride-1 members). */
	private static List<FamilyMember> pointerMembers(Site site) {
		if (site.planar()) {
			return List.of(new FamilyMember(site.table().getOffset(), 1, true),
				new FamilyMember(site.hiTable().getOffset(), 1, true));
		}
		FamilyMember m = new FamilyMember(site.table().getOffset(), site.stride(), true);
		m.width = 2;
		return List.of(m);
	}

	/** As above, for a record table (grm-gipk.34.6): one width-2 member per pointer column. */
	private static List<FamilyMember> pointerMembers(Site site, List<Address> cols) {
		if (site.planar() || cols.size() == 1) {
			return pointerMembers(site);
		}
		List<FamilyMember> out = new ArrayList<>();
		for (Address c : cols) {
			FamilyMember m = new FamilyMember(c.getOffset(), site.stride(), true);
			m.width = 2;
			out.add(m);
		}
		return out;
	}

	/**
	 * A planar table's extent when the family cannot pin one: the member>member tiling equation
	 * with the first slot 0 (the two tables cannot overlap, so the base distance is the count), or
	 * -1 when the bases are further apart than {@link #MAX_PLANAR_DISTANCE} (grm-gipk.33). Only an
	 * estimate; the walk trims it at both ends.
	 */
	private static int pairEstimate(Site site) {
		long distance = Math.abs(site.hiTable().getOffset() - site.table().getOffset());
		return distance > MAX_PLANAR_DISTANCE ? -1 : (int) distance;
	}

	/** The number of independent tiling equations the range {@code lo..hi} satisfies: a member's
	 *  end equals another member's start, or equals a decoded instruction's start or one of the
	 *  range's own pointer targets (counted once per member, the two coincide on that address). */
	private static int familyEquations(Listing listing, List<FamilyMember> members,
			AddressSpace space, int[] slotValue, int lo, int hi) {
		long h = hi + 1;
		Set<Integer> own = new java.util.HashSet<>();
		for (int k = lo; k <= hi; k++) {
			if (slotValue[k] > 0) {
				own.add(slotValue[k]);
			}
		}
		int eqs = 0;
		for (int a = 0; a < members.size(); a++) {
			FamilyMember ma = members.get(a);
			long ea = ma.base + (long) ma.stride * h;
			for (int b = 0; b < members.size(); b++) {
				FamilyMember mb = members.get(b);
				if (a != b && ea == mb.base + (long) mb.stride * lo) {
					eqs++;
				}
			}
			if (ea >= 0 && ea <= 0xffff &&
				(own.contains((int) ea) || listing.getInstructionAt(space.getAddress(ea)) != null)) {
				eqs++;
			}
		}
		return eqs;
	}

	/**
	 * The family of {@code site}'s interleaved quad: its pointer table plus every non-store
	 * {@code abs,X}/{@code abs,Y} read in the {@link #FAMILY_BACK_LIMIT} fall-through predecessors
	 * whose index carries the quad's value, raw or doubled, with the base moved by any {@code INX}-
	 * style adjustment. Registers are tracked through transfers, {@code ASL A}, {@code PHA/PLA},
	 * constant {@code ADC}/{@code SBC} and cell loads; anything unknown makes a register fresh, so
	 * it never matches. Reads in another block than the caller's are not members. Returns null
	 * unless the quad's own index is an unadjusted value, doubled for an interleaved table (stride 2) or raw for a planar one (two stride-1 members).
	 */
	private static List<FamilyMember> collectFamily(Listing listing, Site site, MemoryBlock home) {
		Instruction first = site.quadFirst();
		int quadOp = opcode(first);
		if (quadOp != 0xbd && quadOp != 0xb9) {
			return null;
		}
		List<Instruction> window = new ArrayList<>();
		Instruction cur = first;
		for (int n = 0; n < FAMILY_BACK_LIMIT; n++) {
			Instruction p = fallingInto(listing, cur);
			if (p == null) {
				break;
			}
			window.add(0, p);
			cur = p;
		}
		int[] counter = { 1 };
		IdxVal a = new IdxVal(counter[0]++, 1, 0);
		IdxVal x = new IdxVal(counter[0]++, 1, 0);
		IdxVal y = new IdxVal(counter[0]++, 1, 0);
		java.util.ArrayDeque<IdxVal> stack = new java.util.ArrayDeque<>();
		java.util.Map<Long, IdxVal> cells = new java.util.HashMap<>();
		int carry = -1;
		List<long[]> reads = new ArrayList<>(); // {operand, token, scale, offset}
		for (Instruction instr : window) {
			int op = opcode(instr);
			Long operand = operand16(instr);
			boolean xRead = in(op, FAMILY_X_READS);
			if (operand != null && (xRead || in(op, FAMILY_Y_READS))) {
				IdxVal v = xRead ? x : y;
				reads.add(new long[] { operand, v.tok(), v.scale(), v.off() });
			}
			int newCarry = -1;
			try {
				if (op == 0xaa) {
					x = a;
				}
				else if (op == 0xa8) {
					y = a;
				}
				else if (op == 0x8a) {
					a = x;
				}
				else if (op == 0x98) {
					a = y;
				}
				else if (op == 0xba) {
					x = new IdxVal(counter[0]++, 1, 0);
				}
				else if (op == 0x0a) {
					a = new IdxVal(a.tok(), a.scale() * 2, a.off() * 2);
				}
				else if (op == 0x4a || op == 0x2a || op == 0x6a || in(op, A_ALU)) {
					a = new IdxVal(counter[0]++, 1, 0);
				}
				else if (op == 0xe8 || op == 0xca) {
					x = new IdxVal(x.tok(), x.scale(), x.off() + (op == 0xe8 ? 1 : -1));
				}
				else if (op == 0xc8 || op == 0x88) {
					y = new IdxVal(y.tok(), y.scale(), y.off() + (op == 0xc8 ? 1 : -1));
				}
				else if (op == 0x18 || op == 0x38) {
					newCarry = op == 0x18 ? 0 : 1;
				}
				else if (op == 0x69 || op == 0xe9) {
					int imm = instr.getByte(1) & 0xff;
					if ((op == 0x69 && carry == 0) || (op == 0xe9 && carry == 1)) {
						a = new IdxVal(a.tok(), a.scale(), a.off() + (op == 0x69 ? imm : -imm));
					}
					else {
						a = new IdxVal(counter[0]++, 1, 0);
					}
				}
				else if (op == 0xa5 || op == 0xad || op == 0xa6 || op == 0xae || op == 0xa4 ||
					op == 0xac) {
					long cell = op == 0xa5 || op == 0xa6 || op == 0xa4 ? instr.getByte(1) & 0xff
							: operand16(instr);
					IdxVal v = cells.computeIfAbsent(cell, k -> new IdxVal(counter[0]++, 1, 0));
					if (op == 0xa5 || op == 0xad) {
						a = v;
					}
					else if (op == 0xa6 || op == 0xae) {
						x = v;
					}
					else {
						y = v;
					}
				}
				else if (in(op, LOADS_A)) {
					a = new IdxVal(counter[0]++, 1, 0);
				}
				else if (in(op, LOADS_X)) {
					x = new IdxVal(counter[0]++, 1, 0);
				}
				else if (in(op, LOADS_Y)) {
					y = new IdxVal(counter[0]++, 1, 0);
				}
				else if (op == 0x48) {
					stack.push(a);
				}
				else if (op == 0x68) {
					a = stack.isEmpty() ? new IdxVal(counter[0]++, 1, 0) : stack.pop();
				}
				else if (op == 0x08) {
					stack.push(new IdxVal(counter[0]++, 1, 0));
				}
				else if (op == 0x28) {
					if (!stack.isEmpty()) {
						stack.pop();
					}
				}
				else if (op == 0x20) {
					a = new IdxVal(counter[0]++, 1, 0);
					x = new IdxVal(counter[0]++, 1, 0);
					y = new IdxVal(counter[0]++, 1, 0);
					cells.clear();
				}
				else if (in(op, CELL_WRITES)) {
					Long cell = in(op, STORE_ZP) ? (Long) (long) (instr.getByte(1) & 0xff)
							: operand16(instr);
					if (cell == null) {
						cells.clear();
					}
					else {
						cells.remove(cell);
					}
				}
				else if (in(op, ANY_WRITES)) {
					cells.clear();
				}
				else if (!in(op, NO_REG_CHANGE)) {
					a = new IdxVal(counter[0]++, 1, 0);
					x = new IdxVal(counter[0]++, 1, 0);
					y = new IdxVal(counter[0]++, 1, 0);
					cells.clear();
					stack.clear();
				}
			}
			catch (MemoryAccessException e) {
				return null;
			}
			carry = newCarry;
		}
		IdxVal idx = quadOp == 0xbd ? x : y;
		if (idx.scale() != (site.planar() ? 1 : 2) || idx.off() != 0) {
			return null;
		}
		AddressSpace space = first.getMinAddress().getAddressSpace();
		List<FamilyMember> ptrs = pointerMembers(site);
		List<FamilyMember> raw = new ArrayList<>(ptrs);
		for (long[] r : reads) {
			if (r[1] != idx.tok() || (r[2] != 1 && r[2] != 2)) {
				continue;
			}
			long base = r[0] + r[3];
			if (base < 0 || base > 0xffff ||
				!home.equals(first.getProgram().getMemory().getBlock(space.getAddress(base)))) {
				continue; // not a table of the caller's block
			}
			raw.add(new FamilyMember(base, (int) r[2], false));
		}
		raw.sort((p, q) -> p.stride != q.stride ? Integer.compare(p.stride, q.stride)
				: Long.compare(p.base, q.base));
		List<FamilyMember> members = new ArrayList<>();
		for (FamilyMember m : raw) {
			FamilyMember last = members.isEmpty() ? null : members.get(members.size() - 1);
			if (last != null && last.stride == m.stride && m.base - last.base < m.stride) {
				last.width = (int) Math.max(last.width, m.base - last.base + m.width);
				last.ptr |= m.ptr;
				continue;
			}
			members.add(m);
		}
		for (FamilyMember m : members) {
			if (m.ptr && ptrs.stream().noneMatch(p -> p.base == m.base)) {
				return null; // a field read below the table base: the extent is not modelled
			}
		}
		return members;
	}

	/**
	 * The overlay address {@code target} reaches for entry {@code i}, when the site calls a switch
	 * helper fed by a per-entry bank byte ({@link #bankTableOf}), or null (grm-gipk.36). The bank
	 * table is a stride-1 family member read at {@code bankTable + slot}; its extent over the walked
	 * slots {@code first .. i} must lie in the caller's block, be disjoint from the pointer table
	 * (so it is not one of their bytes) and hold no code. {@link BankContext}
	 * evaluates what the helper switches in for that byte ({@link BankContext#switchedByEntry}) and
	 * where {@code target} then lands. The result is only ever a REFERENCE target, never a flow
	 * override (the decompiler cannot follow a branch into another address space).
	 */
	private static Address resolveSwitchedTarget(Program program, Site site, boolean planar,
			int first, int i, Address target) {
		BankContext ctx = BankContext.forProgram(program);
		if (ctx == null) {
			return null;
		}
		if (planar || site.switchEntry() == null || site.bankTable() == null) {
			// No per-entry bank: only a bank the local walk PROVES live at the dispatch applies
			// to every entry alike.
			return ctx.resolveUnder(ctx.stateBefore(site.call()), target);
		}
		Memory memory = program.getMemory();
		MemoryBlock home = memory.getBlock(site.call().getMinAddress());
		FamilyMember bank = new FamilyMember(site.bankTable().getOffset(), 1, false);
		long s = bank.start(first);
		long e = bank.start(i + 1);
		if (home == null || s < 0 || e - 1 > 0xffff || overlaps(bank, pointerMembers(site).get(0), first, i + 1L)) {
			return null;
		}
		AddressSpace space = site.table().getAddressSpace();
		try {
			Address bankAddr = site.bankTable().addNoWrap(i);
			if (!home.equals(memory.getBlock(space.getAddress(s))) ||
				!home.equals(memory.getBlock(bankAddr)) ||
				extentHitsCode(program.getListing(), space, s, e)) {
				return null;
			}
			int bank0 = memory.getByte(bankAddr) & 0xff;
			BankContext.EntrySwitch sw = ctx.switchedByEntry(site.switchEntry(),
				PartialByte.unknown(), PartialByte.fullyKnown(bank0), PartialByte.unknown());
			return sw == null ? null : ctx.resolveUnder(sw.state(), target);
		}
		catch (MemoryAccessException | ghidra.program.model.address.AddressOverflowException e2) {
			return null;
		}
	}

	/** Whether a {@code switch} label sits on {@code instr}: what a {@link
	 *  ghidra.program.model.pcode.JumpTable} override (and stock switch labelling) leaves there. */
	private static boolean isDeclaredSwitch(Instruction instr) {
		for (Symbol sym : instr.getProgram().getSymbolTable().getSymbols(instr.getMinAddress())) {
			if ("switch".equals(sym.getName())) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Whether {@code call}'s only computed references are {@link JumpTableBoundAnalyzer}'s
	 * reference pins and no function contains it (grm-gipk.28): the jump was bounded by
	 * references alone because no function owned it, so there is no switch for a decompile to
	 * recover and no override to await, and its pinned targets are COMPUTED_JUMP references that
	 * create no function. deadly_towers B1 {@code e738}: once grm-gipk.26's retraction kept the
	 * B1 cases and reached the dispatcher earlier, the bound pinned {@code e767} before this
	 * analyzer saw the site, and {@code e767} (with the {@code e775} switch inside it) was never
	 * made a function. Such a site is still ours to resolve as a call.
	 */
	static boolean isOrphanPin(Instruction call) {
		Program program = call.getProgram();
		if (program.getFunctionManager().getFunctionContaining(call.getMinAddress()) != null ||
			!JumpTableBoundAnalyzer.boundWithoutOverride(program, call.getMinAddress())) {
			return false;
		}
		for (Reference ref : call.getReferencesFrom()) {
			if (ref.getReferenceType().isComputed() &&
				!RefType.COMPUTED_JUMP.equals(ref.getReferenceType())) {
				return false;
			}
		}
		return true;
	}

	private static boolean hasComputedReference(Instruction instr) {
		for (Reference ref : instr.getReferencesFrom()) {
			if (ref.getReferenceType().isComputed()) {
				return true;
			}
		}
		return false;
	}

	private static Instruction fallingInto(Listing listing, Instruction instr) {
		if (instr == null) {
			return null;
		}
		return FlowEdges.fallThroughPredecessor(listing, instr);
	}

	private static int opcode(Instruction instr) {
		if (instr == null) {
			return -1;
		}
		try {
			return instr.getByte(0) & 0xff;
		}
		catch (MemoryAccessException e) {
			return -1;
		}
	}

	/** The 16-bit operand of a 3-byte instruction, or null. */
	private static Long operand16(Instruction instr) {
		if (instr.getLength() != 3) {
			return null;
		}
		try {
			return (long) ((instr.getByte(1) & 0xff) | (instr.getByte(2) & 0xff) << 8);
		}
		catch (MemoryAccessException e) {
			return null;
		}
	}

	/** The cell a non-indexed {@code STA zp} / {@code STA abs} writes, or null. */
	private static Long storeCell(Instruction instr) {
		int op = opcode(instr);
		try {
			if (op == 0x85) {
				return (long) (instr.getByte(1) & 0xff);
			}
			if (op == 0x8d) {
				return operand16(instr);
			}
		}
		catch (MemoryAccessException e) {
			return null;
		}
		return null;
	}

	/** Adds the COMPUTED_CALL reference (unless present), disassembles and schedules a function
	 *  at {@code target}, as {@link IndirectJumpConstantPointerAnalyzer} does. Returns whether a
	 *  new reference was added. */
	private boolean applyTarget(Program program, Listing listing, Instruction stub,
			Address target, boolean upgradeJumpPins) {
		for (Reference ref : stub.getReferencesFrom()) {
			if (ref.getToAddress().equals(target) && ref.getReferenceType().isComputed()) {
				if (upgradeJumpPins && RefType.COMPUTED_JUMP.equals(ref.getReferenceType())) {
					break; // a reference pin never made a function; retype it to a call below
				}
				return false;
			}
		}
		stub.addMnemonicReference(target, RefType.COMPUTED_CALL, SourceType.ANALYSIS);
		if (listing.getInstructionAt(target) == null) {
			ProgramContext programContext = program.getProgramContext();
			Register base = programContext.getBaseContextRegister();
			if (base != null) {
				RegisterValue v = programContext.getFlowValue(
					programContext.getRegisterValue(base, stub.getMinAddress()));
				if (v != null && v.hasAnyValue() &&
					programContext.getNonDefaultValue(base, target) == null) {
					try {
						programContext.setRegisterValue(target, target, v);
					}
					catch (ContextChangeException e) {
						// another thread raced the same target; leave its context alone
					}
				}
			}
			new DisassembleCommand(new AddressSet(target), null, true).applyTo(program);
		}
		FunctionCreator.schedule(program, target);
		return true;
	}
}
