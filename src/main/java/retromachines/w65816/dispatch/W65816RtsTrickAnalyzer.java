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

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.WeakHashMap;

import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.data.Array;
import ghidra.program.model.data.WordDataType;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

import retromachines.support.AnalyzerCommentRecord;
import retromachines.support.AnalyzerLog;
import retromachines.flow.EntryReferences;
import retromachines.dispatch.JumpTableArrays;
import retromachines.dispatch.TableScorer;
import retromachines.w65816.W65816DataBankAnalyzer;
import retromachines.w65816.W65816TrackedDbr;
import retromachines.w65816.W65816WidthEffects;
/**
 * Resolves the 65816 RTS trick (grm-gipk.11): {@code LDA table,R / [DEC A] / PHA / RTS} through a
 * word table of target-minus-one (or exact) entries; see {@link W65816RtsTrick} for the shape.
 * For every recognized, bounded {@code RTS} in the newly-added set this
 * <ol>
 * <li>lays the word table with {@link JumpTableArrays}, one DATA reference per entry to its real
 * target;</li>
 * <li>adds a {@link RefType#COMPUTED_JUMP} reference from the {@code RTS} to each target;</li>
 * <li>stamps the {@code RTS}'s E/M/X at each undecoded target and disassembles it.</li>
 * </ol>
 * No function is created: the cases share the dispatcher's stack frame. Each {@code RTS} is
 * handled once per program PER TABLE ADDRESS, and one that already has flow references is left
 * alone. Priority is that of {@link W65816JumpTableAnalyzer}.
 *
 * <p>That priority is before {@link W65816DataBankAnalyzer}, so in a normal run an abs-operand
 * table is read in the fallback bank (DBR == PBR) or a user-set DBR. {@link
 * W65816RtsTrickPostDbrAnalyzer} (grm-9nxj.45) runs the same pass again after the DBR analyzer; the
 * record of which table each {@code RTS} was tried with is shared, so a site is retried only when
 * the tracked DBR moved its table (or a table now first recognizes).
 */
public class W65816RtsTrickAnalyzer extends AbstractAnalyzer {

	private static final String NAME = "65816 RTS Trick Dispatch";
	private static final String DESCRIPTION =
		"Resolves the 65816 RTS trick (LDA table,X / [DEC A] / PHA / RTS through a word table of " +
			"target-minus-one entries): lays the table, references and decodes the targets " +
			"(grm-gipk.11).";
	private static final String COMMENT_PREFIX = "65816 RTS trick ";

	/**
	 * RTS sites already handled, per program: the tables each was tried with, or {@link #HAS_FLOW}
	 * when it had flow references of its own. Shared with {@link W65816RtsTrickPostDbrAnalyzer}.
	 */
	private static final Map<Program, Map<Address, Set<Address>>> DONE =
		Collections.synchronizedMap(new WeakHashMap<>());

	/** {@link #DONE} value for an {@code RTS} left alone because it already had flow. */
	private static final Set<Address> HAS_FLOW = Set.of();

	/** Different targets a table must have when its data bank is only the program's usual one. */
	static final int MIN_GUESSED = 4;

	public W65816RtsTrickAnalyzer() {
		this(NAME, DESCRIPTION, AnalysisPriority.BLOCK_ANALYSIS.after());
	}

	/** For {@link W65816RtsTrickPostDbrAnalyzer}: the same pass under another name and priority. */
	protected W65816RtsTrickAnalyzer(String name, String description, AnalysisPriority priority) {
		super(name, description, AnalyzerType.INSTRUCTION_ANALYZER);
		setPriority(priority);
		setDefaultEnablement(true);
		setSupportsOneTimeAnalysis();
	}

	/**
	 * The data bank to try where DBR is not known and the program bank has no table (grm-gipk.15);
	 * unknown here, because this pass runs before DBR is tracked.
	 */
	protected int usualBank(Program program) {
		return W65816TrackedDbr.UNKNOWN;
	}

	@Override
	public boolean canAnalyze(Program program) {
		return W65816WidthEffects.applies(program);
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
			throws CancelledException {
		Listing listing = program.getListing();
		Map<Address, Set<Address>> done =
			DONE.computeIfAbsent(program, p -> Collections.synchronizedMap(new LinkedHashMap<>()));
		W65816WidthEffects effects = new W65816WidthEffects(program);
		List<Instruction> sites = new ArrayList<>();
		for (Instruction in : listing.getInstructions(set, true)) {
			if ("RTS".equals(in.getMnemonicString()) && !HAS_FLOW.equals(done.get(in.getMinAddress()))) {
				sites.add(in);
			}
		}
		int usual = usualBank(program);
		int resolved = 0;
		int decoded = 0;
		for (Instruction rts : sites) {
			monitor.checkCancelled();
			Address rtsAddr = rts.getMinAddress();
			if (hasFlow(rts)) {
				done.put(rtsAddr, HAS_FLOW);
				continue;
			}
			W65816RtsTrick.Shape shape = W65816RtsTrick.recognize(program, rts);
			if (shape == null) {
				continue;   // not final: a later pass may decode the window
			}
			// grm-9nxj.45: tried before with this table -> same answer. A tracked DBR that has since
			// moved the table (W65816RtsTrickPostDbrAnalyzer) gets one more try.
			Set<Address> tried = done.computeIfAbsent(rtsAddr, a -> new HashSet<>());
			int n = tried.add(shape.table()) ? resolve(program, rts, shape, 2, effects, monitor) : -1;
			if (n < 0 && shape.bankAssumed() && usual != W65816TrackedDbr.UNKNOWN) {
				W65816RtsTrick.Shape guess = shape.inBank(usual);
				if (W65816RtsTrick.isRom(program, guess.table()) && tried.add(guess.table())) {
					n = resolve(program, rts, guess, MIN_GUESSED, effects, monitor);
				}
			}
			if (n >= 0) {
				resolved++;
				decoded += n;
			}
		}
		if (resolved > 0) {
			AnalyzerLog.info(this, "resolved " + resolved + " RTS-trick dispatch(es); decoded " +
				decoded + " new target(s)");
		}
		return true;
	}

	/**
	 * Lays the table of {@code shape} and decodes its targets, when it has at least {@code minTargets}
	 * different ones. Returns the number of targets newly decoded, or -1 when it is no table.
	 */
	private int resolve(Program program, Instruction rts, W65816RtsTrick.Shape shape, int minTargets,
			W65816WidthEffects effects, TaskMonitor monitor) throws CancelledException {
		Listing listing = program.getListing();
		Address rtsAddr = rts.getMinAddress();
		Map<Register, Integer> ctx = W65816JumpTableAnalyzer.context(program, rts);
		if (effects.emulation(rts)) {
			return -1;
		}
		int decoded = 0;
		Address table = shape.table();
		long bank = rtsAddr.getOffset() & 0xff0000L;
		int bias = shape.bias();
		List<Long> targets = new ArrayList<>();
		int n = sharedEntries(program, table, bank, bias, shape.cap(), targets);
		boolean shared = n > 0;
		if (!shared) {
			List<EntryReferences.Extent> extent =
				W65816JumpTableAnalyzer.extentOf(table, shape.cap());
			Set<Address> own = Set.of(rtsAddr);
			TableScorer.Result<Long, W65816JumpTables.End> r =
				walkTable(program, table, bank, bias, shape.cap(), ctx, own);
			targets.addAll(r.targets());
			n = r.count();
			if (r.endedBy() == W65816JumpTables.End.ENTRY_REFERENCED) {
				AnalyzerLog.info(this, "RTS " + rtsAddr + ": table " + table + " ended at " +
					"entry " + n + " by ENTRY_REFERENCED " +
					EntryReferences.find(program, table.add(2L * n), extent, own).describe());
			}
			// grm-gipk.16.6, check mode: would the bytes read better with the value bias one
			// either side of the code-derived one (RTS +1, minus each DEC A)? Logged only.
			List<TableScorer.Candidate<Integer>> biases = List.of(
				new TableScorer.Candidate<>(bias, 1.0),
				new TableScorer.Candidate<>(bias - 1, W65816JumpTableAnalyzer.ALT_PRIOR),
				new TableScorer.Candidate<>(bias + 1, W65816JumpTableAnalyzer.ALT_PRIOR));
			String why = TableScorer.disagreement(TableScorer.rank(biases, b -> b == bias ? r
					: walkTable(program, table, bank, b, shape.cap(), ctx, own)),
				bias);
			if (why != null) {
				AnalyzerLog.info(this, "RTS " + rtsAddr + ": table " + table +
					" bias check: " + why);
			}
		}
		Set<Address> unique = new LinkedHashSet<>();
		for (long t : targets) {
			if (t != W65816JumpTables.UNUSED_ENTRY) {
				unique.add(table.getNewAddress(t));
			}
		}
		if (n >= 2 && unique.size() < minTargets) {
			AnalyzerLog.info(this, "RTS " + rtsAddr + ": only " + unique.size() +
				" different targets at " + table + ", too few for a guessed data bank");
			return -1;
		}
		if (n < 2) {
			AnalyzerLog.info(this, "RTS " + rtsAddr + ": only " + n + " plausible entr" +
				(n == 1 ? "y" : "ies") + " at " + table + " (" +
				whyEntryFails(program, table, n, bank, bias, ctx) + ")");
			return -1;
		}
		if (!shared && !JumpTableArrays.layWords(program, table,
			W65816JumpTableAnalyzer.entryTargets(table, targets))) {
			AnalyzerLog.info(this, "RTS " + rtsAddr + ": could not define table at " + table);
			return -1;
		}
		for (Address t : unique) {
			program.getReferenceManager().addMemoryReference(rtsAddr, t,
				RefType.COMPUTED_JUMP, SourceType.ANALYSIS, CodeUnit.MNEMONIC);
		}
		for (Address t : unique) {
			monitor.checkCancelled();
			Instruction existing = listing.getInstructionAt(t);
			if (existing != null) {
				W65816JumpTableAnalyzer.warnIfOtherWidth(program, effects, rts, existing);
			}
			else if (W65816JumpTableAnalyzer.stampAndDisassemble(this, program, t, ctx,
				monitor)) {
				decoded++;
			}
		}
		AnalyzerCommentRecord.replaceOwn(program, rtsAddr, CommentType.EOL,
			COMMENT_PREFIX + table + ": " + n + " entries, " + unique.size() +
				" target(s) decoded at " + W65816JumpTableAnalyzer.describe(ctx),
			COMMENT_PREFIX);
		return decoded;
	}

	private static boolean hasFlow(Instruction in) {
		for (var r : in.getReferencesFrom()) {
			if (r.getReferenceType().isFlow()) {
				return true;
			}
		}
		return false;
	}

	/** One RTS-trick table read with value bias {@code bias} (grm-gipk.16.6 walks alternatives). */
	private static TableScorer.Result<Long, W65816JumpTables.End> walkTable(Program program,
			Address table, long bank, int bias, int cap, Map<Register, Integer> ctx,
			Set<Address> own) {
		// grm-gipk.16.7: references at an entry position that are not the table's own.
		List<EntryReferences.Extent> extent = W65816JumpTableAnalyzer.extentOf(table, cap);
		// grm-gipk.16.12: a slot whose target is the table's own first byte is filler, skipped.
		return W65816JumpTables.trimFillerOverrun(W65816JumpTables.score(table.getOffset(), bank, cap, true,
			false, true,
			i -> {
				Integer w = W65816JumpTableAnalyzer.word(program.getMemory(), table.add(2L * i));
				return w == null ? null : (w + bias) & 0xffff;
			},
			b -> W65816JumpTableAnalyzer.tableByteFree(program, table.getNewAddress(b), table,
				Set.of()),
			t -> W65816JumpTableAnalyzer.plausibleTarget(program, table.getNewAddress(t), ctx),
			i -> EntryReferences.find(program, table.add(2L * i), extent, own)));
	}

	/** Which check entry {@code i} fails, for the decline log. */
	private static String whyEntryFails(Program program, Address table, int i, long bank, int bias,
			Map<Register, Integer> ctx) {
		Address at = table.add(2L * i);
		for (Address b : new Address[] { at, at.add(1) }) {
			if (!W65816JumpTableAnalyzer.tableByteFree(program, b, table, Set.of())) {
				var cu = program.getListing().getCodeUnitContaining(b);
				return "entry " + i + " byte " + b + " is taken: " + cu;
			}
		}
		Integer w = W65816JumpTableAnalyzer.word(program.getMemory(), at);
		if (w == null) {
			return "entry " + i + " unreadable";
		}
		Address t = table.getNewAddress(bank | ((w + bias) & 0xffff));
		String why = W65816JumpTableAnalyzer.implausibility(program, t, ctx);
		return "entry " + i + " target " + t + (why == null ? " plausible" : " not plausible: " + why);
	}

	/** An already-laid word table at {@code table}: its first {@code cap} biased targets, else 0. */
	private static int sharedEntries(Program program, Address table, long bank, int bias, int cap,
			List<Long> targets) {
		Data d = program.getListing().getDataAt(table);
		if (d == null || !(d.getDataType() instanceof Array a) ||
			!(a.getDataType() instanceof WordDataType)) {
			return 0;
		}
		int n = Math.min(cap, a.getNumElements());
		for (int i = 0; i < n; i++) {
			Integer w = W65816JumpTableAnalyzer.word(program.getMemory(), table.add(2L * i));
			if (w == null) {
				return i;
			}
			long t = bank | ((w + bias) & 0xffff);
			// A filler slot (target = the table's own start, grm-gipk.16.12) carries no reference.
			targets.add(i > 0 && t == table.getOffset() ? W65816JumpTables.UNUSED_ENTRY : t);
		}
		return n;
	}
}
