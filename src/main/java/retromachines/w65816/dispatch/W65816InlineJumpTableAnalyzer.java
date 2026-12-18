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
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.app.plugin.core.clear.ClearFlowAndRepairCmd;
import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.lang.Register;
import ghidra.app.util.PseudoDisassembler;
import ghidra.app.util.PseudoDisassemblerContext;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.FlowOverride;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.FlowType;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

import retromachines.support.AnalyzerLog;
import retromachines.flow.EntryReferences;
import retromachines.dispatch.InlineJumpTableDispatchAnalyzer;
import retromachines.dispatch.JumpTableArrays;
import retromachines.dispatch.TableScorer;
import retromachines.w65816.W65816WidthEffects;
/**
 * Resolves the 65816 inline jump table (grm-gipk.46), the {@code JSL} port of
 * {@link InlineJumpTableDispatchAnalyzer}: a {@code JSL} to a dispatcher recognized by
 * {@link W65816InlineJumpTable} carries its table of 2-byte (caller's bank) or 3-byte (long)
 * entries right after the call. Left alone, Ghidra falls through the {@code JSL} into the table
 * bytes as code and never reaches the real targets. For each call site with at least one entry this
 * <ol>
 * <li>bounds the table with {@link TableScorer} (the same walk as the other 65816 table
 * analyzers; instructions Ghidra already laid over the table do not stop it, they are the
 * mis-decode being repaired);</li>
 * <li>gives the {@code JSL} {@link FlowOverride#CALL_RETURN} (the dispatcher itself stays a
 * returning function: its target returns to the caller's caller), and clears what was decoded over
 * the table with {@link ClearFlowAndRepairCmd};</li>
 * <li>lays the table as {@code word[]} or {@code long_ptr3[]} ({@link JumpTableArrays}), one data
 * reference per entry;</li>
 * <li>stamps the call site's E/D context, and the dispatcher's own exit M/X, at each undecoded
 * target, disassembles it, and creates a function there.</li>
 * </ol>
 * A site with no recoverable entry is untouched. Priority is that of the 6502 twin.
 */
public class W65816InlineJumpTableAnalyzer extends AbstractAnalyzer {

	private static final String NAME = "65816 Inline Jump Table Dispatch";
	private static final String DESCRIPTION =
		"Resolves the JSL-inline-jump-table idiom: a routine that pops its 3-byte return address " +
			"and dispatches through a table laid out right after the JSL (SMW ExecutePtr, " +
			"grm-gipk.46).";

	/** Per-dispatcher-entry recognition cache; only conclusive answers are stored. */
	private final Map<Address, W65816InlineJumpTable.Shape> shapes = new HashMap<>();
	private final Set<Address> declined = new LinkedHashSet<>();

	public W65816InlineJumpTableAnalyzer() {
		super(NAME, DESCRIPTION, AnalyzerType.INSTRUCTION_ANALYZER);
		setPriority(AnalysisPriority.CODE_ANALYSIS.before().before());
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
		Listing listing = program.getListing();
		List<Instruction> sites = new ArrayList<>();
		for (Instruction in : listing.getInstructions(set, true)) {
			if ("JSL".equals(in.getMnemonicString())) {
				sites.add(in);
			}
		}
		W65816WidthEffects effects = new W65816WidthEffects(program);
		int resolved = 0;
		int targetsScheduled = 0;
		for (Instruction collected : sites) {
			monitor.checkCancelled();
			// An earlier site's clear in this pass may have deleted this JSL (it was decoded from that
			// site's table bytes): re-fetch by address.
			Instruction jsl = listing.getInstructionAt(collected.getMinAddress());
			if (jsl == null || !"JSL".equals(jsl.getMnemonicString())) {
				continue;
			}
			Address[] flows = jsl.getFlows();
			if (flows.length != 1) {
				continue;
			}
			Address dispatcher = flows[0];
			W65816InlineJumpTable.Shape shape = shapes.get(dispatcher);
			if (shape == null) {
				if (declined.contains(dispatcher)) {
					continue;
				}
				W65816InlineJumpTable.Outcome o = W65816InlineJumpTable.recognize(program, dispatcher);
				if (o.shape() == null) {
					if (o.conclusive()) {
						declined.add(dispatcher);
					}
					continue;
				}
				shape = o.shape();
				shapes.put(dispatcher, shape);
			}
			if (effects.emulation(jsl)) {
				continue;
			}
			Address table = jsl.getMinAddress().add(jsl.getLength());
			if (listing.getDefinedDataAt(table) != null) {
				continue;   // already laid (this pass or an earlier one)
			}
			Map<Register, Integer> ctx = W65816JumpTableAnalyzer.context(program, jsl);
			Map<Register, Integer> targetCtx = new LinkedHashMap<>(ctx);
			if (shape.m() != null) {
				targetCtx.put(program.getRegister("ctx_MF"), shape.m());
			}
			if (shape.x() != null) {
				targetCtx.put(program.getRegister("ctx_XF"), shape.x());
			}
			W65816JumpTables.End[] endedBy = new W65816JumpTables.End[1];
			List<Long> targets = walk(program, table, shape.stride(), targetCtx, jsl.getMinAddress(),
				endedBy);
			if (targets == null) {
				AnalyzerLog.info(this, "JSL " + jsl.getMinAddress() + ": table at " + table +
					" declined (no end within " + W65816InlineJumpTable.MAX_TABLE_ENTRIES + ")");
				continue;
			}
			List<Address> entries = W65816JumpTableAnalyzer.entryTargets(table, targets);
			if (entries.isEmpty()) {
				continue;
			}
			targetsScheduled += apply(program, jsl, dispatcher, table, shape.stride(), entries,
				targetCtx, monitor);
			resolved++;
			AnalyzerLog.info(this, "JSL " + jsl.getMinAddress() + ": " + shape.stride() +
				"-byte table at " + table + " of " + entries.size() + " entries, ended by " +
				endedBy[0]);
		}
		if (resolved > 0) {
			AnalyzerLog.info(this, "resolved " + resolved + " inline-jump-table JSL site(s), " +
				"scheduling " + targetsScheduled + " target(s)");
		}
		return true;
	}

	/** The bounded table's targets (UNUSED_ENTRY placeholders included), or null when declined. */
	private static List<Long> walk(Program program, Address table, int stride,
			Map<Register, Integer> ctx, Address own, W65816JumpTables.End[] endedBy) {
		int cap = W65816InlineJumpTable.MAX_TABLE_ENTRIES;
		List<EntryReferences.Extent> extent = W65816JumpTableAnalyzer.extentOf(table, cap, stride);
		Set<Address> ownSet = Set.of(own);
		TableScorer.Result<Long, W65816JumpTables.End> r;
		if (stride == 3) {
			r = W65816JumpTables.trimUnused(W65816JumpTables.scoreRecords(table.getOffset(), 3, cap,
				i -> W65816JumpTableAnalyzer.longTarget(program.getMemory(), table.add(3L * i)),
				b -> bytesFree(program, table.getNewAddress(b)),
				t -> plausible(program, table, table.getNewAddress(t), ctx),
				i -> EntryReferences.find(program, table.add(3L * i), extent, ownSet)));
		}
		else {
			long bank = table.getOffset() & 0xff0000L;
			r = W65816JumpTables.trimUnused(W65816JumpTables.score(table.getOffset(), bank, cap, false,
				true, i -> W65816JumpTableAnalyzer.word(program.getMemory(), table.add(2L * i)),
				b -> bytesFree(program, table.getNewAddress(b)),
				t -> plausible(program, table, table.getNewAddress(t), ctx),
				i -> EntryReferences.find(program, table.add(2L * i), extent, ownSet)));
		}
		endedBy[0] = r.endedBy();
		if (r.endedBy() == null || r.targets().size() >= cap) {
			return null;
		}
		List<Long> targets = new ArrayList<>(r.targets());
		if (r.endedBy() == W65816JumpTables.End.ABOVE_TABLE_TARGET) {
			int n = trimAtHandlerRead(program, table, stride, targets, ctx);
			targets = new ArrayList<>(targets.subList(0, n));
		}
		return targets;
	}

	/**
	 * How many entries survive a handler reading the bytes between the table and its lowest target.
	 * A table that ends only because its entries reach the lowest target can have a data table
	 * between it and its first handler (SMW $03:C81C: four entries, then four bytes the handler at
	 * $C828 reads with {@code LDA $C824,Y}); those bytes decode as plausible entries. The handler is
	 * not decoded yet, so look at its straight-line start: an absolute operand inside the claimed
	 * extent cuts the table there.
	 */
	private static int trimAtHandlerRead(Program program, Address table, int stride,
			List<Long> targets, Map<Register, Integer> ctx) {
		int n = targets.size();
		long lowest = Long.MAX_VALUE;
		for (long t : targets) {
			if (t != W65816JumpTables.UNUSED_ENTRY && t > table.getOffset()) {
				lowest = Math.min(lowest, t);
			}
		}
		if (lowest == Long.MAX_VALUE) {
			return n;
		}
		long lo = table.getOffset() & 0xffffL;
		long end = lo + (long) stride * n;
		PseudoDisassembler pdis = new PseudoDisassembler(program);
		Address a = table.getNewAddress(lowest);
		for (int i = 0; i < 16 && a != null; i++) {
			PseudoDisassemblerContext pctx =
				new PseudoDisassemblerContext(program.getProgramContext());
			for (Map.Entry<Register, Integer> c : ctx.entrySet()) {
				pctx.setValue(c.getKey(), a, BigInteger.valueOf(c.getValue()));
			}
			Instruction in;
			try {
				in = pdis.disassemble(a, pctx, false);
			}
			catch (Exception e) {
				return n;
			}
			if (in == null) {
				return n;
			}
			String mn = in.getMnemonicString();
			if (mn.equals("REP") || mn.equals("SEP") || mn.equals("PLP") || mn.equals("XCE")) {
				return n;
			}
			if (in.getNumOperands() > 0 &&
				in.getDefaultOperandRepresentation(0).startsWith("!") &&
				!in.getDefaultOperandRepresentation(0).startsWith("!>")) {
				for (Object o : in.getOpObjects(0)) {
					if (o instanceof Scalar sc && (sc.getUnsignedValue() & ~0xffffL) == 0) {
						long v = sc.getUnsignedValue();
						if (v >= lo && v < end) {
							n = Math.min(n, (int) ((v - lo) / stride));
						}
					}
				}
			}
			FlowType ft = in.getFlowType();
			if (ft.isTerminal() || (ft.isJump() && !ft.isConditional()) || !in.hasFallthrough()) {
				break;
			}
			a = in.getFallThrough();
		}
		return n;
	}

	/**
	 * {@link W65816JumpTableAnalyzer#plausibleTarget}, except that a target inside an instruction of
	 * the table's own mis-decode passes. That run is fall-through from the JSL and is about to be
	 * cleared; a first entry pointing just past the table (SMW $0D:A41A, whose handler follows the
	 * table) lands in its overhang, since the mis-decode does not stop at the table's end.
	 */
	private static boolean plausible(Program program, Address table, Address t,
			Map<Register, Integer> ctx) {
		if (W65816JumpTableAnalyzer.plausibleTarget(program, t, ctx)) {
			return true;
		}
		Listing listing = program.getListing();
		Instruction hit = listing.getInstructionContaining(t);
		if (hit == null || hit.getMinAddress().compareTo(table) < 0) {
			return false;
		}
		Instruction in = listing.getInstructionAt(table);
		while (in != null && in.getMinAddress().compareTo(hit.getMinAddress()) < 0 &&
			in.getMaxAddress().next() != null) {
			Address next = in.getFallThrough();
			if (next == null) {
				return false;
			}
			in = listing.getInstructionAt(next);
		}
		return in != null && in.getMinAddress().equals(hit.getMinAddress());
	}

	/**
	 * Whether a table byte is free: not in defined data. Instructions do not count: until the call
	 * site is repaired the table's own mis-decode covers it.
	 */
	private static boolean bytesFree(Program program, Address b) {
		Data d = program.getListing().getDefinedDataContaining(b);
		return d == null;
	}

	/** Applies one call site; returns the number of targets scheduled. */
	private int apply(Program program, Instruction jsl, Address dispatcher, Address table,
			int stride, List<Address> entries, Map<Register, Integer> ctx,
			TaskMonitor monitor) throws CancelledException {
		Listing listing = program.getListing();
		if (program.getFunctionManager().getFunctionAt(dispatcher) == null) {
			new CreateFunctionCmd(dispatcher).applyTo(program, monitor);
		}
		FlowType flowType = jsl.getFlowType();
		if (flowType.hasFallthrough()) {
			jsl.setFlowOverride(FlowOverride.CALL_RETURN);
		}
		Address tableEnd = table.add((long) stride * entries.size() - 1);
		AutoAnalysisManager analysisManager = AutoAnalysisManager.getAnalysisManager(program);
		AddressSet protectedSet = new AddressSet(analysisManager.getProtectedLocations());
		new ClearFlowAndRepairCmd(new AddressSet(table, tableEnd), protectedSet, true, false, true)
				.applyTo(program, monitor);
		boolean laid = stride == 3 ? JumpTableArrays.layLongs(program, table, entries)
				: JumpTableArrays.layWords(program, table, entries);
		if (!laid) {
			AnalyzerLog.info(this, "JSL " + jsl.getMinAddress() + ": could not define table at " +
				table);
			return 0;
		}
		Set<Address> unique = new LinkedHashSet<>();
		for (Address t : entries) {
			if (t != null) {
				unique.add(t);
			}
		}
		for (Address t : unique) {
			monitor.checkCancelled();
			Instruction existing = listing.getInstructionAt(t);
			if (existing == null) {
				W65816JumpTableAnalyzer.stampAndDisassemble(this, program, t, ctx, monitor);
			}
			analysisManager.createFunction(t, false);
		}
		return unique.size();
	}
}
