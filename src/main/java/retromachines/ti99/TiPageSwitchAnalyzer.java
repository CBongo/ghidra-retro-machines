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
package retromachines.ti99;

import java.math.BigInteger;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Set;
import java.util.function.IntUnaryOperator;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.plugin.core.clear.ClearFlowAndRepairCmd;
import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.ContextChangeException;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceManager;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

import retromachines.flow.PopReturnHelperAnalyzer;
import retromachines.support.AnalyzerCommentRecord;
import retromachines.support.AnalyzerGates;
import retromachines.support.AnalyzerLog;

/**
 * Goes on in the right ROM page after code that switches the page it is in (bead grm-1.12.10): in Dig
 * Dug {@code MOVB R11,@>6002} at &gt;6020 is followed by the instruction at &gt;6024 of page 1.
 * <p>
 * The page is in the address of the store, so nothing has to be traced. The store gets the language's
 * {@code page} bit, which ends it with a call, and a reference that sends the call to the next address
 * in the new page; the decompiler follows no other flow between address spaces. What was
 * disassembled after the store in the old page is cleared if nothing else leads there.
 * <p>
 * Left alone: a store in code that is the same in both pages ({@link TiPages#sameCode}), and one
 * after which the new page has no instruction.
 */
public class TiPageSwitchAnalyzer extends AbstractAnalyzer {

	private static final String NAME = "TI-99/4A Cartridge Page Switch";
	private static final String DESCRIPTION =
		"Continues disassembly in the selected page after code in a cartridge ROM page that switches to " +
			"another one (grm-1.12.10).";

	private static final String PREFIX = "page: ";

	public TiPageSwitchAnalyzer() {
		super(NAME, DESCRIPTION, AnalyzerType.INSTRUCTION_ANALYZER);
		setPriority(AnalysisPriority.DISASSEMBLY.after());
		setDefaultEnablement(true);
		setSupportsOneTimeAnalysis();
	}

	@Override
	public boolean canAnalyze(Program program) {
		return AnalyzerGates.isTms9900(program) && TiPages.of(program) != null;
	}

	/** The language has the {@code page} bit for these: MOV, MOVB, CLR and SETO. */
	private static boolean canContinue(TmsCode c) {
		return (c.op() >= 0xC000 && c.op() < 0xE000) || (c.op() & 0xFFC0) == 0x04C0 ||
			(c.op() & 0xFFC0) == 0x0700;
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
			throws CancelledException {
		TiPages pages = TiPages.of(program);
		if (pages == null) {
			return false;
		}
		Listing listing = program.getListing();
		Register bit = program.getRegister("page");
		AddressSet clear = new AddressSet();
		AddressSet starts = new AddressSet();
		Set<Function> functions = new LinkedHashSet<>();
		// Copied: the loop changes the listing.
		Set<Address> sites = new LinkedHashSet<>();
		for (Instruction ins : listing.getInstructions(set, true)) {
			if (pages.pageOf(ins.getAddress()) >= 0) {
				sites.add(ins.getAddress());
			}
		}
		for (Address at : sites) {
			monitor.checkCancelled();
			Instruction ins = listing.getInstructionAt(at);
			int here = pages.pageOf(at);
			IntUnaryOperator old = TiPages.words(program, at.getAddressSpace());
			TmsCode c = ins == null ? null : TmsCode.at(old, (int) at.getOffset());
			int to = c == null ? -1 : pages.selectedBy(TiPages.written(c));
			if (to < 0 || to == here || !isPlain(ins, bit)) {
				continue;
			}
			AddressSpace space = TiPages.space(program, to);
			int next = (int) at.getOffset() + c.length();
			IntUnaryOperator there = TiPages.words(program, space);
			if (!pages.switched(next) || TmsCode.at(there, next) == null) {
				continue;
			}
			if (pages.sameCode(old, there, next)) {
				say(program, at, String.format(Locale.ROOT, "selects %d, which has the same code here", to));
				continue;
			}
			if (!canContinue(c)) {
				AnalyzerLog.info(this, at + " " + ins + " selects page " + to + ", but is not followed there");
				continue;
			}
			Address after = at.getNewAddress(next);
			Address target = space.getAddress(next);
			if (!mark(program, ins, bit, target, monitor)) {
				continue;
			}
			say(program, at, String.format(Locale.ROOT, "continues in %d at %s", to, target));
			if (listing.getInstructionAt(after) != null && !isReached(program, after)) {
				clear.add(after);
			}
			starts.add(target);
			Function f = program.getFunctionManager().getFunctionContaining(at);
			if (f != null) {
				functions.add(f);
			}
		}
		if (!clear.isEmpty()) {
			new ClearFlowAndRepairCmd(clear, false, false, true).applyTo(program, monitor);
		}
		for (Address start : starts.getAddresses(true)) {
			monitor.checkCancelled();
			if (listing.getInstructionAt(start) == null) {
				new DisassembleCommand(start, null, true).applyTo(program, monitor);
			}
			if (listing.getInstructionAt(start) != null &&
				program.getFunctionManager().getFunctionAt(start) == null) {
				new CreateFunctionCmd(start).applyTo(program, monitor);
			}
		}
		if (!starts.isEmpty()) {
			PopReturnHelperAnalyzer.fixBodies(program, functions, monitor);
			AnalyzerLog.info(this, "followed page switches to " + starts.getNumAddresses() + " place(s)");
		}
		return true;
	}

	private static void say(Program program, Address at, String text) {
		AnalyzerCommentRecord.replaceOwn(program, at, CommentType.EOL, PREFIX + text, PREFIX);
	}

	private static boolean isPlain(Instruction ins, Register bit) {
		BigInteger v = ins.getValue(bit, false);
		return v == null || v.signum() == 0;
	}

	/** Whether something other than the instruction before it, or itself, leads to {@code a}. */
	private static boolean isReached(Program program, Address a) {
		for (Reference r : program.getReferenceManager().getReferencesTo(a)) {
			if (r.getReferenceType().isFlow() && !r.getReferenceType().isFallthrough() &&
				!r.getFromAddress().equals(a)) {
				return true;
			}
		}
		return program.getSymbolTable().isExternalEntryPoint(a) ||
			program.getFunctionManager().getFunctionAt(a) != null;
	}

	/** Decodes the store again with the {@code page} bit, and gives its call the target. */
	private static boolean mark(Program program, Instruction ins, Register bit, Address target,
			TaskMonitor monitor) {
		Address at = ins.getAddress();
		Address end = ins.getMaxAddress();
		ReferenceManager references = program.getReferenceManager();
		Reference[] kept = ins.getReferencesFrom();
		program.getListing().clearCodeUnits(at, end, false);
		try {
			program.getProgramContext().setValue(bit, at, at, BigInteger.ONE);
		}
		catch (ContextChangeException e) {
			throw new IllegalStateException(e); // just cleared
		}
		new DisassembleCommand(at, new AddressSet(at, end), false).applyTo(program, monitor);
		if (program.getListing().getInstructionAt(at) == null) {
			return false;
		}
		for (Reference r : kept) {
			if (r.getSource() != SourceType.DEFAULT) {
				references.addReference(r);
			}
		}
		Reference call = references.addMemoryReference(at, target, RefType.CALL_OVERRIDE_UNCONDITIONAL,
			SourceType.ANALYSIS, Reference.MNEMONIC);
		references.setPrimary(call, true);
		return true;
	}
}
