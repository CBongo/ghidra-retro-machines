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
package retromachines.flow;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.FlowOverride;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceManager;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

import retromachines.support.AnalyzerGates;
import retromachines.support.AnalyzerLog;
import retromachines.support.FunctionCreator;

/**
 * Makes the 6502 call made by hand ({@link PushedReturnCall}, bead grm-oua7) a call: the code it
 * comes back to is disassembled, the jump becomes a call ({@link FlowOverride#CALL}) that goes on
 * there, and what it jumps to are functions. Without this the jump ends the routine and nothing
 * ever decodes the rest of it.
 *
 * <p>The 65816 form is {@code W65816FarCallContinuationAnalyzer}'s.
 *
 * <p><b>Priority: after switch analysis.</b> A dispatch through a table is a switch for the
 * decompiler, which reads the table only as long as the jump is a jump. Its case references become
 * call references here. It runs before the functions' bodies and the banks are worked out.
 */
public class PushedReturnCallAnalyzer extends AbstractAnalyzer {

	private static final String NAME = "Retro 6502 Pushed-Return Calls";
	private static final String DESCRIPTION =
		"Makes a call of a JMP (ptr) that follows the push of a constant return address, and " +
			"disassembles the code it comes back to (grm-oua7).";
	static final String COMMENT = "returned to by the call made by hand at ";

	public PushedReturnCallAnalyzer() {
		super(NAME, DESCRIPTION, AnalyzerType.INSTRUCTION_ANALYZER);
		setPriority(AnalysisPriority.CODE_ANALYSIS.after().after());
		setDefaultEnablement(true);
		setSupportsOneTimeAnalysis();
	}

	@Override
	public boolean canAnalyze(Program program) {
		return AnalyzerGates.is6502OrSpc700(program) &&
			!"SPC700".equals(program.getLanguage().getProcessor().toString());
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
			throws CancelledException {
		List<Instruction> jumps = new ArrayList<>();
		for (Instruction instr : program.getListing().getInstructions(set, true)) {
			monitor.checkCancelled();
			if (instr.getLength() == 3 && !PushedReturnCall.isMarked(instr) &&
				PushedReturnCall.recognize(instr) != null) {
				jumps.add(instr);
			}
		}
		for (Instruction jump : jumps) {
			monitor.checkCancelled();
			PushedReturnCall.Site site = PushedReturnCall.recognize(jump);
			if (site != null && decode(program, site.continuation(), monitor)) {
				makeCall(program, jump, site.continuation(), monitor);
				AnalyzerLog.info(this, "call made by hand at " + jump.getMinAddress() +
					" comes back to " + site.continuation());
			}
		}
		return true;
	}

	/** Whether there is code at {@code at}, after disassembling it if nothing is there yet. */
	private static boolean decode(Program program, Address at, TaskMonitor monitor) {
		Listing listing = program.getListing();
		if (listing.getInstructionAt(at) != null) {
			return program.getFunctionManager().getFunctionAt(at) == null;
		}
		MemoryBlock block = program.getMemory().getBlock(at);
		if (block == null || !block.isInitialized() || block.isVolatile() ||
			listing.getInstructionContaining(at) != null ||
			listing.getDefinedDataContaining(at) != null) {
			return false;
		}
		new DisassembleCommand(new AddressSet(at), null, true).applyTo(program, monitor);
		return listing.getInstructionAt(at) != null;
	}

	private static void makeCall(Program program, Instruction jump, Address continuation,
			TaskMonitor monitor) throws CancelledException {
		ReferenceManager refs = program.getReferenceManager();
		jump.setFlowOverride(FlowOverride.CALL);
		if (!continuation.equals(jump.getFallThrough())) {
			jump.setFallThrough(continuation);
		}
		Set<Address> targets = new LinkedHashSet<>();
		for (Reference r : jump.getReferencesFrom()) {
			RefType type = r.getReferenceType();
			if (type.isComputed() && type.isFlow()) {
				refs.updateRefType(r, RefType.COMPUTED_CALL);
				targets.add(r.getToAddress());
			}
		}
		Listing listing = program.getListing();
		if (listing.getComment(CommentType.EOL, continuation) == null) {
			listing.setComment(continuation, CommentType.EOL, COMMENT + jump.getMinAddress());
		}
		Function caller = program.getFunctionManager().getFunctionContaining(jump.getMinAddress());
		if (caller != null) {
			// The cases leave the body, and the continuation joins it. Code that was in no function may
			// join it too; what other code calls there is a function of its own (Mega Man 2 $EFAF).
			AddressSet before = new AddressSet(caller.getBody());
			CreateFunctionCmd.fixupFunctionBody(program, caller, monitor);
			AddressSet joined = caller.getBody().subtract(before);
			for (Instruction instr : listing.getInstructions(joined, true)) {
				if (FunctionBodiesAnalyzer.isCalled(program, instr.getMinAddress())) {
					targets.add(instr.getMinAddress());
				}
			}
		}
		for (Address target : targets) {
			if (listing.getInstructionAt(target) != null &&
				program.getFunctionManager().getFunctionAt(target) == null) {
				FunctionCreator.create(program, target, monitor);
			}
		}
	}
}
