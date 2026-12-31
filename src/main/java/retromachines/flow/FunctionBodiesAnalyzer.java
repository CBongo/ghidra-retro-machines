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

import java.util.Iterator;
import java.util.LinkedHashSet;
import java.util.Set;

import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.database.function.OverlappingFunctionException;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

import retromachines.support.AnalyzerGates;
import retromachines.support.AnalyzerLog;
import retromachines.support.FunctionCreator;
import retromachines.w65816.W65816WidthEffects;

/**
 * Gives code that is in no function to the function that jumps to it, and makes a function of code that
 * a computed call or a jump from another bank leads to. Never takes code from another function. (Beads
 * grm-1.12.37, grm-1.12.38, grm-1.12.42, grm-th0u, grm-oz3m and grm-x4bg.)
 * <p>
 * Ghidra leaves such code in several ways: a function is made before the flow is known, or a new
 * function shares code with one that starts after it. Then {@code CreateFunctionCmd} takes all code between
 * the two entries from the old function, also the code that the new one does not reach. Analyzers that go
 * through the functions, for instance {@code TmsWorkspaceAnalyzer}, do not see it. So they get it again.
 */
public class FunctionBodiesAnalyzer extends AbstractAnalyzer {

	private static final String NAME = "Retro Function Bodies";
	private static final String DESCRIPTION =
		"Adds code that is in no function to the function that jumps to it, and makes functions of the " +
			"targets of computed calls (grm-1.12.38, grm-1.12.42).";

	/** Creates the analyzer. */
	public FunctionBodiesAnalyzer() {
		super(NAME, DESCRIPTION, AnalyzerType.INSTRUCTION_ANALYZER);
		// After the stock constant analysis, and not before it: that goes through the loops of a function
		// once, so for LI R10,>637C / jump back / B *R10 it finds the target only while the code is in
		// no function (Picnic Paranoia >6376).
		setPriority(AnalysisPriority.REFERENCE_ANALYSIS.after().after());
		setDefaultEnablement(true);
		setSupportsOneTimeAnalysis();
	}

	@Override
	public boolean canAnalyze(Program program) {
		return AnalyzerGates.isTms9900(program) || AnalyzerGates.is6502OrSpc700(program) ||
			W65816WidthEffects.applies(program);
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
			throws CancelledException {
		// The whole program: new code can also cost an old function a part of its body.
		Set<Instruction> all = null;
		int made = 0;
		while (true) {
			Set<Instruction> free = codeInNoFunction(program, monitor);
			if (all == null) {
				all = free;
			}
			int step = 0;
			for (Instruction i : free) {
				monitor.checkCancelled();
				Address at = i.getAddress();
				if (program.getFunctionManager().getFunctionContaining(at) != null) {
					continue; // came with another one
				}
				if (isCalled(program, at)) {
					if (FunctionCreator.create(program, at, monitor)) {
						made++;
						step++;
					}
				}
				else {
					Function f = jumpsTo(program, i);
					step += f != null && extend(program, f, monitor, log) ? 1 : 0;
				}
			}
			if (step == 0) {
				step = createAtJumpsFromOtherBanks(program, free, monitor);
				made += step;
			}
			if (step == 0) {
				AddressSet done = new AddressSet();
				all.removeAll(free);
				all.forEach(i -> done.add(i.getMinAddress(), i.getMaxAddress()));
				if (!done.isEmpty()) {
					AnalyzerLog.info(this, all.size() + " instruction(s) that were in no function are in one " +
						"now; new functions: " + made);
					AutoAnalysisManager.getAnalysisManager(program).codeDefined(done);
				}
				return true;
			}
		}
	}

	/**
	 * Makes a function of code that only a jump from another bank leads to (grm-x4bg). It cannot be
	 * a part of the function that jumps: a body stays in one address space, and the decompiler
	 * cannot follow a jump into another one. Stock Shared Return Calls then makes the jump a tail call.
	 *
	 * @return the number of new functions
	 */
	private static int createAtJumpsFromOtherBanks(Program program, Set<Instruction> free,
			TaskMonitor monitor) throws CancelledException {
		int made = 0;
		for (Instruction i : free) {
			monitor.checkCancelled();
			Address at = i.getAddress();
			if (i.getFallFrom() == null && isJumpTargetFromOtherBank(program, at) &&
				program.getFunctionManager().getFunctionContaining(at) == null &&
				FunctionCreator.create(program, at, monitor)) {
				made++;
			}
		}
		return made;
	}

	private static boolean isJumpTargetFromOtherBank(Program program, Address at) {
		for (Reference r : program.getReferenceManager().getReferencesTo(at)) {
			RefType type = r.getReferenceType();
			// Also the cases of a switch: few of them share code (Castlevania III, Deadly Towers).
			if (type.isJump() && type.isUnConditional() && !isSameBank(r) &&
				program.getFunctionManager().getFunctionContaining(r.getFromAddress()) != null) {
				return true;
			}
		}
		return false;
	}

	private static boolean isSameBank(Reference r) {
		return r.getFromAddress().getAddressSpace().equals(r.getToAddress().getAddressSpace());
	}

	private static Set<Instruction> codeInNoFunction(Program program, TaskMonitor monitor)
			throws CancelledException {
		AddressSet in = new AddressSet();
		FunctionManager functions = program.getFunctionManager();
		for (Function f : functions.getFunctions(true)) {
			in.add(f.getBody());
		}
		Set<Instruction> free = new LinkedHashSet<>();
		for (Instruction i : program.getListing()
				.getInstructions(program.getMemory().subtract(in), true)) {
			monitor.checkCancelled();
			free.add(i);
		}
		return free;
	}

	/** Whether some code calls {@code at}. */
	static boolean isCalled(Program program, Address at) {
		for (Reference r : program.getReferenceManager().getReferencesTo(at)) {
			if (r.getReferenceType().isCall()) {
				return true;
			}
		}
		return false;
	}

	/** The function in the same bank that jumps to {@code i} or runs into it, or null. */
	private static Function jumpsTo(Program program, Instruction i) {
		FunctionManager functions = program.getFunctionManager();
		if (i.getFallFrom() != null) {
			Function f = functions.getFunctionContaining(i.getFallFrom());
			if (f != null) {
				return f;
			}
		}
		for (Reference r : program.getReferenceManager().getReferencesTo(i.getAddress())) {
			// A body stays in one address space, so a function in another bank cannot take the code.
			Function f = r.getReferenceType().isJump() && isSameBank(r)
					? functions.getFunctionContaining(r.getFromAddress())
					: null;
			if (f != null) {
				return f;
			}
		}
		return null;
	}

	/** Adds to {@code f} the code that it leads to and that is in no function. */
	public static boolean extend(Program program, Function f, TaskMonitor monitor, MessageLog log)
			throws CancelledException {
		AddressSet free =
			new AddressSet(CreateFunctionCmd.getFunctionBody(program, f.getEntryPoint(), false, monitor));
		free.delete(f.getBody());
		for (Iterator<Function> i = program.getFunctionManager().getFunctionsOverlapping(free); i.hasNext();) {
			free = free.subtract(i.next().getBody());
		}
		if (free.isEmpty()) {
			return false;
		}
		try {
			f.setBody(free.union(f.getBody()));
			return true;
		}
		catch (OverlappingFunctionException e) {
			log.appendMsg(NAME + ": " + f.getEntryPoint() + ": " + e.getMessage());
			return false;
		}
	}
}
