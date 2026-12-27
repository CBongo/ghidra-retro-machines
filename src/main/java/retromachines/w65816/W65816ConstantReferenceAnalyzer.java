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
package retromachines.w65816;

import ghidra.app.plugin.core.analysis.ConstantPropagationAnalyzer;
import ghidra.app.plugin.core.analysis.ConstantPropagationContextEvaluator;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.data.DataType;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.symbol.RefType;
import ghidra.program.util.SymbolicPropogator;
import ghidra.program.util.VarnodeContext;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Stock constant propagation for the 65816, with one thing added: after a system call that leaves
 * its result on the stack, the bytes there are unknown (bead grm-1.10.51).
 * <p>
 * The caller makes room for the result with a push, often of 0. Stock propagation knows no result
 * on the stack, so it would take the 0 for the result.
 */
public class W65816ConstantReferenceAnalyzer extends ConstantPropagationAnalyzer {

	private static final String PROCESSOR = "65816";

	/**
	 * Creates the analyzer. Ghidra runs analyzers of equal priority in the order of their names.
	 * This one starts with "Basic" like the stock one, to keep its place after the data bank
	 * analyzer.
	 */
	public W65816ConstantReferenceAnalyzer() {
		super("Basic " + PROCESSOR);
		processorName = PROCESSOR;
		claimProcessor(PROCESSOR); // the stock analyzer leaves it alone
	}

	@Override
	public AddressSetView flowConstants(Program program, Address flowStart, AddressSetView flowSet,
			SymbolicPropogator symEval, TaskMonitor monitor) throws CancelledException {
		Evaluator eval = new Evaluator(monitor);
		// The options that the stock method passes on.
		eval.setTrustWritableMemory(trustWriteMemOption)
				.setMinSpeculativeOffset(minSpeculativeRefAddress)
				.setMaxSpeculativeOffset(maxSpeculativeRefAddress)
				.setMinStoreLoadOffset(minStoreLoadRefAddress)
				.setCreateComplexDataFromPointers(createComplexDataFromPointers);
		return symEval.flowConstants(flowStart, flowSet, eval, true, monitor);
	}

	/** The stock evaluator, which also forgets what a system call overwrites. */
	static class Evaluator extends ConstantPropagationContextEvaluator {

		Evaluator(TaskMonitor monitor) {
			super(monitor);
		}

		@Override
		public boolean evaluateReference(VarnodeContext context, Instruction instr, int pcodeop,
				Address address, int size, DataType dataType, RefType refType) {
			// The propagator asks this at each call, before it looks at the arguments.
			if (refType.isCall() && pcodeop == PcodeOp.UNIMPLEMENTED) {
				forgetResult(context, instr.getProgram(), address);
			}
			return super.evaluateReference(context, instr, pcodeop, address, size, dataType,
				refType);
		}

		private static void forgetResult(VarnodeContext context, Program program, Address target) {
			int results = W65816DeclaredCall.resultBytes(program, target);
			if (results == 0) {
				return;
			}
			Varnode sp = context.getValue(context.getStackVarnode(), null);
			if (sp == null) {
				return;
			}
			int room = W65816DeclaredCall.resultOffset(program, target);
			// Two bytes at a time, as a 16-bit pull reads them; a store forgets each byte, too.
			for (int i = 0; i < results; i += 2) {
				context.putValue(context.createVarnode(sp.getOffset() + room + i, sp.getSpace(), 2),
					context.createBadVarnode(), false);
			}
		}
	}
}
