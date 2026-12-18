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

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.FlowType;

import retromachines.flow.MosOperands;
import retromachines.w65816.W65816Shapes;
/**
 * A structural scan of whether control entering a 65816 address can ever come back by
 * {@code RTS}/{@code RTL}/{@code RTI} (grm-hf5h.26; shared with
 * {@link W65816NoReturnFlagAnalyzer} since grm-hf5h.27). Every path from the address is walked:
 * calls are stepped over (a call carrying a {@code CALL_RETURN} override, i.e. a tail call or a
 * call into flagged no-return code, is followed instead), and jumps, branches and resolved
 * computed jumps are followed. The answer has three values:
 * <ul>
 * <li>{@code FALSE}: some path reaches a return;</li>
 * <li>{@code TRUE}: every path was seen and none returns (an endless main loop);</li>
 * <li>{@code null}: proves nothing -- a computed jump with no resolved target ({@code BRK},
 * {@code COP} and {@code STP} vector through one), a missing instruction, or more than
 * {@link #MAX_SCAN} instructions.</li>
 * </ul>
 * The scan keeps looking past an unproven path, since a return elsewhere still decides it.
 */
public final class W65816NoReturnProof {

	/** Cap on instructions visited (FF3 {@code $C5:0180}'s handler is several hundred). */
	static final int MAX_SCAN = 4096;

	private W65816NoReturnProof() {
	}

	/** True: no path returns; false: some path reaches a return; null: proves nothing. */
	public static Boolean neverReturns(Program program, Address a) {
		return neverReturns(program, a, false);
	}

	/**
	 * As {@link #neverReturns(Program, Address)}; with {@code popCallsExit}, a call into a
	 * callee that pops its own return address ({@link #returnsPastCaller}) is a way out the scan
	 * cannot follow, so it proves nothing (grm-9nxj.71). Only the no-return FLAG asks for this:
	 * it cuts every caller's fall-through, so a wrong TRUE destroys code (Knights of the Round
	 * {@code $83A8}). The direct-page and data-bank summaries keep the plain scan; they ask whether
	 * a tail jump comes back to the jumper, and handle pop tails themselves (w_ff3 lost 1,734
	 * known DP operands when they shared this rule).
	 */
	public static Boolean neverReturns(Program program, Address a, boolean popCallsExit) {
		Set<Address> seen = new HashSet<>();
		Map<Address, Boolean> popsReturn = new HashMap<>();
		ArrayDeque<Address> work = new ArrayDeque<>();
		seen.add(a);
		work.add(a);
		boolean unproven = false;
		while (!work.isEmpty()) {
			if (seen.size() > MAX_SCAN) {
				return null;
			}
			Instruction i = program.getListing().getInstructionAt(work.poll());
			if (i == null) {
				unproven = true;   // keep looking: a return elsewhere still decides it
				continue;
			}
			if (W65816Shapes.isReturn(i) || MosOperands.isInterruptReturn(i)) {
				return false;
			}
			FlowType ft = i.getFlowType();
			List<Address> next = new ArrayList<>();
			if (ft.isCall()) {
				if (popCallsExit && !ft.isTerminal()) {
					// grm-9nxj.71: a callee that pops its own return address returns from THIS
					// routine (Knights of the Round $83A8: JSR $83C0 -> JMP ($8382,X) -> PLA / PLA
					// / RTS), so the call is a way out the scan cannot see.
					for (Address t : i.getFlows()) {
						if (popsReturn.computeIfAbsent(t, c -> returnsPastCaller(program, c))) {
							unproven = true;
						}
					}
				}
				if (ft.isTerminal()) {
					// a tail call (CALL_RETURN override); one with no known target proves nothing
					if (i.getFlows().length == 0) {
						unproven = true;
					}
					next.addAll(List.of(i.getFlows()));
				}
			}
			else {
				if (ft.isComputed() && i.getFlows().length == 0) {
					unproven = true;
				}
				next.addAll(List.of(i.getFlows()));
			}
			if (!ft.isTerminal() && i.getFallThrough() != null) {
				next.add(i.getFallThrough());
			}
			for (Address n : next) {
				if (seen.add(n)) {
					work.add(n);
				}
			}
		}
		return unproven ? null : Boolean.TRUE;
	}

	/** Bound on the stack depth tracked by {@link #returnsPastCaller}, either way. */
	private static final int DEPTH_BOUND = 64;

	/**
	 * grm-9nxj.71: whether some path through the routine at {@code callee} reaches
	 * {@code RTS}/{@code RTL} having pulled more than it pushed -- it discards its caller's return
	 * address and returns from the caller (a pop-return). Pushes and pulls are counted in bytes at
	 * their decoded width; nested calls are taken as balanced; resolved computed jumps are
	 * followed. Only a PROVEN pop-return answers true: a path through a stack rebase
	 * ({@code TXS}/{@code TCS}) is dropped and a scan past the cap answers false, because the
	 * direct-page and data-bank summaries share this proof and lose real knowledge when a mere
	 * unknown withholds it (w_ff3 lost 1,734 known DP operands when these answered true).
	 */
	public static boolean returnsPastCaller(Program program, Address callee) {
		record At(Address a, int depth) {}
		Set<At> seen = new HashSet<>();
		ArrayDeque<At> work = new ArrayDeque<>();
		At start = new At(callee, 0);
		seen.add(start);
		work.add(start);
		while (!work.isEmpty()) {
			if (seen.size() > MAX_SCAN) {
				return false;
			}
			At at = work.poll();
			Instruction i = program.getListing().getInstructionAt(at.a());
			if (i == null) {
				continue;
			}
			if (W65816Shapes.isReturn(i)) {
				if (at.depth() < 0) {
					return true;
				}
				continue;
			}
			if (W65816Shapes.rebasesStack(i)) {
				continue;   // the depth is unknown past here: no proof either way
			}
			int depth = at.depth();
			W65816Shapes.Push push = W65816Shapes.push(i);
			W65816Shapes.Pull pull = W65816Shapes.pull(i);
			depth += push != null ? push.bytes() : pull != null ? -pull.bytes() : 0;
			if (Math.abs(depth) > DEPTH_BOUND) {
				continue;   // runaway push loop: not a return path this cares about
			}
			FlowType ft = i.getFlowType();
			List<Address> next = new ArrayList<>();
			if (!ft.isCall()) {
				next.addAll(List.of(i.getFlows()));
			}
			if (!ft.isTerminal() && i.getFallThrough() != null) {
				next.add(i.getFallThrough());
			}
			for (Address n : next) {
				At nx = new At(n, depth);
				if (seen.add(nx)) {
					work.add(nx);
				}
			}
		}
		return false;
	}
}
