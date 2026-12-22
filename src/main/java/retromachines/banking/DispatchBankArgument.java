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

import java.util.Locale;
import java.util.Objects;
import java.util.stream.Collectors;

import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.Reference;

import retromachines.banking.strategy.BankSwitchStrategy;
import retromachines.dataflow.HelperDiscovery.HelperModel;
import retromachines.dataflow.LoopIdioms;
import retromachines.dispatch.DispatchBankTable;
import retromachines.flow.FlowEdges;
import retromachines.flow.MosOperands;

/**
 * What a call to a bank-switch helper whose bank argument is {@code table[index]} can honestly
 * say when {@code table} is the bank table of a dispatch {@code SplitDispatchTableAnalyzer}
 * resolved (bead grm-x2mu): rygar's {@code LDY $12 / LDX $C193,Y / JSR $C0EC}, where
 * {@code $C193} is the per-slot bank table of the {@code c190} dispatch.
 * <p>
 * The claim is a membership one and nothing more. All of these must hold, else this answers
 * null and the call keeps its WARNING:
 * <ol>
 * <li>the helper's own switch store was classified {@code HELPER_ARGUMENT} from a bank-invariant
 * table indexed by an entry register ({@code classifyHelperBodyGap}); that register is the
 * argument register;
 * <li>that register was last set, in straight-line code before the call (no call, no join in
 * between), by an absolute-indexed load of table {@code T};
 * <li>{@code T} is the bank table of exactly one dispatch whose walk the analyzer proved
 * ({@link DispatchBankTable}), and that record still holds in the program;
 * <li>the load's index is the dispatch's: it is the dispatch's own {@code LDX}, or its index
 * register was loaded from the same cell the dispatch's was.
 * </ol>
 * This is deliberately NOT a bank state. The code that runs after such a call is the slot's
 * handler, IN the slot's bank; carrying {@code {3, 5, 6}} forward as a fork would resolve
 * bank-6 code's window references into bank 3. The caller leaves the state unknown.
 */
final class DispatchBankArgument {

	private static final int MAX_BACK = 24;

	private DispatchBankArgument() {
	}

	/** The NOTE detail for the call {@code call} of {@code helper}, or null (keep the WARNING). */
	static String detail(Program program, Instruction call, HelperModel helper) {
		if (helper == null || helper.strategy() == null || helper.switchSite() == null) {
			return null;
		}
		Listing listing = program.getListing();
		Instruction store = listing.getInstructionAt(helper.switchSite());
		if (store == null || helper.strategy().classifyHelperBodyGap(program, store,
			MechanismState.unknown(), helper.entry()) != BankSwitchStrategy.ValueStop.HELPER_ARGUMENT) {
			return null;
		}
		Character reg = bodyIndexRegister(listing, store);
		if (reg == null) {
			return null;
		}
		Instruction load = lastDefinition(program, call, reg);
		if (load == null || !MosOperands.loadsFromMemoryInto(load, reg)) {
			return null;
		}
		Address table = LoopIdioms.indexedBase(load);
		Register indexReg = LoopIdioms.indexReg(load);
		if (table == null || indexReg == null) {
			return null;
		}
		var entries = DispatchBankTable.entriesFor(program, table);
		if (entries.size() != 1) {
			return null;
		}
		DispatchBankTable.Entry e = entries.get(0);
		Long cell = DispatchBankTable.indexCellOffset(load);
		boolean sameLoad = load.getMinAddress().equals(e.load());
		if (!sameLoad && (cell == null || !Objects.equals(cell, e.indexCell()))) {
			return null;
		}
		String banks = e.banks().stream().map(b -> "$" + Integer.toHexString(b))
				.collect(Collectors.joining(", "));
		String index = sameLoad
				? "the dispatch's own index (the load at " + e.load() + (e.indexCell() == null ? ""
						: ", index cell $" + Long.toHexString(e.indexCell())) + ")"
				: "the index read from $" + Long.toHexString(cell) + ", the cell the dispatch's index " +
					"is read from";
		return "Bank value is ONE OF THE LIVE ENTRIES of the dispatch bank table at $" +
			Long.toHexString(table.getOffset()) + ": the helper's argument register " + reg +
			" is loaded from that table with " + index + ", and the split dispatch at " +
			e.jump() + " walked " + e.slots() + " live slot(s) of it, naming the banks {" + banks +
			"}. Which one depends on the slot at run time, so the bank state is left unknown here " +
			"(not carried as a set: the code that runs next runs in the slot's own bank). Not a gap " +
			"in analysis.";
	}

	/**
	 * The index register of the load that feeds {@code store}'s byte: the nearest instruction
	 * before the store (over fall-through) that writes A must be an absolute-indexed load of A,
	 * and the register it indexes with is returned.
	 */
	private static Character bodyIndexRegister(Listing listing, Instruction store) {
		Instruction cur = store;
		for (int i = 0; i < MAX_BACK; i++) {
			Instruction prev = FlowEdges.fallThroughPredecessor(listing, cur);
			if (prev == null) {
				return null;
			}
			if (MosOperands.modifiesRegister(prev, 'A')) {
				Register r = LoopIdioms.indexReg(prev);
				if (r == null || LoopIdioms.indexedBase(prev) == null ||
					!MosOperands.loadsFromMemoryInto(prev, 'A')) {
					return null;
				}
				String name = r.getName().toUpperCase(Locale.ROOT);
				return "X".equals(name) || "Y".equals(name) ? name.charAt(0) : null;
			}
			cur = prev;
		}
		return null;
	}

	/**
	 * The instruction that last wrote {@code reg} before {@code call}, over straight-line code:
	 * a fall-through predecessor, or the one branch into a block; stops at a call or a join.
	 */
	private static Instruction lastDefinition(Program program, Instruction call, char reg) {
		Listing listing = program.getListing();
		Instruction cur = call;
		for (int i = 0; i < MAX_BACK; i++) {
			Instruction prev = FlowEdges.fallThroughPredecessor(listing, cur);
			if (prev == null) {
				prev = onlyBranchInto(program, cur);
			}
			else if (FlowEdges.isControlFlowJoin(program, cur, prev)) {
				return null;
			}
			if (prev == null || prev.getFlowType().isCall()) {
				return null;
			}
			if (MosOperands.modifiesRegister(prev, reg)) {
				return prev;
			}
			cur = prev;
		}
		return null;
	}

	private static Instruction onlyBranchInto(Program program, Instruction cur) {
		Address from = null;
		for (Reference ref : program.getReferenceManager().getReferencesTo(cur.getMinAddress())) {
			if (!ref.getReferenceType().isFlow() || ref.getReferenceType().isCall()) {
				continue;
			}
			if (from != null && !from.equals(ref.getFromAddress())) {
				return null;
			}
			from = ref.getFromAddress();
		}
		return from == null ? null : program.getListing().getInstructionAt(from);
	}
}
