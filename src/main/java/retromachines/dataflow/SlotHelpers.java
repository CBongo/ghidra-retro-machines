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
package retromachines.dataflow;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;

import retromachines.banking.BankState;
import retromachines.banking.MechanismPlacement;
import retromachines.banking.MechanismState;
import retromachines.banking.strategy.BankStrategyRegistry.ConfiguredMechanism;
import retromachines.banking.strategy.BankSwitchStrategy.ValueStop;
import retromachines.dataflow.HelperArgumentRecovery.CallEffect;
import retromachines.dataflow.HelperArgumentRecovery.OracleHooks;
import retromachines.dataflow.HelperArgumentRecovery.StateOracle;
import retromachines.dataflow.HelperDiscovery.HelperModel;
import retromachines.flow.MosOperands;

/**
 * Bank helpers that take two arguments: the bank, and which bank register gets it (bead grm-4u74).
 * Romance of the Three Kingdoms II's {@code $F99E} ends in {@code STA $5113,X}, so X = 1 switches
 * {@code $5114} and X = 2 switches {@code $5115}. The store names no register by itself, so no
 * mechanism recognizes it and the function is no helper by {@link HelperDiscovery}'s rule.
 * <p>
 * A function is taken as such a helper only when {@link CalleeRegisterSummary} proves that both the
 * stored byte and the index are registers still holding what the caller passed in, and when every
 * way to its return runs the store.
 */
public final class SlotHelpers {

	/** An 8-bit index reaches this many addresses from its base. */
	private static final int INDEX_SPAN = 0x100;

	/** Most instructions followed when checking that a function always runs its store. */
	private static final int MAX_WALK = 512;

	/**
	 * The store of such a helper: {@code value} and {@code index} are the caller's registers, and
	 * {@code mechanisms} are those with a register the index can reach from {@code base}.
	 */
	public record SlotStore(char value, char index, Address base,
			List<ConfiguredMechanism> mechanisms) {

		/** The mechanism that a write to {@code base + slot} switches, or null. */
		private ConfiguredMechanism at(int slot) {
			for (ConfiguredMechanism cm : mechanisms) {
				if (cm.strategy().depositWrittenByte(base.getOffset() + slot,
					PartialByte.unknown()) != null) {
					return cm;
				}
			}
			return null;
		}
	}

	private SlotHelpers() {
	}

	/** {@code helpers} plus a model for each function that is a helper of this kind. */
	public static Map<Function, HelperModel> withSlotHelpers(Program program,
			Map<Function, HelperModel> helpers, List<ConfiguredMechanism> mechanisms,
			Set<Address> switchSites) {
		Map<Function, HelperModel> all = new LinkedHashMap<>(helpers);
		for (Function f : program.getFunctionManager().getFunctions(true)) {
			if (helpers.containsKey(f)) {
				continue;
			}
			HelperModel model = model(program, f, helpers, mechanisms, switchSites);
			if (model != null) {
				all.put(f, model);
			}
		}
		return all;
	}

	private static HelperModel model(Program program, Function f,
			Map<Function, HelperModel> helpers, List<ConfiguredMechanism> mechanisms,
			Set<Address> switchSites) {
		Instruction store = null;
		List<ConfiguredMechanism> reached = List.of();
		for (Instruction instr : program.getListing().getInstructions(f.getBody(), true)) {
			if (MosOperands.storeRegister(instr) == null) {
				continue;
			}
			List<ConfiguredMechanism> here = reachable(LoopIdioms.indexedBase(instr), mechanisms);
			if (here.isEmpty()) {
				continue;
			}
			if (store != null) {
				return null;
			}
			store = instr;
			reached = here;
		}
		if (store == null ||
			!alwaysRuns(program, f.getEntryPoint(), store, helpers, switchSites)) {
			return null;
		}
		Character stored = MosOperands.storeRegister(store);
		char index = LoopIdioms.indexReg(store).getName().charAt(0);
		Map<Character, Character> held = CalleeRegisterSummary.entryRegistersAt(program,
			f.getEntryPoint(), store.getMinAddress(), CalleeRegisterSummary.memoFor(program));
		Character value = held.get(stored);
		Character slot = held.get(index);
		if (value == null || slot == null) {
			return null;
		}
		int effectMask = 0;
		for (ConfiguredMechanism cm : reached) {
			effectMask |= cm.effectMask();
		}
		return HelperModel.slotHelper(f, effectMask,
			new SlotStore(value, slot, LoopIdioms.indexedBase(store), reached));
	}

	/** The mechanisms with a register that an index can reach from {@code base}. */
	private static List<ConfiguredMechanism> reachable(Address base,
			List<ConfiguredMechanism> mechanisms) {
		List<ConfiguredMechanism> reached = new ArrayList<>();
		if (base != null) {
			for (ConfiguredMechanism cm : mechanisms) {
				for (int i = 0; i < INDEX_SPAN; i++) {
					if (cm.strategy().depositWrittenByte(base.getOffset() + i,
						PartialByte.unknown()) != null) {
						reached.add(cm);
						break;
					}
				}
			}
		}
		return reached;
	}

	/**
	 * Whether every way from {@code entry} to a return runs {@code store}, and nothing else on the
	 * way switches a bank that is known to this analysis.
	 */
	private static boolean alwaysRuns(Program program, Address entry, Instruction store,
			Map<Function, HelperModel> helpers, Set<Address> switchSites) {
		Listing listing = program.getListing();
		// The code before the store may not leave; the code after it may.
		return walk(program, listing, List.of(entry), store.getMinAddress(), helpers,
			switchSites) &&
			walk(program, listing, successors(store), null, helpers, switchSites);
	}

	private static boolean walk(Program program, Listing listing, List<Address> from, Address wall,
			Map<Function, HelperModel> helpers, Set<Address> switchSites) {
		ArrayDeque<Address> work = new ArrayDeque<>(from);
		Set<Address> seen = new HashSet<>();
		while (!work.isEmpty()) {
			Address at = work.poll();
			if (at.equals(wall) || !seen.add(at)) {
				continue;
			}
			Instruction instr = listing.getInstructionAt(at);
			if (instr == null || seen.size() > MAX_WALK || switchSites.contains(at)) {
				return false;
			}
			if (instr.getFlowType().isCall() &&
				HelperDiscovery.calledHelper(program, instr, helpers) != null) {
				return false;
			}
			List<Address> next = successors(instr);
			if (next.isEmpty() && wall != null) {
				return false;
			}
			work.addAll(next);
		}
		return true;
	}

	/** Where control goes next inside the routine: a call continues after itself. */
	private static List<Address> successors(Instruction instr) {
		List<Address> next = new ArrayList<>();
		if (instr.getFallThrough() != null) {
			next.add(instr.getFallThrough());
		}
		if (!instr.getFlowType().isCall()) {
			next.addAll(List.of(instr.getFlows()));
		}
		return next;
	}

	/**
	 * What the call {@code callInstr} of such a helper does. An index that is not recovered leaves
	 * every bank register it can reach unknown: the bank went to one of them, and naming one would
	 * be a guess. An index that reaches no modelled register switches nothing.
	 */
	static CallEffect callEffect(Program program, Instruction callInstr, HelperModel helper,
			BankState callSiteIn, RegisterEnv path, StateOracle oracle,
			StoredValueScanner.ProofMemo crossBlockMemo) {
		SlotStore slot = helper.slot();
		PartialByte index = StoredValueScanner.resolveStoredValueScan(program, callInstr,
			slot.index(), MechanismState.unknown(), PartialByte.BYTE_MASK,
			StoredValueScanner.Hooks.INERT, path).value();
		if (index.knownMask() != PartialByte.BYTE_MASK) {
			return new CallEffect(BankState.unknown(), helper.effectMask());
		}
		ConfiguredMechanism target = slot.at(index.bits());
		if (target == null) {
			return new CallEffect(BankState.unknown(), 0);
		}
		MechanismPlacement placement = target.placement();
		int stateMask = placement.widthMask();
		StoredValueScanner.Hooks hooks = target.strategy().callerSideHooks();
		if (oracle != null) {
			hooks = new OracleHooks(hooks, oracle, placement, target.strategy().observedMirrors(),
				crossBlockMemo);
		}
		StoredValueScanner.Scan scan = StoredValueScanner.resolveStoredValueScan(program, callInstr,
			slot.value(), placement.toLocal(callSiteIn),
			target.strategy().argumentByteMask(program, callInstr, stateMask), hooks, path);
		MechanismState value = target.strategy()
				.depositWrittenByte(slot.base().getOffset() + index.bits(), scan.value());
		boolean resolved = value.knownMask() != 0;
		return new CallEffect(placement.position(value), placement.positionMask(stateMask),
			resolved, false, false, null,
			!resolved && scan.stop() == ValueStop.RESTORED_BANK ? scan.readBack() : null);
	}
}
