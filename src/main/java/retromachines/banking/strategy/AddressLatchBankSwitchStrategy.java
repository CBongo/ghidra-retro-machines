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
package retromachines.banking.strategy;

import com.google.gson.JsonObject;

import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;

import retromachines.banking.MechanismState;
import retromachines.dataflow.PartialByte;

/**
 * The {@code address-latch} mechanism class (bead grm-1.12.10): a write anywhere in a range sets the
 * bank from a field of the <em>address</em>; the value written is ignored. TI-99/4A cartridges do
 * this: a write to &gt;6000 gives page 0, to &gt;6002 page 1.
 * {@link SoftSwitchBankSwitchStrategy} is the form for unrelated single addresses, and
 * {@link MemoryLatchBankSwitchStrategy} the one where the value counts.
 * <p>
 * <b>Params.</b> {@code start}, {@code end}: the range. {@code shift}, {@code mask}: the field is
 * {@code (address >> shift) & mask}.
 * <p>
 * <b>Recognition</b> is by p-code, so it works for every CPU: an operation that writes a fixed
 * memory address. A write through a register is not recognized, because its address is not in the
 * instruction.
 * <p>
 * The engine contracts are those of {@link SoftSwitchBankSwitchStrategy}, for the same reason: there
 * is no stored value to recover.
 */
public class AddressLatchBankSwitchStrategy implements BankSwitchStrategy {

	private long start;
	private long end;
	private int shift;
	private int mask;

	@Override
	public String strategyName() {
		return "address-latch";
	}

	@Override
	public void configure(Program program, JsonObject params, int stateMask) {
		start = number(params, "start");
		end = number(params, "end");
		shift = (int) number(params, "shift");
		mask = (int) number(params, "mask");
		if (end < start) {
			throw new IllegalArgumentException("address-latch: end is below start");
		}
		if (mask == 0 || (mask & ~stateMask) != 0) {
			throw new IllegalArgumentException(
				"address-latch: mask 0x" + Integer.toHexString(mask) + " does not fit the fields it sets");
		}
	}

	private static long number(JsonObject params, String name) {
		if (!params.has(name)) {
			throw new IllegalArgumentException("address-latch needs params." + name);
		}
		return params.get(name).getAsLong();
	}

	/** The bank that this instruction selects, or -1 when it does not write to the range. */
	private int bank(Instruction instr) {
		int found = -1;
		for (PcodeOp op : instr.getPcode()) {
			Varnode to = op.getOpcode() == PcodeOp.STORE ? op.getInput(1) : op.getOutput();
			if (to == null || !(op.getOpcode() == PcodeOp.STORE ? to.isConstant() : to.isAddress())) {
				continue;
			}
			long address = to.getOffset();
			if (address >= start && address <= end) {
				found = (int) (address >> shift) & mask;
			}
		}
		return found;
	}

	@Override
	public SwitchOutcome computeSwitchOutcome(Program program, Instruction instr,
			MechanismState inState) {
		int bank = bank(instr);
		return bank < 0 ? null : SwitchOutcome.deposit(
			MechanismState.overwrite(inState, MechanismState.fullyKnown(mask, bank), mask), mask);
	}

	/** Nothing that a caller passes matters. */
	@Override
	public HelperDeposit depositHelperArgument(Program program, Instruction switchSite,
			PartialByte argValue, MechanismState inState, int stateMask) {
		return callerIndependentDeposit(program, switchSite);
	}

	@Override
	public HelperDeposit callerIndependentDeposit(Program program, Instruction switchSite) {
		int bank = switchSite == null ? -1 : bank(switchSite);
		return bank < 0 ? new HelperDeposit(0, MechanismState.unknown())
				: new HelperDeposit(mask, MechanismState.fullyKnown(mask, bank));
	}

	@Override
	public boolean consumesHelperArgument() {
		return false;
	}

	@Override
	public boolean depositsPerSite() {
		return true;
	}

	@Override
	public boolean effectDependsOnPriorState() {
		return false;
	}

	@Override
	public boolean effectDependsOnPriorState(Program program, Instruction site,
			MechanismState siteInState) {
		return false;
	}
}
