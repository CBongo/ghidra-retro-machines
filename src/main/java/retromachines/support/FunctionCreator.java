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
package retromachines.support;

import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.Namespace;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolType;
import ghidra.program.model.symbol.SymbolUtilities;
import ghidra.util.Msg;
import ghidra.util.exception.InvalidInputException;
import ghidra.util.task.TaskMonitor;

/**
 * Creates functions, also where the entry is a case of a switch. Use it instead of a bare
 * {@code CreateFunctionCmd} (bead grm-jil9).
 * <p>
 * The labels of a jump table override are in a namespace inside a function
 * ({@code FUN_x::override::jmp_y::case_n}). {@code CreateFunctionCmd} gives a new function the name
 * and namespace of the primary label at its entry. A function cannot be inside another one, so
 * that fails, but only after the command has cut the bodies of the functions that overlap the new
 * one, and it does not restore them (Ghidra 12.2). Analysis that mends the bodies then may never
 * end (grm-1.12.37, grm-1.12.52).
 * <p>
 * So such an entry gets a global label first, as its primary one. The new function takes that, and
 * the switch keeps its case label. A name passed to the command is not enough: a default name takes
 * over the primary label as well, and a thunk always does.
 */
public final class FunctionCreator {

	private static final String CASE_PREFIX = "CASE_";

	private FunctionCreator() {
	}

	/** Creates a function at {@code entry}, named by its label if it has one. */
	public static boolean create(Program program, Address entry, TaskMonitor monitor) {
		return create(program, null, entry, SourceType.DEFAULT, monitor);
	}

	/**
	 * Creates a function at {@code entry}.
	 *
	 * @param name the name, or null to use the label at the entry
	 * @param source the source of the name
	 * @return whether there is a function, as the stock command reports it
	 */
	public static boolean create(Program program, String name, Address entry, SourceType source,
			TaskMonitor monitor) {
		Symbol label = makeNameGlobal(program, name, entry);
		boolean made = label == null
				? new CreateFunctionCmd(name, entry, null, source).applyTo(program, monitor)
				: new CreateFunctionCmd(entry).applyTo(program, monitor);
		if (label != null && program.getFunctionManager().getFunctionAt(entry) == null) {
			label.delete(); // the case label is the primary one again
		}
		return made;
	}

	/** Has auto-analysis create a function at {@code entry}, at its own priority for that. */
	public static void schedule(Program program, Address entry) {
		makeNameGlobal(program, null, entry);
		AutoAnalysisManager.getAnalysisManager(program).createFunction(entry, false);
	}

	/**
	 * Whether the label at {@code entry} is in a namespace inside a function, as the labels of a
	 * jump table override are.
	 */
	@SuppressWarnings("ReferenceEquality") // the symbol types are constants, compared as in stock
	public static boolean isNamedInsideAFunction(Program program, Address entry) {
		Symbol label = program.getSymbolTable().getPrimarySymbol(entry);
		if (label == null || label.isDynamic() ||
			label.getParentNamespace().getSymbol().getSymbolType() == SymbolType.FUNCTION) {
			return false; // a function named by a local label becomes global
		}
		for (Namespace n = label.getParentNamespace(); n != null && !n.isGlobal(); n =
			n.getParentNamespace()) {
			if (n.getSymbol().getSymbolType() == SymbolType.FUNCTION) {
				return true;
			}
		}
		return false;
	}

	/** Puts a global label over a case label at {@code entry}; null if there is no case label. */
	private static Symbol makeNameGlobal(Program program, String name, Address entry) {
		if (!isNamedInsideAFunction(program, entry)) {
			return null;
		}
		String caseName = program.getSymbolTable().getPrimarySymbol(entry).getName(true);
		boolean usable = name != null &&
			!SymbolUtilities.isReservedDynamicLabelName(name, program.getAddressFactory());
		String global = usable ? name : CASE_PREFIX + SymbolUtilities.getAddressString(entry);
		try {
			Symbol label =
				program.getSymbolTable().createLabel(entry, global, null, SourceType.ANALYSIS);
			label.setPrimary();
			Msg.info(FunctionCreator.class,
				"function at switch case " + caseName + " (" + entry + ") is named " + global);
			return label;
		}
		catch (InvalidInputException e) {
			throw new IllegalArgumentException("not a label: " + global, e);
		}
	}
}
