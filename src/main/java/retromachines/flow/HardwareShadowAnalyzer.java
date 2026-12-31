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
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.util.exception.CancelledException;
import ghidra.util.exception.InvalidInputException;
import ghidra.util.task.TaskMonitor;

import retromachines.dataflow.HardwareShadows;
import retromachines.dataflow.HardwareShadows.Shadow;
import retromachines.support.AnalyzerGates;
import retromachines.support.AnalyzerLog;
import retromachines.support.AnnotationGuard;

/**
 * Labels the RAM cells that shadow a hardware register, such as {@code PPUCTRL_shadow} and
 * {@code OAM_shadow} (bead grm-nnrx). {@link HardwareShadows} finds them and states the limits.
 *
 * <p>It looks at the whole program, late, because one more store can show that a cell is
 * something else: then a label of an earlier run goes away. A cell with another name keeps it.
 */
public class HardwareShadowAnalyzer extends AbstractAnalyzer {

	private static final String NAME = "Retro Hardware Register Shadows";
	private static final String DESCRIPTION =
		"Labels the RAM cells and blocks that hold a copy of a hardware register, such as " +
			"PPUCTRL_shadow, and the sprite page that is sent to the picture chip.";

	private static final boolean TRACE = System.getenv("GRM_SHADOW_TRACE") != null;

	/** Creates the analyzer. */
	public HardwareShadowAnalyzer() {
		super(NAME, DESCRIPTION, AnalyzerType.INSTRUCTION_ANALYZER);
		setPriority(AnalysisPriority.LOW_PRIORITY); // before the interpreters, which use the names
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
		List<String> refused = new ArrayList<>();
		List<Shadow> found = HardwareShadows.find(program, refused, monitor);
		if (TRACE) {
			found.forEach(
				s -> System.out.println("SHADOW yes " + s.name() + " " + s.at() + ": " + s.why()));
			refused.forEach(s -> System.out.println("SHADOW no " + s));
		}
		removeOld(program, found);
		for (Shadow s : found) {
			Symbol there = program.getSymbolTable().getPrimarySymbol(s.at());
			if (there != null && !there.isDynamic()) {
				continue;
			}
			try {
				AnnotationGuard.applyLabel(program, s.at(), s.name(), SourceType.ANALYSIS);
			}
			catch (InvalidInputException e) {
				AnalyzerLog.warn(this, log, "cannot label " + s.at() + ": " + e.getMessage());
			}
		}
		return true;
	}

	private static void removeOld(Program program, List<Shadow> found) {
		Set<String> now = new HashSet<>();
		found.forEach(s -> now.add(s.name() + s.at()));
		List<Symbol> old = new ArrayList<>();
		for (Symbol s : program.getSymbolTable()
				.getSymbolIterator("*" + HardwareShadows.SUFFIX, true)) {
			Address at = s.getAddress();
			if (s.getSource() == SourceType.ANALYSIS && !now.contains(s.getName() + at)) {
				old.add(s);
			}
		}
		old.forEach(Symbol::delete);
	}
}
