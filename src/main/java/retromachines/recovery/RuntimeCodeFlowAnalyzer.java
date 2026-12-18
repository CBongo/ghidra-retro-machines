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
package retromachines.recovery;

import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;

import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Bookmark;
import ghidra.program.model.listing.BookmarkType;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.Reference;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * On a machine whose descriptor declares {@code system.runtime_code: expected}, turns the
 * disassembler's Error for a flow into memory the image does not fill into a
 * {@value RuntimeCode#CATEGORY} note (bead grm-9nxj.82; the rule and why it is per machine are
 * in {@link RuntimeCode}). Chrono Trigger's NMI {@code JML $000500} into its RAM trampoline and
 * Final Fantasy III's {@code JML $7E5000} into code copied to work RAM are the shape. A refusal
 * whose target has image bytes (a byte-mapped ROM mirror) stays an Error.
 */
public class RuntimeCodeFlowAnalyzer extends AbstractAnalyzer {

	private static final String NAME = "Runtime Code Flows";
	private static final String DESCRIPTION =
		"On machines whose software places code at run time, replaces the Error bookmark for a " +
			"flow into memory the image does not fill with a note (grm-9nxj.82).";

	public RuntimeCodeFlowAnalyzer() {
		super(NAME, DESCRIPTION, AnalyzerType.INSTRUCTION_ANALYZER);
		setPriority(AnalysisPriority.LOW_PRIORITY.after().after().after());
		setDefaultEnablement(true);
		setSupportsOneTimeAnalysis();
	}

	@Override
	public boolean canAnalyze(Program program) {
		return RuntimeCode.expected(program);
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
			throws CancelledException {
		List<Bookmark> refusals = new ArrayList<>();
		Iterator<Bookmark> it =
			program.getBookmarkManager().getBookmarksIterator(BookmarkType.ERROR);
		while (it.hasNext()) {
			Bookmark b = it.next();
			if (RuntimeCode.isRefusal(b)) {
				refusals.add(b);
			}
		}
		for (Bookmark b : refusals) {
			monitor.checkCancelled();
			Address to = runtimeTarget(program, b.getAddress());
			if (to != null) {
				RuntimeCode.note(program, b.getAddress(), to);
			}
		}
		return true;
	}

	/** The flow target of the instruction at {@code site} that has no image bytes, or null. */
	private static Address runtimeTarget(Program program, Address site) {
		Instruction in = program.getListing().getInstructionAt(site);
		if (in == null) {
			return null;
		}
		for (Reference r : in.getReferencesFrom()) {
			if (r.getReferenceType().isFlow() && !r.getReferenceType().isFallthrough() &&
				RuntimeCode.hasNoImage(program, r.getToAddress())) {
				return r.getToAddress();
			}
		}
		return null;
	}
}
