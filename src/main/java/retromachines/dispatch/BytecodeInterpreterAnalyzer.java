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
package retromachines.dispatch;
import java.util.List;
import java.util.Locale;
import java.util.SortedSet;
import java.util.stream.Collectors;

import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Program;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

import retromachines.dispatch.InterpreterDetector.Effect;
import retromachines.dispatch.InterpreterDetector.Interpreter;
import retromachines.support.AnalyzerCommentRecord;
import retromachines.support.AnalyzerGates;
import retromachines.support.AnalyzerLog;
import retromachines.support.TraceSites;

/**
 * Says where the program interprets bytecode (bead grm-ljnv): a comment at the dispatching jump
 * names the stream pointer, the table, and the opcodes that call native code, jump, or resume
 * native code. {@link InterpreterDetector} does the work and states the limits; nothing but the
 * comment is written, because the finding is evidence and not proof.
 *
 * <p>It runs last: the handlers must have been disassembled, and the detector needs the whole
 * program, not the changed set.
 */
public class BytecodeInterpreterAnalyzer extends AbstractAnalyzer {

	private static final String NAME = "Retro Bytecode Interpreters";
	private static final String DESCRIPTION =
		"Finds embedded bytecode interpreters (game scripts, virtual machines, music drivers) " +
			"and comments the dispatching jump with the stream pointer and the opcodes that call " +
			"native code or jump.";

	private static final String PREFIX = "bytecode interpreter: ";
	/** More opcodes than this are counted, not listed. */
	private static final int MAX_LISTED = 16;

	private static final TraceSites TRACE = TraceSites.fromEnv("GRM_INTERP_TRACE");

	/** Creates the analyzer. */
	public BytecodeInterpreterAnalyzer() {
		super(NAME, DESCRIPTION, AnalyzerType.INSTRUCTION_ANALYZER);
		setPriority(AnalysisPriority.LOW_PRIORITY.after());
		setDefaultEnablement(true);
		setSupportsOneTimeAnalysis();
	}

	@Override
	public boolean canAnalyze(Program program) {
		String processor = program.getLanguage().getProcessor().toString();
		return AnalyzerGates.is6502OrSpc700(program) && !"SPC700".equals(processor);
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
			throws CancelledException {
		int found = 0;
		for (Interpreter i : InterpreterDetector.find(program, monitor)) {
			String text = describe(i);
			if (TRACE.contains(i.jump())) {
				System.out.println("INTERP " + i.jump() + " fetch " + i.fetch() +
					(i.isInterpreter() ? " yes " : " no ") + (i.advances() ? "advances " : "") +
					text + " all=" + i.effects());
			}
			if (i.isInterpreter()) {
				found++;
				AnalyzerCommentRecord.append(program, i.jump(), CommentType.PRE, text,
					PREFIX + "table " + i.table());
			}
		}
		if (found > 0) {
			AnalyzerLog.info(this, "found " + found + " bytecode interpreter(s)");
		}
		return true;
	}

	/** The comment for {@code i}. */
	static String describe(Interpreter i) {
		StringBuilder sb = new StringBuilder(PREFIX);
		sb.append("table ").append(i.table());
		if (i.highTable().subtract(i.table()) != 1) {
			sb.append(" (high bytes at ").append(i.highTable()).append(')');
		}
		sb.append(", stream pointer $").append(String.format("%02x", i.cell()));
		if (i.indexed()) {
			sb.append(" indexed");
		}
		// a masked byte gives slot numbers: "slot 1" may be the commands d0 to df
		String unit = i.slots() ? " slots" : " opcodes";
		sb.append(", ").append(i.handlers().size()).append(unit);
		for (Effect e : List.of(Effect.NATIVE, Effect.GOTO, Effect.RESUME)) {
			SortedSet<Integer> ops = i.opcodes(e);
			if (!ops.isEmpty()) {
				sb.append("; ").append(e.label).append(": ").append(ops.size() > MAX_LISTED
						? ops.size() + unit
						: ops.stream()
								.map(o -> String.format(Locale.ROOT, "%02x", o))
								.collect(Collectors.joining(" ")));
			}
		}
		return sb.append(" (grm-ljnv)").toString();
	}
}
