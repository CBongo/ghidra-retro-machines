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
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.SortedSet;
import java.util.TreeSet;
import java.util.stream.Collectors;

import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Program;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

import retromachines.descriptor.DescriptorHints;
import retromachines.dispatch.BytecodeOpcode.Effect;
import retromachines.dispatch.InterpreterDetector.Interpreter;
import retromachines.flow.PopReturnHelperAnalyzer;
import retromachines.support.AnalyzerGates;
import retromachines.support.AnalyzerLog;
import retromachines.support.TraceSites;

/**
 * Says where the program interprets bytecode (bead grm-ljnv): a comment at the dispatching jump
 * names the stream pointer, the table, and the opcodes that call native code, jump, or resume
 * native code, and one at each handler gives its opcode, length and operands (bead grm-m36q.1).
 * {@link InterpreterDetector} does the work and states the limits. {@link BytecodeStreams} are laid
 * out as commands, and {@link BytecodeNativeCalls} creates functions at the native routines they
 * call.
 *
 * <p>It runs last: the handlers must have been disassembled, and the detector needs the whole
 * program, not the changed set. The routines it finds can start more streams, which are followed
 * in the same run. Their code is new to the analysis, which therefore calls this analyzer again
 * when the others are done with it, until a run finds nothing new.
 */
public class BytecodeInterpreterAnalyzer extends AbstractAnalyzer {

	private static final String NAME = "Retro Bytecode Interpreters";
	private static final String DESCRIPTION =
		"Finds embedded bytecode interpreters (game scripts, virtual machines, music drivers) " +
			"and comments the dispatching jump with the stream pointer and the opcodes that call " +
			"native code or jump.";

	private static final String PREFIX = "bytecode interpreter: ";
	private static final String LAST = " (grm-ljnv)";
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
		return AnalyzerGates.is6502OrSpc700(program);
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
			throws CancelledException {
		List<String> problems = new ArrayList<>();
		DescriptorHints.parseInterpreters(program, problems);
		problems.forEach(p -> AnalyzerLog.warn(this, log, p));
		int found = 0;
		int commands = 0;
		int routines = 0;
		List<InterpreterState.Known> known = new ArrayList<>();
		Map<Interpreter, String> prefixes = new HashMap<>();
		for (Interpreter i : InterpreterDetector.find(program, monitor)) {
			String text = describe(i);
			if (TRACE.contains(i.jump())) {
				System.out.println("INTERP-FETCH " + i.jump() + " " + i.table() + " " +
					new TreeSet<>(i.sites()));
				System.out.println("INTERP " + i.jump() + " fetch " + i.stream().fetch() +
					(i.isInterpreter() ? " yes " : " no ") + (i.advances() ? "advances " : "") +
					text);
				i.opcodes().forEach(o -> System.out.println("INTERP-OP " + i.jump() + " " +
					i.table() + String.format(" %02x ", o.opcode()) + o.handler() + " " +
					o.describe() +
					"  " + o.ends()));
			}
			if (i.isInterpreter()) {
				found++;
				OpcodeMeanings.Result meanings = OpcodeMeanings.of(program, i, monitor);
				known.add(new InterpreterState.Known(i, meanings));
				CellNames names = new CellNames(program, meanings);
				String said = meanings.stack() == null ? text
						: text.replace(LAST, "; stack pointer " + names.cell(meanings.stack().n(),
							meanings.words().contains(meanings.stack().n()) ? 2 : 1) + LAST);
				String purpose = InterpreterPurpose.of(program, i, meanings.stack() != null,
					TRACE.contains(i.jump()), monitor);
				String prefix = InterpreterPurpose.prefix(purpose);
				prefixes.put(i, prefix);
				if (purpose != null) {
					said = said.replace(LAST, "; for " + purpose + LAST);
				}
				BytecodeStreamWriter.refresh(program, i.jump(), CommentType.PRE, said,
					text.substring(0, text.indexOf(", stream pointer")));
				BytecodeStreams streams = new BytecodeStreams(program, i, monitor);
				BytecodeStreamWriter writer = new BytecodeStreamWriter(program, i, streams,
					meanings, names, prefix);
				BytecodeNativeCalls calls = new BytecodeNativeCalls(program, i, streams);
				int made;
				do {
					if (i.opcodes(Effect.RESUME).isEmpty()) {
						// native code never goes on after the call, where the stream is
						for (Address entry : streams.inlineEntries) {
							PopReturnHelperAnalyzer.stopCallsOf(program, entry, monitor);
						}
					}
					writer.write(streams.follow(), this, log);
					made = calls.apply(monitor);
					routines += made;
				}
				while (made > 0 && streams.findMore());
				commentHandlers(program, i, writer, names, log);
				if (i.ahead() != null) {
					commentLookAhead(program, i, writer);
				}
				if (TRACE.contains(i.jump())) {
					System.out.println("INTERP-REGS " + i.jump() + " " + i.table() + " " +
						MachineRegisters.of(meanings));
					trace(i, streams, writer);
					System.out.println("INTERP-NOTES " + i.jump() + " " + i.table() + " " +
						(meanings.notes() == null ? "-" : meanings.notes().describe()));
					meanings.changes()
							.forEach(c -> System.out.println(
								"INTERP-FADE " + i.jump() + " " + i.table() + " " + c));
					calls.trace();
					i.opcodes().forEach(o -> traceMeaning(i, o, writer.meaningOf(o), names));
				}
				commands += streams.commands.size();
			}
		}
		for (InterpreterState state : InterpreterState.of(program, known, monitor)) {
			InterpreterStateWriter writer = new InterpreterStateWriter(program, state, known,
				prefixes.get(state.owner()));
			writer.write(this, log);
			if (TRACE.contains(state.owner().jump())) {
				trace(program, state, writer, known);
			}
		}
		if (found > 0) {
			AnalyzerLog.info(this, "found " + found + " bytecode interpreter(s), " + commands +
				" command(s) in their streams, " + routines + " new native routine(s)");
		}
		return true;
	}

	private static void trace(Interpreter i, BytecodeStreams streams,
			BytecodeStreamWriter writer) {
		String who = i.jump() + " " + i.table() + " ";
		streams.starts.values().forEach(s -> System.out.println(
			"INTERP-START " + who + s.at() + (s.name() == null ? "" : " " + s.name())));
		streams.commands.values().forEach(
			c -> System.out.println("INTERP-CMD " + who + c.at() + " " + writer.text(c)));
		streams.stops.forEach(
			(at, why) -> System.out.println("INTERP-STOP " + who + at + " " + why));
	}

	private static void trace(Program program, InterpreterState state,
			InterpreterStateWriter writer, List<InterpreterState.Known> known) {
		String who = "INTERP-STATE " + state.owner().jump() + " " + state.owner().table() + " ";
		if (state.hasVoices()) {
			System.out.println(who + writer.describe());
		}
		state.fields().values().forEach(f -> trace(program, state, who + "field ", f, known));
		state.cells().values().forEach(f -> trace(program, state, who + "cell ", f, known));
	}

	private static void trace(Program program, InterpreterState state, String who,
			InterpreterState.Field f, List<InterpreterState.Known> known) {
		System.out.println(who + String.format("%02x ", f.at()) + f.size() + " " +
			InterpreterState.nameOf(f) + " W " +
			state.users(program, f.writes(), known) + " R " +
			state.users(program, f.reads(), known));
	}

	private static void traceMeaning(Interpreter i, BytecodeOpcode o, OpcodeMeaning m,
			CellNames names) {
		System.out.println("INTERP-DOES " + i.jump() + " " + i.table() +
			String.format(" %02x ", o.opcode()) + (m == null ? "-"
					: m.verb() + ": " + m.fullText(names.of(o)) +
						(m.isWhole() ? "" : " [not worked out: " + m.gapText() + "]")));
	}

	private static void commentLookAhead(Program program, Interpreter i,
			BytecodeStreamWriter writer) {
		String who = "bytecode look-ahead of " +
			(i.name() != null ? i.name() : "table " + i.table());
		String handled = i.opcodes()
				.stream()
				.filter(o -> writer.meaningOf(o) != null && writer.meaningOf(o).ahead() != null)
				.map(o -> String.format(Locale.ROOT, "%02x", o.opcode()))
				.collect(Collectors.joining(" "));
		BytecodeStreamWriter.refresh(program, i.ahead().stream().fetch(), CommentType.PRE,
			who + ": deals with " + handled + ", skips the other opcodes (grm-m36q.17)", who + ":");
	}

	/** One comment per handler: a handler can serve several opcodes. */
	private void commentHandlers(Program program, Interpreter i, BytecodeStreamWriter writer,
			CellNames names, MessageLog log) {
		Map<Address, List<BytecodeOpcode>> byHandler = new LinkedHashMap<>();
		for (BytecodeOpcode o : i.opcodes()) {
			byHandler.computeIfAbsent(o.handler(), h -> new ArrayList<>()).add(o);
			if (o.contradicted()) {
				AnalyzerLog.warn(this, log, "interpreter table " + i.table() + ": opcode " +
					o.title() + " is stated as " + o.length() + " bytes, but its handler at " +
					o.handler() + " takes " + o.distances().first());
			}
			if (o.skippedWrong()) {
				AnalyzerLog.info(this, "interpreter table " + i.table() + ": opcode " + o.title() +
					" takes " + o.distances().first() + " bytes, but the look-ahead at " +
					i.ahead().stream().fetch() + " skips " + o.skipped());
			}
		}
		String owner = (i.slots() ? "slot " : "opcode ");
		byHandler.forEach((handler, opcodes) -> {
			BytecodeOpcode first = opcodes.get(0);
			String more = opcodes.size() > 1 ? " and " + (opcodes.size() - 1) + " more" : "";
			String who = owner + first.title() + more + " of " +
				(i.name() != null ? i.name() : "table " + i.table());
			OpcodeMeaning m = writer.meaningOf(first);
			String does = m == null ? "" : m.text(names.of(first));
			StringBuilder sb = new StringBuilder(who + ": " + first.describe());
			if (!does.isEmpty()) {
				sb.append(opcodes.size() > 1 ? "\n" + first.title() + " does: " : "\ndoes: ")
						.append(does);
			}
			if (m != null && !m.isWhole()) {
				sb.append("\nnot worked out: ").append(m.gapText());
			}
			for (BytecodeOpcode o : opcodes) {
				OpcodeMeaning own = writer.meaningOf(o);
				if (own != null && own.ahead() != null) {
					sb.append('\n').append(opcodes.size() > 1 ? o.title() + " " : "")
							.append(own.aheadText(names.of(o)));
				}
			}
			BytecodeStreamWriter.refresh(program, handler, CommentType.PRE,
				sb.append(" (grm-m36q.1)").toString(), who + ":");
		});
	}

	/** The comment for {@code i}. */
	static String describe(Interpreter i) {
		StringBuilder sb = new StringBuilder(PREFIX);
		sb.append(i.name() == null ? "" : i.name() + ", ").append("table ").append(i.table());
		if (i.highTable().subtract(i.table()) != 1) {
			sb.append(" (high bytes at ").append(i.highTable()).append(')');
		}
		sb.append(", stream pointer ").append(i.stream().describe());
		// a masked byte gives slot numbers: "slot 1" may be the commands d0 to df
		String unit = i.slots() ? " slots" : " opcodes";
		sb.append(", ").append(i.opcodes().size()).append(unit);
		for (Effect e : List.of(Effect.NATIVE, Effect.NATIVE_COMPUTED, Effect.GOTO,
			Effect.RESUME)) {
			SortedSet<Integer> ops = i.opcodes(e);
			if (!ops.isEmpty()) {
				sb.append("; ").append(e.label).append(": ").append(ops.size() > MAX_LISTED
						? ops.size() + unit
						: ops.stream()
								.map(o -> String.format(Locale.ROOT, "%02x", o))
								.collect(Collectors.joining(" ")));
			}
		}
		return sb.append(LAST).toString();
	}
}
