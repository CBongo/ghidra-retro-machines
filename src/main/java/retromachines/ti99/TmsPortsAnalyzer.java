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
package retromachines.ti99;

import java.io.IOException;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.function.IntUnaryOperator;

import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.FileDataTypeManager;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

import retromachines.descriptor.DescriptorResources;
import retromachines.support.AnalyzerCommentRecord;
import retromachines.support.AnalyzerGates;
import retromachines.support.AnalyzerLog;

/**
 * Says what constant accesses to the TI-99/4A's ports do (bead grm-1.12.13), in a comment at the end
 * of the line: the video RAM address or video register after its second byte, the GROM address, the
 * CRU bit, the tone. {@link TmsConstants} follows the values, {@link TmsPorts} knows the chips.
 * Where a value is not constant there is no comment.
 */
public class TmsPortsAnalyzer extends AbstractAnalyzer {

	private static final String NAME = "TI-99/4A Ports";
	private static final String DESCRIPTION =
		"Comments constant accesses to the video, GROM, sound and speech ports and to the CRU with " +
			"the address, register or bit they use (grm-1.12.13).";
	private static final String PREFIX = "port: ";
	private static final String ARCHIVE = "machines/ti994a.gdt";
	private static final String CRU_ENUM = "TI_CRU_BIT";

	public TmsPortsAnalyzer() {
		super(NAME, DESCRIPTION, AnalyzerType.INSTRUCTION_ANALYZER);
		// After TmsWorkspaceAnalyzer, which finds WP and what a BLWP changes.
		setPriority(AnalysisPriority.FUNCTION_ANALYSIS.after().after());
		setDefaultEnablement(true);
		setSupportsOneTimeAnalysis();
	}

	@Override
	public boolean canAnalyze(Program program) {
		return AnalyzerGates.isTms9900(program);
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
			throws CancelledException {
		Map<Integer, String> bits = cruBits(log);
		Map<Address, Integer> entries = new HashMap<>();
		Register wp = program.getRegister("WP");
		for (Function f : program.getFunctionManager().getFunctions(true)) {
			var v = program.getProgramContext().getValue(wp, f.getEntryPoint(), false);
			if (v != null) {
				entries.put(f.getEntryPoint(), v.intValue());
			}
		}
		TmsWorkspaces spaces = new TmsWorkspaces(program, entries);
		int comments = 0;
		for (TmsWorkspaces.Routine r : spaces.routines()) {
			monitor.checkCancelled();
			Map<Address, String> found = new Follow(program, r, bits).run(monitor);
			for (Instruction ins : program.getListing().getInstructions(r.function.getBody(), true)) {
				Address at = ins.getAddress();
				String text = found.get(at);
				if (text == null) {
					AnalyzerCommentRecord.withdrawOwn(program, at, CommentType.EOL, PREFIX);
				}
				else if (AnalyzerCommentRecord.replaceOwn(program, at, CommentType.EOL, PREFIX + text,
					PREFIX)) {
					comments++;
				}
			}
		}
		if (comments > 0) {
			AnalyzerLog.info(this, comments + " constant port access(es) have a comment");
		}
		return true;
	}

	private Map<Integer, String> cruBits(MessageLog log) {
		Map<Integer, String> bits = new HashMap<>();
		FileDataTypeManager archive;
		try {
			archive = DescriptorResources.openGdt(ARCHIVE);
		}
		catch (IOException e) {
			AnalyzerLog.warn(this, log, "CRU bits have no names: " + e.getMessage());
			return bits;
		}
		try {
			List<DataType> types = new ArrayList<>();
			archive.findDataTypes(CRU_ENUM, types);
			for (DataType t : types) {
				if (t instanceof ghidra.program.model.data.Enum e) {
					for (long v : e.getValues()) {
						bits.put((int) v, e.getName(v));
					}
				}
			}
		}
		finally {
			archive.close();
		}
		return bits;
	}

	/** What is known before one instruction. */
	private record State(TmsConstants values, TmsPorts ports) {
		State copy() {
			return new State(new TmsConstants(values), new TmsPorts(ports));
		}

		boolean join(State other) {
			boolean changed = values.join(other.values);
			changed |= ports.join(other.ports);
			return changed;
		}
	}

	/** One function, followed until nothing changes. */
	private static final class Follow {
		private final Program program;
		private final TmsWorkspaces.Routine routine;
		private final Map<Integer, String> bits;
		private final Map<Address, State> before = new TreeMap<>();
		private final Deque<Address> todo = new ArrayDeque<>();

		Follow(Program program, TmsWorkspaces.Routine routine, Map<Integer, String> bits) {
			this.program = program;
			this.routine = routine;
			this.bits = bits;
		}

		Map<Address, String> run(TaskMonitor monitor) throws CancelledException {
			// Any place that is reached from outside starts with nothing known.
			for (Address a : routine.starts()) {
				reach(a, new State(new TmsConstants(), new TmsPorts()));
			}
			while (!todo.isEmpty()) {
				monitor.checkCancelled();
				Address at = todo.pop();
				State now = before.get(at).copy();
				Instruction ins = program.getListing().getInstructionAt(at);
				if (ins == null || step(ins, now) == null) {
					continue;
				}
				Address next = ins.getFallThrough();
				if (next != null) {
					reach(next, now);
				}
				if (!ins.getFlowType().isCall()) {
					for (Address to : ins.getFlows()) {
						reach(to, now);
					}
				}
			}
			// Only now are the states final: a loop can take back what its first pass knew.
			Map<Address, String> found = new HashMap<>();
			before.forEach((at, state) -> {
				String text = step(program.getListing().getInstructionAt(at), state.copy());
				if (text != null && !text.isEmpty()) {
					found.put(at, text);
				}
			});
			return found;
		}

		private void reach(Address to, State now) {
			if (!routine.function.getBody().contains(to) ||
				program.getListing().getInstructionAt(to) == null) {
				return;
			}
			State had = before.get(to);
			if (had == null) {
				before.put(to, now.copy());
				todo.push(to);
			}
			else if (had.join(now)) {
				todo.push(to);
			}
		}

		/** Does one instruction to {@code now}; returns its comment, "" for none, null if it is no code. */
		private String step(Instruction ins, State now) {
			TmsCode c = TmsWorkspaces.decode(program, ins);
			if (c == null) {
				return null;
			}
			now.values.workspace(routine.at(ins.getAddress()));
			if (c.isBlwp()) {
				now.values.afterBlwp(writtenBy(ins));
				now.ports.afterCall();
				return "";
			}
			if (c.isBl() || ins.getFlowType().isCall()) {
				now.values.forget();
				now.ports.afterCall();
				return "";
			}
			String cru = TmsPorts.cru(c, now.values.register(12), bits::get);
			int read = now.values.fixedRead(c);
			TmsConstants.Store store = now.values.step(c, rom(ins.getAddress()));
			if (read >= 0) {
				now.ports.read(read);
			}
			String text = store == null ? null : now.ports.write(store);
			return cru != null ? cru : text != null ? text : "";
		}

		/** The caller's registers that a BLWP changes, as TmsWorkspaceAnalyzer marked them. */
		private int writtenBy(Instruction blwp) {
			if (routine.at(blwp.getAddress()) == TmsWorkspaces.UNKNOWN || blwp.getFlows().length +
				program.getReferenceManager().getReferencesFrom(blwp.getAddress()).length == 0) {
				return 0xFFFF;
			}
			int written = 0;
			for (int n = 0; n < 16; n++) {
				var v = blwp.getValue(program.getRegister("cw" + n), false);
				written |= v != null && v.signum() != 0 ? 1 << n : 0;
			}
			return written;
		}

		private IntUnaryOperator rom(Address near) {
			return at -> {
				Address a = near.getNewAddress(at);
				MemoryBlock b = program.getMemory().getBlock(a);
				if (b == null || !b.isInitialized() || b.isWrite()) {
					return TmsConstants.UNKNOWN;
				}
				try {
					return b.getByte(a) & 0xFF;
				}
				catch (MemoryAccessException e) {
					return TmsConstants.UNKNOWN;
				}
			};
		}
	}
}
