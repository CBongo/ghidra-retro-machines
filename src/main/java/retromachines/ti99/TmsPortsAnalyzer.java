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
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.function.IntUnaryOperator;
import java.util.stream.Collectors;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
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
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.util.exception.CancelledException;
import ghidra.util.exception.InvalidInputException;
import ghidra.util.task.TaskMonitor;

import retromachines.descriptor.DescriptorHints;
import retromachines.descriptor.DescriptorResources;
import retromachines.support.AnalyzerCommentRecord;
import retromachines.support.AnalyzerGates;
import retromachines.support.AnalyzerLog;

/**
 * Says what constant accesses to the TI-99/4A's ports do (bead grm-1.12.13), in a comment at the end
 * of the line: the video RAM address or video register after its second byte, the GROM address, the
 * CRU bit, the tone. {@link TmsConstants} follows the values, {@link TmsPorts} knows the chips.
 * Where a value is not constant there is no comment.
 * <p>
 * Most programs give the address to a small routine. So a call is followed into the routine with what
 * is known at the call, and gets the comment itself (bead grm-1.12.24). Text that a call is given is typed.
 */
public class TmsPortsAnalyzer extends AbstractAnalyzer {

	private static final String NAME = "TI-99/4A Ports";
	private static final String DESCRIPTION =
		"Comments constant accesses to the video, GROM, sound and speech ports and to the CRU with " +
			"the address, register or bit they use, and makes a function of the routine in the " +
			"interrupt hook (grm-1.12.13).";
	private static final String PREFIX = "port: ";
	private static final String ARCHIVE = "machines/ti994a.gdt";
	private static final String CRU_ENUM = "TI_CRU_BIT";
	private static final int MOST_IN_A_CALL = 3;
	private static final String HOOK_NAME = "interrupt_hook";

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
		Map<Address, String> found = new HashMap<>();
		Map<Address, List<Access>> calls = new HashMap<>();
		Map<Address, Address> hooks = new TreeMap<>();
		Map<Address, Integer> texts = new TreeMap<>();
		for (TmsWorkspaces.Routine r : spaces.routines()) {
			monitor.checkCancelled();
			new Follow(program, r, bits, found, calls, hooks, texts).run(monitor);
		}
		Map<Address, String> atCalls = new HashMap<>();
		calls.forEach((at, accesses) -> {
			String text = describe(accesses.stream().filter(a -> !a.isKnown(found, calls)).toList());
			if (text != null) {
				atCalls.put(at, text);
			}
		});
		found.putAll(atCalls);
		int comments = 0;
		for (TmsWorkspaces.Routine r : spaces.routines()) {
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
		calls.values()
				.stream()
				.flatMap(List::stream)
				.filter(a -> a.hook > 0)
				.forEach(a -> hooks.putIfAbsent(a.at.getNewAddress(a.hook), a.at));
		for (Map.Entry<Address, Address> e : hooks.entrySet()) {
			seed(program, e.getKey(), e.getValue(), monitor);
		}
		texts.forEach((at, length) -> TiStringAnalyzer.ofLength(program, at, length));
		if (comments > 0) {
			AnalyzerLog.info(this, comments + " constant port access(es) have a comment");
		}
		return true;
	}

	/** Makes a function of the routine that {@code site} stores in the interrupt hook (grm-1.12.15). */
	private void seed(Program program, Address entry, Address site, TaskMonitor monitor) {
		Set<Address> async = new LinkedHashSet<>(DescriptorHints.parseAsyncEntryPoints(program));
		if (async.contains(entry) || (entry.getOffset() & 1) != 0) {
			return;
		}
		Listing listing = program.getListing();
		if (listing.getInstructionAt(entry) == null) {
			MemoryBlock b = program.getMemory().getBlock(entry);
			if (b == null || !b.isInitialized() || listing.getInstructionContaining(entry) != null ||
				listing.getDefinedDataContaining(entry) != null) {
				AnalyzerLog.info(this, "interrupt hook routine " + entry + ", set at " + site +
					", is not code that can be disassembled");
				return;
			}
			new DisassembleCommand(entry, null, true).applyTo(program, monitor);
			if (listing.getInstructionAt(entry) == null) {
				return;
			}
		}
		program.getSymbolTable().addExternalEntryPoint(entry);
		if (program.getFunctionManager().getFunctionAt(entry) == null) {
			new CreateFunctionCmd(entry).applyTo(program, monitor);
		}
		Symbol had = program.getSymbolTable().getPrimarySymbol(entry);
		if (had == null || had.getSource() == SourceType.DEFAULT) {
			boolean taken = program.getSymbolTable().getSymbols(HOOK_NAME).hasNext();
			try {
				program.getSymbolTable().createLabel(entry,
					taken ? String.format("%s_%04x", HOOK_NAME, entry.getOffset()) : HOOK_NAME,
					SourceType.ANALYSIS);
			}
			catch (InvalidInputException e) {
				throw new IllegalStateException(e);
			}
		}
		AnalyzerCommentRecord.set(program, entry, CommentType.PRE,
			"The console calls this at every video interrupt, with WP = >83E0: USER_INT_HOOK (>83C4) is " +
				"set at " + site + " (grm-1.12.15)");
		async.add(entry);
		program.getOptions(Program.PROGRAM_INFO).setString(DescriptorHints.ASYNC_ENTRY_POINTS_PROPERTY,
			DescriptorHints.formatAsyncEntryPoints(async));
		AnalyzerLog.info(this, "interrupt hook routine " + entry + ", set at " + site);
	}

	/**
	 * What a call does to the ports: the accesses in the called routine that are constant because of
	 * this caller, or null.
	 */
	private static String describe(List<Access> accesses) {
		Set<String> texts = new LinkedHashSet<>();
		for (Access a : accesses) {
			texts.add(a.text);
		}
		if (texts.isEmpty()) {
			return null;
		}
		String all = texts.stream().limit(MOST_IN_A_CALL).collect(Collectors.joining("; "));
		return texts.size() > MOST_IN_A_CALL ? all + "; ..." : all;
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

	/**
	 * A constant port access in a called routine.
	 *
	 * @param hook the interrupt hook routine that it sets, or a number that is not above 0
	 * @param via the calls that led to it inside that routine, innermost first
	 */
	private record Access(Address at, String text, int hook, List<Address> via) {
		Access through(Address call) {
			List<Address> longer = new ArrayList<>(via);
			longer.add(call);
			return new Access(at, text, hook, longer);
		}

		/** Whether a comment further in, at the access or at one of the calls to it, says this already. */
		boolean isKnown(Map<Address, String> found, Map<Address, List<Access>> calls) {
			return text.equals(found.get(at)) || via.stream()
					.anyMatch(call -> calls.getOrDefault(call, List.of())
							.stream()
							.anyMatch(a -> a.at.equals(at) && a.text.equals(text)));
		}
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
		private final Map<Address, String> found;
		private final Map<Address, List<Access>> calls;
		private final Map<Address, Address> hooks;
		/** The bytes that calls were given in R1, and how many in R2. */
		private final Map<Address, Integer> texts;
		/** What the last {@link #plain} instruction stored in the interrupt hook, or not above 0. */
		private int hook;

		Follow(Program program, TmsWorkspaces.Routine routine, Map<Integer, String> bits,
				Map<Address, String> found, Map<Address, List<Access>> calls,
				Map<Address, Address> hooks, Map<Address, Integer> texts) {
			this.program = program;
			this.routine = routine;
			this.bits = bits;
			this.found = found;
			this.calls = calls;
			this.hooks = hooks;
			this.texts = texts;
		}

		void run(TaskMonitor monitor) throws CancelledException {
			// Any place that is reached from outside starts with nothing known.
			for (Address a : routine.starts()) {
				reach(a, new State(new TmsConstants(), new TmsPorts()));
			}
			while (!todo.isEmpty()) {
				monitor.checkCancelled();
				Address at = todo.pop();
				State now = before.get(at).copy();
				Instruction ins = program.getListing().getInstructionAt(at);
				if (ins == null || step(ins, now, null) == null) {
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
			before.forEach((at, state) -> {
				text(at, state.values);
				List<Access> inside = new ArrayList<>();
				String text = step(program.getListing().getInstructionAt(at), state.copy(), inside);
				if (hook > 0 && inside.isEmpty()) {
					hooks.putIfAbsent(at.getNewAddress(hook), at);
				}
				if (!inside.isEmpty()) {
					calls.put(at, inside);
				}
				if (text != null && !text.isEmpty()) {
					found.put(at, text);
				}
			});
		}

		/**
		 * VMBW and its like take the address of the bytes in R1 and their number in R2. Whether they are text is
		 * for {@link TiText} to say (bead grm-1.12.16).
		 */
		private void text(Address at, TmsConstants values) {
			Instruction ins = program.getListing().getInstructionAt(at);
			int from = values.register(1);
			int length = values.register(2);
			if (ins.getFlowType().isCall() && from > 0 && length > 0 && length <= TiText.LONGEST) {
				texts.putIfAbsent(at.getNewAddress(from), length);
			}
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

		/**
		 * Does one instruction to {@code now}.
		 *
		 * @param inside gets the port accesses of a called routine; may be null
		 * @return its comment, "" for none, null if it is no code
		 */
		private String step(Instruction ins, State now, List<Access> inside) {
			Address at = ins.getAddress();
			TmsCode c = TmsWorkspaces.decode(program, ins);
			if (c == null) {
				return null;
			}
			hook = 0;
			now.values.workspace(routine.at(at));
			if (c.isBlwp() || c.isBl()) {
				if (!new Call(inside).follow(c, at, now)) {
					if (c.isBlwp()) {
						now.values.afterBlwp(writtenBy(ins));
					}
					else {
						now.values.forget();
					}
					now.ports.afterCall();
				}
				return "";
			}
			if (ins.getFlowType().isCall()) {
				now.values.forget();
				now.ports.afterCall();
				return "";
			}
			return plain(c, at, now);
		}

		/** An instruction that is no call. */
		private String plain(TmsCode c, Address at, State now) {
			String cru = TmsPorts.cru(c, now.values.register(12), bits::get);
			int read = now.values.fixedRead(c);
			TmsConstants.Store store = now.values.step(c, rom(at));
			if (read >= 0) {
				now.ports.read(read);
			}
			hook = store != null && store.address() == TmsPorts.INTERRUPT_HOOK ? store.word() : 0;
			String text = store == null ? null : now.ports.write(store);
			return cru != null ? cru : text != null ? text : "";
		}

		/**
		 * Runs a called routine with what the caller knows. It works by address, whatever functions the
		 * code belongs to, and gives up when the routine is long, or when it is not certain that it
		 * goes back to the caller.
		 */
		private final class Call {
			private static final int MOST_DEPTH = 3;
			private static final int MOST_CODE = 96;
			private static final int MOST_STEPS = 4000;
			/** The words after a call that a routine can take as arguments. */
			private static final int MOST_INLINE = 16;

			private final List<Access> accesses;
			private int steps;

			Call(List<Access> accesses) {
				this.accesses = accesses;
			}

			/** Returns whether it could be followed; {@code now} is then the state after the call. */
			boolean follow(TmsCode c, Address at, State now) {
				List<Access> made = new ArrayList<>();
				State after = enter(c, at, now, 1, made);
				if (after == null) {
					return false;
				}
				hook = 0;
				now.values.become(after.values);
				now.ports.become(after.ports);
				if (accesses != null) {
					accesses.addAll(made);
				}
				return true;
			}

			private State enter(TmsCode c, Address at, State now, int depth, List<Access> made) {
				int back = (int) at.getOffset() + c.length();
				int caller = now.values.workspace();
				int target = c.target();
				if (target < 0 || depth > MOST_DEPTH) {
					return null;
				}
				State start = now.copy();
				if (c.isBl()) {
					start.values.setRegister(TmsCode.LINK, back);
					return run(at.getNewAddress(target), start, back, -1, depth, made);
				}
				int wp = TmsWorkspaces.word(program, at.getNewAddress(target));
				int pc = TmsWorkspaces.word(program, at.getNewAddress(target + 2 & 0xFFFE));
				// Elsewhere the registers have no address, and the routine could not find them.
				if (wp <= 0 || pc <= 0 || !start.values.registersInPad()) {
					return null;
				}
				start.values.workspace(wp & 0xFFFE);
				start.values.setRegister(13, caller);
				start.values.setRegister(14, back);
				start.values.setRegister(15, TmsConstants.UNKNOWN);
				State after =
					run(at.getNewAddress(pc & 0xFFFE), start, back, caller, depth, made);
				if (after != null) {
					after.values.workspace(caller);
				}
				return after;
			}

			/** Follows the code to its returns, and gives what is known at all of them, or null. */
			private State run(Address entry, State start, int back, int caller, int depth,
					List<Access> made) {
				Map<Address, State> states = new TreeMap<>();
				Deque<Address> open = new ArrayDeque<>();
				states.put(entry, start);
				open.push(entry);
				while (!open.isEmpty()) {
					Address at = open.pop();
					Instruction ins = program.getListing().getInstructionAt(at);
					State now = states.get(at).copy();
					if (ins == null || ++steps > MOST_STEPS || states.size() > MOST_CODE) {
						return null;
					}
					List<Address> next = one(ins, now, back, caller, depth, new ArrayList<>());
					if (next == null) {
						return null;
					}
					for (Address to : next) {
						State had = states.get(to);
						if (had == null) {
							states.put(to, now.copy());
							open.push(to);
						}
						else if (had.join(now)) {
							open.push(to);
						}
					}
				}
				State end = null;
				for (Map.Entry<Address, State> e : states.entrySet()) {
					Instruction ins = program.getListing().getInstructionAt(e.getKey());
					State now = e.getValue().copy();
					List<Address> next = one(ins, now, back, caller, depth, made);
					if (next == null) {
						return null;
					}
					if (next.isEmpty()) {
						if (end == null) {
							end = now;
						}
						else {
							end.join(now);
						}
					}
				}
				return end;
			}

			/** One instruction: where it goes, nowhere if it returns, or null if that is not certain. */
			private List<Address> one(Instruction ins, State now, int back, int caller, int depth,
					List<Access> made) {
				Address at = ins.getAddress();
				TmsCode c = TmsWorkspaces.decode(program, ins);
				if (c == null) {
					return null;
				}
				List<Address> next = new ArrayList<>();
				if (ins.getFallThrough() != null) {
					next.add(ins.getFallThrough());
				}
				if (c.isBl() || c.isBlwp()) {
					List<Access> inner = new ArrayList<>();
					State after = enter(c, at, now, depth + 1, inner);
					if (after == null) {
						return null;
					}
					inner.forEach(a -> made.add(a.through(at)));
					now.values.become(after.values);
					now.ports.become(after.ports);
					return next.isEmpty() ? null : next;
				}
				if (c.isRtwp()) {
					return caller >= 0 && now.values.register(13) == caller &&
						isBack(now.values.register(14), back) ? next : null;
				}
				if (c.isB() && c.target() < 0) {
					boolean returns = caller < 0 && c.source().mode() == 1 &&
						isBack(now.values.register(c.source().register()), back);
					return returns ? List.of() : null;
				}
				if (c.isLwpi()) {
					now.values.workspace(c.immediate() & 0xFFFE);
					return next;
				}
				if (ins.getFlowType().isCall() || (next.isEmpty() && ins.getFlows().length == 0)) {
					return null;
				}
				next.addAll(List.of(ins.getFlows()));
				String text = plain(c, at, now);
				if (!text.isEmpty()) {
					made.add(new Access(at, text, hook, List.of()));
				}
				return next;
			}

			private static boolean isBack(int address, int back) {
				return address >= back && address <= back + MOST_INLINE;
			}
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
