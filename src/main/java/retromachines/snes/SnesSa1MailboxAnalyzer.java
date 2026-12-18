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
package retromachines.snes;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.ContextChangeException;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Reference;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

import retromachines.support.AnalyzerCommentRecord;
import retromachines.support.AnalyzerLog;
import retromachines.dataflow.CpuRegs;
import retromachines.dataflow.PcodeShapes;
import retromachines.w65816.W65816TrackedDbr;
/**
 * Seeds the routines the main CPU hands to the SA-1 through a mailbox (bead grm-9nxj.81). The
 * SA-1 waits in a loop and jumps through a pointer cell in memory both CPUs see; the main CPU
 * posts a routine's address there. Kirby's Dream Land 3:
 * <pre>
 * SA-1, $00:82F0:   JML [$72AC]                       ; BW-RAM, the posted routine
 * main, $00:A93D:   STA $72AC / STX $72AE / ...       ; post(A = address, X = bank)
 * callers:          LDA #$9D3D / LDX #$0000 / JSL $00:A93D     (58 such call sites)
 * </pre>
 * No flow reaches a posted routine, so the SA-1 side of such a game is otherwise nearly empty.
 *
 * <p><b>The dispatch.</b> A {@code JML [abs]} or {@code JMP (abs)} in SA-1-only code
 * ({@link SnesSa1CodeAnalyzer}) whose cell is in I-RAM ({@code $3000-$37FF}, or {@code $0000-$07FF}
 * in the SA-1's view) or in the BW-RAM window ({@code $6000-$7FFF}).
 *
 * <p><b>The posts.</b> Every absolute or long store to the cell's bytes in a system bank, or
 * for a BW-RAM cell in a BW-RAM bank ({@code $40-$4F}, where Kirby's Dream Land 3's helper
 * stores under DBR {@code $40}), contributes, grouped by the straight-line run it is in; the last store to a byte in a run wins.
 * A byte is a constant when the stored register was loaded by an immediate in the same run (as
 * {@link SnesTrampolineScanner#constantBefore} reads it). It is a parameter when the run starts
 * at a function's entry and the register is not written before the store: the function is a
 * posting helper, and each call or jump to it gives the register's value as a straight-line
 * constant before the call. A run that does not supply every byte, or a call site whose register
 * is not a constant, posts nothing, and so does a pointer of all {@code $00} or all {@code $FF}
 * bytes (a cleared cell). Which BW-RAM block the window shows ({@code $2224}/{@code $2225})
 * is not modelled: the cell is matched by its 16-bit address, which is right when the window
 * shows the block holding that offset (Kirby's Dream Land 3 maps block 3, so {@code $00:72AC}
 * is {@code $40:72AC}).
 *
 * <p><b>The seed.</b> Each posted ROM address becomes an SA-1 entry and a function, decoded in
 * the mode (E, M, X) the dispatch instruction runs in, since the jump does not change it.
 */
public class SnesSa1MailboxAnalyzer extends AbstractAnalyzer {

	private static final String NAME = "SNES SA-1 Mailbox";
	private static final String DESCRIPTION =
		"Seeds the routines the main CPU posts to an SA-1 dispatch through a pointer cell in " +
			"shared memory (grm-9nxj.81).";

	/** How far back from a store a parameter's function entry may be. */
	private static final int LOOKBACK = 16;
	/** The most routines seeded per dispatch. */
	private static final int MAX_TARGETS = 512;

	/** A posted routine and one store or call site that posted it. */
	record Post(Address dest, Address site) {}

	/** Where one byte of the cell comes from: a constant, or a register at a helper's entry. */
	private record Src(Long value, char reg, int shift, int width, Instruction site) {}

	public SnesSa1MailboxAnalyzer() {
		super(NAME, DESCRIPTION, AnalyzerType.INSTRUCTION_ANALYZER);
		setPriority(AnalysisPriority.LOW_PRIORITY.after().after());
		setDefaultEnablement(true);
		setSupportsOneTimeAnalysis();
	}

	@Override
	public boolean canAnalyze(Program program) {
		return SnesSa1.isSa1(program);
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
			throws CancelledException {
		for (Instruction in : program.getListing().getInstructions(SnesSa1.onlyCode(program),
			true)) {
			monitor.checkCancelled();
			int n = dispatchWidth(in);
			int cell = n == 0 ? -1 : cellOf(in);
			if (cell < 0) {
				continue;
			}
			Map<Address, Address> targets = new LinkedHashMap<>();
			for (Post p : posts(program, cell, n, in, monitor)) {
				targets.putIfAbsent(p.dest(), p.site());
			}
			if (targets.size() > MAX_TARGETS) {
				AnalyzerLog.info(this, String.format("%s: %d posted routines (more than %d); " +
					"none seeded", in.getMinAddress(), targets.size(), MAX_TARGETS));
				continue;
			}
			int seeded = 0;
			for (Map.Entry<Address, Address> t : targets.entrySet()) {
				seeded += seed(program, in, cell, t.getKey(), t.getValue(), monitor, log) ? 1 : 0;
			}
			if (seeded > 0) {
				AnalyzerLog.info(this, String.format("%s: %d posted routine(s), %d new SA-1 " +
					"entries", in.getMinAddress(), targets.size(), seeded));
			}
		}
		return true;
	}

	/** Bytes of pointer an SA-1 dispatch reads: 3 for {@code JML [abs]}, 2 for {@code JMP (abs)}. */
	private static int dispatchWidth(Instruction in) {
		try {
			int op = in.getByte(0) & 0xff;
			return op == 0xdc ? 3 : op == 0x6c ? 2 : 0;
		}
		catch (MemoryAccessException e) {
			return 0;
		}
	}

	/** The dispatch's pointer cell when it is in memory both CPUs see, or -1. */
	private static int cellOf(Instruction in) {
		try {
			int cell = (in.getByte(1) & 0xff) | (in.getByte(2) & 0xff) << 8;
			return isShared(cell) ? cell : -1;
		}
		catch (MemoryAccessException e) {
			return -1;
		}
	}

	private static boolean isShared(int a) {
		return a < 0x800 || (a >= 0x3000 && a < 0x3800) || (a >= 0x6000 && a < 0x8000);
	}

	/**
	 * The routines posted to {@code cell}, an {@code n}-byte pointer read by {@code dispatch}.
	 * Package-private for the tests.
	 */
	static List<Post> posts(Program program, int cell, int n, Instruction dispatch,
			TaskMonitor monitor) throws CancelledException {
		// The main CPU writes SA-1 low memory through its I-RAM window.
		int alias = cell < 0x800 ? cell + 0x3000 : cell;
		Map<Address, TreeMap<Integer, Src>> runs = new LinkedHashMap<>();
		for (Instruction in : program.getListing().getInstructions(true)) {
			monitor.checkCancelled();
			Src[] bytes = store(program, in, cell, alias, n);
			if (bytes == null) {
				continue;
			}
			TreeMap<Integer, Src> run =
				runs.computeIfAbsent(runStart(program, in), k -> new TreeMap<>());
			for (int i = 0; i < n; i++) {
				if (bytes[i] != null) {
					run.put(i, bytes[i]);
				}
			}
		}
		List<Post> out = new ArrayList<>();
		for (Map.Entry<Address, TreeMap<Integer, Src>> r : runs.entrySet()) {
			if (r.getValue().size() == n) {
				evaluate(program, r.getKey(), r.getValue(), n, dispatch, out);
			}
		}
		return out;
	}

	/**
	 * What a store at {@code in} writes into the cell, indexed by byte, or null when it writes
	 * none of it. A byte whose value is neither a constant nor a helper parameter is a
	 * {@code Src} with no value and no register, which spoils its run.
	 */
	private static Src[] store(Program program, Instruction in, int cell, int alias, int n) {
		int op;
		long ea;
		try {
			op = in.getByte(0) & 0xff;
			if (op != 0x8d && op != 0x8f && op != 0x8e && op != 0x8c && op != 0x9c) {
				return null;
			}
			ea = (in.getByte(1) & 0xff) | (in.getByte(2) & 0xff) << 8;
			int bank = op == 0x8f ? in.getByte(3) & 0xff
					: W65816TrackedDbr.at(program, in.getMinAddress());
			boolean bwram = bank >= 0x40 && bank <= 0x4f && cell >= 0x6000;
			if (bank != W65816TrackedDbr.UNKNOWN && (bank & 0x7f) > 0x3f && !bwram) {
				return null;
			}
		}
		catch (MemoryAccessException e) {
			return null;
		}
		int base = ea >= alias && ea < alias + n ? alias : cell;
		char reg = op == 0x8e ? 'X' : op == 0x8c ? 'Y' : op == 0x9c ? 'Z' : 'A';
		Register flag = program.getRegister(reg == 'X' || reg == 'Y' ? "ctx_XF" : "ctx_MF");
		int width = SnesTrampolineScanner.widthOf(program, in, flag);
		int k = (int) (ea - base);
		if (k + Math.max(width, 1) <= 0 || k >= n) {
			return null;
		}
		Src[] out = new Src[n];
		Long value = width == 0 ? null : reg == 'Z' ? Long.valueOf(0)
				: SnesTrampolineScanner.constantBefore(program, in, reg, width);
		boolean param = value == null && width != 0 && reg != 'Z' && entryParam(program, in, reg);
		for (int i = 0; i < Math.max(width, 1); i++) {
			if (k + i < 0 || k + i >= n) {
				continue;
			}
			out[k + i] = value != null ? new Src((value >> (8 * i)) & 0xff, reg, 0, width, in)
					: param ? new Src(null, reg, 8 * i, width, in)
					: new Src(null, (char) 0, 0, width, in);
		}
		return out;
	}

	/** Whether {@code reg} at {@code store} still holds the value it had at the function entry. */
	private static boolean entryParam(Program program, Instruction store, char reg) {
		Function f = program.getFunctionManager().getFunctionContaining(store.getMinAddress());
		if (f == null) {
			return false;
		}
		Register wide = wide(program, reg);
		Instruction cur = store;
		for (int i = 0; i < LOOKBACK; i++) {
			if (cur.getMinAddress().equals(f.getEntryPoint())) {
				return true;
			}
			Instruction prev = SnesTrampolineScanner.straightLineBefore(program, cur);
			if (prev == null || PcodeShapes.writesRegister(prev, wide)) {
				return false;
			}
			cur = prev;
		}
		return false;
	}

	private static Register wide(Program program, char reg) {
		CpuRegs regs = CpuRegs.of(program.getLanguage());
		return reg == 'A' ? regs.accWide() : reg == 'X' ? regs.x() : regs.y();
	}

	/** First instruction of the straight-line run containing {@code in}. */
	private static Address runStart(Program program, Instruction in) {
		Instruction cur = in;
		for (int step = 0; step < 64; step++) {
			Instruction prev = SnesTrampolineScanner.straightLineBefore(program, cur);
			if (prev == null) {
				break;
			}
			cur = prev;
		}
		return cur.getMinAddress();
	}

	/** Adds the routines one run posts: one if all constant, else one per helper call site. */
	private static void evaluate(Program program, Address start, TreeMap<Integer, Src> run, int n,
			Instruction dispatch, List<Post> out) {
		boolean constant = true;
		for (Src s : run.values()) {
			if (s.value() == null && s.reg() == 0) {
				return;
			}
			constant &= s.value() != null;
		}
		if (constant) {
			long[] v = new long[n];
			run.forEach((i, s) -> v[i] = s.value());
			add(out, dispatch, v, n, run.firstEntry().getValue().site().getMinAddress());
			return;
		}
		Function helper = program.getFunctionManager().getFunctionAt(start);
		if (helper == null) {
			return;
		}
		for (Reference ref : program.getReferenceManager().getReferencesTo(start)) {
			if (!ref.getReferenceType().isFlow() || ref.getReferenceType().isFallthrough()) {
				continue;
			}
			Instruction call = program.getListing().getInstructionAt(ref.getFromAddress());
			if (call == null) {
				continue;
			}
			long[] v = new long[n];
			boolean ok = true;
			for (Map.Entry<Integer, Src> e : run.entrySet()) {
				Src s = e.getValue();
				if (s.value() != null) {
					v[e.getKey()] = s.value();
					continue;
				}
				Long c = SnesTrampolineScanner.constantBefore(program, call, s.reg(), s.width());
				if (c == null) {
					ok = false;
					break;
				}
				v[e.getKey()] = (c >> s.shift()) & 0xff;
			}
			if (ok) {
				add(out, dispatch, v, n, call.getMinAddress());
			}
		}
	}

	/**
	 * Adds the post, unless every pointer byte is {@code $00} or every one {@code $FF}: the
	 * "nothing posted" values a game clears the cell to (Kirby's Dream Land 3 stores
	 * {@code $FFFF} to both halves at boot), not a routine.
	 */
	private static void add(List<Post> out, Instruction dispatch, long[] v, int n, Address site) {
		boolean zero = true;
		boolean ones = true;
		for (int i = 0; i < n; i++) {
			zero &= v[i] == 0;
			ones &= v[i] == 0xff;
		}
		if (!zero && !ones) {
			out.add(new Post(dest(dispatch, v, n), site));
		}
	}

	/** The address a pointer reads as: {@code JMP (abs)} stays in the dispatch's bank. */
	private static Address dest(Instruction dispatch, long[] v, int n) {
		AddressSpace space = dispatch.getMinAddress().getAddressSpace();
		long bank = n == 3 ? v[2] : dispatch.getMinAddress().getOffset() >> 16;
		return space.getAddress(bank << 16 | v[1] << 8 | v[0]);
	}

	private boolean seed(Program program, Instruction dispatch, int cell, Address entry,
			Address site, TaskMonitor monitor, MessageLog log) {
		MemoryBlock block = program.getMemory().getBlock(entry);
		if (block == null || !block.getName().startsWith("ROM_") ||
			SnesSa1.entries(program).contains(entry)) {
			return false;
		}
		SnesSa1.addEntry(program, entry);
		if (program.getListing().getInstructionAt(entry) == null) {
			copyMode(program, dispatch, entry, log);
			new DisassembleCommand(entry, null, true).applyTo(program, monitor);
		}
		if (program.getFunctionManager().getFunctionAt(entry) == null) {
			new CreateFunctionCmd(entry).applyTo(program, monitor);
		}
		AnalyzerCommentRecord.set(program, entry, CommentType.PRE,
			String.format("SA-1 mailbox routine: posted to $%04X at %s, run by the dispatch at " +
				"%s (grm-9nxj.81)", cell, site, dispatch.getMinAddress()));
		return true;
	}

	/** Gives {@code entry} the E, M and X the dispatch instruction runs in. */
	private static void copyMode(Program program, Instruction dispatch, Address entry,
			MessageLog log) {
		try {
			for (String name : new String[] { "ctx_EF", "ctx_MF", "ctx_XF" }) {
				Register r = program.getRegister(name);
				BigInteger v = r == null ? null : dispatch.getValue(r, false);
				if (v != null) {
					program.getProgramContext().setValue(r, entry, entry, v);
				}
			}
		}
		catch (ContextChangeException e) {
			log.appendMsg(NAME + ": could not set the mode at " + entry + ": " + e.getMessage());
		}
	}
}
