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

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.lang.Register;
import ghidra.program.model.lang.RegisterValue;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.util.exception.CancelledException;
import ghidra.util.exception.InvalidInputException;
import ghidra.util.task.TaskMonitor;

import retromachines.support.AnalyzerCommentRecord;
import retromachines.support.AnalyzerLog;
import retromachines.descriptor.DescriptorHints;
import retromachines.w65816.W65816TrackedDbr;
/**
 * Seeds the entry points an SA-1 cartridge sets through registers (bead grm-9nxj.80). The SA-1
 * takes its reset, NMI and IRQ vectors from {@code $2203}, {@code $2205} and {@code $2207}, which
 * the main CPU writes at boot, so no vector in the ROM names its code:
 * <pre>
 * LDX #$8BF4 / STX $2203 / STZ $2200      ; Kirby Super Star, $00:00EF
 * </pre>
 * {@code $220C} and {@code $220E} replace the main CPU's own NMI and IRQ vectors the same way and
 * are seeded too; a routine they reach must not be taken for SA-1-only code.
 *
 * <p>Recognized: a constant stored by one 16-bit store, or by two 8-bit stores in one straight
 * line. The store may be indexed when the index register holds a straight-line constant, and
 * direct-page when DP is known (grm-9nxj.81, Super Mario RPG, {@code $00:8209}):
 * <pre>
 * LDX #$2200 / REP #$20 / LDA #$FFA0 / STA $03,X / LDA #$0008 / STA $05,X
 * </pre>
 * Anything else (a table, a computed value) is left alone. The vectors run in bank $00. An SA-1
 * vector below {@code $0800} points into I-RAM, at a {@code JML} stub the main CPU writes there;
 * the stub's destination is seeded instead ({@link SnesTrampolineScanner#iramStub}); likewise a
 * main CPU replacement vector below {@code $2000} and its low-RAM stub. The SA-1's
 * reset starts in emulation mode; the interrupts are taken as native, M and X 8-bit, the
 * assumption {@link SnesRomLoader} makes for the ROM's own vectors.
 */
public class SnesSa1EntryAnalyzer extends AbstractAnalyzer {

	private static final String NAME = "SNES SA-1 Entry Points";
	private static final String DESCRIPTION =
		"Seeds the SA-1's reset, NMI and IRQ handlers, and the main CPU handlers the SA-1 " +
			"replaces, from the constant stores to their vector registers (grm-9nxj.80).";

	/** How far back an 8-bit store's other half may be. */
	private static final int PAIR_LOOKBACK = 8;
	/** SA-1 vectors below this point into I-RAM. */
	private static final int IRAM_SIZE = 0x800;
	/** Main CPU replacement vectors below this point into low (work) RAM. */
	private static final int LOW_RAM_SIZE = 0x2000;
	/** The most I-RAM stub destinations seeded per vector store. */
	private static final int MAX_STUB_TARGETS = 16;

	/** A vector register pair. */
	private enum Vector {
		SA1_RESET(0x2203, true, true),
		SA1_NMI(0x2205, true, false),
		SA1_IRQ(0x2207, true, false),
		SCPU_NMI(0x220c, false, false),
		SCPU_IRQ(0x220e, false, false);

		final int register;
		final boolean sa1;
		final boolean reset;

		Vector(int register, boolean sa1, boolean reset) {
			this.register = register;
			this.sa1 = sa1;
			this.reset = reset;
		}

		static Vector of(int register) {
			for (Vector v : values()) {
				if (register == v.register || register == v.register + 1) {
					return v;
				}
			}
			return null;
		}
	}

	/** One store to a vector register: the register, its width in bytes and the constant. */
	private record Store(int register, int width, int value) {}

	public SnesSa1EntryAnalyzer() {
		super(NAME, DESCRIPTION, AnalyzerType.INSTRUCTION_ANALYZER);
		setPriority(AnalysisPriority.REFERENCE_ANALYSIS.after().after());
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
		for (Instruction in : program.getListing().getInstructions(set, true)) {
			monitor.checkCancelled();
			Store s = store(program, in);
			Vector v = s == null ? null : Vector.of(s.register());
			if (v == null) {
				continue;
			}
			int target = vectorValue(program, in, s, v);
			if (target >= 0) {
				seed(program, v, target, in.getMinAddress(), monitor, log);
			}
		}
		return true;
	}

	/** The 16-bit vector complete at {@code in}, or -1. */
	private static int vectorValue(Program program, Instruction in, Store s, Vector v) {
		if (s.width() == 2) {
			return s.register() == v.register ? s.value() : -1;
		}
		int other = s.register() == v.register ? v.register + 1 : v.register;
		Instruction cur = in;
		for (int i = 0; i < PAIR_LOOKBACK; i++) {
			cur = SnesTrampolineScanner.straightLineBefore(program, cur);
			if (cur == null) {
				return -1;
			}
			Store o = store(program, cur);
			if (o != null && o.width() == 1 && o.register() == other) {
				return s.register() == v.register ? o.value() << 8 | s.value()
						: s.value() << 8 | o.value();
			}
		}
		return -1;
	}

	/**
	 * The constant store {@code in} makes to a system-bank register, or null. An indexed store
	 * counts when its index is a straight-line constant; a direct-page one when DP is known.
	 */
	private static Store store(Program program, Instruction in) {
		int register;
		char from;
		try {
			int op = in.getByte(0) & 0xff;
			char index = 0;
			boolean dp = false;
			switch (op) {
				case 0x8d, 0x8f -> from = 'A';
				case 0x9c -> from = 'Z';
				case 0x8e -> from = 'X';
				case 0x8c -> from = 'Y';
				case 0x9d -> {
					from = 'A';
					index = 'X';
				}
				case 0x99 -> {
					from = 'A';
					index = 'Y';
				}
				case 0x9e -> {
					from = 'Z';
					index = 'X';
				}
				case 0x95, 0x74, 0x94 -> {
					from = op == 0x95 ? 'A' : op == 0x74 ? 'Z' : 'Y';
					index = 'X';
					dp = true;
				}
				case 0x96 -> {
					from = 'X';
					index = 'Y';
					dp = true;
				}
				default -> {
					return null;
				}
			}
			int base = dp ? in.getByte(1) & 0xff
					: (in.getByte(1) & 0xff) | (in.getByte(2) & 0xff) << 8;
			register = index == 0 ? base : indexed(program, in, base, index, dp);
			if (register < 0 || Vector.of(register) == null) {
				return null;
			}
			int bank = dp ? 0
					: op == 0x8f ? in.getByte(3) & 0xff
					: W65816TrackedDbr.at(program, in.getMinAddress());
			if (bank != W65816TrackedDbr.UNKNOWN && (bank & 0x7f) > 0x3f) {
				return null;
			}
		}
		catch (MemoryAccessException e) {
			return null;
		}
		Register flag = program.getRegister(from == 'X' || from == 'Y' ? "ctx_XF" : "ctx_MF");
		int width = SnesTrampolineScanner.widthOf(program, in, flag);
		if (width == 0) {
			return null;
		}
		Long value = from == 'Z' ? Long.valueOf(0)
				: SnesTrampolineScanner.constantBefore(program, in, from, width);
		return value == null ? null : new Store(register, width, value.intValue());
	}

	/**
	 * The 16-bit address an indexed store writes when its index register (and, for a
	 * direct-page store, DP) is known; -1 otherwise, or when the absolute form crosses a bank.
	 */
	private static int indexed(Program program, Instruction in, int base, char index,
			boolean dp) {
		int width = SnesTrampolineScanner.widthOf(program, in, program.getRegister("ctx_XF"));
		Long i = width == 0 ? null
				: SnesTrampolineScanner.constantBefore(program, in, index, width);
		if (i == null) {
			return -1;
		}
		if (!dp) {
			int ea = base + i.intValue();
			return ea > 0xffff ? -1 : ea;
		}
		int d = registerAt(program, "DP", in.getMinAddress());
		if (d < 0) {
			return -1;
		}
		// Emulation mode with DL = 0 wraps dp,X inside the direct page; otherwise bank 0 wraps.
		if (registerAt(program, "ctx_EF", in.getMinAddress()) == 1 && (d & 0xff) == 0) {
			return d | ((base + i.intValue()) & 0xff);
		}
		return (d + base + i.intValue()) & 0xffff;
	}

	/** A register's value in the program context at {@code at}, or -1 when unknown. */
	private static int registerAt(Program program, String name, Address at) {
		Register r = program.getRegister(name);
		if (r == null) {
			return -1;
		}
		RegisterValue v = program.getProgramContext().getRegisterValue(r, at);
		return v != null && v.hasValue() ? v.getUnsignedValue().intValue() : -1;
	}

	private void seed(Program program, Vector v, int target, Address site, TaskMonitor monitor,
			MessageLog log) {
		boolean iram = v.sa1 && target < IRAM_SIZE;
		if (iram || (!v.sa1 && target < LOW_RAM_SIZE)) {
			List<String> notes = new ArrayList<>();
			List<Address> dests = iram
					? SnesTrampolineScanner.iramStub(program, target, v.name(), notes)
					: SnesTrampolineScanner.lowRamStub(program, target, v.name(), notes);
			notes.forEach(n -> AnalyzerLog.info(this, n));
			if (dests.size() > MAX_STUB_TARGETS) {
				AnalyzerLog.info(this, String.format("%s: %d I-RAM stub destinations (more " +
					"than %d); none seeded", v, dests.size(), MAX_STUB_TARGETS));
				return;
			}
			String via = iram ? String.format(" via the I-RAM stub at $%04X", 0x3000 + target)
					: String.format(" via the low-RAM stub at $%04X", target);
			for (Address dest : dests) {
				seedAt(program, v, dest, site, via, monitor, log);
			}
			return;
		}
		if (target >= 0xffe0) {
			AnalyzerLog.info(this, String.format("%s vector $%04X set at %s is not in ROM", v,
				target, site));
			return;
		}
		seedAt(program, v, site.getAddressSpace().getAddress(target), site, "", monitor, log);
	}

	/**
	 * Seeds {@code entry} as the handler of {@code v}; {@code via} names the I-RAM stub the
	 * vector reaches it through, or is empty.
	 */
	private void seedAt(Program program, Vector v, Address entry, Address site, String via,
			TaskMonitor monitor, MessageLog log) {
		MemoryBlock block = program.getMemory().getBlock(entry);
		if (block == null || !block.getName().startsWith("ROM_")) {
			AnalyzerLog.info(this, String.format("%s handler %s set at %s%s is not in ROM", v,
				entry, site, via));
			return;
		}
		if (v.sa1 && !SnesSa1.entries(program).contains(entry)) {
			SnesSa1.addEntry(program, entry);
		}
		else if (program.getSymbolTable().isExternalEntryPoint(entry)) {
			return;
		}
		AnalyzerLog.info(this, v + " vector -> " + entry + " (set at " + site + via + ")");
		label(program, v, entry, log);
		program.getSymbolTable().addExternalEntryPoint(entry);
		if (program.getListing().getInstructionAt(entry) == null) {
			SnesRomLoader.stampModeContext(program, entry, !v.reset, log);
			new DisassembleCommand(entry, null, true).applyTo(program, monitor);
		}
		if (program.getFunctionManager().getFunctionAt(entry) == null) {
			new CreateFunctionCmd(entry).applyTo(program, monitor);
		}
		AnalyzerCommentRecord.set(program, entry, CommentType.PRE,
			String.format("%s handler: vector register $%04X is set at %s%s (grm-9nxj.80)", v,
				v.register, site, via));
		if (!v.reset) {
			Set<Address> async =
				new LinkedHashSet<>(DescriptorHints.parseAsyncEntryPoints(program));
			async.add(entry);
			program.getOptions(Program.PROGRAM_INFO).setString(
				DescriptorHints.ASYNC_ENTRY_POINTS_PROPERTY,
				DescriptorHints.formatAsyncEntryPoints(async));
		}
	}

	private static void label(Program program, Vector v, Address entry, MessageLog log) {
		Symbol existing = program.getSymbolTable().getPrimarySymbol(entry);
		if (existing != null && existing.getSource() != SourceType.DEFAULT) {
			return;
		}
		try {
			boolean taken = program.getSymbolTable().getSymbols(v.name()).hasNext();
			program.getSymbolTable().createLabel(entry,
				taken ? String.format("%s_%06x", v, entry.getOffset()) : v.name(),
				SourceType.ANALYSIS);
		}
		catch (InvalidInputException e) {
			log.appendMsg(NAME + ": could not label " + entry + ": " + e.getMessage());
		}
	}
}
