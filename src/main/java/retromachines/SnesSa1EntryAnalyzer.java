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
package retromachines;

import java.util.LinkedHashSet;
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
 * line. Anything else (a table, a computed value) is left alone. The vectors run in bank $00. The
 * SA-1's reset starts in emulation mode; the interrupts are taken as native, M and X 8-bit, the
 * assumption {@link SnesRomLoader} makes for the ROM's own vectors.
 */
public class SnesSa1EntryAnalyzer extends AbstractAnalyzer {

	private static final String NAME = "SNES SA-1 Entry Points";
	private static final String DESCRIPTION =
		"Seeds the SA-1's reset, NMI and IRQ handlers, and the main CPU handlers the SA-1 " +
			"replaces, from the constant stores to their vector registers (grm-9nxj.80).";

	/** How far back an 8-bit store's other half may be. */
	private static final int PAIR_LOOKBACK = 8;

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

	/** The constant store {@code in} makes to a system-bank register, or null. */
	private static Store store(Program program, Instruction in) {
		int register;
		char from;
		try {
			int op = in.getByte(0) & 0xff;
			switch (op) {
				case 0x8d, 0x8f -> from = 'A';
				case 0x9c -> from = 'Z';
				case 0x8e -> from = 'X';
				case 0x8c -> from = 'Y';
				default -> {
					return null;
				}
			}
			register = (in.getByte(1) & 0xff) | (in.getByte(2) & 0xff) << 8;
			if (Vector.of(register) == null) {
				return null;
			}
			int bank = op == 0x8f ? in.getByte(3) & 0xff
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

	private void seed(Program program, Vector v, int target, Address site, TaskMonitor monitor,
			MessageLog log) {
		Address entry = site.getAddressSpace().getAddress(target);
		MemoryBlock block = program.getMemory().getBlock(entry);
		if (block == null || !block.getName().startsWith("ROM_") || target >= 0xffe0) {
			AnalyzerLog.info(this, String.format("%s vector $%04X set at %s is not in ROM", v,
				target, site));
			return;
		}
		if (v.sa1 && !SnesSa1.entries(program).contains(entry)) {
			SnesSa1.addEntry(program, entry);
		}
		else if (program.getSymbolTable().isExternalEntryPoint(entry)) {
			return;
		}
		AnalyzerLog.info(this, v + " vector -> " + entry + " (set at " + site + ")");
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
			String.format("%s handler: vector register $%04X is set at %s (grm-9nxj.80)", v,
				v.register, site));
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
