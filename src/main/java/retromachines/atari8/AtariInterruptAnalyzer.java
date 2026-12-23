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
package retromachines.atari8;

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
import ghidra.program.model.listing.CommentType;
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
import retromachines.dispatch.IndirectJumpConstantPointer;
import retromachines.support.AnalyzerCommentRecord;
import retromachines.support.AnalyzerLog;

/**
 * Marks the interrupt handlers an Atari program installs as code (bead grm-1.11.24). The OS jumps to
 * them through RAM vectors at {@code $0200-$0229}, so nothing in the program refers to them as code. A
 * program that turns the OS ROM off sets the CPU's vectors at {@code $FFFA-$FFFF} itself.
 * <p>
 * Recognized: both bytes of a vector stored as constants in one straight line, and a call of the OS
 * routine that sets a vertical blank vector safely:
 * <pre>
 * LDA #&lt;H / STA $0200 / LDA #&gt;H / STA $0201
 * LDY #&lt;H / LDX #&gt;H / LDA #7 / JSR $E45C      ; SETVBV: 6 is VVBLKI, 7 is VVBLKD
 * </pre>
 * SETVBV's other codes, 1 to 5, set timer counts. A handler that a table or a computed value names is
 * left alone, and so is one the file does not contain.
 */
public class AtariInterruptAnalyzer extends AbstractAnalyzer {

	private static final String NAME = "Atari Interrupt Handlers";
	private static final String DESCRIPTION =
		"Disassembles the interrupt handlers a program installs through SETVBV ($E45C) or by storing " +
			"constants in the OS vectors at $0200-$0229 or the CPU vectors at $FFFA-$FFFF, and makes " +
			"them functions.";

	private static final int SETVBV = 0xE45C;
	private static final int JSR = 0x20;
	private static final int JMP = 0x4C;
	/** How far back the store of a vector's other byte may be. */
	private static final int PAIR_LOOKBACK = 8;

	/** The vectors that hold code addresses, by the address of their low byte. */
	private enum Vector {
		VDSLST(0x0200),
		VPRCED(0x0202),
		VINTER(0x0204),
		VBREAK(0x0206),
		VKEYBD(0x0208),
		VSERIN(0x020A),
		VSEROR(0x020C),
		VSEROC(0x020E),
		VTIMR1(0x0210),
		VTIMR2(0x0212),
		VTIMR4(0x0214),
		VIMIRQ(0x0216),
		VVBLKI(0x0222),
		VVBLKD(0x0224),
		CDTMA1(0x0226),
		CDTMA2(0x0228),
		/** The CPU's own vectors, which a program can write once it has turned the OS ROM off. */
		NMI(0xFFFA),
		RESET(0xFFFC),
		IRQ(0xFFFE);

		final int address;

		Vector(int address) {
			this.address = address;
		}

		static Vector writtenBy(Instruction in) {
			for (Vector v : values()) {
				if (IndirectJumpConstantPointer.isDirectWriteTo(in, v.address) ||
					IndirectJumpConstantPointer.isDirectWriteTo(in, v.address + 1)) {
					return v;
				}
			}
			return null;
		}
	}

	/** Creates the analyzer. */
	public AtariInterruptAnalyzer() {
		super(NAME, DESCRIPTION, AnalyzerType.INSTRUCTION_ANALYZER);
		setPriority(AnalysisPriority.REFERENCE_ANALYSIS.after().after());
		setDefaultEnablement(true);
		setSupportsOneTimeAnalysis();
	}

	@Override
	public boolean canAnalyze(Program program) {
		return AtariProgramLoader.NAME.equals(program.getExecutableFormat());
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
			throws CancelledException {
		for (Instruction in : program.getListing().getInstructions(set, true)) {
			monitor.checkCancelled();
			Vector v = Vector.writtenBy(in);
			if (v != null) {
				seed(program, v, pair(program, v, in, monitor), in, monitor, log);
			}
			else if (callsSetvbv(in)) {
				IndirectJumpConstantPointer.Regs r = IndirectJumpConstantPointer.walkToAddress(program,
					IndirectJumpConstantPointer.runHead(program, in.getMinAddress(), monitor),
					in.getMinAddress(), monitor);
				if (r != null && r.a() != null && r.x() != null && r.y() != null &&
					(r.a() == 6 || r.a() == 7)) {
					seed(program, r.a() == 6 ? Vector.VVBLKI : Vector.VVBLKD, r.x() << 8 | r.y(), in,
						monitor, log);
				}
			}
		}
		return true;
	}

	private static boolean callsSetvbv(Instruction in) {
		int op = in.getLength() == 3 ? byteAt(in, 0) : -1;
		return (op == JSR || op == JMP) && (byteAt(in, 1) | byteAt(in, 2) << 8) == SETVBV;
	}

	private static int byteAt(Instruction in, int offset) {
		try {
			return in.getByte(offset) & 0xFF;
		}
		catch (MemoryAccessException e) {
			return -1;
		}
	}

	/** The address complete in {@code v} once {@code in} has stored its byte, or -1. */
	private static int pair(Program program, Vector v, Instruction in, TaskMonitor monitor)
			throws CancelledException {
		boolean low = IndirectJumpConstantPointer.isDirectWriteTo(in, v.address);
		Integer value = IndirectJumpConstantPointer.storedConstant(program, in, monitor);
		if (value == null) {
			return -1;
		}
		Instruction at = in;
		for (int i = 0; i < PAIR_LOOKBACK; i++) {
			Address from = at.getFallFrom();
			at = from == null ? null : program.getListing().getInstructionAt(from);
			if (at == null || at.getFlowType().isCall()) {
				return -1;
			}
			if (IndirectJumpConstantPointer.isDirectWriteTo(at, low ? v.address + 1 : v.address)) {
				Integer other = IndirectJumpConstantPointer.storedConstant(program, at, monitor);
				return other == null ? -1 : low ? other << 8 | value : value << 8 | other;
			}
		}
		return -1;
	}

	private void seed(Program program, Vector v, int target, Instruction site, TaskMonitor monitor,
			MessageLog log) {
		Address entry = target < 0 ? null : locate(program, target, site);
		if (entry == null || program.getSymbolTable().isExternalEntryPoint(entry)) {
			return;
		}
		Listing listing = program.getListing();
		if (listing.getInstructionAt(entry) == null) {
			if (listing.getInstructionContaining(entry) != null ||
				listing.getDefinedDataContaining(entry) != null) {
				AnalyzerLog.info(this, v + " handler " + entry + " set at " + site.getMinAddress() +
					" is inside something already defined");
				return;
			}
			new DisassembleCommand(entry, null, true).applyTo(program, monitor);
			if (listing.getInstructionAt(entry) == null) {
				return;
			}
		}
		AnalyzerLog.info(this, v + " -> " + entry + " (set at " + site.getMinAddress() + ")");
		label(program, v, entry, log);
		program.getSymbolTable().addExternalEntryPoint(entry);
		if (program.getFunctionManager().getFunctionAt(entry) == null) {
			new CreateFunctionCmd(entry).applyTo(program, monitor);
		}
		AnalyzerCommentRecord.set(program, entry, CommentType.PRE,
			String.format("%s handler: vector $%04X is set at %s (grm-1.11.24)", v, v.address,
				site.getMinAddress()));
		Set<Address> async = new LinkedHashSet<>(DescriptorHints.parseAsyncEntryPoints(program));
		async.add(entry);
		program.getOptions(Program.PROGRAM_INFO).setString(
			DescriptorHints.ASYNC_ENTRY_POINTS_PROPERTY,
			DescriptorHints.formatAsyncEntryPoints(async));
	}

	/**
	 * Where the program's own bytes for {@code target} are: beside the code that installs the
	 * handler, else in the base space, else in the one overlay that has them (RAM under a ROM). Null
	 * when nothing was loaded there or several overlays have it.
	 */
	private static Address locate(Program program, int target, Instruction site) {
		Address beside = site.getMinAddress().getAddressSpace().getAddress(target);
		if (loaded(program.getMemory().getBlock(beside))) {
			return beside;
		}
		Address base = program.getAddressFactory().getDefaultAddressSpace().getAddress(target);
		if (loaded(program.getMemory().getBlock(base))) {
			return base;
		}
		Address found = null;
		for (MemoryBlock b : program.getMemory().getBlocks()) {
			if (b.isOverlay() && loaded(b) && target >= b.getStart().getOffset() &&
				target <= b.getEnd().getOffset()) {
				if (found != null) {
					return null;
				}
				found = b.getStart().getAddressSpace().getAddress(target);
			}
		}
		return found;
	}

	private static boolean loaded(MemoryBlock block) {
		return block != null && block.isInitialized();
	}

	private static void label(Program program, Vector v, Address entry, MessageLog log) {
		Symbol existing = program.getSymbolTable().getPrimarySymbol(entry);
		if (existing != null && existing.getSource() != SourceType.DEFAULT) {
			return;
		}
		String name = v + "_handler";
		try {
			boolean taken = program.getSymbolTable().getSymbols(name).hasNext();
			program.getSymbolTable().createLabel(entry,
				taken ? String.format("%s_%04x", name, entry.getOffset()) : name, SourceType.ANALYSIS);
		}
		catch (InvalidInputException e) {
			log.appendMsg(NAME + ": could not label " + entry + ": " + e.getMessage());
		}
	}
}
