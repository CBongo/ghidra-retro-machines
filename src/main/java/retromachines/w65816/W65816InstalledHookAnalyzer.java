package retromachines.w65816;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.PseudoDisassembler;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.data.Undefined;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.reloc.Relocation;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

import retromachines.support.AnalyzerLog;

/**
 * Makes a function of each routine that a relocated program installs as a hook (bead grm-1.10.50).
 * <p>
 * A program patches a {@code JML} in the system's memory by storing the routine's address over the
 * operand in two words that overlap, so that nothing after the operand changes:
 *
 * <pre>
 * LDA #routine        ; relocated
 * STA vector+1
 * LDA #routine&gt;&gt;8     ; relocated, shifted by 8
 * STA vector+2
 * </pre>
 *
 * Both relocations name the routine in full, and nothing else in the program does. The stores one
 * byte apart are what tells this from a data pointer, whose words are two bytes apart. A direct-page
 * store is not taken: a 24-bit data pointer is written that way, too.
 */
public class W65816InstalledHookAnalyzer extends AbstractAnalyzer {

	private static final String NAME = "Retro 65816 Installed Hooks";
	private static final String DESCRIPTION =
		"Makes a function of a routine whose relocated address the program stores over the operand " +
			"of a JML, in two overlapping words (grm-1.10.50).";

	/** The second half follows the first within this many instructions. */
	private static final int WINDOW = 8;
	private static final int LDA_IMMEDIATE = 0xA9;
	private static final int STA_ABSOLUTE = 0x8D;
	private static final int STA_LONG = 0x8F;

	/** One half of an address: its target, whether it is the high one, and where it is stored. */
	private record Half(Address target, boolean high, int opcode, Set<Integer> stores) {
	}

	/** Creates the analyzer. */
	public W65816InstalledHookAnalyzer() {
		super(NAME, DESCRIPTION, AnalyzerType.INSTRUCTION_ANALYZER);
		setPriority(AnalysisPriority.DISASSEMBLY.after());
		setDefaultEnablement(true);
		setSupportsOneTimeAnalysis();
	}

	@Override
	public boolean canAnalyze(Program program) {
		return W65816WidthEffects.applies(program) &&
			program.getRelocationTable().getSize() > 0;
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
			throws CancelledException {
		for (Address hook : install(program, set, monitor)) {
			AnalyzerLog.info(this, "installed hook " + hook);
		}
		return true;
	}

	/** Makes the functions; returns the start of each one that is new. */
	static List<Address> install(Program program, AddressSetView set, TaskMonitor monitor)
			throws CancelledException {
		List<Address> made = new ArrayList<>();
		for (Address hook : hooks(program, set, monitor)) {
			if (makeFunction(program, hook, monitor)) {
				made.add(hook);
			}
		}
		return made;
	}

	/** Makes a function at {@code at} if no function has it and it looks like code. */
	static boolean makeFunction(Program program, Address at, TaskMonitor monitor) {
		if (program.getFunctionManager().getFunctionContaining(at) != null ||
			!isCode(program, at)) {
			return false;
		}
		if (program.getListing().getInstructionAt(at) == null) {
			new DisassembleCommand(at, null, true).applyTo(program, monitor);
		}
		return new CreateFunctionCmd(at).applyTo(program, monitor);
	}

	/** The routines whose two halves are stored one byte apart by code in {@code set}. */
	static Set<Address> hooks(Program program, AddressSetView set, TaskMonitor monitor)
			throws CancelledException {
		Set<Address> out = new TreeSet<>();
		for (Instruction instr : program.getListing().getInstructions(set, true)) {
			monitor.checkCancelled();
			Half first = half(program, instr);
			if (first == null) {
				continue;
			}
			Instruction next = instr;
			for (int i = 0; i < WINDOW; i++) {
				next = following(next);
				if (next == null) {
					break;
				}
				Half second = half(program, next);
				if (second != null && overlap(first, second)) {
					out.add(first.target());
					break;
				}
			}
		}
		return out;
	}

	private static boolean overlap(Half a, Half b) {
		if (a.high() == b.high() || a.opcode() != b.opcode() || !a.target().equals(b.target())) {
			return false;
		}
		Half low = a.high() ? b : a;
		Half high = a.high() ? a : b;
		for (int at : low.stores()) {
			if (high.stores().contains(at + 1)) {
				return true;
			}
		}
		return false;
	}

	/** The half that {@code instr} loads and the instructions right after it store, or null. */
	private static Half half(Program program, Instruction instr) {
		try {
			if ((instr.getByte(0) & 0xFF) != LDA_IMMEDIATE || instr.getLength() != 3) {
				return null;
			}
			for (Relocation r : program.getRelocationTable()
					.getRelocations(instr.getMinAddress().add(1))) {
				int shift = r.getType();
				if (r.getLength() != 2 || (shift != 0 && shift != -8) || r.getValues() == null ||
					r.getValues().length == 0) {
					continue;
				}
				Set<Integer> stores = new HashSet<>();
				int opcode = 0;
				for (Instruction s = following(instr); s != null; s = following(s)) {
					int op = s.getByte(0) & 0xFF;
					if ((op != STA_ABSOLUTE && op != STA_LONG) || (opcode != 0 && op != opcode)) {
						break;
					}
					opcode = op;
					stores.add((s.getByte(1) & 0xFF) | (s.getByte(2) & 0xFF) << 8 |
						(op == STA_LONG ? (s.getByte(3) & 0xFF) << 16 : 0));
				}
				if (!stores.isEmpty()) {
					Address target = program.getAddressFactory()
							.getDefaultAddressSpace()
							.getAddress(r.getValues()[0] & 0xFFFFFF);
					return new Half(target, shift == -8, opcode, stores);
				}
			}
		}
		catch (MemoryAccessException e) {
			// no such instruction
		}
		return null;
	}

	/** The instruction {@code instr} falls into, or null if it can go elsewhere. */
	private static Instruction following(Instruction instr) {
		Address next = instr.getFlowType().isFallthrough() ? instr.getFallThrough() : null;
		return next == null ? null : instr.getProgram().getListing().getInstructionAt(next);
	}

	private static boolean isCode(Program program, Address at) {
		Memory memory = program.getMemory();
		Listing listing = program.getListing();
		if (!memory.getExecuteSet().contains(at) ||
			!memory.getAllInitializedAddressSet().contains(at)) {
			return false;
		}
		if (listing.getInstructionAt(at) != null) {
			return true;
		}
		Data data = listing.getDataAt(at);
		return data != null && Undefined.isUndefined(data.getDataType()) && !startsWithBrk(program, at) &&
			new PseudoDisassembler(program).isValidSubroutine(at, true, false);
	}

	/** A routine does not start with BRK; bytes that are still zero do. */
	private static boolean startsWithBrk(Program program, Address at) {
		try {
			return program.getMemory().getByte(at) == 0;
		}
		catch (MemoryAccessException e) {
			return true;
		}
	}
}
