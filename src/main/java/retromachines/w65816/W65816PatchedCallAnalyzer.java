package retromachines.w65816;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.disassemble.Disassembler;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressOutOfBoundsException;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.data.Undefined;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Bookmark;
import ghidra.program.model.listing.BookmarkType;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.ContextChangeException;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.reloc.Relocation;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

import retromachines.support.AnalyzerLog;

/**
 * Resumes disassembly at a {@code JSL} or {@code JML} that the program patches while it runs (bead
 * grm-1.10.47). When Ghidra meets the stores before the code they change, it types the stored-to
 * bytes as undefined data, and flow that arrives later stops there with "conflicting data".
 * <p>
 * The bytes are cleared only where an instruction flows to them, the first is a {@code JSL} or
 * {@code JML} opcode, and the file relocates exactly the three bytes after it. Together they say
 * that this is an instruction. The relocation table is asked and not the loader's reference,
 * because clearing a code unit drops the references from it.
 */
public class W65816PatchedCallAnalyzer extends AbstractAnalyzer {

	private static final String NAME = "Retro 65816 Patched Calls";
	private static final String DESCRIPTION =
		"Resumes disassembly at a relocated JSL or JML whose bytes Ghidra typed as data because " +
			"the program stores to them (grm-1.10.47).";

	private static final int JSL = 0x22;
	private static final int JML = 0x5C;
	private static final int REP = 0xC2;
	private static final int SEP = 0xE2;

	/** Creates the analyzer. */
	public W65816PatchedCallAnalyzer() {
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
		int resumed = resume(program, set, monitor);
		if (resumed > 0) {
			AnalyzerLog.info(this, "resumed disassembly at " + resumed + " patched call(s)");
		}
		return true;
	}

	/** Clears the data over each such call that {@code set} flows to; returns how many. */
	static int resume(Program program, AddressSetView set, TaskMonitor monitor)
			throws CancelledException {
		AddressSet starts = new AddressSet();
		for (Instruction instr : program.getListing().getInstructions(set, true)) {
			monitor.checkCancelled();
			consider(program, instr, instr.getFallThrough(), starts);
			for (Address flow : instr.getFlows()) {
				consider(program, instr, flow, starts);
			}
		}
		if (!starts.isEmpty()) {
			new DisassembleCommand(starts, null, true).applyTo(program, monitor);
		}
		return (int) starts.getNumAddresses();
	}

	private static void consider(Program program, Instruction from, Address at,
			AddressSet starts) {
		if (at == null || starts.contains(at) || !isRelocatedCall(program, at) ||
			!onlyUndefinedData(program, at)) {
			return;
		}
		program.getListing().clearCodeUnits(at, at.add(3), false);
		for (Bookmark b : program.getBookmarkManager().getBookmarks(at, BookmarkType.ERROR)) {
			if (Disassembler.ERROR_BOOKMARK_CATEGORY.equals(b.getCategory())) {
				program.getBookmarkManager().removeBookmark(b);
			}
		}
		carryMode(program, from, at);
		starts.add(at);
	}

	private static boolean isRelocatedCall(Program program, Address at) {
		try {
			int opcode = program.getMemory().getByte(at) & 0xFF;
			if (opcode != JSL && opcode != JML) {
				return false;
			}
			for (Relocation r : program.getRelocationTable().getRelocations(at.add(1))) {
				if (r.getLength() == 3) {
					return true;
				}
			}
		}
		catch (MemoryAccessException | AddressOutOfBoundsException e) {
			// not in the program's bytes
		}
		return false;
	}

	/** Whether the four bytes hold no instruction, and data that is there says nothing. */
	private static boolean onlyUndefinedData(Program program, Address at) {
		boolean found = false;
		for (int i = 0; i < 4; i++) {
			CodeUnit unit = program.getListing().getCodeUnitContaining(at.add(i));
			if (!(unit instanceof Data data)) {
				return false;
			}
			if (data.isDefined()) {
				if (!Undefined.isUndefined(data.getDataType())) {
					return false;
				}
				found = true;
			}
		}
		return found;
	}

	/** The mode of {@code from} holds at {@code at}, unless {@code from} is what changes it. */
	private static void carryMode(Program program, Instruction from, Address at) {
		try {
			int opcode = from.getByte(0) & 0xFF;
			if (opcode == REP || opcode == SEP) {
				return; // the language stored the new mode at the next address
			}
			for (String name : new String[] { "ctx_EF", "ctx_MF", "ctx_XF", "ctx_DF" }) {
				Register register = program.getRegister(name);
				if (from.getValue(register, false) != null) {
					program.getProgramContext().setValue(register, at, at,
						from.getValue(register, false));
				}
			}
		}
		catch (MemoryAccessException | ContextChangeException e) {
			// keep the mode the segment starts in
		}
	}
}
