package retromachines.w65816;

import java.io.IOException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;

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
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

import retromachines.descriptor.DescriptorHints;
import retromachines.descriptor.DescriptorResources;
import retromachines.support.AnalyzerLog;
import retromachines.support.AnnotationGuard;

/**
 * Names system calls whose number is loaded just before the call, as the machine descriptor's
 * {@code register_calls:} declares them (bead grm-1.10.48): an Apple IIgs Toolbox call is
 * {@code LDX #number / JSL $E10000}, a GS/OS stack call {@code PEA number / JSL $E100B0}.
 * <p>
 * Only the instruction right before the call is read, and it must fall into the call: that is how
 * the assemblers' macros write it. A program may share one {@code JSL}: {@code LDX #number / JMP
 * there}. The comment then goes on the {@code JMP}, because the {@code JSL} serves many calls.
 */
public class W65816SystemCallAnalyzer extends AbstractAnalyzer {

	private static final String NAME = "Retro 65816 System Calls";
	private static final String DESCRIPTION =
		"Names system calls whose number is loaded just before the call, as the machine " +
			"descriptor declares them (Apple IIgs Toolbox: LDX #number / JSL $E10000) " +
			"(grm-1.10.48).";

	private static final int LDX_IMMEDIATE = 0xA2;
	private static final int PEA = 0xF4;

	/** One {@code register_calls:} entry; {@code opcode} is the instruction holding the number. */
	record SystemCall(long addr, String name, int opcode, Map<Integer, String> names) {
	}

	private Map<Address, SystemCall> calls;

	/** Creates the analyzer. */
	public W65816SystemCallAnalyzer() {
		super(NAME, DESCRIPTION, AnalyzerType.INSTRUCTION_ANALYZER);
		setPriority(AnalysisPriority.DISASSEMBLY.after().after());
		setDefaultEnablement(true);
		setSupportsOneTimeAnalysis();
	}

	@Override
	public boolean canAnalyze(Program program) {
		if (!W65816WidthEffects.applies(program)) {
			return false;
		}
		try {
			return !load(program).isEmpty();
		}
		catch (IOException | RuntimeException e) {
			return false;
		}
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
			throws CancelledException {
		try {
			if (calls == null) {
				calls = byAddress(program, load(program));
			}
		}
		catch (IOException | RuntimeException e) {
			AnalyzerLog.warn(this, log, "could not read the descriptor: " + e.getMessage());
			return false;
		}
		int named = analyze(program, calls, set, monitor);
		if (named > 0) {
			AnalyzerLog.info(this, "named " + named + " system call(s)");
		}
		return true;
	}

	private static List<SystemCall> load(Program program) throws IOException {
		String path =
			DescriptorHints.programInfoString(program, DescriptorHints.MAP_PATH_PROPERTY);
		if (path == null || path.isBlank()) {
			return List.of();
		}
		return parse(DescriptorResources.loadMap(path));
	}

	/** The {@code register_calls} of a compiled map document; empty when it has none. */
	static List<SystemCall> parse(JsonObject map) {
		List<SystemCall> out = new ArrayList<>();
		if (map == null || !map.has("register_calls")) {
			return out;
		}
		for (JsonElement e : map.getAsJsonArray("register_calls")) {
			JsonObject c = e.getAsJsonObject();
			Map<Integer, String> names = new HashMap<>();
			for (Map.Entry<String, JsonElement> n : c.getAsJsonObject("names").entrySet()) {
				names.put(Integer.parseInt(n.getKey()), n.getValue().getAsString());
			}
			out.add(new SystemCall(c.get("addr").getAsLong(), c.get("name").getAsString(),
				"x".equals(c.get("argument").getAsString()) ? LDX_IMMEDIATE : PEA, names));
		}
		return out;
	}

	/** {@code list} by the address each entry's call goes to. */
	static Map<Address, SystemCall> byAddress(Program program, List<SystemCall> list) {
		Map<Address, SystemCall> out = new HashMap<>();
		for (SystemCall c : list) {
			out.put(program.getAddressFactory().getDefaultAddressSpace().getAddress(c.addr()), c);
		}
		return out;
	}

	/** Comments every declared call in {@code set}; returns how many. */
	static int analyze(Program program, Map<Address, SystemCall> calls, AddressSetView set,
			TaskMonitor monitor) throws CancelledException {
		int named = 0;
		Listing listing = program.getListing();
		for (Instruction instr : listing.getInstructions(set, true)) {
			monitor.checkCancelled();
			SystemCall call = calledBy(instr, calls);
			if (call == null && instr.getFlowType().isJump() &&
				instr.getFlowType().isUnConditional() && instr.getFlows().length == 1) {
				call = calledBy(listing.getInstructionAt(instr.getFlows()[0]), calls);
			}
			int number = call == null ? -1 : numberBefore(instr, call.opcode());
			if (number < 0) {
				continue;
			}
			String text = call.name() + " " +
				call.names().getOrDefault(number, String.format("$%04X", number));
			AnnotationGuard.addComment(listing, instr.getAddress(), CommentType.EOL, text, text);
			named++;
		}
		return named;
	}

	private static SystemCall calledBy(Instruction instr, Map<Address, SystemCall> calls) {
		return instr != null && instr.getFlowType().isCall() && instr.getFlows().length == 1
				? calls.get(instr.getFlows()[0]) : null;
	}

	/** The 16-bit constant of the {@code opcode} instruction that falls into {@code at}, or -1. */
	private static int numberBefore(Instruction at, int opcode) {
		Instruction before = at.getPrevious();
		try {
			if (before == null || before.getLength() != 3 ||
				(before.getByte(0) & 0xFF) != opcode ||
				!at.getAddress().equals(before.getFallThrough())) {
				return -1;
			}
			return (before.getByte(1) & 0xFF) | (before.getByte(2) & 0xFF) << 8;
		}
		catch (MemoryAccessException e) {
			return -1;
		}
	}
}
