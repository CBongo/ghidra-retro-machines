package retromachines.w65816;

import java.io.IOException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;

import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.database.function.OverlappingFunctionException;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.data.ByteDataType;
import ghidra.program.model.data.CharDataType;
import ghidra.program.model.data.DWordDataType;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.PascalString255DataType;
import ghidra.program.model.data.PointerDataType;
import ghidra.program.model.data.StructureDataType;
import ghidra.program.model.data.Undefined;
import ghidra.program.model.data.VoidDataType;
import ghidra.program.model.data.WordDataType;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.ParameterImpl;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.ReturnParameterImpl;
import ghidra.program.model.listing.Variable;
import ghidra.program.model.listing.VariableStorage;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceManager;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.CancelledException;
import ghidra.util.exception.DuplicateNameException;
import ghidra.util.exception.InvalidInputException;
import ghidra.util.task.TaskMonitor;

import retromachines.flow.PopReturnHelperAnalyzer;
import retromachines.descriptor.DescriptorHints;
import retromachines.descriptor.DescriptorResources;
import retromachines.descriptor.DescriptorTypes;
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
 * <p>
 * Where the descriptor gives the call's {@code pops:}, the call also goes to a function of its own
 * (bead grm-1.10.16). All calls go to one address, but each takes a different number of argument
 * bytes off the stack, and Ghidra keeps that number, the purge, on the function. So each system
 * function used gets one in an overlay block named after the system ({@code TOOLBOX::NewHandle}, at
 * the call's number), and a call override reference replaces the call's flow to the shared address.
 * Constant propagation, the decompiler and {@link W65816DeclaredCall}'s users then know the stack
 * after the call, and the function's references list its callers. An inline call has one size and
 * declares its shared address.
 * <p>
 * A call that does not come back ({@code no_return:}, bead grm-1.10.54) ends the flow.
 */
public class W65816SystemCallAnalyzer extends AbstractAnalyzer {

	private static final String NAME = "Retro 65816 System Calls";
	private static final String DESCRIPTION =
		"Names system calls whose number is loaded just before the call, as the machine " +
			"descriptor declares them (Apple IIgs Toolbox: LDX #number / JSL $E10000), and " +
			"gives each its own function with the argument bytes it takes off the stack " +
			"(grm-1.10.48, grm-1.10.16).";

	private static final int LDX_IMMEDIATE = 0xA2;
	private static final int PEA = 0xF4;
	private static final int JSL_LENGTH = 4;
	/** The bytes of a pointer in an argument or a result. */
	private static final int POINTER = 4;

	/** {@link SystemCall#opcode} of an inline call: its number is not in an instruction. */
	private static final int INLINE = -1;
	/** The overlay block of a system's functions covers every 16-bit number. */
	private static final long NUMBERS = 0x10000;

	/**
	 * One {@code register_calls:} entry, or an {@code inline_calls:} entry with {@code pops:};
	 * {@code opcode} is the instruction holding the number, and {@code pops} the argument bytes by
	 * number (one entry, for number 0, in an inline call). {@code results} has the bytes of the
	 * result a call leaves on the stack, for the numbers that have one, and
	 * {@code args} the arguments in the order pushed, for the numbers whose list is known.
	 * {@code resultTypes} names the result's type, where the descriptor does, and {@code noReturn}
	 * has the numbers of the calls that do not come back.
	 */
	record SystemCall(long addr, String name, int opcode, Map<Integer, String> names,
			Map<Integer, Integer> pops, Map<Integer, Integer> results,
			Map<Integer, String> resultTypes, Map<Integer, List<Argument>> args,
			Set<Integer> noReturn) {
	}

	/**
	 * One stack argument; {@code kind} is {@code pointer}, {@code handle} or empty, and {@code type}
	 * its type ({@code Rect *}, {@code EventMask}) or empty.
	 */
	record Argument(String name, int size, String kind, String type) {
	}

	/** Finds a type of the descriptor by name; null when there is none. */
	interface TypeLookup {
		DataType apply(String name);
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
		int named = analyze(program, calls, set, monitor, new DescriptorTypes(program)::get);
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
		if (map == null) {
			return out;
		}
		if (map.has("inline_calls")) {
			for (JsonElement e : map.getAsJsonArray("inline_calls")) {
				JsonObject c = e.getAsJsonObject();
				if (c.has("pops")) {
					out.add(new SystemCall(c.get("addr").getAsLong(), c.get("name").getAsString(),
						INLINE, Map.of(), Map.of(0, c.get("pops").getAsInt()), Map.of(), Map.of(), Map.of(),
						Set.of()));
				}
			}
		}
		if (!map.has("register_calls")) {
			return out;
		}
		for (JsonElement e : map.getAsJsonArray("register_calls")) {
			JsonObject c = e.getAsJsonObject();
			out.add(new SystemCall(c.get("addr").getAsLong(), c.get("name").getAsString(),
				"x".equals(c.get("argument").getAsString()) ? LDX_IMMEDIATE : PEA,
				strings(c, "names"), sizes(c, "pops"), sizes(c, "results"),
				strings(c, "result_types"), arguments(c), numbers(c, "no_return")));
		}
		return out;
	}

	private static Set<Integer> numbers(JsonObject call, String key) {
		Set<Integer> out = new HashSet<>();
		if (call.has(key)) {
			call.getAsJsonArray(key).forEach(n -> out.add(n.getAsInt()));
		}
		return out;
	}

	/**
	 * What the block of an inline call is, by the call's address and number: what the stack call of
	 * the same system and number points to with its one pointer.
	 */
	static Map<Address, Map<Integer, String>> inlineBlocks(Program program) throws IOException {
		return inlineBlocks(program, load(program));
	}

	static Map<Address, Map<Integer, String>> inlineBlocks(Program program,
			List<SystemCall> calls) {
		Map<Address, Map<Integer, String>> out = new HashMap<>();
		for (SystemCall inline : calls) {
			if (inline.opcode() != INLINE) {
				continue;
			}
			Map<Integer, String> blocks = new HashMap<>();
			for (SystemCall twin : calls) {
				if (twin.opcode() != INLINE && twin.name().equals(inline.name())) {
					twin.args().forEach((number, args) -> args.stream()
							.filter(a -> a.type().endsWith(" *"))
							.forEach(a -> blocks.put(number,
								a.type().substring(0, a.type().length() - 2))));
				}
			}
			out.put(program.getAddressFactory().getDefaultAddressSpace().getAddress(inline.addr()),
				blocks);
		}
		return out;
	}

	private static Map<Integer, List<Argument>> arguments(JsonObject call) {
		Map<Integer, List<Argument>> out = new HashMap<>();
		if (call.has("stack_args")) {
			for (Map.Entry<String, JsonElement> n : call.getAsJsonObject("stack_args").entrySet()) {
				List<Argument> list = new ArrayList<>();
				for (JsonElement e : n.getValue().getAsJsonArray()) {
					JsonObject a = e.getAsJsonObject();
					list.add(new Argument(a.get("name").getAsString(), a.get("size").getAsInt(),
						a.has("kind") ? a.get("kind").getAsString() : "",
						a.has("type") ? a.get("type").getAsString() : ""));
				}
				out.put(Integer.parseInt(n.getKey()), list);
			}
		}
		return out;
	}

	private static Map<Integer, String> strings(JsonObject call, String key) {
		Map<Integer, String> out = new HashMap<>();
		if (call.has(key)) {
			for (Map.Entry<String, JsonElement> n : call.getAsJsonObject(key).entrySet()) {
				out.put(Integer.parseInt(n.getKey()), n.getValue().getAsString());
			}
		}
		return out;
	}

	private static Map<Integer, Integer> sizes(JsonObject call, String key) {
		Map<Integer, Integer> out = new HashMap<>();
		if (call.has(key)) {
			for (Map.Entry<String, JsonElement> n : call.getAsJsonObject(key).entrySet()) {
				out.put(Integer.parseInt(n.getKey()), n.getValue().getAsInt());
			}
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

	/**
	 * Comments every declared call in {@code set} and points it at its function; returns how many.
	 * {@code types} finds a type of the descriptor by name.
	 */
	static int analyze(Program program, Map<Address, SystemCall> calls, AddressSetView set,
			TaskMonitor monitor, TypeLookup types) throws CancelledException {
		int named = 0;
		List<Instruction> last = new ArrayList<>();
		Set<Function> callers = new LinkedHashSet<>();
		Listing listing = program.getListing();
		for (Instruction instr : listing.getInstructions(set, true)) {
			monitor.checkCancelled();
			SystemCall call = calledBy(instr, calls);
			if (call != null && call.opcode() == INLINE) {
				declare(program, instr.getDefaultFlows()[0], call.name(), call.pops().get(0),
					"", 0, List.of(), types);
				continue;
			}
			boolean own = call != null;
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
			if (own && call.names().containsKey(number) && call.pops().containsKey(number)) {
				callFunction(program, instr, call, number, types);
			}
			if (own && call.noReturn().contains(number) &&
				instr.getFallThrough() != null) {
				last.add(instr);
				Function caller =
					program.getFunctionManager().getFunctionContaining(instr.getAddress());
				if (caller != null) {
					callers.add(caller);
				}
			}
		}
		stopAfter(program, last, callers, monitor); // not in the loop: it clears code
		return named;
	}

	/**
	 * Ends the flow at each of {@code calls} and clears what was decoded after it, unless something
	 * else reaches that. The bytes there may be data: some programs put the message they pass to
	 * {@code SysFailMgr} right after the call. The call loses its fall-through and gets no flow
	 * override: that would undo the call override reference, and the other analyses take a call with
	 * one for a tail call.
	 */
	private static void stopAfter(Program program, List<Instruction> calls, Set<Function> callers,
			TaskMonitor monitor) throws CancelledException {
		AddressSet clear = new AddressSet();
		for (Instruction call : calls) {
			Address after = call.getFallThrough();
			call.setFallThrough(null);
			if (PopReturnHelperAnalyzer.clearable(program, after)) {
				clear.add(after);
			}
		}
		PopReturnHelperAnalyzer.fixBodies(program, callers, monitor);
		PopReturnHelperAnalyzer.clearFlows(program, clear, monitor);
	}

	/** The declared call {@code instr} makes by its own bytes, whatever its references say. */
	private static SystemCall calledBy(Instruction instr, Map<Address, SystemCall> calls) {
		if (instr == null || !instr.getFlowType().isCall()) {
			return null;
		}
		Address[] flows = instr.getDefaultFlows();
		return flows.length == 1 ? calls.get(flows[0]) : null;
	}

	/** Makes {@code instr}'s only flow a call override to its system function. */
	private static void callFunction(Program program, Instruction instr, SystemCall call,
			int number, TypeLookup types) {
		ReferenceManager references = program.getReferenceManager();
		Address at = instr.getAddress();
		if (instr.getLength() != JSL_LENGTH) {
			return; // a JSR pushes no bank
		}
		Reference[] flows = references.getFlowReferencesFrom(at);
		for (Reference r : flows) {
			if (r.getSource() == SourceType.USER_DEFINED) {
				return;
			}
		}
		AddressSpace space = functionSpace(program, call.name().toUpperCase(Locale.ROOT));
		if (space == null) {
			return;
		}
		Address target = space.getAddress(number);
		if (flows.length == 1 && flows[0].getToAddress().equals(target) && flows[0].isPrimary()) {
			return;
		}
		if (!declare(program, target, call.names().get(number), call.pops().get(number),
			call.resultTypes().getOrDefault(number, ""), call.results().getOrDefault(number, 0),
			call.args().getOrDefault(number, List.of()), types)) {
			return;
		}
		if (call.noReturn().contains(number)) {
			program.getFunctionManager().getFunctionAt(target).setNoReturn(true);
		}
		for (Reference r : flows) {
			references.delete(r);
		}
		Reference to = references.addMemoryReference(at, target, RefType.CALL_OVERRIDE_UNCONDITIONAL,
			SourceType.ANALYSIS, Reference.MNEMONIC);
		references.setPrimary(to, true);
	}

	/** The space of the overlay block {@code name}, made if needed; null if the name is taken. */
	private static AddressSpace functionSpace(Program program, String name) {
		MemoryBlock block = program.getMemory().getBlock(name);
		if (block == null) {
			try {
				block = program.getMemory().createUninitializedBlock(name,
					program.getAddressFactory().getDefaultAddressSpace().getAddress(0), NUMBERS, true);
				block.setPermissions(false, false, true);
				block.setArtificial(true);
				block.setComment("System functions by call number. Not memory: each call to the " +
					"system's one entry point is shown as a call to its function here.");
			}
			catch (Exception e) {
				return null;
			}
		}
		return block.isOverlay() && block.isArtificial() ? block.getStart().getAddressSpace() : null;
	}

	/** Makes the function {@code name} at {@code at}, if there is none, and sets what a call to it does. */
	private static boolean declare(Program program, Address at, String name, int pops,
			String resultType, int results, List<Argument> args, TypeLookup types) {
		Function f = program.getFunctionManager().getFunctionAt(at);
		try {
			if (f == null) {
				f = program.getFunctionManager()
						.createFunction(name, at, new AddressSet(at), SourceType.ANALYSIS);
			}
			int purge = W65816DeclaredCall.RETURN_ADDRESS + pops;
			if (f.getSignatureSource() == SourceType.USER_DEFINED) {
				return true;
			}
			if (f.getStackPurgeSize() != purge) {
				f.setStackPurgeSize(purge);
			}
			String convention = W65816DeclaredCall.convention(results);
			if (!convention.equals(f.getCallingConventionName())) {
				f.setCallingConvention(convention);
			}
			if ((results > 0 || !args.isEmpty()) && !f.hasCustomVariableStorage()) {
				// The result is where the caller made room for it, just above the arguments. The
				// first argument was pushed first, so it is the highest.
				DataType type = named(resultType, results, types);
				ReturnParameterImpl result = results == 0
						? new ReturnParameterImpl(VoidDataType.dataType, program)
						: new ReturnParameterImpl(type == null ? resultType(results) : type,
							new VariableStorage(program, purge + 1, results), program);
				List<Variable> parameters = new ArrayList<>();
				int end = purge + 1;
				for (Argument a : args) {
					end -= a.size();
					parameters.add(new ParameterImpl(a.name(), argumentType(a, types),
						new VariableStorage(program, end, a.size()), program));
				}
				f.updateFunction(convention, result, parameters,
					Function.FunctionUpdateType.CUSTOM_STORAGE, true, SourceType.ANALYSIS);
				// An undefined type does not raise it, and the decompiler reads only a set signature.
				f.setSignatureSource(SourceType.ANALYSIS);
			}
			return true;
		}
		catch (InvalidInputException | OverlappingFunctionException | DuplicateNameException e) {
			return false;
		}
	}

	/**
	 * A number is a {@code word} or {@code dword}, not undefined: constant propagation reads an
	 * undefined stack parameter at pointer width, whatever its size, so a flag of 0 pushed after a
	 * length of 3 became a data reference to {@code $030000}, and a routine there stayed undefined.
	 */
	private static DataType argumentType(Argument a, TypeLookup types) {
		DataType named = named(a.type(), a.size(), types);
		return named != null ? named : switch (a.kind()) {
			case "pointer" -> new PointerDataType(null, a.size());
			case "handle" -> new PointerDataType(new PointerDataType(null, a.size()), a.size());
			default -> switch (a.size()) {
				case 1 -> ByteDataType.dataType;
				case 2 -> WordDataType.dataType;
				case 4 -> DWordDataType.dataType;
				default -> Undefined.getUndefinedDataType(a.size());
			};
		};
	}

	/**
	 * The type {@code text} names ({@code Name} and any {@code *}s) if it has {@code size} bytes,
	 * else null; a pointer to an unknown type is one to undefined. A pointer is Ghidra's plain one
	 * and not a typedef of it, which constant propagation takes for an address whatever its value:
	 * nil would become a reference to 0.
	 */
	private static DataType named(String text, int size, TypeLookup types) {
		int star = text.indexOf('*');
		String name = (star < 0 ? text : text.substring(0, star)).trim();
		DataType dt = switch (name) {
			case "" -> null;
			case "undefined" -> DataType.DEFAULT;
			case "byte" -> ByteDataType.dataType;
			case "char" -> CharDataType.dataType;
			case "word" -> WordDataType.dataType;
			case "dword" -> DWordDataType.dataType;
			case "PascalString255" -> PascalString255DataType.dataType;
			default -> types.apply(name);
		};
		if (dt == null && star >= 0) {
			dt = DataType.DEFAULT; // still a pointer: as a number its references would be lost
		}
		if (dt == null) {
			return null;
		}
		for (int i = star; i >= 0 && i < text.length(); i++) {
			dt = new PointerDataType(dt, POINTER);
		}
		return dt.getLength() == size ? dt : null;
	}

	private static DataType resultType(int bytes) {
		return bytes <= 8 ? Undefined.getUndefinedDataType(bytes)
				: new StructureDataType("result" + bytes, bytes);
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
