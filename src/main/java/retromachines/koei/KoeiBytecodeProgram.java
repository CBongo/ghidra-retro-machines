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
package retromachines.koei;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.SortedSet;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.function.Consumer;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.ApplyFunctionSignatureCmd;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.cmd.function.DecompilerParameterIdCmd;
import ghidra.program.database.ProgramDB;
import ghidra.program.database.mem.FileBytes;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.FunctionDefinitionDataType;
import ghidra.program.model.data.ParameterDefinition;
import ghidra.program.model.data.ParameterDefinitionImpl;
import ghidra.program.model.data.Undefined2DataType;
import ghidra.program.model.data.TerminatedStringDataType;
import ghidra.program.model.data.WordDataType;
import ghidra.program.model.lang.Language;
import ghidra.program.model.lang.LanguageID;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Parameter;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.pcode.HighFunctionDBUtil;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolType;
import ghidra.program.model.util.CodeUnitInsertionException;
import ghidra.program.util.DefaultLanguageService;
import ghidra.util.Msg;
import ghidra.util.exception.CancelledException;
import ghidra.util.exception.DuplicateNameException;
import ghidra.util.exception.InvalidInputException;
import ghidra.util.task.TaskMonitor;

/**
 * Makes a program of the bytecode in one of Koei's NES games (bead grm-m36q.27), in the language
 * {@code KoeiVM:LE:16:default}, so that Ghidra decompiles it. {@link KoeiRom} finds the routines
 * and what they call in the bytes of the image, which the 6502 program keeps. That program is not
 * changed; names that somebody gave in it are taken over.
 *
 * <p>The fixed bank and RAM are in the base space, and each other bank is an overlay with the name
 * that the NES loader gives it, such as {@code WA000_B16}. It also shows the bank that is in the
 * other window meanwhile, where that is known. Machine code is not disassembled: a
 * native routine is a function of one byte, with the parameters that its callers give it.
 */
public final class KoeiBytecodeProgram {

	private static final int SWITCH_HEADER = 7;
	private static final int ENTER_SIZE = 5;
	static final LanguageID LANGUAGE = new LanguageID("KoeiVM:LE:16:default");

	/** A routine whose callers give it so many different numbers of bytes takes what it gets. */
	private static final int VARIADIC = 3;
	private static final int DECOMPILE_SECONDS = 30;
	private static final int WORD = 2;

	private final Program source;
	private final KoeiRom rom;
	private final Consumer<String> log;
	private final TaskMonitor monitor;
	private final Program program;
	private final Memory memory;

	private final Set<Address> natives = new HashSet<>();
	private final AddressSet starts = new AddressSet();
	/** Calls whose target is not their operand. */
	private final Set<Address> moved = new HashSet<>();

	private KoeiBytecodeProgram(Program source, KoeiRom rom, Program program,
			Consumer<String> log, TaskMonitor monitor) {
		this.source = source;
		this.rom = rom;
		this.program = program;
		this.memory = program.getMemory();
		this.log = log;
		this.monitor = monitor;
	}

	/** {@return the .nes file that a program was imported from, or null} */
	static byte[] fileOf(Program program) {
		for (FileBytes f : program.getMemory().getAllFileBytes()) {
			try {
				byte[] bytes = new byte[(int) f.getSize()];
				f.getOriginalBytes(0, bytes);
				return bytes;
			}
			catch (IOException e) {
				Msg.warn(KoeiBytecodeProgram.class, "The bytes of the file cannot be read", e);
			}
		}
		return null;
	}

	/**
	 * Makes the program.
	 *
	 * @param source the 6502 program that the NES loader made
	 * @param name the name of the new one
	 * @param consumer who releases the new program
	 * @param log takes what there is to say about it
	 * @param monitor can cancel
	 * @return the program, or null when the source has no such interpreter
	 * @throws IOException if the language or the program cannot be made
	 * @throws CancelledException if the monitor is cancelled
	 */
	public static Program create(Program source, String name, Object consumer,
			Consumer<String> log, TaskMonitor monitor) throws IOException, CancelledException {
		byte[] file = fileOf(source);
		KoeiRom rom = file == null ? null : KoeiRom.of(file);
		if (rom == null) {
			return null;
		}
		Language language = DefaultLanguageService.getLanguageService().getLanguage(LANGUAGE);
		ProgramDB program =
			new ProgramDB(name, language, language.getDefaultCompilerSpec(), consumer);
		boolean done = false;
		int tx = program.startTransaction("Bytecode of " + source.getName());
		try {
			new KoeiBytecodeProgram(source, rom, program, log, monitor).build();
			done = true;
			return program;
		}
		catch (CancelledException e) {
			throw e;
		}
		catch (Exception e) {
			throw new IOException("The bytecode program could not be made: " + e.getMessage(), e);
		}
		finally {
			program.endTransaction(tx, true);
			if (!done) {
				program.release(consumer);
			}
		}
	}

	private void build() throws Exception {
		copyMemory();
		rom.starts.forEach(p -> starts.add(at(p)));
		rom.natives().forEach(p -> natives.add(at(p)));
		disassemble();
		applyTargets();
		makeFunctions();
		makeStrings();
		KoeiLibrary.name(program, natives);
		copyNames();
		giveParameters();
		report();
	}

	private void report() {
		log.accept(rom.starts.size() + " routines in bytecode, " + natives.size() +
			" native ones that they call");
		long open = rom.commands.values()
				.stream()
				.filter(c -> KoeiRom.isCall(c) && !rom.targets.containsKey(c.at()))
				.count();
		if (open > 0) {
			log.accept(open + " calls into a bank that is not known");
		}
		if (!rom.rejected.isEmpty()) {
			log.accept("No routine, or one that cannot be followed: " + rom.rejected);
		}
	}

	// ---------------------------------------------------------------- memory

	private String nameOf(int bank) {
		return String.format("W%04X_B%d", rom.windowOf(bank), bank);
	}

	/** {@return the address of a place} */
	private Address at(KoeiRom.Place p) {
		AddressSpace space = p.bank() == KoeiRom.FIXED
				? program.getAddressFactory().getDefaultAddressSpace()
				: program.getAddressFactory().getAddressSpace(nameOf(p.bank()));
		// past the end of the bank this is the part of the next one that is in the same space
		return space.getAddressInThisSpaceOnly(p.at());
	}

	private void copyMemory() throws Exception {
		AddressSpace ram = program.getAddressFactory().getDefaultAddressSpace();
		for (MemoryBlock b : source.getMemory().getBlocks()) {
			if (!b.isInitialized() &&
				b.getStart().getAddressSpace().equals(
					source.getAddressFactory().getDefaultAddressSpace())) {
				MemoryBlock copy = memory.createUninitializedBlock(b.getName(),
					ram.getAddress(b.getStart().getOffset()), b.getSize(), false);
				copy.setPermissions(b.isRead(), b.isWrite(), b.isExecute());
				copy.setVolatile(b.isVolatile());
				copy.setComment(b.getComment());
			}
		}
		for (int bank = KoeiRom.FIXED; bank < rom.banks(); bank++) {
			monitor.checkCancelled();
			boolean fixed = bank == KoeiRom.FIXED;
			MemoryBlock b = memory.createInitializedBlock(fixed ? "FIXED" : nameOf(bank),
				ram.getAddress(rom.windowOf(bank)), new ByteArrayInputStream(rom.bytesOf(bank)),
				rom.bytesOf(bank).length, monitor, !fixed);
			b.setPermissions(true, false, true);
		}
		for (Map.Entry<Integer, Integer> e : rom.ends.entrySet()) {
			KoeiRom.Place from =
				new KoeiRom.Place(e.getKey(), rom.windowOf(e.getKey()) + rom.bankSize());
			byte[] bytes = Arrays.copyOf(rom.bytesOf(e.getKey() + 1), e.getValue() - from.at());
			MemoryBlock b = memory.createInitializedBlock(nameOf(e.getKey()) + "_next", at(from),
				new ByteArrayInputStream(bytes), bytes.length, monitor, false);
			b.setPermissions(true, false, true);
			b.setComment("The start of bank " + (e.getKey() + 1) +
				", into which a routine of this bank runs");
		}
		for (Map.Entry<Integer, Integer> e : rom.partners.entrySet()) {
			showPartner(e.getKey(), e.getValue());
		}
	}

	/**
	 * A pointer in a bank leads to an address in the same space. So that one into the other window
	 * shows what is there, the space also has a view of the bank that is there.
	 */
	private void showPartner(int bank, int partner) throws Exception {
		int from = rom.windowOf(partner);
		int end = from + rom.bankSize();
		if (from > rom.windowOf(bank)) {
			from = Math.max(from, rom.ends.getOrDefault(bank, 0));
		}
		MemoryBlock b = memory.createByteMappedBlock(nameOf(bank) + "_with_B" + partner,
			at(new KoeiRom.Place(bank, from)), at(new KoeiRom.Place(partner, from)), end - from,
			false);
		b.setPermissions(true, false, true);
		b.setComment("Bank " + partner + ", which is in the other window while this bank runs");
	}

	/** Names that are not Ghidra's own: those of cells, and those of routines at the same place. */
	private void copyNames() throws InvalidInputException {
		AddressSpace ram = source.getAddressFactory().getDefaultAddressSpace();
		for (Symbol s : source.getSymbolTable().getAllSymbols(false)) {
			MemoryBlock b = source.getMemory().getBlock(s.getAddress());
			if (b == null || !s.isPrimary() || s.getSource() == SourceType.DEFAULT) {
				continue;
			}
			if (!b.isInitialized() && s.getSymbolType().equals(SymbolType.LABEL) &&
				s.getAddress().getAddressSpace().equals(ram)) {
				program.getSymbolTable()
						.createLabel(program.getAddressFactory()
								.getDefaultAddressSpace()
								.getAddress(s.getAddress().getOffset()), s.getName(),
							s.getSource());
			}
			else if (s.getSource() == SourceType.USER_DEFINED &&
				s.getSymbolType().equals(SymbolType.FUNCTION)) {
				nameFunction(b, s);
			}
		}
	}

	private void nameFunction(MemoryBlock b, Symbol s) throws InvalidInputException {
		long offset = b.getSourceInfos().get(0).getFileBytesOffset(s.getAddress());
		KoeiRom.Place p = offset < 0 ? null : rom.placeInFile(offset);
		Function f = p == null || p.at() != s.getAddress().getOffset() ? null
				: program.getFunctionManager().getFunctionAt(at(p));
		if (f != null) {
			try {
				f.setName(s.getName(), SourceType.USER_DEFINED);
			}
			catch (DuplicateNameException e) {
				log.accept(at(p) + ": the name " + s.getName() + " is used already");
			}
		}
	}

	// ---------------------------------------------------------------- code

	private void disassemble() throws Exception {
		AddressSet code = new AddressSet();
		for (Address a : starts.getAddresses(true)) {
			code.add(a, a.addNoWrap(ENTER_SIZE - 1));
		}
		for (KoeiRom.Command c : rom.commands.values()) {
			Address a = at(c.at());
			code.add(a, a.addNoWrap(c.length() - 1));
			KoeiRom.Target t = rom.targets.get(c.at());
			if (t != null && t.words() > 0) {
				program.getProgramContext()
						.setValue(program.getRegister("far"), a, a, BigInteger.valueOf(t.words()));
			}
		}
		AddressSet from = new AddressSet(starts);
		for (Map.Entry<KoeiRom.Place, List<KoeiRom.Place>> e : rom.cases.entrySet()) {
			Address table = at(e.getKey()).add(SWITCH_HEADER);
			for (KoeiRom.Place p : e.getValue()) {
				from.add(at(p));
				program.getListing().createData(table, WordDataType.dataType);
				table = table.addNoWrap(WORD);
			}
		}
		new DisassembleCommand(from, code, true).applyTo(program, monitor);
		for (Map.Entry<KoeiRom.Place, List<KoeiRom.Place>> e : rom.cases.entrySet()) {
			for (KoeiRom.Place p : e.getValue()) {
				program.getReferenceManager()
						.addMemoryReference(at(e.getKey()), at(p), RefType.COMPUTED_JUMP,
							SourceType.ANALYSIS, CodeUnit.MNEMONIC);
			}
		}
	}

	/** Points calls at what they reach, when their operand is not its address. */
	private void applyTargets() {
		for (Map.Entry<KoeiRom.Place, KoeiRom.Target> e : rom.targets.entrySet()) {
			Address from = at(e.getKey());
			Address to = at(e.getValue().to());
			if (e.getValue().words() == 0 &&
				(to.hasSameAddressSpace(from) || e.getValue().to().bank() == KoeiRom.FIXED)) {
				continue;
			}
			for (Reference r : program.getReferenceManager().getReferencesFrom(from)) {
				program.getReferenceManager().delete(r);
			}
			Reference r = program.getReferenceManager()
					.addMemoryReference(from, to, RefType.CALL_OVERRIDE_UNCONDITIONAL,
						SourceType.ANALYSIS, CodeUnit.MNEMONIC);
			program.getReferenceManager().setPrimary(r, true);
			moved.add(from);
		}
	}

	private void makeFunctions() throws Exception {
		for (Address a : starts.getAddresses(true)) {
			monitor.checkCancelled();
			new CreateFunctionCmd(a).applyTo(program, monitor);
		}
		natives.removeIf(a -> !memory.contains(a) ||
			program.getFunctionManager().getFunctionContaining(a) != null ||
			program.getListing().getInstructionContaining(a) != null);
		for (Address a : natives) {
			program.getFunctionManager()
					.createFunction("native_" + a.toString().replace("::", "_"), a,
						new AddressSet(a, a), SourceType.ANALYSIS);
		}
	}

	/** Ghidra names a string after its text, so that the C shows what a pointer leads to. */
	private void makeStrings() {
		for (KoeiRom.Place p : rom.strings()) {
			try {
				program.getListing().createData(at(p), TerminatedStringDataType.dataType);
			}
			catch (CodeUnitInsertionException e) {
				Msg.debug(this, at(p) + ": no string, because something is there", e);
			}
		}
	}

	// ---------------------------------------------------------------- parameters

	/** {@return the direct calls, by what they call} */
	private Map<Address, List<Instruction>> callees() {
		Map<Address, List<Instruction>> calls = new TreeMap<>();
		for (Instruction i : program.getListing().getInstructions(true)) {
			if (i.getFlowType().isCall()) {
				for (Reference r : i.getReferencesFrom()) {
					if (r.getReferenceType().isCall()) {
						calls.computeIfAbsent(r.getToAddress(), a -> new ArrayList<>()).add(i);
					}
				}
			}
		}
		return calls;
	}

	/** {@return how many bytes of parameters a call takes from the stack afterwards} */
	private int bytesOf(Instruction call) {
		try {
			int opcode = call.getUnsignedByte(0);
			int bytes = opcode == KoeiRom.CALL_CLEAN ? call.getByte(3) : 0;
			BigInteger far = call.getValue(program.getRegister("far"), false);
			return bytes - (far == null ? 0 : WORD * far.intValue());
		}
		catch (MemoryAccessException e) {
			return 0;
		}
	}

	/**
	 * The callers say how much they pass. For a native routine that is all there is to know. A
	 * routine in bytecode shows more, unless it takes a varying number of parameters.
	 */
	private void giveParameters() throws Exception {
		Map<Address, List<Instruction>> calls = callees();
		Set<Address> varying = new HashSet<>();
		AddressSet open = new AddressSet(starts);
		for (Map.Entry<Address, List<Instruction>> e : calls.entrySet()) {
			Function f = program.getFunctionManager().getFunctionAt(e.getKey());
			if (f == null) {
				continue;
			}
			SortedSet<Integer> bytes = new TreeSet<>();
			e.getValue().forEach(i -> bytes.add(bytesOf(i)));
			boolean known = f.getSignatureSource() == SourceType.USER_DEFINED;
			if (known ? f.hasVarArgs() : bytes.size() >= VARIADIC) {
				varying.add(e.getKey());
			}
			if (known) {
				open.delete(new AddressSet(e.getKey(), e.getKey()));
			}
			else if (varying.contains(e.getKey()) || natives.contains(e.getKey())) {
				f.setVarArgs(varying.contains(e.getKey()));
				setSignature(f, signature(f, bytes.first(), varying.contains(e.getKey())));
				open.delete(new AddressSet(e.getKey(), e.getKey()));
			}
		}
		for (Address callee : varying) {
			overrideCalls(program.getFunctionManager().getFunctionAt(callee), calls.get(callee));
		}
		new DecompilerParameterIdCmd("Parameters of bytecode routines", open, SourceType.ANALYSIS,
			true, false, DECOMPILE_SECONDS).applyTo(program, monitor);
	}

	/** A signature with the parameters that {@code f} has, and words up to {@code bytes}. */
	private FunctionDefinitionDataType signature(Function f, int bytes, boolean varying) {
		FunctionDefinitionDataType s = new FunctionDefinitionDataType(f.getName(),
			program.getDataTypeManager());
		List<ParameterDefinition> all = new ArrayList<>();
		int have = 0;
		for (Parameter p : f.getParameters()) {
			all.add(new ParameterDefinitionImpl(p.getName(), p.getDataType(), null));
			have += Math.max(WORD, p.getLength());
		}
		for (; have < bytes; have += WORD) {
			all.add(new ParameterDefinitionImpl(null, Undefined2DataType.dataType, null));
		}
		s.setArguments(all.toArray(ParameterDefinition[]::new));
		DataType result = f.getReturnType();
		s.setReturnType(f.getSignatureSource() == SourceType.DEFAULT ? Undefined2DataType.dataType
				: result);
		s.setVarArgs(varying);
		try {
			s.setCallingConvention(
				program.getCompilerSpec().getDefaultCallingConvention().getName());
		}
		catch (InvalidInputException e) {
			throw new AssertionError(e); // it is the one of the program
		}
		return s;
	}

	private void setSignature(Function f, FunctionDefinitionDataType s) {
		new ApplyFunctionSignatureCmd(f.getEntryPoint(), s,
			SourceType.ANALYSIS).applyTo(program, monitor);
	}

	/** Each call of a routine with a varying number of parameters says how many it passes. */
	private void overrideCalls(Function callee, Collection<Instruction> calls)
			throws InvalidInputException {
		Map<Integer, FunctionDefinitionDataType> bySize = new HashMap<>();
		for (Instruction i : calls) {
			Function f = program.getFunctionManager().getFunctionContaining(i.getAddress());
			if (f != null && !moved.contains(i.getAddress())) {
				HighFunctionDBUtil.writeOverride(f, i.getAddress(), bySize.computeIfAbsent(
					bytesOf(i), bytes -> signature(callee, bytes, false)));
			}
		}
	}
}
