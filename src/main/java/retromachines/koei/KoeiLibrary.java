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

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;
import java.util.zip.CRC32;

import ghidra.app.cmd.function.ApplyFunctionSignatureCmd;
import ghidra.app.util.cparser.C.ParseException;
import ghidra.app.util.parser.FunctionSignatureParser;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.FunctionDefinitionDataType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.CancelledException;
import ghidra.util.exception.DuplicateNameException;
import ghidra.util.exception.InvalidInputException;

/**
 * Names the routines of the C library in the bytecode of Koei's games (bead grm-m36q.27), and gives
 * them their parameters. Simple ones are the same bytes in many games, apart from the addresses in
 * them. {@code printf} differs, and is told by what it does.
 */
public final class KoeiLibrary {

	/** What {@link #keyOf} gives for a routine, and its signature. */
	private static final Map<String, String> BYTECODE = Map.of(
		"23:f14795d4", "char * strcpy(char *to, char *from)",
		"34:bb744833", "char * strcat(char *to, char *from)",
		"22:bb885660", "int strlen(char *text)",
		"37:77741a00", "int toupper(int c)",
		"34:6de68e08", "int read_number(char **text)");

	/** How machine code starts, and the signature of that routine. */
	private static final Map<Pattern, String> NATIVE = Map.of(
		KoeiRom.bytes("a0 05 b1 02 99 06 00 88 c0 01 d0 f6 a5 0b c5 09 f0 05 b0 34"),
		"unsigned int min(unsigned int a, unsigned int b)",
		KoeiRom.bytes("a0 05 b1 02 99 06 00 88 c0 01 d0 f6 a5 0b c5 09 f0 05 b0 0c"),
		"unsigned int max(unsigned int a, unsigned int b)",
		KoeiRom.bytes("a0 06 b1 02 99 0a 00 88 c0 01 d0 f6 a0 00 a5 10 a6 0e f0 0a 91 0c"),
		"void memset(void *to, unsigned int count, int value)",
		KoeiRom.bytes("a0 07 b1 02 99 08 00 88 10 f8 a2 00 a5 0e d0 06 a5 0f f0 17 c6 0f a1 0a"),
		"void memcpy(void *from, void *to, unsigned int count)",
		KoeiRom.bytes("a0 17 b1 02 99 4e 00 88 c0 01 d0 f6 a9 .. 48 a9 .. 48 08 6c"),
		"unsigned int syscall(unsigned int number, ...)",
		KoeiRom.bytes("20 .. .. 20 .. .. a5 08 a0 04 91 02 c8 a5 09 91 02 a0 06 b1 02 85 0c"),
		"unsigned int farcall(unsigned int window, unsigned int bank, void *function, ...)");

	private static final int START_BYTES = 32;
	/** A routine that only passes its parameters on is not longer. */
	private static final int WRAPPER_BYTES = 24;
	private static final int WORD = 2;

	private final Program program;
	private final FunctionSignatureParser parser;

	private KoeiLibrary(Program program) {
		this.program = program;
		this.parser = new FunctionSignatureParser(program.getDataTypeManager(), null);
	}

	/** Names what it knows in {@code program}; {@code natives} are the routines in machine code. */
	static void name(Program program, Set<Address> natives)
			throws CancelledException, InvalidInputException {
		new KoeiLibrary(program).name(natives);
	}

	private void name(Set<Address> natives) throws CancelledException, InvalidInputException {
		Map<String, List<Function>> byKey = new HashMap<>();
		Function formatter = null;
		for (Function f : program.getFunctionManager().getFunctions(true)) {
			if (natives.contains(f.getEntryPoint())) {
				String start = startOf(f.getEntryPoint());
				for (Map.Entry<Pattern, String> e : NATIVE.entrySet()) {
					if (e.getKey().matcher(start).lookingAt()) {
						apply(f, e.getValue());
					}
				}
				continue;
			}
			byKey.computeIfAbsent(keyOf(program, f), k -> new ArrayList<>()).add(f);
			if (formatter == null && isFormatter(f)) {
				formatter = f;
			}
		}
		for (Map.Entry<String, String> e : BYTECODE.entrySet()) {
			for (Function f : byKey.getOrDefault(e.getKey(), List.of())) {
				apply(f, e.getValue());
			}
		}
		if (formatter != null) {
			nameOutput(formatter, natives);
		}
	}

	/** What is before the percent sign's letter is for a switch: one for a number, one for text. */
	private boolean isFormatter(Function f) {
		Set<Integer> cases = new HashSet<>();
		boolean percent = false;
		for (Instruction i : program.getListing().getInstructions(f.getBody(), true)) {
			Scalar s = i.getScalar(0);
			if (i.getMnemonicString().equals("CASE") && s != null) {
				cases.add((int) s.getUnsignedValue());
			}
			Scalar operand = i.getScalar(1);
			percent |= i.getMnemonicString().equals("LD") && operand != null &&
				operand.getUnsignedValue() == '%';
		}
		return percent && (cases.containsAll(Set.of((int) 'D', (int) 'S')) ||
			cases.containsAll(Set.of((int) 'd', (int) 's')));
	}

	/** printf and puts, in the styles that the formatter and the output routine have. */
	private void nameOutput(Function formatter, Set<Address> natives)
			throws CancelledException, InvalidInputException {
		List<Function> print = calledBy(formatter).stream()
				.filter(f -> natives.contains(f.getEntryPoint()) &&
					f.getSymbol().getSource() != SourceType.USER_DEFINED &&
					f.getSignatureSource() != SourceType.USER_DEFINED)
				.toList();
		int bytes = 0;
		for (Function f : program.getFunctionManager().getFunctions(true)) {
			if (natives.contains(f.getEntryPoint()) ||
				f.getBody().getNumAddresses() > WRAPPER_BYTES) {
				continue;
			}
			List<Function> calls = calledBy(f);
			if (calls.size() != 1) {
				continue;
			}
			if (calls.get(0).equals(formatter)) {
				bytes = bytesPassed(f);
				apply(f, "void printf" + styleOf(f, bytes > 2 * WORD) + "(char *format, ...)");
			}
			else if (print.size() == 1 && calls.get(0).equals(print.get(0))) {
				int passed = bytesPassed(f);
				apply(f, "void puts" + styleOf(f, passed > WORD) + "(char *text)");
				apply(print.get(0),
					"void print(char *text" + (passed > WORD ? ", int style)" : ")"));
			}
		}
		if (bytes > 0) {
			apply(formatter, "void vprintf(char *format, void *values" +
				(bytes > 2 * WORD ? ", int style)" : ")"));
		}
	}

	/**
	 * The style is the last parameter, which is pushed first. In some games it is a number, and in
	 * others the address of the routine that shows the text.
	 */
	private String styleOf(Function f, boolean has) {
		for (Instruction i : program.getListing().getInstructions(f.getBody(), true)) {
			if (has && i.getMnemonicString().equals("PUSH")) {
				Scalar s = i.getScalar(0);
				return s == null || s.getUnsignedValue() == 0 ? ""
						: "_" + Long.toHexString(s.getUnsignedValue());
			}
		}
		return "";
	}

	private int bytesPassed(Function f) {
		for (Instruction i : program.getListing().getInstructions(f.getBody(), true)) {
			if (i.getFlowType().isCall() && i.getLength() == 4) {
				Scalar s = i.getScalar(1);
				return s == null ? 0 : (int) s.getUnsignedValue();
			}
		}
		return 0;
	}

	private void apply(Function f, String signature)
			throws CancelledException, InvalidInputException {
		try {
			FunctionDefinitionDataType s = parser.parse(null, signature);
			s.setCallingConvention(
				program.getCompilerSpec().getDefaultCallingConvention().getName());
			new ApplyFunctionSignatureCmd(f.getEntryPoint(), s, SourceType.USER_DEFINED)
					.applyTo(program);
			f.setName(s.getName(), SourceType.ANALYSIS);
		}
		catch (ParseException | DuplicateNameException e) {
			throw new AssertionError(signature, e);
		}
	}

	private String startOf(Address a) {
		byte[] bytes = new byte[START_BYTES];
		try {
			program.getMemory().getBytes(a, bytes);
		}
		catch (MemoryAccessException e) {
			return ""; // at the end of a bank
		}
		return new String(bytes, StandardCharsets.ISO_8859_1);
	}

	private List<Function> calledBy(Function f) {
		Set<Function> all = new LinkedHashSet<>();
		for (Instruction i : program.getListing().getInstructions(f.getBody(), true)) {
			for (Reference r : i.getReferencesFrom()) {
				Function to = r.getReferenceType().isCall()
						? program.getFunctionManager().getFunctionAt(r.getToAddress())
						: null;
				if (to != null) {
					all.add(to);
				}
			}
		}
		return List.copyOf(all);
	}

	/** {@return the length of a routine and a checksum of its bytes, without addresses} */
	public static String keyOf(Program program, Function f) {
		CRC32 sum = new CRC32();
		int length = 0;
		try {
			for (Instruction i : program.getListing().getInstructions(f.getBody(), true)) {
				byte[] bytes = i.getBytes();
				int at = addressIn(i, bytes);
				if (at >= 0) {
					bytes[at] = bytes[at + 1] = 0;
				}
				sum.update(bytes);
				length += bytes.length;
			}
		}
		catch (MemoryAccessException e) {
			return "";
		}
		return length + ":" + Long.toHexString(sum.getValue());
	}

	/** {@return where the operand is that is an address, or -1} */
	private static int addressIn(Instruction i, byte[] bytes) {
		int opcode = bytes[0] & 0xff;
		return switch (i.getMnemonicString()) {
			case "ENTER", "CALL", "CALLF", "JP", "JZ", "JNZ" -> bytes.length > 2 ? 1 : -1;
			case "CASE" -> 2;
			case "DEFAULT" -> 0;
			case "SWITCH" -> 5;
			default -> opcode >= 0xa4 && opcode <= 0xab ? 1
					: opcode == 0xb7 && bytes[1] >= 0x10 && bytes[1] <= 0x13 ? 2 : -1;
		};
	}
}
