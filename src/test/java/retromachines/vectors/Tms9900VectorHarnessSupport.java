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
package retromachines.vectors;

import java.io.File;
import java.io.IOException;
import java.io.Reader;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import ghidra.app.util.PseudoDisassembler;
import ghidra.app.util.PseudoInstruction;
import ghidra.program.database.ProgramBuilder;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.lang.Language;
import ghidra.program.model.lang.Register;
import ghidra.program.model.lang.RegisterValue;

import retromachines.vectors.VectorCase.RamByte;
import retromachines.vectors.VectorRunner.CaseResult;

/**
 * Runs TMS9900 vectors (bead grm-1.12.3) for {@link Tms9900VectorSampleTest} and
 * {@link Tms9900VectorExhaustiveTest}. {@code tools/vectors/ti9900-vectors.py} makes them by
 * running single instructions on MAME; there is one file per instruction, named after the opcode
 * with zero operand fields.
 *
 * <p>Each file gives two baseline rows. {@code A000} runs the exact model, where a register is RAM
 * at the workspace pointer. {@code A000.R} runs the register-file model that programs are analyzed
 * with: the case's workspace bytes are moved into R0-R15. Some cases then do not apply, see
 * {@link #unmodelled}, and the instructions in {@link #EXACT_ONLY} have no such row.
 *
 * <p>The status register is one byte per bit in the language, so {@code st} is split. Its bits 4-8
 * do not exist there and are not compared; only {@code RTWP} can load them.
 *
 * <p>{@code cru} lists the CRU bits a case read and wrote, in order. The user operations that stand
 * for the CRU are checked against it and fed from it.
 */
final class Tms9900VectorHarnessSupport {

	static final String LANGUAGE_ID = "TMS9900:BE:16:retro";
	/** One file per instruction; X, IDLE are left out by the generator. */
	static final int INSTRUCTIONS = 67;

	private static final FlagLayout STATUS = new FlagLayout(List.of(
		new FlagLayout.FlagBit("LGT", 15, 1),
		new FlagLayout.FlagBit("AGT", 14, 1),
		new FlagLayout.FlagBit("EQ", 13, 1),
		new FlagLayout.FlagBit("C", 12, 1),
		new FlagLayout.FlagBit("OV", 11, 1),
		new FlagLayout.FlagBit("OP", 10, 1),
		new FlagLayout.FlagBit("XF", 9, 1),
		new FlagLayout.FlagBit("IM", 0, 4)));

	/** BLWP, RTWP and XOP change workspace, which the register-file model handles its own way. */
	private static final Set<Integer> EXACT_ONLY = Set.of(0x0380, 0x0400, 0x2c00);

	private static final int LGT = 0x8000;
	private static final int EQ = 0x2000;

	/** One entry of a case's {@code cru} list. */
	private record CruBit(int address, int bit, boolean read) {
	}

	private final ProgramDB program;
	private final Language language;
	private final VectorRunner exact;
	private final VectorRunner registers;

	private List<CruBit> cru = List.of();
	private int cruNext;
	private boolean cruWrong;

	Tms9900VectorHarnessSupport() throws Exception {
		program = new ProgramBuilder("Test", LANGUAGE_ID).getProgram();
		language = program.getLanguage();
		exact = runner(true);
		registers = runner(false);
	}

	private VectorRunner runner(boolean registersInRam) {
		Map<String, Register> map = new LinkedHashMap<>();
		map.put("pc", language.getProgramCounter());
		map.put("wp", language.getRegister("WP"));
		for (FlagLayout.FlagBit bit : STATUS.fields()) {
			map.put(bit.name(), language.getRegister(bit.name()));
		}
		for (int i = 0; i < 16; i++) {
			map.put("r" + i, language.getRegister("R" + i));
		}
		RegisterValue context = new RegisterValue(language.getRegister("wsRam"),
			BigInteger.valueOf(registersInRam ? 1 : 0));
		return new VectorRunner(language, map, "pc", Map.of())
				.withContextProvider(c -> context)
				.withUseropHandler(this::userop);
	}

	/** Runs every file, in name order. */
	List<OpcodeBaseline> runAll(File dir) throws Exception {
		List<OpcodeBaseline> rows = new ArrayList<>();
		for (File file : VectorHarnessCommon.opcodeFilesIn(dir)) {
			runFile(file, rows);
		}
		return rows;
	}

	private void runFile(File file, List<OpcodeBaseline> rows) throws Exception {
		String name = file.getName().replace(".json", "").toUpperCase(Locale.ROOT);
		int base = Integer.parseInt(name, 16);
		JsonArray array;
		try (Reader in = Files.newBufferedReader(file.toPath(), StandardCharsets.UTF_8)) {
			array = JsonParser.parseReader(in).getAsJsonArray();
		}
		List<VectorCase> cases = VectorParser.parseArray(array);
		String mnemonic = mnemonicOf(cases.get(0));
		rows.add(runRow(name, mnemonic, base, cases, array, true));
		if (!EXACT_ONLY.contains(base)) {
			rows.add(runRow(name + ".R", mnemonic, base, cases, array, false));
		}
	}

	private OpcodeBaseline runRow(String name, String mnemonic, int base, List<VectorCase> cases,
			JsonArray array, boolean registersInRam) {
		int passed = 0;
		int mameErrors = 0;
		int unmodelled = 0;
		int wrongCases = 0;
		TreeSet<String> wrong = new TreeSet<>();
		for (int i = 0; i < cases.size(); i++) {
			VectorCase c = cases.get(i);
			if (!registersInRam && unmodelled(base, c)) {
				unmodelled++;
				continue;
			}
			if (mameDiffers(base, c)) {
				mameErrors++;
				continue;
			}
			cru = cruOf(array.get(i).getAsJsonObject());
			cruNext = 0;
			cruWrong = false;
			CaseResult result = (registersInRam ? exact : registers).run(adapt(c, registersInRam));
			boolean cruPass = !cruWrong && cruNext == cru.size();
			if (result.pass() && cruPass) {
				passed++;
				continue;
			}
			if (!cruPass) {
				wrong.add("CRU");
			}
			for (String mismatch : result.mismatches()) {
				String field = VectorHarnessCommon.fieldNameOf(mismatch);
				wrong.add(field.startsWith("$") ? "RAM" : field);
			}
			if (wrongCases++ < 3) { // enough to see what is wrong
				System.out.println(name + " " + result.mismatches() + " " + c + " " + cru);
			}
		}
		int total = cases.size() - mameErrors - unmodelled;
		return new OpcodeBaseline(name, mnemonic,
			passed == total ? OpcodeBaseline.Status.PASS : OpcodeBaseline.Status.FAIL, passed, total,
			List.copyOf(wrong), 0, 0, mameErrors, unmodelled);
	}

	/**
	 * Cases where MAME does not do what the TMS9900 data manual (May 1976) says; the language follows
	 * the manual. JH jumps when "ST0 = 1 and ST2 = 0", JLE when "ST0 = 0 or ST2 = 1", but MAME looks at
	 * ST0 ("logical greater") alone. The Editor/Assembler manual says the same of JH. RSET is "0 to
	 * ST12 thru ST15", but MAME leaves the interrupt mask as it was.
	 */
	private static boolean mameDiffers(int base, VectorCase c) {
		int st = c.initialRegs().get("st");
		if (base == 0x0360) {
			return (st & 15) != 0;
		}
		return (base == 0x1b00 || base == 0x1200) && (st & LGT) != 0 && (st & EQ) != 0;
	}

	/**
	 * What the register-file model leaves out on purpose: a register reached by its address, an odd
	 * address of a word or a branch target that is not a constant (the chip ignores bit 0, and saying
	 * so would put a mask on every pointer in the C), and the "equal" bit in JH and JLE. See docs/ti994a-memory-map.md section 1.
	 */
	private static boolean unmodelled(int base, VectorCase c) {
		if (base != 0x0360 && mameDiffers(base, c)) {
			return true;
		}
		boolean two = base >= 0x4000;
		boolean one = two || base >= 0x2000 || (base >= 0x0400 && base < 0x0800);
		if (!one) {
			return false;
		}
		Map<Integer, Integer> ram = new HashMap<>();
		c.initialRam().forEach(b -> ram.put(b.address(), b.value()));
		int wp = c.initialRegs().get("wp");
		int pc = c.initialRegs().get("pc");
		int opcode = word(ram, pc);
		int source = opcode & 0x3f;
		int cruBits = (opcode >> 6) & 15;
		boolean bytes = two ? (base & 0x1000) != 0
				: (base == 0x3000 || base == 0x3400) && cruBits >= 1 && cruBits <= 8;
		boolean words = !bytes;
		if (leftOut(ram, wp, pc + 2, source, words)) {
			return true;
		}
		return two && leftOut(ram, wp, source >> 4 == 2 ? pc + 4 : pc + 2,
			(opcode >> 6) & 0x3f, words);
	}

	private static boolean leftOut(Map<Integer, Integer> ram, int wp, int extension,
			int operand, boolean words) {
		int mode = operand >> 4;
		int n = operand & 15;
		if (mode == 0) {
			return false;
		}
		int address = mode == 2 ? word(ram, extension) : 0;
		if (mode != 2 || n != 0) {
			address += word(ram, wp + 2 * n);
		}
		// a little wider: the source may have incremented the destination's register
		int offset = (address & 0xffff) - wp;
		if (words && (address & 1) != 0 && (mode != 2 || n != 0)) {
			return true;
		}
		return offset >= -2 && offset < 32;
	}

	private static int word(Map<Integer, Integer> ram, int address) {
		return (ram.get(address) << 8) | ram.get(address + 1);
	}

	/**
	 * Splits the status register, adds to the final state what the case read and did not write, and
	 * for the register-file model moves the workspace into R0-R15.
	 */
	private static VectorCase adapt(VectorCase c, boolean registersInRam) {
		Map<Integer, Integer> before = new LinkedHashMap<>();
		c.initialRam().forEach(b -> before.put(b.address(), b.value()));
		Map<Integer, Integer> after = new LinkedHashMap<>(before);
		c.finalRam().forEach(b -> after.put(b.address(), b.value()));
		int wp = c.initialRegs().get("wp");
		return new VectorCase(c.name(), regs(c.initialRegs(), before, wp, registersInRam),
			ram(before), regs(c.finalRegs(), after, wp, registersInRam), ram(after));
	}

	private static Map<String, Integer> regs(Map<String, Integer> given, Map<Integer, Integer> ram,
			int wp, boolean registersInRam) {
		Map<String, Integer> regs = new LinkedHashMap<>();
		regs.put("pc", given.get("pc"));
		regs.put("wp", given.get("wp"));
		for (FlagLayout.FlagBit bit : STATUS.fields()) {
			regs.put(bit.name(), bit.valueIn(given.get("st")));
		}
		for (int i = 0; i < 16 && !registersInRam; i++) {
			Integer high = ram.remove(wp + 2 * i);
			Integer low = ram.remove(wp + 2 * i + 1);
			if (high != null && low != null) {
				regs.put("r" + i, high << 8 | low);
			}
		}
		return regs;
	}

	private static List<RamByte> ram(Map<Integer, Integer> bytes) {
		List<RamByte> list = new ArrayList<>();
		bytes.forEach((address, value) -> list.add(new RamByte(address, value)));
		return list;
	}

	private static List<CruBit> cruOf(JsonObject c) {
		List<CruBit> list = new ArrayList<>();
		if (c.has("cru")) {
			for (JsonElement e : c.getAsJsonArray("cru")) {
				JsonArray a = e.getAsJsonArray();
				list.add(new CruBit(a.get(0).getAsInt(), a.get(1).getAsInt(),
					a.get(2).getAsString().equals("r")));
			}
		}
		return list;
	}

	private long userop(String name, long[] args) {
		switch (name) {
			case "readCruBit":
				return cruBit((int) args[0], 0, true);
			case "writeCruBit":
				return cruBit((int) args[0], (int) args[1], false);
			case "readCruBits":
				long value = 0;
				for (int i = 0; i < args[1]; i++) {
					value |= (long) cruBit((int) args[0] + i, 0, true) << i;
				}
				return value;
			case "writeCruBits":
				for (int i = 0; i < args[1]; i++) {
					cruBit((int) args[0] + i, (int) ((args[2] >> i) & 1), false);
				}
				return 0;
			case "resetExternal", "clockOn", "clockOff", "loadOrRestart":
				return 0;
			default:
				throw new IllegalStateException("user operation " + name + " in a vector");
		}
	}

	/** Takes the next entry of the case's list, which must be this bit. A CRU address is twice it. */
	private int cruBit(int bit, int value, boolean read) {
		CruBit want = cruNext < cru.size() ? cru.get(cruNext) : null;
		cruNext++;
		if (want == null || want.address() != 2 * bit || want.read() != read ||
			(!read && want.bit() != value)) {
			cruWrong = true;
			return 0;
		}
		return want.bit();
	}

	private String mnemonicOf(VectorCase c) throws Exception {
		int pc = c.initialRegs().get("pc");
		PseudoInstruction instruction = new PseudoDisassembler(program).disassemble(
			program.getAddressFactory().getDefaultAddressSpace().getAddress(pc),
			pad(VectorHarnessCommon.contiguousBytes(c, pc, 6)));
		return instruction == null ? "-" : instruction.getMnemonicString();
	}

	private static byte[] pad(byte[] bytes) {
		return Arrays.copyOf(bytes, 16);
	}

	static List<OpcodeBaseline> readBaseline(File file) throws IOException {
		return OpcodeBaseline.parse(Files.readAllLines(file.toPath(), StandardCharsets.UTF_8));
	}

	static void writeBaseline(File file, String by, List<OpcodeBaseline> rows) throws IOException {
		List<String> lines = new ArrayList<>();
		lines.add("# " + file.getName() + " -- written by " + by + "; see that class for how.");
		lines.add("# Review the diff, do not hand-edit. Format: retromachines.vectors.OpcodeBaseline.");
		lines.add("# A000 is the exact model (registers in RAM), A000.R the register-file model. What");
		lines.add("# (N corpus-defect) and (N unmodelled) leave out: Tms9900VectorHarnessSupport,");
		lines.add("# mameDiffers and unmodelled.");
		lines.addAll(OpcodeBaseline.formatAll(rows));
		Files.write(file.toPath(), lines, StandardCharsets.UTF_8);
	}
}
