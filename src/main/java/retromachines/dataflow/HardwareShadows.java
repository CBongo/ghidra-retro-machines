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
package retromachines.dataflow;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.SortedMap;
import java.util.TreeMap;
import java.util.regex.Pattern;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

import retromachines.nes.NesRomLoader;

/**
 * Finds the shadows of hardware registers in 6502 code (bead grm-nnrx): the RAM cells whose value
 * goes to a register that cannot be read back, or that is only written at the right moment.
 *
 * <p>A store to a register is tied to a cell when, in the straight code before it, the value was
 * loaded from the cell, or when the same value is stored to both. A cell is the shadow when that
 * holds for most stores to the register and the cell is not used as a pointer or a counter. A
 * constant that is stored to the register only counts for a cell that gets it too, because
 * programs set registers at the start without a shadow. The limits come from a measurement on 775
 * NES programs.
 */
public final class HardwareShadows {

	/**
	 * A cell or block that shadows a register.
	 *
	 * @param at where it is
	 * @param name its name, such as {@code PPUCTRL_shadow}
	 * @param why how it is known
	 */
	public record Shadow(Address at, String name, String why) {}

	/** How far back and forth from a store its value is followed. */
	private static final int MAX_STEPS = 12;
	/** So many of the stores to a register must be tied to the cell. */
	private static final double MIN_SHARE = 0.5;
	/** At most so many of the uses of a cell may be ones that a shadow does not have. */
	private static final double MAX_ODD = 0.25;
	private static final double MAX_POINTER = 0.1;
	/**
	 * At least so many of the uses of a cell must be with the register. Little is enough for the
	 * picture: a game computes with its scroll position. Sound values are often in a scratch cell.
	 */
	private static final double MIN_OF_USES = 0.02;
	private static final double MIN_OF_USES_FEW_STORES = 0.05;
	private static final double MIN_OF_USES_SOUND = 0.25;
	/** A cell with at most so many uses can be a shadow when only one store is tied to it. */
	private static final int FEW_USES = 12;
	private static final int FEW_USES_SOUND = 4;

	/** What the names end with. */
	public static final String SUFFIX = "_shadow";
	private static final int SCROLL = 0x2005;
	/** The name that Ghidra makes for a field without one. */
	private static final Pattern UNNAMED_FIELD = Pattern.compile("field\\d+_0x[0-9a-f]+");
	/** NES registers that data goes through; a cell that leads to one is only the next byte. */
	private static final Set<Integer> PORTS =
		Set.of(0x2002, 0x2003, 0x2004, 0x2006, 0x2007, 0x4011, 0x4016, 0x4017);

	private enum Index {
		NONE, X, Y, INDIRECT
	}

	/** An instruction as the search needs it: the register it is about, and its operand. */
	private record Op(String mnemonic, char register, int address, Index index, int immediate) {
		/** {@return whether it stores a register} */
		boolean stores() {
			return mnemonic.startsWith("ST") && address >= 0;
		}

		/** {@return whether it loads a register} */
		boolean loads() {
			return mnemonic.startsWith("LD");
		}
	}

	/** A place in RAM, or a block when there is an index. */
	private record Cell(int at, Index index) {}

	private static final class Register {
		int stores;
		int constants;
		/** For each cell, the stores that are tied to it. */
		final Map<Cell, Integer> tied = new LinkedHashMap<>();
		final Map<Integer, Integer> values = new TreeMap<>();
	}

	private static final class Uses {
		int all;
		int odd;
		int pointer;
	}

	private final Program program;
	private final boolean nes;
	private final Map<Integer, Uses> uses = new HashMap<>();
	/** By name: the two writes to the scroll register count as two registers. */
	private final SortedMap<String, Register> registers = new TreeMap<>();
	private final List<String> refused = new ArrayList<>();

	private HardwareShadows(Program program) {
		this.program = program;
		this.nes = NesRomLoader.NAME.equals(program.getExecutableFormat());
	}

	/**
	 * Finds the shadows.
	 *
	 * @param program a program of the 6502 family
	 * @param refused gets a line for each cell that came near
	 * @param monitor for cancelling
	 * @return the shadows
	 * @throws CancelledException if cancelled
	 */
	public static List<Shadow> find(Program program, List<String> refused, TaskMonitor monitor)
			throws CancelledException {
		HardwareShadows h = new HardwareShadows(program);
		for (Instruction i : program.getListing().getInstructions(true)) {
			monitor.checkCancelled();
			Op op = decode(i);
			if (op == null) {
				continue;
			}
			h.use(op);
			if (op.stores() && op.index != Index.INDIRECT && h.isRegister(op.address)) {
				h.store(i, op);
			}
		}
		List<Shadow> found = h.choose();
		refused.addAll(h.refused);
		return found;
	}

	private static Op decode(Instruction i) {
		byte[] b;
		try {
			b = i.getBytes();
		}
		catch (MemoryAccessException e) {
			return null;
		}
		int code = b[0] & 0xff;
		String m = i.getMnemonicString().toUpperCase(Locale.ROOT);
		char register = m.length() == 3 && (m.startsWith("LD") || m.startsWith("ST")) ? m.charAt(2)
				: 'A';
		int operand = b.length == 3 ? (b[1] & 0xff) | (b[2] & 0xff) << 8
				: b.length == 2 ? b[1] & 0xff : -1;
		boolean y = code == 0xb6 || code == 0x96 || code == 0xbe;
		if (i.getFlowType().isJump() || i.getFlowType().isCall()) {
			return new Op(m, register, -1, Index.NONE, -1);
		}
		return switch (code & 0x1f) {
			case 0x09 -> new Op(m, register, -1, Index.NONE, operand);
			case 0x00, 0x02 -> new Op(m, register, -1, Index.NONE, operand); // LDY #, CPX # ...
			case 0x14, 0x15, 0x16, 0x1c, 0x1d, 0x1e -> new Op(m, register, operand,
				y ? Index.Y : Index.X, -1);
			case 0x19 -> new Op(m, register, operand, Index.Y, -1);
			case 0x01 -> new Op(m, register, -1, Index.INDIRECT, -1); // rare; mostly data
			case 0x11, 0x12 -> new Op(m, register, operand, Index.INDIRECT, -1);
			default -> new Op(m, register, operand, Index.NONE, -1);
		};
	}

	private MemoryBlock block(int at) {
		return program.getMemory()
				.getBlock(program.getAddressFactory().getDefaultAddressSpace().getAddress(at));
	}

	private boolean isRegister(int at) {
		if (nes && PORTS.contains(at)) {
			return false;
		}
		MemoryBlock b = block(at);
		return b != null && b.isVolatile();
	}

	private boolean isRam(int at) {
		MemoryBlock b = at < 0 ? null : block(at);
		return b != null && b.isWrite() && !b.isVolatile() && (at < 0x800 || !b.isExecute());
	}

	private void use(Op op) {
		if (op.address < 0 || !isRam(op.address)) {
			return;
		}
		Uses u = uses.computeIfAbsent(op.address, k -> new Uses());
		u.all++;
		if (op.index == Index.INDIRECT) {
			u.pointer++;
			Uses high = uses.computeIfAbsent(op.address + 1, k -> new Uses());
			high.all++;
			high.pointer++;
		}
		else if (Set.of("INC", "DEC", "ADC", "SBC", "CMP", "CPX", "CPY").contains(op.mnemonic)) {
			u.odd++;
		}
	}

	// ---------------------------------------------------------------- one store

	private void store(Instruction store, Op op) {
		Register r = registers.computeIfAbsent(nameOf(store, op), k -> new Register());
		r.stores++;
		Set<Cell> cells = new LinkedHashSet<>();
		boolean constant = false;
		Instruction at = store;
		for (int n = 0; n < MAX_STEPS && !isJoined(at); n++) {
			at = before(at);
			Op o = at == null ? null : decode(at);
			if (o == null || at.getFlowType().isCall()) {
				break;
			}
			if (o.stores() && o.register == op.register) {
				note(cells, o, op);
			}
			else if (o.loads() && o.register == op.register) {
				if (o.immediate >= 0) {
					constant = true;
					r.values.merge(o.immediate, 1, Integer::sum);
				}
				else {
					note(cells, o, op);
				}
				break;
			}
			else if (changes(o, op.register) || (op.index != Index.NONE &&
				changes(o, op.index == Index.X ? 'X' : 'Y'))) {
				break;
			}
		}
		at = store;
		for (int n = 0; n < MAX_STEPS; n++) {
			at = at.getFallThrough() == null ? null
					: program.getListing().getInstructionAt(at.getFallThrough());
			Op o = at == null ? null : decode(at);
			if (o == null || !o.stores() || isJoined(at)) {
				break;
			}
			if (o.register == op.register) {
				note(cells, o, op);
			}
		}
		if (constant && cells.isEmpty()) {
			r.constants++;
		}
		cells.forEach(c -> r.tied.merge(c, 1, Integer::sum));
	}

	/** Notes the cell of {@code o} when it can go with a store to the register of {@code to}. */
	private void note(Set<Cell> cells, Op o, Op to) {
		if (o.index == to.index && isRam(o.address)) {
			cells.add(new Cell(o.address, o.index));
		}
	}

	/** Whether the value is another one afterwards; bits set and cleared do not make it so. */
	private static boolean changes(Op o, char register) {
		return switch (register) {
			case 'A' -> (o.loads() && o.register == 'A') ||
				Set.of("ADC", "SBC", "PLA", "TXA", "TYA").contains(o.mnemonic) ||
				(o.address < 0 && Set.of("ASL", "LSR", "ROL", "ROR").contains(o.mnemonic));
			case 'X' -> (o.loads() && o.register == 'X') ||
				Set.of("TAX", "TSX", "INX", "DEX").contains(o.mnemonic);
			default -> (o.loads() && o.register == 'Y') ||
				Set.of("TAY", "INY", "DEY").contains(o.mnemonic);
		};
	}

	private Instruction before(Instruction i) {
		Address from = i.getFallFrom();
		return from == null ? null : program.getListing().getInstructionAt(from);
	}

	private boolean isJoined(Instruction i) {
		for (Reference r : program.getReferenceManager().getReferencesTo(i.getMinAddress())) {
			if (r.getReferenceType().isFlow()) {
				return true;
			}
		}
		return false;
	}

	// ---------------------------------------------------------------- names

	private String nameOf(Instruction store, Op op) {
		Address at = program.getAddressFactory().getDefaultAddressSpace().getAddress(op.address);
		Symbol s = program.getSymbolTable().getPrimarySymbol(at);
		// a table of jump targets that is too long puts switch labels on registers
		String name = s == null || s.isDynamic() || s.getSource() == SourceType.ANALYSIS ? null
				: s.getName();
		Data d = name != null ? null : program.getListing().getDefinedDataContaining(at);
		if (d != null) {
			Data part = d.getPrimitiveAt((int) at.subtract(d.getMinAddress()));
			String field = part == null ? null : part.getFieldName();
			if (field != null && !UNNAMED_FIELD.matcher(field).matches()) {
				// two chips of one kind have the same names, such as the CIAs of the C64
				name = nes ? field : String.format("%s_%04x", field, op.address);
			}
		}
		if (name == null) {
			name = String.format("IO_%04x", op.address);
		}
		if (nes && op.address == SCROLL) {
			return name + (isSecond(store) ? "_y" : "_x");
		}
		return op.index == Index.NONE ? name : name + "," + op.index;
	}

	/** Whether another write to the scroll register comes just before this one. */
	private boolean isSecond(Instruction store) {
		Instruction at = store;
		for (int n = 0; n < MAX_STEPS && !isJoined(at); n++) {
			at = before(at);
			Op o = at == null ? null : decode(at);
			if (o == null || at.getFlowType().isCall()) {
				return false;
			}
			if (o.stores() && o.address == SCROLL) {
				return !isSecond(at);
			}
		}
		return false;
	}

	// ---------------------------------------------------------------- choice

	/** A cell that can be the shadow of a register, and how many stores say so. */
	private record Candidate(String register, int at, int tied, String numbers) {}

	private List<Shadow> choose() {
		Map<String, Shadow> found = new LinkedHashMap<>();
		SortedMap<Integer, List<Candidate>> cells = new TreeMap<>();
		registers.forEach((name, r) -> {
			if (nes && name.equals("OAMDMA")) {
				sprites(r, found);
			}
			r.tied.keySet()
					.stream()
					.max(Comparator.comparingInt((Cell c) -> r.tied.get(c))
							.thenComparingInt(c -> -c.at))
					.ifPresent(best -> {
						Uses u = uses.getOrDefault(best.at, new Uses());
						int tied = r.tied.get(best);
						String register = name.replaceFirst(",.*", "");
						Candidate c = new Candidate(register, best.at, tied,
							tied + " of " + r.stores + " stores, " + r.constants +
								" of constants only; cell has " + u.all + " uses, " + u.odd +
								" odd, " + u.pointer + " as a pointer");
						String no = refuse(r, tied, u, register);
						if (no == null) {
							cells.computeIfAbsent(best.at, k -> new ArrayList<>()).add(c);
						}
						else {
							refuse(c, no);
						}
					});
		});
		Map<String, Candidate> chosen = new TreeMap<>();
		cells.forEach((at, all) -> {
			all.sort(Comparator.comparingInt(Candidate::tied).reversed());
			Candidate first = all.get(0);
			if (all.stream()
					.anyMatch(c -> !c.register.equals(first.register) &&
						c.tied * 2 > first.tied)) {
				refuse(first, "goes to other registers");
				return;
			}
			chosen.merge(first.register, first, (a, b) -> {
				refuse(a.tied >= b.tied ? b : a, "another cell has more stores");
				return a.tied >= b.tied ? a : b;
			});
		});
		chosen.forEach((name, c) -> found.put(name,
			new Shadow(program.getAddressFactory().getDefaultAddressSpace().getAddress(c.at),
				name + SUFFIX, c.numbers)));
		return new ArrayList<>(found.values());
	}

	private void refuse(Candidate c, String why) {
		refused.add(
			c.register + " " + Integer.toHexString(c.at) + ": " + why + ": " + c.numbers);
	}

	/** {@return why the cell is not the shadow, or null} */
	private String refuse(Register r, int tied, Uses u, String register) {
		boolean picture = nes && (register.startsWith("PPU") || register.startsWith("OAM"));
		double share = (double) tied / Math.max(1, u.all);
		if (tied < MIN_SHARE * (r.stores - r.constants)) {
			return "too few stores";
		}
		if (tied == 1 && u.all > (picture ? FEW_USES : FEW_USES_SOUND)) {
			return "seen once";
		}
		if (u.pointer > MAX_POINTER * u.all) {
			return "a pointer";
		}
		if (u.odd > MAX_ODD * u.all && !(nes && register.startsWith("PPUSCROLL"))) {
			return "counted or compared";
		}
		double least = tied >= MIN_SHARE * r.stores ? MIN_OF_USES
				: picture ? MIN_OF_USES_FEW_STORES : MIN_OF_USES_SOUND;
		return share <= least ? "mostly used for other things" : null;
	}

	/** The page that goes to the sprite memory says itself where it is. */
	private void sprites(Register r, Map<String, Shadow> found) {
		r.values.forEach((page, n) -> {
			if (isRam(page << 8) && n * 2 > r.stores) {
				found.put("OAM", new Shadow(
					program.getAddressFactory().getDefaultAddressSpace().getAddress(page << 8),
					"OAM" + SUFFIX, "page sent by " + n + " of " + r.stores + " stores"));
			}
		});
	}
}
