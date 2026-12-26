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
package retromachines.ti99;

import java.math.BigInteger;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressIterator;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.data.DataUtilities;
import ghidra.program.model.data.DataUtilities.ClearDataMode;
import ghidra.program.model.data.PointerDataType;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.ContextChangeException;
import ghidra.program.model.listing.FlowOverride;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolTable;
import ghidra.program.model.util.CodeUnitInsertionException;
import ghidra.util.exception.CancelledException;
import ghidra.util.exception.InvalidInputException;
import ghidra.util.task.TaskMonitor;

import retromachines.descriptor.DescriptorHints;
import retromachines.flow.ContiguousFunctionJumpAnalyzer;
import retromachines.support.AnalyzerGates;
import retromachines.support.AnalyzerLog;

/**
 * Follows the workspace pointer and tells the TMS9900 language what it needs to know about it (bead
 * grm-1.12.11, docs/ti994a-memory-map.md section 1).
 * <ul>
 * <li>{@code BLWP @vector}: the vector becomes {workspace, start}, the start a function.</li>
 * <li>WP at the start of each function, where all callers agree.</li>
 * <li>{@code @>8302} while WP is >8300 is R1: the instruction is marked, so that the C shows R1.</li>
 * <li>Code between two {@code LWPI}s that runs in another workspace gets the second registers.</li>
 * <li>{@code BLWP}: the registers of the caller that the routine reads and writes are marked.</li>
 * </ul>
 * Everything is worked out again on each run and only differences are written, so running it twice
 * changes nothing.
 */
public class TmsWorkspaceAnalyzer extends AbstractAnalyzer {

	private static final String NAME = "TI-99/4A Workspaces";
	private static final String DESCRIPTION =
		"Follows the workspace pointer through LWPI, BL, BLWP and RTWP. Makes functions from BLWP " +
			"vectors, sets WP at each function, and tells the decompiler which memory operands are " +
			"registers and which registers a BLWP routine uses (grm-1.12.11).";
	/** Vectors that the processor uses: reset, interrupt 1, XOP 0 to 2 and LOAD. */
	private static final int[] VECTORS = { 0x0000, 0x0004, 0x0040, 0x0044, 0x0048, 0xFFFC };
	private static final String BLWP_CONVENTION = "__blwp";
	private static final String SECOND_CONVENTION = "__asm2";

	public TmsWorkspaceAnalyzer() {
		super(NAME, DESCRIPTION, AnalyzerType.INSTRUCTION_ANALYZER);
		setPriority(AnalysisPriority.FUNCTION_ANALYSIS.after());
		setDefaultEnablement(true);
		setSupportsOneTimeAnalysis();
	}

	@Override
	public boolean canAnalyze(Program program) {
		return AnalyzerGates.isTms9900(program);
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
			throws CancelledException {
		new Run(program, monitor).run();
		return true;
	}

	/** The marks of one instruction. */
	private static final class Marks {
		private final Map<String, Integer> fields = new LinkedHashMap<>();

		void operand(char which, int offset) {
			fields.put(which + "al", 1);
			fields.put(which + "ab", offset);
		}
	}

	private final class Run {
		private final Program program;
		private final Listing listing;
		private final TaskMonitor monitor;
		private final Map<String, Register> fields = new LinkedHashMap<>();
		private final Map<Address, TmsCallerRegisters> callees = new HashMap<>();
		private final Map<Address, Integer> entries = new HashMap<>();
		private final Map<Address, Address> blwpTargets = new HashMap<>();

		Run(Program program, TaskMonitor monitor) {
			this.program = program;
			this.monitor = monitor;
			listing = program.getListing();
			for (String name : new String[] { "wsAlt", "sal", "sab", "dal", "dab" }) {
				fields.put(name, program.getRegister(name));
			}
			for (int n = 0; n < 16; n++) {
				fields.put("cr" + n, program.getRegister("cr" + n));
				fields.put("cw" + n, program.getRegister("cw" + n));
			}
		}

		void run() throws CancelledException {
			entries();
			int vectors = blwpVectors();
			TmsWorkspaces spaces = new TmsWorkspaces(program, entries);
			int marked = 0;
			for (TmsWorkspaces.Routine r : spaces.routines()) {
				monitor.checkCancelled();
				assumeWp(r);
				convention(r);
				for (Address at : r.wp.keySet()) {
					marked += mark(r, at);
				}
			}
			if (vectors + marked > 0) {
				AnalyzerLog.info(TmsWorkspaceAnalyzer.this, "typed " + vectors +
					" BLWP vector(s), marked " + marked + " instruction(s) that use a workspace" +
					(spaces.unseparated() == 0 ? "" : "; " + spaces.unseparated() +
						" function(s) use more than two workspaces, which are not all told apart"));
			}
		}

		/** WP where code is entered from outside. */
		private void entries() {
			AddressIterator it = program.getSymbolTable().getExternalEntryPointIterator();
			while (it.hasNext()) {
				Address a = it.next();
				if (a.getOffset() >= 0x6000 && a.getOffset() < 0x8000) {
					// Some Parker Brothers titles: >55, a count, and {workspace, start} pairs.
					boolean pair = TmsWorkspaces.word(program, a.getNewAddress(0x6000)) >> 8 == 0x55 &&
						TmsWorkspaces.word(program, a.getNewAddress(0x6004)) == a.getOffset();
					entries.put(a, pair ? TmsWorkspaces.word(program, a.getNewAddress(0x6002))
							: TmsWorkspaces.GPL_WORKSPACE);
				}
			}
			// The console calls the interrupt hook routine from there, too (TmsPortsAnalyzer).
			for (Address a : DescriptorHints.parseAsyncEntryPoints(program)) {
				entries.put(a, TmsWorkspaces.GPL_WORKSPACE);
			}
			for (int v : VECTORS) {
				Address at = program.getAddressFactory().getDefaultAddressSpace().getAddress(v);
				int wp = TmsWorkspaces.word(program, at);
				int pc = TmsWorkspaces.word(program, at.add(2));
				if (wp > 0 && pc > 0) {
					entries.put(at.getNewAddress(pc & 0xFFFE), wp & 0xFFFE);
				}
			}
		}

		private int blwpVectors() throws CancelledException {
			int made = 0;
			AddressSet starts = new AddressSet();
			Map<Address, Address> vectors = new LinkedHashMap<>();
			for (Instruction ins : listing.getInstructions(true)) {
				monitor.checkCancelled();
				TmsCode c = TmsWorkspaces.decode(program, ins);
				if (c == null || !c.isBlwp() || c.target() < 0) {
					continue;
				}
				Address vector = ins.getAddress().getNewAddress(c.target());
				int wp = TmsWorkspaces.word(program, vector);
				int pc = TmsWorkspaces.word(program, vector.getNewAddress(c.target() + 2 & 0xFFFE));
				Address start = pc <= 0 || (pc & 1) != 0 ? null : vector.getNewAddress(pc);
				// The workspace is RAM and the start is code; anything else is not a vector.
				if (start == null || wp <= 0 || (wp & 1) != 0 || isLoaded(vector.getNewAddress(wp)) ||
					TmsWorkspaces.word(program, start) < 0 ||
					TmsCode.at(at -> TmsWorkspaces.word(program, start.getNewAddress(at & 0xFFFE)),
						pc) == null) {
					continue;
				}
				blwpTargets.put(ins.getAddress(), start);
				vectors.put(vector, start);
				entries.merge(start, wp, (a, b) -> a.equals(b) ? a : TmsWorkspaces.UNKNOWN);
				name(vector.getNewAddress(wp), "WS");
				if (listing.getInstructionAt(start) == null) {
					starts.add(start);
				}
				reference(ins, start);
			}
			for (Address vector : vectors.keySet()) {
				made += type(vector) ? 1 : 0;
			}
			if (!starts.isEmpty()) {
				new DisassembleCommand(starts, null, true).applyTo(program, monitor);
			}
			for (Address start : vectors.values()) {
				if (listing.getInstructionAt(start) != null &&
					program.getFunctionManager().getFunctionAt(start) == null) {
					function(start);
				}
			}
			return made;
		}

		/**
		 * The start may be a case of a switch, too (DRAWPIO >E400). Then its label is in a namespace
		 * inside a function, where a function cannot be, and the command fails after it has cut the
		 * other bodies; {@link TmsFunctionBodiesAnalyzer} mends them and analysis never ends
		 * (grm-1.12.52). A function with a name of its own is global and leaves the label alone.
		 */
		private void function(Address start) {
			String name = ContiguousFunctionJumpAnalyzer.isNamedInsideAFunction(program, start)
					? String.format("BLWP_%04x", start.getOffset())
					: null;
			new CreateFunctionCmd(name, start, null, SourceType.ANALYSIS).applyTo(program, monitor);
		}

		private boolean isLoaded(Address a) {
			MemoryBlock b = program.getMemory().getBlock(a);
			return b != null && b.isInitialized() && !b.isWrite();
		}

		private void reference(Instruction call, Address start) {
			for (Reference r : call.getReferencesFrom()) {
				if (r.getToAddress().equals(start) && r.getReferenceType().isCall()) {
					return;
				}
			}
			program.getReferenceManager().addMemoryReference(call.getAddress(), start,
				RefType.COMPUTED_CALL, SourceType.ANALYSIS, Reference.MNEMONIC);
		}

		private boolean type(Address vector) {
			boolean made = false;
			for (Address a : new Address[] { vector, vector.add(2) }) {
				if (listing.getDefinedDataAt(a) == null && listing.getInstructionContaining(a) == null) {
					try {
						DataUtilities.createData(program, a, PointerDataType.dataType, 2,
							ClearDataMode.CLEAR_ALL_UNDEFINED_CONFLICT_DATA);
						made = true;
					}
					catch (CodeUnitInsertionException e) {
						return made;
					}
				}
			}
			return made;
		}

		/** Names a workspace that has no name of its own. */
		private void name(Address a, String prefix) {
			SymbolTable symbols = program.getSymbolTable();
			Symbol had = symbols.getPrimarySymbol(a);
			if (had != null && had.getSource() != SourceType.DEFAULT) {
				return;
			}
			try {
				symbols.createLabel(a, String.format("%s_%04x", prefix, a.getOffset()),
					SourceType.ANALYSIS);
			}
			catch (InvalidInputException e) {
				throw new IllegalStateException(e);
			}
		}

		/** The decompiler and the listing take WP at the start of a function from here. */
		private void assumeWp(TmsWorkspaces.Routine r) {
			Address entry = r.function.getEntryPoint();
			Register wp = program.getRegister("WP");
			BigInteger had = program.getProgramContext().getValue(wp, entry, false);
			try {
				if (r.entry() == TmsWorkspaces.UNKNOWN) {
					if (had != null) {
						program.getProgramContext().remove(entry, entry, wp);
					}
				}
				else if (had == null || had.intValue() != r.entry()) {
					program.getProgramContext()
							.setValue(wp, entry, entry, BigInteger.valueOf(r.entry()));
				}
			}
			catch (ContextChangeException e) {
				throw new IllegalStateException(e); // WP is not part of the context register
			}
		}

		private void convention(TmsWorkspaces.Routine r) {
			Function f = r.function;
			if (f.getSignatureSource() == SourceType.USER_DEFINED ||
				f.getSignatureSource() == SourceType.IMPORTED) {
				return;
			}
			String had = f.getCallingConventionName();
			boolean ours = BLWP_CONVENTION.equals(had) || SECOND_CONVENTION.equals(had);
			if (!ours && !Function.UNKNOWN_CALLING_CONVENTION_STRING.equals(had) &&
				!Function.DEFAULT_CALLING_CONVENTION_STRING.equals(had)) {
				return;
			}
			String now = blwpTargets.containsValue(f.getEntryPoint()) ? BLWP_CONVENTION
					: r.second ? SECOND_CONVENTION
							: ours ? Function.UNKNOWN_CALLING_CONVENTION_STRING : had;
			if (!now.equals(had)) {
				try {
					f.setCallingConvention(now);
				}
				catch (InvalidInputException e) {
					throw new IllegalStateException(e); // all three are in tms9900.cspec
				}
			}
		}

		private int mark(TmsWorkspaces.Routine r, Address at) {
			Instruction ins = listing.getInstructionAt(at);
			TmsCode c = ins == null ? null : TmsWorkspaces.decode(program, ins);
			if (c == null || c.isLwpi() || value(ins, program.getRegister("wsRam")) != 0) {
				return 0;
			}
			int wp = r.at(at);
			Marks marks = new Marks();
			if (r.inSecond(at)) {
				marks.fields.put("wsAlt", 1);
			}
			if (wp != TmsWorkspaces.UNKNOWN) {
				alias(marks, 's', c.source(), wp);
				alias(marks, 'd', c.dest(), wp);
				Address start = blwpTargets.get(at);
				if (start != null) {
					TmsCallerRegisters.Use use = callees.computeIfAbsent(start, this::callee).of(wp);
					for (int n = 0; n < 16; n++) {
						if ((use.reads() >> n & 1) != 0) {
							marks.fields.put("cr" + n, 1);
						}
						if ((use.writes() >> n & 1) != 0) {
							marks.fields.put("cw" + n, 1);
						}
					}
				}
			}
			for (Map.Entry<String, Register> f : fields.entrySet()) {
				if (value(ins, f.getValue()) != marks.fields.getOrDefault(f.getKey(), 0)) {
					return decodeAgain(ins, c, marks) ? 1 : 0;
				}
			}
			return 0;
		}

		private TmsCallerRegisters callee(Address start) {
			return new TmsCallerRegisters(at -> at < 0 || at > 0xFFFE ? -1
					: TmsWorkspaces.word(program, start.getNewAddress(at)),
				(int) start.getOffset());
		}

		private void alias(Marks marks, char which, TmsCode.Operand o, int wp) {
			if (o == null || !o.isFixed()) {
				return;
			}
			int offset = (o.size() == 2 ? o.address() & 0xFFFE : o.address()) - wp;
			if (offset >= 0 && offset < 32) {
				marks.operand(which, offset);
			}
		}

		private int value(Instruction ins, Register field) {
			BigInteger v = ins.getValue(field, false);
			return v == null ? 0 : v.intValue();
		}

		/** Context cannot change under an instruction, so it is cleared and made again. */
		private boolean decodeAgain(Instruction ins, TmsCode c, Marks marks) {
			Address at = ins.getAddress();
			Address end = ins.getMaxAddress();
			Address next = ins.isFallThroughOverridden() ? ins.getFallThrough() : null;
			boolean overridden = ins.isFallThroughOverridden();
			FlowOverride flow = ins.getFlowOverride();
			Reference[] references = ins.getReferencesFrom();
			listing.clearCodeUnits(at, end, false);
			try {
				for (Map.Entry<String, Register> f : fields.entrySet()) {
					program.getProgramContext().setValue(f.getValue(), at, at,
						BigInteger.valueOf(marks.fields.getOrDefault(f.getKey(), 0)));
				}
			}
			catch (ContextChangeException e) {
				throw new IllegalStateException(e); // just cleared
			}
			new DisassembleCommand(at, new AddressSet(at, end), false).applyTo(program, monitor);
			Instruction again = listing.getInstructionAt(at);
			if (again == null) {
				return false;
			}
			if (flow != FlowOverride.NONE) {
				again.setFlowOverride(flow);
			}
			if (overridden) {
				again.setFallThrough(next);
			}
			for (Reference r : references) {
				if (r.getSource() != SourceType.DEFAULT) {
					program.getReferenceManager().addReference(r);
				}
			}
			keepAccess(again, 0, c.source(), marks.fields.containsKey("sal"));
			keepAccess(again, 1, c.dest(), marks.fields.containsKey("dal"));
			return true;
		}

		/** A marked operand is a register to the language; it still is an access to that address. */
		private void keepAccess(Instruction ins, int index, TmsCode.Operand o, boolean marked) {
			if (!marked) {
				return;
			}
			RefType type = o.read() ? o.write() ? RefType.READ_WRITE : RefType.READ : RefType.WRITE;
			program.getReferenceManager().addMemoryReference(ins.getAddress(),
				ins.getAddress().getNewAddress(o.address()), type, SourceType.ANALYSIS, index);
		}
	}
}
