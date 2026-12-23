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

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.IntUnaryOperator;

import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.data.DataUtilities;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

import retromachines.data.AtasciiStringDataType;
import retromachines.support.AnalyzerCommentRecord;

/**
 * Says what each call to the Atari OS's input/output does (bead grm-1.11.8). A program fills a block
 * and calls CIOV ({@code $E456}, the IOCB that X selects), SIOV ({@code $E459}) or DSKINV
 * ({@code $E453}), both with the DCB. Where the command is a constant, the call gets a comment and a
 * reference to its buffer, and a file name is typed.
 * <p>
 * Only the straight line of code before the call is read: it starts after the last call, or where
 * another path joins. A loop around the call, as when a program reads one sector after another, does
 * not end it: what the loop changes is given as where it starts.
 */
public class AtariIoCallAnalyzer extends AbstractAnalyzer {

	private static final String NAME = "Atari I/O Calls";
	private static final String DESCRIPTION =
		"Comments calls to CIOV, SIOV and DSKINV with the command, device, file name and buffer " +
			"when the program stores them as constants just before the call.";

	private static final int DSKINV = 0xE453;
	private static final int CIOV = 0xE456;
	private static final int SIOV = 0xE459;

	private static final int MAX_LOOKBACK = 48;
	/** Longest loop around a call, in bytes. */
	private static final int MAX_LOOP = 160;

	/** Creates the analyzer. */
	public AtariIoCallAnalyzer() {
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
			int entry = entryCalled(in);
			if (entry >= 0) {
				describe(program, in, entry, log);
			}
		}
		return true;
	}

	/** The I/O entry point {@code in} calls, or jumps to as its last act, or -1. */
	private static int entryCalled(Instruction in) {
		if (!in.getFlowType().isCall() && !in.getFlowType().isUnConditional()) {
			return -1;
		}
		for (Address to : in.getFlows()) {
			int offset = (int) to.getOffset();
			if (offset == DSKINV || offset == CIOV || offset == SIOV) {
				return offset;
			}
		}
		return -1;
	}

	private static void describe(Program program, Instruction call, int entry, MessageLog log) {
		Run run = new Run(entry == CIOV);
		Line line = lineBefore(program, call);
		for (Instruction in : line.code()) {
			run.enterLoop(line.loops().get(in));
			run.step(in);
		}
		run.enterLoop(line.loops().get(call));
		AtariIoBlock block = run.block();
		String text;
		if (entry == CIOV) {
			Address name = block.namesFile() && block.buffer() >= 0 && !block.bufferVaries()
					? StoredPointer.locate(program, block.buffer(), call) : null;
			text = block.describeCio(run.x < 0 ? -1 : run.x >> 4,
				name == null ? null : fileName(program, name, log));
		}
		else {
			text = block.describeSio(entry == DSKINV);
		}
		if (text == null) {
			return;
		}
		AnalyzerCommentRecord.set(program, call.getMinAddress(), CommentType.EOL, text);
		if (block.buffer() >= 0 && (entry != CIOV || block.usesBuffer())) {
			Address buffer = StoredPointer.locate(program, block.buffer(), call);
			if (buffer == null) {
				buffer = program.getAddressFactory().getDefaultAddressSpace()
						.getAddress(block.buffer());
			}
			if (program.getMemory().contains(buffer)) {
				program.getReferenceManager().addMemoryReference(call.getMinAddress(), buffer,
					RefType.PARAM, SourceType.ANALYSIS, -1);
			}
		}
	}

	/**
	 * The straight line of code before a call, and the loops that contain the call: where each starts,
	 * with the code from after the call to the branch back.
	 */
	private record Line(Deque<Instruction> code, Map<Instruction, List<Instruction>> loops) {
	}

	private static Line lineBefore(Program program, Instruction call) {
		Line line = new Line(new ArrayDeque<>(), new HashMap<>());
		Instruction at = call;
		while (line.code().size() < MAX_LOOKBACK && enter(program, at, call, line)) {
			Address from = at.getFallFrom();
			at = from == null ? null : program.getListing().getInstructionAt(from);
			if (at == null || at.getFlowType().isCall()) {
				break;
			}
			line.code().addFirst(at);
		}
		return line;
	}

	/** Records the loops that start at {@code in}; false when some other path leads there. */
	private static boolean enter(Program program, Instruction in, Instruction call, Line line) {
		for (Address from : flowsTo(program, in)) {
			List<Instruction> rest = loopAfter(program, in, call, from);
			if (rest == null) {
				return false;
			}
			line.loops().merge(in, rest, (p, q) -> p.size() > q.size() ? p : q);
		}
		return true;
	}

	/**
	 * The code from after {@code call} to the branch at {@code from} that goes back to {@code head},
	 * or null when that is not a plain loop: it makes another call, or is entered from outside.
	 */
	private static List<Instruction> loopAfter(Program program, Instruction head, Instruction call,
			Address from) {
		Address start = head.getMinAddress();
		if (!from.hasSameAddressSpace(start) || from.compareTo(call.getMinAddress()) <= 0 ||
			from.subtract(start) > MAX_LOOP) {
			return null;
		}
		List<Instruction> rest = new ArrayList<>();
		for (Instruction in : program.getListing()
				.getInstructions(new AddressSet(start, from), true)) {
			if (in.getFlowType().isCall() && !in.equals(call)) {
				return null;
			}
			if (!in.equals(head)) {
				for (Address source : flowsTo(program, in)) {
					if (!source.hasSameAddressSpace(start) || source.compareTo(start) < 0 ||
						source.compareTo(from) > 0) {
						return null;
					}
				}
			}
			if (in.getMinAddress().compareTo(call.getMinAddress()) > 0) {
				rest.add(in);
			}
		}
		return rest;
	}

	private static List<Address> flowsTo(Program program, Instruction in) {
		List<Address> sources = new ArrayList<>();
		for (Reference r : program.getReferenceManager().getReferencesTo(in.getMinAddress())) {
			if (r.getReferenceType().isFlow()) {
				sources.add(r.getFromAddress());
			}
		}
		return sources;
	}

	private static Set<String> registersWritten(Instruction in) {
		Set<String> written = new HashSet<>();
		for (Object o : in.getResultObjects()) {
			if (o instanceof Register r) {
				written.add(r.getName());
			}
		}
		return written;
	}

	/** Types the file name at {@code at} when it ends in end-of-line, and returns it, or null. */
	private static String fileName(Program program, Address at, MessageLog log) {
		IntUnaryOperator read = i -> {
			try {
				return program.getMemory().getByte(at.addWrap(i)) & 0xFF;
			}
			catch (MemoryAccessException e) {
				return -1;
			}
		};
		int length = AtariText.lineLength(0, read);
		if (length == 0) {
			return null;
		}
		if (DataUtilities.isUndefinedRange(program, at, at.addWrap(length - 1))) {
			AtariStringAnalyzer.create(program, at, AtasciiStringDataType.dataType, length, log);
		}
		StringBuilder s = new StringBuilder();
		for (int i = 0; i < length - 1; i++) {
			s.append((char) (read.applyAsInt(i) & 0x7F));
		}
		return s.toString();
	}

	/** Constants followed through a straight line of 6502 code; -1 is a value not known. */
	private static final class Run {

		private final boolean cio;
		private final AtariIoBlock[] iocbs = new AtariIoBlock[8];
		/** Fields stored through X while X was not known; valid while X does not change. */
		private final AtariIoBlock atX = new AtariIoBlock();
		private final AtariIoBlock dcb = new AtariIoBlock();
		private int a = -1;
		private int x = -1;
		private int y = -1;

		Run(boolean cio) {
			this.cio = cio;
			for (int i = 0; i < iocbs.length; i++) {
				iocbs[i] = new AtariIoBlock();
			}
		}

		/** The block the call uses. */
		AtariIoBlock block() {
			return !cio ? dcb : x < 0 || x > 0x70 || (x & 0x0F) != 0 ? atX : iocbs[x >> 4];
		}

		/**
		 * Another round of a loop may start here, after {@code rest} has run. The call itself changes A
		 * and Y but not X or the fields.
		 */
		void enterLoop(List<Instruction> rest) {
			if (rest == null) {
				return;
			}
			Run round = new Run(cio);
			round.x = x;
			round.blocks().forEach(AtariIoBlock::markUntouched);
			for (Instruction in : rest) {
				round.step(in);
			}
			if (round.x != x) {
				setX(-1);
			}
			a = -1;
			y = -1;
			List<AtariIoBlock> mine = blocks();
			for (int i = 0; i < mine.size(); i++) {
				mine.get(i).varyWhereTouched(round.blocks().get(i));
			}
		}

		private List<AtariIoBlock> blocks() {
			List<AtariIoBlock> all = new ArrayList<>(List.of(iocbs));
			all.add(atX);
			all.add(dcb);
			return all;
		}

		void step(Instruction in) {
			byte[] b;
			try {
				b = in.getBytes();
			}
			catch (MemoryAccessException e) {
				return;
			}
			int one = b.length > 1 ? b[1] & 0xFF : -1;
			int address = b.length > 2 ? (b[2] & 0xFF) << 8 | one : -1;
			switch (b[0] & 0xFF) {
				case 0xA9 -> a = one;
				case 0xA2 -> setX(one);
				case 0xA0 -> y = one;
				case 0xAA -> setX(a);
				case 0x8A -> a = x;
				case 0xA8 -> y = a;
				case 0x98 -> a = y;
				case 0x8D -> store(address, a);
				case 0x8E -> store(address, x);
				case 0x8C -> store(address, y);
				case 0x9D -> storeIndexed(address, x, a, true);
				case 0x99 -> storeIndexed(address, y, a, false);
				case 0x0E, 0x2E, 0x4E, 0x6E, 0xCE, 0xEE -> store(address, -1);
				case 0x1E, 0x3E, 0x5E, 0x7E, 0xDE, 0xFE -> storeIndexed(address, x, -1, true);
				default -> forget(in);
			}
		}

		private void forget(Instruction in) {
			Set<String> written = registersWritten(in);
			a = written.contains("A") ? -1 : a;
			y = written.contains("Y") ? -1 : y;
			if (written.contains("X")) {
				setX(-1);
			}
		}

		private void setX(int value) {
			x = value;
			atX.clear();
		}

		private void store(int address, int value) {
			int iocb = address - AtariIoBlock.IOCBS;
			int field = address - AtariIoBlock.DCB;
			if (iocb >= 0 && iocb < 8 * AtariIoBlock.IOCB_SIZE) {
				iocbs[iocb >> 4].set(iocb & 0x0F, value);
			}
			else if (field >= 0 && field < AtariIoBlock.DCB_SIZE) {
				dcb.set(field, value);
			}
		}

		private void storeIndexed(int base, int index, int value, boolean byX) {
			if (index >= 0) {
				store(base + index, value);
				return;
			}
			if (base + 0xFF < AtariIoBlock.DCB ||
				base >= AtariIoBlock.IOCBS + 8 * AtariIoBlock.IOCB_SIZE) {
				return;
			}
			// It may have changed any field, unless it is the usual store into the IOCB X selects.
			int field = base - AtariIoBlock.IOCBS;
			boolean selected = byX && field >= 0 && field < AtariIoBlock.IOCB_SIZE;
			for (AtariIoBlock block : iocbs) {
				block.clear();
			}
			if (selected) {
				atX.set(field, value);
			}
			else {
				atX.clear();
				dcb.clear();
			}
		}
	}
}
