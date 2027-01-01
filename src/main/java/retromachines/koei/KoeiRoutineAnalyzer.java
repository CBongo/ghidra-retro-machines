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

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.mem.MemoryBlockSourceInfo;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

import retromachines.flow.PopReturnHelperAnalyzer;
import retromachines.support.AnalyzerGates;
import retromachines.support.AnalyzerLog;
import retromachines.support.FunctionCreator;

/**
 * Makes a function of each call that starts a routine in bytecode, in Koei's NES games (bead
 * grm-m36q.29). Most are only called from bytecode in other banks, where the banks are not known,
 * so that no flow leads to them. {@link KoeiRom} has followed each routine to its end.
 * {@code BytecodeInterpreterAnalyzer} then finds the bytecode after the calls.
 */
public class KoeiRoutineAnalyzer extends AbstractAnalyzer {

	private static final String NAME = "Retro Koei Bytecode Routines";
	private static final String DESCRIPTION =
		"Finds the routines in bytecode in Koei's NES games, such as Romance of the Three " +
			"Kingdoms II, and makes a function of the call that starts each.";
	private static final int CALL_SIZE = 3;

	/** Creates the analyzer. */
	public KoeiRoutineAnalyzer() {
		super(NAME, DESCRIPTION, AnalyzerType.BYTE_ANALYZER);
		setPriority(AnalysisPriority.DISASSEMBLY.after());
		setDefaultEnablement(true);
		setSupportsOneTimeAnalysis();
	}

	@Override
	public boolean canAnalyze(Program program) {
		return AnalyzerGates.is6502OrSpc700(program) &&
			!program.getMemory().getAllFileBytes().isEmpty();
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
			throws CancelledException {
		byte[] file = KoeiBytecodeProgram.fileOf(program);
		KoeiRom rom = file == null ? null : KoeiRom.of(file);
		if (rom == null) {
			return true;
		}
		Map<Long, Address> places = new HashMap<>();
		addresses(program, rom, rom.starts, places);
		Address entry = places.get(rom.inFile(new KoeiRom.Place(KoeiRom.FIXED, rom.entry())));
		if (entry == null) {
			return true;
		}
		Listing listing = program.getListing();
		if (listing.isUndefined(entry, entry)) {
			new DisassembleCommand(entry, null, true).applyTo(program, monitor);
		}
		List<Address> calls = new ArrayList<>();
		for (KoeiRom.Place p : rom.starts) {
			monitor.checkCancelled();
			Address at = places.get(rom.inFile(p));
			if (at == null || program.getFunctionManager().getFunctionAt(at) != null) {
				continue;
			}
			Address last = at.add(CALL_SIZE - 1);
			if (listing.getInstructionAt(at) == null && listing.isUndefined(at, last)) {
				new DisassembleCommand(new AddressSet(at), new AddressSet(at, last), false)
						.applyTo(program, monitor);
			}
			if (listing.getInstructionAt(at) != null) {
				calls.add(at);
			}
		}
		// what follows the calls is no code
		PopReturnHelperAnalyzer.stopCallsOf(program, entry, monitor);
		int made = 0;
		for (Address at : calls) {
			monitor.checkCancelled();
			made += FunctionCreator.create(program, at, monitor) ? 1 : 0;
		}
		if (made > 0) {
			AnalyzerLog.info(this, "made " + made + " function(s) of routines in bytecode");
		}
		return true;
	}

	/**
	 * What calls into the other window reach (bead grm-m36q.30). The word in such a call is an
	 * address in a bank that it does not name; {@link KoeiRom} knows it from the other calls.
	 *
	 * @param program any program
	 * @return the routines, by the address of the word; empty when it is no such game
	 */
	public static Map<Address, Address> callsIntoOtherWindow(Program program) {
		byte[] file = KoeiBytecodeProgram.fileOf(program);
		KoeiRom rom = file == null ? null : KoeiRom.of(file);
		if (rom == null) {
			return Map.of();
		}
		Map<KoeiRom.Place, KoeiRom.Place> calls = new HashMap<>();
		rom.targets.forEach((at, t) -> {
			if (t.words() == 0 && t.to().bank() != KoeiRom.FIXED &&
				t.to().bank() != at.bank()) {
				calls.put(new KoeiRom.Place(at.bank(), at.at() + 1), t.to());
			}
		});
		Set<KoeiRom.Place> wanted = new HashSet<>(calls.keySet());
		wanted.addAll(calls.values());
		Map<Long, Address> places = new HashMap<>();
		addresses(program, rom, wanted, places);
		Map<Address, Address> found = new HashMap<>();
		calls.forEach((word, to) -> {
			Address at = places.get(rom.inFile(word));
			Address routine = places.get(rom.inFile(to));
			if (at != null && routine != null) {
				found.put(at, routine);
			}
		});
		return found;
	}

	/** Where the program has each place, and the interpreter, by file offset. */
	private static void addresses(Program program, KoeiRom rom, Set<KoeiRom.Place> wanted,
			Map<Long, Address> places) {
		for (MemoryBlock b : program.getMemory().getBlocks()) {
			MemoryBlockSourceInfo from = b.getSourceInfos().get(0);
			if (from.getFileBytes().isEmpty()) {
				continue;
			}
			long first = from.getFileBytesOffset(b.getStart());
			add(rom, new KoeiRom.Place(KoeiRom.FIXED, rom.entry()), b, first, places);
			wanted.forEach(p -> add(rom, p, b, first, places));
		}
	}

	private static void add(KoeiRom rom, KoeiRom.Place p, MemoryBlock b, long first,
			Map<Long, Address> places) {
		long n = rom.inFile(p) - first;
		// the same bank can also be mapped at another address, for which its code is not made
		if (n >= 0 && n < b.getSize() && b.getStart().getOffset() + n == p.at()) {
			places.merge(rom.inFile(p), b.getStart().add(n),
				(old, a) -> old.getAddressSpace().isOverlaySpace() ? a : old);
		}
	}
}
