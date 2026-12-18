// Narrow probe (grm-9nxj.36): every 65816 absolute-long data operand (long and long,X, opcode low
// five bits $0F / $1F) that carries NO non-flow memory reference, i.e. the gap between
// W65816WidthDump's "REALROM long operands=N withRef=M" counts. One line per miss, so each can be
// classified as a missing block (loader gap), data decoded as code, or a genuine open-bus target.
//
// Per miss: address, mnemonic and operand, the 24-bit target split into bank:offset, the memory
// block at the target and at its system-bank fold ($01-$3F -> $00, $81-$BF -> $80, offsets below
// $8000, the fold W65816AbsLongRefAnalyzer applies), the containing function (or "-"), the count of
// flow references into the instruction, and the previous / next instruction's mnemonics (or "?"
// where the neighbour is not decoded), as a cheap "is this a real routine" signal.
//
// Read-only; every line is prefixed "LRM ". Run on `snes-analysis` with
// REALROM_EXTRA_POSTSCRIPT=LongRefMissProbe.java REALROM_WORK_DIR=<dir>; output is in
// <dir>/<id>.log.
//@category RetroMachines.Test

package probe;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Reference;

public class LongRefMissProbe extends GhidraScript {

	@Override
	protected void run() throws Exception {
		Listing listing = currentProgram.getListing();
		AddressSpace space = currentProgram.getAddressFactory().getDefaultAddressSpace();
		int ops = 0;
		int misses = 0;
		InstructionIterator it = listing.getInstructions(true);
		while (it.hasNext()) {
			Instruction in = it.next();
			if (in.getLength() != 4) {
				continue;
			}
			long target;
			try {
				int op = in.getByte(0) & 0x1f;
				if (op != 0x0f && op != 0x1f) {
					continue;
				}
				target = (in.getByte(1) & 0xffL) | (in.getByte(2) & 0xffL) << 8 |
					(in.getByte(3) & 0xffL) << 16;
			}
			catch (MemoryAccessException e) {
				continue;
			}
			ops++;
			if (hasDataRef(in)) {
				continue;
			}
			misses++;
			long bank = (target >> 16) & 0xff;
			long off = target & 0xffff;
			String folded = "-";
			if (off < 0x8000 && bank != 0 && bank != 0x80 && (bank & 0x7f) <= 0x3f) {
				folded = blockName(space.getAddress(target & 0x80ffffL));
			}
			Function f = listing.getFunctionContaining(in.getMinAddress());
			println(String.format("LRM miss %s %s %02x:%04x block=%s fold=%s fn=%s flowIn=%d prev=%s next=%s",
				in.getMinAddress(), in, bank, off, blockName(space.getAddress(target)), folded,
				f == null ? "-" : f.getEntryPoint().toString(), flowIn(in), mnemonic(
					listing.getInstructionBefore(in.getMinAddress()), in, true),
				mnemonic(listing.getInstructionAfter(in.getMinAddress()), in, false)));
		}
		println("LRM total operands=" + ops + " misses=" + misses);
	}

	private static boolean hasDataRef(Instruction in) {
		for (Reference r : in.getReferencesFrom()) {
			if (r.isMemoryReference() && !r.getReferenceType().isFlow()) {
				return true;
			}
		}
		return false;
	}

	private String blockName(Address a) {
		MemoryBlock b = currentProgram.getMemory().getBlock(a);
		return b == null ? "none" : b.getName();
	}

	private int flowIn(Instruction in) {
		int n = 0;
		for (Reference r : currentProgram.getReferenceManager().getReferencesTo(in.getMinAddress())) {
			if (r.getReferenceType().isFlow()) {
				n++;
			}
		}
		return n;
	}

	/** The neighbour's mnemonic if it is adjacent to {@code in}, else "?". */
	private static String mnemonic(Instruction n, Instruction in, boolean before) {
		if (n == null) {
			return "?";
		}
		boolean adjacent = before ? n.getMaxAddress().next() != null &&
			n.getMaxAddress().next().equals(in.getMinAddress())
				: in.getMaxAddress().next() != null &&
					in.getMaxAddress().next().equals(n.getMinAddress());
		return adjacent ? n.getMnemonicString() : "?";
	}
}
