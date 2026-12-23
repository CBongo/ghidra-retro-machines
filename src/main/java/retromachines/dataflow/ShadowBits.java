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
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.WeakHashMap;

import ghidra.program.database.mem.FileBytes;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.Bookmark;
import ghidra.program.model.listing.BookmarkManager;
import ghidra.program.model.listing.BookmarkType;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.mem.MemoryBlockSourceInfo;
import ghidra.program.model.symbol.Reference;

import retromachines.banking.BankingHintKind;
import retromachines.banking.MechanismState;
import retromachines.cpu.Nmos6502;
import retromachines.flow.MosOperands;
import retromachines.support.AnalyzerGates;

/**
 * The FIXED BITS of a RAM cell: bits every store to the cell in the image leaves at one known
 * value, so that a load of the cell anywhere knows them (bead grm-hsv.14). A per-program fact,
 * independent of bank state and of any helper, consulted by {@link StoredValueScanner} as the
 * last resort for a load it could not otherwise resolve and for a partly known {@code AND}/
 * {@code ORA} operand ({@link LocalStoreForwarding#operandPartial}).
 * <p>
 * The motivating case is Metroid's MMC1 Control shadow {@code $25}: initialized with
 * {@code LDA #$0E / STA $25}, and re-committed by the helper at {@code c4b6} as
 * {@code LDA $25 / AND #$FE / ORA $00 / STA $25 / STA $8000 ...}, which changes only bit 0
 * (mirroring). Bits 1-7 are therefore {@code $0E}'s forever, and the serial write at
 * {@code c4c5} knows prg_mode even though no local analysis can prove it.
 * <p>
 * <b>Two sources, one census.</b>
 * <ol>
 * <li><b>Inference</b>, with no hint: every DIRECT store to the cell (plain absolute or zero-page
 * {@code STA}/{@code STX}/{@code STY}) is evaluated by {@link StoredValueScanner} with a census
 * hook ({@link StoredValueScanner.Hooks#endsAtLoad}) that ends the walk at a load of the same cell,
 * so each store is classified per bit as CONSTANT (the scan pins it), PRESERVED (a
 * read-modify-write {@code LDA cell ... AND #m ... ORA x ... STA cell} passes the cell's own bit
 * through) or UNKNOWN. A bit is fixed when every store is constant or preserving on it, every
 * constant agrees, and at least one store is constant on it. The cell is DECLINED outright by any
 * other kind of write: a memory read-modify-write ({@code INC}/{@code DEC}/{@code ASL}/{@code LSR}/
 * {@code ROL}/{@code ROR}), an indexed store the save-slot writer test
 * ({@link StoredValueScanner#classifySlotWrite}) places on it, a memory write that test cannot
 * place at all, or a store-shaped byte sequence naming the cell outside every disassembled
 * instruction (code the census cannot see). A partly resolved store costs only its unknown
 * bits (a refinement of the owner's "an unresolvable direct write declines the cell": a
 * wholly unresolvable one does exactly that).</li>
 * <li><b>A {@code banking.shadow_bits} hint</b> ({@code {cell, mask, value, provenance}}, docs/SCHEMA.md),
 * checked against the SAME census: it is REFUSED, with a WARNING bookmark at the offending
 * instruction ({@link #BOOKMARK_CATEGORY}), when a direct (or placed indexed) store provably
 * writes a masked bit with the other value, or an {@code INC}/{@code DEC} of the cell (which
 * always flips bit 0) meets a mask that includes bit 0. A store whose masked bits are unknown,
 * any other read-modify-write, and every unplaceable store are "stated, not checked": counted in
 * the hint's log line, carried by its provenance. An applied hint's bits are unioned with the
 * inferred ones (consistent by construction once the check passed).</li>
 * </ol>
 * <p>
 * <b>Why a PRESERVING store is sound wherever the cell was read.</b> The claim is an invariant
 * over the stores: if the cell satisfies the fixed bits before a read-modify-write's load, the
 * loaded byte does, and the store passes those bits through. Which earlier store the load saw
 * does not matter, so the census needs no forwarding or ordering argument.
 * <p>
 * <b>OWNER-ACCEPTED PREMISES</b> (2026-12-20, grm-hsv.14 ruling 3). (1) An indirect
 * {@code STA ($zp),Y}, and an indexed store with an unknown index whose base is not the cell,
 * are assumed not to reach it -- the save-slot proof's two named assumptions
 * ({@code SlotAssumption}), which {@link StoredValueScanner#classifySlotWrite} applies here
 * unchanged. Without them every zero-page cell of every game with a RAM-clear loop (Metroid's
 * {@code c060 STA ($00),Y}) would be declined. (2) The power-on content, and anything such a
 * clear loop writes, BEFORE the first constant store is outside the claim: the fixed bits
 * describe the cell from its initialization on. (3) Code the listing does not hold is NOT
 * assumed away: a CODE-PLAUSIBLE store-shaped byte sequence naming the cell outside every
 * disassembled instruction declines inference (see {@link #undisassembledWriters} for the ff1
 * case that made this necessary); a hint counts it as stated, not checked. On a
 * documented-only NMOS language, bytes that would run into {@code BRK} or an undocumented
 * opcode, or that no instruction could fall into and no {@code JSR}/{@code JMP} names, are
 * taken as data ({@link #codePlausible}; owner ruling 2026-12-20, grm-hb6.33). The accepted
 * gap is a real store just past non-code bytes that is entered only through an address table.
 * Indexed writes keep premise (1) unchanged, read-modify-writes included (same ruling).
 * <p>
 * <b>Scope.</b> Only writable, non-volatile memory (never memory-mapped I/O, so never a
 * mechanism register that reads back hardware), never a stack-page cell a push could alias
 * ({@link StackFloor#mayAliasStack}), only 8-bit 6502-family p-code
 * ({@link AnalyzerGates#is6502OrSpc700}): on the 65816 a 16-bit store to {@code $24} writes
 * {@code $25} with no reference to it. A consulting walk also declines when any store to the
 * cell is a mechanism write under its own hooks.
 * <p>
 * Memoized per program, discarded whenever {@link Program#getModificationNumber()} moves, like
 * {@link CalleeRegisterSummary}; each cell's census is computed on its first query. The census's
 * own scans never consult fixed bits (a thread-local guard), so a census cannot recurse into
 * another and its answer does not depend on the order in which cells were first asked about.
 */
public final class ShadowBits {

	/** Bookmark category of a refused {@code banking.shadow_bits} hint's WARNING. */
	public static final String BOOKMARK_CATEGORY = "Game descriptor shadow bits";

	private static final int BYTE = PartialByte.BYTE_MASK;

	private ShadowBits() {
	}

	// ------------------------------------------------------------------
	// Records
	// ------------------------------------------------------------------

	/**
	 * One store's classification: the bits it writes as constants, and the bits it passes
	 * through from the cell itself (a read-modify-write); every other bit is unknown.
	 */
	record StoreFact(Address at, PartialByte constant, int preserved) {

		int unknown() {
			return BYTE & ~constant.knownMask() & ~preserved;
		}
	}

	/**
	 * Every write to one cell the census could see: direct stores, indexed stores placed on the
	 * cell, memory read-modify-writes of it; how many indirect or far indexed stores could reach
	 * it but are assumed not to ({@code assumed}, the save-slot proof's named assumptions), how
	 * many memory writes could not be placed at all ({@code unplaceable}), and how many byte
	 * positions encode a store to it outside every disassembled instruction
	 * ({@code undisassembled}).
	 */
	record Census(List<StoreFact> direct, List<StoreFact> placedIndexed, List<Instruction> rmw,
			int assumed, int unplaceable, int undisassembled, List<Address> writers) {
	}

	/** One {@code banking.shadow_bits} entry. */
	record Hint(long cell, int mask, int value, String provenance) {
	}

	/** A refused hint: where to bookmark (null: log only) and why. */
	record Problem(Address where, String text) {
	}

	/**
	 * A cell's answer: the fixed bits (null: nothing known), the inferred part alone, the
	 * writers a consulting walk checks against its mechanism, and the hint's report.
	 */
	record Answer(PartialByte fixed, PartialByte inferred, List<Address> writers, String hintLine,
			Problem problem) {

		static final Answer NONE = new Answer(null, null, List.of(), null, null);
	}

	// ------------------------------------------------------------------
	// Consultation
	// ------------------------------------------------------------------

	/** Nonzero while a census is evaluating stores: those scans never consult fixed bits. */
	private static final ThreadLocal<int[]> IN_CENSUS = ThreadLocal.withInitial(() -> new int[1]);

	/**
	 * The fixed bits of the cell {@code target} reads, or {@code null} when nothing is known --
	 * including whenever any store to the cell is a mechanism write under {@code hooks}.
	 */
	static PartialByte fixedBitsFor(Program program, Address target,
			StoredValueScanner.Hooks hooks) {
		if (target == null || IN_CENSUS.get()[0] != 0 || !eligible(program, target)) {
			return null;
		}
		Answer a = answer(program, target);
		if (a.fixed() == null) {
			return null;
		}
		Listing listing = program.getListing();
		for (Address w : a.writers()) {
			Instruction instr = listing.getInstructionAt(w);
			if (instr != null && hooks.isMechanismWrite(instr)) {
				return null;
			}
		}
		return a.fixed();
	}

	/** The fixed bits of {@code cell}, or null (no mechanism check). */
	public static PartialByte fixedBits(Program program, Address cell) {
		return fixedBitsFor(program, cell, StoredValueScanner.Hooks.INERT);
	}

	/**
	 * Two true facts about one byte, their known bits unioned; a bit they disagree on (one of
	 * them is wrong) is dropped. Either may be null; null only when both are.
	 */
	static PartialByte unionKnown(PartialByte a, PartialByte b) {
		if (a == null) {
			return b;
		}
		if (b == null) {
			return a;
		}
		int conflict = a.knownMask() & b.knownMask() & (a.bits() ^ b.bits());
		int known = (a.knownMask() | b.knownMask()) & ~conflict;
		int bits = ((a.bits() & a.knownMask()) | (b.bits() & b.knownMask())) & known;
		return PartialByte.of(known, bits);
	}

	/** Whether {@code cell} is a cell this fact source answers for at all. */
	static boolean eligible(Program program, Address cell) {
		AddressSpace space = cell.getAddressSpace();
		if (!(space.isMemorySpace() || space.isOverlaySpace()) ||
			!AnalyzerGates.is6502OrSpc700(program) || StackFloor.mayAliasStack(program, cell)) {
			return false;
		}
		MemoryBlock block = program.getMemory().getBlock(cell);
		return block != null && block.isWrite() && !block.isVolatile();
	}

	// ------------------------------------------------------------------
	// Memo
	// ------------------------------------------------------------------

	/** Per-program state for one modification number. */
	private static final class Memo {
		final long mod;
		final Map<Address, Answer> answers = new HashMap<>();
		Index index;
		Map<Long, Hint> hints;
		List<String> hintReadProblems;

		Memo(long mod) {
			this.mod = mod;
		}
	}

	private static final Map<Program, Memo> MEMO = new WeakHashMap<>();

	private static Memo memoFor(Program program) {
		synchronized (MEMO) {
			long mod = program.getModificationNumber();
			Memo m = MEMO.get(program);
			if (m == null || m.mod != mod) {
				m = new Memo(mod);
				MEMO.put(program, m);
			}
			return m;
		}
	}

	private static Answer answer(Program program, Address cell) {
		Memo memo = memoFor(program);
		synchronized (memo) {
			Answer a = memo.answers.get(cell);
			if (a == null) {
				a = compute(program, cell, memo);
				memo.answers.put(cell, a);
			}
			return a;
		}
	}

	/**
	 * Every memory-writing instruction in the program: those with a plain operand or a write
	 * reference, by target offset, and every other one (indexed or indirect), which
	 * {@link StoredValueScanner#classifySlotWrite} places per cell. Built once per memo.
	 */
	private record Index(Map<Long, List<Address>> byTarget, List<Address> nonPlain) {
	}

	private static Index index(Program program, Memo memo) {
		if (memo.index != null) {
			return memo.index;
		}
		Map<Long, List<Address>> byTarget = new HashMap<>();
		List<Address> nonPlain = new ArrayList<>();
		for (Instruction instr : program.getListing().getInstructions(true)) {
			if (!MosOperands.writesMemory(instr)) {
				continue;
			}
			java.util.Set<Long> targets = new java.util.HashSet<>();
			Address plain = MosOperands.plainAbsoluteTarget(instr);
			if (plain != null && isCpuSpace(plain)) {
				targets.add(plain.getOffset());
			}
			for (Reference ref : instr.getReferencesFrom()) {
				if (ref.getReferenceType().isWrite() && isCpuSpace(ref.getToAddress())) {
					targets.add(ref.getToAddress().getOffset());
				}
			}
			for (Long t : targets) {
				byTarget.computeIfAbsent(t, k -> new ArrayList<>()).add(instr.getMinAddress());
			}
			if (plain == null) {
				nonPlain.add(instr.getMinAddress());
			}
		}
		memo.index = new Index(byTarget, nonPlain);
		return memo.index;
	}

	// ------------------------------------------------------------------
	// Raw-byte writers (code the listing does not hold)
	// ------------------------------------------------------------------

	/** 6502 opcodes that write memory through a zero-page operand (the byte after the opcode). */
	private static final int[] ZP_WRITERS = { 0x85, 0x86, 0x84, 0x64, 0xE6, 0xC6, 0x06, 0x46,
		0x26, 0x66, 0x95, 0x96, 0x94, 0x74, 0xF6, 0xD6, 0x16, 0x56, 0x36, 0x76 };

	/** 6502 opcodes that write memory through an absolute operand (the word after the opcode). */
	private static final int[] ABS_WRITERS = { 0x8D, 0x8E, 0x8C, 0x9C, 0xEE, 0xCE, 0x0E, 0x4E,
		0x2E, 0x6E, 0x9D, 0x99, 0x9E, 0xFE, 0xDE, 0x1E, 0x5E, 0x3E, 0x7E };

	private static final boolean[] IS_ZP_WRITER = table(ZP_WRITERS);
	private static final boolean[] IS_ABS_WRITER = table(ABS_WRITERS);

	private static boolean[] table(int[] ops) {
		boolean[] t = new boolean[256];
		for (int op : ops) {
			t[op] = true;
		}
		return t;
	}

	/**
	 * Languages whose every executed opcode is a documented NMOS one, so a straight-line run that
	 * meets {@code BRK} or an undocumented opcode is not code (bead grm-hb6.33). The {@code undoc}
	 * variants and the 65C02 are absent: there such an opcode can be real code, and every
	 * store-shaped position keeps counting.
	 */
	private static final Set<String> DOCUMENTED_ONLY = Set.of(
		"6502:LE:16:default", "6502:LE:16:nmos", "6502:LE:16:2a03", "6510:LE:16:default");

	/** Most instructions a forward decode reads before calling the run code-shaped. */
	private static final int FORWARD_LIMIT = 32;

	/**
	 * Every position in initialized, non-volatile memory whose bytes would, if executed, store to
	 * (or read-modify-write) a cell, by that cell's offset -- the plain and indexed forms whose
	 * operand names it. On a documented-only language a position counts only when its bytes are
	 * CODE-PLAUSIBLE ({@link #codePlausible}). A pure function of the image's bytes, so computed
	 * once per program.
	 */
	private static final Map<Program, Map<Long, List<Address>>> RAW = new WeakHashMap<>();

	private static Map<Long, List<Address>> rawWriters(Program program) {
		synchronized (RAW) {
			Map<Long, List<Address>> cached = RAW.get(program);
			if (cached != null) {
				return cached;
			}
			boolean filter = DOCUMENTED_ONLY.contains(program.getLanguageID().getIdAsString());
			List<MemoryBlock> blocks = new ArrayList<>();
			List<byte[]> images = new ArrayList<>();
			Set<Long> entries = new HashSet<>();
			for (MemoryBlock block : program.getMemory().getBlocks()) {
				if (!block.isInitialized() || block.isVolatile() || block.getSize() > (1 << 24)) {
					continue;
				}
				byte[] bytes = new byte[(int) block.getSize()];
				try {
					block.getBytes(block.getStart(), bytes);
				}
				catch (ghidra.program.model.mem.MemoryAccessException | RuntimeException e) {
					continue;
				}
				blocks.add(block);
				images.add(bytes);
				for (int i = 0; filter && i + 2 < bytes.length; i++) {
					int op = bytes[i] & 0xFF;
					if (op == 0x20 || op == 0x4C) { // JSR abs / JMP abs
						entries.add((long) ((bytes[i + 1] & 0xFF) | ((bytes[i + 2] & 0xFF) << 8)));
					}
				}
			}
			Map<Long, List<Address>> out = new HashMap<>();
			for (int b = 0; b < blocks.size(); b++) {
				MemoryBlock block = blocks.get(b);
				byte[] bytes = images.get(b);
				for (int i = 0; i + 1 < bytes.length; i++) {
					int op = bytes[i] & 0xFF;
					long cell;
					if (IS_ZP_WRITER[op]) {
						cell = bytes[i + 1] & 0xFF;
					}
					else if (IS_ABS_WRITER[op] && i + 2 < bytes.length) {
						cell = (bytes[i + 1] & 0xFF) | ((bytes[i + 2] & 0xFF) << 8);
					}
					else {
						continue;
					}
					Address at = block.getStart().add(i);
					if (filter && !codePlausible(bytes, i, entries.contains(at.getOffset()))) {
						continue;
					}
					out.computeIfAbsent(cell, k -> new ArrayList<>()).add(at);
				}
			}
			RAW.put(program, out);
			return out;
		}
	}

	/**
	 * Whether the store-shaped bytes at {@code bytes[p]} could be code (bead grm-hb6.33, owner
	 * ruling 2026-12-20). Both must hold:
	 * <ol>
	 * <li><b>forward</b>: a straight-line decode from {@code p} reaches a branch, {@code RTS},
	 * {@code RTI} or {@code JMP} (or {@value #FORWARD_LIMIT} instructions, or the block's end)
	 * before any {@code BRK} or undocumented opcode -- executing {@code p} would otherwise run
	 * into it;</li>
	 * <li><b>predecessor</b>: a documented, non-{@code BRK} instruction ends exactly at
	 * {@code p-1} (fall-through, or a routine boundary after an {@code RTS}), {@code p} is the
	 * block's first byte, or a {@code JSR}/{@code JMP} byte pattern anywhere names it
	 * ({@code entry}).</li>
	 * </ol>
	 * Measured cases: cv2's bank-3 text ({@code 0e 00 01}, "N A") fails the forward test, and its
	 * bank-2 table at {@code 91f9} decodes cleanly to an {@code RTI} but nothing can precede it;
	 * ff1's real, undisassembled {@code fb00 STX $99} / {@code fb08 STY $99} pass both. The
	 * accepted gap: a real store just after non-code bytes, entered only through an address table,
	 * is dismissed.
	 */
	static boolean codePlausible(byte[] bytes, int p, boolean entry) {
		int i = p;
		for (int n = 0; n < FORWARD_LIMIT && i < bytes.length; n++) {
			int op = bytes[i] & 0xFF;
			int len = Nmos6502.length(op);
			if (len == 0) {
				return false; // BRK or undocumented: executing p would run into it
			}
			if (Nmos6502.isBranch(op) || op == 0x60 || op == 0x40 || op == 0x4C || op == 0x6C) {
				break;
			}
			i += len;
		}
		if (entry || p == 0) {
			return true;
		}
		for (int k = 1; k <= 3 && p - k >= 0; k++) {
			if (Nmos6502.length(bytes[p - k] & 0xFF) == k) {
				return true;
			}
		}
		return false;
	}

	/**
	 * How many byte positions could store to {@code cell} but lie in no instruction the listing
	 * holds -- neither an instruction starting there nor one covering it (bead grm-hsv.14). A
	 * store in code no analyzer has disassembled yet is invisible to the census, so INFERENCE
	 * declines a cell with any such position. Two refinements (bead grm-hb6.33, owner ruling
	 * 2026-12-20): on a documented-only NMOS language a position counts only when its bytes are
	 * code-plausible ({@link #codePlausible}; elsewhere every one counts, and data that merely
	 * looks like a store only costs an inference); and a position whose file bytes another block
	 * maps with an instruction starting on them is not unseen -- the census classified that
	 * instruction. Measured cases: ff1's {@code $99} is set to {@code #$0B} by every disassembled
	 * writer, but {@code fb00 STX $99} / {@code fb08 STY $99} in the fixed bank (called from the
	 * undisassembled {@code fb4a}) reuse it as a temporary; cv2's only {@code $0100} writer
	 * {@code c033} was counted a second time as {@code W8000_B7::8033}, the fixed bank's
	 * never-disassembled copy in the switchable window.
	 */
	private static int undisassembledWriters(Program program, Address cell) {
		int count = 0;
		for (Address at : rawWriters(program).getOrDefault(cell.getOffset(), List.of())) {
			if (unseen(program, at)) {
				count++;
			}
		}
		return count;
	}

	/**
	 * Whether the store-shaped bytes at {@code at} are code the census cannot see: no instruction
	 * starts at or covers {@code at}, and no other block mapping the same file bytes has an
	 * instruction starting on them.
	 */
	private static boolean unseen(Program program, Address at) {
		Listing listing = program.getListing();
		if (listing.getInstructionAt(at) != null || listing.getInstructionContaining(at) != null) {
			return false;
		}
		MemoryBlock home = program.getMemory().getBlock(at);
		if (home == null) {
			return true;
		}
		for (MemoryBlockSourceInfo src : home.getSourceInfos()) {
			if (!src.contains(at) || src.getFileBytes().isEmpty()) {
				continue;
			}
			FileBytes fb = src.getFileBytes().get();
			long fileOffset = src.getFileBytesOffset(at);
			for (MemoryBlock other : program.getMemory().getBlocks()) {
				for (MemoryBlockSourceInfo o : other.getSourceInfos()) {
					if (o.getFileBytes().filter(fb::equals).isEmpty()) {
						continue;
					}
					Address alias = o.locateAddressForFileOffset(fileOffset);
					if (alias != null && !alias.equals(at) && listing.getInstructionAt(alias) != null) {
						return false;
					}
				}
			}
		}
		return true;
	}

	private static boolean isCpuSpace(Address a) {
		AddressSpace space = a.getAddressSpace();
		return space.isMemorySpace() || space.isOverlaySpace();
	}

	// ------------------------------------------------------------------
	// Census
	// ------------------------------------------------------------------

	private static Answer compute(Program program, Address cell, Memo memo) {
		Hint hint = hints(program, memo).get(cell.getOffset());
		Census census = census(program, cell, index(program, memo));
		PartialByte inferred = infer(census);
		if (hint == null) {
			return new Answer(inferred, inferred, census.writers(), null, null);
		}
		String who = describe(hint, program);
		Problem failed = check(census, hint, who);
		if (failed == null && inferred != null) {
			int conflict = inferred.knownMask() & hint.mask() & (inferred.bits() ^ hint.value());
			if (conflict != 0) {
				failed = new Problem(cell, who + " was not applied: the stores to the cell fix bits 0x" +
					hex2(conflict) + " to the other value (inferred mask 0x" +
					hex2(inferred.knownMask()) + " value 0x" + hex2(inferred.bits()) + ")");
			}
		}
		if (failed != null) {
			return new Answer(inferred, inferred, census.writers(), failed.text(), failed);
		}
		PartialByte fixed = unionKnown(inferred, PartialByte.of(hint.mask(), hint.value()));
		return new Answer(fixed, inferred, census.writers(), who + ": applied; " +
			censusSummary(census, hint) + (inferred == null ? "; inference alone fixes nothing"
					: "; inference alone fixes mask 0x" + hex2(inferred.knownMask()) +
						" value 0x" + hex2(inferred.bits())),
			null);
	}

	/** The census of every write to {@code cell}; its stores are scanned with no fixed bits. */
	static Census census(Program program, Address cell) {
		return census(program, cell, index(program, memoFor(program)));
	}

	private static Census census(Program program, Address cell, Index idx) {
		Listing listing = program.getListing();
		List<StoreFact> direct = new ArrayList<>();
		List<StoreFact> placed = new ArrayList<>();
		List<Instruction> rmw = new ArrayList<>();
		List<Address> writers = new ArrayList<>();
		int assumed = 0;
		int unplaceable = 0;
		List<Address> candidates = new ArrayList<>(
			idx.byTarget().getOrDefault(cell.getOffset(), List.of()));
		candidates.addAll(idx.nonPlain());
		int[] guard = IN_CENSUS.get();
		guard[0]++;
		try {
			for (Address at : candidates) {
				Instruction instr = listing.getInstructionAt(at);
				if (instr == null || writers.contains(at)) {
					continue;
				}
				// The save-slot proof's per-instruction writer test, with its owner-ruled
				// assumptions about indirect and far indexed stores (grm-zsxz, grm-mej.37).
				switch (StoredValueScanner.classifySlotWrite(program, instr, cell)) {
					case STORES_SLOT -> {
						writers.add(at);
						direct.add(classify(program, instr, MosOperands.storeRegister(instr), cell));
					}
					case WRITES_SLOT -> {
						writers.add(at);
						Character reg = MosOperands.storeRegister(instr);
						if (reg == null) {
							rmw.add(instr);
						}
						else {
							placed.add(classify(program, instr, reg, cell));
						}
					}
					case UNPLACEABLE -> unplaceable++;
					case INDIRECT_ASSUMED, INDEXED_ASSUMED -> assumed++;
					case NONE -> {
						// provably not this cell
					}
				}
			}
		}
		finally {
			guard[0]--;
		}
		return new Census(List.copyOf(direct), List.copyOf(placed), List.copyOf(rmw), assumed,
			unplaceable, undisassembledWriters(program, cell), List.copyOf(writers));
	}

	/** Census hooks: inert, except that the walk ends at a load of the census cell. */
	private static final class CensusHooks implements StoredValueScanner.Hooks {
		private final long cellOffset;
		boolean reached;
		int aAcc;
		int oAcc;
		int mask;

		CensusHooks(long cellOffset) {
			this.cellOffset = cellOffset;
		}

		@Override
		public boolean isMechanismWrite(Instruction instr) {
			return false;
		}

		@Override
		public PartialByte resolveLoad(Instruction loadInstr, Address resolvedTarget,
				MechanismState inStateAtStore) {
			return null;
		}

		@Override
		public boolean endsAtLoad(Instruction loadInstr, Address resolvedTarget, int a, int o,
				int m, int depth) {
			if (depth != 0 || resolvedTarget == null || resolvedTarget.getOffset() != cellOffset ||
				!isCpuSpace(resolvedTarget)) {
				return false;
			}
			reached = true;
			aAcc = a;
			oAcc = o;
			mask = m;
			return true;
		}
	}

	/** One store's per-bit classification (see {@link StoreFact}). */
	private static StoreFact classify(Program program, Instruction store, char reg, Address cell) {
		CensusHooks hooks = new CensusHooks(cell.getOffset());
		StoredValueScanner.Scan scan = StoredValueScanner.resolveStoredValueScan(program, store,
			reg, MechanismState.unknown(), BYTE, hooks, RegisterEnv.NONE);
		int preserved = hooks.reached ? hooks.aAcc & ~hooks.oAcc & hooks.mask & BYTE : 0;
		return new StoreFact(store.getMinAddress(), scan.value(), preserved);
	}

	/**
	 * The bits the census fixes with no hint, or null: declined outright by a memory
	 * read-modify-write or a placed indexed store, and by a cell with no direct store.
	 */
	static PartialByte infer(Census census) {
		if (census.direct().isEmpty() || !census.rmw().isEmpty() ||
			!census.placedIndexed().isEmpty() || census.unplaceable() != 0 ||
			census.undisassembled() != 0) {
			return null;
		}
		int allowed = BYTE;
		int constMask = 0;
		int constBits = 0;
		int conflict = 0;
		for (StoreFact f : census.direct()) {
			int k = f.constant().knownMask();
			allowed &= k | f.preserved();
			conflict |= k & constMask & (constBits ^ f.constant().bits());
			constBits |= f.constant().bits() & k & ~constMask;
			constMask |= k;
		}
		int fixed = allowed & constMask & ~conflict & BYTE;
		return fixed == 0 ? null : PartialByte.of(fixed, constBits & fixed);
	}

	/** Why the census contradicts {@code hint} (ruling 2's refusal), or null. */
	static Problem check(Census census, Hint hint, String who) {
		List<StoreFact> stores = new ArrayList<>(census.direct());
		stores.addAll(census.placedIndexed());
		for (StoreFact f : stores) {
			int bad = f.constant().knownMask() & hint.mask() & (f.constant().bits() ^ hint.value());
			if (bad != 0) {
				return new Problem(f.at(), who + " was not applied: the store at " + f.at() +
					" writes bits 0x" + hex2(bad) + " of the cell as 0x" +
					hex2(f.constant().bits() & bad) + ", but the hint states 0x" +
					hex2(hint.value() & bad));
			}
		}
		for (Instruction instr : census.rmw()) {
			if ((hint.mask() & 1) != 0 && isIncOrDec(instr)) {
				return new Problem(instr.getMinAddress(), who + " was not applied: " +
					instr.getMnemonicString().toUpperCase(Locale.ROOT) + " at " +
					instr.getMinAddress() + " always changes bit 0 of the cell, which the mask " +
					"states is fixed");
			}
		}
		return null;
	}

	private static boolean isIncOrDec(Instruction instr) {
		String m = instr.getMnemonicString().toUpperCase(Locale.ROOT);
		return m.equals("INC") || m.equals("DEC");
	}

	/**
	 * One line naming why inference fixes what it does at {@code cell}: eligibility, every
	 * decline count, each direct store's constant/preserved/unknown bits, and the raw positions
	 * counted against it. For {@code ShadowBitsProbe.java} (bead grm-hb6.33).
	 */
	public static String diagnose(Program program, Address cell) {
		if (!eligible(program, cell)) {
			return cell + " not eligible";
		}
		Census c = census(program, cell);
		StringBuilder sb = new StringBuilder(cell + " inferred=" + infer(c) + " direct=" +
			c.direct().size() + " placedIndexed=" + c.placedIndexed().size() + " rmw=" +
			c.rmw().size() + " assumed=" + c.assumed() + " unplaceable=" + c.unplaceable() +
			" undisassembled=" + c.undisassembled());
		for (StoreFact f : c.direct()) {
			sb.append(" | ").append(f.at()).append(" const=").append(f.constant())
					.append(" pres=0x").append(hex2(f.preserved())).append(" unk=0x")
					.append(hex2(f.unknown()));
		}
		for (Instruction r : c.rmw()) {
			sb.append(" | rmw ").append(r.getMinAddress());
		}
		for (Address at : rawWriters(program).getOrDefault(cell.getOffset(), List.of())) {
			if (unseen(program, at)) {
				sb.append(" | raw ").append(at);
			}
		}
		return sb.toString();
	}

	private static String censusSummary(Census census, Hint hint) {
		int checked = 0;
		int unchecked = 0;
		List<StoreFact> stores = new ArrayList<>(census.direct());
		stores.addAll(census.placedIndexed());
		for (StoreFact f : stores) {
			if ((f.unknown() & hint.mask()) == 0) {
				checked++;
			}
			else {
				unchecked++;
			}
		}
		return checked + " store(s) checked, " + unchecked +
			" store(s) with masked bits unresolved, " + census.rmw().size() +
			" read-modify-write(s), " + (census.assumed() + census.unplaceable()) +
			" indirect/indexed store(s) that could reach the cell and " + census.undisassembled() +
			" store-shaped byte position(s) outside disassembled code stated, not checked";
	}

	// ------------------------------------------------------------------
	// Hints and reporting
	// ------------------------------------------------------------------

	private static Map<Long, Hint> hints(Program program, Memo memo) {
		if (memo.hints == null) {
			List<String> problems = new ArrayList<>();
			List<Hint> read = BankingHintKind.SHADOW_BITS.read(program, problems,
				(o, root) -> new Hint(o.get("cell").getAsLong(), o.get("mask").getAsInt(),
					o.get("value").getAsInt(), o.get("provenance").getAsString()));
			Map<Long, Hint> byCell = new LinkedHashMap<>();
			if (read != null) {
				for (Hint h : read) {
					byCell.put(h.cell(), h);
				}
			}
			memo.hints = byCell;
			memo.hintReadProblems = problems;
		}
		return memo.hints;
	}

	private static String describe(Hint hint, Program program) {
		String source = BankingHintKind.SHADOW_BITS.source(program);
		return "shadow_bits hint cell 0x" + Long.toHexString(hint.cell()).toUpperCase(Locale.ROOT) +
			" mask 0x" + hex2(hint.mask()) + " value 0x" + hex2(hint.value()) +
			" from game descriptor " + (source == null ? "(unknown)" : source);
	}

	/**
	 * Raises (and retracts) the WARNING bookmarks of refused {@code banking.shadow_bits} hints, in
	 * their own category, and returns one log line per hint (applied, with its census counts, or
	 * refused, with the reason). Write-free on a settled program. Empty when the descriptor states
	 * no such hint.
	 */
	public static List<String> report(Program program) {
		Memo memo = memoFor(program);
		Map<Long, Hint> hints;
		List<String> lines = new ArrayList<>();
		synchronized (memo) {
			hints = hints(program, memo);
			lines.addAll(memo.hintReadProblems);
		}
		Map<Address, String> wanted = new LinkedHashMap<>();
		for (Hint hint : hints.values()) {
			Address cell = cellAddress(program, hint.cell());
			if (cell == null || !eligible(program, cell)) {
				lines.add(describe(hint, program) + " was not applied: the cell is not writable, " +
					"non-I/O RAM outside the stack on an 8-bit 6502-family program");
				continue;
			}
			Answer a = answer(program, cell);
			lines.add(a.hintLine());
			if (a.problem() != null && a.problem().where() != null) {
				wanted.merge(a.problem().where(), a.problem().text(), (x, y) -> x + " | " + y);
			}
		}
		BookmarkManager bookmarks = program.getBookmarkManager();
		List<Bookmark> stale = new ArrayList<>();
		Iterator<Bookmark> it = bookmarks.getBookmarksIterator(BookmarkType.WARNING);
		while (it.hasNext()) {
			Bookmark b = it.next();
			if (BOOKMARK_CATEGORY.equals(b.getCategory()) && !wanted.containsKey(b.getAddress())) {
				stale.add(b);
			}
		}
		for (Bookmark b : stale) {
			bookmarks.removeBookmark(b);
		}
		for (Map.Entry<Address, String> w : wanted.entrySet()) {
			Bookmark existing =
				bookmarks.getBookmark(w.getKey(), BookmarkType.WARNING, BOOKMARK_CATEGORY);
			if (existing == null || !w.getValue().equals(existing.getComment())) {
				bookmarks.setBookmark(w.getKey(), BookmarkType.WARNING, BOOKMARK_CATEGORY,
					w.getValue());
			}
		}
		return lines;
	}

	private static Address cellAddress(Program program, long offset) {
		try {
			Address a = program.getAddressFactory().getDefaultAddressSpace().getAddress(offset);
			return a != null && program.getMemory().contains(a) ? a : null;
		}
		catch (RuntimeException e) {
			return null;
		}
	}

	private static String hex2(int v) {
		return String.format("%02X", v & BYTE);
	}
}
