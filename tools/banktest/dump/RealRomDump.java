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
// Read-only golden dump for the OPTIONAL, hash-pinned real-ROM test tier
// (tools/banktest/realrom-test.sh). A middle ground between OverlayScaleMeasure.java
// (counts only, for scale measurement) and VerifyBankTest.java's dump() (every item,
// which floods at real-cartridge scale, ~191 overlays / thousands of refs).
//
// Emits a BOUNDED, NORMALIZED, COPYRIGHT-SAFE block between
//   === REALROM BEGIN ===  /  === REALROM END ===
// containing ONLY our own derived analysis metadata -- board identity, the program's
// SHA-256, the SHA-256 of its PRG slice alone (the loader's per-game identity key, bead
// grm-hb6.1 -- this is the value a curated per-game descriptor's `prg_sha256` field is
// copied from), memory-block layout (name/range/overlay-ness), counts of overlay spaces /
// cross-bank references / bank-switch comments / warning and note bookmarks / banked
// instructions, and a bounded, sorted SAMPLE of the bank-switch comments, cross-bank
// overlay references, and warning and note bookmarks. It never emits ROM bytes or
// disassembled instruction text, so the resulting golden is safe to commit even though the
// ROM it was derived from is not. Name-agnostic (unlike VerifyBankTest's name dispatch) so
// it runs on any real ROM. Driven by realrom-test.sh.
//@category RetroMachines.Test

package dump;

import support.RealRomDumpSupport;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Iterator;
import java.util.List;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.data.Array;
import ghidra.program.model.data.ByteDataType;
import ghidra.program.model.data.WordDataType;
import ghidra.program.model.listing.Bookmark;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.SourceType;

public class RealRomDump extends GhidraScript {

	// Per-category sample caps (bead grm-3pnz). This was ONE constant, SAMPLE = 25, serving
	// every category -- and the categories differ ~18x in size, so that single number was
	// quietly doing two unrelated jobs: keeping refs (13997 lines across the 33-row corpus)
	// from blowing the goldens up, and, as an unintended side effect, discarding the
	// bankComments and warnings a bless review actually reads.
	//
	// THE TRUNCATION IS BY ADDRESS, WHICH IS THE PART THAT BIT. emitSample prints a prefix of
	// a SORTED list, so on any row over the cap the highest-addressed annotations can never
	// appear. On 6502 that hides exactly the region worth watching: the reset/NMI/IRQ vectors
	// and the fixed high bank at $Fxxx. The old comment here described this as catching
	// "qualitative drift in the lowest-addressed annotations" -- an honest description of the
	// limitation, but it read as design intent, and it was not one. Nobody chose to stop
	// watching $F000-$FFFF.
	//
	// refs stays capped: it is 18x the other categories combined and is the least informative
	// line-kind per byte, so uncapping it would grow the corpus ~17x for little. The
	// annotation categories go to 250, which clears every row in the current corpus with
	// headroom (worst rows: bankComments 181 on smb3, warnings 43 on rcransom).
	private static final int SAMPLE_REFS = 25;
	private static final int SAMPLE_BANKCOMMENTS = 250;
	private static final int SAMPLE_WARNINGS = 250;
	private static final int SAMPLE_NOTES = 250;

	// Symbols are already filtered to IMPORTED/USER_DEFINED (bead grm-mej.4), which holds
	// every row in the corpus to 18 -- well under the historical cap. Left where it was;
	// raising it would move nothing.
	private static final int SAMPLE_SYMBOLS = 25;
	// Jump-table word arrays (grm-deve), sorted by address; the count line carries the total.
	private static final int SAMPLE_JUMPTABLES = 8;

	// Program-info property the loader stamps with the user's bank-placement override
	// (DescriptorHints.PLACEMENT_OVERRIDE_PROPERTY -- kept as a literal here so this script
	// needs no extension classes on its path; the .map path property is in the shared helper).
	//
	// `REALROM placement NONE` is KEPT in every golden although it reads NONE on all 35 NES rows:
	// it is the only line that would show the override being stamped where no row asked for one
	// (bead grm-x4y1.6 investigated dropping it and kept it -- it has been in the dump since the
	// tier's first commit as the sole witness of that property).
	private static final String PLACEMENT_OVERRIDE_PROPERTY = "Retro Machines.Placement Override";

	// Program-info property the loader stamps with this image's per-game identity,
	// "prg:<64 hex> file:<64 hex>" (DescriptorHints.GAME_IDENTITY_PROPERTY -- kept as a
	// literal here for the same reason as the two above).
	private static final String GAME_IDENTITY_PROPERTY = "Game Identity";

	// Program-info property the bank analyzer stamps with the interrupt-exit default (grm-5tl.23;
	// DescriptorHints.INTERRUPT_EXIT_DEFAULT_PROPERTY, a literal for the same reason as above).
	// Emitted ONLY when present, so rows without a default keep their goldens. Without it the
	// default was invisible here: it reaches the listing only inside a bank comment whose state
	// has unknown bits, and rygar's are fully known, so breaking it passed the whole tier.
	private static final String INTERRUPT_DEFAULT_PROPERTY = "Interrupt-exit default";

	// Fixed by the NES loader's machine definition on EVERY row (identical in all 35 goldens
	// before grm-x4y1.6), so they are CHECKED, not printed: a mismatch prints
	// `REALROM invariant FAIL ...`. They still count toward `count blocks.total`.
	private static final List<String> FIXED_BLOCKS = Arrays.asList(
		"block PPU_REGS 2000-2007 overlay=false",
		"block APU_IO 4000-401f overlay=false");

	// The hardware-register symbols the descriptor imports on every row; same treatment.
	// They still count toward `count symbols`.
	private static final List<String> FIXED_SYMBOLS = Arrays.asList(
		"2000 PPUCTRL IMPORTED primary=true", "2001 PPUMASK IMPORTED primary=true",
		"2002 PPUSTATUS IMPORTED primary=true", "2003 OAMADDR IMPORTED primary=true",
		"2004 OAMDATA IMPORTED primary=true", "2005 PPUSCROLL IMPORTED primary=true",
		"2006 PPUADDR IMPORTED primary=true", "2007 PPUDATA IMPORTED primary=true",
		"4014 OAMDMA IMPORTED primary=true", "4015 SND_CHN IMPORTED primary=true",
		"4016 JOY1 IMPORTED primary=true", "4017 JOY2 IMPORTED primary=true");

	@Override
	protected void run() throws Exception {
		RealRomDumpSupport out = new RealRomDumpSupport(this, currentProgram);
		List<String> blocks = new ArrayList<>();
		int blocksTotal = 0;
		int blocksOverlay = 0;
		for (MemoryBlock block : currentProgram.getMemory().getBlocks()) {
			blocksTotal++;
			if (block.isOverlay()) {
				blocksOverlay++;
			}
			blocks.add("block " + block.getName() + " " + fmt(block.getStart()) + "-" +
				fmt(block.getEnd()) + " overlay=" + block.isOverlay());
		}

		int spacesOverlay = out.overlaySpaceCount();

		List<String> bankComments = new ArrayList<>();
		List<String> interpreters = new ArrayList<>(); // grm-ljnv
		List<String> opcodes = new ArrayList<>(); // grm-m36q.1
		List<String> overlayRefs = new ArrayList<>();
		long refsIntoOverlay = 0;
		// Split on the SOURCE space (bead grm-jwh). refs.intoOverlay counts every reference
		// whose TARGET is an overlay regardless of where it came from, which conflates two
		// different things: an actual RETARGET (a reference we redirected out of the base
		// space into a bank) and an ordinary INTRA-OVERLAY branch that exists only because
		// Ghidra disassembled the overlay after the first retarget bootstrapped it. The
		// second term dominates on a working title, so the combined number is fine as a
		// coarse did-anything-happen signal (grm-8iy used it that way) but is NOT a
		// fix-effectiveness metric: a change that doubles the retargets and one that merely
		// disassembles deeper inside an already-reached overlay move it identically.
		//
		// The two sub-counters PARTITION the total by construction (a source space either is
		// or is not an overlay), so retargeted + intraOverlay == intoOverlay on every row.
		// The total is no longer printed (grm-x4y1.6): the invariant is checked in-script and a
		// violation prints `REALROM invariant FAIL`; the two components are the pinned lines.
		long refsRetargeted = 0;
		long refsIntraOverlay = 0;
		long instrsInOverlay = 0;
		InstructionIterator instrs = currentProgram.getListing().getInstructions(true);
		while (instrs.hasNext()) {
			Instruction instr = instrs.next();
			Address at = instr.getMinAddress();
			boolean fromOverlay = at.getAddressSpace().isOverlaySpace();
			if (fromOverlay) {
				instrsInOverlay++;
			}

			String eol = currentProgram.getListing().getComment(CommentType.EOL, at);
			if (eol != null && eol.contains("bank ->")) {
				bankComments.add(fmt(at) + " " + eol);
			}
			String pre = currentProgram.getListing().getComment(CommentType.PRE, at);
			if (pre != null && pre.contains("bytecode interpreter: ")) {
				interpreters.add(fmt(at) + " " + pre.replace('\n', ' '));
			}
			if (pre != null && pre.contains("(grm-m36q.1)")) {
				opcodes.add(fmt(at) + " " + pre.replace('\n', ' '));
			}

			for (Reference r : instr.getReferencesFrom()) {
				AddressSpace toSpace = r.getToAddress().getAddressSpace();
				if (toSpace.isOverlaySpace()) {
					refsIntoOverlay++;
					if (fromOverlay) {
						refsIntraOverlay++;
					}
					else {
						refsRetargeted++;
					}
					overlayRefs.add(fmt(at) + " -> " + toSpace.getName() + "::" +
						fmt(r.getToAddress()) + " " + r.getReferenceType().getName() +
						" primary=" + r.isPrimary());
				}
			}
		}

		// Warning and Note bookmarks are collected by TYPE, not by category -- deliberately,
		// and note that this means both counts are cross-analyzer. The existing warnings
		// count has always been this way (the corpus today holds [NesBankingAnalyzer],
		// [CopyLoopAnalyzer] and Ghidra's own [Bad Instruction] under it), and the sample
		// lines carry the category so a reader can separate the channels.
		//
		// The note channel is new (bead grm-3ou part 1). grm-3ou reclassifies an unrecovered
		// bank site whose value is genuinely runtime-determined from WARNING down to NOTE --
		// and this dump sampled only Warning bookmarks, so every downgraded site would have
		// silently VANISHED from the goldens, turning an honest reclassification into what
		// looks like a fix. Emitting the count and sample unconditionally NOW, while it still
		// reads 0 for bank sites, means that behaviour change lands as ordinary reviewable
		// movement rather than needing a second format re-bless of all 33 goldens.
		//
		// It is `notes`, not grm-3ou's proposed `bankNotes`: BookmarkType.NOTE is already
		// emitted by CopyLoopAnalyzer and TransferMaterializer, so a bank-specific name would
		// claim a filter this counter does not apply -- which is the exact dishonest-metric
		// problem grm-jwh is filed about, and not one worth reintroducing in the same commit
		// that fixes it.
		List<String> warnings = new ArrayList<>();
		List<String> notes = new ArrayList<>();
		long warningCount = 0;
		long noteCount = 0;
		Iterator<Bookmark> bms = currentProgram.getBookmarkManager().getBookmarksIterator();
		while (bms.hasNext()) {
			Bookmark bm = bms.next();
			String line = fmt(bm.getAddress()) + " [" + bm.getCategory() + "] " + bm.getComment();
			if ("Warning".equals(bm.getTypeString())) {
				warningCount++;
				warnings.add(line);
			}
			else if ("Note".equals(bm.getTypeString())) {
				noteCount++;
				notes.add(line);
			}
		}

		// Deliberately named symbols (bead grm-mej.4). IMPORTED and USER_DEFINED only -- and the
		// exclusion of ANALYSIS is the whole point, learned the hard way.
		//
		// DEFAULT was the obvious filter (it is what hides Ghidra's FUN_/LAB_/DAT_ names) and it is
		// what the synthetic dump in VerifyBankTest uses. It is not enough here. Ghidra's own
		// jump-table analyzer tags its switch-case labels ANALYSIS, not DEFAULT, so on a real ROM
		// that filter admits them in bulk: megaman alone contributed 1522 lines of caseD_* -- on a
		// row that is simultaneously bistable (grm-g73) and carries a known jump-table over-read
		// (grm-eyn), so every one of them is free to flap. That is exactly the "tracks DISASSEMBLY
		// rather than intent, churns on every unrelated change, nobody reads the diff" failure the
		// filter exists to prevent, arriving through a door DEFAULT does not close.
		//
		// The synthetic fixtures could not have caught this: none of them has a switch table.
		//
		// CONSEQUENCE, stated rather than hidden: an analyzer-created label (ANALYSIS) is invisible
		// in THIS dump. Naming is pinned by Tier 2 and by the synthetic goldens, which do emit it;
		// real-ROM coverage of analyzer-created names would need a way to tell ours from Ghidra's,
		// and there is none today.
		List<String> symbols = out.deliberateSymbols(4, true);
		long symbolCount = symbols.size();
		// Hardware-register symbols are an invariant check (grm-x4y1.6), removed from the sample.
		symbols = out.requireAndRemove("symbol", symbols, FIXED_SYMBOLS);

		// Jump-table word arrays (grm-deve): JumpTableBoundAnalyzer lays word[n] over a bounded table
		// with one ANALYSIS data reference per entry. The refs.* counters only see references FROM
		// instructions, so without this line the arrays are invisible in the golden.
		List<String> wordArrays = new ArrayList<>();
		for (Data data : currentProgram.getListing().getDefinedData(true)) {
			if (!(data.getDataType() instanceof Array arr) ||
				!(arr.getDataType() instanceof WordDataType)) {
				continue;
			}
			boolean ours = false;
			for (Reference r : data.getReferencesFrom()) {
				ours |= RefType.DATA.equals(r.getReferenceType()) &&
					r.getSource() == SourceType.ANALYSIS;
			}
			if (ours) {
				AddressSpace space = data.getMinAddress().getAddressSpace();
				wordArrays.add((space.isOverlaySpace() ? space.getName() + "::" : "") +
					fmt(data.getMinAddress()) + " word[" + arr.getNumElements() + "]");
			}
		}

		// Planar lo/hi arrays (grm-d3tu): byte[n] whose EVERY entry carries one of our ANALYSIS data
		// references (stock's lone pointer-table-fallback reference on a byte table's first byte is
		// not enough). The high half carries none and is not listed.
		List<String> planarArrays = new ArrayList<>();
		for (Data data : currentProgram.getListing().getDefinedData(true)) {
			if (!(data.getDataType() instanceof Array arr) ||
				!(arr.getDataType() instanceof ByteDataType)) {
				continue;
			}
			boolean all = true;
			for (int i = 0; i < arr.getNumElements() && all; i++) {
				boolean has = false;
				for (Reference r : currentProgram.getReferenceManager()
						.getReferencesFrom(data.getMinAddress().add(i))) {
					has |= RefType.DATA.equals(r.getReferenceType()) &&
						r.getSource() == SourceType.ANALYSIS;
				}
				all = has;
			}
			if (all) {
				AddressSpace space = data.getMinAddress().getAddressSpace();
				planarArrays.add((space.isOverlaySpace() ? space.getName() + "::" : "") +
					fmt(data.getMinAddress()) + " byte[" + arr.getNumElements() + "]");
			}
		}

		Collections.sort(blocks);
		// Fixed-block invariant (grm-x4y1.6): present exactly once, removed from the printed layout.
		for (String fixed : FIXED_BLOCKS) {
			if (!blocks.remove(fixed)) {
				out.fail("block", "missing [" + fixed + "]");
			}
		}
		// Counter invariants (grm-x4y1.6): each overlay block is its own overlay space; the
		// retarget/intra split partitions the total (see grm-jwh note above).
		out.requireEq("spaces.overlay==blocks.overlay", blocksOverlay, spacesOverlay);
		out.requireEq("refs.intoOverlay==retargeted+intraOverlay", refsIntoOverlay,
			refsRetargeted + refsIntraOverlay);
		Collections.sort(bankComments);
		Collections.sort(interpreters);
		Collections.sort(opcodes);
		Collections.sort(overlayRefs);
		Collections.sort(warnings);
		Collections.sort(notes);
		Collections.sort(wordArrays);
		Collections.sort(planarArrays);

		String placement = currentProgram.getOptions(Program.PROGRAM_INFO)
				.getString(PLACEMENT_OVERRIDE_PROPERTY, null);
		String prgSha = prgSha256(currentProgram.getOptions(Program.PROGRAM_INFO)
				.getString(GAME_IDENTITY_PROPERTY, null));

		out.begin();
		println("REALROM prgsha256 " + prgSha);
		println("REALROM map " + out.mapPath());
		println("REALROM placement " + (placement == null ? "NONE" : placement));
		String interruptDefault = currentProgram.getOptions(Program.PROGRAM_INFO)
				.getString(INTERRUPT_DEFAULT_PROPERTY, null);
		if (interruptDefault != null) {
			println("REALROM interruptDefault " + interruptDefault);
		}

		// Full block layout -- bounded by the board's window/bank count (<=~200).
		for (String line : blocks) {
			println("REALROM " + line);
		}

		println("REALROM count blocks.total " + blocksTotal);
		println("REALROM count blocks.overlay " + blocksOverlay);
		println("REALROM count refs.intoOverlay.retargeted " + refsRetargeted);
		println("REALROM count refs.intoOverlay.intraOverlay " + refsIntraOverlay);
		println("REALROM count instrs.inOverlay " + instrsInOverlay);
		println("REALROM count bankComments " + bankComments.size());
		println("REALROM count warnings " + warningCount);
		println("REALROM count notes " + noteCount);
		println("REALROM count symbols " + symbolCount);
		println("REALROM count jumptable.wordArrays " + wordArrays.size());
		println("REALROM count jumptable.planarArrays " + planarArrays.size());

		out.emitSample("sample.bankcomment", bankComments, SAMPLE_BANKCOMMENTS);
		out.emitSample("sample.interpreter", interpreters, SAMPLE_NOTES);
		out.emitSample("sample.opcode", opcodes, SAMPLE_NOTES);
		List<String> bytecode = bytecode();
		if (!bytecode.isEmpty()) { // the hash covers what the sample cuts off
			println("REALROM hash.bytecode " + bytecode.size() + " " + HexFormat.of()
					.formatHex(MessageDigest.getInstance("SHA-256")
							.digest(String.join("\n", bytecode).getBytes(StandardCharsets.UTF_8))));
		}
		out.emitSample("sample.bytecode", bytecode, SAMPLE_NOTES);
		out.emitSample("sample.ref", overlayRefs, SAMPLE_REFS);
		out.emitSample("sample.warn", warnings, SAMPLE_WARNINGS);
		out.emitSample("sample.note", notes, SAMPLE_NOTES);
		out.emitSample("sample.symbol", symbols, SAMPLE_SYMBOLS);
		out.emitSample("sample.jumptable", wordArrays, SAMPLE_JUMPTABLES);
		out.emitSample("sample.jumptable.planar", planarArrays, SAMPLE_JUMPTABLES);

		out.end();
	}

	// The "prg:" half of a "prg:<64 hex> file:<64 hex>" identity value -- the per-game key a
	// curated descriptor is written against. The "file:" half is already emitted as
	// "REALROM sha256", so only this one is new. NONE (the file's sentinel for an absent
	// property) when no loader stamped an identity or the value carries no prg: token.
	private String prgSha256(String identity) {
		if (identity != null) {
			for (String token : identity.trim().split("\\s+")) {
				if (token.startsWith("prg:")) {
					return token.substring("prg:".length());
				}
			}
		}
		return "NONE";
	}

	// 6502 is a 16-bit CPU; every offset fits in 4 hex digits. Block/ref identity comes
	// from the (overlay) space name, printed alongside where it matters.
	private String fmt(Address addr) {
		return RealRomDumpSupport.fmt(addr, 4);
	}

	/** The bytecode commands laid as data, and where a stream was given up (grm-m36q.3). */
	private List<String> bytecode() {
		List<String> out = new ArrayList<>();
		for (Data d : currentProgram.getListing().getDefinedData(true)) {
			if (d.getDataType().getCategoryPath().getPath().startsWith("/Bytecode/")) {
				out.add(fmt(d.getMinAddress()) + " " + d.getDataType().getName() + "[" +
					d.getLength() + "] " + d.getComment(CommentType.EOL));
			}
		}
		for (Address at : currentProgram.getListing()
				.getCommentAddressIterator(CommentType.PRE, currentProgram.getMemory(), true)) {
			String pre = currentProgram.getListing().getComment(CommentType.PRE, at);
			if (pre.contains("(grm-m36q.3)")) {
				out.add(fmt(at) + " " + pre.replace('\n', ' '));
			}
		}
		Collections.sort(out);
		return out;
	}
}
