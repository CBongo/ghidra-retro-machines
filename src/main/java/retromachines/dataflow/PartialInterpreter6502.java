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

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.function.IntPredicate;
import java.util.function.IntUnaryOperator;

import retromachines.recovery.EmulationRecovery;
import retromachines.dispatch.IndirectJumpConstantPointer;
/**
 * A bounded, path-forking PARTIAL interpreter for the documented 6502 (bead grm-gipk.42.2).
 *
 * <p>Every value is a byte or UNKNOWN ({@code -1}); so is every flag. ROM bytes read as concrete
 * values through the caller's {@code rom} function (which answers {@code -1} for anything that is
 * not provably stable while the code runs); RAM is a map of the cells the run itself has written
 * with a known value, and every other RAM read is unknown
 * (RAM above page zero is remembered only at the pointer cell). A branch on a known flag is followed;
 * a branch on an unknown flag FORKS, each arm with the tested flag refined. A store to an unknown
 * address makes every cell it could be unknown (an indirect store through an unknown pointer, all
 * of them), never a wrong value. The run ends a path at the {@code site} address, where it
 * records the 16-bit word held in the pointer cell; on an unmodelled instruction (BRK, RTI,
 * decimal mode, stack-pointer writes, an indirect jump, a store into the ROM window, an {@code
 * RTS} that would leave the run's frame, a {@code PLA} of a value the run never pushed) the path
 * is simply abandoned and contributes nothing. That is an UNDER-approximation: a missing target
 * is allowed, an invented one is not. The one thing that declines the whole run is exceeding the
 * cap ({@link #MAX_STATES}): an answer from a
 * truncated exploration would not be the complete set the caller treats it as.
 *
 * <p>Why not Ghidra's p-code emulator ({@link EmulationRecovery}): it has no unknown value and no
 * fork, so a branch on unknown RAM (the sound engine's {@code ASL $064d / BCS}) cannot be
 * explored; the constant trackers ({@link IndirectJumpConstantPointer}, {@link CellValueSet}) are
 * straight-line or reverse walks that cannot run a callee's loops over ROM data.
 */
public final class PartialInterpreter6502 {

	private PartialInterpreter6502() {}

	/** The value (or flag) is not known. */
	static final int UNKNOWN = -1;

	/** Most distinct states (pc, registers, flags, known RAM, stacks) a run may visit. A state
	 *  seen before ends its path (a loop that repeats a state never reaches the site), so this is
	 *  also the bound on every loop; over it the run declines. */
	static final int MAX_STATES = 50_000;

	/** Deepest nesting of {@code JSR} the run follows before abandoning the path. */
	static final int MAX_CALL_DEPTH = 8;

	/** Most window reads remembered per path as provenance. */
	static final int MAX_WINDOW_READS = 64;

	/** What a run found. {@code words} are the 16-bit values the pointer cell held at the site over
	 *  every path that reached it with both bytes known; {@code declined} says a cap was exceeded
	 *  and the set must not be used; {@code reached} counts the paths that arrived at the site. */
	public record Outcome(Set<Integer> words, boolean declined, int reached, int unknownAtSite) {}

	/** One path's state. Values are bytes or {@link #UNKNOWN}. */
	private static final class State {
		int pc;
		int cell;
		int a = UNKNOWN, x = UNKNOWN, y = UNKNOWN;
		int c = UNKNOWN, z = UNKNOWN, n = UNKNOWN, v = UNKNOWN;
		HashMap<Integer, Integer> mem = new HashMap<>();
		ArrayList<Integer> data = new ArrayList<>();
		ArrayList<Integer> calls = new ArrayList<>();
		/** Start address of the instruction being executed (for {@link #write}). */
		int cur;
		/** Far-call mode (grm-m95.1): a store at a pc this accepts is a bank-mechanism write. */
		IntPredicate mech;
		/** The last mechanism write: its instruction address and stored value (-1 unknown). */
		int mechPc = UNKNOWN, mechValue = UNKNOWN;
		/** A data read of the ROM window has happened since the last mechanism write. */
		boolean romReadAfterMech;
		/** Which addresses are a switchable window (null: every ROM address, {@code >= $8000}). */
		IntPredicate window;
		/** Window addresses read exactly since the mechanism write (provenance; not in {@link #key}). */
		ArrayList<Integer> windowReads = new ArrayList<>();
		/** Exact data reads outside the window (the fixed bank), kept as provenance (grm-m95.6). */
		ArrayList<Integer> fixedReads = new ArrayList<>();
		/** The address the last mechanism write stored to (grm-m95.6). */
		int mechAddr = UNKNOWN;
		/** Every {@code JSR} target the run executes (shared by all paths; null when not collected). */
		Set<Integer> called;

		State copy() {
			State s = new State();
			s.pc = pc;
			s.cell = cell;
			s.a = a;
			s.x = x;
			s.y = y;
			s.c = c;
			s.z = z;
			s.n = n;
			s.v = v;
			s.mem = new HashMap<>(mem);
			s.data = new ArrayList<>(data);
			s.calls = new ArrayList<>(calls);
			s.cur = cur;
			s.mech = mech;
			s.mechPc = mechPc;
			s.mechValue = mechValue;
			s.romReadAfterMech = romReadAfterMech;
		s.window = window;
		s.windowReads = new ArrayList<>(windowReads);
		s.fixedReads = new ArrayList<>(fixedReads);
		s.mechAddr = mechAddr;
		s.called = called;
			return s;
		}

		/** The identity used to drop a fork state already explored: a snapshot of all of it. */
		Object key() {
			return List.of(pc, a, x, y, c, z, n, v, new HashMap<>(mem), new ArrayList<>(data),
				new ArrayList<>(calls), mechPc, mechValue, romReadAfterMech);
		}
	}

	/** An effective address: exact when {@code lo == hi}, a range, or {@code lo < 0} for anywhere. */
	private record Ea(int lo, int hi) {
		static final Ea ANY = new Ea(-1, -1);

		boolean exact() {
			return lo >= 0 && lo == hi;
		}
	}

	/**
	 * Runs from every address in {@code starts} (each with all registers, flags and RAM unknown)
	 * until the path reaches {@code site}, and returns the words {@code cell}/{@code cell+1} hold
	 * there. {@code rom} maps a 16-bit address to the stable ROM byte, or {@code -1}.
	 */
	public static Outcome run(IntUnaryOperator rom, List<Integer> starts, int site, int cell) {
		Set<Integer> words = new TreeSet<>();
		Set<Object> seen = new HashSet<>();
		ArrayDeque<State> work = new ArrayDeque<>();
		for (int start : starts) {
			State s = new State();
			s.pc = start & 0xffff;
			s.cell = cell;
			work.add(s);
		}
		int reached = 0;
		int unknownAtSite = 0;
		while (!work.isEmpty()) {
			State s = work.poll();
			path: while (true) {
				if (!seen.add(s.key())) {
					break;
				}
				if (seen.size() > MAX_STATES) {
					return new Outcome(Set.of(), true, reached, unknownAtSite);
				}
				if (s.pc == site) {
					reached++;
					int lo = s.mem.getOrDefault(cell, UNKNOWN);
					int hi = s.mem.getOrDefault((cell + 1) & 0xffff, UNKNOWN);
					if (lo < 0 || hi < 0) {
						unknownAtSite++;
					}
					else {
						words.add(lo | hi << 8);
					}
					break;
				}
				switch (step(rom, s, work)) {
					case CONTINUE:
						break;
					case END:
						break path;
					default:
						throw new IllegalStateException();
				}
			}
		}
		return new Outcome(words, false, reached, unknownAtSite);
	}

	private enum Flow { CONTINUE, END }

	/** One path of an inline-argument thunk run: the mechanism write the thunk made (its
	 *  instruction address and the value stored, {@code -1} if unknown) and the word its indirect
	 *  jump then dereferenced. */
	public record FarCallHit(int mechPc, int mechValue, int target, int jumpPc) {}

	/**
	 * What {@link #runInlineThunk} / {@link #runFarCallFrom} found. {@code declined} says a cap was
	 * exceeded. {@code indirectAfterMech} says some path reached an indirect {@code JMP (abs)}
	 * after a mechanism write (whether or not the bank value or the word was known: the
	 * zero-page-parameter thunk's selection gate, grm-m95.3), and {@code unknownBank} that such a
	 * path's mechanism write stored an unknown value. {@code readAfterMech} is the subset of
	 * {@code hits} whose path had read the SWITCHABLE window after the mechanism write, i.e. whose
	 * target word came from the switched bank (an approximation: the read is not tied to the
	 * pointer cells it fed). {@code bankedWordRead} says some path reached the indirect jump
	 * after reading the switchable window (even at an unknown index) following the mechanism write: the
	 * zero-page-parameter gate's evidence that the target comes from the NEW bank's table, which
	 * a plain bank-switch helper that jumps through a RAM pointer does not show.
	 * {@code windowReads} maps each hit to the window addresses its paths read exactly after the
	 * mechanism write (at most {@link #MAX_WINDOW_READS} per path): where the target word may have
	 * come from (grm-m95.4). {@code calledTargets} is every {@code JSR} target any path executed:
	 * how a wrapper that merely CALLS a far-call thunk is told from the thunk (grm-m95.4).
	 * {@code fixedReads} is, per hit, the exact data addresses its paths read OUTSIDE the window
	 * (the fixed bank: where rygar's bank and pointer tables live), {@code mechAddrs} the address
	 * its mechanism write stored to (grm-m95.6); both are provenance for recognising a table
	 * dispatch and, like {@code windowReads}, not part of a state's identity.
	 */
	public record FarCallOutcome(Set<FarCallHit> hits, boolean declined, boolean indirectAfterMech,
			boolean unknownBank, Set<FarCallHit> readAfterMech, boolean bankedWordRead,
			Map<FarCallHit, Set<Integer>> windowReads, Set<Integer> calledTargets,
			Map<FarCallHit, Set<Integer>> fixedReads, Map<FarCallHit, Integer> mechAddrs) {
		public FarCallOutcome(Set<FarCallHit> hits, boolean declined) {
			this(hits, declined, false, false, Set.of(), false, Map.of(), Set.of(), Map.of(),
				Map.of());
		}
	}

	/**
	 * Bank-aware ROM reads (grm-m95.3): the byte at 16-bit {@code addr} as seen AFTER the
	 * mechanism write at {@code mechPc} stored {@code mechValue} ({@code -1} unknown), or
	 * {@code -1} when it is not a stable ROM byte. Used in place of the plain reader once a run has
	 * recorded a mechanism write; before one, the plain (home view) reader is used.
	 */
	@FunctionalInterface
	public interface BankedRom {
		int read(int mechPc, int mechValue, int addr);
	}

	/**
	 * Runs the subroutine at {@code entry} as a call from a {@code JSR} whose last byte is at
	 * {@code pushedReturn} (the address a 6502 {@code JSR} pushes: JSR address + 2), with every
	 * register, flag and RAM cell unknown but the return address on the stack. That is how an
	 * INLINE-ARGUMENT far-call thunk (dbz2 {@code d136}: {@code PLA/PLA}, read bank and target from
	 * {@code (ret),Y}, switch, {@code JMP (P)}) is evaluated for one call site (bead grm-m95.1).
	 * A store into the ROM window at an instruction {@code mechanismWriteAt} accepts is recorded
	 * as the mechanism write instead of abandoning the path; the run ends a path at the first
	 * indirect {@code JMP}, recording the word it reads. Under-approximating like {@link #run}.
	 */
	public static FarCallOutcome runInlineThunk(IntUnaryOperator rom, int entry, int pushedReturn,
			IntPredicate mechanismWriteAt) {
		return runFarCall(rom, null, entry, pushedReturn, -1, mechanismWriteAt, null, MAX_STATES);
	}

	/**
	 * The ZERO-PAGE-PARAMETER far-call thunk's entry (bead grm-m95.3, dbz_datach {@code $CC0B}):
	 * runs from {@code start}, an instruction of the CALLER's straight-line preamble, with every
	 * register, flag and RAM cell unknown, so the preamble's stores ({@code LDA #bank / STA $59})
	 * seed the cells the {@code JSR} then enters the thunk with. A path ends when control comes
	 * back to {@code stopAt} (the address after that {@code JSR}). Once a mechanism write is
	 * recorded, ROM reads go through {@code banked} instead of {@code rom}, so the table word the
	 * thunk reads from the NEW bank is that bank's. {@code window} says which addresses are the
	 * switchable window (null: every address from {@code $8000}); only a read there, after the
	 * mechanism write, counts as a read of the new bank (a table in the FIXED bank does not).
	 * {@code maxStates} bounds the exploration (the
	 * selection gate runs with a small one); over it the outcome is declined. Otherwise as
	 * {@link #runInlineThunk}.
	 */
	public static FarCallOutcome runFarCallFrom(IntUnaryOperator rom, BankedRom banked, int start,
			int stopAt, IntPredicate mechanismWriteAt, IntPredicate window, int maxStates) {
		return runFarCall(rom, banked, start, -1, stopAt, mechanismWriteAt, window, maxStates);
	}

	private static FarCallOutcome runFarCall(IntUnaryOperator plain, BankedRom banked, int entry,
			int pushedReturn, int stopAt, IntPredicate mechanismWriteAt, IntPredicate window,
			int maxStates) {
		Set<FarCallHit> hits = new HashSet<>();
		Set<FarCallHit> readAfter = new HashSet<>();
		boolean indirectAfterMech = false;
		boolean unknownBank = false;
		boolean bankedWordRead = false;
		Map<FarCallHit, Set<Integer>> reads = new HashMap<>();
		Map<FarCallHit, Set<Integer>> fixed = new HashMap<>();
		Map<FarCallHit, Integer> mechAddrs = new HashMap<>();
		Set<Integer> called = new HashSet<>();
		Set<Object> seen = new HashSet<>();
		ArrayDeque<State> work = new ArrayDeque<>();
		State start = new State();
		start.pc = entry & 0xffff;
		start.cell = -1;
		start.mech = mechanismWriteAt;
		start.window = window;
		start.called = called;
		if (pushedReturn >= 0) {
			start.data.add((pushedReturn >> 8) & 0xff);
			start.data.add(pushedReturn & 0xff);
		}
		work.add(start);
		while (!work.isEmpty()) {
			State s = work.poll();
			while (true) {
				if (!seen.add(s.key())) {
					break;
				}
				if (seen.size() > maxStates) {
					return new FarCallOutcome(Set.of(), true, false, false, Set.of(), false, Map.of(),
				Set.of(), Map.of(), Map.of());
				}
				if (stopAt >= 0 && s.pc == stopAt && s.calls.isEmpty()) {
					break;
				}
				IntUnaryOperator rom = plain;
				if (banked != null && s.mechPc >= 0) {
					int mp = s.mechPc;
					int mv = s.mechValue;
					rom = a -> banked.read(mp, mv, a & 0xffff);
				}
				if (rom.applyAsInt(s.pc) == 0x6c) {
					if (s.mechPc >= 0) {
						indirectAfterMech = true;
						unknownBank |= s.mechValue < 0;
						bankedWordRead |= s.romReadAfterMech;
					}
					int lo = rom.applyAsInt(s.pc + 1);
					int hi = rom.applyAsInt(s.pc + 2);
					if (lo >= 0 && hi >= 0) {
						Ea ea = new Ea(lo | hi << 8, lo | hi << 8);
						int tl = read(rom, s, ea);
						int th = read(rom, s, new Ea((ea.lo() + 1) & 0xffff, (ea.lo() + 1) & 0xffff));
						if (tl >= 0 && th >= 0 && s.mechPc >= 0) {
							FarCallHit hit = new FarCallHit(s.mechPc, s.mechValue, tl | th << 8, s.pc);
							hits.add(hit);
							reads.computeIfAbsent(hit, k -> new TreeSet<>()).addAll(s.windowReads);
							fixed.computeIfAbsent(hit, k -> new TreeSet<>()).addAll(s.fixedReads);
							mechAddrs.put(hit, s.mechAddr);
							if (s.romReadAfterMech) {
								readAfter.add(hit);
							}
						}
					}
					break;
				}
				if (step(rom, s, work) == Flow.END) {
					break;
				}
			}
		}
		return new FarCallOutcome(hits, false, indirectAfterMech, unknownBank, readAfter,
				bankedWordRead, reads, called, fixed, mechAddrs);
	}

	private static int u8(int v) {
		return v & 0xff;
	}

	private static void setNZ(State s, int v) {
		if (v < 0) {
			s.z = UNKNOWN;
			s.n = UNKNOWN;
		}
		else {
			s.z = v == 0 ? 1 : 0;
			s.n = v >> 7 & 1;
		}
	}

	/** One instruction. Forked arms are pushed on {@code work} (when not already seen). */
	private static Flow step(IntUnaryOperator rom, State s, ArrayDeque<State> work) {
		int pc = s.pc;
		s.cur = pc;
		int op = rom.applyAsInt(pc);
		if (op < 0) {
			return Flow.END;
		}
		// ---- implied / single-byte and flow opcodes -------------------------------------------
		switch (op) {
			case 0xea:
				s.pc = (pc + 1) & 0xffff;
				return Flow.CONTINUE; // NOP
			case 0x18:
				s.c = 0;
				return next(s, 1);
			case 0x38:
				s.c = 1;
				return next(s, 1);
			case 0xb8:
				s.v = 0;
				return next(s, 1);
			case 0x58:
			case 0x78:
			case 0xd8:
				return next(s, 1); // CLI SEI CLD: no modelled effect
			case 0xf8:
				return Flow.END; // SED: decimal arithmetic is not modelled
			case 0xaa:
				s.x = s.a;
				setNZ(s, s.x);
				return next(s, 1);
			case 0xa8:
				s.y = s.a;
				setNZ(s, s.y);
				return next(s, 1);
			case 0x8a:
				s.a = s.x;
				setNZ(s, s.a);
				return next(s, 1);
			case 0x98:
				s.a = s.y;
				setNZ(s, s.a);
				return next(s, 1);
			case 0xe8:
				s.x = s.x < 0 ? UNKNOWN : u8(s.x + 1);
				setNZ(s, s.x);
				return next(s, 1);
			case 0xc8:
				s.y = s.y < 0 ? UNKNOWN : u8(s.y + 1);
				setNZ(s, s.y);
				return next(s, 1);
			case 0xca:
				s.x = s.x < 0 ? UNKNOWN : u8(s.x - 1);
				setNZ(s, s.x);
				return next(s, 1);
			case 0x88:
				s.y = s.y < 0 ? UNKNOWN : u8(s.y - 1);
				setNZ(s, s.y);
				return next(s, 1);
			case 0x48:
				s.data.add(s.a);
				return next(s, 1);
			case 0x08:
				s.data.add(UNKNOWN);
				return next(s, 1);
			case 0x68:
				if (s.data.isEmpty()) {
					return Flow.END; // pulls something this run never pushed
				}
				s.a = s.data.removeLast();
				setNZ(s, s.a);
				return next(s, 1);
			case 0x28:
				if (s.data.isEmpty()) {
					return Flow.END;
				}
				s.data.removeLast();
				s.c = UNKNOWN;
				s.z = UNKNOWN;
				s.n = UNKNOWN;
				s.v = UNKNOWN;
				return next(s, 1);
			case 0x4c: {
				int lo = rom.applyAsInt(pc + 1);
				int hi = rom.applyAsInt(pc + 2);
				if (lo < 0 || hi < 0) {
					return Flow.END;
				}
				s.pc = lo | hi << 8;
				return Flow.CONTINUE;
			}
			case 0x20: {
				int lo = rom.applyAsInt(pc + 1);
				int hi = rom.applyAsInt(pc + 2);
				if (lo < 0 || hi < 0 || s.calls.size() >= MAX_CALL_DEPTH) {
					return Flow.END;
				}
				s.calls.add((pc + 3) & 0xffff);
				s.pc = lo | hi << 8;
				if (s.called != null) {
					s.called.add(s.pc);
				}
				return Flow.CONTINUE;
			}
			case 0x60:
				if (s.calls.isEmpty()) {
					return Flow.END; // leaves the frame the run started in
				}
				s.pc = s.calls.removeLast();
				return Flow.CONTINUE;
			default:
				break;
		}
		if ((op & 0x1f) == 0x10) {
			return branch(rom, s, op, work);
		}
		// ---- the regular (aaa bbb cc) opcodes -------------------------------------------------
		int aaa = op >> 5;
		int bbb = op >> 2 & 7;
		int cc = op & 3;
		int len;
		Ea ea = null;
		int imm = UNKNOWN;
		boolean accumulator = false;
		if (cc == 1) {
			if (op == 0x89) {
				return Flow.END;
			}
		}
		else if (cc == 2) {
			if (bbb == 0 && aaa != 5) {
				return Flow.END; // only LDX has an immediate form here
			}
			if (bbb == 2 && aaa >= 4) {
				return Flow.END; // TXA / TAX / DEX / NOP handled above; STX/LDX have no accumulator
			}
			if (bbb == 4 || bbb == 6 || (aaa == 4 && bbb == 7)) {
				return Flow.END;
			}
		}
		else if (cc == 0) {
			// BIT zp/abs, STY, LDY, CPY, CPX; JMP (ind) and everything else is unmodelled
			boolean ok = switch (aaa) {
				case 1 -> bbb == 1 || bbb == 3;
				case 4 -> bbb == 1 || bbb == 3 || bbb == 5;
				case 5 -> bbb == 0 || bbb == 1 || bbb == 3 || bbb == 5 || bbb == 7;
				case 6, 7 -> bbb == 0 || bbb == 1 || bbb == 3;
				default -> false;
			};
			if (!ok) {
				return Flow.END;
			}
		}
		else {
			return Flow.END; // cc == 3: undocumented
		}
		// addressing mode
		boolean xIndexIsY = cc == 2 && (aaa == 4 || aaa == 5); // STX / LDX use ,Y
		switch (bbb) {
			case 0:
				if (cc == 1) {
					int z = rom.applyAsInt(pc + 1);
					if (z < 0) {
						return Flow.END;
					}
					ea = indexedIndirect(s, z);
					len = 2;
				}
				else {
					imm = rom.applyAsInt(pc + 1);
					if (imm < 0) {
						return Flow.END;
					}
					len = 2;
				}
				break;
			case 1: {
				int z = rom.applyAsInt(pc + 1);
				if (z < 0) {
					return Flow.END;
				}
				ea = new Ea(z, z);
				len = 2;
				break;
			}
			case 2:
				if (cc == 1) {
					imm = rom.applyAsInt(pc + 1);
					if (imm < 0) {
						return Flow.END;
					}
					len = 2;
				}
				else {
					accumulator = true;
					len = 1;
				}
				break;
			case 3: {
				int lo = rom.applyAsInt(pc + 1);
				int hi = rom.applyAsInt(pc + 2);
				if (lo < 0 || hi < 0) {
					return Flow.END;
				}
				ea = new Ea(lo | hi << 8, lo | hi << 8);
				len = 3;
				break;
			}
			case 4: {
				int z = rom.applyAsInt(pc + 1);
				if (z < 0) {
					return Flow.END;
				}
				ea = indirectIndexed(s, z);
				len = 2;
				break;
			}
			case 5: {
				int z = rom.applyAsInt(pc + 1);
				if (z < 0) {
					return Flow.END;
				}
				int idx = xIndexIsY ? s.y : s.x;
				ea = idx < 0 ? new Ea(0, 0xff) : new Ea(u8(z + idx), u8(z + idx));
				len = 2;
				break;
			}
			case 6:
			case 7: {
				int lo = rom.applyAsInt(pc + 1);
				int hi = rom.applyAsInt(pc + 2);
				if (lo < 0 || hi < 0) {
					return Flow.END;
				}
				int base = lo | hi << 8;
				int idx = bbb == 6 || xIndexIsY ? s.y : s.x;
				if (idx >= 0) {
					int e = (base + idx) & 0xffff;
					ea = new Ea(e, e);
				}
				else {
					ea = base + 255 > 0xffff ? Ea.ANY : new Ea(base, base + 255);
				}
				len = 3;
				break;
			}
			default:
				return Flow.END;
		}
		s.pc = (pc + len) & 0xffff;
		return execute(rom, s, aaa, cc, ea, imm, accumulator);
	}

	private static Flow next(State s, int len) {
		s.pc = (s.pc + len) & 0xffff;
		return Flow.CONTINUE;
	}

	/** {@code (zp,X)}: the pointer cell is {@code zp + X} in page zero. */
	private static Ea indexedIndirect(State s, int z) {
		if (s.x < 0) {
			return Ea.ANY;
		}
		return pointerAt(s, u8(z + s.x), UNKNOWN, false);
	}

	/** {@code (zp),Y}. */
	private static Ea indirectIndexed(State s, int z) {
		return pointerAt(s, z, s.y, true);
	}

	private static Ea pointerAt(State s, int z, int y, boolean addY) {
		int lo = s.mem.getOrDefault(z, UNKNOWN);
		int hi = s.mem.getOrDefault(u8(z + 1), UNKNOWN);
		if (lo < 0 || hi < 0) {
			return Ea.ANY;
		}
		int base = lo | hi << 8;
		if (!addY) {
			return new Ea(base, base);
		}
		if (y >= 0) {
			int e = (base + y) & 0xffff;
			return new Ea(e, e);
		}
		return base + 255 > 0xffff ? Ea.ANY : new Ea(base, base + 255);
	}

	/** Whether a read at {@code ea} can touch the switchable window (the bytes the mechanism
	 *  write changed), by the run's {@code window} predicate, else any address from $8000. */
	private static boolean readsWindow(State s, Ea ea) {
		if (ea.lo() < 0) {
			return false;
		}
		for (int a = ea.lo(); a <= ea.hi() && a < 0x10000; a++) {
			if (s.window == null ? a >= 0x8000 : s.window.test(a)) {
				return true;
			}
		}
		return false;
	}

	private static int read(IntUnaryOperator rom, State s, Ea ea) {
		if (s.mechPc >= 0 && readsWindow(s, ea)) {
			s.romReadAfterMech = true; // even a range read: the gate needs the fact, not the byte
			if (ea.exact() && s.windowReads.size() < MAX_WINDOW_READS) {
				s.windowReads.add(ea.lo());
			}
		}
		if (!ea.exact()) {
			return UNKNOWN;
		}
		if (ea.lo() >= 0x8000) {
			if (s.window != null && !s.window.test(ea.lo()) && s.fixedReads.size() < MAX_WINDOW_READS) {
				s.fixedReads.add(ea.lo());
			}
			return rom.applyAsInt(ea.lo());
		}
		return s.mem.getOrDefault(ea.lo(), UNKNOWN);
	}

	/** Stores {@code value} at {@code ea}; false when the store reaches the ROM window (a mapper
	 *  write the run does not model), which abandons the path. */
	private static boolean write(State s, Ea ea, int value) {
		if (ea.equals(Ea.ANY)) {
			s.mem.clear();
			return true;
		}
		if (ea.hi() >= 0x8000) {
			if (s.mech != null && ea.exact() && s.mech.test(s.cur)) {
				s.mechPc = s.cur;
				s.mechValue = value;
				s.mechAddr = ea.lo();
				return true;
			}
			return false;
		}
		if (ea.exact()) {
			// RAM above page zero is tracked only for the pointer itself: a counter or flag byte
			// out there (kicarus's $0350 loop counter) would multiply the states by its range for
			// nothing, and forgetting a value only ever makes later reads unknown
			boolean tracked = ea.lo() < 0x100 || ea.lo() == s.cell || ea.lo() == s.cell + 1;
			if (value < 0 || !tracked) {
				s.mem.remove(ea.lo());
			}
			else {
				s.mem.put(ea.lo(), value);
			}
			return true;
		}
		s.mem.keySet().removeIf(k -> k >= ea.lo() && k <= ea.hi());
		return true;
	}

	private static Flow execute(IntUnaryOperator rom, State s, int aaa, int cc, Ea ea,
			int imm, boolean accumulator) {
		if (cc == 1) {
			if (aaa == 4) { // STA
				return write(s, ea, s.a) ? Flow.CONTINUE : Flow.END;
			}
			int m = ea == null ? imm : read(rom, s, ea);
			switch (aaa) {
				case 0: // ORA
					s.a = s.a < 0 || m < 0 ? UNKNOWN : s.a | m;
					setNZ(s, s.a);
					break;
				case 1: // AND
					s.a = s.a == 0 || m == 0 ? 0 : s.a < 0 || m < 0 ? UNKNOWN : s.a & m;
					setNZ(s, s.a);
					break;
				case 2: // EOR
					s.a = s.a < 0 || m < 0 ? UNKNOWN : s.a ^ m;
					setNZ(s, s.a);
					break;
				case 3: // ADC
					adc(s, m);
					break;
				case 5: // LDA
					s.a = m;
					setNZ(s, m);
					break;
				case 6: // CMP
					compare(s, s.a, m);
					break;
				default: // SBC
					adc(s, m < 0 ? UNKNOWN : m ^ 0xff);
					break;
			}
			return Flow.CONTINUE;
		}
		if (cc == 2) {
			if (aaa == 4) { // STX
				return write(s, ea, s.x) ? Flow.CONTINUE : Flow.END;
			}
			if (aaa == 5) { // LDX
				s.x = ea == null ? imm : read(rom, s, ea);
				setNZ(s, s.x);
				return Flow.CONTINUE;
			}
			if (aaa == 6 || aaa == 7) { // DEC / INC
				int m = read(rom, s, ea);
				int r = m < 0 ? UNKNOWN : u8(m + (aaa == 7 ? 1 : -1));
				setNZ(s, r);
				return write(s, ea, r) ? Flow.CONTINUE : Flow.END;
			}
			// ASL ROL LSR ROR
			int m = accumulator ? s.a : read(rom, s, ea);
			int cin = s.c;
			int r;
			int cout;
			if (aaa == 0 || aaa == 1) { // left
				cout = m < 0 ? UNKNOWN : m >> 7;
				r = m < 0 || (aaa == 1 && cin < 0) ? UNKNOWN : u8(m << 1 | (aaa == 1 ? cin : 0));
			}
			else { // right
				cout = m < 0 ? UNKNOWN : m & 1;
				r = m < 0 || (aaa == 3 && cin < 0) ? UNKNOWN : m >> 1 | (aaa == 3 ? cin << 7 : 0);
			}
			s.c = cout;
			setNZ(s, r);
			if (accumulator) {
				s.a = r;
				return Flow.CONTINUE;
			}
			return write(s, ea, r) ? Flow.CONTINUE : Flow.END;
		}
		// cc == 0
		switch (aaa) {
			case 1: { // BIT
				int m = read(rom, s, ea);
				s.z = m < 0 || s.a < 0 ? UNKNOWN : (m & s.a) == 0 ? 1 : 0;
				s.n = m < 0 ? UNKNOWN : m >> 7 & 1;
				s.v = m < 0 ? UNKNOWN : m >> 6 & 1;
				return Flow.CONTINUE;
			}
			case 4: // STY
				return write(s, ea, s.y) ? Flow.CONTINUE : Flow.END;
			case 5: // LDY
				s.y = ea == null ? imm : read(rom, s, ea);
				setNZ(s, s.y);
				return Flow.CONTINUE;
			case 6: // CPY
				compare(s, s.y, ea == null ? imm : read(rom, s, ea));
				return Flow.CONTINUE;
			case 7: // CPX
				compare(s, s.x, ea == null ? imm : read(rom, s, ea));
				return Flow.CONTINUE;
			default:
				return Flow.END;
		}
	}

	private static void compare(State s, int reg, int m) {
		if (reg < 0 || m < 0) {
			s.c = UNKNOWN;
			s.z = UNKNOWN;
			s.n = UNKNOWN;
			return;
		}
		s.c = reg >= m ? 1 : 0;
		setNZ(s, u8(reg - m));
	}

	/** Binary-mode ADC of {@code m} (SBC passes the complement). */
	private static void adc(State s, int m) {
		if (s.a < 0 || m < 0 || s.c < 0) {
			s.a = UNKNOWN;
			s.c = UNKNOWN;
			s.v = UNKNOWN;
			setNZ(s, UNKNOWN);
			return;
		}
		int sum = s.a + m + s.c;
		int r = u8(sum);
		s.v = (~(s.a ^ m) & (s.a ^ r) & 0x80) != 0 ? 1 : 0;
		s.c = sum > 0xff ? 1 : 0;
		s.a = r;
		setNZ(s, r);
	}

	/** A conditional branch: followed on a known flag, forked (each arm with the flag refined)
	 *  on an unknown one. */
	private static Flow branch(IntUnaryOperator rom, State s, int op, ArrayDeque<State> work) {
		int off = rom.applyAsInt(s.pc + 1);
		if (off < 0) {
			return Flow.END;
		}
		int target = (s.pc + 2 + (byte) off) & 0xffff;
		int fall = (s.pc + 2) & 0xffff;
		int which = op >> 6 & 3; // 0 N, 1 V, 2 C, 3 Z
		int takenWhen = op >> 5 & 1;
		int flag = switch (which) {
			case 0 -> s.n;
			case 1 -> s.v;
			case 2 -> s.c;
			default -> s.z;
		};
		if (flag >= 0) {
			s.pc = flag == takenWhen ? target : fall;
			return Flow.CONTINUE;
		}
		State taken = s.copy();
		taken.pc = target;
		refine(taken, which, takenWhen);
		work.add(taken);
		refine(s, which, 1 - takenWhen);
		s.pc = fall;
		return Flow.CONTINUE;
	}

	private static void refine(State s, int which, int value) {
		switch (which) {
			case 0 -> s.n = value;
			case 1 -> s.v = value;
			case 2 -> s.c = value;
			default -> s.z = value;
		}
	}
}
