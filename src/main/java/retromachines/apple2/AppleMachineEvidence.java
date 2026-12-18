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
package retromachines.apple2;

import java.util.ArrayDeque;
import java.util.BitSet;
import java.util.Deque;
import java.util.function.ToLongFunction;

import ghidra.formats.gfilesystem.FSRL;
import ghidra.formats.gfilesystem.FSRLRoot;
import ghidra.formats.gfilesystem.FileSystemService;
import ghidra.app.util.bin.ByteProvider;
import ghidra.util.task.TaskMonitor;

/**
 * Picks the default Apple machine for an import from evidence (bead grm-1.10.24, owner ruling
 * 2026-12-13, docs/apple2-memory-map.md section 9). Pure and JUnit-testable: the loader feeds it
 * the program bytes, the load address, the entry point and the container length.
 * <p>
 * Rules, strongest first:
 * <ol>
 * <li>65816 evidence ({@link #has65816Evidence}): the IIgs. A ProDOS file type of $B3 (S16, a
 * GS/OS application) or $B5 (EXE, a shell application), both OMF load files, or 65816
 * instructions reached by the entry scan: {@code CLC/SEC; XCE}, or {@code REP}/{@code SEP}
 * with an operand of $10, $20 or $30 (the width changes every 65816 program starts with).</li>
 * <li>The file came out of a 3.5-inch (800K) container: the IIc (the 3.5-inch 8-bit machine;
 * rule 1 already sent 65816 files to the IIgs). The container is found from the provider's
 * FSRL parent chain.</li>
 * <li>At least {@link #MIN_CMOS_HITS} distinct 65C02-only instructions reached by a flow scan
 * from the entry point: the enhanced IIe.</li>
 * <li>Otherwise the unenhanced IIe.</li>
 * </ol>
 * <b>The scan</b> follows flow from the entry: fall-through, conditional branches (both ways),
 * BRA, direct JMP, and JSR (into the callee, then past it only when the callee is inside the image
 * or in the Monitor ROM at $F800 and up: a call to unknown code may be followed by inline
 * arguments, such as the ASCII filename after Ultima V's JSR $D006); it stops a path at RTS, RTI, BRK, an
 * indirect JMP, an address outside the image, or any opcode that is not a defined NMOS or 65C02
 * instruction (the NMOS illegals are treated as invalid, never as evidence), except that a path
 * stopping at an opcode that exists only on the 65816 records 65816 evidence when it is exactly
 * {@code XCE} ($FB) right after a reached {@code CLC} or {@code SEC}, or {@code REP}/{@code SEP}
 * ($C2/$E2) whose operand is $10, $20 or $30. Neither is a defined 6502 or 65C02 opcode, so
 * code that reaches them is not 8-bit code, and the narrow operand test keeps stray data (which
 * decodes plausibly now and then) from flipping the machine. Long addressing ($22 JSL, $5C JML)
 * is not used: those bytes are undefined opcodes on the 8-bit CPUs too, but far commoner in data,
 * and a program that uses them also sets its width first. A {@code JSR $BF00}
 * (the ProDOS MLI) skips the three inline bytes after it, which are a command number and a
 * parameter pointer, not code. At most {@link #MAX_INSTRUCTIONS} instructions are decoded, and
 * each address once.
 * <p>
 * <b>Why two hits.</b> A wrong CPU is worse than the default, because the unenhanced IIe is the
 * fallback anyway, so the rule is conservative. Flow scanning is exact until the code calls a
 * routine that does not return to the next instruction (inline text or data after a JSR other
 * than the MLI); the bytes after it then decode as plausible code, and a single stray $DA (the
 * high-bit letter Z, PHX) or $D2 (R, CMP (zp)) would flip the machine. One hit can be that
 * accident. Real 65C02 code uses its extra instructions repeatedly (BRA, STZ and PHX/PLX come in
 * pairs or runs), so two distinct addresses are required.
 */
final class AppleMachineEvidence {

	/** Distinct reached 65C02-only instructions needed to call a program enhanced-IIe code. */
	static final int MIN_CMOS_HITS = 2;
	/** Decoding budget for the entry scan. */
	static final int MAX_INSTRUCTIONS = 4096;
	/** ProDOS file types that are OMF load files for the IIgs. */
	static final int TYPE_S16 = 0xB3;
	static final int TYPE_EXE = 0xB5;
	/** Bytes of a 3.5-inch (800K) disk image. */
	static final long DISK_800K = 819200;
	/** A .2mg file is the 800K image behind a 64-byte header. */
	static final long DISK_800K_2MG = DISK_800K + 64;
	private static final int MLI = 0xBF00;
	/** The Monitor ROM, whose routines return to the byte after the call. */
	private static final int MONITOR_ROM = 0xF800;
	private static final int MAX_CONTAINER_DEPTH = 4;

	private AppleMachineEvidence() {
	}

	/** The decision and the rule that made it, for Program Info. */
	record Result(AppleProgramLoader.Machine machine, String rule) {
	}

	/** What the entry scan found. */
	record Scan(int hits, int firstAddress, int firstOpcode, int instructions, int nativeAddress,
			int nativeOpcode) {
		static final Scan NONE = new Scan(0, -1, -1, 0, -1, -1);
	}

	/**
	 * Picks the machine.
	 *
	 * @param data the program bytes as loaded, or null for none
	 * @param loadAddress where {@code data} is placed
	 * @param entry the entry point, or -1 when the file has none (BAS, raw): no scan is made
	 * @param containerLength the length of the 3.5-inch-candidate container, or -1 if unknown
	 */
	static Result classify(byte[] data, int loadAddress, int entry, long containerLength) {
		return classify(data, loadAddress, entry, containerLength, -1);
	}

	/**
	 * Picks the machine, knowing the file's ProDOS type.
	 *
	 * @param proDosType the file's ProDOS type byte (name suffix or AppleSingle), or -1 if unknown
	 * @see #classify(byte[], int, int, long)
	 */
	static Result classify(byte[] data, int loadAddress, int entry, long containerLength,
			int proDosType) {
		Scan scan = entry < 0 ? Scan.NONE : scan(data, loadAddress, entry);
		String gs = has65816Evidence(proDosType, scan);
		if (gs != null) {
			return new Result(AppleProgramLoader.Machine.IIGS, gs);
		}
		if (is800k(containerLength)) {
			return new Result(AppleProgramLoader.Machine.IIC, "file is on a 3.5-inch (800K) disk");
		}
		if (scan.hits() >= MIN_CMOS_HITS) {
			return new Result(AppleProgramLoader.Machine.IIE_ENHANCED, String.format(
				"%d reached 65C02-only instructions from entry $%04X (first: opcode $%02X at $%04X)",
				scan.hits(), entry, scan.firstOpcode(), scan.firstAddress()));
		}
		return new Result(AppleProgramLoader.Machine.IIE, scan.hits() == 0
				? "no evidence of a newer machine"
				: "only one 65C02-only instruction reached (below the " + MIN_CMOS_HITS + " needed)");
	}

	static boolean is800k(long length) {
		return length == DISK_800K || length == DISK_800K_2MG;
	}

	/** True for the ProDOS types of IIgs OMF load files, S16 and EXE. */
	static boolean isOmfLoadType(int proDosType) {
		return proDosType == TYPE_S16 || proDosType == TYPE_EXE;
	}

	/**
	 * 65816 evidence: a ProDOS S16 ($B3) or EXE ($B5) file type, or {@code XCE} / {@code REP} /
	 * {@code SEP} reached by the entry scan (see the class comment for the exact rule).
	 *
	 * @return the reason, or null when there is no evidence
	 */
	static String has65816Evidence(int proDosType, Scan scan) {
		if (isOmfLoadType(proDosType)) {
			return String.format("ProDOS file type $%02X (%s), an OMF load file", proDosType,
				proDosType == TYPE_S16 ? "S16" : "EXE");
		}
		if (scan.nativeAddress() >= 0) {
			return String.format("65816 opcode $%02X reached at $%04X from the entry point",
				scan.nativeOpcode(), scan.nativeAddress());
		}
		return null;
	}

	/**
	 * Walks the FSRL parent chain (file, its filesystem's container file, that file's container,
	 * ...) and returns the first container length that is 800K, else -1.
	 *
	 * @param lengthOf a container FSRL's length, negative when it cannot be read
	 */
	static long find800kContainer(FSRL fsrl, ToLongFunction<FSRL> lengthOf) {
		FSRL current = fsrl;
		for (int depth = 0; current != null && depth < MAX_CONTAINER_DEPTH; depth++) {
			FSRLRoot fs = current.getFS();
			if (fs == null || !fs.hasContainer()) {
				return -1;
			}
			FSRL container = fs.getContainer();
			if (is800k(lengthOf.applyAsLong(container))) {
				return DISK_800K;
			}
			current = container;
		}
		return -1;
	}

	/**
	 * The 800K rule for a loader provider: {@link #DISK_800K} when the file sits (at any depth up
	 * to {@value #MAX_CONTAINER_DEPTH}) in an 800K container, else -1. The container's length is
	 * read through {@link FileSystemService}, which serves a mounted container from its file
	 * cache; any failure counts as unknown, so the rule is skipped, never guessed.
	 */
	static long containerLength(ByteProvider provider) {
		FSRL fsrl = provider == null ? null : provider.getFSRL();
		if (fsrl == null) {
			return -1;
		}
		try {
			return find800kContainer(fsrl, container -> {
				try (ByteProvider p = FileSystemService.getInstance().getByteProvider(container,
					false, TaskMonitor.DUMMY)) {
					return p.length();
				}
				catch (Exception e) {
					return -1;
				}
			});
		}
		catch (RuntimeException e) {
			return -1;
		}
	}

	/** Flow-scans {@code data} (placed at {@code loadAddress}) from {@code entry}. */
	static Scan scan(byte[] data, int loadAddress, int entry) {
		if (data == null || data.length == 0) {
			return Scan.NONE;
		}
		BitSet seen = new BitSet(0x10000);
		BitSet hitAt = new BitSet(0x10000);
		Deque<Integer> work = new ArrayDeque<>();
		work.push(entry);
		int instructions = 0;
		int firstAddress = -1;
		int firstOpcode = -1;
		int nativeAddress = -1;
		int nativeOpcode = -1;
		while (!work.isEmpty() && instructions < MAX_INSTRUCTIONS) {
			int pc = work.pop();
			while (instructions < MAX_INSTRUCTIONS) {
				int off = pc - loadAddress;
				if (off < 0 || off >= data.length || seen.get(pc)) {
					break;
				}
				int op = data[off] & 0xFF;
				int len = length(op);
				if (len == 0 && nativeAddress < 0 && isNative65816(data, off, op, seen, pc)) {
					nativeAddress = pc;
					nativeOpcode = op;
				}
				if (len == 0 || off + len > data.length) {
					break;
				}
				seen.set(pc);
				instructions++;
				if (isCmosOnly(op) && !hitAt.get(pc)) {
					hitAt.set(pc);
					if (firstAddress < 0) {
						firstAddress = pc;
						firstOpcode = op;
					}
				}
				int operand = len == 3 ? (data[off + 1] & 0xFF) | ((data[off + 2] & 0xFF) << 8) : 0;
				int rel = len == 2 ? pc + 2 + data[off + 1] : 0;
				if (op == 0x00 || op == 0x40 || op == 0x60 || op == 0x6C || op == 0x7C) {
					break;
				}
				if (op == 0x4C) {
					pc = operand;
					continue;
				}
				if (op == 0x80) {
					pc = rel;
					continue;
				}
				if (op == 0x20) {
					if (operand == MLI) {
						work.push(pc + 6);
						break;
					}
					// Fall through past a call only when its callee is known to return to the next
					// byte: inside the image (its body is scanned too) or the Monitor ROM. A call to
					// unknown code may take inline arguments (Ultima V STARTUP: JSR $D006 then the
					// ASCII filename "FLIPPER", whose 'R' is $52, EOR (zp)), which would decode as
					// 65C02 evidence. A missed path only falls back to the IIe default.
					int calleeOff = operand - loadAddress;
					if ((calleeOff >= 0 && calleeOff < data.length) || operand >= MONITOR_ROM) {
						work.push(pc + 3);
					}
					pc = operand;
					continue;
				}
				if ((op & 0x1F) == 0x10) {
					work.push(rel);
				}
				pc += len;
			}
		}
		return new Scan(hitAt.cardinality(), firstAddress, firstOpcode, instructions, nativeAddress,
			nativeOpcode);
	}

	/**
	 * True for the two 65816 patterns that count as evidence at an opcode the 8-bit CPUs do not
	 * define: XCE right after a reached CLC or SEC, or REP/SEP with operand $10, $20 or $30.
	 */
	private static boolean isNative65816(byte[] data, int off, int op, BitSet seen, int pc) {
		if (op == 0xFB) {
			return off > 0 && seen.get(pc - 1) && ((data[off - 1] & 0xFF) == 0x18 ||
				(data[off - 1] & 0xFF) == 0x38);
		}
		if ((op == 0xC2 || op == 0xE2) && off + 1 < data.length) {
			int operand = data[off + 1] & 0xFF;
			return operand == 0x10 || operand == 0x20 || operand == 0x30;
		}
		return false;
	}

	/** Operand-inclusive length of a defined NMOS or 65C02 opcode, 0 for anything else. */
	static int length(int op) {
		int cc = op & 3;
		int bbb = (op >> 2) & 7;
		int aaa = op >> 5;
		switch (cc) {
			case 1:
				if (op == 0x89) {
					return 2; // BIT #
				}
				return switch (bbb) {
					case 0, 1, 2, 4, 5 -> 2;
					default -> 3;
				};
			case 2:
				switch (bbb) {
					case 0:
						return op == 0xA2 ? 2 : 0;
					case 2, 6:
						return 1; // accumulator, implied, PHX/PHY/PLX/PLY, INC A, DEC A
					case 4: // the 65C02 (zp) modes
					case 1, 5:
						return 2;
					default:
						return 3;
				}
			case 0:
				switch (bbb) {
					case 0:
						if (op == 0x00 || op == 0x40 || op == 0x60) {
							return 1;
						}
						if (op == 0x20) {
							return 3;
						}
						return aaa == 4 && op != 0x80 ? 0 : 2;
					case 1:
						return op == 0x44 ? 0 : 2;
					case 2, 6:
						return 1;
					case 3:
						return 3;
					case 4:
						return 2;
					case 5:
						return op == 0x54 || op == 0xD4 || op == 0xF4 ? 0 : 2;
					default:
						return op == 0x5C || op == 0xDC || op == 0xFC ? 0 : 3;
				}
			default:
				return 0;
		}
	}

	/** True for an opcode that exists only on the 65C02 (never a valid NMOS 6502 instruction). */
	static boolean isCmosOnly(int op) {
		int cc = op & 3;
		int bbb = (op >> 2) & 7;
		switch (op) {
			case 0x89, 0x80, 0x04, 0x0C, 0x14, 0x1C, 0x34, 0x3C, 0x64, 0x74, 0x7C, 0x9C, 0x9E:
				return true;
			default:
				break;
		}
		if (cc == 2 && bbb == 4) {
			return true; // (zp) addressing
		}
		return cc == 2 && bbb == 6 && op != 0x9A && op != 0xBA; // INC A DEC A PHX PHY PLX PLY
	}
}
