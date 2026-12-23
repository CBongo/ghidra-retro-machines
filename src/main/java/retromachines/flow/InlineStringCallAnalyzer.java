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
package retromachines.flow;

import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Set;

import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.TerminatedStringDataType;
import ghidra.program.model.lang.ProgramProcessorContext;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.mem.MemoryBufferImpl;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

import retromachines.data.TerminatedAppleStringDataType;
import retromachines.data.TerminatedPetsciiShiftedStringDataType;
import retromachines.data.TerminatedPetsciiStringDataType;

import retromachines.support.AnalyzerGates;
import retromachines.support.AnalyzerLog;
import retromachines.apple2.AppleStringAnalyzer;
import retromachines.text.PetsciiStringAnalyzer;
/**
 * Print/load routines that take an inline zero-terminated string after the {@code JSR}
 * ({@code JSR print / "OPEN-" / $00 / next code}): the routine pops its return address, reads the
 * text, and returns past the terminator (bead {@code grm-1.10.34}; Ultima IV {@code JSR $0821},
 * Ultima V {@code JSR $D006}). Disassembly falls through into the text and dies on the first
 * illegal opcode, or decodes the text as junk. The callee is usually not in the image (a
 * separately loaded file, or language-card RAM), so {@link PopReturnHelper} cannot measure it: the
 * idiom is recognized from the CALL SITES.
 *
 * <p><b>Recognition rule.</b> A {@code JSR T} is a site of the idiom when
 * <ol>
 * <li>{@code T} is not in initialized program memory (its body is unreadable; a readable callee is
 * {@link PopReturnHelperAnalyzer}'s, so nothing already measured is touched);</li>
 * <li>the bytes after the JSR are a run of at least {@value #MIN_CHARS} characters, all high-bit
 * printable ({@code $A0-$FE} or {@code $8D}, Apple text; after the first, a control byte
 * {@code $01-$1F} may also appear, the game's own text codes: Ultima IV's sleep message is
 * {@code $8D $1E "ZZZZ" $8D}, grm-1.10.35) or all plain printable ASCII
 * ({@code $20-$7E}), ended by {@code $00}; and</li>
 * <li>the byte after the terminator is in initialized memory and decodes as a valid instruction
 * (an NMOS illegal opcode is not valid).</li>
 * </ol>
 * <b>Agreement across sites.</b> T is only treated as such a routine when EVERY call site to T
 * with a normal fall-through (any JSR, anywhere in the program, found through the references to T)
 * satisfies the rule. One site that is followed by something else (real code, an unterminated run)
 * rejects T entirely, so a Monitor-style routine that returns to JSR+3 is never mistaken for it. One
 * conforming site is enough: the rule is already tight (terminated text plus a decodable resume),
 * and Ultima IV has a single site until the first resume reveals more.
 *
 * <p><b>Fixed point.</b> Resuming decodes new code, which contains more {@code JSR T}; the analyzer
 * is an instruction analyzer, so it runs again on that new code and re-evaluates T over all of its
 * sites. A site found conforming later cannot be known earlier: a bad site discovered after others
 * were already resumed leaves those resumed (rare; they were valid by the rule).
 *
 * <p><b>Fix-up.</b> {@link PopReturnHelperAnalyzer.Resume} (shared, not duplicated): override the
 * fall-through to past the terminator, clear the false decode, lay the text as data, disassemble the
 * resume address. The text is typed {@link TerminatedAppleStringDataType} for high-bit text (the
 * type {@link AppleStringAnalyzer} uses, charset {@code x-apple2-ascii}) and Ghidra's stock
 * {@link TerminatedStringDataType} for plain ASCII (what Ghidra's own string finder would create
 * for those bytes, and the correct reading of bit-7-clear text).
 *
 * <p><b>Text profile (grm-lpjq).</b> What counts as a character comes from the machine
 * descriptor's {@code system.text.encoding}, as a {@link Profile}:
 * <ul>
 * <li>{@code apple2} ({@link AppleStringAnalyzer#isAppleTextProgram}): the rule above.</li>
 * <li>{@code petscii} ({@link PetsciiStringAnalyzer#petsciiText}; C64, C128, PET): printable
 * PETSCII for the descriptor's variant ({@link PetsciiStringAnalyzer#isPrintable}) plus the
 * standard screen-editor control codes (colours, RVS on/off, CR, CLR/HOME, cursor moves), which
 * MAY lead the run: a print string usually starts by clearing the screen or picking a colour. At
 * least one character must be printable, so a run of control codes alone (which reads as well as
 * {@code STA abs,Y} / {@code STA abs,X} opcode bytes) is not text. Typed with the variant's
 * terminated PETSCII type.</li>
 * </ul>
 * NES and other programs whose descriptor declares no such text are not analyzed. Same priority
 * as {@link PopReturnHelperAnalyzer}: before stock no-return analysis can read the derailed decode
 * as evidence.
 *
 * <p>Follow-up (grm-lpjq part 2, waits on an owner-supplied C64 example): when T IS in memory,
 * accept it when its body has the inline-print signature (pops its return address into a ZP
 * pointer) and {@link PopReturnHelperAnalyzer} has not already handled its sites.
 *
 * @see <a href="urn:bead:grm-1.10.34">grm-1.10.34</a>
 * @see <a href="urn:bead:grm-lpjq">grm-lpjq</a>
 */
public class InlineStringCallAnalyzer extends AbstractAnalyzer {

	private static final String NAME = "Retro Inline-String Calls";
	private static final String DESCRIPTION =
		"Resumes disassembly after a JSR to an unreadable routine whenever every call to it is " +
			"followed by zero-terminated text (print-inline-string idiom; Apple II or PETSCII " +
			"text per the machine descriptor) and types the text (grm-1.10.34, grm-lpjq).";

	/** Shortest accepted text, in characters, excluding the terminator. */
	static final int MIN_CHARS = 2;
	/** Longest accepted text; longer is not a message. */
	private static final int MAX_CHARS = 255;

	public InlineStringCallAnalyzer() {
		super(NAME, DESCRIPTION, AnalyzerType.INSTRUCTION_ANALYZER);
		setPriority(AnalysisPriority.DISASSEMBLY.after());
		setDefaultEnablement(true);
		setSupportsOneTimeAnalysis();
	}

	@Override
	public boolean canAnalyze(Program program) {
		return AnalyzerGates.is6502OrSpc700(program) && Profile.of(program) != null;
	}

	/**
	 * How call-site text is recognized and typed. {@code petsciiType} is null for Apple text;
	 * otherwise the run is PETSCII of the given variant.
	 */
	record Profile(DataType petsciiType, boolean shifted) {
		/** Apple II text: high-bit (with inner control codes) or plain ASCII. */
		static final Profile APPLE = new Profile(null, false);

		/** A PETSCII profile for the variant. */
		static Profile petscii(boolean shifted) {
			return new Profile(shifted ? TerminatedPetsciiShiftedStringDataType.dataType
					: TerminatedPetsciiStringDataType.dataType, shifted);
		}

		/** The program's profile from its descriptor's text encoding, or null (not analyzed). */
		static Profile of(Program program) {
			if (AppleStringAnalyzer.isAppleTextProgram(program)) {
				return APPLE;
			}
			PetsciiStringAnalyzer.PetsciiText petscii = PetsciiStringAnalyzer.petsciiText(program);
			return petscii == null ? null
					: new Profile(petscii.terminatedType(), petscii.shifted());
		}
	}

	/** A conforming call site: its text length, terminator included, and the type to lay. */
	record Text(int length, DataType type) {
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
			throws CancelledException {
		Profile profile = Profile.of(program);
		if (profile == null) {
			return true;
		}
		int resumed = analyze(program, set, profile, monitor);
		if (resumed > 0) {
			AnalyzerLog.info(this, "resumed " + resumed + " JSR site(s) past inline text");
		}
		return true;
	}

	/** The testable seam: fix every conforming target called from {@code set}. */
	int analyze(Program program, AddressSetView set, Profile profile, TaskMonitor monitor)
			throws CancelledException {
		Set<Address> targets = new LinkedHashSet<>();
		for (Instruction instr : program.getListing().getInstructions(set, true)) {
			monitor.checkCancelled();
			if (!MosOperands.isJsr(instr)) {
				continue;
			}
			Address[] flows = instr.getFlows();
			if (flows.length == 1 && !readable(program, flows[0])) {
				targets.add(flows[0]);
			}
		}
		PopReturnHelperAnalyzer.Resume resume = new PopReturnHelperAnalyzer.Resume();
		Set<Function> callers = new LinkedHashSet<>();
		for (Address target : targets) {
			monitor.checkCancelled();
			Map<Instruction, Text> sites = conformingSites(program, target, profile);
			if (sites == null) {
				continue;
			}
			for (Map.Entry<Instruction, Text> e : sites.entrySet()) {
				Text text = e.getValue();
				resume.planString(program, e.getKey(), text.length(), text.type());
				Function caller =
					program.getFunctionManager().getFunctionContaining(e.getKey().getAddress());
				if (caller != null) {
					callers.add(caller);
				}
			}
		}
		int resumed = resume.apply(program, monitor);
		PopReturnHelperAnalyzer.fixBodies(program, callers, monitor);
		return resumed;
	}

	/**
	 * Every call site to {@code target} with its text, or null when any site with a normal
	 * fall-through is not followed by conforming text (or there is none).
	 */
	private static Map<Instruction, Text> conformingSites(Program program, Address target,
			Profile profile) {
		Map<Instruction, Text> sites = new LinkedHashMap<>();
		for (Instruction call : PopReturnHelperAnalyzer.callsTo(program, target)) {
			if (!MosOperands.isJsr(call)) {
				return null; // a JMP-style or other call: not a plain JSR routine
			}
			Address after = call.getMaxAddress().next();
			if (after == null) {
				return null;
			}
			Address ft = call.getFallThrough();
			if (ft != null && !ft.equals(after)) {
				continue; // already redirected (by us earlier, or by another analyzer)
			}
			Text text = textAt(program, after, profile);
			if (text == null) {
				return null;
			}
			sites.put(call, text);
		}
		return sites.isEmpty() ? null : sites;
	}

	private static boolean readable(Program program, Address a) {
		MemoryBlock block = program.getMemory().getBlock(a);
		return block != null && block.isInitialized();
	}

	/** The conforming text at {@code start} under {@code profile}, or null. */
	static Text textAt(Program program, Address start, Profile profile) {
		try {
			int first = program.getMemory().getByte(start) & 0xFF;
			boolean petscii = profile.petsciiType() != null;
			boolean high = !petscii && isHigh(first);
			if (!petscii && !high && !isPlain(first)) {
				return null;
			}
			int n = 0;
			int printable = 0;
			Address a = start;
			while (true) {
				int b = program.getMemory().getByte(a) & 0xFF;
				if (b == 0) {
					break;
				}
				if (petscii) {
					if (PetsciiStringAnalyzer.isPrintable(b, profile.shifted())) {
						printable++;
					}
					else if (!isPetsciiControl(b)) {
						return null;
					}
				}
				else if (high ? !isHigh(b) && !(n > 0 && isControl(b)) : !isPlain(b)) {
					return null;
				}
				n++;
				if (n > MAX_CHARS) {
					return null;
				}
				a = a.addNoWrap(1);
			}
			if (n < MIN_CHARS || (petscii && printable == 0)) {
				return null;
			}
			Address resume = a.addNoWrap(1);
			if (!readable(program, resume) || !decodes(program, resume)) {
				return null;
			}
			DataType type = petscii ? profile.petsciiType()
					: high ? TerminatedAppleStringDataType.dataType
							: TerminatedStringDataType.dataType;
			return new Text(n + 1, type);
		}
		catch (MemoryAccessException | ghidra.program.model.address.AddressOverflowException e) {
			return null;
		}
	}

	/** High-bit printable: $A0-$FE, or $8D (the Apple carriage return). */
	private static boolean isHigh(int b) {
		return (b >= 0xA0 && b <= 0xFE) || b == 0x8D;
	}

	/** A control byte inside high-bit text: a game's own text code (Ultima IV's $1E). */
	private static boolean isControl(int b) {
		return b >= 0x01 && b <= 0x1F;
	}

	/**
	 * A standard PETSCII screen-editor control code: the 16 colours ($05 $1C $1E $1F $81 $90 $95-$9C
	 * $9E $9F), RVS on/off ($12 $92), CR and shifted CR ($0D $8D), CLR and HOME ($93 $13), and the
	 * four cursor moves ($11 $91 $1D $9D).
	 */
	static boolean isPetsciiControl(int b) {
		return switch (b) {
			case 0x05, 0x1C, 0x1E, 0x1F, 0x81, 0x90, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9A, 0x9B,
					0x9C, 0x9E, 0x9F -> true; // colours
			case 0x12, 0x92 -> true; // RVS on / off
			case 0x0D, 0x8D -> true; // CR / shifted CR
			case 0x93, 0x13 -> true; // CLR / HOME
			case 0x11, 0x91, 0x1D, 0x9D -> true; // cursor down / up / right / left
			default -> false;
		};
	}

	private static boolean isPlain(int b) {
		return b >= 0x20 && b <= 0x7E;
	}

	private static boolean decodes(Program program, Address at) {
		try {
			program.getLanguage().parse(new MemoryBufferImpl(program.getMemory(), at),
				new ProgramProcessorContext(program.getProgramContext(), at), false);
			return true;
		}
		catch (Exception e) {
			return false; // unknown opcode, or too few bytes
		}
	}
}
