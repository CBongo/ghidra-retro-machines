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

import java.io.IOException;

import com.google.gson.JsonObject;

import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressRange;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataUtilities;
import ghidra.program.model.data.DataUtilities.ClearDataMode;
import ghidra.program.model.data.PascalString255DataType;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

import retromachines.data.AppleStringDataType;
import retromachines.data.TerminatedAppleStringDataType;

import retromachines.support.AnalyzerLog;
import retromachines.descriptor.DescriptorHints;
import retromachines.descriptor.DescriptorResources;
import retromachines.text.PetsciiStringAnalyzer;
/**
 * Descriptor-gated Apple II text finder (bead {@code grm-1.10.12}), the parallel of
 * {@link PetsciiStringAnalyzer}. Apple II text normally has bit 7 set ("A" is {@code $C1}), so
 * Ghidra's own ASCII string search finds none of it.
 * <p>
 * <b>Gating:</b> runs only when the importing loader recorded a compiled descriptor whose
 * {@code system.text} declares {@code encoding: apple2} with a {@code string_search} subtree
 * (its presence is the opt-in; {@code min_length}, default 4, is the shortest run). Three string
 * forms are typed, all with the {@code x-apple2-ascii} charset, which shows the low seven bits:
 * <ul>
 * <li>a run of high-bit printable characters ({@code $A0-$FE}, plus {@code $8D}, the carriage
 * return) ending in {@code $00}: {@link TerminatedAppleStringDataType};</li>
 * <li>DCI (Merlin's "last character inverted"): high-bit characters whose last character has
 * bit 7 clear: {@link AppleStringDataType} over the run and that last character;</li>
 * <li>a bare high-bit run: {@link AppleStringDataType} over the run;</li>
 * <li>a length-prefixed ProDOS pathname (a count of 2-64, then exactly that many characters from
 * the ProDOS name alphabet, beginning with {@code /} or a letter, bit 7 clear as ProDOS keeps
 * them in memory): Ghidra's {@link PascalString255DataType}.</li>
 * </ul>
 * Plain bit-7-clear ASCII text is left to Ghidra's own string analyzer.
 * <p>
 * <b>False positives:</b> high-bit text overlaps 6502 opcodes far more than plain ASCII does
 * ($A9 LDA #, $AD LDA abs, $B1 LDA (zp),Y and so on), so this runs at low priority and only ever
 * types a fully undefined range: it never touches an instruction, existing data or a reference's
 * target already typed. Mapped (mirror) blocks are skipped so a string is typed once.
 */
public class AppleStringAnalyzer extends AbstractAnalyzer {

	private static final String NAME = "Apple II Strings";
	private static final String DESCRIPTION =
		"Finds descriptor-declared Apple II high-bit text (zero-terminated, last-character-" +
			"inverted DCI) and length-prefixed ProDOS pathnames and types them (bead grm-1.10.12).";
	private static final int DEFAULT_MIN_LENGTH = 4;
	private static final int MAX_PATHNAME = 64;

	/** Creates the descriptor-gated Apple II string analyzer. */
	public AppleStringAnalyzer() {
		super(NAME, DESCRIPTION, AnalyzerType.BYTE_ANALYZER);
		// Speculative: after code discovery has claimed every real instruction.
		// Ahead of Ghidra's own ASCII string analyzer (DATA_TYPE_PROPOGATION + 5), which would swallow a
		// length-prefixed pathname's count byte into a plain string.
		setPriority(AnalysisPriority.DATA_TYPE_PROPOGATION.after());
		setDefaultEnablement(true);
		setSupportsOneTimeAnalysis();
	}

	@Override
	public boolean canAnalyze(Program program) {
		try {
			return minLength(program) > 0;
		}
		catch (IOException | RuntimeException e) {
			return false;
		}
	}

	/** True when the descriptor declares Apple II text (the gate other Apple analyzers share). */
	public static boolean isAppleTextProgram(Program program) {
		try {
			return minLength(program) > 0;
		}
		catch (IOException | RuntimeException e) {
			return false;
		}
	}

	/** The descriptor's minimum run length, or 0 when the program is not opted in. */
	private static int minLength(Program program) throws IOException {
		String mapPath = program.getOptions(Program.PROGRAM_INFO).getString(
			DescriptorHints.MAP_PATH_PROPERTY, "");
		if (mapPath == null || mapPath.isBlank()) {
			return 0;
		}
		JsonObject map = DescriptorResources.loadMap(mapPath);
		JsonObject system = map.getAsJsonObject("system");
		JsonObject text = system == null ? null : system.getAsJsonObject("text");
		if (text == null || !text.has("string_search") ||
			!text.has("encoding") || !"apple2".equals(text.get("encoding").getAsString())) {
			return 0;
		}
		JsonObject search = text.getAsJsonObject("string_search");
		return search.has("min_length") ? Math.max(1, search.get("min_length").getAsInt())
				: DEFAULT_MIN_LENGTH;
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor,
			MessageLog log) throws CancelledException {
		int min;
		try {
			min = minLength(program);
		}
		catch (IOException | RuntimeException e) {
			AnalyzerLog.warn(this, log, "Failed to read Apple II text descriptor policy: " +
				e.getMessage());
			return false;
		}
		if (min <= 0) {
			return true;
		}
		AddressSet search = new AddressSet();
		for (MemoryBlock block : program.getMemory().getBlocks()) {
			if (block.isInitialized() && !block.isMapped() && !block.isOverlay()) {
				search.add(block.getStart(), block.getEnd());
			}
		}
		AddressSet todo = search.intersect(set);
		int applied = 0;
		for (AddressRange range : todo.getAddressRanges()) {
			Address a = range.getMinAddress();
			Address last = range.getMaxAddress();
			while (a != null && a.compareTo(last) <= 0) {
				monitor.checkCancelled();
				int consumed = tryAt(program, a, last, min, log);
				if (consumed > 0) {
					applied++;
					a = advance(a, consumed, last);
				}
				else {
					a = advance(a, 1, last);
				}
			}
		}
		AnalyzerLog.info(this, NAME + " running: applied " + applied + " Apple II string(s)");
		return true;
	}

	/** {@code a + n}, or null when that passes {@code last}. */
	private static Address advance(Address a, int n, Address last) {
		try {
			Address next = a.addNoWrap(n);
			return next.compareTo(last) <= 0 ? next : null;
		}
		catch (ghidra.program.model.address.AddressOverflowException e) {
			return null;
		}
	}

	/** High-bit printable: $A0-$FE, or $8D (the Apple carriage return). */
	private static boolean isHigh(int b) {
		return (b >= 0xA0 && b <= 0xFE) || b == 0x8D;
	}

	private static boolean isPathChar(int b) {
		return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') ||
			b == '.' || b == '/';
	}

	/** Types a string starting at {@code start} if one is there; returns the bytes consumed,
	 *  or 0. */
	private int tryAt(Program program, Address start, Address last, int min, MessageLog log) {
		try {
			int first = program.getMemory().getByte(start) & 0xFF;
			if (isHigh(first)) {
				return tryHighBit(program, start, last, min, log);
			}
			if (first >= 2 && first <= MAX_PATHNAME) {
				return tryPathname(program, start, last, first, log);
			}
		}
		catch (MemoryAccessException | ghidra.program.model.address.AddressOverflowException e) {
			// Unreadable: nothing here.
		}
		return 0;
	}

	private int tryHighBit(Program program, Address start, Address last, int min,
			MessageLog log) throws MemoryAccessException,
			ghidra.program.model.address.AddressOverflowException {
		int len = 0;
		Address a = start;
		while (a.compareTo(last) <= 0 && isHigh(program.getMemory().getByte(a) & 0xFF)) {
			len++;
			a = a.addNoWrap(1);
			if (a.compareTo(last) > 0) {
				break;
			}
		}
		if (len < min) {
			return 0;
		}
		// The run is leftmost-greedy but must not begin inside a larger defined unit.
		Address end = start.addNoWrap(len - 1);
		DataType type = AppleStringDataType.dataType;
		int total = len;
		if (a.compareTo(last) <= 0) {
			int next = program.getMemory().getByte(a) & 0xFF;
			if (next == 0) {
				type = TerminatedAppleStringDataType.dataType;
				total = len + 1;
				end = a;
			}
			else if (next >= 0x20 && next <= 0x7E) {
				// DCI: the last character has bit 7 clear.
				total = len + 1;
				end = a;
			}
		}
		if (!DataUtilities.isUndefinedRange(program, start, end)) {
			return 0;
		}
		return create(program, start, type, total, log) ? total : 0;
	}

	private int tryPathname(Program program, Address start, Address last, int count,
			MessageLog log) throws MemoryAccessException,
			ghidra.program.model.address.AddressOverflowException {
		Address endAddr = start.addNoWrap(count);
		if (endAddr.compareTo(last) > 0) {
			return 0;
		}
		for (int i = 1; i <= count; i++) {
			int b = program.getMemory().getByte(start.addNoWrap(i)) & 0xFF;
			if (!isPathChar(b) || (i == 1 && b != '/' && !Character.isLetter(b))) {
				return 0;
			}
		}
		if (count < 4 || !DataUtilities.isUndefinedRange(program, start, endAddr)) {
			return 0;
		}
		return create(program, start, PascalString255DataType.dataType, count + 1, log)
				? count + 1 : 0;
	}

	private boolean create(Program program, Address start, DataType type, int length,
			MessageLog log) {
		try {
			DataUtilities.createData(program, start, type, length,
				ClearDataMode.CLEAR_ALL_UNDEFINED_CONFLICT_DATA);
			return true;
		}
		catch (Exception e) {
			AnalyzerLog.warn(this, log,
				"Failed to type Apple II string at 0x" + start + ": " + e.getMessage());
			return false;
		}
	}
}
