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
package retromachines.basic;

import java.io.IOException;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.WeakHashMap;
import java.util.function.IntFunction;

import com.google.gson.JsonObject;

import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.data.DataUtilities;
import ghidra.program.model.data.DataUtilities.ClearDataMode;
import ghidra.program.model.data.FileDataTypeManager;
import ghidra.program.model.data.ByteDataType;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeConflictHandler;
import ghidra.program.model.data.Pointer16DataType;
import ghidra.program.model.data.WordDataType;
import ghidra.docking.settings.FormatSettingsDefinition;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.BookmarkType;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import retromachines.apple2.AppleProgramLoader;
import retromachines.basic.BasicLineRenderer.LineRender;
import retromachines.basic.BasicLineRenderer.Segment;
import retromachines.basic.BasicLineRenderer.SegmentKind;

import retromachines.descriptor.AbstractDescriptorProgramLoader;
import retromachines.support.AnalyzerCommentRecord;
import retromachines.support.AnalyzerLog;
import retromachines.support.AnnotationGuard;
import retromachines.descriptor.DescriptorHints;
import retromachines.descriptor.DescriptorResources;
/**
 * Recognizes a program in a descriptor-declared Microsoft BASIC dialect, walks the
 * line-link chain ({@link MsBasicWalker}), types the link/line-number words, writes a
 * petcat-compatible detokenized comment per line, and fixes the loader's
 * function-at-load-address wart for these programs by locating the real machine-language
 * entry point from a {@code SYS <decimal>} line and marking a function there instead
 * (bead grm-odt.1).
 * <p>
 * <b>Layers (grm-1.10.30):</b> {@link MsBasicWalker} owns the line format common to the
 * Microsoft 6502 BASICs, {@link BasicDialect} what a descriptor says varies between them, and
 * {@link BasicLineRenderer} the detokenizing. This class reports their results into the
 * program, for every dialect. Stock Atari BASIC is not a Microsoft BASIC (length-prefixed lines, no link, its own
 * statement and variable tables), so it would need its own walker and renderer.
 * <p>
 * <b>Token source of truth:</b> this class transcribes no token table. It reads the
 * descriptor-selected primary and optional prefix-page enums directly out of that machine's
 * bundled GDT archive (see {@link BasicDescriptorTokenLookup}) -- the same archive the
 * descriptor loader uses for IO-chip register structs. The enums are read from the archive's
 * own data type manager, not resolved into the
 * program's, because it is only ever queried for member names here (token bytes are
 * rendered into a listing comment, never typed onto the byte itself -- see the
 * class-level data-typing note below).
 * <p>
 * <b>Text rendering:</b> every non-token byte (including everything inside a
 * quoted string, or raw comment/DATA text) goes through the dialect's
 * {@link BasicTextEncoding}, for CBM the machine's power-up PETSCII variant. Dynamic charset
 * changes remain out of scope.
 * <p>
 * <b>Data typing (grm-td4):</b> every byte of the program, including the terminating $0000
 * link, is typed so the region reads as analyzed. Line links are {@code Pointer16} (so each
 * links to the next line), line numbers are unsigned words with decimal display, text runs
 * (string literals, REM/DATA text, other non-token bytes) are string data in the
 * dialect's encoding, and a text run that ends the line absorbs the {@code $00} terminator
 * as a terminated string (otherwise the terminator is a byte). <b>Tokens are typed as one-byte
 * enum data</b> (the descriptor's BASIC_V*_TOKEN enum, resolved into the program) -- the
 * listing then shows {@code PRINT}, {@code SYS} etc. as the data value, which reads well; a
 * {@code $CE}/{@code $FE} prefix byte stays a plain byte followed by the page-enum selector
 * byte, and an unnamed prefix pair stays two plain bytes. The PRE comment keeps the
 * whole-line petcat rendering. All typing is create-only-over-undefined, so user data and
 * earlier typing are never replaced, and comments are append-only via {@link AnnotationGuard}.
 */
public class MsBasicAnalyzer extends AbstractAnalyzer {

	private static final String NAME = "Microsoft BASIC Detokenizer";
	private static final String DESCRIPTION =
		"Walks a tokenized Microsoft BASIC program (CBM BASIC and the other dialects a machine " +
			"descriptor declares), types every line, writes petcat-style detokenized comments, " +
			"and marks the machine-code entry point from a SYS or CALL line instead of the " +
			"load address, which holds BASIC rather than code.";

	private static final String CATEGORY = "MsBasicAnalyzer";

	/**
	 * Fingerprint of the last <em>completed</em> {@link #added} run per program (grm-52z,
	 * mirrors {@code BoardBankAnalyzer.LAST_COMPLETED}/{@code RunStamp} from grm-5tl.13.3).
	 * {@code added()} is a BYTE_ANALYZER callback that re-fires per DECRYPTED_ overlay
	 * block the emulation-recovery analyzer produces; every round otherwise re-walks the
	 * line chain, re-opens the GDT, reloads the PETSCII map, and re-types/re-comments every
	 * line, all of which are no-ops once this analyzer's actual inputs -- the descriptor
	 * path, the PRG's placement (load address/length), and the persisted slice list (the
	 * PRG image bytes themselves are immutable after load) -- have not changed since the
	 * last completed run. Session-local only (never persisted): this cache's only job is
	 * skipping <em>provably</em> redundant re-runs within one session, so a fresh session
	 * is entitled to (and does) run the analysis again. Keyed weakly by {@link Program}
	 * identity so closed programs drop out; synchronized because distinct programs may be
	 * analyzed on distinct threads.
	 */
	private static final Map<Program, RunStamp> LAST_COMPLETED =
		Collections.synchronizedMap(new WeakHashMap<>());

	/** What {@link #LAST_COMPLETED} remembers. {@code wrapped} is carried for documentation
	 * parity with the analyzer's real input set even though only {@code false} ever reaches
	 * the comparison site (a wrapped PRG returns before this stamp is built).
	 * <p>
	 * Fingerprint of the inputs a completed run consumed, for the redundant-re-run gate.
	 *  Carries the slice list and not the load address / payload length / wrap flag,
	 *  because those are pure functions of the slices (grm-hap item 4): including them
	 *  could not change when two stamps compare equal, only give the same fact three more
	 *  chances to be recorded inconsistently.
	 */
	private record RunStamp(String mapPath,
			List<AbstractDescriptorProgramLoader.LoadedSlice> loadedSlices) {
	}

	/** The descriptor the program was imported with and the dialect it declares. */
	private record BasicConfig(String mapPath, BasicDialect dialect) {

		/** The GDT archive beside the map, which holds the dialect's token enums. */
		String gdtPath() {
			return mapPath.endsWith(".map")
					? mapPath.substring(0, mapPath.length() - 4) + ".gdt" : mapPath + ".gdt";
		}
	}

	/** Creates the Microsoft BASIC detokenizer analyzer. */
	public MsBasicAnalyzer() {
		super(NAME, DESCRIPTION, AnalyzerType.BYTE_ANALYZER);
		// Run early -- right after format analysis, before Ghidra's own block/disassembly
		// analyzers reach the load address -- so the function this analyzer marks at the
		// SYS target (not the load address, which the loader now deliberately leaves
		// unmarked for BASIC-start PRGs) is what downstream disassembly/reference/
		// function analysis sees.
		setPriority(AnalysisPriority.FORMAT_ANALYSIS.after());
		setDefaultEnablement(true);
		setSupportsOneTimeAnalysis();
	}

	/** Returns whether the program's descriptor declares a BASIC dialect. */
	@Override
	public boolean canAnalyze(Program program) {
		try {
			return basicConfig(program) != null;
		}
		catch (IOException | RuntimeException e) {
			return false;
		}
	}

	/** Resolves the BASIC dialect the importing loader's descriptor declares, or null. */
	private static BasicConfig basicConfig(Program program) throws IOException {
		String mapPath = program.getOptions(Program.PROGRAM_INFO).getString(
			DescriptorHints.MAP_PATH_PROPERTY, "");
		if (mapPath == null || mapPath.isBlank()) {
			return null;
		}

		JsonObject map = DescriptorResources.loadMap(mapPath);
		JsonObject formats = map.getAsJsonObject("formats");
		JsonObject prg = formats == null ? null : formats.getAsJsonObject("prg");
		JsonObject basic = prg == null ? null : prg.getAsJsonObject("basic");
		return basic == null ? null : new BasicConfig(mapPath, BasicDialect.parse(basic));
	}

	/**
	 * Detokenizes BASIC lines and marks a machine-language SYS target when present.
	 *
	 * @param program program being analyzed
	 * @param set address range reported as changed by the analysis framework
	 * @param monitor cancellation monitor
	 * @param log analysis message log
	 * @return {@code true} after the analysis pass completes or is cancelled
	 * @throws CancelledException if the analysis is cancelled by the monitor
	 */
	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
			throws CancelledException {
		return analyze(program, monitor, log);
	}

	/**
	 * Performs one analyzer run. Split out from {@link #added} when that method also had to
	 * record persistent completion state for the initial-run logging policy; grm-6jfp
	 * deleted that policy, so this is now a plain body with one caller, kept separate only
	 * because the return value's meaning (this run completed / it reported a failure and is
	 * worth retrying) is easier to state on its own.
	 */
	private boolean analyze(Program program, TaskMonitor monitor, MessageLog log) throws CancelledException {
		BasicConfig config;
		try {
			config = basicConfig(program);
		}
		catch (IOException | RuntimeException e) {
			AnalyzerLog.warn(this, log, "Failed to read the BASIC dialect from the descriptor: " +
				e.getMessage());
			return false;
		}
		if (config == null) {
			return true;
		}
		BasicDialect dialect = config.dialect();
		// A loader that also places machine-code files records what the file is; only a BASIC
		// one is walked (an Apple BIN/SYS file starts with code, never a line chain).
		// (contains() first: getString with a default would register the option as a side effect.)
		var info = program.getOptions(Program.PROGRAM_INFO);
		String fileType = info.contains(AppleProgramLoader.FILE_TYPE_PROPERTY)
				? info.getString(AppleProgramLoader.FILE_TYPE_PROPERTY, null) : null;
		if (fileType != null && !fileType.isBlank() && !fileType.endsWith(" BAS")) {
			return true;
		}

		AddressSpace baseSpace = program.getAddressFactory().getDefaultAddressSpace();
		// One read of the one persisted fact, then derive (grm-hap item 4). This used to be
		// three Options reads, each with a fallback to a parallel "Retro Machines.C64 PRG *"
		// key, followed by a fourth fallback that reconstructed the interval from the "PRG"
		// memory block for Programs imported before grm-dvx -- four ways to answer one
		// question, three of which could disagree with the slice list read just below.
		List<AbstractDescriptorProgramLoader.LoadedSlice> loadedSlices =
			AbstractDescriptorProgramLoader.getLoadedSlices(program);
		AbstractDescriptorProgramLoader.PrgPlacement placement =
			AbstractDescriptorProgramLoader.placementOf(loadedSlices);
		if (placement.wrapped()) {
			return true; // a tokenized BASIC line chain is not a wrapping address interval
		}
		if (!placement.isPlaced()) {
			return true; // zero-payload PRG: no bytes were placed, so there is no line chain
		}
		long loadAddr = placement.loadAddress();
		long prgLength = placement.length();
		long limitAddr = loadAddr + prgLength;
		final long imageLoadAddr = loadAddr;
		final long imageLimitAddr = limitAddr;

		// Redundant-re-run gate (grm-52z): see LAST_COMPLETED for the invariants. Checked
		// before any walk/GDT-open/PETSCII-load work, since those are exactly what a
		// same-inputs repeat round would otherwise redo for nothing.
		RunStamp stamp = new RunStamp(config.mapPath(), loadedSlices);
		if (stamp.equals(LAST_COMPLETED.get(program))) {
			AnalyzerLog.info(this, NAME + ": descriptor/placement/slices unchanged since " +
				"the last completed run; skipping redundant re-analysis");
			return true;
		}

		// One bulk-read pass per LoadedSlice (plus one per gap in legacy/unsliced
		// coverage) instead of a per-byte resolvePrgAddress()+getByte() -- see
		// buildByteCache's javadoc (grm-52z).
		int[] byteCache = buildByteCache(program, baseSpace, loadedSlices, loadAddr, limitAddr);

		MsBasicWalker.ByteSource src = addr -> {
			if (addr < imageLoadAddr || addr >= imageLimitAddr) {
				return -1;
			}
			return byteCache[(int) (addr - imageLoadAddr)];
		};

		// Same structural sniff C64PrgLoader used to decide whether to skip its
		// load-address function mark -- see MsBasicWalker.isBasicStart's javadoc for why
		// this (not "walk() found >= 1 line") is the right gate: plain machine code can
		// spuriously produce a single bogus "line" out of a coincidental $00 byte, and
		// without this same check here this analyzer would type/comment that bogus line
		// (which is exactly what happened before this check was added -- see grm-odt.1).
		if (!MsBasicWalker.isBasicStart(src, loadAddr, limitAddr)) {
			LAST_COMPLETED.put(program, stamp);
			return true;
		}
		MsBasicWalker.WalkResult result = MsBasicWalker.walk(src, loadAddr, limitAddr);
		if (result.lines().isEmpty()) {
			LAST_COMPLETED.put(program, stamp);
			return true; // trivially empty BASIC program; nothing to annotate
		}
		AnalyzerLog.info(this, NAME + " running: " + result.lines().size() +
			" BASIC line(s) at 0x" + Long.toHexString(loadAddr));

		FileDataTypeManager gdtMgr;
		try {
			gdtMgr = DescriptorResources.openGdt(config.gdtPath());
		}
		catch (IOException e) {
			AnalyzerLog.warn(this, log,
				"Failed to open " + config.gdtPath() + ": " + e.getMessage());
			return false;
		}
		IntFunction<String> textRenderer;
		try {
			textRenderer = dialect.encoding().renderer();
		}
		catch (IOException e) {
			AnalyzerLog.warn(this, log, "Failed to load the " + dialect.encoding() +
				" text tables: " + e.getMessage());
			gdtMgr.close();
			return false;
		}

		try {
			BasicDescriptorTokenLookup tokenLookup = BasicDescriptorTokenLookup.fromGdt(gdtMgr,
				dialect.tokenEnum(), dialect.prefixEnums());
			if (tokenLookup == null) {
				AnalyzerLog.warn(this, log,
					dialect.tokenEnum() + " enum not found in " + config.gdtPath() +
						"; token bytes will " +
					"render as raw text escapes only");
			}
			else if (!tokenLookup.missingPrefixEnums().isEmpty()) {
				AnalyzerLog.warn(this, log, "Configured BASIC prefix enum(s) missing from " +
					config.gdtPath() + ": " + String.join(", ", tokenLookup.missingPrefixEnums()) +
					"; affected prefix pairs will render as raw text");
			}

			BasicLineRenderer renderer = new BasicLineRenderer(tokenLookup, textRenderer,
				dialect.entryKeyword(), dialect.signedEntry());
			Map<ghidra.program.model.data.Enum, DataType> enumCache = new HashMap<>();
			boolean entryHandled = false;
			for (MsBasicWalker.BasicLine line : result.lines()) {
				monitor.checkCancelled();

				Address lineAddr = placedAddress(program, baseSpace, loadedSlices, line.lineAddr());
				Address lineNumAddr =
					placedAddress(program, baseSpace, loadedSlices, line.lineAddr() + 2);
				typeField(program, lineAddr, Pointer16DataType.dataType, null, "line link", log);
				typeField(program, lineNumAddr, WordDataType.dataType,
					FormatSettingsDefinition.DECIMAL, "line number", log);

				int textLen = (int) (line.terminatorAddr() - line.textStart());
				byte[] textBytes = new byte[textLen];
				// Same cache the ByteSource lambda uses (grm-52z) -- a missing/unreadable byte
				// reports -1 there exactly as a failed Memory.getByte() did before, so this
				// mirrors the previous per-line skip+log on any unavailable byte.
				boolean textOk = true;
				for (int i = 0; i < textBytes.length; i++) {
					long taddr = line.textStart() + i;
					int cached = (taddr >= imageLoadAddr && taddr < imageLimitAddr)
							? byteCache[(int) (taddr - imageLoadAddr)] : -1;
					if (cached < 0) {
						textOk = false;
						break;
					}
					textBytes[i] = (byte) cached;
				}
				if (!textOk) {
					AnalyzerLog.warn(this, log, "Failed to read line text at 0x" +
						Long.toHexString(line.textStart()));
					continue;
				}

				LineRender rendered = renderer.render(textBytes);
				String listing = line.lineNumber() + " " + rendered.text();
				AnalyzerCommentRecord.append(program, lineAddr, CommentType.PRE, listing, listing);
				typeText(program, baseSpace, loadedSlices, line, rendered, dialect.encoding(),
					enumCache, log);

				noteDosCommand(program, lineAddr, line.lineNumber(), rendered.text());

				boolean outside = dialect.entryInImageOnly() && rendered.entryTarget() != null &&
					(rendered.entryTarget() < imageLoadAddr ||
						rendered.entryTarget() >= imageLimitAddr);
				if (outside && !entryHandled) {
					program.getBookmarkManager().setBookmark(lineAddr, BookmarkType.NOTE,
						CATEGORY, dialect.entryKeyword() + " target 0x" +
							Integer.toHexString(rendered.entryTarget()) + " on line " +
							line.lineNumber() + " is outside the program image; not marking a function");
				}
				else if (!entryHandled &&
					(rendered.entryTarget() != null || rendered.entryNonLiteral())) {
					entryHandled = true;
					if (rendered.entryTarget() != null) {
						markEntry(program, monitor, baseSpace, loadedSlices, dialect.entryKeyword(),
							rendered.entryTarget(), line.lineNumber(), log);
					}
					else {
						program.getBookmarkManager().setBookmark(lineAddr, BookmarkType.NOTE,
							CATEGORY, dialect.entryKeyword() + " argument on line " +
								line.lineNumber() +
								" is not a simple decimal literal; not marking a function");
					}
				}
			}

			// The chain's terminating $0000 link is not a line, so the loop above never
			// typed it; type it too so the region has no undefined tail (grm-td4).
			if (!result.isMalformed()) {
				long endLink = result.lines().get(result.lines().size() - 1).terminatorAddr() + 1;
				if (src.byteAt(endLink) == 0 && src.byteAt(endLink + 1) == 0) {
					typeField(program, placedAddress(program, baseSpace, loadedSlices, endLink),
						Pointer16DataType.dataType, null, "end of program", log);
				}
			}

			if (result.isMalformed()) {
				Address at =
					placedAddress(program, baseSpace, loadedSlices, result.malformedAt());
				String detail = result.expectedNextAddr() == null
						? "line link 0x" + Long.toHexString(result.malformedLink()) +
							" is not readable/parseable as a valid next line"
						: "line link 0x" + Long.toHexString(result.malformedLink()) +
							" does not match the address reached by scanning to this line's " +
							"terminator (0x" + Long.toHexString(result.expectedNextAddr()) + ")";
				program.getBookmarkManager().setBookmark(at, BookmarkType.WARNING, CATEGORY,
					"Malformed BASIC line link at 0x" + Long.toHexString(result.malformedAt()) +
						": " + detail + "; stopped walking the line chain here");
				AnalyzerLog.warn(this, log, "Malformed BASIC line link: " + detail);
			}
		}
		finally {
			gdtMgr.close();
		}

		LAST_COMPLETED.put(program, stamp);
		return true;
	}

	/**
	 * Builds a one-shot byte cache over the CPU-address interval {@code [loadAddr,
	 * limitAddr)}, indexed by {@code addr - loadAddr}: {@code -1} for an address this
	 * program cannot supply a byte for, else the byte value (0-255). Replaces the previous
	 * per-byte {@code resolvePrgAddress()} (linear slice scan + address-space name lookup)
	 * + {@code Memory.getByte()} the walker and line-text loop used to do for every single
	 * byte of the PRG (grm-52z) with one bulk {@link ghidra.program.model.mem.Memory#getBytes}
	 * call per {@link AbstractDescriptorProgramLoader.LoadedSlice} (slices are assumed non-overlapping,
	 * true of every producer of this metadata today) plus one per gap not covered by any
	 * slice. The gap pass is kept general rather than tied to any one cause; the caller no
	 * longer reaches here with an empty slice list at all, since a Program with no placed
	 * slices has no load interval and is declined before the cache is built. Gaps fall back
	 * to {@code baseSpace}, matching
	 * {@link #placedAddress}'s own fallback policy exactly (this method calls that helper
	 * for the one Address it still needs per slice/gap, rather than re-implementing
	 * {@code resolvePrgAddress}'s space-resolution policy here).
	 */
	private static int[] buildByteCache(Program program, AddressSpace baseSpace,
			List<AbstractDescriptorProgramLoader.LoadedSlice> loadedSlices, long loadAddr, long limitAddr) {
		int size = (int) (limitAddr - loadAddr);
		int[] cache = new int[size];
		Arrays.fill(cache, -1);
		boolean[] covered = new boolean[size];

		for (AbstractDescriptorProgramLoader.LoadedSlice slice : loadedSlices) {
			long overlapStart = Math.max(slice.start(), loadAddr);
			long overlapEnd = Math.min(slice.start() + slice.length(), limitAddr);
			if (overlapStart >= overlapEnd) {
				continue;
			}
			Address placedStart = placedAddress(program, baseSpace, loadedSlices, overlapStart);
			readBulkInto(program, cache, covered, (int) (overlapStart - loadAddr), placedStart,
				(int) (overlapEnd - overlapStart));
		}

		// Legacy/gap fallback: any stretch no slice claimed (including the whole interval
		// when getLoadedSlices() is empty) is read from baseSpace in one shot per
		// contiguous run, matching placedAddress's per-byte fallback exactly.
		int i = 0;
		while (i < size) {
			if (covered[i]) {
				i++;
				continue;
			}
			int start = i;
			while (i < size && !covered[i]) {
				i++;
			}
			Address gapStart = baseSpace.getAddress(loadAddr + start);
			readBulkInto(program, cache, covered, start, gapStart, i - start);
		}
		return cache;
	}

	/** Reads {@code len} bytes starting at {@code start} into {@code cache} at
	 * {@code cacheOffset}, marking the whole requested run {@code covered} regardless of
	 * how many bytes actually resolved -- an unreadable byte inside a claimed slice/gap
	 * must report -1 (via the {@code cache} entry staying at its {@code Arrays.fill(-1)}
	 * default), never be revisited by a later fallback pass. */
	private static void readBulkInto(Program program, int[] cache, boolean[] covered,
			int cacheOffset, Address start, int len) {
		byte[] buf = new byte[len];
		int n;
		try {
			n = program.getMemory().getBytes(start, buf);
		}
		catch (MemoryAccessException e) {
			n = 0;
		}
		for (int j = 0; j < n; j++) {
			cache[cacheOffset + j] = buf[j] & 0xFF;
		}
		Arrays.fill(covered, cacheOffset, cacheOffset + len, true);
	}

	private static Address placedAddress(Program program, AddressSpace baseSpace,
			List<AbstractDescriptorProgramLoader.LoadedSlice> loadedSlices, long offset) {
		Address placed = AbstractDescriptorProgramLoader.resolvePrgAddress(program, offset, loadedSlices);
		return placed != null ? placed : baseSpace.getAddress(offset);
	}

	/**
	 * Types {@code length} bytes at {@code at} as {@code type}, but only over wholly
	 * undefined bytes (grm-td4): anything already defined -- user data, an instruction, a
	 * previous run's identical typing -- is left alone. Returns whether the bytes now carry
	 * {@code type}'s data (newly created, or already so).
	 */
	private Data typeIfUndefined(Program program, Address at, DataType type, int length,
			MessageLog log, String what) {
		try {
			Address end = at.add(length - 1);
			if (!DataUtilities.isUndefinedRange(program, at, end)) {
				Data existing = program.getListing().getDataAt(at);
				return existing != null && existing.getDataType().isEquivalent(type)
						&& existing.getLength() == length ? existing : null;
			}
			return DataUtilities.createData(program, at, type, length,
				ClearDataMode.CLEAR_ALL_UNDEFINED_CONFLICT_DATA);
		}
		catch (Exception e) {
			AnalyzerLog.warn(this, log,
				"Failed to type " + what + " at 0x" + at + ": " + e.getMessage());
			return null;
		}
	}

	/** Types a 2-byte link/line-number field and adds its (append-only) EOL comment. */
	private void typeField(Program program, Address at, DataType type, Integer format,
			String fieldName, MessageLog log) {
		Data data = typeIfUndefined(program, at, type, 2, log, fieldName + " word");
		if (data == null) {
			return;
		}
		if (format != null) {
			FormatSettingsDefinition.DEF.setChoice(data, format);
		}
		AnalyzerCommentRecord.append(program, at, CommentType.EOL, fieldName, fieldName);
	}

	/** Types a line's text bytes and its $00 terminator from the renderer's segments
	 *  (grm-td4): text runs as strings, tokens as 1-byte enum data, the rest as
	 *  bytes. A trailing text run absorbs the terminator as a terminated string. */
	private void typeText(Program program, AddressSpace baseSpace,
			List<AbstractDescriptorProgramLoader.LoadedSlice> loadedSlices, MsBasicWalker.BasicLine line,
			LineRender rendered, BasicTextEncoding encoding,
			Map<ghidra.program.model.data.Enum, DataType> enumCache, MessageLog log) {
		List<Segment> segs = rendered.segments();
		for (int k = 0; k < segs.size(); k++) {
			Segment seg = segs.get(k);
			Address at = placedAddress(program, baseSpace, loadedSlices,
				line.textStart() + seg.offset());
			boolean last = k == segs.size() - 1;
			switch (seg.kind()) {
				case TEXT -> {
					if (last) {
						typeIfUndefined(program, at, encoding.terminatedTextType(),
							seg.length() + 1, log, "BASIC text");
					}
					else {
						typeIfUndefined(program, at, encoding.textType(), seg.length(), log,
							"BASIC text");
					}
				}
				case TOKEN -> typeIfUndefined(program, at,
					enumCache.computeIfAbsent(seg.enumType(), e -> tokenType(program, e)),
					1, log, "BASIC token");
				case BYTE -> {
					// One byte data unit per byte: a 2-byte unnamed prefix pair is two units
					// (createData with a length > 1 on a 1-byte type would type one byte only).
					for (int j = 0; j < seg.length(); j++) {
						typeIfUndefined(program, at.add(j), ByteDataType.dataType, 1, log,
							"BASIC byte");
					}
				}
			}
		}
		if (segs.isEmpty() || segs.get(segs.size() - 1).kind() != SegmentKind.TEXT) {
			Address term = placedAddress(program, baseSpace, loadedSlices, line.terminatorAddr());
			typeIfUndefined(program, term, ByteDataType.dataType, 1, log, "BASIC line terminator");
		}
	}

	/** Resolves a GDT token enum into the program's data type manager, or falls back to a
	 *  plain byte if the enum is not one byte wide. */
	private static DataType tokenType(Program program, ghidra.program.model.data.Enum e) {
		if (e.getLength() != 1) {
			return ByteDataType.dataType;
		}
		return program.getDataTypeManager().resolve(e, DataTypeConflictHandler.KEEP_HANDLER);
	}

	/** {@code PRINT CHR$(4)"BRUN NAME"} is how an Applesoft program runs the real one:
	 *  bookmark the file it names. */
	private static final java.util.regex.Pattern DOS_COMMAND = java.util.regex.Pattern.compile(
		"CHR\\$\\s*\\(\\s*4\\s*\\)\\s*;?\\s*\"\\s*(BRUN|BLOAD|RUN|LOAD|EXEC)\\s+([^\",]+)");

	private void noteDosCommand(Program program, Address lineAddr, int lineNumber, String text) {
		java.util.regex.Matcher m = DOS_COMMAND.matcher(text);
		if (m.find()) {
			program.getBookmarkManager().setBookmark(lineAddr, BookmarkType.NOTE, CATEGORY,
				"BASIC line " + lineNumber + " does " + m.group(1) + " " + m.group(2).trim());
		}
	}

	private void markEntry(Program program, TaskMonitor monitor, AddressSpace baseSpace,
			List<AbstractDescriptorProgramLoader.LoadedSlice> loadedSlices, String keyword, int target,
			int lineNumber, MessageLog log) {
		try {
			Address entry = placedAddress(program, baseSpace, loadedSlices, target);
			program.getSymbolTable().addExternalEntryPoint(entry);
			if (program.getSymbolTable().getPrimarySymbol(entry) == null) {
				program.getSymbolTable().createLabel(entry,
					keyword.toLowerCase(Locale.ROOT) + "_entry", SourceType.IMPORTED);
			}
			new CreateFunctionCmd(entry).applyTo(program, monitor);
			AnalyzerCommentRecord.set(program, entry, CommentType.PLATE,
				keyword + " target from BASIC line " + lineNumber);
		}
		catch (Exception e) {
			AnalyzerLog.warn(this, log, "Failed to mark " + keyword + " entry at " + target +
				": " + e.getMessage());
		}
	}
}
